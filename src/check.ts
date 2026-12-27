import { checkDmarc, type DmarcResult } from "./dmarc.js";
import { discoverRecord } from "./discover.js";
import {
  normalizeDomain,
  normalizeSelector,
  organizationalDomain,
  systemResolver,
} from "./dns.js";
import { checkEvidence, type EvidenceInfo } from "./evidence.js";
import { fetchLimited, mediaType, type FetchedBody } from "./fetch.js";
import { parseBimiRecord, type BimiRecord } from "./record.js";
import { SVG_MAX_BYTES, validateSvg, type SvgInfo } from "./svg.js";
import { addFinding, type Fetcher, type Finding, type TxtResolver } from "./types.js";

export interface CheckOptions {
  /** BIMI selector; defaults to "default". */
  selector?: string;
  /** TXT resolver; defaults to the system resolver. */
  resolveTxt?: TxtResolver;
  /** fetch implementation; defaults to the global fetch. */
  fetch?: Fetcher;
  /** Per-request HTTP timeout in milliseconds (default 10000). */
  timeoutMs?: number;
  /** Clock used for certificate validity checks. */
  now?: Date;
  /** Skip downloading and validating the logo. */
  skipLogo?: boolean;
  /** Skip downloading and validating the evidence document. */
  skipEvidence?: boolean;
}

export interface Summary {
  errors: number;
  warnings: number;
  infos: number;
}

export interface BimiReport {
  domain: string;
  selector: string;
  organizationalDomain: string;
  bimi: {
    queried: string[];
    name?: string;
    recordDomain?: string;
    record?: BimiRecord;
  };
  dmarc: Omit<DmarcResult, "findings">;
  logo?: { url: string; contentType?: string; svg?: SvgInfo };
  evidence?: { url: string; contentType?: string; certificate?: EvidenceInfo };
  findings: Finding[];
  summary: Summary;
  /** True when there are no errors. */
  ok: boolean;
}

/** Download limits: generous enough to report an oversized logo with its real size. */
const LOGO_FETCH_LIMIT = 4 * SVG_MAX_BYTES;
const EVIDENCE_FETCH_LIMIT = 512 * 1024;

export function summarize(findings: Finding[]): Summary {
  const summary: Summary = { errors: 0, warnings: 0, infos: 0 };
  for (const finding of findings) {
    if (finding.severity === "error") summary.errors++;
    else if (finding.severity === "warning") summary.warnings++;
    else summary.infos++;
  }
  return summary;
}

async function download(
  fetcher: Fetcher,
  url: string,
  maxBytes: number,
  timeoutMs: number,
  accept: string,
  area: "logo" | "evidence",
  findings: Finding[],
): Promise<FetchedBody | undefined> {
  let fetched: FetchedBody;
  try {
    fetched = await fetchLimited(fetcher, url, { maxBytes, timeoutMs, accept });
  } catch (err) {
    const cause = err instanceof Error ? err.message : String(err);
    addFinding(findings, area, "error", `${area}-fetch-failed`, `GET ${url} failed: ${cause}`);
    return undefined;
  }
  if (fetched.status !== 200) {
    addFinding(
      findings,
      area,
      "error",
      `${area}-http-status`,
      `GET ${url} returned HTTP ${fetched.status}`,
    );
    return undefined;
  }
  if (!fetched.url.startsWith("https:")) {
    addFinding(
      findings,
      area,
      "error",
      `${area}-redirect-insecure`,
      `GET ${url} was redirected to a non-https URL (${fetched.url})`,
    );
    return undefined;
  }
  if (fetched.truncated) {
    addFinding(
      findings,
      area,
      "error",
      `${area}-too-large`,
      `GET ${url} returned more than ${maxBytes} bytes; refusing to process it`,
    );
    return undefined;
  }
  return fetched;
}

/** Runs every BIMI check for a domain and returns a structured report. */
export async function checkDomain(domainInput: string, options: CheckOptions = {}): Promise<BimiReport> {
  const domain = normalizeDomain(domainInput);
  const selector = normalizeSelector(options.selector ?? "default");
  const resolve = options.resolveTxt ?? systemResolver;
  const fetcher: Fetcher = options.fetch ?? ((input, init) => fetch(input, init));
  const timeoutMs = options.timeoutMs ?? 10_000;
  const orgDomain = organizationalDomain(domain);
  const findings: Finding[] = [];

  const [discovery, dmarc] = await Promise.all([
    discoverRecord(resolve, domain, orgDomain, selector),
    checkDmarc(resolve, domain, orgDomain),
  ]);
  findings.push(...discovery.findings);

  const { findings: dmarcFindings, ...dmarcRest } = dmarc;
  const report: BimiReport = {
    domain,
    selector,
    organizationalDomain: orgDomain,
    bimi: { queried: discovery.queried },
    dmarc: dmarcRest,
    findings,
    summary: { errors: 0, warnings: 0, infos: 0 },
    ok: false,
  };
  if (discovery.name !== undefined) report.bimi.name = discovery.name;
  if (discovery.domain !== undefined) report.bimi.recordDomain = discovery.domain;

  let record: BimiRecord | undefined;
  if (discovery.raw !== undefined) {
    const parsed = parseBimiRecord(discovery.raw);
    findings.push(...parsed.findings);
    record = parsed.record;
    if (record !== undefined) report.bimi.record = record;
  }
  findings.push(...dmarcFindings);

  if (record !== undefined && !record.declination) {
    const location = record.location;
    if (!options.skipLogo && location !== undefined && location !== "" && !location.includes(",")) {
      report.logo = { url: location };
      if (findings.every((f) => f.code !== "bimi-location-url")) {
        const fetched = await download(
          fetcher,
          location,
          LOGO_FETCH_LIMIT,
          timeoutMs,
          "image/svg+xml",
          "logo",
          findings,
        );
        if (fetched !== undefined) {
          if (fetched.contentType !== undefined) report.logo.contentType = fetched.contentType;
          const type = mediaType(fetched.contentType);
          if (type !== "image/svg+xml") {
            addFinding(
              findings,
              "logo",
              "warning",
              "logo-content-type",
              `the logo is served as ${type ?? "(no Content-Type)"}; expected image/svg+xml`,
            );
          }
          const svg = validateSvg(fetched.body);
          report.logo.svg = svg.info;
          findings.push(...svg.findings);
        }
      }
    }

    const authority = record.authority;
    if (!options.skipEvidence && authority !== undefined && authority !== "") {
      report.evidence = { url: authority };
      if (findings.every((f) => f.code !== "bimi-authority-url")) {
        const fetched = await download(
          fetcher,
          authority,
          EVIDENCE_FETCH_LIMIT,
          timeoutMs,
          "application/pem-certificate-chain, application/x-pem-file, */*",
          "evidence",
          findings,
        );
        if (fetched !== undefined) {
          if (fetched.contentType !== undefined) report.evidence.contentType = fetched.contentType;
          const type = mediaType(fetched.contentType);
          if (type !== "application/pem-certificate-chain") {
            addFinding(
              findings,
              "evidence",
              "info",
              "evidence-content-type",
              `the evidence document is served as ${type ?? "(no Content-Type)"}; application/pem-certificate-chain is recommended`,
            );
          }
          const pem = new TextDecoder("utf-8").decode(fetched.body);
          const domains = [domain, discovery.domain ?? domain];
          const evidence = checkEvidence(pem, domains, options.now ?? new Date());
          report.evidence.certificate = evidence.info;
          findings.push(...evidence.findings);
        }
      }
    } else if (authority === undefined || authority === "") {
      addFinding(
        findings,
        "evidence",
        "info",
        "evidence-none",
        "no evidence document (a=); most mailbox providers only show logos backed by a VMC or CMC",
      );
    }
  }

  report.summary = summarize(findings);
  report.ok = report.summary.errors === 0;
  return report;
}
