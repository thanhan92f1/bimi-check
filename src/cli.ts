import { readFile } from "node:fs/promises";
import { parseArgs } from "node:util";
import { checkDomain, summarize, type CheckOptions } from "./check.js";
import { normalizeDomain } from "./dns.js";
import { checkEvidence } from "./evidence.js";
import { formatFindings, formatReport, formatVerdict } from "./format.js";
import { parseBimiRecord } from "./record.js";
import { validateSvg } from "./svg.js";
import type { Finding } from "./types.js";
import { VERSION } from "./version.js";

/** Exit codes. */
export const EXIT = { OK: 0, FAILED: 1, USAGE: 2 } as const;

export interface CliIo {
  out: (text: string) => void;
  err: (text: string) => void;
  readFile: (path: string) => Promise<Uint8Array>;
}

const defaultIo: CliIo = {
  out: (text) => process.stdout.write(text),
  err: (text) => process.stderr.write(text),
  readFile: async (path) => new Uint8Array(await readFile(path)),
};

export const USAGE = `Usage: bimi-check [options] <domain>
       bimi-check --svg <file>
       bimi-check --pem <file> <domain>
       bimi-check --record "<TXT record>"

Validate a domain's BIMI deployment: the BIMI DNS record, the DMARC
prerequisite, the SVG Tiny PS logo and the VMC/CMC evidence document.

Options:
  -s, --selector <name>  BIMI selector to query (default: "default")
      --json             print the report as JSON
      --strict           treat warnings as failures
      --timeout <ms>     HTTP timeout per request (default: 10000)
      --no-logo          do not download or validate the logo
      --no-evidence      do not download or validate the evidence document
      --svg <file>       validate a local SVG file only (offline)
      --pem <file>       check a local evidence PEM file for <domain> (offline)
      --record <text>    parse and validate a BIMI record string (offline)
  -h, --help             show this help
  -V, --version          print the version

Exit codes: 0 = pass, 1 = problems found, 2 = usage or runtime error.
`;

class UsageError extends Error {}

function offlineOutcome(
  findings: Finding[],
  json: boolean,
  strict: boolean,
  extra: object,
  io: CliIo,
): number {
  const summary = summarize(findings);
  if (json) {
    io.out(
      JSON.stringify({ ...extra, findings, summary, ok: summary.errors === 0 }, null, 2) + "\n",
    );
  } else {
    const lines =
      findings.length === 0 ? ["No findings."] : ["Findings:", ...formatFindings(findings)];
    io.out([...lines, "", formatVerdict(summary, strict)].join("\n") + "\n");
  }
  return summary.errors > 0 || (strict && summary.warnings > 0) ? EXIT.FAILED : EXIT.OK;
}

/** Runs the command line interface and resolves with the exit code. */
export async function run(
  argv: string[],
  io: CliIo = defaultIo,
  deps: Omit<CheckOptions, "selector" | "timeoutMs" | "skipLogo" | "skipEvidence"> = {},
): Promise<number> {
  try {
    const { values, positionals } = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        selector: { type: "string", short: "s" },
        json: { type: "boolean", default: false },
        strict: { type: "boolean", default: false },
        timeout: { type: "string" },
        "no-logo": { type: "boolean", default: false },
        "no-evidence": { type: "boolean", default: false },
        svg: { type: "string" },
        pem: { type: "string" },
        record: { type: "string" },
        help: { type: "boolean", short: "h", default: false },
        version: { type: "boolean", short: "V", default: false },
      },
    });
    if (values.help) {
      io.out(USAGE);
      return EXIT.OK;
    }
    if (values.version) {
      io.out(`bimi-check ${VERSION}\n`);
      return EXIT.OK;
    }
    const json = values.json === true;
    const strict = values.strict === true;

    if (values.record !== undefined) {
      if (positionals.length > 0) throw new UsageError("--record takes no domain");
      const parsed = parseBimiRecord(values.record);
      return offlineOutcome(parsed.findings, json, strict, { record: parsed.record ?? null }, io);
    }

    if (values.svg !== undefined) {
      if (positionals.length > 0) throw new UsageError("--svg takes no domain");
      const result = validateSvg(await io.readFile(values.svg));
      return offlineOutcome(
        result.findings,
        json,
        strict,
        { file: values.svg, svg: result.info },
        io,
      );
    }

    if (positionals.length !== 1) {
      throw new UsageError(positionals.length === 0 ? "missing <domain>" : "too many arguments");
    }
    const domainArg = positionals[0] as string;

    if (values.pem !== undefined) {
      const domain = normalizeDomain(domainArg);
      const pem = new TextDecoder("utf-8").decode(await io.readFile(values.pem));
      const result = checkEvidence(pem, [domain], deps.now ?? new Date());
      return offlineOutcome(
        result.findings,
        json,
        strict,
        { file: values.pem, domain, certificate: result.info },
        io,
      );
    }

    let timeoutMs: number | undefined;
    if (values.timeout !== undefined) {
      timeoutMs = Number(values.timeout);
      if (!Number.isInteger(timeoutMs) || timeoutMs <= 0) {
        throw new UsageError(`--timeout must be a positive integer (got "${values.timeout}")`);
      }
    }

    const options: CheckOptions = {
      ...deps,
      skipLogo: values["no-logo"] === true,
      skipEvidence: values["no-evidence"] === true,
    };
    if (values.selector !== undefined) options.selector = values.selector;
    if (timeoutMs !== undefined) options.timeoutMs = timeoutMs;

    const report = await checkDomain(domainArg, options);
    io.out(json ? JSON.stringify(report, null, 2) + "\n" : formatReport(report, strict));
    const failed = report.summary.errors > 0 || (strict && report.summary.warnings > 0);
    return failed ? EXIT.FAILED : EXIT.OK;
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    io.err(`bimi-check: ${message}\n`);
    if (
      err instanceof UsageError ||
      (err as { code?: unknown }).code === "ERR_PARSE_ARGS_UNKNOWN_OPTION"
    ) {
      io.err("Run 'bimi-check --help' for usage.\n");
    }
    return EXIT.USAGE;
  }
}
