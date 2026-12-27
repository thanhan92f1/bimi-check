import { lookupTxt } from "./dns.js";
import { parseTagList } from "./tags.js";
import { addFinding, type Finding, type TxtResolver } from "./types.js";

export interface DmarcResult {
  /** Name where the DMARC record was found. */
  name?: string;
  raw?: string;
  /** True when the record came from the organizational domain. */
  fromOrganizationalDomain: boolean;
  policy?: string;
  subdomainPolicy?: string;
  pct?: number;
  /** The policy that applies to the checked domain (`sp` for subdomains when set). */
  effectivePolicy?: string;
  /** True when DMARC satisfies the BIMI prerequisite. */
  enforcing: boolean;
  findings: Finding[];
}

const POLICIES = new Set(["none", "quarantine", "reject"]);

function isDmarcCandidate(txt: string): boolean {
  return /^\s*v\s*=\s*DMARC1\s*(;|$)/i.test(txt);
}

/**
 * Evaluates a DMARC record text against the BIMI prerequisites: an enforcing
 * policy (quarantine or reject), pct=100 or absent, and a subdomain policy that
 * is not "none". `appliesToSubdomain` is true when the record was inherited from
 * the organizational domain.
 */
export function evaluateDmarc(
  raw: string,
  appliesToSubdomain: boolean,
): Omit<DmarcResult, "name" | "fromOrganizationalDomain"> {
  const findings: Finding[] = [];
  const result: Omit<DmarcResult, "name" | "fromOrganizationalDomain"> = {
    raw,
    enforcing: false,
    findings,
  };
  const list = parseTagList(raw);
  for (const message of list.errors) {
    addFinding(findings, "dmarc", "error", "dmarc-syntax", message);
  }
  if (list.errors.length > 0) return result;

  const first = list.tags[0];
  if (first === undefined || first[0] !== "v" || first[1] !== "DMARC1") {
    addFinding(
      findings,
      "dmarc",
      "error",
      "dmarc-version",
      'the record must start with "v=DMARC1"',
    );
    return result;
  }
  const tags = new Map<string, string>();
  for (const [name, value] of list.tags) {
    if (!tags.has(name)) tags.set(name, value);
  }

  const p = tags.get("p")?.toLowerCase();
  if (p === undefined) {
    addFinding(findings, "dmarc", "error", "dmarc-policy-missing", "the record has no p= tag");
    return result;
  }
  if (!POLICIES.has(p)) {
    addFinding(findings, "dmarc", "error", "dmarc-policy-invalid", `p=${p} is not a valid policy`);
    return result;
  }
  result.policy = p;

  const sp = tags.get("sp")?.toLowerCase();
  if (sp !== undefined) {
    if (!POLICIES.has(sp)) {
      addFinding(findings, "dmarc", "error", "dmarc-sp-invalid", `sp=${sp} is not a valid policy`);
      return result;
    }
    result.subdomainPolicy = sp;
  }

  const pctText = tags.get("pct");
  if (pctText !== undefined) {
    const pct = /^\d{1,3}$/.test(pctText) ? Number(pctText) : NaN;
    if (!(pct >= 0 && pct <= 100)) {
      addFinding(findings, "dmarc", "error", "dmarc-pct-invalid", `pct=${pctText} is not 0-100`);
      return result;
    }
    result.pct = pct;
  }

  result.effectivePolicy = appliesToSubdomain && sp !== undefined ? sp : p;

  let ok = true;
  if (p === "none") {
    ok = false;
    addFinding(
      findings,
      "dmarc",
      "error",
      "dmarc-policy-none",
      "p=none: BIMI requires p=quarantine or p=reject",
    );
  }
  if (sp === "none") {
    ok = false;
    addFinding(
      findings,
      "dmarc",
      "error",
      "dmarc-sp-none",
      "sp=none: BIMI requires the subdomain policy to be quarantine or reject",
    );
  }
  if (result.pct !== undefined && result.pct !== 100) {
    ok = false;
    addFinding(
      findings,
      "dmarc",
      "error",
      "dmarc-pct",
      `pct=${result.pct}: BIMI requires pct=100 (or no pct tag)`,
    );
  }
  if (tags.get("t")?.toLowerCase() === "y") {
    ok = false;
    addFinding(
      findings,
      "dmarc",
      "error",
      "dmarc-testing",
      "t=y: the policy is in testing mode and is not enforced",
    );
  }
  result.enforcing = ok;
  return result;
}

/**
 * Fetches and evaluates the DMARC record for a domain, falling back to the
 * organizational domain as RFC 7489 section 6.6.3 describes.
 */
export async function checkDmarc(
  resolve: TxtResolver,
  domain: string,
  orgDomain: string,
): Promise<DmarcResult> {
  const targets = orgDomain === domain ? [domain] : [domain, orgDomain];
  for (const target of targets) {
    const name = `_dmarc.${target}`;
    const lookup = await lookupTxt(resolve, name);
    if (lookup.status === "error") {
      const findings: Finding[] = [];
      addFinding(findings, "dmarc", "error", "dmarc-dns-error", `${name}: ${lookup.message}`);
      return { fromOrganizationalDomain: false, enforcing: false, findings };
    }
    if (lookup.status === "none") continue;
    const records = lookup.records.filter(isDmarcCandidate);
    if (records.length === 0) continue;
    const fromOrg = target !== domain;
    if (records.length > 1) {
      const findings: Finding[] = [];
      addFinding(
        findings,
        "dmarc",
        "error",
        "dmarc-multiple-records",
        `${name} publishes ${records.length} DMARC records; receivers ignore all of them`,
      );
      return { name, fromOrganizationalDomain: fromOrg, enforcing: false, findings };
    }
    const evaluated = evaluateDmarc(records[0] as string, fromOrg);
    return { name, fromOrganizationalDomain: fromOrg, ...evaluated };
  }
  const findings: Finding[] = [];
  addFinding(
    findings,
    "dmarc",
    "error",
    "dmarc-missing",
    `no DMARC record found at ${targets.map((t) => `_dmarc.${t}`).join(" or ")}`,
  );
  return { fromOrganizationalDomain: false, enforcing: false, findings };
}
