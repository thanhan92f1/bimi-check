import { lookupTxt } from "./dns.js";
import { isBimiCandidate } from "./record.js";
import { addFinding, type Finding, type TxtResolver } from "./types.js";

export interface Discovery {
  /** Every name that was queried, in order. */
  queried: string[];
  /** Name where the record was found. */
  name?: string;
  /** Domain the record was published for (the author or organizational domain). */
  domain?: string;
  /** The record text (character-strings joined). */
  raw?: string;
  findings: Finding[];
}

/**
 * Finds the BIMI assertion record: `<selector>._bimi.<domain>` first and, when
 * there is none, the same selector at the organizational domain.
 */
export async function discoverRecord(
  resolve: TxtResolver,
  domain: string,
  orgDomain: string,
  selector: string,
): Promise<Discovery> {
  const result: Discovery = { queried: [], findings: [] };
  const candidates = orgDomain === domain ? [domain] : [domain, orgDomain];
  for (const target of candidates) {
    const name = `${selector}._bimi.${target}`;
    result.queried.push(name);
    const lookup = await lookupTxt(resolve, name);
    if (lookup.status === "error") {
      addFinding(result.findings, "bimi", "error", "bimi-dns-error", `${name}: ${lookup.message}`);
      return result;
    }
    if (lookup.status === "none") continue;
    const records = lookup.records.filter(isBimiCandidate);
    if (records.length === 0) {
      addFinding(
        result.findings,
        "bimi",
        "info",
        "bimi-other-txt",
        `${name} has TXT records, but none starts with v=BIMI1`,
      );
      continue;
    }
    if (records.length > 1) {
      addFinding(
        result.findings,
        "bimi",
        "error",
        "bimi-multiple-records",
        `${name} publishes ${records.length} BIMI records; receivers ignore all of them`,
      );
      result.name = name;
      result.domain = target;
      return result;
    }
    result.name = name;
    result.domain = target;
    result.raw = records[0];
    if (target !== domain) {
      addFinding(
        result.findings,
        "bimi",
        "info",
        "bimi-org-fallback",
        `no record at ${candidates[0]}; using the organizational domain record at ${name}`,
      );
    }
    return result;
  }
  addFinding(
    result.findings,
    "bimi",
    "error",
    "bimi-missing",
    `no BIMI record found (queried ${result.queried.join(", ")})`,
  );
  return result;
}
