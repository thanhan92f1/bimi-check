/** How serious a finding is. Errors make the overall result fail. */
export type Severity = "error" | "warning" | "info";

/** The part of a BIMI deployment a finding is about. */
export type Area = "bimi" | "dmarc" | "logo" | "evidence";

/** A single problem or observation produced by a check. */
export interface Finding {
  area: Area;
  severity: Severity;
  /** Stable, machine-readable identifier such as `dmarc-policy-none`. */
  code: string;
  message: string;
}

/**
 * Resolves the TXT records at a name. Each record is returned as the list of its
 * character-strings, exactly like `dns.promises.resolveTxt`. A name without TXT
 * records should reject with an error whose `code` is `ENOTFOUND` or `ENODATA`.
 */
export type TxtResolver = (name: string) => Promise<string[][]>;

/** A `fetch`-compatible function; injectable so tests never touch the network. */
export type Fetcher = (input: string, init?: RequestInit) => Promise<Response>;

/** Appends a finding to a list; a tiny helper shared by all checks. */
export function addFinding(
  list: Finding[],
  area: Area,
  severity: Severity,
  code: string,
  message: string,
): void {
  list.push({ area, severity, code, message });
}
