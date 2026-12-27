import { resolveTxt as nodeResolveTxt } from "node:dns/promises";
import { domainToASCII } from "node:url";
import { getDomain } from "tldts";
import type { TxtResolver } from "./types.js";

/** The default resolver: the operating system's configured DNS servers. */
export const systemResolver: TxtResolver = (name) => nodeResolveTxt(name);

export type TxtLookup =
  | { status: "ok"; records: string[] }
  | { status: "none" }
  | { status: "error"; message: string };

const NO_DATA_CODES = new Set(["ENOTFOUND", "ENODATA"]);

/** Looks up TXT records and joins each record's character-strings. */
export async function lookupTxt(resolve: TxtResolver, name: string): Promise<TxtLookup> {
  try {
    const answers = await resolve(name);
    if (answers.length === 0) return { status: "none" };
    return { status: "ok", records: answers.map((parts) => parts.join("")) };
  } catch (err) {
    const code = (err as { code?: unknown }).code;
    if (typeof code === "string" && NO_DATA_CODES.has(code)) return { status: "none" };
    const message = err instanceof Error ? err.message : String(err);
    return { status: "error", message: typeof code === "string" ? `${code}: ${message}` : message };
  }
}

const LABEL = /^(?!-)[a-z0-9_-]{1,63}(?<!-)$/;

/**
 * Normalises a domain name: trims, lower-cases, drops a trailing dot and converts
 * IDNs to their A-label form. Throws on names that cannot be valid hostnames.
 */
export function normalizeDomain(input: string): string {
  let name = input.trim().toLowerCase();
  if (name.endsWith(".")) name = name.slice(0, -1);
  const ascii = domainToASCII(name);
  if (ascii === "" || ascii.length > 253) {
    throw new Error(`"${input}" is not a valid domain name`);
  }
  const labels = ascii.split(".");
  if (labels.length < 2 || !labels.every((label) => LABEL.test(label))) {
    throw new Error(`"${input}" is not a valid domain name`);
  }
  return ascii;
}

/** Validates a BIMI selector (a single DNS label). */
export function normalizeSelector(input: string): string {
  const selector = input.trim().toLowerCase();
  if (!LABEL.test(selector)) {
    throw new Error(`"${input}" is not a valid BIMI selector`);
  }
  return selector;
}

/**
 * Returns the organizational domain (registrable domain under the public suffix
 * list), or the name itself when it cannot be determined.
 */
export function organizationalDomain(domain: string): string {
  return getDomain(domain, { allowPrivateDomains: false }) ?? domain;
}
