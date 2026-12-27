import { readFileSync } from "node:fs";
import { webcrypto } from "node:crypto";
import { fileURLToPath } from "node:url";
import "reflect-metadata";
import * as x509 from "@peculiar/x509";
import type { Fetcher, Finding, TxtResolver } from "../src/types.js";

x509.cryptoProvider.set(webcrypto as never);

/** Returns the bytes of a fixture SVG. */
export function fixture(name: string): Uint8Array {
  return new Uint8Array(
    readFileSync(fileURLToPath(new URL(`./fixtures/svg/${name}`, import.meta.url))),
  );
}

export function fixtureText(name: string): string {
  return new TextDecoder().decode(fixture(name));
}

export function codes(findings: Finding[], severity?: Finding["severity"]): string[] {
  return findings
    .filter((f) => severity === undefined || f.severity === severity)
    .map((f) => f.code);
}

/**
 * A resolver backed by an in-memory zone. Values are TXT records; a record given
 * as an array is a list of character-strings. Names mapped to an Error reject.
 */
export function fakeResolver(
  zone: Record<string, Array<string | string[]> | Error>,
): TxtResolver & {
  queries: string[];
} {
  const queries: string[] = [];
  const resolve = async (name: string): Promise<string[][]> => {
    queries.push(name);
    const entry = zone[name.toLowerCase()];
    if (entry instanceof Error) throw entry;
    if (entry === undefined) {
      throw Object.assign(new Error(`queryTxt ENOTFOUND ${name}`), { code: "ENOTFOUND" });
    }
    return entry.map((record) => (Array.isArray(record) ? record : [record]));
  };
  return Object.assign(resolve, { queries });
}

export interface Route {
  status?: number;
  body: string;
  type?: string;
  /** Simulated final URL after redirects. */
  finalUrl?: string;
}

/** A fetch replacement that serves fixed routes and records requested URLs. */
export function fakeFetch(
  routes: Record<string, Route | Error>,
): Fetcher & { requested: string[] } {
  const requested: string[] = [];
  const fetcher = async (input: string): Promise<Response> => {
    requested.push(input);
    const route = routes[input];
    if (route instanceof Error) throw route;
    if (route === undefined) return new Response("not found", { status: 404 });
    const headers: Record<string, string> = {};
    if (route.type !== undefined) headers["content-type"] = route.type;
    const response = new Response(route.body, { status: route.status ?? 200, headers });
    if (route.finalUrl !== undefined) {
      Object.defineProperty(response, "url", { value: route.finalUrl });
    }
    return response;
  };
  return Object.assign(fetcher, { requested });
}

const ALG = { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" };
type KeyPair = { publicKey: never; privateKey: never };

async function generateKeys(): Promise<KeyPair> {
  return (await webcrypto.subtle.generateKey(ALG, true, ["sign", "verify"])) as unknown as KeyPair;
}

export interface ChainOptions {
  dnsNames?: string[];
  /** Extended key usages; null omits the extension. */
  eku?: string[] | null;
  logotype?: boolean;
  markType?: string;
  notBefore?: Date;
  notAfter?: Date;
  /** Put the CA certificate before the leaf. */
  reversed?: boolean;
  /** Leave the CA certificate out. */
  leafOnly?: boolean;
}

export const BIMI_EKU = "1.3.6.1.5.5.7.3.31";

/**
 * Builds a throw-away CA and mark certificate in memory and returns the PEM
 * chain. Keys never leave the process, so nothing secret is committed.
 */
export async function makeChain(options: ChainOptions = {}): Promise<string> {
  const notBefore = options.notBefore ?? new Date("2026-01-01T00:00:00Z");
  const notAfter = options.notAfter ?? new Date("2027-01-01T00:00:00Z");
  const caKeys = await generateKeys();
  const ca = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: "01",
    name: "CN=Test Mark Issuing CA",
    notBefore: new Date("2025-01-01T00:00:00Z"),
    notAfter: new Date("2030-01-01T00:00:00Z"),
    signingAlgorithm: ALG,
    keys: caKeys as never,
    extensions: [new x509.BasicConstraintsExtension(true, 0, true)],
  });

  const extensions: x509.Extension[] = [new x509.BasicConstraintsExtension(false, undefined, true)];
  if (options.eku !== null) {
    extensions.push(new x509.ExtendedKeyUsageExtension(options.eku ?? [BIMI_EKU]));
  }
  const dnsNames = options.dnsNames ?? ["example.com"];
  if (dnsNames.length > 0) {
    extensions.push(
      new x509.SubjectAlternativeNameExtension(dnsNames.map((value) => ({ type: "dns", value }))),
    );
  }
  if (options.logotype !== false) {
    // An empty SEQUENCE stands in for the real LogotypeExtn structure.
    extensions.push(new x509.Extension("1.3.6.1.5.5.7.1.12", false, new Uint8Array([0x30, 0x00])));
  }
  const subject =
    options.markType === undefined
      ? "CN=Example Brand, O=Example Inc"
      : `CN=Example Brand, O=Example Inc, 1.3.6.1.4.1.53087.1.13=${options.markType}`;
  const leafKeys = await generateKeys();
  const leaf = await x509.X509CertificateGenerator.create({
    serialNumber: "0a1b",
    subject,
    issuer: ca.subject,
    notBefore,
    notAfter,
    signingAlgorithm: ALG,
    publicKey: leafKeys.publicKey,
    signingKey: caKeys.privateKey,
    extensions,
  });
  const leafPem = leaf.toString("pem");
  const caPem = ca.toString("pem");
  if (options.leafOnly) return `${leafPem}\n`;
  return options.reversed ? `${caPem}\n${leafPem}\n` : `${leafPem}\n${caPem}\n`;
}
