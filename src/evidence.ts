import { X509Certificate } from "node:crypto";
import { OID, formatName, parseCertificate, splitPem, type ParsedCertificate } from "./x509.js";
import { addFinding, type Finding } from "./types.js";

export type MarkCertificateType = "VMC" | "CMC" | "unknown";

export interface EvidenceInfo {
  certificates: number;
  subject?: string;
  issuer?: string;
  serialNumber?: string;
  notBefore?: string;
  notAfter?: string;
  dnsNames: string[];
  markType?: string;
  certificateType: MarkCertificateType;
  /**
   * True when every certificate in the file is signed by the next one. This is a
   * consistency check of the supplied chain, not trust validation.
   */
  chainLinksVerified?: boolean;
}

export interface EvidenceResult {
  info: EvidenceInfo;
  findings: Finding[];
}

const VMC_MARK_TYPES = new Set(["registered mark", "government mark"]);
const CMC_MARK_TYPES = new Set(["prior use mark", "modified registered mark"]);
const EXPIRY_WARNING_DAYS = 30;
const DAY_MS = 24 * 60 * 60 * 1000;

/** Classifies a mark certificate from its subject markType attribute. */
export function classifyMarkType(markType: string | undefined): MarkCertificateType {
  if (markType === undefined) return "unknown";
  const key = markType.trim().toLowerCase();
  if (VMC_MARK_TYPES.has(key)) return "VMC";
  if (CMC_MARK_TYPES.has(key)) return "CMC";
  return "unknown";
}

function checkChainLinks(ders: Uint8Array[], findings: Finding[]): boolean | undefined {
  if (ders.length < 2) return undefined;
  let certs: X509Certificate[];
  try {
    certs = ders.map((der) => new X509Certificate(Buffer.from(der)));
  } catch (err) {
    addFinding(
      findings,
      "evidence",
      "warning",
      "evidence-chain-unreadable",
      `node:crypto could not load the chain: ${err instanceof Error ? err.message : String(err)}`,
    );
    return false;
  }
  let ok = true;
  for (let i = 0; i + 1 < certs.length; i++) {
    const child = certs[i] as X509Certificate;
    const parent = certs[i + 1] as X509Certificate;
    if (!child.checkIssued(parent) || !child.verify(parent.publicKey)) {
      ok = false;
      addFinding(
        findings,
        "evidence",
        "warning",
        "evidence-chain-order",
        `certificate ${i + 1} is not signed by certificate ${i + 2}; the chain is out of order or incomplete`,
      );
    }
  }
  const last = certs[certs.length - 1] as X509Certificate;
  if (last.checkIssued(last)) {
    addFinding(
      findings,
      "evidence",
      "info",
      "evidence-root-included",
      "the file includes a self-signed root certificate; it is normally left out",
    );
  }
  return ok;
}

/**
 * Checks a BIMI evidence document (PEM chain with the mark certificate first).
 * `domains` are the names the certificate must cover; one match is enough.
 */
export function checkEvidence(
  pem: string,
  domains: string[],
  now: Date = new Date(),
): EvidenceResult {
  const findings: Finding[] = [];
  const info: EvidenceInfo = { certificates: 0, dnsNames: [], certificateType: "unknown" };
  const fail = (code: string, message: string): void =>
    addFinding(findings, "evidence", "error", code, message);

  let ders: Uint8Array[];
  try {
    ders = splitPem(pem);
  } catch (err) {
    fail("evidence-pem", err instanceof Error ? err.message : String(err));
    return { info, findings };
  }
  info.certificates = ders.length;
  if (ders.length === 0) {
    fail("evidence-no-certificates", "the evidence document contains no PEM CERTIFICATE blocks");
    return { info, findings };
  }

  let leaf: ParsedCertificate;
  try {
    leaf = parseCertificate(ders[0] as Uint8Array);
  } catch (err) {
    fail(
      "evidence-parse",
      `the first certificate cannot be parsed: ${err instanceof Error ? err.message : String(err)}`,
    );
    return { info, findings };
  }

  info.subject = formatName(leaf.subject);
  info.issuer = formatName(leaf.issuer);
  info.serialNumber = leaf.serialNumber;
  info.notBefore = leaf.notBefore.toISOString();
  info.notAfter = leaf.notAfter.toISOString();
  info.dnsNames = leaf.dnsNames;

  if (now < leaf.notBefore) {
    fail("evidence-not-yet-valid", `the certificate is not valid before ${info.notBefore}`);
  } else if (now > leaf.notAfter) {
    fail("evidence-expired", `the certificate expired on ${info.notAfter}`);
  } else {
    const daysLeft = Math.floor((leaf.notAfter.getTime() - now.getTime()) / DAY_MS);
    if (daysLeft < EXPIRY_WARNING_DAYS) {
      addFinding(
        findings,
        "evidence",
        "warning",
        "evidence-expires-soon",
        `the certificate expires in ${daysLeft} day(s), on ${info.notAfter}`,
      );
    }
  }

  if (leaf.extKeyUsage === undefined) {
    fail("evidence-eku-missing", "the certificate has no extended key usage extension");
  } else if (!leaf.extKeyUsage.includes(OID.bimiEku)) {
    fail(
      "evidence-eku",
      `the extended key usage does not include BIMI (${OID.bimiEku}); found ${leaf.extKeyUsage.join(", ") || "nothing"}`,
    );
  }

  if (!leaf.extensions.some((extension) => extension.oid === OID.logotype)) {
    fail(
      "evidence-logotype-missing",
      `the certificate has no logotype extension (${OID.logotype}) carrying the logo`,
    );
  }

  const wanted = [...new Set(domains.map((d) => d.toLowerCase()))];
  if (leaf.dnsNames.length === 0) {
    fail("evidence-san-missing", "the certificate has no dNSName subjectAltName entries");
  } else if (!wanted.some((domain) => leaf.dnsNames.includes(domain))) {
    fail(
      "evidence-san-mismatch",
      `subjectAltName (${leaf.dnsNames.join(", ")}) does not include ${wanted.join(" or ")}`,
    );
  }

  const markType = leaf.subject.find((attribute) => attribute.oid === OID.markType)?.value;
  if (markType !== undefined) info.markType = markType;
  info.certificateType = classifyMarkType(markType);
  if (info.certificateType === "unknown") {
    addFinding(
      findings,
      "evidence",
      "info",
      "evidence-mark-type-unknown",
      markType === undefined
        ? "the subject has no markType attribute, so VMC vs CMC cannot be determined"
        : `unrecognised markType "${markType}"`,
    );
  }

  const linked = checkChainLinks(ders, findings);
  if (linked !== undefined) info.chainLinksVerified = linked;
  return { info, findings };
}
