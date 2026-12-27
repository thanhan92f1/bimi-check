import {
  TAG,
  DerError,
  children,
  decodeOid,
  decodeString,
  decodeTime,
  latin1,
  readSingle,
  toHex,
  type Tlv,
} from "./der.js";

export const OID = {
  subjectAltName: "2.5.29.17",
  extKeyUsage: "2.5.29.37",
  certificatePolicies: "2.5.29.32",
  basicConstraints: "2.5.29.19",
  logotype: "1.3.6.1.5.5.7.1.12",
  bimiEku: "1.3.6.1.5.5.7.3.31",
  markType: "1.3.6.1.4.1.53087.1.13",
} as const;

const ATTRIBUTE_NAMES: Record<string, string> = {
  "2.5.4.3": "CN",
  "2.5.4.5": "serialNumber",
  "2.5.4.6": "C",
  "2.5.4.7": "L",
  "2.5.4.8": "ST",
  "2.5.4.9": "street",
  "2.5.4.10": "O",
  "2.5.4.11": "OU",
  "2.5.4.15": "businessCategory",
  "2.5.4.17": "postalCode",
  "1.3.6.1.4.1.311.60.2.1.3": "jurisdictionC",
  [OID.markType]: "markType",
};

export interface NameAttribute {
  oid: string;
  /** Short name such as CN, when known. */
  name?: string;
  value: string;
}

export interface CertificateExtension {
  oid: string;
  critical: boolean;
  value: Uint8Array;
}

export interface ParsedCertificate {
  der: Uint8Array;
  serialNumber: string;
  issuer: NameAttribute[];
  subject: NameAttribute[];
  notBefore: Date;
  notAfter: Date;
  extensions: CertificateExtension[];
  /** dNSName entries of the subjectAltName extension, lower-cased. */
  dnsNames: string[];
  /** Extended key usage OIDs, or undefined when the extension is absent. */
  extKeyUsage?: string[];
  policies: string[];
}

function expect(element: Tlv | undefined, tag: number, what: string): Tlv {
  if (element === undefined || element.tag !== tag) throw new DerError(`malformed ${what}`);
  return element;
}

function parseName(element: Tlv): NameAttribute[] {
  const out: NameAttribute[] = [];
  for (const rdn of children(element)) {
    for (const atv of children(expect(rdn, TAG.SET, "RelativeDistinguishedName"))) {
      const [type, value] = children(expect(atv, TAG.SEQUENCE, "AttributeTypeAndValue"));
      const oid = decodeOid(expect(type, TAG.OID, "attribute type").value);
      if (value === undefined) throw new DerError("attribute without a value");
      let text: string;
      try {
        text = decodeString(value);
      } catch {
        text = `#${toHex(value.raw)}`;
      }
      const attribute: NameAttribute = { oid, value: text };
      const name = ATTRIBUTE_NAMES[oid];
      if (name !== undefined) attribute.name = name;
      out.push(attribute);
    }
  }
  return out;
}

function parseExtension(element: Tlv): CertificateExtension {
  const parts = children(expect(element, TAG.SEQUENCE, "Extension"));
  const oid = decodeOid(expect(parts[0], TAG.OID, "extension id").value);
  let index = 1;
  let critical = false;
  const maybeBool = parts[index];
  if (maybeBool !== undefined && maybeBool.tag === TAG.BOOLEAN) {
    critical = maybeBool.value[0] !== 0;
    index++;
  }
  const value = expect(parts[index], TAG.OCTET_STRING, "extension value");
  return { oid, critical, value: value.value };
}

/** Parses one DER-encoded X.509 certificate. Throws DerError when malformed. */
export function parseCertificate(der: Uint8Array): ParsedCertificate {
  const certificate = expect(readSingle(der), TAG.SEQUENCE, "Certificate");
  const tbs = expect(children(certificate)[0], TAG.SEQUENCE, "TBSCertificate");
  const fields = children(tbs);
  let i = 0;
  if (fields[i]?.tag === 0xa0) i++;
  const serial = expect(fields[i++], TAG.INTEGER, "serialNumber");
  expect(fields[i++], TAG.SEQUENCE, "signature algorithm");
  const issuer = expect(fields[i++], TAG.SEQUENCE, "issuer");
  const validity = expect(fields[i++], TAG.SEQUENCE, "validity");
  const subject = expect(fields[i++], TAG.SEQUENCE, "subject");
  expect(fields[i++], TAG.SEQUENCE, "subjectPublicKeyInfo");

  let extensions: CertificateExtension[] = [];
  for (; i < fields.length; i++) {
    const field = fields[i] as Tlv;
    if (field.tag === 0xa3) {
      const list = expect(children(field)[0], TAG.SEQUENCE, "extensions");
      extensions = children(list).map(parseExtension);
    }
  }

  const [notBefore, notAfter] = children(validity);
  if (notBefore === undefined || notAfter === undefined) throw new DerError("malformed validity");

  const parsed: ParsedCertificate = {
    der,
    serialNumber: toHex(serial.value),
    issuer: parseName(issuer),
    subject: parseName(subject),
    notBefore: decodeTime(notBefore),
    notAfter: decodeTime(notAfter),
    extensions,
    dnsNames: [],
    policies: [],
  };

  for (const extension of extensions) {
    if (extension.oid === OID.subjectAltName) {
      for (const name of children(readSingle(extension.value))) {
        if (name.tag === 0x82) parsed.dnsNames.push(latin1(name.value).toLowerCase());
      }
    } else if (extension.oid === OID.extKeyUsage) {
      parsed.extKeyUsage = children(readSingle(extension.value)).map((usage) =>
        decodeOid(expect(usage, TAG.OID, "key purpose").value),
      );
    } else if (extension.oid === OID.certificatePolicies) {
      for (const policy of children(readSingle(extension.value))) {
        const [id] = children(expect(policy, TAG.SEQUENCE, "PolicyInformation"));
        parsed.policies.push(decodeOid(expect(id, TAG.OID, "policy id").value));
      }
    }
  }
  return parsed;
}

/** Formats a name like `CN=Example, O=Example Inc`. */
export function formatName(attributes: NameAttribute[]): string {
  return attributes.map((a) => `${a.name ?? a.oid}=${a.value}`).join(", ");
}

/** Extracts the DER bodies of every CERTIFICATE block in a PEM text. */
export function splitPem(text: string): Uint8Array[] {
  const out: Uint8Array[] = [];
  const pattern = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g;
  for (const match of text.matchAll(pattern)) {
    const body = (match[1] ?? "").replace(/\s+/g, "");
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(body) || body.length % 4 !== 0) {
      throw new DerError("a CERTIFICATE block contains invalid base64");
    }
    out.push(new Uint8Array(Buffer.from(body, "base64")));
  }
  return out;
}
