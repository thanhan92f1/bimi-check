/**
 * A deliberately small DER reader: just enough ASN.1 to walk X.509
 * certificates. It supports definite lengths up to 4 bytes and low tag numbers.
 */

export class DerError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DerError";
  }
}

export interface Tlv {
  /** The full identifier octet, e.g. 0x30 for SEQUENCE or 0xa3 for [3]. */
  tag: number;
  constructed: boolean;
  /** Offset of the first byte after the element, relative to the buffer it was read from. */
  end: number;
  value: Uint8Array;
  /** The whole element: identifier, length and value. */
  raw: Uint8Array;
}

export const TAG = {
  BOOLEAN: 0x01,
  INTEGER: 0x02,
  BIT_STRING: 0x03,
  OCTET_STRING: 0x04,
  OID: 0x06,
  UTF8_STRING: 0x0c,
  PRINTABLE_STRING: 0x13,
  TELETEX_STRING: 0x14,
  IA5_STRING: 0x16,
  UTC_TIME: 0x17,
  GENERALIZED_TIME: 0x18,
  VISIBLE_STRING: 0x1a,
  UNIVERSAL_STRING: 0x1c,
  BMP_STRING: 0x1e,
  SEQUENCE: 0x30,
  SET: 0x31,
} as const;

/** Reads one element starting at `offset`. */
export function readTlv(buf: Uint8Array, offset = 0): Tlv {
  if (offset + 2 > buf.length) throw new DerError("truncated DER header");
  const tag = buf[offset] as number;
  if ((tag & 0x1f) === 0x1f) throw new DerError("high tag numbers are not supported");
  let pos = offset + 1;
  const first = buf[pos++] as number;
  let length = 0;
  if (first < 0x80) {
    length = first;
  } else {
    const count = first & 0x7f;
    if (count === 0) throw new DerError("indefinite lengths are not allowed in DER");
    if (count > 4) throw new DerError("DER length is too large");
    if (pos + count > buf.length) throw new DerError("truncated DER length");
    for (let i = 0; i < count; i++) {
      length = length * 256 + (buf[pos++] as number);
    }
  }
  const end = pos + length;
  if (end > buf.length) throw new DerError("DER element overruns its container");
  return {
    tag,
    constructed: (tag & 0x20) !== 0,
    end,
    value: buf.subarray(pos, end),
    raw: buf.subarray(offset, end),
  };
}

/** Reads every element inside a constructed element. */
export function children(element: Tlv): Tlv[] {
  if (!element.constructed) throw new DerError("expected a constructed element");
  const out: Tlv[] = [];
  let offset = 0;
  while (offset < element.value.length) {
    const child = readTlv(element.value, offset);
    out.push(child);
    offset = child.end;
  }
  return out;
}

/** Reads a buffer that must contain exactly one element. */
export function readSingle(buf: Uint8Array): Tlv {
  const element = readTlv(buf, 0);
  if (element.end !== buf.length) throw new DerError("trailing data after DER element");
  return element;
}

/** Decodes the contents of an OBJECT IDENTIFIER into dotted form. */
export function decodeOid(value: Uint8Array): string {
  if (value.length === 0) throw new DerError("empty OBJECT IDENTIFIER");
  if (((value[value.length - 1] as number) & 0x80) !== 0) {
    throw new DerError("truncated OBJECT IDENTIFIER");
  }
  const arcs: number[] = [];
  let current = 0;
  for (const byte of value) {
    current = current * 128 + (byte & 0x7f);
    if ((byte & 0x80) === 0) {
      arcs.push(current);
      current = 0;
    }
  }
  const head = arcs.shift() as number;
  const top = head < 80 ? Math.floor(head / 40) : 2;
  return [top, head - top * 40, ...arcs].join(".");
}

/** Decodes bytes one-to-one into code points 0-255. */
export function latin1(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) out += String.fromCharCode(byte);
  return out;
}

/** Decodes the ASN.1 string types that appear in certificate names. */
export function decodeString(element: Tlv): string {
  const { tag, value } = element;
  switch (tag) {
    case TAG.UTF8_STRING:
      return new TextDecoder("utf-8", { fatal: true }).decode(value);
    case TAG.PRINTABLE_STRING:
    case TAG.IA5_STRING:
    case TAG.VISIBLE_STRING:
    case TAG.TELETEX_STRING:
      return latin1(value);
    case TAG.BMP_STRING: {
      if (value.length % 2 !== 0) throw new DerError("odd-length BMPString");
      let out = "";
      for (let i = 0; i < value.length; i += 2) {
        out += String.fromCharCode(((value[i] as number) << 8) | (value[i + 1] as number));
      }
      return out;
    }
    case TAG.UNIVERSAL_STRING: {
      if (value.length % 4 !== 0) throw new DerError("bad UniversalString length");
      let out = "";
      for (let i = 0; i < value.length; i += 4) {
        const code =
          (value[i] as number) * 0x1000000 +
          (((value[i + 1] as number) << 16) |
            ((value[i + 2] as number) << 8) |
            (value[i + 3] as number));
        out += String.fromCodePoint(code);
      }
      return out;
    }
    default:
      throw new DerError(`unsupported string type 0x${tag.toString(16)}`);
  }
}

/** Decodes UTCTime or GeneralizedTime (the forms RFC 5280 allows). */
export function decodeTime(element: Tlv): Date {
  const text = latin1(element.value);
  let match: RegExpExecArray | null;
  let year: number;
  if (element.tag === TAG.UTC_TIME) {
    match = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(text);
    if (match === null) throw new DerError(`bad UTCTime "${text}"`);
    const yy = Number(match[1]);
    year = yy >= 50 ? 1900 + yy : 2000 + yy;
  } else if (element.tag === TAG.GENERALIZED_TIME) {
    match = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.\d+)?Z$/.exec(text);
    if (match === null) throw new DerError(`bad GeneralizedTime "${text}"`);
    year = Number(match[1]);
  } else {
    throw new DerError("expected UTCTime or GeneralizedTime");
  }
  const [, , mon, day, hour, min, sec] = match.map(Number) as number[];
  return new Date(
    Date.UTC(
      year,
      (mon as number) - 1,
      day as number,
      hour as number,
      min as number,
      sec as number,
    ),
  );
}

/** Lower-case hex encoding. */
export function toHex(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}
