import { describe, expect, it } from "vitest";
import {
  DerError,
  children,
  decodeOid,
  decodeString,
  decodeTime,
  readSingle,
  readTlv,
  toHex,
} from "../src/der.js";

const bytes = (...values: number[]): Uint8Array => new Uint8Array(values);

describe("readTlv", () => {
  it("reads short and long lengths", () => {
    expect(readTlv(bytes(0x04, 0x02, 0xaa, 0xbb)).value).toEqual(bytes(0xaa, 0xbb));
    const long = new Uint8Array(3 + 200);
    long.set([0x04, 0x81, 200]);
    expect(readTlv(long).value.length).toBe(200);
  });

  it("rejects malformed input", () => {
    expect(() => readTlv(bytes(0x30))).toThrow(DerError);
    expect(() => readTlv(bytes(0x30, 0x80))).toThrow(/indefinite/);
    expect(() => readTlv(bytes(0x30, 0x85, 1, 1, 1, 1, 1))).toThrow(/too large/);
    expect(() => readTlv(bytes(0x30, 0x82, 0x01))).toThrow(/truncated/);
    expect(() => readTlv(bytes(0x30, 0x05, 0x00))).toThrow(/overruns/);
    expect(() => readTlv(bytes(0x1f, 0x01, 0x00))).toThrow(/high tag/);
    expect(() => readSingle(bytes(0x05, 0x00, 0x05, 0x00))).toThrow(/trailing/);
  });

  it("walks constructed elements", () => {
    const seq = readTlv(bytes(0x30, 0x06, 0x02, 0x01, 0x05, 0x05, 0x00, 0x01));
    expect(() => children(seq)).toThrow(DerError);
    const ok = readTlv(bytes(0x30, 0x05, 0x02, 0x01, 0x05, 0x05, 0x00));
    expect(children(ok).map((c) => c.tag)).toEqual([0x02, 0x05]);
    expect(() => children(readTlv(bytes(0x04, 0x00)))).toThrow(/constructed/);
  });
});

describe("decodeOid", () => {
  it.each([
    [[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x1f], "1.3.6.1.5.5.7.3.31"],
    [[0x55, 0x1d, 0x11], "2.5.29.17"],
    [[0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0x9e, 0x5f, 0x01, 0x0d], "1.3.6.1.4.1.53087.1.13"],
    [[0x88, 0x37, 0x03], "2.999.3"],
  ])("%j -> %s", (input, expected) => {
    expect(decodeOid(new Uint8Array(input))).toBe(expected);
  });

  it("rejects empty and truncated OIDs", () => {
    expect(() => decodeOid(bytes())).toThrow(DerError);
    expect(() => decodeOid(bytes(0x2b, 0x86))).toThrow(DerError);
  });
});

describe("decodeString", () => {
  const tlv = (tag: number, ...content: number[]) =>
    readTlv(bytes(tag, content.length, ...content));
  it("decodes the common string types", () => {
    expect(decodeString(tlv(0x0c, 0xc3, 0xa9))).toBe("é");
    expect(decodeString(tlv(0x13, 0x41, 0x42))).toBe("AB");
    expect(decodeString(tlv(0x1e, 0x00, 0x41, 0x00, 0xe9))).toBe("Aé");
    expect(decodeString(tlv(0x1c, 0x00, 0x01, 0xf6, 0x00))).toBe("\u{1f600}");
  });
  it("rejects other types", () => {
    expect(() => decodeString(tlv(0x02, 0x01))).toThrow(/unsupported/);
    expect(() => decodeString(tlv(0x1e, 0x00))).toThrow(/BMPString/);
  });
});

describe("decodeTime", () => {
  const time = (tag: number, text: string) =>
    readTlv(bytes(tag, text.length, ...[...text].map((c) => c.charCodeAt(0))));
  it("decodes UTCTime around the 2050 pivot", () => {
    expect(decodeTime(time(0x17, "260102030405Z")).toISOString()).toBe("2026-01-02T03:04:05.000Z");
    expect(decodeTime(time(0x17, "991231235959Z")).getUTCFullYear()).toBe(1999);
  });
  it("decodes GeneralizedTime", () => {
    expect(decodeTime(time(0x18, "20500101000000Z")).toISOString()).toBe(
      "2050-01-01T00:00:00.000Z",
    );
  });
  it("rejects malformed times", () => {
    expect(() => decodeTime(time(0x17, "2601020304Z"))).toThrow(DerError);
    expect(() => decodeTime(time(0x18, "2050"))).toThrow(DerError);
    expect(() => decodeTime(time(0x13, "x"))).toThrow(DerError);
  });
});

it("toHex pads bytes", () => {
  expect(toHex(bytes(0x00, 0x0f, 0xff))).toBe("000fff");
});
