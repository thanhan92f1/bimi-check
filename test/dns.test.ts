import { describe, expect, it } from "vitest";
import { discoverRecord } from "../src/discover.js";
import { lookupTxt, normalizeDomain, normalizeSelector, organizationalDomain } from "../src/dns.js";
import { codes, fakeResolver } from "./helpers.js";

describe("normalizeDomain", () => {
  it("lower-cases and strips the trailing dot", () => {
    expect(normalizeDomain(" Mail.Example.COM. ")).toBe("mail.example.com");
  });
  it("converts IDNs to A-labels", () => {
    expect(normalizeDomain("bücher.example")).toBe("xn--bcher-kva.example");
  });
  it.each(["", "localhost", "-bad.example.com", "a..example.com", "exa mple.com"])(
    "rejects %j",
    (input) => {
      expect(() => normalizeDomain(input)).toThrow(/not a valid domain/);
    },
  );
});

describe("normalizeSelector", () => {
  it("accepts a label", () => {
    expect(normalizeSelector("Brand2")).toBe("brand2");
  });
  it("rejects dotted or empty selectors", () => {
    expect(() => normalizeSelector("a.b")).toThrow();
    expect(() => normalizeSelector("")).toThrow();
  });
});

describe("organizationalDomain", () => {
  it("uses the public suffix list", () => {
    expect(organizationalDomain("mail.example.com")).toBe("example.com");
    expect(organizationalDomain("a.b.example.co.uk")).toBe("example.co.uk");
    expect(organizationalDomain("example.com")).toBe("example.com");
  });
});

describe("lookupTxt", () => {
  it("joins character-strings", async () => {
    const resolve = fakeResolver({
      "x.example.com": [["v=BIMI1; ", "l=https://example.com/a.svg"]],
    });
    expect(await lookupTxt(resolve, "x.example.com")).toEqual({
      status: "ok",
      records: ["v=BIMI1; l=https://example.com/a.svg"],
    });
  });

  it("maps NXDOMAIN and NODATA to none", async () => {
    const nodata = Object.assign(new Error("nodata"), { code: "ENODATA" });
    const resolve = fakeResolver({ "nodata.example.com": nodata, "empty.example.com": [] });
    expect(await lookupTxt(resolve, "missing.example.com")).toEqual({ status: "none" });
    expect(await lookupTxt(resolve, "nodata.example.com")).toEqual({ status: "none" });
    expect(await lookupTxt(resolve, "empty.example.com")).toEqual({ status: "none" });
  });

  it("reports other failures as errors", async () => {
    const servfail = Object.assign(new Error("server failure"), { code: "ESERVFAIL" });
    const resolve = fakeResolver({ "x.example.com": servfail });
    expect(await lookupTxt(resolve, "x.example.com")).toEqual({
      status: "error",
      message: "ESERVFAIL: server failure",
    });
  });
});

describe("discoverRecord", () => {
  const record = "v=BIMI1; l=https://example.com/logo.svg";

  it("finds the record at the author domain", async () => {
    const resolve = fakeResolver({ "default._bimi.mail.example.com": [record] });
    const found = await discoverRecord(resolve, "mail.example.com", "example.com", "default");
    expect(found).toMatchObject({
      name: "default._bimi.mail.example.com",
      domain: "mail.example.com",
      raw: record,
      queried: ["default._bimi.mail.example.com"],
    });
    expect(found.findings).toEqual([]);
  });

  it("falls back to the organizational domain", async () => {
    const resolve = fakeResolver({ "brand._bimi.example.com": ["v=spf1 -all", record] });
    const found = await discoverRecord(resolve, "mail.example.com", "example.com", "brand");
    expect(found.queried).toEqual(["brand._bimi.mail.example.com", "brand._bimi.example.com"]);
    expect(found.domain).toBe("example.com");
    expect(codes(found.findings)).toEqual(["bimi-org-fallback"]);
  });

  it("ignores TXT records that are not BIMI", async () => {
    const resolve = fakeResolver({ "default._bimi.example.com": ["hello"] });
    const found = await discoverRecord(resolve, "example.com", "example.com", "default");
    expect(codes(found.findings)).toEqual(["bimi-other-txt", "bimi-missing"]);
    expect(found.raw).toBeUndefined();
  });

  it("rejects multiple records", async () => {
    const resolve = fakeResolver({ "default._bimi.example.com": [record, record] });
    const found = await discoverRecord(resolve, "example.com", "example.com", "default");
    expect(codes(found.findings)).toEqual(["bimi-multiple-records"]);
    expect(found.raw).toBeUndefined();
  });

  it("reports a missing record", async () => {
    const found = await discoverRecord(fakeResolver({}), "a.example.com", "example.com", "default");
    expect(codes(found.findings)).toEqual(["bimi-missing"]);
  });

  it("stops on DNS errors", async () => {
    const timeout = Object.assign(new Error("timeout"), { code: "ETIMEOUT" });
    const resolve = fakeResolver({ "default._bimi.a.example.com": timeout });
    const found = await discoverRecord(resolve, "a.example.com", "example.com", "default");
    expect(codes(found.findings)).toEqual(["bimi-dns-error"]);
    expect(resolve.queries).toEqual(["default._bimi.a.example.com"]);
  });
});
