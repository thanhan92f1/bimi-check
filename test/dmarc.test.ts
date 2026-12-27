import { describe, expect, it } from "vitest";
import { checkDmarc, evaluateDmarc } from "../src/dmarc.js";
import { codes, fakeResolver } from "./helpers.js";

describe("evaluateDmarc", () => {
  it.each([
    ["v=DMARC1; p=reject", "reject"],
    ["v=DMARC1; p=quarantine; pct=100; rua=mailto:d@example.com", "quarantine"],
    ["v=DMARC1; p=reject; sp=quarantine", "reject"],
  ])("accepts %s", (raw, policy) => {
    const result = evaluateDmarc(raw, false);
    expect(result.enforcing).toBe(true);
    expect(result.policy).toBe(policy);
    expect(result.findings).toEqual([]);
  });

  it("rejects p=none", () => {
    const result = evaluateDmarc("v=DMARC1; p=none", false);
    expect(result.enforcing).toBe(false);
    expect(codes(result.findings)).toEqual(["dmarc-policy-none"]);
  });

  it("rejects pct below 100", () => {
    const result = evaluateDmarc("v=DMARC1; p=quarantine; pct=50", false);
    expect(result.pct).toBe(50);
    expect(codes(result.findings)).toEqual(["dmarc-pct"]);
  });

  it("rejects sp=none", () => {
    expect(codes(evaluateDmarc("v=DMARC1; p=reject; sp=none", false).findings)).toEqual([
      "dmarc-sp-none",
    ]);
  });

  it("rejects testing mode", () => {
    expect(codes(evaluateDmarc("v=DMARC1; p=reject; t=y", false).findings)).toEqual([
      "dmarc-testing",
    ]);
  });

  it("uses sp as the effective policy for subdomains", () => {
    const result = evaluateDmarc("v=DMARC1; p=reject; sp=quarantine", true);
    expect(result.effectivePolicy).toBe("quarantine");
    expect(evaluateDmarc("v=DMARC1; p=reject", true).effectivePolicy).toBe("reject");
  });

  it.each([
    ["v=DMARC1; p=maybe", "dmarc-policy-invalid"],
    ["v=DMARC1; p=reject; sp=always", "dmarc-sp-invalid"],
    ["v=DMARC1; p=reject; pct=150", "dmarc-pct-invalid"],
    ["v=DMARC1; p=reject; pct=abc", "dmarc-pct-invalid"],
    ["v=DMARC1; rua=mailto:d@example.com", "dmarc-policy-missing"],
    ["p=reject; v=DMARC1", "dmarc-version"],
    ["v=DMARC1; p reject", "dmarc-syntax"],
  ])("flags %s", (raw, code) => {
    const result = evaluateDmarc(raw, false);
    expect(result.enforcing).toBe(false);
    expect(codes(result.findings)).toEqual([code]);
  });
});

describe("checkDmarc", () => {
  it("reads the record at the domain itself", async () => {
    const resolve = fakeResolver({ "_dmarc.example.com": ["v=DMARC1; p=reject"] });
    const result = await checkDmarc(resolve, "example.com", "example.com");
    expect(result).toMatchObject({
      name: "_dmarc.example.com",
      fromOrganizationalDomain: false,
      enforcing: true,
    });
  });

  it("falls back to the organizational domain", async () => {
    const resolve = fakeResolver({ "_dmarc.example.com": ["v=DMARC1; p=reject; sp=none"] });
    const result = await checkDmarc(resolve, "mail.example.com", "example.com");
    expect(result.fromOrganizationalDomain).toBe(true);
    expect(result.effectivePolicy).toBe("none");
    expect(codes(result.findings)).toEqual(["dmarc-sp-none"]);
    expect(resolve.queries).toEqual(["_dmarc.mail.example.com", "_dmarc.example.com"]);
  });

  it("skips TXT records that are not DMARC", async () => {
    const resolve = fakeResolver({
      "_dmarc.mail.example.com": ["something else"],
      "_dmarc.example.com": ["v=DMARC1; p=quarantine"],
    });
    const result = await checkDmarc(resolve, "mail.example.com", "example.com");
    expect(result.name).toBe("_dmarc.example.com");
  });

  it("reports missing and duplicate records", async () => {
    expect(codes((await checkDmarc(fakeResolver({}), "example.com", "example.com")).findings)).toEqual([
      "dmarc-missing",
    ]);
    const dup = fakeResolver({ "_dmarc.example.com": ["v=DMARC1; p=reject", "v=DMARC1; p=none"] });
    expect(codes((await checkDmarc(dup, "example.com", "example.com")).findings)).toEqual([
      "dmarc-multiple-records",
    ]);
  });

  it("reports DNS errors", async () => {
    const err = Object.assign(new Error("refused"), { code: "EREFUSED" });
    const resolve = fakeResolver({ "_dmarc.example.com": err });
    expect(codes((await checkDmarc(resolve, "example.com", "example.com")).findings)).toEqual([
      "dmarc-dns-error",
    ]);
  });
});
