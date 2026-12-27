import { describe, expect, it } from "vitest";
import { checkEvidence, classifyMarkType } from "../src/evidence.js";
import { OID, formatName, parseCertificate, splitPem } from "../src/x509.js";
import { BIMI_EKU, codes, makeChain } from "./helpers.js";

const NOW = new Date("2026-06-01T00:00:00Z");

describe("parseCertificate", () => {
  it("extracts the fields BIMI cares about", async () => {
    const pem = await makeChain({
      dnsNames: ["example.com", "Mail.Example.com"],
      markType: "Registered Mark",
    });
    const ders = splitPem(pem);
    expect(ders).toHaveLength(2);
    const leaf = parseCertificate(ders[0] as Uint8Array);
    expect(leaf.serialNumber).toBe("0a1b");
    expect(leaf.dnsNames).toEqual(["example.com", "mail.example.com"]);
    expect(leaf.extKeyUsage).toEqual([BIMI_EKU]);
    expect(leaf.extensions.map((e) => e.oid)).toContain(OID.logotype);
    expect(leaf.notBefore.toISOString()).toBe("2026-01-01T00:00:00.000Z");
    expect(leaf.notAfter.toISOString()).toBe("2027-01-01T00:00:00.000Z");
    expect(formatName(leaf.subject)).toBe(
      "CN=Example Brand, O=Example Inc, markType=Registered Mark",
    );
    expect(formatName(leaf.issuer)).toBe("CN=Test Mark Issuing CA");
  });

  it("rejects garbage", () => {
    expect(() => parseCertificate(new Uint8Array([0x30, 0x03, 0x02, 0x01, 0x01]))).toThrow();
  });
});

describe("splitPem", () => {
  it("returns nothing for text without certificates", () => {
    expect(splitPem("hello")).toEqual([]);
  });
  it("rejects invalid base64", () => {
    expect(() => splitPem("-----BEGIN CERTIFICATE-----\n@@@@\n-----END CERTIFICATE-----")).toThrow(
      /base64/,
    );
  });
});

describe("classifyMarkType", () => {
  it.each([
    ["Registered Mark", "VMC"],
    ["Government Mark", "VMC"],
    ["Prior Use Mark", "CMC"],
    ["modified registered mark", "CMC"],
    ["Something Else", "unknown"],
    [undefined, "unknown"],
  ])("%s -> %s", (markType, expected) => {
    expect(classifyMarkType(markType)).toBe(expected);
  });
});

describe("checkEvidence", () => {
  it("accepts a well-formed VMC chain", async () => {
    const pem = await makeChain({ markType: "Registered Mark" });
    const { info, findings } = checkEvidence(pem, ["example.com"], NOW);
    expect(codes(findings)).toEqual(["evidence-root-included"]);
    expect(info).toMatchObject({
      certificates: 2,
      certificateType: "VMC",
      markType: "Registered Mark",
      dnsNames: ["example.com"],
      chainLinksVerified: true,
    });
  });

  it("detects a CMC", async () => {
    const pem = await makeChain({ markType: "Prior Use Mark" });
    expect(checkEvidence(pem, ["example.com"], NOW).info.certificateType).toBe("CMC");
  });

  it("reports an unknown mark type", async () => {
    const pem = await makeChain();
    const result = checkEvidence(pem, ["example.com"], NOW);
    expect(result.info.certificateType).toBe("unknown");
    expect(codes(result.findings)).toEqual([
      "evidence-mark-type-unknown",
      "evidence-root-included",
    ]);
  });

  it("checks the validity period", async () => {
    const pem = await makeChain({ markType: "Registered Mark" });
    expect(
      codes(
        checkEvidence(pem, ["example.com"], new Date("2027-02-01T00:00:00Z")).findings,
        "error",
      ),
    ).toEqual(["evidence-expired"]);
    expect(
      codes(
        checkEvidence(pem, ["example.com"], new Date("2025-12-01T00:00:00Z")).findings,
        "error",
      ),
    ).toEqual(["evidence-not-yet-valid"]);
    expect(
      codes(
        checkEvidence(pem, ["example.com"], new Date("2026-12-20T00:00:00Z")).findings,
        "warning",
      ),
    ).toEqual(["evidence-expires-soon"]);
  });

  it("requires the BIMI extended key usage", async () => {
    const wrong = await makeChain({ markType: "Registered Mark", eku: ["1.3.6.1.5.5.7.3.1"] });
    expect(codes(checkEvidence(wrong, ["example.com"], NOW).findings, "error")).toEqual([
      "evidence-eku",
    ]);
    const none = await makeChain({ markType: "Registered Mark", eku: null });
    expect(codes(checkEvidence(none, ["example.com"], NOW).findings, "error")).toEqual([
      "evidence-eku-missing",
    ]);
  });

  it("requires the logotype extension", async () => {
    const pem = await makeChain({ markType: "Registered Mark", logotype: false });
    expect(codes(checkEvidence(pem, ["example.com"], NOW).findings, "error")).toEqual([
      "evidence-logotype-missing",
    ]);
  });

  it("matches the domain against subjectAltName", async () => {
    const pem = await makeChain({ markType: "Registered Mark", dnsNames: ["example.net"] });
    expect(codes(checkEvidence(pem, ["example.com"], NOW).findings, "error")).toEqual([
      "evidence-san-mismatch",
    ]);
    expect(
      codes(checkEvidence(pem, ["mail.example.com", "example.net"], NOW).findings, "error"),
    ).toEqual([]);
    const noSan = await makeChain({ markType: "Registered Mark", dnsNames: [] });
    expect(codes(checkEvidence(noSan, ["example.com"], NOW).findings, "error")).toEqual([
      "evidence-san-missing",
    ]);
  });

  it("flags a chain in the wrong order", async () => {
    const pem = await makeChain({ markType: "Registered Mark", reversed: true });
    const result = checkEvidence(pem, ["example.com"], NOW);
    // The CA is now first, so the "mark certificate" checks run against the CA.
    expect(codes(result.findings, "error")).toContain("evidence-eku-missing");
    expect(codes(result.findings, "warning")).toContain("evidence-chain-order");
    expect(result.info.chainLinksVerified).toBe(false);
  });

  it("accepts a lone mark certificate", async () => {
    const pem = await makeChain({ markType: "Government Mark", leafOnly: true });
    const result = checkEvidence(pem, ["example.com"], NOW);
    expect(result.findings).toEqual([]);
    expect(result.info.chainLinksVerified).toBeUndefined();
  });

  it("notes an included self-signed root", async () => {
    const pem = await makeChain({ markType: "Registered Mark" });
    // The test CA is self-signed, so the second certificate is a root.
    const result = checkEvidence(pem, ["example.com"], NOW);
    expect(result.findings).toEqual([
      expect.objectContaining({ severity: "info", code: "evidence-root-included" }),
    ]);
    expect(result.info.chainLinksVerified).toBe(true);
  });

  it("reports empty and broken documents", () => {
    expect(codes(checkEvidence("nothing here", ["example.com"], NOW).findings)).toEqual([
      "evidence-no-certificates",
    ]);
    const broken = "-----BEGIN CERTIFICATE-----\nMAMCAQE=\n-----END CERTIFICATE-----\n";
    expect(codes(checkEvidence(broken, ["example.com"], NOW).findings)).toEqual(["evidence-parse"]);
    const badBase64 = "-----BEGIN CERTIFICATE-----\n#\n-----END CERTIFICATE-----\n";
    expect(codes(checkEvidence(badBase64, ["example.com"], NOW).findings)).toEqual([
      "evidence-pem",
    ]);
  });
});
