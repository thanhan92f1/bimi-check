import { describe, expect, it } from "vitest";
import { checkDomain } from "../src/check.js";
import { formatReport } from "../src/format.js";
import { codes, fakeFetch, fakeResolver, fixtureText, makeChain } from "./helpers.js";

const NOW = new Date("2026-06-01T00:00:00Z");
const LOGO = "https://brand.example.com/logo.svg";
const VMC = "https://brand.example.com/vmc.pem";
const RECORD = `v=BIMI1; l=${LOGO}; a=${VMC}`;

async function healthy(extraZone: Record<string, string[]> = {}) {
  const resolve = fakeResolver({
    "default._bimi.example.com": [RECORD],
    "_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
    ...extraZone,
  });
  const fetch = fakeFetch({
    [LOGO]: { body: fixtureText("valid.svg"), type: "image/svg+xml" },
    [VMC]: {
      body: await makeChain({ markType: "Registered Mark" }),
      type: "application/pem-certificate-chain",
    },
  });
  return { resolve, fetch };
}

describe("checkDomain", () => {
  it("passes a complete, correct deployment", async () => {
    const { resolve, fetch } = await healthy();
    const report = await checkDomain("Example.com.", { resolveTxt: resolve, fetch, now: NOW });
    expect(report.ok).toBe(true);
    expect(report.domain).toBe("example.com");
    expect(report.bimi.name).toBe("default._bimi.example.com");
    expect(report.dmarc).toMatchObject({ policy: "reject", enforcing: true });
    expect(report.logo?.svg?.title).toBe("Example Brand");
    expect(report.evidence?.certificate?.certificateType).toBe("VMC");
    expect(report.summary.errors).toBe(0);
    expect(fetch.requested).toEqual([LOGO, VMC]);

    const text = formatReport(report);
    expect(text).toContain("BIMI record  default._bimi.example.com");
    expect(text).toContain("type VMC (Registered Mark)");
    expect(text).toContain("Result: PASS");
    expect(JSON.parse(JSON.stringify(report))).toMatchObject({ ok: true });
  });

  it("uses the organizational domain record for subdomains", async () => {
    const { resolve, fetch } = await healthy();
    const report = await checkDomain("news.example.com", { resolveTxt: resolve, fetch, now: NOW });
    expect(report.organizationalDomain).toBe("example.com");
    expect(report.bimi.recordDomain).toBe("example.com");
    expect(report.dmarc.fromOrganizationalDomain).toBe(true);
    expect(codes(report.findings)).toContain("bimi-org-fallback");
    expect(report.ok).toBe(true);
  });

  it("honours a custom selector", async () => {
    const resolve = fakeResolver({
      "brand2._bimi.example.com": ["v=BIMI1; l=;"],
      "_dmarc.example.com": ["v=DMARC1; p=quarantine"],
    });
    const fetch = fakeFetch({});
    const report = await checkDomain("example.com", {
      selector: "brand2",
      resolveTxt: resolve,
      fetch,
    });
    expect(report.bimi.record?.declination).toBe(true);
    expect(report.ok).toBe(true);
    expect(fetch.requested).toEqual([]);
  });

  it("fails when DMARC is not enforcing", async () => {
    const { fetch } = await healthy();
    const resolve = fakeResolver({
      "default._bimi.example.com": [RECORD],
      "_dmarc.example.com": ["v=DMARC1; p=quarantine; pct=25"],
    });
    const report = await checkDomain("example.com", { resolveTxt: resolve, fetch, now: NOW });
    expect(report.ok).toBe(false);
    expect(codes(report.findings, "error")).toEqual(["dmarc-pct"]);
    expect(formatReport(report)).toContain("(not enforcing)");
  });

  it("reports a missing record and missing DMARC", async () => {
    const report = await checkDomain("example.com", {
      resolveTxt: fakeResolver({}),
      fetch: fakeFetch({}),
    });
    expect(codes(report.findings, "error")).toEqual(["bimi-missing", "dmarc-missing"]);
    const text = formatReport(report);
    expect(text).toContain("not found");
    expect(text).toContain("Result: FAIL (2 errors, 0 warnings)");
  });

  it("reports HTTP failures", async () => {
    const resolve = fakeResolver({
      "default._bimi.example.com": [RECORD],
      "_dmarc.example.com": ["v=DMARC1; p=reject"],
    });
    const fetch = fakeFetch({
      [LOGO]: new TypeError("fetch failed"),
      [VMC]: { status: 500, body: "" },
    });
    const report = await checkDomain("example.com", { resolveTxt: resolve, fetch, now: NOW });
    expect(codes(report.findings, "error")).toEqual(["logo-fetch-failed", "evidence-http-status"]);
  });

  it("rejects redirects to http and oversized bodies", async () => {
    const resolve = fakeResolver({
      "default._bimi.example.com": [RECORD],
      "_dmarc.example.com": ["v=DMARC1; p=reject"],
    });
    const fetch = fakeFetch({
      [LOGO]: { body: "<svg/>", finalUrl: "http://brand.example.com/logo.svg" },
      [VMC]: { body: "x".repeat(600 * 1024) },
    });
    const report = await checkDomain("example.com", { resolveTxt: resolve, fetch, now: NOW });
    expect(codes(report.findings, "error")).toEqual([
      "logo-redirect-insecure",
      "evidence-too-large",
    ]);
  });

  it("validates the logo and warns about the content type", async () => {
    const resolve = fakeResolver({
      "default._bimi.example.com": [`v=BIMI1; l=${LOGO}`],
      "_dmarc.example.com": ["v=DMARC1; p=reject"],
    });
    const fetch = fakeFetch({ [LOGO]: { body: fixtureText("script.svg"), type: "text/plain" } });
    const report = await checkDomain("example.com", { resolveTxt: resolve, fetch });
    expect(codes(report.findings)).toEqual(["logo-content-type", "svg-script", "evidence-none"]);
    expect(report.evidence).toBeUndefined();
  });

  it("skips downloads on request and when the record URL is invalid", async () => {
    const { resolve, fetch } = await healthy();
    const report = await checkDomain("example.com", {
      resolveTxt: resolve,
      fetch,
      skipLogo: true,
      skipEvidence: true,
    });
    expect(fetch.requested).toEqual([]);
    expect(report.ok).toBe(true);

    const bad = fakeResolver({
      "default._bimi.example.com": [
        "v=BIMI1; l=http://example.com/l.svg; a=http://example.com/v.pem",
      ],
      "_dmarc.example.com": ["v=DMARC1; p=reject"],
    });
    const fetch2 = fakeFetch({});
    const report2 = await checkDomain("example.com", { resolveTxt: bad, fetch: fetch2 });
    expect(fetch2.requested).toEqual([]);
    expect(codes(report2.findings, "error")).toEqual(["bimi-location-url", "bimi-authority-url"]);
  });

  it("notes the evidence content type and checks the domain", async () => {
    const resolve = fakeResolver({
      "default._bimi.example.org": [`v=BIMI1; l=; a=${VMC}`],
      "_dmarc.example.org": ["v=DMARC1; p=reject"],
    });
    const fetch = fakeFetch({ [VMC]: { body: await makeChain({ markType: "Prior Use Mark" }) } });
    const report = await checkDomain("example.org", { resolveTxt: resolve, fetch, now: NOW });
    expect(codes(report.findings)).toEqual([
      "bimi-empty-location",
      "evidence-content-type",
      "evidence-san-mismatch",
      "evidence-root-included",
    ]);
    expect(report.evidence?.certificate?.certificateType).toBe("CMC");
  });

  it("rejects invalid input", async () => {
    await expect(checkDomain("not a domain")).rejects.toThrow(/not a valid domain/);
    await expect(checkDomain("example.com", { selector: "a.b" })).rejects.toThrow(/selector/);
  });
});
