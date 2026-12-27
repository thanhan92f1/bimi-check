import { describe, expect, it } from "vitest";
import { httpsUrlProblem, isBimiCandidate, parseBimiRecord } from "../src/record.js";
import { parseTagList } from "../src/tags.js";
import { codes } from "./helpers.js";

describe("parseTagList", () => {
  it("splits tags and trims whitespace", () => {
    const list = parseTagList(" v = BIMI1 ;\tl=https://example.com/a.svg; ");
    expect(list.tags).toEqual([
      ["v", "BIMI1"],
      ["l", "https://example.com/a.svg"],
    ]);
    expect(list.errors).toEqual([]);
    expect(list.warnings).toEqual([]);
  });

  it("reports tag-specs without = and bad names", () => {
    const list = parseTagList("v=BIMI1; bogus; 1x=2");
    expect(list.errors).toHaveLength(2);
  });

  it("warns about empty tag-specs in the middle", () => {
    expect(parseTagList("v=BIMI1;; l=").warnings).toHaveLength(1);
  });

  it("rejects non-ASCII values", () => {
    expect(parseTagList("v=BIMI1; l=https://example.com/lögo.svg").errors).toHaveLength(1);
  });
});

describe("isBimiCandidate", () => {
  it.each([
    ["v=BIMI1; l=https://example.com/l.svg", true],
    ["v=BIMI1", true],
    [" V = bimi1 ;", true],
    ["v=spf1 -all", false],
    ["v=BIMI10; l=", false],
  ])("%s -> %s", (txt, expected) => {
    expect(isBimiCandidate(txt)).toBe(expected);
  });
});

describe("httpsUrlProblem", () => {
  it("accepts https URLs", () => {
    expect(httpsUrlProblem("https://example.com/logo.svg")).toBeUndefined();
  });
  it("rejects http, relative URLs and credentials", () => {
    expect(httpsUrlProblem("http://example.com/logo.svg")).toMatch(/https/);
    expect(httpsUrlProblem("/logo.svg")).toMatch(/absolute/);
    expect(httpsUrlProblem("https://user:pw@example.com/logo.svg")).toMatch(/credentials/);
  });
});

describe("parseBimiRecord", () => {
  it("parses a complete record", () => {
    const { record, findings } = parseBimiRecord(
      "v=BIMI1; l=https://example.com/logo.svg; a=https://example.com/vmc.pem",
    );
    expect(findings).toEqual([]);
    expect(record).toMatchObject({
      location: "https://example.com/logo.svg",
      authority: "https://example.com/vmc.pem",
      declination: false,
    });
  });

  it("recognises a declination record", () => {
    const { record, findings } = parseBimiRecord("v=BIMI1; l=;");
    expect(record?.declination).toBe(true);
    expect(codes(findings)).toEqual(["bimi-declination"]);
  });

  it("treats l= empty with a= empty as declination too", () => {
    expect(parseBimiRecord("v=BIMI1; l=; a=").record?.declination).toBe(true);
  });

  it("warns when l= is empty but a= is set", () => {
    const { record, findings } = parseBimiRecord("v=BIMI1; l=; a=https://example.com/vmc.pem");
    expect(record?.declination).toBe(false);
    expect(codes(findings, "warning")).toEqual(["bimi-empty-location"]);
  });

  it("requires v=BIMI1 as the first tag", () => {
    expect(codes(parseBimiRecord("l=https://example.com/l.svg; v=BIMI1").findings)).toContain(
      "bimi-version",
    );
    expect(parseBimiRecord("v=bimi1; l=https://example.com/l.svg").record).toBeUndefined();
  });

  it("rejects syntax errors", () => {
    const result = parseBimiRecord("v=BIMI1; l https://example.com/l.svg");
    expect(result.record).toBeUndefined();
    expect(codes(result.findings)).toEqual(["bimi-syntax"]);
  });

  it("rejects duplicate tags", () => {
    const { findings } = parseBimiRecord(
      "v=BIMI1; l=https://example.com/a.svg; l=https://example.com/b.svg",
    );
    expect(codes(findings, "error")).toEqual(["bimi-duplicate-tag"]);
  });

  it("requires https for l= and a=", () => {
    const { findings } = parseBimiRecord(
      "v=BIMI1; l=http://example.com/a.svg; a=ftp://example.com/vmc.pem",
    );
    expect(codes(findings, "error")).toEqual(["bimi-location-url", "bimi-authority-url"]);
  });

  it("reports a record with neither l= nor a=", () => {
    expect(codes(parseBimiRecord("v=BIMI1").findings, "error")).toEqual(["bimi-no-location"]);
  });

  it("warns when only a= is present", () => {
    expect(codes(parseBimiRecord("v=BIMI1; a=https://example.com/v.pem").findings)).toEqual([
      "bimi-no-location",
    ]);
  });

  it("notes unknown tags, odd extensions and multiple locations", () => {
    const { findings } = parseBimiRecord(
      "v=BIMI1; l=https://example.com/a.png,https://example.com/b.svg; a=https://example.com/v.crt; x=1",
    );
    expect(codes(findings)).toEqual([
      "bimi-unknown-tag",
      "bimi-multiple-locations",
      "bimi-location-extension",
      "bimi-authority-extension",
    ]);
  });

  it("validates avp=", () => {
    expect(
      codes(parseBimiRecord("v=BIMI1; l=https://example.com/a.svg; avp=brand").findings),
    ).toEqual([]);
    expect(
      codes(parseBimiRecord("v=BIMI1; l=https://example.com/a.svg; avp=logo").findings),
    ).toEqual(["bimi-avp"]);
  });
});
