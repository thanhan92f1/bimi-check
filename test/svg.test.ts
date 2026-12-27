import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { SVG_MAX_BYTES, validateSvg } from "../src/svg.js";
import { codes, fixture, fixtureText } from "./helpers.js";

describe("validateSvg", () => {
  it("accepts a valid SVG Tiny PS logo", () => {
    const { info, findings } = validateSvg(fixture("valid.svg"));
    expect(findings).toEqual([]);
    expect(info.title).toBe("Example Brand");
    expect(info.viewBox).toEqual([0, 0, 100, 100]);
    expect(info.bytes).toBe(fixture("valid.svg").byteLength);
  });

  it("accepts a prefixed SVG namespace", () => {
    const { info, findings } = validateSvg(fixture("prefixed.svg"));
    expect(findings).toEqual([]);
    expect(info.viewBox).toEqual([0, 0, 64, 64]);
  });

  it("accepts a string and a byte-order mark", () => {
    expect(validateSvg("\ufeff" + fixtureText("valid.svg")).findings).toEqual([]);
  });

  it.each([
    ["wrong-version.svg", "svg-version"],
    ["wrong-profile.svg", "svg-base-profile"],
    ["no-title.svg", "svg-title-missing"],
    ["empty-title.svg", "svg-title-empty"],
    ["root-xy.svg", "svg-root-xy"],
    ["script.svg", "svg-script"],
    ["event-handler.svg", "svg-event-handler"],
    ["external-href.svg", "svg-external-reference"],
    ["image.svg", "svg-image"],
    ["animation.svg", "svg-animation"],
    ["foreign-object.svg", "svg-foreign-object"],
    ["not-square.svg", "svg-not-square"],
    ["no-viewbox.svg", "svg-viewbox-missing"],
    ["wrong-namespace.svg", "svg-namespace"],
    ["not-xml.svg", "svg-not-xml"],
    ["entity.svg", "svg-entity"],
  ])("%s is rejected with %s", (name, code) => {
    const errors = codes(validateSvg(fixture(name)).findings, "error");
    expect(errors).toContain(code);
  });

  it("reports each rule once with a count", () => {
    const errors = validateSvg(fixture("css-import.svg")).findings.filter(
      (f) => f.code === "svg-external-reference",
    );
    expect(errors).toHaveLength(1);
    expect(errors[0]?.message).toMatch(/3 occurrences/);
  });

  it("allows local url(#id) references", () => {
    const svg = fixtureText("valid.svg").replace(
      "</svg>",
      '<use href="#g"/><rect width="1" height="1" style="fill: url(#g)"/></svg>',
    );
    expect(validateSvg(svg).findings).toEqual([]);
  });

  it("warns about a DOCTYPE", () => {
    const svg = fixtureText("valid.svg").replace("<svg ", "<!DOCTYPE svg>\n<svg ");
    expect(codes(validateSvg(svg).findings)).toEqual(["svg-doctype"]);
  });

  it("notes a missing <desc>", () => {
    const svg = fixtureText("valid.svg").replace(/<desc>.*<\/desc>/, "");
    expect(codes(validateSvg(svg).findings)).toEqual(["svg-desc-missing"]);
  });

  it("rejects files over 32 KB", () => {
    const padding = `<!-- ${"x".repeat(SVG_MAX_BYTES)} -->`;
    const svg = fixtureText("valid.svg").replace("</svg>", `${padding}</svg>`);
    expect(codes(validateSvg(svg).findings, "error")).toEqual(["svg-too-large"]);
  });

  it("rejects gzip-compressed SVG", () => {
    const compressed = new Uint8Array(gzipSync(fixture("valid.svg")));
    expect(codes(validateSvg(compressed).findings)).toEqual(["svg-compressed"]);
  });

  it("rejects invalid UTF-8", () => {
    expect(codes(validateSvg(new Uint8Array([0x3c, 0xff, 0xfe, 0x3e])).findings)).toEqual([
      "svg-encoding",
    ]);
  });

  it("rejects a non-svg root", () => {
    const xml =
      '<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml"><title>x</title></html>';
    expect(codes(validateSvg(xml).findings)).toEqual(["svg-root"]);
  });

  it("rejects a malformed viewBox", () => {
    const svg = fixtureText("valid.svg").replace('viewBox="0 0 100 100"', 'viewBox="0 0 100"');
    expect(codes(validateSvg(svg).findings)).toEqual(["svg-viewbox-invalid"]);
  });

  it("accepts comma-separated viewBox values", () => {
    const svg = fixtureText("valid.svg").replace('viewBox="0 0 100 100"', 'viewBox="0,0,50,50"');
    expect(validateSvg(svg).info.viewBox).toEqual([0, 0, 50, 50]);
  });
});
