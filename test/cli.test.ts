import { describe, expect, it } from "vitest";
import { EXIT, run, type CliIo } from "../src/cli.js";
import { VERSION } from "../src/version.js";
import { fakeFetch, fakeResolver, fixture, makeChain } from "./helpers.js";

function memoryIo(files: Record<string, Uint8Array | string> = {}) {
  const out: string[] = [];
  const err: string[] = [];
  const io: CliIo = {
    out: (text) => out.push(text),
    err: (text) => err.push(text),
    readFile: async (path) => {
      const file = files[path];
      if (file === undefined) throw new Error(`ENOENT: no such file, open '${path}'`);
      return typeof file === "string" ? new TextEncoder().encode(file) : file;
    },
  };
  return { io, stdout: () => out.join(""), stderr: () => err.join("") };
}

const NOW = new Date("2026-06-01T00:00:00Z");

describe("run", () => {
  it("prints help and version", async () => {
    const help = memoryIo();
    expect(await run(["--help"], help.io)).toBe(EXIT.OK);
    expect(help.stdout()).toContain("Usage: bimi-check");
    const version = memoryIo();
    expect(await run(["-V"], version.io)).toBe(EXIT.OK);
    expect(version.stdout()).toBe(`bimi-check ${VERSION}\n`);
  });

  it("rejects bad usage with exit code 2", async () => {
    for (const argv of [
      [],
      ["a.example", "b.example"],
      ["--bogus"],
      ["--timeout", "0", "example.com"],
    ]) {
      const m = memoryIo();
      expect(await run(argv, m.io)).toBe(EXIT.USAGE);
      expect(m.stderr()).toMatch(/^bimi-check: /);
    }
    const m = memoryIo();
    expect(await run(["--svg", "x.svg", "example.com"], m.io)).toBe(EXIT.USAGE);
    expect(await run(["--record", "v=BIMI1", "example.com"], m.io)).toBe(EXIT.USAGE);
  });

  it("reports invalid domains and unreadable files as runtime errors", async () => {
    const m = memoryIo();
    expect(await run(["not_a domain"], m.io)).toBe(EXIT.USAGE);
    expect(await run(["--svg", "missing.svg"], m.io)).toBe(EXIT.USAGE);
    expect(m.stderr()).toContain("ENOENT");
  });

  it("validates a record string", async () => {
    const ok = memoryIo();
    expect(await run(["--record", "v=BIMI1; l=https://example.com/l.svg"], ok.io)).toBe(EXIT.OK);
    expect(ok.stdout()).toContain("No findings.");
    const bad = memoryIo();
    expect(await run(["--record", "v=BIMI1; l=http://example.com/l.svg", "--json"], bad.io)).toBe(
      EXIT.FAILED,
    );
    const parsed = JSON.parse(bad.stdout());
    expect(parsed.ok).toBe(false);
    expect(parsed.findings[0].code).toBe("bimi-location-url");
  });

  it("validates a local SVG", async () => {
    const files = { "good.svg": fixture("valid.svg"), "bad.svg": fixture("animation.svg") };
    const good = memoryIo(files);
    expect(await run(["--svg", "good.svg"], good.io)).toBe(EXIT.OK);
    const bad = memoryIo(files);
    expect(await run(["--svg", "bad.svg"], bad.io)).toBe(EXIT.FAILED);
    expect(bad.stdout()).toContain("svg-animation");
  });

  it("treats warnings as failures with --strict", async () => {
    const record = "v=BIMI1; a=https://example.com/v.pem";
    expect(await run(["--record", record], memoryIo().io)).toBe(EXIT.OK);
    expect(await run(["--record", record, "--strict"], memoryIo().io)).toBe(EXIT.FAILED);
  });

  it("checks a local evidence file", async () => {
    const files = { "vmc.pem": await makeChain({ markType: "Registered Mark" }) };
    const ok = memoryIo(files);
    expect(await run(["--pem", "vmc.pem", "example.com", "--json"], ok.io, { now: NOW })).toBe(
      EXIT.OK,
    );
    expect(JSON.parse(ok.stdout()).certificate.certificateType).toBe("VMC");
    const mismatch = memoryIo(files);
    expect(await run(["--pem", "vmc.pem", "example.net"], mismatch.io, { now: NOW })).toBe(
      EXIT.FAILED,
    );
    expect(mismatch.stdout()).toContain("evidence-san-mismatch");
  });

  it("checks a domain end to end", async () => {
    const resolveTxt = fakeResolver({
      "brand._bimi.example.com": ["v=BIMI1; l=https://example.com/logo.svg"],
      "_dmarc.example.com": ["v=DMARC1; p=none"],
    });
    const fetch = fakeFetch({});
    const text = memoryIo();
    const code = await run(
      ["-s", "brand", "--no-logo", "--timeout", "5000", "example.com"],
      text.io,
      {
        resolveTxt,
        fetch,
      },
    );
    expect(code).toBe(EXIT.FAILED);
    expect(text.stdout()).toContain("dmarc-policy-none");
    expect(fetch.requested).toEqual([]);

    const json = memoryIo();
    await run(
      ["--json", "--selector", "brand", "--no-logo", "--no-evidence", "example.com"],
      json.io,
      {
        resolveTxt,
        fetch,
      },
    );
    const report = JSON.parse(json.stdout());
    expect(report.selector).toBe("brand");
    expect(report.summary.errors).toBe(1);
  });
});
