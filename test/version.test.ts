import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";
import { VERSION } from "../src/version.js";
import * as api from "../src/index.js";

it("matches package.json", () => {
  const pkg = JSON.parse(
    readFileSync(fileURLToPath(new URL("../package.json", import.meta.url)), "utf8"),
  );
  expect(VERSION).toBe(pkg.version);
});

it("matches the CHANGELOG", () => {
  const changelog = readFileSync(
    fileURLToPath(new URL("../CHANGELOG.md", import.meta.url)),
    "utf8",
  );
  expect(changelog).toContain(`## [${VERSION}]`);
});

it("exposes the public API", () => {
  expect(typeof api.checkDomain).toBe("function");
  expect(typeof api.validateSvg).toBe("function");
  expect(typeof api.checkEvidence).toBe("function");
  expect(api.OID.bimiEku).toBe("1.3.6.1.5.5.7.3.31");
});
