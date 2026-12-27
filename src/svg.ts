import { XMLParser, XMLValidator } from "fast-xml-parser";
import { addFinding, type Finding } from "./types.js";

/** Maximum logo size allowed by the BIMI SVG Tiny PS profile. */
export const SVG_MAX_BYTES = 32 * 1024;

const SVG_NS = "http://www.w3.org/2000/svg";
const ANIMATION_ELEMENTS = new Set([
  "animate",
  "animatecolor",
  "animatemotion",
  "animatetransform",
  "set",
  "discard",
]);
const MEDIA_ELEMENTS = new Set(["video", "audio", "iframe", "embed", "object", "canvas"]);
const MAX_DEPTH = 256;

export interface SvgInfo {
  bytes: number;
  title?: string;
  viewBox?: [number, number, number, number];
}

export interface SvgResult {
  info: SvgInfo;
  findings: Finding[];
}

type XmlNode = Record<string, unknown>;

function nodeName(node: XmlNode): string | undefined {
  return Object.keys(node).find((key) => key !== ":@");
}

function localName(name: string): string {
  const colon = name.indexOf(":");
  return colon >= 0 ? name.slice(colon + 1) : name;
}

function prefixOf(name: string): string | undefined {
  const colon = name.indexOf(":");
  return colon >= 0 ? name.slice(0, colon) : undefined;
}

function childNodes(node: XmlNode, name: string): XmlNode[] {
  const value = node[name];
  return Array.isArray(value) ? (value as XmlNode[]) : [];
}

function attributes(node: XmlNode): Record<string, string> {
  const raw = node[":@"];
  const out: Record<string, string> = {};
  if (raw !== null && typeof raw === "object") {
    for (const [key, value] of Object.entries(raw as Record<string, unknown>)) {
      out[key] = typeof value === "string" ? value : String(value);
    }
  }
  return out;
}

function textContent(node: XmlNode, name: string): string {
  let text = "";
  for (const child of childNodes(node, name)) {
    const childName = nodeName(child);
    if (childName === "#text") {
      text += String(child["#text"]);
    } else if (childName !== undefined) {
      text += textContent(child, childName);
    }
  }
  return text;
}

/** Returns url(...) targets in a CSS-ish string that do not point inside the document. */
function externalUrls(value: string): string[] {
  const found: string[] = [];
  const pattern = /url\(\s*(['"]?)([^'")]*)\1\s*\)/gi;
  for (const match of value.matchAll(pattern)) {
    const target = (match[2] ?? "").trim();
    if (!target.startsWith("#")) found.push(target);
  }
  return found;
}

function parseViewBox(value: string): [number, number, number, number] | undefined {
  const parts = value.trim().split(/[\s,]+/);
  if (parts.length !== 4) return undefined;
  const numbers = parts.map(Number);
  if (!numbers.every(Number.isFinite)) return undefined;
  return numbers as [number, number, number, number];
}

class Counter {
  private readonly counts = new Map<string, { n: number; example: string }>();
  add(code: string, example: string): void {
    const entry = this.counts.get(code);
    if (entry === undefined) this.counts.set(code, { n: 1, example });
    else entry.n += 1;
  }
  entries(): Array<[string, number, string]> {
    return [...this.counts].map(([code, { n, example }]) => [code, n, example]);
  }
}

const VIOLATION_TEXT: Record<string, string> = {
  "svg-script": "scripts are not allowed",
  "svg-event-handler": "event handler attributes are not allowed",
  "svg-animation": "animation elements are not allowed",
  "svg-foreign-object": "<foreignObject> is not allowed",
  "svg-image": "<image> (embedded or linked raster/vector images) is not allowed",
  "svg-media": "multimedia and embedding elements are not allowed",
  "svg-external-reference": "references outside the document are not allowed",
};

/**
 * Validates an SVG document against the BIMI SVG Tiny Portable/Secure profile
 * rules that can be checked statically.
 */
export function validateSvg(input: Uint8Array | string): SvgResult {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  const findings: Finding[] = [];
  const info: SvgInfo = { bytes: bytes.byteLength };
  const fail = (code: string, message: string): void =>
    addFinding(findings, "logo", "error", code, message);

  if (bytes.byteLength > SVG_MAX_BYTES) {
    fail(
      "svg-too-large",
      `the SVG is ${bytes.byteLength} bytes; SVG Tiny PS logos must be at most ${SVG_MAX_BYTES} bytes`,
    );
  }
  if (bytes[0] === 0x1f && bytes[1] === 0x8b) {
    fail("svg-compressed", "the logo is gzip-compressed (svgz); serve plain SVG");
    return { info, findings };
  }

  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    fail("svg-encoding", "the SVG is not valid UTF-8");
    return { info, findings };
  }
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);

  if (/<!ENTITY/i.test(text)) {
    fail("svg-entity", "entity declarations are not allowed");
  }
  if (/<!DOCTYPE/i.test(text)) {
    addFinding(findings, "logo", "warning", "svg-doctype", "the SVG has a DOCTYPE; remove it");
  }

  const valid = XMLValidator.validate(text, { allowBooleanAttributes: false });
  if (valid !== true) {
    fail(
      "svg-not-xml",
      `the logo is not well-formed XML: ${valid.err.msg} (line ${valid.err.line})`,
    );
    return { info, findings };
  }

  const parser = new XMLParser({
    preserveOrder: true,
    ignoreAttributes: false,
    attributeNamePrefix: "",
    ignoreDeclaration: true,
    ignorePiTags: true,
    parseTagValue: false,
    parseAttributeValue: false,
    processEntities: false,
    htmlEntities: false,
    trimValues: false,
  });
  const document = parser.parse(text) as XmlNode[];
  const root = document.find((node) => {
    const name = nodeName(node);
    return name !== undefined && name !== "#text" && name !== "#comment";
  });
  const rootName = root === undefined ? undefined : nodeName(root);
  if (root === undefined || rootName === undefined || localName(rootName) !== "svg") {
    fail("svg-root", "the root element must be <svg>");
    return { info, findings };
  }

  const rootAttrs = attributes(root);
  const prefix = prefixOf(rootName);
  const ns = prefix === undefined ? rootAttrs["xmlns"] : rootAttrs[`xmlns:${prefix}`];
  if (ns !== SVG_NS) {
    fail("svg-namespace", `the root element must be in the SVG namespace (${SVG_NS})`);
  }
  if (rootAttrs["version"] !== "1.2") {
    fail(
      "svg-version",
      `the root element must have version="1.2" (found ${JSON.stringify(rootAttrs["version"] ?? null)})`,
    );
  }
  if (rootAttrs["baseProfile"] !== "tiny-ps") {
    fail(
      "svg-base-profile",
      `the root element must have baseProfile="tiny-ps" (found ${JSON.stringify(rootAttrs["baseProfile"] ?? null)})`,
    );
  }
  if ("x" in rootAttrs || "y" in rootAttrs) {
    fail("svg-root-xy", "the root element must not have x= or y= attributes");
  }

  const viewBoxText = rootAttrs["viewBox"];
  if (viewBoxText === undefined) {
    fail(
      "svg-viewbox-missing",
      "the root element needs a viewBox (to prove a square aspect ratio)",
    );
  } else {
    const viewBox = parseViewBox(viewBoxText);
    if (viewBox === undefined || viewBox[2] <= 0 || viewBox[3] <= 0) {
      fail(
        "svg-viewbox-invalid",
        `viewBox="${viewBoxText}" is not four numbers with positive size`,
      );
    } else {
      info.viewBox = viewBox;
      const [, , width, height] = viewBox;
      if (Math.abs(width - height) > 1e-9 * Math.max(width, height)) {
        fail("svg-not-square", `the viewBox is ${width}x${height}; the logo must be square`);
      }
    }
  }

  const rootChildren = childNodes(root, rootName);
  const title = rootChildren.find((child) => {
    const name = nodeName(child);
    return name !== undefined && localName(name) === "title";
  });
  if (title === undefined) {
    fail("svg-title-missing", "the root element must contain a <title>");
  } else {
    const titleText = textContent(title, nodeName(title) as string).trim();
    if (titleText === "") {
      fail("svg-title-empty", "<title> must not be empty");
    } else {
      info.title = titleText;
    }
  }
  const hasDesc = rootChildren.some((child) => {
    const name = nodeName(child);
    return name !== undefined && localName(name) === "desc";
  });
  if (!hasDesc) {
    addFinding(
      findings,
      "logo",
      "info",
      "svg-desc-missing",
      "no <desc> element; a short description helps accessibility",
    );
  }

  const violations = new Counter();
  const visit = (node: XmlNode, name: string, depth: number): void => {
    if (depth > MAX_DEPTH) {
      violations.add("svg-too-deep", name);
      return;
    }
    const local = localName(name).toLowerCase();
    if (local === "script") violations.add("svg-script", "<script>");
    if (ANIMATION_ELEMENTS.has(local)) violations.add("svg-animation", `<${localName(name)}>`);
    if (local === "foreignobject") violations.add("svg-foreign-object", "<foreignObject>");
    if (local === "image") violations.add("svg-image", "<image>");
    if (MEDIA_ELEMENTS.has(local)) violations.add("svg-media", `<${local}>`);

    for (const [attr, value] of Object.entries(attributes(node))) {
      const attrLocal = localName(attr).toLowerCase();
      if (attrLocal.startsWith("on")) violations.add("svg-event-handler", `${attr}=`);
      if (attrLocal === "href" && !value.trim().startsWith("#")) {
        violations.add("svg-external-reference", `${attr}="${value}"`);
      }
      for (const target of externalUrls(value)) {
        violations.add("svg-external-reference", `url(${target})`);
      }
    }
    if (local === "style") {
      const css = textContent(node, name);
      if (/@import/i.test(css)) violations.add("svg-external-reference", "@import");
      for (const target of externalUrls(css)) {
        violations.add("svg-external-reference", `url(${target})`);
      }
    }
    for (const child of childNodes(node, name)) {
      const childName = nodeName(child);
      if (childName === undefined || childName === "#text" || childName === "#comment") continue;
      visit(child, childName, depth + 1);
    }
  };
  visit(root, rootName, 0);

  for (const [code, count, example] of violations.entries()) {
    const base =
      code === "svg-too-deep" ? "the document is nested too deeply" : VIOLATION_TEXT[code];
    const suffix = count > 1 ? ` (${count} occurrences, e.g. ${example})` : ` (${example})`;
    fail(code, `${base ?? code}${suffix}`);
  }
  return { info, findings };
}
