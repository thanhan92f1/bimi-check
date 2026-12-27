import { parseTagList } from "./tags.js";
import { addFinding, type Finding } from "./types.js";

/** A parsed BIMI assertion record (`v=BIMI1; l=...; a=...`). */
export interface BimiRecord {
  raw: string;
  /** All tags in the order they appeared. */
  tags: Record<string, string>;
  /** Value of `l=`, or undefined when the tag is absent. May be empty. */
  location?: string;
  /** Value of `a=`, or undefined when the tag is absent. May be empty. */
  authority?: string;
  /** Value of `avp=` (avatar preference), when present. */
  avatarPreference?: string;
  /** True for a declination record: `l=` empty and no evidence document. */
  declination: boolean;
}

export interface RecordParseResult {
  /** Undefined when the record is too broken to be used. */
  record?: BimiRecord;
  findings: Finding[];
}

const KNOWN_TAGS = new Set(["v", "l", "a", "avp"]);

/** Returns true when a TXT string looks like a BIMI record (starts with `v=BIMI1`). */
export function isBimiCandidate(txt: string): boolean {
  return /^\s*v\s*=\s*BIMI1\s*(;|$)/i.test(txt);
}

/**
 * Checks that a tag value is a single absolute https URL. Returns the problem
 * description, or undefined when the URL is acceptable.
 */
export function httpsUrlProblem(value: string): string | undefined {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return `"${value}" is not an absolute URL`;
  }
  if (url.protocol !== "https:") {
    return `"${value}" must use https (found ${url.protocol.replace(":", "")})`;
  }
  if (url.username !== "" || url.password !== "") {
    return `"${value}" must not contain credentials`;
  }
  return undefined;
}

/** Parses and strictly validates a BIMI assertion record. */
export function parseBimiRecord(raw: string): RecordParseResult {
  const findings: Finding[] = [];
  const list = parseTagList(raw);
  for (const message of list.errors) {
    addFinding(findings, "bimi", "error", "bimi-syntax", message);
  }
  for (const message of list.warnings) {
    addFinding(findings, "bimi", "warning", "bimi-syntax", message);
  }
  if (list.errors.length > 0) {
    return { findings };
  }

  const tags: Record<string, string> = {};
  for (const [name, value] of list.tags) {
    if (Object.prototype.hasOwnProperty.call(tags, name)) {
      addFinding(
        findings,
        "bimi",
        "error",
        "bimi-duplicate-tag",
        `tag "${name}" appears more than once`,
      );
      continue;
    }
    tags[name] = value;
  }

  const first = list.tags[0];
  if (first === undefined || first[0] !== "v") {
    addFinding(findings, "bimi", "error", "bimi-version", 'the record must start with "v=BIMI1"');
    return { findings };
  }
  if (first[1] !== "BIMI1") {
    addFinding(
      findings,
      "bimi",
      "error",
      "bimi-version",
      `version must be exactly "BIMI1" (found "${first[1]}")`,
    );
    return { findings };
  }

  for (const name of Object.keys(tags)) {
    if (!KNOWN_TAGS.has(name)) {
      addFinding(findings, "bimi", "info", "bimi-unknown-tag", `unknown tag "${name}" is ignored`);
    }
  }

  const location = tags["l"];
  const authority = tags["a"];
  const avatarPreference = tags["avp"];

  if (location === undefined && authority === undefined) {
    addFinding(findings, "bimi", "error", "bimi-no-location", "the record has neither l= nor a=");
  } else if (location === undefined) {
    addFinding(
      findings,
      "bimi",
      "warning",
      "bimi-no-location",
      "l= is missing; receivers will have to take the logo from the evidence document",
    );
  }

  if (location !== undefined && location !== "") {
    const uris = location.split(",").map((u) => u.trim());
    if (uris.length > 1) {
      addFinding(
        findings,
        "bimi",
        "warning",
        "bimi-multiple-locations",
        "l= lists several URIs; current BIMI drafts allow exactly one",
      );
    }
    for (const uri of uris) {
      const problem = httpsUrlProblem(uri);
      if (problem !== undefined) {
        addFinding(findings, "bimi", "error", "bimi-location-url", `l=: ${problem}`);
      } else if (!new URL(uri).pathname.toLowerCase().endsWith(".svg")) {
        addFinding(
          findings,
          "bimi",
          "info",
          "bimi-location-extension",
          "l= URL does not end in .svg",
        );
      }
    }
  }

  if (authority !== undefined && authority !== "") {
    const problem = httpsUrlProblem(authority);
    if (problem !== undefined) {
      addFinding(findings, "bimi", "error", "bimi-authority-url", `a=: ${problem}`);
    } else if (!new URL(authority).pathname.toLowerCase().endsWith(".pem")) {
      addFinding(
        findings,
        "bimi",
        "info",
        "bimi-authority-extension",
        "a= URL does not end in .pem",
      );
    }
  }

  if (
    avatarPreference !== undefined &&
    avatarPreference !== "brand" &&
    avatarPreference !== "personal"
  ) {
    addFinding(
      findings,
      "bimi",
      "warning",
      "bimi-avp",
      `avp= must be "brand" or "personal" (found "${avatarPreference}")`,
    );
  }

  const declination = location === "" && (authority === undefined || authority === "");
  if (declination) {
    addFinding(
      findings,
      "bimi",
      "info",
      "bimi-declination",
      "this is a declination record: the domain asks receivers not to show any logo",
    );
  } else if (location === "") {
    addFinding(
      findings,
      "bimi",
      "warning",
      "bimi-empty-location",
      "l= is empty but a= is set; receivers will have to take the logo from the evidence document",
    );
  }

  const record: BimiRecord = { raw, tags, declination };
  if (location !== undefined) record.location = location;
  if (authority !== undefined) record.authority = authority;
  if (avatarPreference !== undefined) record.avatarPreference = avatarPreference;
  return { record, findings };
}
