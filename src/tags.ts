/** Result of splitting a `tag=value; tag=value` list (DKIM-style, RFC 6376 section 3.2). */
export interface TagList {
  tags: Array<[name: string, value: string]>;
  /** Hard syntax errors. */
  errors: string[];
  /** Tolerated oddities, such as an empty tag-spec between two semicolons. */
  warnings: string[];
}

const TAG_NAME = /^[A-Za-z][A-Za-z0-9_]*$/;
// Printable ASCII except ";" plus folding whitespace, per the tag-value grammar.
const TAG_VALUE = /^[\x21-\x3a\x3c-\x7e \t]*$/;

/** Splits a tag list. Whitespace around names, "=" and values is ignored. */
export function parseTagList(raw: string): TagList {
  const result: TagList = { tags: [], errors: [], warnings: [] };
  const parts = raw.split(";");
  parts.forEach((part, index) => {
    const spec = part.trim();
    if (spec === "") {
      if (index !== parts.length - 1) {
        result.warnings.push("empty tag-spec between two semicolons");
      }
      return;
    }
    const eq = spec.indexOf("=");
    if (eq < 0) {
      result.errors.push(`tag-spec "${spec}" has no "="`);
      return;
    }
    const name = spec.slice(0, eq).trim();
    const value = spec.slice(eq + 1).trim();
    if (!TAG_NAME.test(name)) {
      result.errors.push(`invalid tag name "${name}"`);
      return;
    }
    if (!TAG_VALUE.test(value)) {
      result.errors.push(`tag "${name}" has a value with non-printable or non-ASCII characters`);
      return;
    }
    result.tags.push([name, value]);
  });
  return result;
}
