import type { BimiReport, Summary } from "./check.js";
import type { Finding } from "./types.js";

const LABEL: Record<Finding["severity"], string> = {
  error: "ERROR",
  warning: "WARN ",
  info: "INFO ",
};

/** Renders findings as aligned text lines. */
export function formatFindings(findings: Finding[]): string[] {
  return findings.map((f) => `  ${LABEL[f.severity]} [${f.area}] ${f.code}: ${f.message}`);
}

/** Renders a one-line verdict. */
export function formatVerdict(summary: Summary, strict: boolean): string {
  const failed = summary.errors > 0 || (strict && summary.warnings > 0);
  const plural = (n: number, word: string): string => `${n} ${word}${n === 1 ? "" : "s"}`;
  return `Result: ${failed ? "FAIL" : "PASS"} (${plural(summary.errors, "error")}, ${plural(summary.warnings, "warning")})`;
}

/** Renders a full report for humans. */
export function formatReport(report: BimiReport, strict = false): string {
  const lines: string[] = [];
  lines.push(`BIMI check for ${report.domain} (selector: ${report.selector})`, "");

  const record = report.bimi.record;
  if (report.bimi.name !== undefined) {
    lines.push(`BIMI record  ${report.bimi.name}`);
    if (record !== undefined) lines.push(`             ${record.raw}`);
  } else {
    lines.push(`BIMI record  not found (${report.bimi.queried.join(", ")})`);
  }

  const d = report.dmarc;
  if (d.name !== undefined) {
    const parts = [`p=${d.policy ?? "?"}`];
    if (d.subdomainPolicy !== undefined) parts.push(`sp=${d.subdomainPolicy}`);
    parts.push(`pct=${d.pct ?? 100}`);
    lines.push(
      `DMARC        ${d.name}  ${parts.join(" ")}  ${d.enforcing ? "(enforcing)" : "(not enforcing)"}`,
    );
  } else {
    lines.push("DMARC        not found");
  }

  if (report.logo !== undefined) {
    const svg = report.logo.svg;
    const details =
      svg === undefined
        ? "not validated"
        : [
            `${svg.bytes} bytes`,
            svg.viewBox !== undefined ? `viewBox ${svg.viewBox.join(" ")}` : undefined,
            svg.title !== undefined ? `title "${svg.title}"` : undefined,
          ]
            .filter((x) => x !== undefined)
            .join(", ");
    lines.push(`Logo         ${report.logo.url}`, `             ${details}`);
  }

  if (report.evidence !== undefined) {
    lines.push(`Evidence     ${report.evidence.url}`);
    const cert = report.evidence.certificate;
    if (cert !== undefined) {
      lines.push(
        `             type ${cert.certificateType}${cert.markType !== undefined ? ` (${cert.markType})` : ""}, ${cert.certificates} certificate(s)`,
      );
      if (cert.subject !== undefined) lines.push(`             subject ${cert.subject}`);
      if (cert.notAfter !== undefined)
        lines.push(`             valid ${cert.notBefore} to ${cert.notAfter}`);
      if (cert.dnsNames.length > 0) lines.push(`             names ${cert.dnsNames.join(", ")}`);
    }
  }

  lines.push("");
  if (report.findings.length === 0) {
    lines.push("No findings.");
  } else {
    lines.push("Findings:", ...formatFindings(report.findings));
  }
  lines.push("", formatVerdict(report.summary, strict));
  return lines.join("\n") + "\n";
}
