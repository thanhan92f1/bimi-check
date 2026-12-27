# Security policy

## Supported versions

Only the latest release receives security fixes.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/thanhan92f1/bimi-check/security/advisories/new)
rather than in a public issue. Include the version, a description of the problem and, if
possible, a minimal reproduction (for example a crafted SVG or PEM file).

You can expect an acknowledgement within a week. Once a fix is available it will be released and
credited in the changelog unless you prefer to stay anonymous.

## Scope notes

`bimi-check` downloads untrusted content (SVG logos and PEM files). It caps download sizes, never
executes or renders the SVG, and parses certificates with a small bounds-checked DER reader.
Issues where crafted input causes a crash, a hang, excessive memory use or a misleading "PASS"
are in scope.
