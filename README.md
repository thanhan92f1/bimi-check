# bimi-check

`bimi-check` validates a domain's [BIMI](https://bimigroup.org/) (Brand Indicators for Message
Identification) deployment from the command line or from your own Node.js code. It looks at
everything a mailbox provider looks at before it shows your logo next to a message:

1. **The BIMI record** at `<selector>._bimi.<domain>` (falling back to the organizational
   domain), parsed strictly: tag syntax, `v=BIMI1` first, duplicate tags, https-only `l=` and
   `a=` URLs, and declination records (`v=BIMI1; l=;`).
2. **The DMARC prerequisite**: `_dmarc.<domain>` (or the organizational domain) must have
   `p=quarantine` or `p=reject`, `pct=100` or no `pct`, a subdomain policy that is not `none`,
   and no `t=y` testing flag.
3. **The logo** (`l=`): downloaded with a size cap and checked against the SVG Tiny
   Portable/Secure (SVG Tiny PS) profile: `<svg version="1.2" baseProfile="tiny-ps">` in the SVG
   namespace, a non-empty `<title>`, no `x=`/`y=` on the root, a square `viewBox`, at most 32 KB,
   and no scripts, event handlers, animation, `<foreignObject>`, `<image>` or external references.
4. **The evidence document** (`a=`): the PEM chain is parsed and the mark certificate is checked
   for its validity period, the BIMI extended key usage (`1.3.6.1.5.5.7.3.31`), the logotype
   extension (`1.3.6.1.5.5.7.1.12`) and a subjectAltName that covers the domain. The certificate
   is reported as a **VMC** or **CMC** when its `markType` subject attribute says so.

Every problem is reported as a finding with a severity (`error`, `warning`, `info`), a stable code
and a plain-English message. Output is human-readable text or JSON.

## Install

`bimi-check` needs Node.js 20 or newer. It is not published to the npm registry; install it from
a GitHub release:

```sh
# Single-file build, no dependencies to install
curl -LO https://github.com/thanhan92f1/bimi-check/releases/download/v0.1.0/bimi-check.mjs
node bimi-check.mjs example.com

# Or install the npm tarball globally to get a `bimi-check` command
npm install -g https://github.com/thanhan92f1/bimi-check/releases/download/v0.1.0/bimi-check-0.1.0.tgz
```

Each release has a `SHA256SUMS` file; verify downloads with `sha256sum -c SHA256SUMS --ignore-missing`.

## Usage

```text
bimi-check [options] <domain>
bimi-check --svg <file>
bimi-check --pem <file> <domain>
bimi-check --record "<TXT record>"
```

| Option                  | Meaning                                                    |
| ----------------------- | ---------------------------------------------------------- |
| `-s, --selector <name>` | BIMI selector to query (default `default`)                 |
| `--json`                | print the report as JSON                                   |
| `--strict`              | treat warnings as failures                                 |
| `--timeout <ms>`        | HTTP timeout per request (default 10000)                   |
| `--no-logo`             | do not download or validate the logo                       |
| `--no-evidence`         | do not download or validate the evidence document          |
| `--svg <file>`          | validate a local SVG file only (offline)                   |
| `--pem <file>`          | check a local evidence PEM file for `<domain>` (offline)   |
| `--record <text>`       | parse and validate a BIMI record string (offline)          |

Exit codes: `0` = no errors (and no warnings with `--strict`), `1` = problems found, `2` = usage
or runtime error.

### Check a domain

```console
$ bimi-check example.com
BIMI check for example.com (selector: default)

BIMI record  default._bimi.example.com
             v=BIMI1; l=https://example.com/bimi/logo.svg; a=https://example.com/bimi/vmc.pem
DMARC        _dmarc.example.com  p=reject pct=100  (enforcing)
Logo         https://example.com/bimi/logo.svg
             4123 bytes, viewBox 0 0 512 512, title "Example"
Evidence     https://example.com/bimi/vmc.pem
             type VMC (Registered Mark), 2 certificate(s)
             subject CN=Example, O=Example Inc, markType=Registered Mark
             valid 2026-03-01T00:00:00.000Z to 2027-03-01T23:59:59.000Z
             names example.com

Findings:
  INFO  [evidence] evidence-root-included: the file includes a self-signed root certificate; it is normally left out

Result: PASS (0 errors, 0 warnings)
```

A domain that is not ready yet:

```console
$ bimi-check example.net
...
Findings:
  ERROR [dmarc] dmarc-policy-none: p=none: BIMI requires p=quarantine or p=reject
  ERROR [logo] svg-base-profile: the root element must have baseProfile="tiny-ps" (found "tiny")
  ERROR [logo] svg-not-square: the viewBox is 300x100; the logo must be square

Result: FAIL (3 errors, 0 warnings)
```

### Check files before you publish them

```sh
bimi-check --svg logo.svg                 # SVG Tiny PS rules
bimi-check --pem vmc.pem example.com      # evidence document for a domain
bimi-check --record 'v=BIMI1; l=https://example.com/logo.svg; a=https://example.com/vmc.pem'
```

### JSON for scripts and CI

```sh
bimi-check --json example.com | jq '.findings[] | select(.severity == "error") | .code'
```

The JSON report contains the normalised domain, the queried names, the parsed record, the DMARC
evaluation, logo and certificate details, every finding, a summary and an overall `ok` flag.

## Library

```ts
import { checkDomain, validateSvg, parseBimiRecord } from "bimi-check";

const report = await checkDomain("example.com", { selector: "default", timeoutMs: 5000 });
if (!report.ok) {
  for (const f of report.findings) console.log(f.severity, f.code, f.message);
}

const { findings } = validateSvg(await readFile("logo.svg"));
```

`checkDomain` accepts injectable `resolveTxt` and `fetch` functions, which is how the test suite
runs without touching the network. Lower-level helpers (`evaluateDmarc`, `checkEvidence`,
`parseCertificate`, `discoverRecord`, ...) are exported as well.

## Limitations

1. **No trust validation of the evidence document.** `bimi-check` parses the certificates and
   checks that each one is signed by the next, but it does not validate the chain against the
   BIMI root store, and it does not check revocation (CRL/OCSP). A "PASS" does not mean a mailbox
   provider will accept your certificate.
2. The logo embedded in the certificate's logotype extension is not compared with the `l=` logo.
3. VMC vs CMC is detected only from the subject `markType` attribute. Certificates without it are
   reported as `unknown`.
4. The SVG checks are a static subset of the SVG Tiny PS profile: they cover the rules that cause
   most rejections, not every element and attribute restriction in the specification.
5. DNS queries use the system resolver; there is no DNSSEC validation. The organizational domain
   is derived from the public suffix list bundled with `tldts` (ICANN section only).
6. Record discovery follows the current BIMI draft as summarised above (selector at the author
   domain, then at the organizational domain). Mailbox providers may apply extra rules of their
   own, such as minimum reputation or volume.

## Development

```sh
npm install
npm test            # vitest
npm run typecheck   # tsc --noEmit
npm run lint        # eslint + prettier --check
npm run build       # dist/ (tsc)
npm run bundle      # bimi-check.mjs (esbuild)
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
