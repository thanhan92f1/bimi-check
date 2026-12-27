# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-27

### Added

- BIMI record discovery at `<selector>._bimi.<domain>` with fallback to the organizational
  domain (public suffix list via `tldts`), custom selectors and strict record parsing
  (tag syntax, `v=BIMI1` first, duplicates, https-only `l=`/`a=`, declination records, `avp=`).
- DMARC prerequisite check: `p=quarantine|reject`, `pct=100`, `sp` not `none`, no `t=y`, with
  RFC 7489 organizational domain fallback.
- Logo download with a size cap and SVG Tiny PS validation (version, baseProfile, namespace,
  title, root `x`/`y`, square viewBox, 32 KB limit, scripts, event handlers, animation,
  `foreignObject`, `image`, external references, entities, gzip).
- Evidence document checks: PEM parsing, validity period, BIMI EKU, logotype extension,
  subjectAltName match, VMC/CMC detection from `markType`, and chain link signatures.
- `bimi-check` CLI with text and JSON output, `--strict`, offline `--svg`, `--pem` and
  `--record` modes, and exit codes 0/1/2.
- Release artefacts: npm pack tarball, single-file `bimi-check.mjs` bundle and `SHA256SUMS`.

[Unreleased]: https://github.com/thanhan92f1/bimi-check/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/thanhan92f1/bimi-check/releases/tag/v0.1.0
