# Contributing

Thanks for your interest in improving `bimi-check`.

## Getting started

1. Install Node.js 20 or newer.
2. `npm install`
3. `npm test` runs the vitest suite. DNS and HTTP are always replaced by in-memory fakes, so the
   tests never touch the network.
4. Before opening a pull request, run `npm run typecheck` and `npm run lint`
   (`npm run format` fixes formatting).

CI runs the tests on Linux and Windows with Node.js 20 and 22, plus type checking, ESLint,
Prettier and a gitleaks secret scan.

## Guidelines

1. Keep each change focused, and add or update tests for every behaviour change.
2. New checks should produce findings with a stable, kebab-case `code` and a message that tells
   the user what to fix.
3. Use documentation names and addresses in tests and examples: `example.com`, `example.net`,
   `.test` domains and the RFC 5737 / RFC 3849 address ranges.
4. Never commit private keys or real certificates. Tests that need certificates generate a
   throw-away chain in memory (see `test/helpers.ts`).
5. Record user-visible changes in `CHANGELOG.md` under "Unreleased".

## Reporting bugs

Open an issue with the command you ran, the output (`--json` is most useful) and, if possible,
the BIMI and DMARC records involved.
