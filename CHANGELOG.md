# Changelog

All notable changes to its-not-dns are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] — 2026-06-12

### Added

- First public release.
- The blame chain: `/etc/hosts` override detection, system resolver vs
  `1.1.1.1` vs `8.8.8.8` (plus `--resolver` for corp DNS), `getaddrinfo` vs raw
  DNS comparison, A/AAAA records, CNAME chain walk, TCP connect timing per
  resolved IP, TLS certificate judgment (expiry day-count, not-yet-valid,
  hostname/SAN match, self-signed chains), HTTP redirect walk with loop
  detection, status and TTFB.
- The verdict engine: one culprit, chosen in practice-priority order, each with
  a one-line explanation and fix. Verse-structured output ending in the line
  everyone came for.
- CLI: `its-not-dns <target>` (plus the `it-was-dns` alias bin), `--port`,
  `--timeout`, `--resolver`, `--slow`, `--no-http`, `--json`/`--md`,
  `--no-color`; exit codes 0/1/2 for scripting.
- Pure, browser-safe core (target parsing, hosts parsing, verdict engine,
  renderers) — 31 tests drive every culprit with synthetic findings.

[0.1.0]: https://github.com/didrod205/its-not-dns/releases/tag/v0.1.0
