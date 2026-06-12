# Contributing to its-not-dns

Thanks for your interest! The most welcome contributions: a **new culprit** for
the blame chain (with its verdict + fix), a sharper **fix line** for an existing
one, or a probe for a layer we don't cover yet.

## Getting started

```bash
git clone https://github.com/didrod205/its-not-dns.git
cd its-not-dns
npm install
npm test            # vitest — every culprit is driven by synthetic findings
npm run typecheck
npm run build
node dist/cli.js example.com
```

## Project layout

```
src/
  target.ts        # input → Target (pure)
  hosts.ts         # /etc/hosts parsing (pure)
  analyze.ts       # THE verdict engine: Findings → culprit + verses (pure)
  render/          # console (the three verses) / markdown / json (pure)
  probes.ts        # node-only: dns/tcp/tls/http gathering, time-boxed
  cli.ts           # cac CLI (bins: its-not-dns, it-was-dns)
tests/             # pure-core tests; NO network in CI
```

## Non-negotiables

- **CI is hermetic.** Tests drive `analyze()` with synthetic `Findings` — no
  network calls in the test suite. New culprits must come with synthetic-findings
  tests for both the firing and the non-firing case.
- **One verdict.** The engine returns a single culprit by priority order. If you
  add one, argue its position in the chain (what it beats and why) in the PR.
- **Verdicts must be true.** Every explanation/fix describes documented behavior
  — cite it. A wrong "it was X" is worse than no verdict.
- **No services.** The only traffic is to the user's target and the resolvers
  being compared. No API of ours, no keys, no telemetry, ever.

## Adding a culprit

1. Extend the `Culprit` union in `src/types.ts`.
2. Detect it in `decideCulprit()` at the right point in the priority order.
3. Write its verdict (line, explanation, fix) in `verdictOf()`.
4. Add firing + non-firing tests in `tests/analyze.test.ts`.
