# `@al9/cli` — Airlock Core Standalone Offline CLI

Zero-dependency offline CLI for Airlock Core Mode A verification, canonical `al9.evidence-bundle.v1` export, independent WASM replay, and reporting.

- **Node.js:** `>= 22.0.0`
- **Dependencies:** `0` third-party runtime dependencies (uses Node.js built-ins + `@al9/engine` + `@al9/evidence`)
- **Network:** `0` network calls

## Quick Start

```bash
# 1. Scaffold a starter offline workspace
node packages/cli/bin/airlock.mjs init ./my-workspace

# 2. Verify a curated model and export a canonical evidence bundle
node packages/cli/bin/airlock.mjs check m3-teaching --out ./m3-teaching.evidence.json

# 3. Independently validate & replay the exported bundle with shortest-path confirmation
node packages/cli/bin/airlock.mjs replay ./m3-teaching.evidence.json --check-shortest-path

# 4. Render a human-readable or JSON report
node packages/cli/bin/airlock.mjs report ./m3-teaching.evidence.json
node packages/cli/bin/airlock.mjs report ./m3-teaching.evidence.json --json
```

## Exit Code Contract

| Code | Meaning |
| --- | --- |
| `0` | `PASS` / `REPLAY_VERIFIED` / `PASS_RECHECKED` / clean command success |
| `1` | `FAIL` — counterexample / invariant violation found (valid verification finding) |
| `2` | `INCONCLUSIVE` / `CANCELLED` / `INCOMPLETE_UNVERIFIED` / `PASS_UNRECHECKED` (never exits `0`) |
| `3` | `DIGEST_REJECTED` / `REPLAY_REJECTED` / `NON_MINIMAL_WITNESS` / integrity or schema rejection |
| `4` | `ERROR` / `COMPILE_ERROR` / invalid CLI arguments / I/O error |

For the full command reference and `al9.cli-result.v1` JSON schema contract, see [docs/CLI-REFERENCE.md](../../docs/CLI-REFERENCE.md).

## Running Tests

```bash
npm run test:cli
```
