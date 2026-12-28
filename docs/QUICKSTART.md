# Quick Start Guide

> Licensed under [CC-BY-4.0](../LICENSE-DOCS). Code snippets embedded in this document are licensed under [Apache-2.0](../LICENSE).

Airlock Core separates developer onboarding into three explicit workflows so you can inspect results offline in seconds, validate every committed artifact without downloading compilers, or reproduce WebAssembly binaries from pinned Blood source.

---

## Path A — Offline Demonstration (Node.js 22+ Only)

Requires **Node.js `>= 22.0.0`** only. No `npm install`, no compiler downloads, no network access after checkout, no wallet, no API keys, and no backend services.

```bash
# Default CLI demo: M0 two-door airlock verification + evidence replay + synthetic snapshot lookup
npm run demo

# Flagship M3 multisig demo: 4-step stale-quorum counterexample + guarded PASS + evidence replay
npm run demo:m3
```

What each demonstration runs:
- **`npm run demo`** (`examples/cli-demo/demo.mjs`): Verifies `m0-guarded` (`PASS`, 3 states / 4 edges) and `m0-teaching` (`FAIL`, 4 states / 6 edges, `open_inner → open_outer`), constructs and replays canonical `al9.evidence-bundle.v1` bundles, and verifies the synthetic Merkle v1 snapshot (`packages/snapshots/dist/season-1-synthetic.snapshot.json`).
- **`npm run demo:m3`** (`examples/cli-demo/m3-demo.mjs`): Reproduces the canonical 4-step `M3_QUALIFYING_QUORUM` counterexample (`approve_A → approve_B → rotate_replace_A → execute`) on `m3-teaching` (229 states / 302 transitions; 2 stored approvals, 1 retained historical member `B`, 0 current-epoch qualifying approvals), verifies `m3-guarded` (`PASS`, 80 states / 120 transitions), and independently replays the evidence bundle.

---

## Path B — Distributed Artifact Validation (Offline, Zero External Toolchains)

Requires **Node.js `>= 22.0.0`**, **Python `>= 3.9`** (`3.11+` recommended, standard library only, for independent RFC 8785 JCS and BFS oracle cross-checks), and a POSIX shell with `sha256sum` (or `shasum -a 256` on macOS).

```bash
# Run complete Path B artifact validation (hygiene + 4 SHA256SUMS + all offline test suites + both CLI demos)
npm run validate:artifacts
# Equivalent: npm run validate
```

Or run individual Path B checks:

```bash
npm run hygiene          # Secret, boundary, file-size, and legal-file checks
npm run test:evidence    # @al9/evidence: strict JSON, RFC 8785 JCS, Mode A/B replay (28 tests)
npm run test:engine      # @al9/engine: all 8 WASM modules, Python/JS oracles, M3 regression, Worker lifecycle (offline)
npm run test:snapshots   # @airlock-nine/snapshots: deterministic Merkle v1 & eligibility client (9 tests)
```

> **Honest Coverage Boundary:** Path B validates all committed WASM binaries, manifests, checksums, oracles, evidence replay, and snapshot artifacts offline. It does **not** download Blood or rebuild `.wasm` binaries from `.blood` source — use Path C below for source reproduction.

---

## Path C — Complete Source Reproduction (Pinned Toolchains + Network)

To download and SHA-256-verify pinned **Blood `v0.0.24`** (`pkg/verify 0.1.0`) and **`wasi-sdk-35.0`**, rebuild Mode A and Mode B WebAssembly binaries from source, and run the optional Mode B authoring test suite:

```bash
# 1. Fetch & SHA-256-verify pinned Blood v0.0.24, wasi-sdk-35.0, and Blood v0.0.24 source (cached outside Git)
bash scripts/fetch-toolchains.sh --with-source

# 2. Verify Mode A clean-store byte-exact Blood rebuild (plus full engine suite)
npm run test:engine:rebuild

# 3. Rebuild all 8 Mode A WASM modules from Blood source and verify SHA256SUMS
(cd packages/engine && bash ./scripts/build.sh && sha256sum -c SHA256SUMS)

# 4. Build Mode B browser-compiler.wasm & stdlib-verify-v0.0.24.vfs and run authoring tests
sh packages/authoring/scripts/build.sh
npm run test:authoring
```

---

## Optional: Experimental Solana Localnet Tests

If you have the pinned Rust (`1.86.0`), Agave/Solana CLI (`4.4.2`), and Anchor CLI (`0.32.1`) toolchains installed (Localnet / Devnet only; `audited: false`, `mainnetAuthorized: false`):

```bash
# airlock_registry (ephemeral local validator — zero Devnet writes)
bash solana/clients/registry/test-local.sh

# airlock_merkle_drop (offline Rust unit tests + ephemeral local validator — zero Devnet writes)
(cd solana/programs/airlock_merkle_drop && cargo test --offline)
bash solana/clients/drop/test-local.sh
```

See [docs/REPRODUCIBILITY.md](REPRODUCIBILITY.md) for supported OS/architectures, toolchain pins, cache layout, and SHA-256 digests.
