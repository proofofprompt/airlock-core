# Quick Start Guide

> Licensed under [CC-BY-4.0](../LICENSE-DOCS).

This guide walks through setting up a clean checkout of Airlock Core, running the standalone CLI demo, executing all package test suites, and optionally rebuilding WebAssembly binaries from source.

---

## 1. Prerequisites

### Core Runtime & Test Suites
- **Node.js `>= 22.0.0`** (verified on `v22.20.0`+)
- **Python `>= 3.9` (`3.11+` recommended)** — standard library only, used by `@al9/evidence` and `@al9/engine` tests for independent RFC 8785 JCS and BFS oracle cross-checks
- **Standard POSIX shell (`bash` / `sh`) and `sha256sum` (or `shasum`)**
- **Zero `npm install` required:** `@al9/engine`, `@al9/authoring`, `@al9/evidence`, `@airlock-nine/snapshots`, and `examples/cli-demo/` have **zero** third-party runtime npm dependencies.

---

## 2. Run the Standalone CLI Demo

From the repository root:

```bash
npm run demo
# Equivalent: node examples/cli-demo/demo.mjs
```

The CLI demo exercises three core packages end-to-end with zero external dependencies:
1. Instantiates and verifies **M0 Guarded** (`PASS`) and **M0 Teaching** (`FAIL`) freestanding WebAssembly modules via `@al9/engine`.
2. Constructs canonical `al9.evidence-bundle.v1` bundles, verifies RFC 8785 JCS SHA-256 digests, performs independent WASM step replay, and confirms shortest-path minimality via `@al9/evidence`.
3. Loads and cryptographically verifies the synthetic snapshot (`packages/snapshots/dist/season-1-synthetic.snapshot.json`) and performs local in-memory Merkle v1 address lookups via `@airlock-nine/snapshots`.

---

## 3. Run Per-Package Test Suites

```bash
# 1. Canonical evidence, strict JSON, RFC 8785 JCS & Mode A/B replay
npm run test:evidence

# 2. Mode A curated WASM engine, Python/JS BFS oracles & Worker protocol
npm run test:engine

# 3. Deterministic snapshot generator, Merkle v1 & 7-state eligibility client
npm run test:snapshots

# 4. Repository hygiene check (secrets, file sizes, legal files, private-ref scan)
npm run hygiene

# 5. Full clean-checkout validation (hygiene + all available test suites + CLI demo)
npm run validate
```

---

## 4. Optional: Building Mode B Binaries & Running `@al9/authoring` Tests

Because `browser-compiler.wasm` (`23.56 MiB` raw) and `stdlib-verify-v0.0.24.vfs` (`11.57 MiB` raw) exceed the `10 MiB` repository file-size hygiene limit, they are gitignored and not committed to Git.

To fetch pinned toolchains (`blood 0.0.24`, `wasi-sdk-35.0`), rebuild the Mode B artifacts locally, verify their SHA-256 digests, and run the Mode B test suite:

```bash
# 1. Fetch pinned toolchains (see docs/REPRODUCIBILITY.md for exact pins)
bash scripts/fetch-toolchains.sh

# 2. Build Mode B browser-compiler.wasm and stdlib-verify-v0.0.24.vfs
sh packages/authoring/scripts/build.sh

# 3. Run the Mode B test suite
npm run test:authoring
```

`npm run validate` automatically detects whether `packages/authoring/dist/browser-compiler.wasm` and `stdlib-verify-v0.0.24.vfs` are present and runs `test:authoring` when available.

---

## 5. Optional: Experimental Solana Localnet Tests

If you have the pinned Rust (`1.86.0`), Agave/Solana CLI (`4.4.2`), and Anchor CLI (`0.32.1`) toolchains installed:

```bash
# airlock_registry (local validator suite — zero Devnet writes)
bash solana/clients/registry/test-local.sh

# airlock_merkle_drop (Rust unit tests + local validator suite — zero Devnet writes)
(cd solana/programs/airlock_merkle_drop && cargo test --offline)
bash solana/clients/drop/test-local.sh
```

See [docs/REPRODUCIBILITY.md](REPRODUCIBILITY.md) for full toolchain version pins and SHA-256 verification commands.
