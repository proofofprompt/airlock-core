# Changelog

All notable changes to Airlock Core are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-28

Initial open-source core release of Airlock Core.

### Added

- **`@al9/engine` (`packages/engine/`):**
  - 8 freestanding, zero-import WebAssembly modules (`M0`–`M3`, guarded and teaching variants) compiled from pinned Blood `v0.0.24` and `pkg/verify 0.1.0` (`--opt z`, `--max-memory=67108864`).
  - Unified `al9-engine-v1` WASM ABI (`model_root`, `model_metadata`, `model_verify_run`, `model_step`, `model_check_state`, `model_actions_mask`).
  - Native pre-admission bounded-edge BFS driver (`bounded_bfs.blood`) and dual-depth reporting (`maxStateDepth` and `rawVerifyDepth`).
  - Zero-dependency ES module runtime, dedicated Web Worker protocol, `EngineClient`, and independent Python/JS BFS reference oracles.
- **`@al9/authoring` (`packages/authoring/`):**
  - Browser-native Blood `v0.0.24` authoring runtime executing user-authored `.blood` models inside the BIR Bytecode VM (`blood.eval`) over unmodified `std` (387 files) and `pkg/verify 0.1.0` (17 files) packed as `AL9VFS1`.
  - Desktop capability gating (`detectAuthoringCapabilities`), Tier-2 Cache Storage installer (`AuthoringClient`), static source inspector (`inspectBloodSource`), automatic worker recycling, and 7 starter templates.
- **`@al9/evidence` (`packages/evidence/`):**
  - Canonical `al9.evidence-bundle.v1` JSON Schema (Draft 2020-12) shared across Mode A and Mode B.
  - Strict RFC 8259 JSON parser (1 MiB cap, duplicate-key and lone-surrogate rejection), RFC 8785 JCS canonicalization, SHA-256 digest suite excluding volatile observations, and independent Mode A / Mode B replay verification.
- **`@airlock-nine/snapshots` (`packages/snapshots/`):**
  - Deterministic synthetic snapshot generator (`season-1-synthetic`), Merkle Format v1 (`al9.merkle.v1`) with JS/Rust parity vectors, and zero-dependency 7-state local eligibility client.
- **Experimental Solana Programs (`solana/`):**
  - Anchor `0.32.1` programs `airlock_registry` and `airlock_merkle_drop` (`audited: false`, `mainnetAuthorized: false`, Devnet/localnet only), localnet test suites, and wallet-free read-only Devnet inspectors.
- **Documentation, Examples & Validation:**
  - Standalone zero-dependency CLI demos (`examples/cli-demo/demo.mjs` and `examples/cli-demo/m3-demo.mjs`).
  - Curated public technical documentation under `docs/` (CC-BY-4.0, with embedded code snippets under Apache-2.0).
  - Separated offline artifact validation (`scripts/validate-artifacts.sh` / `scripts/validate.sh`), source reproduction (`scripts/fetch-toolchains.sh`), hygiene verification (`scripts/check-hygiene.mjs`), and GitHub Actions CI workflow (`.github/workflows/ci.yml`).
