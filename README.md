# Airlock Core

Open-source finite-state verification engine, browser-native Blood authoring runtime, canonical evidence/replay library, deterministic snapshot/Merkle tooling, and experimental Solana Devnet attestation programs.

Airlock Core enables deterministic finite-state model checking, independent witness replay, and cryptographically verifiable evidence bundles in Node.js (v22+) and modern browsers — with **zero runtime npm dependencies**, **zero backend compute**, **zero wallet requirements for verification**, and **zero `COOP`/`COEP` headers**.

> **Scope & Safety Notice:** All curated models (`M0`–`M3`) and user-authored models are **bounded finite-state abstractions**. Passing finite-state verification verifies only the abstract transition model within its declared domains and assumptions; it does **not** audit deployed smart-contract bytecode, account layouts, CPIs, or runtime scheduling. All included Solana programs are **experimental**, **unaudited (`audited: false`)**, and restricted to **Localnet / Solana Devnet (`mainnetAuthorized: false`)**.

---

## Architecture Overview

Airlock Core separates verification into two execution modes that share a single canonical evidence format (`al9.evidence-bundle.v1`) and strict non-false-pass verdict discipline:

| Dimension | Mode A — Curated Precompiled (`@al9/engine`) | Mode B — Browser-Native Authoring (`@al9/authoring`) |
|---|---|---|
| **Execution Model** | Ahead-of-time compiled freestanding `wasm32-unknown-unknown` (`--opt z`, `--max-memory=67108864`) | In-browser Blood `v0.0.24` K2 frontend + BIR lowerer + **BIR Bytecode VM** (`blood.eval`) over `std` (387 files) + `pkg/verify 0.1.0` (17 files) |
| **In-Browser AOT `.wasm` Emission** | N/A (precompiled offline) | **Not supported** (native driver requires POSIX `dladdr` + `clang`/`wasm-ld`) |
| **Host Imports** | `0` host imports | `0` host imports, `0` C stubs |
| **Payload Size (Gzip)** | `24.8–28.0 KiB` (`25.4–28.7 KB`) per model (`~211 KiB` / `~216 KB` for all 8) | `11.05 MB` combined (`browser-compiler.wasm` + `stdlib-verify-v0.0.24.vfs`) |
| **Target State Envelope** | Up to `100,000` states / `1,000,000` edges | `1,000–5,000` states (hard max `5,000`; `10,000` exceeds VM cap) |
| **Memory Footprint** | `1.31–1.38 MiB` (`21–22` pages, M0–M3) to `~40 MiB` (`100k` wide); `64 MiB` hard cap | `328–333 MiB` baseline VFS; up to `581 MiB` at `5,000` states |
| **Platform Policy** | Desktop + Mobile + Node.js 22+ | Desktop-only (`>= 768px`, `>= 4 GiB` device memory) + Node.js 22+ |

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for full architectural diagrams and trust boundaries.

---

## Package Map

| Path | Package | Description |
|---|---|---|
| `packages/engine/` | `@al9/engine` | Mode A curated Blood `v0.0.24` WASM modules (`M0`–`M3`), `al9-engine-v1` runtime, Web Worker client, and reference oracles |
| `packages/authoring/` | `@al9/authoring` | Mode B Blood `v0.0.24` compiler/BIR VM runtime, `AL9VFS1` pack, capability gate, Tier-2 installer, and 7 starter templates |
| `packages/evidence/` | `@al9/evidence` | Zero-dependency `al9.evidence-bundle.v1` schema, strict JSON parser, RFC 8785 JCS canonicalization, and Mode A/B independent replay |
| `packages/snapshots/` | `@airlock-nine/snapshots` | Deterministic synthetic snapshot generator, Merkle Format v1 (`al9.merkle.v1`), and 7-state local eligibility client |
| `examples/cli-demo/` | Standalone CLI Demo | Zero-dependency Node.js CLI demonstrating Mode A verification, evidence creation/replay, and snapshot verification |
| `solana/` | Experimental Solana Programs | Anchor `0.32.1` programs (`airlock_registry`, `airlock_merkle_drop`), localnet/devnet clients, and read-only inspectors (`audited: false`) |
| `docs/` | Technical Documentation | Architecture, API reference, reference models, authoring guide, browser matrix, benchmarks, and reproducibility docs (CC-BY-4.0) |

---

## Reference Models (`M0`–`M3`)

Mode A ships 8 freestanding WebAssembly modules covering 4 finite-state protocol abstractions, each in a `guarded` (safe) and `teaching` (counterexample-producing) variant:

| Model | Guarded (`PASS`) | Teaching (`FAIL`) | Teaching Counterexample |
|---|---|---|---|
| **M0 · Two-Door Airlock** | `3` states / `4` edges (`m0-guarded`) | `4` states / `6` edges (`m0-teaching`) | `M0_MUTUAL_EXCLUSION` (depth 2): `open_inner → open_outer` |
| **M1 · Escrow Release** | `4` states / `3` edges (`m1-guarded`) | `5` states / `4` edges (`m1-teaching`) | `M1_MUTUAL_EXCLUSION` (depth 2): `release_one → refund_remaining` |
| **M2 · Timelock Expiry** | `50` states / `94` edges (`m2-guarded`) | `13` states / `16` edges (`m2-teaching`) | `M2_UNLOCK_TIME` (depth 1): `withdraw_by_A` at `slot 0 < unlockSlot 2` |
| **M3 · 2-of-3 Multisig** | `80` states / `120` edges (`m3-guarded`) | `229` states / `302` edges (`m3-teaching`) | `M3_QUALIFYING_QUORUM` (depth 4): `approve_A → approve_B → rotate_replace_A → execute` |

See [docs/REFERENCE-MODELS.md](docs/REFERENCE-MODELS.md) for state domains, transition guards, invariants, assumptions, and explicit exclusions.

---

## Quick Start

Requires **Node.js `>= 22.0.0`** (and **Python `>= 3.9`** standard library for cross-language RFC 8785 JCS and BFS oracle checks). Zero `npm install` is required for core packages.

```bash
# Run the zero-dependency standalone CLI demo (Mode A + Evidence + Snapshots)
npm run demo

# Run core package test suites
npm run test:evidence
npm run test:engine
npm run test:snapshots

# Run repository hygiene and full validation suite
npm run validate
```

> **Note on Mode B Binaries:** `packages/authoring/dist/browser-compiler.wasm` (`23.56 MiB`) and `packages/authoring/dist/stdlib-verify-v0.0.24.vfs` (`11.57 MiB`) are excluded from Git (`> 10 MiB` repository hygiene policy). To build them locally using pinned toolchains and run `npm run test:authoring`, see [docs/QUICKSTART.md](docs/QUICKSTART.md) and [docs/REPRODUCIBILITY.md](docs/REPRODUCIBILITY.md).

---

## Experimental Solana Programs

The `solana/` directory contains two optional Anchor `0.32.1` programs:

- **`airlock_registry`**: Commits canonical RFC 8785 specification and witness digests on Solana Devnet (`establishesModelTruth: false`).
- **`airlock_merkle_drop`**: Demonstrates Merkle Format v1 (`al9.merkle.v1`) claim verification against a disposable Devnet SPL test mint (`AL9-SYNTH-TEST-S1`, zero monetary value).

Both programs declare `audited: false` and `mainnetAuthorized: false`. Verification, replay, and local snapshot lookups require **zero wallet connections** and **zero on-chain transactions**.

---

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — System architecture, Mode A vs Mode B, verdict discipline
- [docs/QUICKSTART.md](docs/QUICKSTART.md) — Clean-checkout setup, testing, CLI demo, optional rebuilds
- [docs/API-REFERENCE.md](docs/API-REFERENCE.md) — Public ES module APIs for all four packages
- [docs/REFERENCE-MODELS.md](docs/REFERENCE-MODELS.md) — `M0`–`M3` specifications, invariants, and exclusions
- [docs/MODEL-AUTHORING.md](docs/MODEL-AUTHORING.md) — Writing Blood `v0.0.24` + `pkg/verify 0.1.0` models
- [docs/BROWSER-INTEGRATION.md](docs/BROWSER-INTEGRATION.md) — Worker integration, mobile gating, compatibility matrix
- [docs/EVIDENCE-FORMAT.md](docs/EVIDENCE-FORMAT.md) — `al9.evidence-bundle.v1`, RFC 8785 JCS, and replay semantics
- [docs/SNAPSHOT-FORMAT.md](docs/SNAPSHOT-FORMAT.md) — Deterministic snapshot pipeline and Merkle v1 format
- [docs/BENCHMARK-METHODOLOGY.md](docs/BENCHMARK-METHODOLOGY.md) — Separated Mode A/B and Native/Node/Browser benchmarks
- [docs/KNOWN-LIMITATIONS.md](docs/KNOWN-LIMITATIONS.md) — Toolchain maturity, AOT NO-GO, non-audit boundaries
- [docs/REPRODUCIBILITY.md](docs/REPRODUCIBILITY.md) — Pinned toolchains, SHA-256 verification, and clean rebuilds

---

## Licensing & Governance

- **Source Code:** Licensed under the [Apache License 2.0](LICENSE) (see [NOTICE](NOTICE) and [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt)).
- **Documentation (`docs/`):** Licensed under [Creative Commons Attribution 4.0 International (CC-BY-4.0)](LICENSE-DOCS).
- **Trademarks:** See [TRADEMARK.md](TRADEMARK.md).
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- **Security:** See [SECURITY.md](SECURITY.md) for vulnerability disclosure and scope boundaries.
