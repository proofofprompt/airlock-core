# Airlock Core

[90-day roadmap and contribution opportunities](ROADMAP.md)

[![License: Apache-2.0](https://img.shields.io/badge/code%20license-Apache--2.0-blue.svg)](LICENSE)
[![Docs: CC-BY-4.0](https://img.shields.io/badge/docs%20license-CC--BY--4.0-lightgrey.svg)](LICENSE-DOCS)
[![Node.js >= 22](https://img.shields.io/badge/node-%3E%3D22.0.0-brightgreen.svg)](package.json)
[![Zero Runtime Dependencies](https://img.shields.io/badge/runtime%20deps-0-informational.svg)](package.json)

### What could possibly go wrong?

**Find out before mainnet.**

Airlock Core explores finite-state protocol models, discovers counterexamples and generates portable evidence that anyone can independently replay.

Run locally. Inspect every transition. Reproduce the failure.

```bash
git clone https://github.com/proofofprompt/airlock-core.git
cd airlock-core
npm run demo
```

Node.js 22+ · No wallet · No backend · No `npm install`

---

## 1. Immediate Runnable Demonstration

Airlock Core ships two zero-dependency offline CLI demonstrations that execute the pinned freestanding WebAssembly modules directly in Node.js:

- **`npm run demo`** (`examples/cli-demo/demo.mjs`): End-to-end walkthrough across `@al9/engine` (`m0-guarded` `PASS` and `m0-teaching` `FAIL`), `@al9/evidence` (canonical `al9.evidence-bundle.v1` creation, RFC 8785 JCS digest check, independent WASM step replay, and shortest-path confirmation), and `@airlock-nine/snapshots` (Merkle v1 root and local eligibility lookups).
- **`npm run demo:m3`** (`examples/cli-demo/m3-demo.mjs`): Dedicated reproduction of the flagship **M3 (2-of-3 Multisig)** stale-quorum counterexample, guarded correction, and independent evidence replay.

---

## 2. Genuine Failure Example: M3 2-of-3 Multisig (`npm run demo:m3`)

Consider a 2-of-3 multisig proposal starting in membership **epoch `0`** with active signers **`{A, B, C}`** and threshold **`2`**. Qualifying approvals require **both**:
1. Membership in the **current active signer set**, and
2. Approval recorded in the **current membership epoch**.

If `A` and `B` approve in epoch `0` and a signer rotation then replaces `A` with `D` (advancing to **epoch `1`**, active set **`{B, C, D}`**), the state contains:
- **Stored approvals:** `2` (`A@ep0`, `B@ep0`)
- **Historical approvers retaining active membership:** `1` (`B`)
- **Current-epoch qualifying approvals:** `0` / `2` required

The teaching model (`m3-teaching`) checks only the raw stored approval count (`2 >= 2`) and executes illegally. Breadth-first search discovers the shortest 4-step counterexample (`approve_A → approve_B → rotate_replace_A → execute`) in `229` states and `302` transitions, violating `M3_QUALIFYING_QUORUM`.

The guarded model (`m3-guarded`) clears all prior-epoch approvals on rotation and enforces `qualifyingVotes >= 2` (`PASS` across `80` states and `120` transitions).

Actual output from `npm run demo:m3`:

```text
[1] Teaching Model (m3-teaching) — Stale-Quorum Counterexample
    verdict=FAIL  states=229  transitions=302  invariant=M3_QUALIFYING_QUORUM  depth=4
    Counterexample trace:
      Step 0 (init            ): epoch=0 members={A,B,C} status=Live votes=[none] stored=0 activeHistorical=0 qualifying=0/2 invariant=OK
      Step 1 (approve_A       ): epoch=0 members={A,B,C} status=Live votes=[A@ep0] stored=1 activeHistorical=1 qualifying=1/2 invariant=OK
      Step 2 (approve_B       ): epoch=0 members={A,B,C} status=Live votes=[A@ep0, B@ep0] stored=2 activeHistorical=2 qualifying=2/2 invariant=OK
      Step 3 (rotate_replace_A): epoch=1 members={B,C,D} status=Live votes=[A@ep0, B@ep0] stored=2 activeHistorical=1 qualifying=0/2 invariant=OK
      Step 4 (execute         ): epoch=1 members={B,C,D} status=Executed votes=[A@ep0, B@ep0] stored=2 activeHistorical=1 qualifying=0/2 invariant=VIOLATED

    Post-rotation quorum breakdown (Epoch 1, Active = {B, C, D}, Threshold = 2):
      - Stored approvals:                         2 (A@ep0, B@ep0)
      - Historical approvers retaining membership: 1 (B)
      - Current-epoch qualifying approvals:        0 / 2 required

[2] Guarded Model (m3-guarded) — Current-Epoch Quorum Enforced
    verdict=PASS  states=80  transitions=120  maxStateDepth=5  rawVerifyDepth=5
    Rotation clears all prior-epoch approvals; execute requires >= 2 active current-epoch approvals.

[3] Portable Evidence & Independent Replay (@al9/evidence)
    bundleDigest:  fabb69f749412ace1aa359ed8488ebabd73d00e19c2c0ce16d9e483887141bcb
    replayStatus:  REPLAY_VERIFIED
    shortestPath:  SHORTEST_PATH_CONFIRMED
```

---

## 3. Scope and Limitations

- **Finite-State Model Scope Only:** Verification applies strictly to declared finite-state models, domains, and modeling assumptions. A `PASS` verdict does **not** prove deployed smart-contract bytecode correctness, account layout safety, CPI behavior, or production security.
- **Teaching Variants Are Deliberately Faulty:** `*-teaching` models omit specific guards to demonstrate deterministic counterexample discovery and replay.
- **Strict Non-False-Pass Discipline:** State/edge/depth exhaustion (`INCONCLUSIVE`), wall-time timeout (`INCONCLUSIVE`), user cancellation (`CANCELLED`), and trap/digest failures (`ERROR`) are never reported as `PASS`.
- **No Claim of Completed Security Audit:** Neither this repository nor its experimental Solana programs have undergone an independent third-party security audit.
- **Benchmark Boundaries:** Any historical synthetic benchmark (such as a `7.23 ms` precompiled synthetic 100k-state Chromium DAG run) applies solely to its documented workload, environment, and execution mode; it must not be generalized to custom Mode B authoring, all browsers, all models, or Solana execution. See [docs/BENCHMARK-METHODOLOGY.md](docs/BENCHMARK-METHODOLOGY.md) and [docs/KNOWN-LIMITATIONS.md](docs/KNOWN-LIMITATIONS.md).

---

## 4. Reference Models (`M0`–`M7`)

Mode A (`@al9/engine`) ships 16 freestanding, zero-import WebAssembly modules (`416.6 KiB` gzipped total) covering 8 protocol abstractions (`M0`–`M7`) in `guarded` (`PASS`) and `teaching` (`FAIL`) variants:

> **Surface Boundary:** A local checkout includes all 16 models (`M0`–`M7`), `@al9/cli`, `@al9/sdk`, `action.yml`, the model template/validator, and interop/conformance harnesses; no packages are published to npm yet (checkout/local only), and hosted interactive web demos currently cover `M0`–`M3`.

| Model | Guarded (`PASS`) | Teaching (`FAIL`) | Shortest Teaching Counterexample |
|---|---|---|---|
| **M0 · Two-Door Airlock** | `3` states / `4` transitions (`m0-guarded`) | `4` states / `6` transitions (`m0-teaching`) | `M0_MUTUAL_EXCLUSION` (depth 2): `open_inner → open_outer` |
| **M1 · Escrow Release** | `4` states / `3` transitions (`m1-guarded`) | `5` states / `4` transitions (`m1-teaching`) | `M1_MUTUAL_EXCLUSION` (depth 2): `release_one → refund_remaining` |
| **M2 · Timelock Expiry** | `50` states / `94` transitions (`m2-guarded`) | `13` states / `16` transitions (`m2-teaching`) | `M2_UNLOCK_TIME` (depth 1): `withdraw_by_A` at `slot 0 < unlockSlot 2` |
| **M3 · 2-of-3 Multisig** | `80` states / `120` transitions (`m3-guarded`) | `229` states / `302` transitions (`m3-teaching`) | `M3_QUALIFYING_QUORUM` (depth 4): `approve_A → approve_B → rotate_replace_A → execute` (`0` epoch-1 qualifying approvals) |
| **M4 · Token Vesting** | `30` states / `42` transitions (`m4-guarded`) | `16` states / `17` transitions (`m4-teaching`) | `M4_VESTING_CAP` (depth 3): `revoke → tick → claim_one` (post-revocation claim exceeds frozen cap `0`) |
| **M5 · Governance Proposal Lifecycle** | `12` states / `13` transitions (`m5-guarded`) | `14` states / `14` transitions (`m5-teaching`) | `M5_NO_EXECUTE_CANCELLED` (depth 6): `open_voting → cast_vote → cast_vote → close_and_queue → cancel → execute` |
| **M6 · Revision-Bound Deployment Approval** | `6` states / `6` transitions (`m6-guarded`) | `8` states / `8` transitions (`m6-teaching`) | `M6_REVISION_BOUND_APPROVAL` (depth 3): `approve_rev1 → edit_to_rev2 → deploy` (deploys `rev2` under stale `rev1` approval) |
| **M7 · Autonomous Agent Permissions** | `10` states / `15` transitions (`m7-guarded`) | `14` states / `18` transitions (`m7-teaching`) | `M7_ACTIVE_SCOPE_ONLY` (depth 3): `cache_privileged_grant → narrow_revoke_privileged → exec_privileged_tool` |

See [docs/REFERENCE-MODELS.md](docs/REFERENCE-MODELS.md) for complete state domains, transition guards, invariants, and exclusions.

---

## 5. Architecture Overview

Airlock Core separates curated precompiled verification (Mode A) from optional browser-native authoring (Mode B), unified by a single portable evidence schema (`al9.evidence-bundle.v1`):

```mermaid
flowchart LR
  A["Mode A: @al9/engine<br/>Precompiled Freestanding WASM"] --> E["@al9/evidence<br/>al9.evidence-bundle.v1 (RFC 8785 JCS)"]
  B["Mode B: @al9/authoring<br/>Blood Frontend + BIR Bytecode VM + AL9VFS1"] --> E
  E --> R["Independent Replay<br/>WASM Step Driver / Local Recompilation"]
  S["@airlock-nine/snapshots<br/>Deterministic Merkle v1 (al9.merkle.v1)"] -. "Optional Devnet Reference" .-> SOL["solana/ (Unaudited, Devnet/Localnet Only)"]
```

| Path | Package | Role |
|---|---|---|
| `packages/engine/` | `@al9/engine` | Mode A curated Blood `v0.0.24` WASM modules (`M0`–`M7`), `al9-engine-v1` runtime, Web Worker client, Python/JS reference oracles |
| `packages/authoring/` | `@al9/authoring` | Mode B Blood `v0.0.24` compiler/BIR VM runtime, `AL9VFS1` pack, desktop capability gate, Tier-2 installer, 7 starter templates |
| `packages/evidence/` | `@al9/evidence` | Zero-dependency `al9.evidence-bundle.v1` schema, strict JSON parser, RFC 8785 JCS canonicalization, Mode A/B independent replay |
| `packages/snapshots/` | `@airlock-nine/snapshots` | Deterministic synthetic snapshot generator, Merkle Format v1 (`al9.merkle.v1`), 7-state local eligibility client |
| `packages/cli/` | `@al9/cli` | Standalone offline CLI (`airlock`) for Mode A verification, canonical evidence export, independent replay, and reporting |
| `packages/sdk/` | `@al9/sdk` | Zero-dependency TypeScript/ESM SDK for Mode A verification, evidence replay, summarization, and trace conformance hooks |
| `action.yml` | GitHub Action | Composite GitHub Action running offline `@al9/cli` checks, evidence export, and replay in CI workflows |
| `models/` | Reference Models (`M4`–`M7`) | `al9.model-package.v1` packages (`M4`–`M7`) with WASM-generated evidence bundles and reference explorer parity tests |
| `templates/model-template/` + `tools/model-template/` | Model Template & Validator | `al9.model-package.v1` starter scaffold and offline manifest/evidence/replay validator (`npm run validate:model`) |
| `tools/interop/` | ITF Interop Harness | Informal Trace Format (ITF) export/import and cross-language (Node.js/Python/Rust) RFC 8785 JCS & corpus parity checks |
| `tools/conformance/` | TS Conformance Harness | TypeScript implementation-to-model trace conformance runner (`npm run test:conformance`) |
| `examples/cli-demo/` | Standalone CLI Demos | Zero-dependency Node.js demonstrations (`demo.mjs` and `m3-demo.mjs`) |
| `solana/` | Experimental Solana Programs | Anchor `0.32.1` programs (`airlock_registry`, `airlock_merkle_drop`), localnet tests, read-only Devnet inspectors (`audited: false`) |
| `docs/` | Technical Documentation | Architecture, API reference, reference models, authoring, browser matrix, benchmarks, reproducibility (CC-BY-4.0) |

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for trust boundaries and module details.

---

## 6. Evidence and Independent Replay

Every verification run can be exported as a canonical `al9.evidence-bundle.v1` JSON document canonicalized with **RFC 8785 (JCS)** and hashed with **SHA-256** (`specDigest`, `witnessDigest`, `bundleDigest`, etc.). Non-deterministic execution telemetry (`solveMs`, timestamps, memory) is isolated under `nonDeterministicObservation` and excluded from all deterministic digests.

Any third party can validate and replay a bundle offline with `@al9/evidence`:
- **Mode A (`FAIL`):** Replays every witness step through the pinned WASM `model_step` / `model_check_state` exports (`REPLAY_VERIFIED`) and optionally confirms shortest-path minimality (`SHORTEST_PATH_CONFIRMED`).
- **Mode A (`PASS`):** Re-executes exhaustive exploration (`PASS_RECHECKED`); incomplete runs (`INCONCLUSIVE`, `CANCELLED`) yield `INCOMPLETE_UNVERIFIED`.
- **Mode B:** Recompiles and re-runs the embedded Blood source locally to detect forged verdicts or tampered witnesses.

See [docs/EVIDENCE-FORMAT.md](docs/EVIDENCE-FORMAT.md).

---

## 7. Browser Authoring and Runtime Distinctions

| Dimension | Mode A — Curated Precompiled (`@al9/engine`) | Mode B — Browser-Native Authoring (`@al9/authoring`) |
|---|---|---|
| **Execution Model** | Ahead-of-time compiled freestanding `wasm32-unknown-unknown` (`--opt z`, `--max-memory=67108864`) | Blood `v0.0.24` K2 frontend + BIR lowerer + **BIR Bytecode VM** (`blood.eval`) over `AL9VFS1` (`std` 387 files + `pkg/verify 0.1.0` 17 files) |
| **In-Browser AOT `.wasm` Emission** | N/A (precompiled offline) | **Not supported** (native driver requires POSIX `dladdr` + `clang`/`wasm-ld`) |
| **Host Imports** | `0` host imports | `0` host imports, `0` C stubs |
| **Payload Size (Gzip)** | `24.8–28.0 KiB` per model (`416.6 KiB` total for all 16) | `11.05 MB` combined (`browser-compiler.wasm` + `stdlib-verify-v0.0.24.vfs`, built locally) |
| **Target State Envelope** | Up to `100,000` states / `1,000,000` edges | `1,000–5,000` states (hard max `5,000`) |
| **Memory Footprint** | `1.31–1.38 MiB` (`M0`–`M3`) to `~40 MiB` (`100k` wide); `64 MiB` cap | `328–333 MiB` baseline VFS; up to `581 MiB` at `5,000` states |
| **Platform Policy** | Desktop + Mobile + Node.js 22+ (no `COOP`/`COEP` required) | Desktop-only (`>= 768px`, `>= 4 GiB` device memory) + Node.js 22+ |

See [docs/BROWSER-INTEGRATION.md](docs/BROWSER-INTEGRATION.md) and [docs/MODEL-AUTHORING.md](docs/MODEL-AUTHORING.md).

---

## 8. Reproducibility and Validation

Airlock Core separates verification into three explicit developer paths:

### Path A — Offline Demonstration (Node.js 22+ only)
```bash
npm run demo       # M0 airlock + portable evidence + synthetic snapshot
npm run demo:m3    # M3 2-of-3 multisig 4-step counterexample + guarded PASS + replay
```

### Path B — Distributed Artifact Validation (Offline; Node.js 22+ & Python 3.9+ stdlib)
Validates hygiene, all four `SHA256SUMS` manifests, `@al9/evidence` (28 tests), `@al9/engine` offline WASM + Python/JS oracle parity + M3 regression, `@airlock-nine/snapshots` (9 tests), and both CLI demos — with zero external toolchain downloads:
```bash
npm run validate:artifacts
```

### Path C — Complete Source Reproduction (Pinned Blood `v0.0.24` + `wasi-sdk-35.0` + Network)
Fetches and SHA-256-verifies pinned toolchains outside Git, verifies byte-exact Mode A rebuilds, and builds/tests the gitignored Mode B artifacts (`browser-compiler.wasm` and `stdlib-verify-v0.0.24.vfs`):
```bash
bash scripts/fetch-toolchains.sh --with-source
npm run test:engine:rebuild
(cd packages/engine && bash ./scripts/build.sh && sha256sum -c SHA256SUMS)
sh packages/authoring/scripts/build.sh
npm run test:authoring
```

See [docs/QUICKSTART.md](docs/QUICKSTART.md) and [docs/REPRODUCIBILITY.md](docs/REPRODUCIBILITY.md) for OS/architecture support, pins, and cache layout.

---

## 9. Experimental Solana Components

The optional `solana/` directory contains two Anchor `0.32.1` reference programs:
- **`airlock_registry`**: Commits canonical RFC 8785 specification and witness digests on Solana Devnet (`establishesModelTruth: false`).
- **`airlock_merkle_drop`**: Demonstrates Merkle Format v1 (`al9.merkle.v1`) claim verification against a disposable synthetic Devnet SPL test mint (`AL9-SYNTH-TEST-S1`, zero monetary value).

**Explicit Boundaries:**
- Both programs are **experimental and unaudited** (`audited: false`).
- **Localnet and Solana Devnet only** (`mainnetAuthorized: false`); no mainnet deployment is authorized.
- No real rewards, distributions, or wallet connections are required to use Airlock Core.
- Optional Node.js Solana client lockfiles (`solana/clients/*/package-lock.json`) transitively reference `rpc-websockets@9.3.10` (`LGPL-3.0-only`, via `@solana/web3.js@1.98.2`) and carry upstream `@coral-xyz/anchor@0.32.1` / `@solana/web3.js` v1 transitive advisories that require a future `@solana/kit` framework migration; none of these packages are vendored into this repository, and all six core workspace packages remain strictly zero-dependency.

See [solana/README.md](solana/README.md) and [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).

---

## 10. Technical Documentation Index

- [docs/QUICKSTART.md](docs/QUICKSTART.md) — Path A, B, and C onboarding commands
- [docs/REFERENCE-MODELS.md](docs/REFERENCE-MODELS.md) — `M0`–`M7` specifications, invariants, and exclusions
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — System architecture, Mode A vs Mode B, verdict discipline
- [docs/API-REFERENCE.md](docs/API-REFERENCE.md) — Public ES module APIs for core packages
- [docs/CLI-REFERENCE.md](docs/CLI-REFERENCE.md) — `@al9/cli` commands, options, and exit code contract
- [docs/SDK-REFERENCE.md](docs/SDK-REFERENCE.md) — `@al9/sdk` TypeScript/ESM API and trace conformance hooks
- [docs/GITHUB-ACTION.md](docs/GITHUB-ACTION.md) — `action.yml` CI integration, inputs, outputs, and examples
- [docs/EVIDENCE-FORMAT.md](docs/EVIDENCE-FORMAT.md) — `al9.evidence-bundle.v1`, RFC 8785 JCS, and replay semantics
- [docs/MODEL-AUTHORING.md](docs/MODEL-AUTHORING.md) — Writing Blood `v0.0.24` + `pkg/verify 0.1.0` models
- [docs/MODEL-TEMPLATE.md](docs/MODEL-TEMPLATE.md) — `al9.model-package.v1` package structure and validator
- [docs/ITF-INTEROPERABILITY.md](docs/ITF-INTEROPERABILITY.md) — Informal Trace Format (ITF) adapter and cross-language verification
- [docs/TS-CONFORMANCE.md](docs/TS-CONFORMANCE.md) — TypeScript implementation trace conformance testing
- [docs/BROWSER-INTEGRATION.md](docs/BROWSER-INTEGRATION.md) — Worker integration, desktop gating, compatibility matrix
- [docs/SNAPSHOT-FORMAT.md](docs/SNAPSHOT-FORMAT.md) — Deterministic snapshot pipeline and Merkle v1 format
- [docs/BENCHMARK-METHODOLOGY.md](docs/BENCHMARK-METHODOLOGY.md) — Separated Mode A/B and Native/Node/Browser benchmarks
- [docs/KNOWN-LIMITATIONS.md](docs/KNOWN-LIMITATIONS.md) — Toolchain maturity, AOT NO-GO, non-audit boundaries
- [docs/REPRODUCIBILITY.md](docs/REPRODUCIBILITY.md) — Pinned toolchains, SHA-256 verification, and source rebuilds
- [docs/PACKAGE-INVENTORY.md](docs/PACKAGE-INVENTORY.md) — Package ownership, build inputs, format versions, `SHA256SUMS`, and rollback procedure
- [docs/RELEASE-PROCESS.md](docs/RELEASE-PROCESS.md) — Semantic versioning, compatibility matrix, and offline release/rollback rehearsal
- [docs/CONTRIBUTOR-GUIDE.md](docs/CONTRIBUTOR-GUIDE.md) — Issue triage, format-change proposals, review roles, onboarding timings, and starter tasks

---

## 11. Contributing and Responsible Disclosure

- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) (Apache-2.0 inbound=outbound, DCO `Signed-off-by`, scientific integrity standards) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- **Security & Responsible Disclosure:** Report vulnerabilities privately to `hello@airlocknine.com` (or via GitHub Security Advisories when enabled for public releases). See [SECURITY.md](SECURITY.md) for scope and explicit non-guarantees.

---

## 12. Licensing and Acknowledgements

- **Source Code:** [Apache License 2.0](LICENSE) (`Copyright 2026 Airlock Nine Contributors`, `https://github.com/proofofprompt`).
- **Technical Documentation (`docs/`):** [Creative Commons Attribution 4.0 International (CC-BY-4.0)](LICENSE-DOCS). Code snippets embedded in documentation are licensed under [Apache-2.0](LICENSE).
- **Brand & Trademarks:** Reserved under [TRADEMARK.md](TRADEMARK.md) (contact: `hello@airlocknine.com`).
- **Third-Party Attribution & SBOM:** Built with [Blood `v0.0.24`](https://github.com/anomalyco/blood) (MIT) and [`wasi-sdk-35.0`](https://github.com/WebAssembly/wasi-sdk) (Apache-2.0 WITH LLVM-exception). Full notices and SPDX 2.3 inventory are in [NOTICE](NOTICE), [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt), and [SBOM.spdx.json](SBOM.spdx.json).
