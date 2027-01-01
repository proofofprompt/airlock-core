# Airlock Core

[![License: Apache-2.0](https://img.shields.io/badge/code%20license-Apache--2.0-blue.svg)](LICENSE)
[![Docs: CC-BY-4.0](https://img.shields.io/badge/docs%20license-CC--BY--4.0-lightgrey.svg)](LICENSE-DOCS)
[![Node.js >= 22](https://img.shields.io/badge/node-%3E%3D22.0.0-brightgreen.svg)](package.json)
[![Zero Runtime Dependencies](https://img.shields.io/badge/runtime%20deps-0-informational.svg)](package.json)

**Live Demo & Docs:** [Project Site](https://core.airlocknine.com) · [Documentation](https://docs.airlocknine.com) · [Interactive Browser Workbench](https://docs.airlocknine.com/models/) · [90-Day Roadmap](ROADMAP.md)

---

## 1. What Airlock Core Does

**Find state-machine bugs before they ship — and hand reviewers proof they can replay offline.**

Airlock Core explores finite-state protocol and workflow models, finds shortest counterexamples when invariants break, and packages results into canonical, independently replayable evidence bundles (`al9.evidence-bundle.v1`).

- **Built for any systems developer:** Whether you are checking AI agent permission boundaries, revision-bound deployment approvals, distributed coordination state machines, or Rust/Solana authorization flows, Airlock Core models state transitions and invariants with **zero crypto prerequisites**.
- **Zero-friction local execution:** Node.js `22+` only for offline demos, CLI, SDK, and artifact validation. **Zero runtime dependencies.** No `npm install`. No wallet. No token. No backend. No telemetry.
- **Permissively licensed:** [Apache-2.0](LICENSE) for code, [CC-BY-4.0](LICENSE-DOCS) for technical documentation.

---

## 2. Try It in the Browser or Locally in Under 5 Minutes

### Try Live in Your Browser (Zero Setup)
- **Project Overview:** [https://core.airlocknine.com](https://core.airlocknine.com)
- **Interactive Browser Workbench:** [https://docs.airlocknine.com/models/](https://docs.airlocknine.com/models/) (run all 16 curated `M0`–`M7` variants in-browser, including `M6` deployment approval and `M7` agent permissions, inspect counterexample traces, and export canonical evidence bundles, or replay locally via Node.js `22+`)
- **Online Documentation:** [https://docs.airlocknine.com](https://docs.airlocknine.com)

### Run Locally (Node.js 22+, Offline After Clone)

```bash
git clone https://github.com/proofofprompt/airlock-core.git
cd airlock-core

# Reproduce the 4-step M3 stale-quorum failure, guarded PASS, and independent replay
npm run demo:m3

# Validate hygiene, all 4 SHA256SUMS manifests, core offline tests, and both demos
npm run validate:artifacts
```

You can also run the M0 end-to-end walkthrough (`npm run demo`) or the full offline repository test suite (`npm run test:all`).

### Verified Clean-Checkout Timings (Path A & Path B, Offline After `git clone`)

| Platform (OS / Arch) | Runtime | `npm run demo:m3` (Path A) | `npm run demo` (Path A) | `npm run validate:artifacts` (Path B) |
|---|---|---:|---:|---:|
| **macOS `arm64`** (Apple Silicon native) | Node.js `v22.20.0`, Python `3.9.6` | `0.17s` | `0.25s` | `1.18s` |
| **Linux `arm64`** (Docker `node:22-bookworm-slim`, `aarch64`) | Node.js `v22.24.0`, Python `3.11.2` | `0.134s` | `0.364s` | `1.189s` |
| **Linux `x86_64`** (Docker `node:22-bookworm-slim`, `--platform linux/amd64` emulated on Apple Silicon) | Node.js `v22.24.0`, Python `3.11.2` | `1.142s` | `1.698s` | `6.236s` |

*(Zero network calls after `git clone`. Only directly measured platforms are reported; untested platforms — including Intel macOS, Windows 11, and WSL2 — are not inferred.)*

---

## 3. Reproduce a Meaningful Failure: M3 Stale-Quorum Bug (`npm run demo:m3`)

Consider a 2-of-3 approval workflow starting in membership **epoch `0`** with active signers **`{A, B, C}`** and threshold **`2`**. A qualifying approval must satisfy **both** conditions:

1. The signer belongs to the **current active signer set**, and
2. The approval was recorded in the **current membership epoch**.

Suppose `A` and `B` approve in epoch `0`, and a signer rotation then replaces `A` with `D` — advancing to **epoch `1`** with active set **`{B, C, D}`**:

- **Stored approvals:** `2` (`A@ep0`, `B@ep0`)
- **Historical approvers retaining active membership:** `1` (`B`)
- **Current-epoch qualifying approvals:** `0` / `2` required

In the deliberately faulty teaching model (`m3-teaching`), `execute` checks only the raw stored approval count (`2 >= 2`). Breadth-first search explores `229` states and `302` transitions to discover the shortest 4-step counterexample (`approve_A → approve_B → rotate_replace_A → execute`) violating `M3_QUALIFYING_QUORUM`.

In the guarded model (`m3-guarded`), rotation clears all prior-epoch approvals and `execute` requires at least `2` active current-epoch approvals (`PASS` across `80` states and `120` transitions).

### Actual Output (`npm run demo:m3`)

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

Every run exports a canonical **RFC 8785 (JCS)** JSON bundle (`al9.evidence-bundle.v1`) whose deterministic digests (`bundleDigest: fabb69f749412ace1aa359ed8488ebabd73d00e19c2c0ce16d9e483887141bcb`) exclude volatile timing and memory telemetry. Any reviewer can replay the witness steps independently against the pinned WebAssembly module (`REPLAY_VERIFIED`) and confirm shortest-path minimality (`SHORTEST_PATH_CONFIRMED`).

---

## 4. Your First Modification

### Track A — Zero-Toolchain Edit & Verify (Offline, ~2 Minutes)

**Prerequisites:** Node.js `>= 22.0.0` and Python `>= 3.9` (stdlib only). No compiler download required.

Test a common "almost-fixed" mistake in M3: what happens if rotation clears **only** the evicted signer's vote (`rep`) instead of clearing **all** prior-epoch votes?

1. Run the independent Python reference oracle ([packages/engine/reference/oracle.py](packages/engine/reference/oracle.py)) on the guarded baseline:
   ```bash
   python3 -c '
   import packages.engine.reference.oracle as o
   res = o.explore_bfs(o.make_m3(guarded=True), mode="check_on_pop")
   print(res["verdict"], res["discoveredStates"], res["examinedEdges"])
   '
   ```
   Expected: `PASS 80 120`.
2. Test an unguarded "partial-clear" variant where rotation clears only the replaced signer `rep` and `execute` still counts raw stored approvals:
   ```bash
   python3 -c '
   import packages.engine.reference.oracle as o
   spec = o.make_m3(guarded=False)
   orig_step = spec.step_fn
   def partial_clear_step(s, act):
       ns = orig_step(s, act)
       if ns is not None and act.startswith("rotate_replace_"):
           rep = act.split("_")[2]
           ns[f"voteEpoch{rep}"] = None
       return ns
   mut = o.OracleSpec(**{**spec.__dict__, "step_fn": partial_clear_step})
   res = o.explore_bfs(mut, mode="check_on_pop")
   print(res["verdict"], res["violatedInvariantId"], res["witnessActions"])
   '
   ```
   Expected: `FAIL M3_QUALIFYING_QUORUM ['approve_A', 'approve_B', 'rotate_replace_C', 'execute']`.
   Because `rotate_replace_C` evicts unvoted signer `C`, **both** `A@ep0` and `B@ep0` survive rotation untouched (`2` stored approvals, `2` retained historical members, **`0`** current-epoch qualifying approvals) — demonstrating why clearing only the evicted signer is insufficient.
3. To add a permanent regression test in JavaScript (for example, in `packages/evidence/test/run-tests.mjs`), edit the test file and run `npm run test:evidence`. If you modify any file listed in a package's `SHA256SUMS`, regenerate that manifest per [CONTRIBUTING.md](CONTRIBUTING.md) and confirm `npm run validate:artifacts` passes.

### Track B — Modifying a Mode B Blood Model (Path C Local Build)

**Prerequisites:** `linux-x86_64`, `linux-arm64`, or `macos-arm64` with outbound HTTPS to GitHub, `~4.7 GiB` peak RAM, `~1.5 GiB` disk in `/tmp/airlock-core-toolchains`, and `~9–16 min` first-time build for `browser-compiler.wasm`.

1. Fetch pinned toolchains and build the gitignored Mode B binaries locally:
   ```bash
   bash scripts/fetch-toolchains.sh --with-source
   sh packages/authoring/scripts/build.sh
   npm run test:authoring
   ```
2. Open [packages/authoring/templates/bounded-edge-template.blood](packages/authoring/templates/bounded-edge-template.blood) and change `enforce_pause: true` to `enforce_pause: false` (or tighten `explore_bounded(m, 2000u64, 10000u64, 256u64)` to `5u64` edges to trigger `INCONCLUSIVE / MAX_EDGES`).
3. Re-run `npm run test:authoring` to observe the `FAIL` witness (`pause → withdraw_small`) or `INCONCLUSIVE / MAX_EDGES` bound enforcement.

---

## 5. Integrate & Experiment

Airlock Core provides a complete offline toolkit for CLI workflows, TypeScript applications, CI pipelines, custom models, and trace interoperability — all with zero third-party runtime dependencies.

### Developer Interfaces & Quick Commands

| Capability | Entrypoint / Location | Quick Command / Usage | Documentation |
|---|---|---|---|
| **Standalone CLI (`@al9/cli`)** | [packages/cli/bin/airlock.mjs](packages/cli/bin/airlock.mjs) | `node packages/cli/bin/airlock.mjs check m3-teaching m3-guarded --json` | [docs/CLI-REFERENCE.md](docs/CLI-REFERENCE.md) |
| **TypeScript SDK (`@al9/sdk`)** | `packages/sdk/` ([package.json](packages/sdk/package.json)) | `checkModel()`, `replayBundle()`, `replayBundleJson()`, `listCuratedModels()` | [docs/SDK-REFERENCE.md](docs/SDK-REFERENCE.md) |
| **GitHub Action** | [action.yml](action.yml), [examples/github-action/verify-pr.yml](examples/github-action/verify-pr.yml) | Offline PR verification (`contents: read`), SHA-pinned, downloadable evidence | [docs/GITHUB-ACTION.md](docs/GITHUB-ACTION.md) |
| **Model Template (`al9.model-package.v1`)** | `templates/model-template/`, `models/` | `npm run validate:model -- templates/model-template/example-m0` | [docs/MODEL-TEMPLATE.md](docs/MODEL-TEMPLATE.md) |
| **M6 & M7 Integration Walkthroughs** | `models/`, `tools/conformance/` | End-to-end deployment-approval (`M6`) & agent-permission (`M7`) guides | [docs/M6-M7-INTEGRATION-WALKTHROUGHS.md](docs/M6-M7-INTEGRATION-WALKTHROUGHS.md) |
| **Synthetic TS Conformance** | `tools/conformance/` | `npm run test:conformance` (maps model actions to TS operations) | [docs/TS-CONFORMANCE.md](docs/TS-CONFORMANCE.md) |
| **Evidence v1 & ITF Interop** | `packages/evidence/`, `tools/interop/` | `npm run test:evidence && npm run test:interop` (RFC 8785 JCS + ITF) | [docs/EVIDENCE-FORMAT.md](docs/EVIDENCE-FORMAT.md), [docs/ITF-INTEROPERABILITY.md](docs/ITF-INTEROPERABILITY.md) |
| **90-Day Roadmap** | [ROADMAP.md](ROADMAP.md) | Open protocol plan, model library, stewardship, and Day 90 scorecard | [ROADMAP.md](ROADMAP.md) |

### Reference Models (`M0`–`M7`, Mode A Precompiled WASM)

Mode A (`@al9/engine`) ships 16 freestanding, zero-import WebAssembly modules (`24.8–28.0 KiB` gzip each; `211.1 KiB` total for `M0`–`M3`, `416.6 KiB` total for `M0`–`M7`). All 16 curated variants (`M0`–`M7`) run both in the hosted browser workbench (`https://docs.airlocknine.com/models/`) and locally via `@al9/cli` and `@al9/sdk` (with `M4`–`M7` `al9.model-package.v1` manifests validated via `npm run test:models`):

| Model | Guarded (`PASS`) | Teaching (`FAIL`) | Shortest Teaching Counterexample |
|---|---|---|---|
| **M0 · Two-Door Airlock** | `3` states / `4` edges | `4` states / `6` edges | `M0_MUTUAL_EXCLUSION` (depth 2): `open_inner → open_outer` |
| **M1 · Escrow Release** | `4` states / `3` edges | `5` states / `4` edges | `M1_MUTUAL_EXCLUSION` (depth 2): `release_one → refund_remaining` |
| **M2 · Timelock Expiry** | `50` states / `94` edges | `13` states / `16` edges | `M2_UNLOCK_TIME` (depth 1): `withdraw_by_A` at `slot 0 < unlockSlot 2` |
| **M3 · 2-of-3 Multisig** | `80` states / `120` edges | `229` states / `302` edges | `M3_QUALIFYING_QUORUM` (depth 4): `approve_A → approve_B → rotate_replace_A → execute` |
| **M4 · Token Vesting** | `30` states / `42` edges | `16` states / `17` edges | `M4_VESTING_CAP` (depth 3): `revoke → tick → claim_one` |
| **M5 · Governance Proposal** | `12` states / `13` edges | `14` states / `14` edges | `M5_NO_EXECUTE_CANCELLED` (depth 6): `open_voting → cast_vote → cast_vote → close_and_queue → cancel → execute` |
| **M6 · Revision-Bound Deploy** | `6` states / `6` edges | `8` states / `8` edges | `M6_REVISION_BOUND_APPROVAL` (depth 3): `approve_rev1 → edit_to_rev2 → deploy` |
| **M7 · Agent Permissions** | `10` states / `15` edges | `14` states / `18` edges | `M7_ACTIVE_SCOPE_ONLY` (depth 3): `cache_privileged_grant → narrow_revoke_privileged → exec_privileged_tool` |

See [docs/REFERENCE-MODELS.md](docs/REFERENCE-MODELS.md) for complete state domains, transition guards, invariants, and exclusions.

### Architecture: Mode A vs. Mode B

```mermaid
flowchart LR
  A["Mode A: @al9/engine<br/>Precompiled Freestanding WASM"] --> E["@al9/evidence<br/>al9.evidence-bundle.v1 (RFC 8785 JCS)"]
  B["Mode B: @al9/authoring<br/>Blood Frontend + BIR Bytecode VM + AL9VFS1"] --> E
  E --> R["Independent Replay<br/>CLI / SDK / GitHub Action / Python Verifier"]
  S["@airlock-nine/snapshots<br/>Deterministic Merkle v1 (al9.merkle.v1)"] -. "Optional Devnet Reference" .-> SOL["solana/ (Unaudited, Devnet/Localnet Only)"]
```

| Dimension | Mode A — Curated Precompiled (`@al9/engine`) | Mode B — Browser-Native Authoring (`@al9/authoring`) |
|---|---|---|
| **Execution Model** | AOT freestanding `wasm32-unknown-unknown` (`--opt z`, `--max-memory=67108864`) | Blood `v0.0.24` K2 frontend + BIR lowerer + **BIR Bytecode VM** (`blood.eval`) over `AL9VFS1` |
| **In-Browser AOT `.wasm` Emission** | N/A (precompiled offline) | **Not supported** (native driver requires POSIX `dladdr` + `clang`/`wasm-ld`) |
| **Host Imports** | `0` host imports | `0` host imports, `0` C stubs |
| **Payload Size (Gzip)** | `24.8–28.0 KiB` each (`211.1 KiB` total for `M0`–`M3`; `416.6 KiB` for `M0`–`M7`) | `11.05 MB` combined (`browser-compiler.wasm` + `stdlib-verify-v0.0.24.vfs`, built locally) |
| **State Envelope** | Up to `100,000` states / `1,000,000` edges (`64 MiB` memory cap) | `1,000–5,000` states (hard max `5,000`; `328–581 MiB` linear memory) |
| **Platform Policy** | Desktop + Mobile + Node.js `22+` (no `COOP`/`COEP` required) | Desktop-only (`>= 768px`, `>= 4 GiB` RAM) + Node.js `22+` |

### Validation Paths (A / B / C)

- **Path A (Offline Demos — Node.js `22+`):** `npm run demo` and `npm run demo:m3`.
- **Path B (Offline Artifact Validation — Node.js `22+` & Python `3.9+`):** `npm run validate:artifacts` (hygiene, 4 `SHA256SUMS` manifests, `@al9/evidence`, `@al9/engine`, `@airlock-nine/snapshots`, both demos; skips Mode B if local binaries are absent) and `npm run test:all` (adds CLI, SDK, GitHub Action, model template, `M4`–`M7`, ITF interop, and TS conformance suites).
- **Path C (Full Source Reproduction — Pinned Blood `v0.0.24` + `wasi-sdk-35.0` + Network):** See [docs/QUICKSTART.md](docs/QUICKSTART.md) and [docs/REPRODUCIBILITY.md](docs/REPRODUCIBILITY.md).

---

## 6. Honest Scope & Limitations

- **Finite-State Model Scope Only (Not a Bytecode Audit):** A `PASS` verdict proves only that the declared finite-state model satisfies its invariants within its bounded state domain and modeling assumptions. It does **not** audit deployed smart-contract bytecode, Rust/Anchor account layouts, CPI behavior, compute units, or production infrastructure.
- **Teaching Variants Are Deliberately Faulty:** `*-teaching` models omit specific guards to demonstrate deterministic counterexample discovery and replay.
- **Strict Non-False-Pass Discipline:** State/edge/depth exhaustion (`INCONCLUSIVE`), wall-time timeout (`INCONCLUSIVE`), user cancellation (`CANCELLED`), compiler errors (`COMPILE_ERROR`), and WASM traps/digest rejections (`ERROR` / `DIGEST_REJECTED`) are **never** reported as `PASS`.
- **Untrusted Imports Remain Unverified:** Imported ITF traces are strictly `UNVERIFIED` until independently replayed against a pinned model and engine; single-trace replay never establishes `PASS`.
- **Experimental Solana Directory (`solana/`):** Both Anchor `0.32.1` reference programs (`airlock_registry`, `airlock_merkle_drop`) are **experimental and unaudited** (`audited: false`) and restricted to Localnet/Devnet (`mainnetAuthorized: false`). No wallet, token, or chain interaction is required to use Airlock Core. See [solana/README.md](solana/README.md) and [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).
- **Benchmark & Platform Boundaries:** Measured performance and compatibility figures apply strictly to their documented workload, mode, and environment; untested platforms and unmeasured workloads are never inferred. See [docs/BENCHMARK-METHODOLOGY.md](docs/BENCHMARK-METHODOLOGY.md), [docs/KNOWN-LIMITATIONS.md](docs/KNOWN-LIMITATIONS.md), and [docs/BROWSER-INTEGRATION.md](docs/BROWSER-INTEGRATION.md).

---

## 7. Contributing & Security

We welcome bug reports, clean-checkout platform reports, documentation fixes, test additions, and model proposals.

- **Contributing & Governance:** Read [CONTRIBUTING.md](CONTRIBUTING.md) (Apache-2.0 inbound=outbound, CC-BY-4.0 docs, DCO `git commit -s` sign-off, zero-dependency policy), [docs/CONTRIBUTOR-GUIDE.md](docs/CONTRIBUTOR-GUIDE.md) (issue triage, format-change proposals, review roles, starter tasks), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [ROADMAP.md](ROADMAP.md).
- **Pre-PR Verification:** Run `npm run validate:artifacts` and `npm run test:all` locally before opening a pull request (and `npm run test:authoring` if you built Mode B locally).
- **Private Security Disclosure:** Never post security vulnerabilities (non-false-pass bypasses, digest/replay integrity bypasses, or Solana program bugs) in public issues. Report them privately via [GitHub Private Vulnerability Reporting](https://github.com/proofofprompt/airlock-core/security/advisories/new) or email **`hello@airlocknine.com`** with subject `[SECURITY] airlock-core`. See [SECURITY.md](SECURITY.md) for scope and non-guarantees.

---

## 8. Documentation Index & Licensing

### Complete Documentation Index

- [docs/QUICKSTART.md](docs/QUICKSTART.md) — Path A, B, and C onboarding workflows
- [docs/REFERENCE-MODELS.md](docs/REFERENCE-MODELS.md) — `M0`–`M7` specifications, invariants, and exclusions
- [docs/M6-M7-INTEGRATION-WALKTHROUGHS.md](docs/M6-M7-INTEGRATION-WALKTHROUGHS.md) — End-to-end developer walkthroughs for `M6` (deployment approval) and `M7` (agent permissions)
- [docs/CLI-REFERENCE.md](docs/CLI-REFERENCE.md) — Standalone offline CLI (`airlock`) subcommands and exit-code contract
- [docs/SDK-REFERENCE.md](docs/SDK-REFERENCE.md) — Minimal TypeScript/ESM SDK (`@al9/sdk`) reference
- [docs/GITHUB-ACTION.md](docs/GITHUB-ACTION.md) — Composite GitHub Action inputs, outputs, and hardened PR workflow
- [docs/MODEL-TEMPLATE.md](docs/MODEL-TEMPLATE.md) — `al9.model-package.v1` manifest specification and validator
- [docs/TS-CONFORMANCE.md](docs/TS-CONFORMANCE.md) — Synthetic TypeScript implementation conformance runner (`al9.conformance-report.v1`)
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Mode A vs. Mode B architecture, trust boundaries, and verdict discipline
- [docs/API-REFERENCE.md](docs/API-REFERENCE.md) — Public ES module APIs for the core packages
- [docs/EVIDENCE-FORMAT.md](docs/EVIDENCE-FORMAT.md) — `al9.evidence-bundle.v1`, RFC 8785 JCS, version negotiation, and replay semantics
- [docs/ITF-INTEROPERABILITY.md](docs/ITF-INTEROPERABILITY.md) — Bidirectional Apalache/Quint ITF trace exchange and independent Python verifier
- [docs/MODEL-AUTHORING.md](docs/MODEL-AUTHORING.md) — Writing Blood `v0.0.24` + `pkg/verify 0.1.0` models for Mode B
- [docs/BROWSER-INTEGRATION.md](docs/BROWSER-INTEGRATION.md) — Web Worker integration, desktop gating, and browser compatibility matrix
- [docs/SNAPSHOT-FORMAT.md](docs/SNAPSHOT-FORMAT.md) — Deterministic snapshot pipeline and Merkle Format v1 (`al9.merkle.v1`)
- [docs/BENCHMARK-METHODOLOGY.md](docs/BENCHMARK-METHODOLOGY.md) — Separated Mode A/B and Native/Node/Browser benchmark methodology
- [docs/KNOWN-LIMITATIONS.md](docs/KNOWN-LIMITATIONS.md) — Toolchain maturity, in-browser AOT NO-GO, and non-audit boundaries
- [docs/REPRODUCIBILITY.md](docs/REPRODUCIBILITY.md) — Pinned toolchains, SHA-256 verification, and clean-checkout rebuilds
- [docs/PACKAGE-INVENTORY.md](docs/PACKAGE-INVENTORY.md) — Package ownership, build inputs, format versions, `SHA256SUMS`, and rollback
- [docs/RELEASE-PROCESS.md](docs/RELEASE-PROCESS.md) — Semantic versioning, compatibility matrix, and offline release rehearsal
- [docs/CONTRIBUTOR-GUIDE.md](docs/CONTRIBUTOR-GUIDE.md) — Issue triage, format-change proposals, review roles, and starter tasks

### Licensing & Notices

- **Source Code:** [Apache License 2.0](LICENSE) (`Copyright 2026 Airlock Nine Contributors`, `https://github.com/proofofprompt`).
- **Technical Documentation (`docs/`):** [Creative Commons Attribution 4.0 International (CC-BY-4.0)](LICENSE-DOCS). Code snippets embedded in documentation are licensed under [Apache-2.0](LICENSE).
- **Brand & Trademarks:** Reserved under [TRADEMARK.md](TRADEMARK.md) (contact: `hello@airlocknine.com`).
- **Third-Party Attribution & SBOM:** Built with [Blood `v0.0.24`](https://github.com/anomalyco/blood) (MIT) and [`wasi-sdk-35.0`](https://github.com/WebAssembly/wasi-sdk) (Apache-2.0 WITH LLVM-exception). Full notices and SPDX 2.3 inventory are in [NOTICE](NOTICE), [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt), and [SBOM.spdx.json](SBOM.spdx.json).
