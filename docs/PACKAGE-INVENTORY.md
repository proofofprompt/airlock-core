# Package Inventory, Build Inputs, Format Versions & Rollback

> Licensed under [CC-BY-4.0](../LICENSE-DOCS). Code snippets embedded in this document are licensed under [Apache-2.0](../LICENSE).

This document is the canonical public inventory of all six workspace packages and supporting tooling in Airlock Core: their ownership boundaries, public ES module entrypoints, pinned build inputs, consumers, versioned binary/data formats, `SHA256SUMS` coverage, and tested rollback procedure.

> **Distribution & Surface Boundary:**
> - **Local checkout capabilities:** All 6 workspace packages (`@al9/engine`, `@al9/evidence`, `@al9/authoring`, `@airlock-nine/snapshots`, `@al9/cli`, `@al9/sdk`), all 16 compiled freestanding WASM modules (`M0`–`M7`, guarded + teaching), `action.yml`, `models/` (`M4`–`M7`), `templates/model-template/` + `tools/model-template/`, `tools/interop/`, and `tools/conformance/`.
> - **Published npm packages:** None published yet — all packages are local/checkout-only (rehearsal tooling is strictly offline and non-publishing).
> - **Hosted interactive demos:** Cover all 16 curated variants (`M0`–`M7`) at `https://docs.airlocknine.com/models/`.

---

## 1. Workspace Package & Tooling Inventory

All six workspace packages are pure ES modules (`"type": "module"`), licensed under **Apache-2.0**, and maintain **zero third-party runtime dependencies**.

| Package | Path | Version | Node Engine | Runtime Deps | Owning Domain Role | Primary Consumers |
|---|---|---|---|---:|---|---|
| **`@al9/engine`** | `packages/engine/` | `1.0.0` | `>= 20.0.0` (repo `>= 22.0.0`) | `0` | Verification Engine & WASM ABI Maintainers | `@al9/cli`, `@al9/sdk`, CLI demos (`examples/cli-demo/`), browser Web Worker hosts, `@al9/evidence` replay tests, offline Node.js verifiers |
| **`@al9/evidence`** | `packages/evidence/` | `1.0.0` | `>= 22.0.0` | `0` | Evidence Schema & Replay Maintainers | `@al9/cli`, `@al9/sdk`, CLI demos, Mode A (`@al9/engine`) and Mode B (`@al9/authoring`) producers, independent offline verifiers, optional Devnet registry clients |
| **`@al9/authoring`** | `packages/authoring/` | `0.1.0` | `>= 20.0.0` (repo `>= 22.0.0`) | `0` | Browser Authoring & VFS Runtime Maintainers | Desktop browser authoring UIs (Tier-2 Cache Storage + Web Worker), Node.js Mode B compilation/replay hosts |
| **`@airlock-nine/snapshots`** | `packages/snapshots/` | `0.1.0` | `>= 20.0.0` (repo `>= 22.0.0`) | `0` | Snapshot Pipeline & Merkle v1 Maintainers | CLI demos, browser/Node read-only eligibility clients, optional Devnet Merkle drop reference clients (`solana/programs/airlock_merkle_drop`) |
| **`@al9/cli`** | `packages/cli/` | `0.1.0` | `>= 22.0.0` | `0` | CLI & CI Integration Maintainers | Local developer workflows (`airlock init/check/replay/report`), `action.yml` GitHub Action, offline CI pipelines |
| **`@al9/sdk`** | `packages/sdk/` | `0.1.0` | `>= 22.0.0` | `0` | TypeScript/ESM SDK & Conformance Maintainers | TypeScript/JavaScript applications, `tools/conformance/` runtime trace conformance tests |

### Additional Repository Components

| Path | Component | Role |
|---|---|---|
| `action.yml` | Composite GitHub Action | Runs offline `@al9/cli` checks, evidence export, and independent replay in GitHub Actions workflows |
| `models/` | Reference Model Packages (`M4`–`M7`) | `al9.model-package.v1` packages (`m4-token-vesting`, `m5-governance-lifecycle`, `m6-revision-deployment-approval`, `m7-agent-permissions`) with WASM-generated evidence bundles and `reference-explorer.mjs` parity tests |
| `templates/model-template/` + `tools/model-template/` | Model Template & Validator | Starter scaffold and offline validator (`npm run validate:model`) for `al9.model-package.v1` packages |
| `tools/interop/` | ITF & Cross-Language Interop | Informal Trace Format (ITF) export/import and Node.js/Python/Rust RFC 8785 JCS + corpus parity tests |
| `tools/conformance/` | TS Trace Conformance Harness | Implementation-to-model trace conformance runner (`npm run test:conformance`) |

### Public Package Exports

- **`@al9/engine`** (`packages/engine/package.json`):
  - `.` (`./src/index.js`), `./worker`, `./client`, `./runtime`, `./jcs`, `./constants`, `./manifest` (`./dist/models-manifest.json`).
- **`@al9/evidence`** (`packages/evidence/package.json`):
  - `.` (`./src/index.js`), `./strict-json`, `./jcs`, `./validator`, `./bundle`, `./adapters`, `./summary`, `./replay`, `./schemas/al9.evidence-bundle.v1.schema.json`.
- **`@al9/authoring`** (`packages/authoring/package.json`):
  - `.` (`./src/index.js`), `./capabilities`, `./limits`, `./model-inspector`, `./compiler-core`, `./authoring-worker`, `./authoring-client`, `./templates`, `./manifest` (`./dist/authoring-manifest.json`).
- **`@airlock-nine/snapshots`** (`packages/snapshots/package.json`):
  - `.` (`./src/index.js`), `./merkle`, `./eligibility-client`, `./base58`, `./sha256`, `./jcs`, `./generate-snapshot`.
- **`@al9/cli`** (`packages/cli/package.json`):
  - `bin`: `airlock` (`./bin/airlock.mjs`); exports: `.` (`./src/index.js`), `./constants`, `./model-registry`.
- **`@al9/sdk`** (`packages/sdk/package.json`):
  - `.` (`./src/index.js` with TypeScript declarations `./types/index.d.ts`).

For detailed function signatures and return shapes, see [API-REFERENCE.md](API-REFERENCE.md), [CLI-REFERENCE.md](CLI-REFERENCE.md), and [SDK-REFERENCE.md](SDK-REFERENCE.md).

---

## 2. Pinned Build Inputs

Every compiled WebAssembly module and virtual filesystem pack is built from cryptographically pinned upstream toolchains acquired via `scripts/fetch-toolchains.sh`:

| Input | Pinned Version / Ref | Commit / Lock Digest | Host Archive SHA-256 | Used By |
|---|---|---|---|---|
| **Blood Compiler** | `v0.0.24` (`blood 0.0.24`, store vintage `#e480e909`) | Commit `41b020de0f8213cccfbd1d538d937ca0eb4b9c1a` | `linux-x86_64`: `e17a873659d8efbc8b772a50fdfda5d4caa34918f03d69b7bbc519028aceda94`<br>`linux-arm64`: `668b100fa33ad18a6ecd06977bf758c0c24eccdcdf2ea8f813d37d83c7f483d9`<br>`macos-arm64`: `092cfc0b1a1b47b59e237d0ccf419a0c39ccc57e2f88b348fea947490574fac7` | `@al9/engine`, `@al9/authoring` |
| **`wasi-sdk`** | `wasi-sdk-35.0` (release `wasi-sdk-35`, `clang 23.1.6-wasi-sdk`, `LLD 23.1.6`) | Release tag `wasi-sdk-35` | `linux-x86_64`: `92848e3c1e3ba924d88489232ab916af7e7ff143ae9dd5f0e437ee0ba4e88d72`<br>`linux-arm64`: `9f80f1cf1a9fcbcd205a9ac1f0a73b3e979b1f21a91838969429a4fd6401c76d`<br>`macos-arm64`: `257b6c4cf1fa06006418c59e7c53a5ccf7d7020a8f18698ddef5550c17db3109` | `@al9/engine`, `@al9/authoring` |
| **`pkg/verify`** | `0.1.0` (`blood/package.lock`, `caps: []`) | `blake3:aba798d9b2015ce8b0b00bd7c4b261c4eb4dce4e5ebe5681493b44d6226e4b0a` (`package.lock` SHA-256: `58ddc273624b8ec774131a6ab264ba6d171bc7eea4c3101132b8f13bfe66bb20`) | Resolved from pinned Blood `v0.0.24` repo (`pkg/verify`) | `@al9/engine`, `@al9/authoring` |
| **Node.js** | `>= 22.0.0` | Standard runtime | N/A | All 6 packages (runtime, CLI, SDK, demos, tests) |
| **Python** | `>= 3.9` (stdlib only) | Standard runtime | N/A | `@al9/engine` (`reference/oracle.py` cross-language parity checks), `tools/interop/` |

### Compilation Flags & Runtime Caps

- **`@al9/engine` (Mode A):** `wasm32-unknown-unknown`, `--emit cdylib`, `--opt z`, `--max-memory=67108864` (`64 MiB` / `1024` pages), `0` host imports. Manifest digest (`packages/engine/dist/models-manifest.json`): `421b48410198e0b473bdad0bd2e6a4080614472eabde7c61fdefb39aa781f385`.
- **`@al9/authoring` (Mode B):** `wasm32-unknown-unknown`, `--emit cdylib`, `--opt 3`, `--stack-first` (`1 MiB` stack), `simd128` enabled, `0` host imports, `0` C stubs. Executes user `.blood` models in the BIR Bytecode VM (`blood.eval.eval_run`); in-browser AOT `.wasm` emission is explicitly `NO-GO`.

---

## 3. Format & Protocol Versions

Airlock Core enforces explicit version identifiers on every ABI, wire schema, and binary pack. Any breaking change to these identifiers requires a formal format-change proposal (see [CONTRIBUTOR-GUIDE.md](CONTRIBUTOR-GUIDE.md)).

| Format Identifier | Owning Package | Specification / Schema File | Summary & Guarantees |
|---|---|---|---|
| **`al9-engine-v1`** | `@al9/engine` | `packages/engine/pins.json`, `packages/engine/dist/models-manifest.json` (`al9.models-manifest.v1`, `al9.model-descriptor.v1`, `al9.engine-pins.v1`) | Freestanding 0-import WASM ABI exposing `model_root`, `model_metadata`, `model_verify_run`, `model_step`, `model_check_state`, `model_actions_mask`, `blood_alloc`, `blood_free`, and `memory`. Strict non-false-pass verdict codes. |
| **`al9.evidence-bundle.v1`** | `@al9/evidence` | `packages/evidence/schemas/al9.evidence-bundle.v1.schema.json` (JSON Schema Draft 2020-12) | Canonical portable evidence bundle shared by Mode A and Mode B. Deterministic core canonicalized via **RFC 8785 (JCS)** and hashed with **SHA-256**; volatile telemetry isolated under `nonDeterministicObservation` and excluded from all deterministic digests. |
| **`al9.merkle.v1`** | `@airlock-nine/snapshots` | `packages/snapshots/dist/season-1-synthetic.manifest.json` (`al9.snapshot-manifest.v1`), `packages/snapshots/fixtures/golden-merkle-v1.json` | Domain-separated SHA-256 Merkle tree (`leaf`/`node` domain tags) with byte-for-byte JS and Rust parity, deterministic synthetic snapshot generation, and 7-state local eligibility client. |
| **`AL9VFS1`** | `@al9/authoring` | `packages/authoring/scripts/pack_vfs.mjs`, `packages/authoring/dist/authoring-manifest.json` (`al9.authoring-manifest.v1`) | Deterministic binary virtual filesystem archive packing `404` unmodified files (`387` Blood `v0.0.24` `std` files + `17` `pkg/verify 0.1.0` files). Bit-for-bit identical across platforms (`sha256: 8cdaba3c28836fafe4186f1ca9e7dce1fffc8a480545c66f5b21f8694967e5df`). |

---

## 4. `SHA256SUMS` Coverage & Artifact Inventory

Each of the four binary/schema-bearing core packages maintains a committed `SHA256SUMS` manifest verified offline by `npm run validate:artifacts` (`33 + 42 + 25 + 18 = 118` tracked entries total):

| Package | `SHA256SUMS` Path | Tracked Entries | Covered Artifacts | Excluded / Separately Verified Artifacts |
|---|---|---:|---|---|
| **`@al9/engine`** | `packages/engine/SHA256SUMS` | `33` | `pins.json`, `package.json`, `blood/workspace.blood`, `blood/package.lock`, all 16 `dist/models/*.wasm` (`M0`–`M7`), `dist/models-manifest.json`, all 6 `src/*.js`, 3 `scripts/*`, 2 `reference/oracle.*`, `test/run-tests.mjs` | Individual `blood/m*/*.blood` source files are hashed inside `dist/models-manifest.json` (`sourceDigests` & `sourceBundleSha256`) |
| **`@al9/evidence`** | `packages/evidence/SHA256SUMS` | `42` | `package.json`, `README.md`, `schemas/al9.evidence-bundle.v1.schema.json`, all 10 `src/*.js`, `test/run-tests.mjs`, 4 standalone `test/fixtures/*`, and the 24-file `test/fixtures/corpus/` negative/positive verification corpus | None |
| **`@al9/authoring`** | `packages/authoring/SHA256SUMS` | `25` | `LICENSING.md`, `README.md`, `THIRD-PARTY-NOTICES.txt`, `dist/authoring-manifest.json`, `package.json`, `scripts/build.sh`, `scripts/pack_vfs.mjs`, `source/browser-compiler/*`, all 7 `src/*.js`, all 8 `templates/*`, `test/run-tests.mjs` | Gitignored Mode B binaries (`> 10 MiB`): `dist/browser-compiler.wasm` and `dist/stdlib-verify-v0.0.24.vfs` are pinned and fail-closed verified via `dist/authoring-manifest.json` during Path C builds |
| **`@airlock-nine/snapshots`** | `packages/snapshots/SHA256SUMS` | `18` | `package.json`, `README.md`, `config/season-1-synthetic.rules.json`, 3 `dist/season-1-synthetic.*` files, 3 `fixtures/*` files, all 8 `src/*.{js,mjs}`, `test/snapshots.test.mjs` | None |

### Committed Mode A WebAssembly Artifacts (`@al9/engine`, 16 Modules `M0`–`M7`)

| Model Key | Expected Verdict | Raw Bytes | Gzip Bytes | Committed SHA-256 |
|---|---|---:|---:|---|
| `m0-guarded` | `PASS` | `66,006` | `25,360` | `bdc1204489afe72a23f9f57aa4fedc275318cad0f50deb06ded5062d4e42528e` |
| `m0-teaching` | `FAIL` | `66,004` | `25,365` | `e2cf78a9ab01face3dc6b320a918ec949f290089234806d3b47db1a9a44f66cd` |
| `m1-guarded` | `PASS` | `68,345` | `26,362` | `bafbc087e20dac1ae03d16324da904316ba6667f97716f94f21f7c1e325371ae` |
| `m1-teaching` | `FAIL` | `68,345` | `26,362` | `9ea9d78b2f9080fecc3b5c887cf1123c3b0edfaeb6141bdc7d72af194a62187a` |
| `m2-guarded` | `PASS` | `72,838` | `27,654` | `de36da343ce01c9774b37047e968efda770401220da8af62e876362008b0a1bc` |
| `m2-teaching` | `FAIL` | `72,836` | `27,653` | `54d83721d1807f413c9e556f03b0053d907be683bd991f42881439a1981a535b` |
| `m3-guarded` | `PASS` | `75,677` | `28,713` | `96f897eefa06949680fd1fab1af9a71009fc5983d7463c8deff1d60dd2c1ffa8` |
| `m3-teaching` | `FAIL` | `75,677` | `28,708` | `1e3cfd3293fb2c2644d9cd8c1c93f1c940d4e3ffc0911f11eea0ac58ff74a29b` |
| `m4-guarded` | `PASS` | `67,420` | `26,103` | `42d192f2a845f8fa0f6fb98178d17c5f092980d4be86e3f4be72f6208bb9ccb3` |
| `m4-teaching` | `FAIL` | `67,420` | `26,102` | `b800acfc7e824611def0ec0d56e7c7d5ff81d6f2b7e104c6bd7e8590d24a5214` |
| `m5-guarded` | `PASS` | `70,508` | `26,886` | `d9a2d61b429b2e2f9608d66d2d186780a6d02118e06e6c9360ff397e0fe02afe` |
| `m5-teaching` | `FAIL` | `70,291` | `26,744` | `10337fe8eb88dcbc6aa0097562ed58ec20adb10c998e355711dd6046a9601450` |
| `m6-guarded` | `PASS` | `68,456` | `26,151` | `ef638e036234870727d72dfb90f613aff5c1aa4d28d67a8c412efc0e968d503f` |
| `m6-teaching` | `FAIL` | `68,456` | `26,153` | `4c91263222e18457b7029feabbd710f5eb498237556d04cb65ffc9e07c31b8d0` |
| `m7-guarded` | `PASS` | `67,931` | `26,113` | `15e8dcbb72ff3b53beafb98b11dc15c90f90ed0b2fc5620e516afe1d46c15069` |
| `m7-teaching` | `FAIL` | `68,937` | `26,162` | `f781000afb3c6d62564bcb93624c4a81aad4253d76afa5d3779ff148d829821f` |

---

## 5. Rollback Procedure (Known-Good Fallback: `v0.1.0` / `8ae902a`)

If a regression, checksum mismatch, or format-compatibility failure is introduced after `v0.1.0`, consumers and maintainers can roll back deterministically to the known-good baseline tag **`v0.1.0`** (commit **`8ae902a5b23bf920dee258d37fb1675b8be5d8ed`**).

### 5.1 Downstream Consumer Pin / Fallback Checkout

```bash
# 1. Fetch tags and verify v0.1.0 resolves to the known-good commit SHA
git fetch --tags origin
test "$(git rev-parse v0.1.0^{commit})" = "8ae902a5b23bf920dee258d37fb1675b8be5d8ed"

# 2. Check out the pinned fallback release (detached HEAD or rollback branch)
git checkout -b rollback/v0.1.0 8ae902a5b23bf920dee258d37fb1675b8be5d8ed

# 3. Verify hygiene, all 4 SHA256SUMS manifests, unit tests, oracle parity, and CLI demos
npm run validate:artifacts
```

### 5.2 Maintainer Non-Destructive Revert on `main`

To roll back a faulty merge commit on `main` without rewriting shared history:

```bash
# Create a revert branch from main and revert the offending merge commit(s)
git checkout -b revert/restore-v0.1.0 main
git revert -m 1 <bad-merge-sha> --no-edit
# Or restore exact package trees from v0.1.0:
# git checkout 8ae902a5b23bf920dee258d37fb1675b8be5d8ed -- packages/

# Verify offline artifact integrity and sign off under DCO
npm run validate:artifacts
git commit -s --amend --no-edit
```

### 5.3 Mode B Browser Cache Invalidation on Rollback

Mode B Tier-2 Cache Storage keys include the short SHA-256 prefix of `browser-compiler.wasm` (for `v0.1.0`: `al9-authoring-tier2-v0.0.24-07ccfe85`). Rolling back `packages/authoring/dist/authoring-manifest.json` automatically isolates the browser cache namespace; hosts should also purge stale `al9-authoring-tier2-*` Cache Storage entries if downgrading a locally built `.wasm` binary.

### 5.4 Rollback Verification Record

The rollback procedure above was verified directly against tag `v0.1.0` (`8ae902a5b23bf920dee258d37fb1675b8be5d8ed`) in a clean isolated clone on macOS (`Darwin 27.2.0 arm64`, Node.js `v22.20.0`, Python `3.9.6`):
- `git rev-parse HEAD` confirmed `8ae902a5b23bf920dee258d37fb1675b8be5d8ed`.
- `npm run validate:artifacts` exited `0` (hygiene pass, all 4 `SHA256SUMS` manifests pass, `@al9/evidence` pass, `@al9/engine` offline + Python/JS oracle parity pass, `@airlock-nine/snapshots` pass, `demo` and `demo:m3` pass).
