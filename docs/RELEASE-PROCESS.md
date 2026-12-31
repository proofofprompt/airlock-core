# Versioning, Compatibility Matrix & Offline Release/Rollback Process

> Licensed under [CC-BY-4.0](../LICENSE-DOCS). Code snippets embedded in this document are licensed under [Apache-2.0](../LICENSE).

This document defines Airlock Core's semantic versioning policy across all packages and versioned formats, the machine-readable compatibility matrix specification, breaking-change migration requirements, release notes template, offline release rehearsal automation, and tested rollback procedure.

For package ownership boundaries, pinned toolchain digests, and `SHA256SUMS` coverage, see [PACKAGE-INVENTORY.md](PACKAGE-INVENTORY.md). For format-change proposal governance and independent review roles, see [CONTRIBUTOR-GUIDE.md](CONTRIBUTOR-GUIDE.md).

---

## 1. Release Governance & Offline-First Principle

Airlock Core separates **release rehearsal** from **human-authorized publication**:

1. **Automated Rehearsal (`npm run release:rehearse`) is strictly offline and non-publishing.** It never runs `npm publish`, never pushes git commits or tags to a remote, never creates GitHub Releases, and never accesses external networks or production services. Passing `--publish` or any publish/push flag is explicitly rejected with a non-zero exit code.
2. **Zero third-party runtime dependencies.** All core packages (`@al9/engine`, `@al9/evidence`, `@al9/authoring`, `@airlock-nine/snapshots`, and future `@al9/cli` / `@al9/sdk`) must maintain `0` third-party runtime dependencies at release time.
3. **Deterministic verification before any tag.** Every release candidate must pass `npm run validate:artifacts` (repository hygiene, all committed `SHA256SUMS` manifests, unit test suites, Python/JS oracle parity, and offline CLI demos), offline tarball dry-run inspection, and an automated rollback rehearsal against the previous known-good fallback tag.

---

## 2. Semantic Versioning Policy

Airlock Core adheres to [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html) at two levels: **repository release tags** and **individual package versions**.

### 2.1 Repository & Package Version Tracks

| Scope / Package | Path | Current Version | Stability Track | Versioning Rule |
|---|---|---|---|---|
| **Repository Tag** | `/` (`airlock-core`) | `v0.1.0` | Coordinated core release | Annotated git tag `vMAJOR.MINOR.PATCH` marking a validated snapshot of all core packages, docs, and `SHA256SUMS`. |
| **`@al9/engine`** | `packages/engine/` | `1.0.0` | Stable `1.x` | Strict SemVer: `MAJOR` for breaking JS API or WASM ABI changes; `MINOR` for additive exports/models; `PATCH` for bug fixes or non-breaking determinism improvements. |
| **`@al9/evidence`** | `packages/evidence/` | `1.0.0` | Stable `1.x` | Strict SemVer: `MAJOR` for breaking schema/canonicalization/API changes; `MINOR` for additive optional fields or helpers; `PATCH` for parser/replay bug fixes. |
| **`@al9/authoring`** | `packages/authoring/` | `0.1.0` | Pre-`1.0` (`0.x`) | `MINOR` bumps may refine runtime APIs with mandatory migration guidance; `PATCH` bumps are backwards-compatible fixes. Promotion to `1.0.0` requires frozen runtime API and cross-host Mode B reproducibility sign-off. |
| **`@airlock-nine/snapshots`** | `packages/snapshots/` | `0.1.0` | Pre-`1.0` (`0.x`) | `MINOR` bumps may refine snapshot generator or eligibility client APIs with mandatory migration guidance; `PATCH` bumps are backwards-compatible fixes. |
| **`@al9/cli`** *(planned)* | `packages/cli/` *(future)* | `0.1.0` *(initial)* | Pre-`1.0` (`0.x`) | Will start at `0.1.0`, maintain zero runtime dependencies, consume `@al9/engine`, `@al9/evidence`, and `@airlock-nine/snapshots`, and register in `compatibility-matrix.json`. |
| **`@al9/sdk`** *(planned)* | `packages/sdk/` *(future)* | `0.1.0` *(initial)* | Pre-`1.0` (`0.x`) | Will start at `0.1.0`, provide typed high-level client bindings with zero runtime dependencies, and register in `compatibility-matrix.json` prior to `1.0.0` stabilization. |

### 2.2 Version Bump Decision Table

| Change Type | `1.x` Package Bump | `0.x` Package Bump | Migration Guidance Required? |
|---|---|---|---|
| Bug fix preserving API, verdict semantics, and canonical digests | `PATCH` | `PATCH` | No (document in `CHANGELOG.md`) |
| New additive export, optional parameter, or new reference model | `MINOR` | `MINOR` | No (document in `CHANGELOG.md`) |
| Breaking JS API signature, removed export, or tightened Node.js engine floor | `MAJOR` | `MINOR` | **Yes (mandatory)** |
| Incompatible change to a versioned format (`al9-engine-v1`, `al9.evidence-bundle.v1`, `al9.merkle.v1`, `AL9VFS1`) | `MAJOR` + new format ID (`v2`) | `MINOR` + new format ID (`v2`) | **Yes (mandatory + format-change proposal)** |

### 2.3 Format & Protocol Versioning Rules

Versioned binary and JSON formats are **immutable once shipped**:

| Format Identifier | Owning Package | Specification / Manifest | Compatibility Guarantee |
|---|---|---|---|
| **`al9-engine-v1`** | `@al9/engine` | `packages/engine/pins.json`, `packages/engine/dist/models-manifest.json` | 0-import freestanding WASM ABI (`model_root`, `model_metadata`, `model_verify_run`, `model_step`, `model_check_state`, `model_actions_mask`, `blood_alloc`, `blood_free`, `memory`). Strict non-false-pass verdict codes. |
| **`al9.evidence-bundle.v1`** | `@al9/evidence` | `packages/evidence/schemas/al9.evidence-bundle.v1.schema.json` | RFC 8785 (JCS) canonicalized core + SHA-256 digests excluding `nonDeterministicObservation`. Previously valid `v1` bundles must remain verifiable by all `1.x` releases of `@al9/evidence`. |
| **`al9.merkle.v1`** | `@airlock-nine/snapshots` | `packages/snapshots/dist/season-1-synthetic.manifest.json`, `packages/snapshots/fixtures/golden-merkle-v1.json` | Domain-separated SHA-256 Merkle tree (`leaf`/`node` tags) with byte-for-byte JS and Rust parity. |
| **`AL9VFS1`** | `@al9/authoring` | `packages/authoring/scripts/pack_vfs.mjs`, `packages/authoring/dist/authoring-manifest.json` | Deterministic binary VFS pack (`404` files: `387` Blood `std` + `17` `pkg/verify 0.1.0`), bit-for-bit identical across platforms. |

Rules for evolving formats:
- Additive optional fields may be introduced within a `v1` schema only if existing golden vectors and strict validators continue to pass unchanged.
- Any breaking change to ABI signatures, canonicalization, domain-separation tags, or binary layout requires minting a new format identifier (e.g., `al9.evidence-bundle.v2`, `AL9VFS2`), completing the `format-change` proposal process in [CONTRIBUTOR-GUIDE.md](CONTRIBUTOR-GUIDE.md#3-format-change-proposal-process), adding cross-implementation golden vectors, and maintaining read/verify support for `v1` during a documented transition window.

---

## 3. Compatibility Matrix Format (`compatibility-matrix.json`)

Every offline release rehearsal generates a deterministic, machine-readable **`compatibility-matrix.json`** (`schema: "al9.compatibility-matrix.v1"`). The matrix contains **zero timestamps and zero host-specific paths**, so running the generator twice on the same git commit yields byte-for-byte identical output.

### Top-Level Structure

```json
{
  "schema": "al9.compatibility-matrix.v1",
  "repository": {
    "name": "airlock-core",
    "version": "0.1.0",
    "license": "Apache-2.0",
    "docsLicense": "CC-BY-4.0",
    "gitCommit": "<40-char-sha>",
    "fallbackRef": "v0.1.0",
    "fallbackCommit": "8ae902a5b23bf920dee258d37fb1675b8be5d8ed"
  },
  "runtimeRequirements": {
    "node": ">=22.0.0",
    "python": ">=3.9 (stdlib only, for Mode A oracle parity)"
  },
  "pinnedToolchains": {
    "blood": { "releaseTag": "v0.0.24", "commit": "...", "versionString": "..." },
    "wasiSdk": { "releaseTag": "wasi-sdk-35", "dirName": "wasi-sdk-35.0", "clangVersion": "...", "wasmLdVersion": "..." },
    "verifyPackage": { "name": "verify", "version": "0.1.0", "lockHash": "blake3:..." }
  },
  "formats": {
    "al9-engine-v1": { "owner": "@al9/engine", "manifestPath": "...", "manifestSha256": "..." },
    "al9.evidence-bundle.v1": { "owner": "@al9/evidence", "schemaPath": "...", "schemaSha256": "..." },
    "al9.merkle.v1": { "owner": "@airlock-nine/snapshots", "manifestPath": "...", "manifestSha256": "..." },
    "AL9VFS1": { "owner": "@al9/authoring", "manifestPath": "...", "manifestSha256": "...", "vfsSha256": "..." }
  },
  "packages": [
    {
      "name": "@airlock-nine/snapshots",
      "path": "packages/snapshots",
      "version": "0.1.0",
      "private": false,
      "license": "Apache-2.0",
      "nodeEngine": ">=20.0.0",
      "runtimeDependencyCount": 0,
      "exportsCount": 7,
      "sha256SumsPath": "packages/snapshots/SHA256SUMS",
      "sha256SumsEntryCount": 18,
      "sha256SumsSha256": "<sha256>"
    }
  ],
  "plannedPackages": [
    { "name": "@al9/cli", "status": "planned", "initialVersionPolicy": "0.1.0" },
    { "name": "@al9/sdk", "status": "planned", "initialVersionPolicy": "0.1.0" }
  ],
  "matrixDigestSha256": "<sha256-of-canonical-core>"
}
```

---

## 4. Breaking-Change & Migration Requirements

**Policy: Zero breaking changes without migration guidance.**

No pull request or release candidate containing a breaking change (to a JS API, CLI flag/output, Node.js engine requirement, or versioned format) may be tagged unless all four items below are present in `CHANGELOG.md` and `MIGRATION-AND-ROLLBACK.md`:

1. **Impact Summary:** Exact package(s), format identifier(s), and downstream consumer types affected.
2. **Concrete Migration Steps:** Before/after code, CLI, or JSON schema examples showing how consumers upgrade deterministically.
3. **Replay & Determinism Statement:** Explicit confirmation of whether historical `al9.evidence-bundle.v1` bundles remain verifiable, and any dual-format bridge required.
4. **Rollback Trigger & Verified Fallback:** Clear conditions under which consumers should roll back, plus the verified fallback git tag and full 40-character commit SHA.

---

## 5. Release Notes Template

Every release candidate produces a structured `RELEASE-NOTES.md` following this template:

```markdown
# Airlock Core v<MAJOR.MINOR.PATCH> — Release Notes (Draft)

- **Repository Commit:** `<40-char-sha>`
- **Known-Good Fallback:** `v0.1.0` (`8ae902a5b23bf920dee258d37fb1675b8be5d8ed`)
- **Compatibility Matrix Digest (SHA-256):** `<matrixDigestSha256>`
- **Runtime Requirements:** Node.js `>=22.0.0`, Python `>=3.9` (stdlib only for oracle parity)

## Highlights
- Summary of added capabilities, fixes, and security/hygiene updates.

## Package & Format Versions
| Package | Version | Node Engine | Runtime Deps | `SHA256SUMS` Entries | `SHA256SUMS` SHA-256 |
|---|---|---|---:|---:|---|
| ... | ... | ... | 0 | ... | ... |

## Format & Protocol Compatibility
- `al9-engine-v1`, `al9.evidence-bundle.v1`, `al9.merkle.v1`, `AL9VFS1` manifest/schema digests.

## Breaking Changes & Migration
- Explicit statement ("None" or concrete migration steps per Section 4).

## Scientific Integrity & Safety Attestations
- Non-false-pass invariants preserved (`PASS`, `FAIL`, `INCONCLUSIVE`, `CANCELLED`, `ERROR`, `COMPILE_ERROR`).
- Mode A and Mode B metrics remain strictly separated.
- Experimental Solana programs remain Devnet/Localnet only (`audited: false`, `mainnetAuthorized: false`).

## Offline Verification & Rollback
- Commands to run `npm run validate:artifacts` and roll back to the verified fallback commit.
```

---

## 6. Offline Release & Rollback Rehearsal Automation

Run the end-to-end offline rehearsal with:

```bash
npm run release:rehearse
```

To inspect the generated rehearsal artifacts in a directory **outside** the git repository:

```bash
npm run release:rehearse -- --out-dir /tmp/airlock-core-rehearsal-out
```

### Supported CLI Flags

| Flag | Default | Description |
|---|---|---|
| `--out-dir <path>` | Temporary directory (auto-cleaned) | Directory outside the git repository where `compatibility-matrix.json`, `RELEASE-NOTES.md`, `MIGRATION-AND-ROLLBACK.md`, and `rehearsal-report.json` are written. |
| `--allow-dirty` | `false` | Allows rehearsal on an uncommitted working tree; explicitly flagged in `rehearsal-report.json` (`workingTreeClean: false`, `allowDirty: true`). |
| `--fallback-ref <ref>` | `v0.1.0` | Local git tag or ref used for automated rollback rehearsal. |
| `--fallback-sha <sha>` | `8ae902a5b23bf920dee258d37fb1675b8be5d8ed` | Expected 40-character commit SHA for `--fallback-ref`. |
| `--target-version <semver>` | Root `package.json` version | Optional release version label for draft `RELEASE-NOTES.md`. |
| `--publish` *(and any publish/push flag)* | **Rejected (exit code `2`)** | Hard-blocked by design. Rehearsal scripts never publish or contact networks. |

### Automated Rehearsal Gates

`scripts/rehearse-release.mjs` evaluates seven explicit gates and records every result in `rehearsal-report.json` (`publishAttempted: false`, `networkUsed: false`):

1. **`no_publish_policy`**: Confirms no publish/push/registry action was requested or attempted.
2. **`clean_git_tree`**: Verifies `git status --porcelain` is empty (unless `--allow-dirty` is explicitly set).
3. **`validate_artifacts`**: Executes `npm run validate:artifacts` offline (hygiene, 4× `SHA256SUMS`, `@al9/evidence`, `@al9/engine` + Python/JS oracle parity, `@airlock-nine/snapshots`, and CLI demos).
4. **`compatibility_matrix`**: Generates `compatibility-matrix.json`, verifies `0` runtime dependencies across all 4 core packages, and computes `matrixDigestSha256`.
5. **`offline_pack_dry_run`**: Runs `npm pack --dry-run --json` offline in each package directory (`packages/engine`, `packages/evidence`, `packages/authoring`, `packages/snapshots`) and verifies zero secrets/keypair files, zero oversized files (`> 10 MiB`), and zero Mode B binaries packed into npm tarballs.
6. **`release_artifacts_generated`**: Writes `compatibility-matrix.json`, `RELEASE-NOTES.md`, and `MIGRATION-AND-ROLLBACK.md` into the staging directory.
7. **`rollback_rehearsal`**: Clones the local repository offline into an isolated temporary directory, checks out `--fallback-ref` (`v0.1.0`), verifies `git rev-parse HEAD` equals `8ae902a5b23bf920dee258d37fb1675b8be5d8ed`, runs `npm run validate:artifacts` inside the fallback checkout, and cleans up the temporary directory.

### Automated Rehearsal Test Suite

Run the end-to-end test suite for the rehearsal automation:

```bash
npm run test:release
```

This verifies:
- Full offline rehearsal execution, deterministic `compatibility-matrix.json` output, valid `rehearsal-report.json` (`publishAttempted: false`, `networkUsed: false`, all 7 gates passing), and rollback verification against `v0.1.0`.
- Negative safety checks confirming `--publish`, `--push`, `--registry`, and `publish` arguments are strictly rejected with exit code `2` and zero side effects.
- Negative check confirming `--out-dir` inside the git working tree is rejected to prevent accidental repository pollution.

---

## 7. Tested Rollback Procedure

The current verified fallback baseline is **`v0.1.0`** (`8ae902a5b23bf920dee258d37fb1675b8be5d8ed`).

### 7.1 Consumer Fallback Checkout

```bash
git fetch --tags origin
test "$(git rev-parse v0.1.0^{commit})" = "8ae902a5b23bf920dee258d37fb1675b8be5d8ed"
git checkout -b rollback/v0.1.0 8ae902a5b23bf920dee258d37fb1675b8be5d8ed
npm run validate:artifacts
```

### 7.2 Maintainer Non-Destructive Revert on `main`

```bash
git checkout -b revert/restore-v0.1.0 main
git revert -m 1 <bad-merge-sha> --no-edit
npm run validate:artifacts
git commit -s --amend --no-edit
```

### 7.3 Mode B Browser Cache Invalidation

Mode B Tier-2 Cache Storage keys embed the short SHA-256 prefix of `browser-compiler.wasm` (for `v0.1.0`: `al9-authoring-tier2-v0.0.24-07ccfe85`). Rolling back `packages/authoring/dist/authoring-manifest.json` automatically isolates the cache namespace; browser hosts should also purge stale `al9-authoring-tier2-*` Cache Storage entries when downgrading locally built Mode B binaries.
