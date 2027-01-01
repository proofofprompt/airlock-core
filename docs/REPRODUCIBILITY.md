# Reproducibility & Clean-Checkout Verification

> Licensed under [CC-BY-4.0](../LICENSE-DOCS). Code snippets embedded in this document are licensed under [Apache-2.0](../LICENSE).

Airlock Core pins every toolchain, package lockfile, WebAssembly artifact, and synthetic snapshot with cryptographic SHA-256 digests so third parties can independently verify committed artifacts offline or reproduce binaries from source.

---

## 1. Supported Environments & Pinned Toolchains

### Supported Operating Systems & Architectures
- **Paths A & B (Offline Demo & Artifact Validation):** Any OS/architecture with Node.js `>= 22.0.0` (and Python `>= 3.9` stdlib for Path B cross-language oracle tests) plus standard POSIX utilities (`bash`, `sh`, `sha256sum` or `shasum`).
- **Path C (Source Reproduction):** `linux-x86_64`, `linux-arm64`, and `macos-arm64` with `curl`, `tar`, `git`, `bash`/`sh`, and outbound HTTPS access to `github.com` (standard TLS certificate verification enabled).

### Pinned Component Matrix

| Component | Pinned Version / Commit / Digest | Required For |
|---|---|---|
| **Node.js** | `>= 22.0.0` (verified on `v22.20.0`–`v22.23.5`) | Path A, Path B, Path C |
| **Python** | `>= 3.9` (`3.11+` recommended, stdlib only) | Path B & C: RFC 8785 JCS & BFS oracle cross-checks |
| **System Utilities** | `bash`, `sh`, `sha256sum` (or `shasum`), `curl`, `tar`, `git` | Path B (`sha256sum`/`bash`), Path C (`curl`/`tar`/`git`) |
| **Blood Compiler** | `blood 0.0.24` (`store vintage #e480e909`, commit `41b020de0f8213cccfbd1d538d937ca0eb4b9c1a`) | Path C: Mode A & Mode B `.wasm` rebuilds |
| **`pkg/verify`** | `0.1.0` (`blake3:aba798d9b2015ce8b0b00bd7c4b261c4eb4dce4e5ebe5681493b44d6226e4b0a`) | Path C: Mode A & Mode B `.wasm` rebuilds |
| **`wasi-sdk`** | `wasi-sdk-35.0` (`clang 23.1.6-wasi-sdk`, `LLD 23.1.6 wasm-ld`) | Path C: Mode A & Mode B `.wasm` linking |
| **Rust** | `rustc 1.86.0 (05f9846f8 2025-03-31)` | Optional experimental Solana program builds |
| **Agave / Solana CLI** | `solana-cli 4.4.2` (`platform-tools v1.57`) | Optional experimental Solana builds & localnet tests |
| **Anchor CLI** | `anchor-cli 0.32.1`, `anchor-lang = "=0.32.1"` | Optional experimental Solana builds & localnet tests |

### Cache Location & Workspace Hygiene
- All downloaded archives, extracted toolchains, ephemeral Blood caches (`BLOOD_DB`, `BLOOD_PKG_CACHE`, `XDG_CACHE_HOME`), and local Solana ledgers are staged strictly outside the Git checkout under `${AIRLOCK_TOOLCHAIN_CACHE:-${TMPDIR:-/tmp}/airlock-core-toolchains}`.
- Both `scripts/fetch-toolchains.sh` and `packages/authoring/scripts/build.sh` share the unified cache layout (`downloads/`, `blood-0.0.24-<platform>/`, `wasi-sdk-35.0-<platform>/`, `blood-src-0.0.24/`), preventing duplicate toolchain downloads.
- Every downloaded archive is SHA-256 verified against pinned digests before extraction; TLS verification is never disabled.

---

## 2. Path A — Offline Demonstration (Zero Network, Zero `npm install`)

From a clean checkout with Node.js `>= 22.0.0`:

```bash
# Default CLI demo (M0 airlock + portable evidence + synthetic snapshot)
npm run demo

# Dedicated M3 multisig demo (4-step stale-quorum counterexample + guarded PASS + replay)
npm run demo:m3
```

---

## 3. Path B — Distributed Artifact Validation (Offline, Zero External Toolchains)

From a clean checkout with Node.js `>= 22.0.0` and Python `>= 3.9`:

```bash
# Single-command Path B validation (hygiene, all 4 SHA256SUMS, evidence, engine offline, snapshots, both demos)
npm run validate:artifacts
```

Manual equivalent of the checksum verification step (substitute `shasum -a 256 -c SHA256SUMS` on macOS if `sha256sum` is absent):

```bash
(cd packages/engine && sha256sum -c SHA256SUMS)
(cd packages/evidence && sha256sum -c SHA256SUMS)
(cd packages/snapshots && sha256sum -c SHA256SUMS)
(cd packages/authoring && sha256sum -c SHA256SUMS)
```

Path B validates every committed artifact offline without acquiring Blood or `wasi-sdk`. It explicitly reports that the clean-store Blood source rebuild check is skipped in offline mode rather than reporting it as `PASS`.

---

## 4. Path C — Complete Source Reproduction (Pinned Toolchains & Network)

### 4.1 Toolchain Acquisition & Integrity Verification

```bash
# Downloads and SHA-256-verifies Blood v0.0.24, wasi-sdk-35.0, and Blood v0.0.24 source
bash scripts/fetch-toolchains.sh --with-source
```

Network requirements: HTTPS access to `github.com` (and GitHub release CDN) to fetch pinned Blood `v0.0.24`, `wasi-sdk-35.0`, and `pkg/verify 0.1.0` (`blood pkg fetch` during clean-store rebuild).

### 4.2 Mode A Source Rebuild & Byte-Exact Verification (`@al9/engine`)

```bash
# Run the full engine test suite including clean-store Blood rebuild verification
npm run test:engine:rebuild

# Or rebuild all 16 Mode A WASM modules directly and verify SHA256SUMS
(cd packages/engine && bash ./scripts/build.sh && sha256sum -c SHA256SUMS)
```

- All 16 modules (`m0-guarded` through `m7-teaching`) are compiled with `--opt z`, `--max-memory=67108864`, and verified for `0` host imports.
- `packages/engine/dist/models-manifest.json` pins `manifestDigest`: `421b48410198e0b473bdad0bd2e6a4080614472eabde7c61fdefb39aa781f385`.
- All 16 `.wasm` binaries reproduce deterministically (`M0`–`M3` verified across `linux-x86_64` and `macos-arm64`; `M4`–`M7` verified byte-exact across clean rebuilds on `macos-arm64`).

### 4.3 Mode B Compiler & VFS Build (`@al9/authoring`)

Mode B's generated binaries exceed `10 MiB` and are gitignored. Build and test them locally using the canonical toolchain cache (`/tmp/airlock-core-toolchains`):

```bash
sh packages/authoring/scripts/build.sh
npm run test:authoring
```

**Canonical Linux `x86_64` Reference Environment & Measured Resources:**
- **OS / Arch:** Ubuntu `24.04` LTS `x86_64` (verified bit-for-bit across independent Ubuntu 24.04 hosts and GitHub Actions `ubuntu-latest`).
- **Canonical Toolchain Paths:** `BLOOD_BIN=/tmp/airlock-core-toolchains/blood-0.0.24-linux-x86_64/blood`, `WASI_DIR=/tmp/airlock-core-toolchains/wasi-sdk-35.0-linux-x86_64` (populated automatically by `scripts/fetch-toolchains.sh --with-source` or `packages/authoring/scripts/build.sh`).
- **Measured Resources:** Peak RSS `~4.7 GiB` RAM during `--opt 3` LLVM compilation, `~1.5 GiB` disk in `/tmp/airlock-core-toolchains`, and `~9–16 minutes` wall time on `2–4` vCPU (`x86_64`).

`packages/authoring/scripts/build.sh` compiles `browser-compiler.wasm` with `--opt 3 --emit cdylib --target wasm32-unknown-unknown` and packs `stdlib-verify-v0.0.24.vfs` (404 unmodified files). Expected reference SHA-256 digests (pinned in `packages/authoring/dist/authoring-manifest.json`; `packages/authoring/SHA256SUMS` covers git-tracked package files):

| Artifact | Host Build Platform | Raw Size | Gzip-9 Size | Reference Pinned SHA-256 |
|---|---|---:|---:|---|
| `packages/authoring/dist/browser-compiler.wasm` | `linux-x86_64` (canonical) | `24,701,698 B` | `8,253,603 B` | `06f09d912c19a837b752021e4b00aec2f7db0e39ad0a62c50ffe2b405a3b85ff` |
| `packages/authoring/dist/browser-compiler.wasm` | `macos-arm64` | `24,701,681 B` | `8,256,236 B` | `07ccfe85b996051dd418d94426f9c3518293e40fc48eb09aee9a7a3e382d61ee` |
| `packages/authoring/dist/stdlib-verify-v0.0.24.vfs` | `macos-arm64` & `linux-x86_64` | `12,128,181 B` | `2,793,168 B` | `8cdaba3c28836fafe4186f1ca9e7dce1fffc8a480545c66f5b21f8694967e5df` |

> **Mode B Reproducibility & `WASI_DIR` Path Sensitivity:** Canonical bit-for-bit Mode B `.wasm` reproduction is pinned to **`linux-x86_64`** (`/tmp/airlock-core-toolchains/wasi-sdk-35.0-linux-x86_64` → `06f09d91...`), which reproduces identically across independent Ubuntu `24.04` hosts, checkout paths, PIDs, and worker counts. Root cause (verified in Blood `v0.0.24` `compiler/drive_core/toolchain/clang_config.blood:407-432`): `clang_config_hash_files()` hashes both the absolute filesystem path and bytes of `<WASI_DIR>/bin/clang.cfg` into `CcIdentity.version`, altering ThinLTO bitcode shard filenames passed to `wasm-ld --lto-O3`. Because macOS assigns each user a unique per-user `$TMPDIR` (`/var/folders/<2-char>/<random>/T/`), default `macos-arm64` Path C builds are **self-deterministic per host** (altering only the WASM `code` section while preserving byte-identical `type`/`function`/`table`/`memory`/`global`/`export`/`element`/`data` sections, `0` host imports, zero embedded host paths, functional Mode B `PASS`/`FAIL` outputs, and byte-exact `stdlib-verify-v0.0.24.vfs` `8cdaba3c...`) rather than cross-machine bit-identical to the historical `macos-arm64` reference digest (`07ccfe85...`). Mode A (`@al9/engine`, `M0`–`M7`) is unaffected. `packages/authoring/scripts/build.sh` fails closed on hash mismatch by default; do not use `ALLOW_SHA_DRIFT=1` or silently repin digests for release verification.

---

## 5. Optional: Experimental Solana Verification (Localnet / Devnet Only)

When the pinned Rust (`1.86.0`), Solana CLI (`4.4.2`), and Anchor CLI (`0.32.1`) toolchains are installed:

```bash
(cd solana/programs/airlock_registry && anchor build -- --offline)
bash solana/clients/registry/test-local.sh

(cd solana/programs/airlock_merkle_drop && cargo test --offline)
bash solana/clients/drop/test-local.sh
```

Both programs remain experimental and unaudited (`audited: false`, `mainnetAuthorized: false`).
