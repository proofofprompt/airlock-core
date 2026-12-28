# Reproducibility & Clean-Checkout Verification

> Licensed under [CC-BY-4.0](../LICENSE-DOCS).

Airlock Core pins every toolchain, package lockfile, WebAssembly artifact, and synthetic snapshot with cryptographic SHA-256 digests so third parties can independently verify and rebuild artifacts from a clean checkout.

---

## 1. Pinned Toolchains & Versions

| Component | Pinned Version / Commit / Digest | Required For |
|---|---|---|
| **Node.js** | `>= 22.0.0` (reference `v22.20.0`) | Core runtime, CLI demo, all JS test suites |
| **Python** | `>= 3.9` (`3.11+` recommended, stdlib only) | Independent RFC 8785 JCS & BFS oracle cross-checks |
| **Blood Compiler** | `blood 0.0.24` (`store vintage #e480e909`, commit `41b020de0f8213cccfbd1d538d937ca0eb4b9c1a`) | Optional Mode A & Mode B `.wasm` rebuilds |
| **`pkg/verify`** | `0.1.0` (`blake3:aba798d9b2015ce8b0b00bd7c4b261c4eb4dce4e5ebe5681493b44d6226e4b0a`) | Optional Mode A & Mode B `.wasm` rebuilds |
| **`wasi-sdk`** | `wasi-sdk-35.0` (`clang 23.1.6-wasi-sdk`, `LLD 23.1.6 wasm-ld`) | Optional Mode A & Mode B `.wasm` linking |
| **Rust** | `rustc 1.86.0 (05f9846f8 2025-03-31)` | Optional experimental Solana program builds |
| **Agave / Solana CLI** | `solana-cli 4.4.2` (`platform-tools v1.57`) | Optional experimental Solana program builds & localnet tests |
| **Anchor CLI** | `anchor-cli 0.32.1`, `anchor-lang = "=0.32.1"` | Optional experimental Solana program builds |

> **Workspace Hygiene Rule:** All ephemeral Blood compiler caches (`BLOOD_DB`, `BLOOD_PKG_CACHE`, `XDG_CACHE_HOME`) and local Solana test ledgers are staged under `${TMPDIR:-/tmp}`, never inside the Git working tree.

---

## 2. Clean-Checkout Verification (Zero External Toolchains Required)

From a fresh clone of `airlock-core` with only Node.js `>= 22.0.0` and Python 3 installed:

```bash
# 1. Verify repository hygiene, secret absence, file-size limits, and legal files
npm run hygiene

# 2. Verify pinned SHA-256 digests of committed Mode A WASM modules & snapshots
(cd packages/engine && sha256sum -c SHA256SUMS)
(cd packages/evidence && sha256sum -c SHA256SUMS)
(cd packages/snapshots && sha256sum -c SHA256SUMS)

# 3. Run all core test suites and the standalone CLI demo
npm run validate
```

On macOS, substitute `shasum -a 256 -c SHA256SUMS` if `sha256sum` is not installed.

---

## 3. Deterministic Rebuild of Mode A Curated WASMs (`@al9/engine`)

After fetching the pinned Blood `v0.0.24` and `wasi-sdk-35.0` toolchains (`bash scripts/fetch-toolchains.sh`):

```bash
(cd packages/engine && bash ./scripts/build.sh)
(cd packages/engine && sha256sum -c SHA256SUMS)
npm run test:engine
```

`packages/engine/dist/models-manifest.json` pins the canonical RFC 8785 `manifestDigest`:
- `manifestDigest`: `25486c8d37767e41c6423c9e4c3bf3b2d9d2c96fc5cbb8ea460172fd3c267c40`

All 8 modules (`m0-guarded`, `m0-teaching`, `m1-guarded`, `m1-teaching`, `m2-guarded`, `m2-teaching`, `m3-guarded`, `m3-teaching`) are compiled with `--opt z`, `--max-memory=67108864`, and verified for `0` host imports.

---

## 4. Deterministic Rebuild of Mode B Compiler & VFS (`@al9/authoring`)

Mode B's generated binaries exceed `10 MiB` and are gitignored. Rebuild and verify them locally:

```bash
bash scripts/fetch-toolchains.sh --with-source
sh packages/authoring/scripts/build.sh
```

Expected SHA-256 digests (pinned in `packages/authoring/dist/authoring-manifest.json` and verified by `packages/authoring/scripts/build.sh`; `packages/authoring/SHA256SUMS` covers git-tracked package files):

| Artifact | Host Build Platform | Raw Size | Gzip-9 Size | Pinned SHA-256 |
|---|---|---:|---:|---|
| `packages/authoring/dist/browser-compiler.wasm` | `macos-arm64` | `24,701,681 B` | `8,256,236 B` | `07ccfe85b996051dd418d94426f9c3518293e40fc48eb09aee9a7a3e382d61ee` |
| `packages/authoring/dist/browser-compiler.wasm` | `linux-x86_64` | `24,701,685 B` | `8,256,238 B` | `2472645e6ce902212c82c8807036b0593f6b4a72a34cb3fca8732bfdb13b3fc0` |
| `packages/authoring/dist/stdlib-verify-v0.0.24.vfs` | `macos-arm64` & `linux-x86_64` | `12,128,181 B` | `2,793,168 B` | `8cdaba3c28836fafe4186f1ca9e7dce1fffc8a480545c66f5b21f8694967e5df` |

Once built, run the full Mode B regression suite:

```bash
npm run test:authoring
```

---

## 5. Deterministic Snapshot & Experimental Solana Verification

```bash
# Verify snapshot generation determinism (shuffled-input parity across independent seeds)
npm run test:snapshots

# Verify experimental Solana Anchor programs offline & on ephemeral localnet
(cd solana/programs/airlock_registry && anchor build -- --offline)
bash solana/clients/registry/test-local.sh

(cd solana/programs/airlock_merkle_drop && cargo test --offline)
bash solana/clients/drop/test-local.sh
```
