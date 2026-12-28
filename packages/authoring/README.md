# `@al9/authoring` — Browser-Native Blood Authoring Runtime (BIR Bytecode VM)

Offline-capable, browser-hosted **Blood `v0.0.24` + complete unmodified `std` (387 files) + `pkg/verify 0.1.0` (17 files)** compiler and BIR Bytecode VM (`blood.eval`) runtime for interactive finite-state model authoring and verification.

- **Zero host imports** (`WebAssembly.Module.imports(mod).length === 0`)
- **Zero C stubs** (`close_stub_required: false`)
- **Zero `COOP`/`COEP` headers required** (no `SharedArrayBuffer`)
- **Zero wallet, network, or host file access** during verification
- **Pinned `--opt 3` compiler artifact** (`browser-compiler.wasm`) + deterministic **`AL9VFS1` VFS pack** (`stdlib-verify-v0.0.24.vfs`, `404` unmodified files: `387` `std` + `17` `pkg/verify 0.1.0`)

---

## Browser BIR Bytecode VM vs. Ahead-of-Time (AOT) WASM Compilation

It is critical to distinguish two execution architectures on Blood `v0.0.24`:

| Execution Path | Where It Runs | Mechanism | Status |
|---|---|---|---|
| **Browser-Hosted BIR Bytecode VM (Mode B)** | In-browser Web Worker (`browser-compiler.wasm`) | Compiles user-authored Blood source with Blood's K2 frontend + BIR lowerer/linker and executes `pub fn run() -> str` inside Blood's real program-mode **BIR Bytecode VM** (`blood.eval.eval_run`) over the unmodified `std` + `pkg/verify 0.1.0` VFS pack. | **SUPPORTED (this package)** |
| **Ahead-of-Time (AOT) `.wasm` Compilation** | Host build pipeline (`blood build --target wasm32-unknown-unknown`) | Invokes Blood's native driver (`blood.drive.main`) + external native `clang` / `wasm-ld` (`wasi-sdk-35.0`) to emit a standalone compiled `.wasm` binary (e.g., Mode A pre-verified showcase models). | **NO-GO in-browser** on Blood `v0.0.24` |

**Why in-browser AOT `.wasm` emission is `NO-GO` on Blood `v0.0.24`:** Blood `v0.0.24`'s native driver (`blood.drive.main`) depends on POSIX `dladdr` and spawns external native `clang`/`wasm-ld` processes. In-browser authoring therefore does **not** emit AOT `.wasm` modules; it executes user models cleanly inside Blood's BIR Bytecode VM with zero host imports and zero C stubs.

---

## 1. Package Layout

```text
packages/authoring/
├── package.json                       # Apache-2.0 package metadata & scripts
├── README.md                          # Architecture, API reference & build guide
├── LICENSING.md                       # Redistribution & third-party license verification
├── THIRD-PARTY-NOTICES.txt            # Compliant notices (Blood MIT, Unicode V3, wasi-sdk Apache-2.0+LLVM)
├── SHA256SUMS                         # Checksums for tracked sources & staged dist artifacts
├── dist/
│   ├── authoring-manifest.json        # Tracked manifest pinning SHA-256 digests, ABI, & limits
│   ├── browser-compiler.wasm          # Staged --opt 3 WASM (~23.56 MiB raw / ~7.87 MiB gzip-9; gitignored >10 MB)
│   └── stdlib-verify-v0.0.24.vfs      # Staged AL9VFS1 pack (11.57 MiB raw / 2.66 MiB gzip-9; gitignored >10 MB)
├── scripts/
│   ├── build.sh                       # Cross-platform build (linux-x86_64, linux-arm64, macos-arm64)
│   └── pack_vfs.mjs                   # Deterministic AL9VFS1 packer & inspector
├── source/browser-compiler/
│   ├── main.blood                     # Blood v0.0.24 freestanding compiler wrapper
│   └── package.blood                  # Compiler package manifest
├── src/
│   ├── index.js                       # Public ES module barrel export
│   ├── capabilities.js                # Desktop vs mobile detector & WASM/browser feature probe
│   ├── limits.js                      # Empirical Mode B operational limits & artifact pins
│   ├── model-inspector.js             # Static Blood source parser (`SOURCE-PARSED` badge, 0 hardcoded rules)
│   ├── compiler-core.js               # Pure-ESM WASM compiler & verdict/diagnostic normalizer
│   ├── authoring-worker.js            # Dedicated ES module Web Worker
│   └── authoring-client.js            # Main-thread Tier-2 installer, worker lifecycle, CANCEL & recycling
├── templates/
│   ├── index.js                       # Starter template registry & URL resolver
│   ├── airlock-safe.blood             # Airlock Doors (Guarded — PASS)
│   ├── airlock-buggy.blood            # Airlock Doors (Teaching Bug — FAIL)
│   ├── escrow-safe.blood              # Escrow Release (Guarded — PASS)
│   ├── escrow-buggy.blood             # Escrow Release (Teaching Bug — FAIL)
│   ├── timelock-safe.blood            # Timelock Expiry (Guarded — PASS)
│   ├── timelock-buggy.blood           # Timelock Expiry (Teaching Bug — FAIL)
│   └── bounded-edge-template.blood    # Custom Bounded-Edge verify.Model<S, A> template
└── test/
    └── run-tests.mjs                  # Comprehensive automated verification suite
```

---

## 2. JavaScript API Reference

All modules are zero-dependency standard ES modules (`"type": "module"`).

### 2.1 Capability Detection (`capabilities.js`)

```js
import { detectAuthoringCapabilities, probeBrowserFeatures } from "@al9/authoring/capabilities";

const caps = detectAuthoringCapabilities();
// {
//   supported: boolean,              // true only on qualified desktop browsers
//   tier2Eligible: boolean,
//   desktopQualified: boolean,
//   modeAAvailable: boolean,         // remains true on mobile so Mode A works
//   offlineCacheSupported: boolean,  // Service Worker + Cache API availability
//   reasonCode: "OK" | "MOBILE_VIEWPORT" | "MOBILE_DEVICE" | "LOW_DEVICE_MEMORY" | "MISSING_REQUIRED_FEATURES",
//   missingFeatures: string[],
//   headline: string,
//   explanation: string,             // human-readable disclosure explaining ~11 MB / 328-581 MiB envelope
//   features: { wasmCore, wasmSimd128, wasmBulkMemory, wasmBigInt64, webWorkers, serviceWorker, cacheApi, webCrypto },
//   device: { viewportWidth, viewportHeight, maxTouchPoints, coarsePointer, deviceMemoryGiB, ... }
// }
```

### 2.2 Operational Limits (`limits.js`)

```js
import { MODE_B_LIMITS, ARTIFACT_PINS, resolveModeBLimits } from "@al9/authoring/limits";
```

| Limit Key | Default Value | Hard Ceiling / Notes |
|---|---:|---|
| `maxSourceBytes` | `262,144` (`256 KiB`) | Pre-flight UTF-8 check before WASM allocation (`ERROR / SOURCE_SIZE_LIMIT_EXCEEDED`) |
| `maxStates` | `2,000` | `fastMaxStates: 1,000`, `hardMaxStates: 5,000` |
| `maxEdges` | `10,000` | Native pre-admission via bounded-edge template + host defense-in-depth |
| `maxDepth` | `256` | Hard cap `1,024` |
| `maxSteps` | `5,000,000` | Hard cap `50,000,000`; traps as `INCONCLUSIVE / STEP_BUDGET_EXHAUSTED` |
| `maxBytes` | `16,777,216` (`16 MiB`) | Logical VM cap (`~6×` physical → `~97 MiB` standalone / `~367 MiB` VFS); hard cap `64 MiB` |
| `maxAllocs` | `250,000` | Hard cap `1,000,000` |
| `coldInitTimeoutMs` | `60,000 ms` | Bounded one-time cold worker init timeout (fetch + SHA-256 + `WebAssembly.compile`) → `INCONCLUSIVE / COLD_INIT_TIMEOUT` |
| `vfsDeadlineMs` | `25,000 ms` | Per-run compile+verify wall-time deadline (starts after cold init completes) → `INCONCLUSIVE / WALL_TIME_TIMEOUT` |
| `standaloneDeadlineMs` | `5,000 ms` | Per-run standalone wall-time deadline (starts after cold init completes) → `INCONCLUSIVE / WALL_TIME_TIMEOUT` |
| `recycleVfsAboveBytes` | `419,430,400` (`400 MiB`) | Automatic worker disposal after VFS run exceeds threshold |
| `recycleStandaloneAboveBytes` | `67,108,864` (`64 MiB`) | Automatic worker disposal after standalone run exceeds threshold |
| `stackCliff` | `depth 72 → 80..96` | `1 MiB` `--stack-first`; traps cleanly as `ERROR / STACK_OVERFLOW_OR_OOB_TRAP` and recycles worker |

### 2.3 Static Source Inspector (`model-inspector.js`)

```js
import { inspectBloodSource, computeChangedFields } from "@al9/authoring/model-inspector";

const info = inspectBloodSource(bloodSourceString);
// {
//   modelId, title, variant, namespace,
//   entry,                    // e.g. "airlock_model.run"
//   hasCanonicalRunStr,       // true if `pub fn run() -> str` is declared
//   sourceBytes,
//   finiteDomains: string[],
//   assumptions: string[],    // alias: declaredAssumptions
//   exclusions: string[],
//   invariants: [{ id, expression, provenance: "SOURCE-PARSED" }],
//   actions: string[],
//   usesPkgVerify: boolean,
//   usesBoundedEdgeDriver: boolean,
//   needsStdVfs: boolean,
//   provenance: "SOURCE-PARSED",
//   provenanceBadge: "SOURCE-PARSED"
// }
```

### 2.4 Main-Thread Client & Tier-2 Installer (`authoring-client.js`)

```js
import { AuthoringClient, INSTALL_STATES } from "@al9/authoring";

const client = new AuthoringClient({
  wasmUrl: "./assets/authoring/browser-compiler.wasm",
  vfsUrl: "./assets/authoring/stdlib-verify-v0.0.24.vfs",
  workerUrl: new URL("../packages/authoring/src/authoring-worker.js", import.meta.url),
  onStateChange: (stateSnapshot) => {
    // stateSnapshot.state ∈ NOT_INSTALLED | DOWNLOADING | VERIFYING | OFFLINE_READY | UNSUPPORTED_DEVICE | ERROR
  },
});

// 1. Check if Tier-2 assets are already cached offline
const ready = await client.checkInstalled();

// 2. Desktop opt-in download + SHA-256 verification + atomic Cache Storage commit
if (!ready && client.getCapabilities().supported) {
  await client.install({
    onProgress: ({ loadedBytes, totalBytes, percent, file }) => { /* update UI */ },
  });
}

// 3. Compile & verify user-authored Blood source
const result = await client.run(bloodSource, {
  limits: { maxStates: 2000, maxEdges: 10000, maxDepth: 256, maxSteps: 5000000 },
  onProgress: ({ phase, discovered, examinedEdges, depth }) => { /* live progress */ },
});

// 4. Hard cancellation (immediately terminates worker & discards late messages)
client.cancel();

// 5. Independent Mode B evidence replay
const replay = await client.replay({
  source: importedArtifact.model.source,
  expected: { verdict: "FAIL", witnessActions: ["open_inner", "open_outer"] },
});

// 6. Clean up on unmount
client.dispose();
```

### 2.5 Canonical Result & Verdict Contract

Every `client.run()` resolves to a normalized object that strictly upholds all non-false-pass invariants:

- **`verdict`:** `"PASS"` | `"FAIL"` | `"INCONCLUSIVE"` | `"COMPILE_ERROR"` | `"ERROR"` | `"CANCELLED"`
  - `COMPILE_ERROR` (syntax, type, unbound name, entry resolution, link errors) is **never** conflated with verification `FAIL` (invariant violation).
  - `CANCELLED`, `INCONCLUSIVE`, `COMPILE_ERROR`, and `ERROR` **never** render as `PASS`.
- **`diagnostics`:** Structured object on non-`PASS`/`FAIL` runs:
  `{ stage, code, item, diagCount, line, col, span: { lo, hi, line, col } | null, message }`
- **`counts`:** `{ discovered, examinedEdges, maxDepth, rawVerifyDepth, vmSteps }`
- **`witness`:** Normalized `{ violatedInvariant, stepCount, initialState, initialInvariantOk, steps: [{ stepIndex, action, fromState, toState, changedFields, invariantOk, invariantName }] }` on `FAIL`, or strictly `null` on `PASS` / `INCONCLUSIVE` / `ERROR` / `COMPILE_ERROR` / `CANCELLED`.
- **`workerRecycled`:** `true` whenever the client automatically disposed the worker due to fault/trap/timeout/cancel or memory watermark (`> 400 MiB` VFS / `> 64 MiB` standalone).

### 2.6 Starter Templates (`templates/index.js`)

```js
import { STARTER_TEMPLATES, getTemplateUrl } from "@al9/authoring/templates";

for (const tpl of STARTER_TEMPLATES) {
  const url = getTemplateUrl(tpl.id);
  // fetch(url).then((r) => r.text())
}
```

Included templates:
1. `airlock-safe` (`PASS`), `airlock-buggy` (`FAIL`)
2. `escrow-safe` (`PASS`), `escrow-buggy` (`FAIL`)
3. `timelock-safe` (`PASS`), `timelock-buggy` (`FAIL`)
4. `bounded-edge-template` (`verify.Model<S, A>` + native pre-admission bounded-edge BFS driver with shortest-witness reconstruction)

---

## 3. Reproducible Build & Automated Verification

`scripts/build.sh` auto-detects the host platform (`linux-x86_64`, `linux-arm64`, `macos-arm64`), downloads pinned Blood `v0.0.24`, `wasi-sdk-35.0`, and upstream Blood `v0.0.24` source (`41b020de0f8213cccfbd1d538d937ca0eb4b9c1a`) from public GitHub with SHA-256 verification, and stores all caches strictly outside Git under `${AIRLOCK_TOOLCHAIN_CACHE:-${TMPDIR:-/tmp}/airlock-core-toolchains}`.

```sh
# Rebuild browser-compiler.wasm (--opt 3) & stdlib-verify-v0.0.24.vfs
bash packages/authoring/scripts/build.sh

# Run full automated verification suite
npm test --prefix packages/authoring
```

### Cross-Host Artifact SHA-256 Verification

| Artifact | Host Platform | Raw Bytes | Gzip-9 Bytes | SHA-256 | Notes |
|---|---|---:|---:|---|---|
| `dist/stdlib-verify-v0.0.24.vfs` | `macos-arm64` & `linux-x86_64` | `12,128,181` | `2,793,168` | `8cdaba3c28836fafe4186f1ca9e7dce1fffc8a480545c66f5b21f8694967e5df` | **Bit-for-bit identical** across platforms (`404` unmodified files) |
| `dist/browser-compiler.wasm` | `macos-arm64` | `24,701,681` | `8,256,236` | `07ccfe85b996051dd418d94426f9c3518293e40fc48eb09aee9a7a3e382d61ee` | `0` host imports, `0` C stubs |
| `dist/browser-compiler.wasm` | `linux-x86_64` (canonical) | `24,701,698` | `8,253,603` | `06f09d912c19a837b752021e4b00aec2f7db0e39ad0a62c50ffe2b405a3b85ff` | `0` host imports, `0` C stubs; bit-for-bit reproducible across Ubuntu 24.04 & GitHub Actions `ubuntu-latest` with canonical `WASI_DIR=/tmp/airlock-core-toolchains/wasi-sdk-35.0-linux-x86_64` |

`scripts/build.sh` enforces fail-closed SHA-256 verification by default. Because Blood `v0.0.24` folds `clang --version` (`InstalledDir`) into ThinLTO shard digests, overriding `AIRLOCK_TOOLCHAIN_CACHE` or `WASI_SDK_DIR` to a non-default path alters a small subset of ThinLTO codegen decisions. Use `ALLOW_SHA_DRIFT=1` only when intentionally evaluating an unpinned host platform (e.g., `linux-arm64`) or local compiler wrapper modifications.

---

## 4. Licensing & Redistribution

This package's original code is licensed under **Apache-2.0**. Compiled and packed upstream Blood `v0.0.24` (`MIT`) and `wasi-sdk-35.0` (`Apache-2.0 WITH LLVM-exception`) artifacts are accompanied by full attribution in [`LICENSING.md`](./LICENSING.md) and [`THIRD-PARTY-NOTICES.txt`](./THIRD-PARTY-NOTICES.txt). When deploying browser assets, serve `THIRD-PARTY-NOTICES.txt` with `Content-Type: text/plain; charset=utf-8`.
