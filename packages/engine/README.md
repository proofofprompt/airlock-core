# `@al9/engine` — Airlock Nine Mode A Verification Engine

Production Mode A finite-state verification engine compiled from pinned **Blood `v0.0.24`** (`41b020de0f8213cccfbd1d538d937ca0eb4b9c1a`) and official **`pkg/verify` `0.1.0`** (`blake3:aba798d9b2015ce8b0b00bd7c4b261c4eb4dce4e5ebe5681493b44d6226e4b0a`) into **8 freestanding, zero-import WebAssembly (`wasm32-unknown-unknown`) modules** linked with `--max-memory=67108864` (`64 MiB`).

> **Scope Disclaimer:** All four curated models (`M0`–`M3`, guarded & teaching) are synthetic finite-state abstractions. Finite-model verification does **not** audit deployed Solana bytecode, account loading, transaction scheduling, CPIs, or arithmetic widths.

---

## 1. Curated Models (`dist/models/` & `dist/models-manifest.json`)

Every WASM binary is compiled with `--opt z`, declares **`0` host imports (`imports: []`)**, enforces **`--max-memory=67108864` (`64 MiB`)**, and fits in `24.9–27.7 KiB` (`25.5–28.3 KB`) gzipped (`210.2 KiB` / `215.2 KB` total):

| Model Key | Model | Variant | Expected Verdict | States / Edges / `maxStateDepth` (`rawVerifyDepth`) | Raw / Gzip-9 |
|---|---|---|---|---|---:|
| `m0-guarded` | M0 · Two-Door Airlock | `guarded` | `PASS` | `3` / `4` / `1` (`2`) | 64.5 / 24.9 KiB |
| `m0-teaching` | M0 · Two-Door Airlock | `teaching` | `FAIL` (`M0_MUTUAL_EXCLUSION`, depth `2`: `00 → 10 → 11`) | `4` / `6` / `2` (`2`) | 64.5 / 24.9 KiB |
| `m1-guarded` | M1 · Escrow Release | `guarded` | `PASS` (full release & full refund reachable) | `4` / `3` / `2` (`2`) | 66.7 / 25.7 KiB |
| `m1-teaching` | M1 · Escrow Release | `teaching` | `FAIL` (`M1_MUTUAL_EXCLUSION`, depth `2`: `release_one → refund_remaining`) | `5` / `4` / `2` (`2`) | 66.7 / 25.7 KiB |
| `m2-guarded` | M2 · Timelock Expiry | `guarded` | `PASS` (exact unlock, extension, auth B reachable) | `50` / `94` / `8` (`8`) | 71.1 / 26.8 KiB |
| `m2-teaching` | M2 · Timelock Expiry | `teaching` | `FAIL` (`M2_UNLOCK_TIME`, depth `1`: `withdraw_by_A`, ticks never erase) | `13` / `16` / `2` (`1`) | 71.1 / 26.8 KiB |
| `m3-guarded` | M3 · 2-of-3 Multisig | `guarded` | `PASS` (epoch-0, epoch-1 w/ D, cancel reachable) | `80` / `120` / `5` (`5`) | 73.9 / 27.7 KiB |
| `m3-teaching` | M3 · 2-of-3 Multisig | `teaching` | `FAIL` (`M3_QUALIFYING_QUORUM`, depth `4`: `approve_A → approve_B → rotate_replace_A → execute`, `0` epoch-1 qualifying votes) | `229` / `302` / `5` (`4`) | 73.9 / 27.7 KiB |

### Semantic Disclosures (`maxStateDepth` vs. `rawVerifyDepth`)
- **Traversal & Check Timing:** FIFO BFS matching `pkg/verify 0.1.0` check-on-FIFO-dequeue semantics.
- **`maxStateDepth` vs. `rawVerifyDepth`:** `pkg/verify 0.1.0` (`space.blood:699`) updates `Graph.depth` on revisit edges (reporting `2` on `m0-guarded`). Every result exports **both** `maxStateDepth` (true shortest-path max depth: `1` on `m0-guarded`) and `rawVerifyDepth` (`2` on `m0-guarded`).
- **Native `max_edges` Enforcement:** When `maxEdges` is finite (default `1,000,000`), `model_verify_run` executes our generic bounded-edge BFS driver (`blood/common/bounded_bfs.blood`) over `verify.Model<S, A>` without retaining `Space.edges` (`1M`-edge runs stay `≤ 8 MiB`). When `maxEdges === 0xFFFFFFFF` (`UNLIMITED`), it invokes official `pkg/verify 0.1.0` `verify.Spec.try_explore` directly. Both drivers produce 100% identical counts and witnesses across all 8 models.

---

## 2. Unified WASM ABI (`al9-engine-v1`)

All 8 modules export the exact same symbol set with **0 host imports**:

| Export | Signature | Description |
|---|---|---|
| `memory` | `WebAssembly.Memory` | Initial 17 pages (`1.06 MiB`), hard linker maximum 1024 pages (`64 MiB`) |
| `blood_alloc` | `(len: u32, align: u32) -> u32` | Allocates UTF-8 JSON output buffer inside linear memory |
| `blood_free` | `(ptr: u32, len: u32) -> void` | Frees output buffer |
| `model_root` | `(flag: u32) -> u32` | Keep-alive anchor; `model_root(0) >>> 0 === 0x414c3931` (`"AL91"`) |
| `model_metadata` | `(out_ptr: i32, out_cap: i32) -> i32` | Writes full structured model metadata JSON; returns byte length or `-1` |
| `model_verify_run` | `(max_states: u32, max_edges: u32, max_depth: u32, out_ptr: i32, out_cap: i32) -> i32` | Runs verification (`0xFFFFFFFF` = unlimited); writes UTF-8 JSON result; returns byte length or `-1` |
| `model_step` | `(state_id: u32, action_id: u32) -> i32` | Pure deterministic transition; returns next `state_id >= 0` or `-1` (disabled / out of domain) |
| `model_check_state` | `(state_id: u32) -> i32` | Returns `1` (all invariants hold), `0` (violated), or `-1` (out of domain) |
| `model_actions_mask` | `(state_id: u32) -> u32` | Bitmask of enabled actions (`bit i = 1 << i`), or `0` (terminal / out of domain) |

---

## 3. JavaScript API

Import from `packages/engine/src/index.js` (or subpath exports `./client`, `./worker`, `./runtime`, `./jcs`, `./constants`):

```js
import {
  EngineClient,
  DEFAULT_MAX_STATES,   // 100_000
  DEFAULT_MAX_EDGES,    // 1_000_000
  DEFAULT_WALL_TIME_MS, // 5_000
  VERDICTS,             // { PASS, FAIL, INCONCLUSIVE, ERROR, CANCELLED }
  canonicalizeJson,
  canonicalDigest,
} from "@al9/engine";

// 1. Load versioned manifest
const manifest = await (await fetch("./manifests/models-manifest.json")).json();

// 2. Construct controller (manages dedicated ES module Web Worker automatically)
const engine = new EngineClient({
  manifest,
  modelsBaseUrl: new URL("./", window.location.href).href, // resolves entry.wasmPath
  workerUrl: new URL("./engine/worker.js", window.location.href),
  defaultWallTimeMs: 5000,         // hard wall-time deadline via worker.terminate()
  defaultMaxStates: 100_000,
  defaultMaxEdges: 1_000_000,
  recycleMemoryBytes: 16 * 1024 * 1024, // auto-recycle worker > 16 MiB or on any fault/cancel/timeout
});

// Optional: preload WASM bytes for zero-network offline execution (no fetch inside worker)
// engine.preloadModelBytes("m0-guarded", uint8ArrayBytes);

// 3. Run verification with live PROGRESS events
const result = await engine.runVerification({
  modelKey: "m0-teaching",
  maxStates: 100_000,
  maxEdges: 1_000_000,
  maxDepth: null, // null / Infinity => UNLIMITED
  onProgress: (ev) => {
    // ev = { protocol: "al9-worker-v1", runId, type: "PROGRESS", phase: "loading" | "verifying" | "finalizing", ... }
  },
});

// Deterministic fields (covered by result.resultDigest, RFC 8785 SHA-256):
//   result.verdict              // "PASS" | "FAIL" | "INCONCLUSIVE" | "ERROR" | "CANCELLED"
//   result.terminationReason    // "EXHAUSTIVE" | "VIOLATION" | "MAX_STATES" | "MAX_EDGES" | "MAX_DEPTH" | "WALL_TIME_TIMEOUT" | "USER_CANCELLED" | ...
//   result.discoveredStates
//   result.examinedEdges
//   result.maxStateDepth        // true shortest-path depth
//   result.rawVerifyDepth       // raw pkg/verify depth (disclosing revisit-edge semantics)
//   result.spaceExhausted       // true ONLY on exhaustive PASS
//   result.positiveReachability // object on PASS, null otherwise
//   result.violatedInvariantId  // string on FAIL, null otherwise
//   result.witnessStepCount     // integer on FAIL, null otherwise
//   result.witnessActions       // string[] on FAIL, null otherwise
//   result.witness              // { violatedInvariantId, failureId, detail, stepCount, initialStateId, initialState, actions, steps }
//   result.resultDigest         // RFC 8785 SHA-256 over deterministic fields ONLY
//
// Volatile execution telemetry (strictly excluded from resultDigest):
//   result.volatile             // { solveMs, loadMs, workerTotalMs, mainThreadWallMs, memoryBeforeBytes, memoryAfterBytes, workerRecycledAfterRun, wasmSha256, importsCount }

// 4. Independent WASM Witness Replay
if (result.verdict === "FAIL") {
  const replay = await engine.replayWitness({
    modelKey: "m0-teaching",
    initialStateId: result.witness.initialStateId,
    actions: result.witness.actions,
  });
  // replay = { valid: true, violated: true, violatedAtStep: 2, finalStateId: 3, steps: [...] }
}

// 5. Interactive Step / Metadata Queries
const meta = await engine.getModelMetadata({ modelKey: "m0-guarded" });
const step = await engine.stepInteractive({ modelKey: "m0-guarded", stateId: 0, actionId: 0 });

// 6. Active Main-Thread Cancellation (immediate worker.terminate() + monotonic runId discard)
engine.cancel("USER_CANCELLED");

// 7. Cleanup
engine.dispose();
```

### Worker Protocol v1 (`al9-worker-v1`)
- **Main → Worker:** `{ protocol: "al9-worker-v1", runId, type: "RUN" | "REPLAY" | "METADATA" | "STEP", payload }`
- **Worker → Main:**
  - `{ protocol: "al9-worker-v1", runId, type: "PROGRESS", phase, ... }`
  - `{ protocol: "al9-worker-v1", runId, type: "RESULT", result }`
- **Cancellation (`CANCEL`):** Handled on the main thread via `worker.terminate()` (never cooperative postMessage), returning `verdict: "CANCELLED"` immediately and discarding any stale message whose `runId !== activeRunId`.
- **Mandatory Non-False-Pass Guarantees:** `CANCELLED`, `INCONCLUSIVE` (`MAX_STATES`, `MAX_EDGES`, `MAX_DEPTH`, `WALL_TIME_TIMEOUT`), and `ERROR` (`WASM_OOM_OR_TRAP`, `WASM_DIGEST_MISMATCH`, `WORKER_CRASH`, etc.) are strictly distinct from `PASS`.

---

## 4. Reproducible Build & Regression Tests

Pinned toolchains (`Blood v0.0.24` and `wasi-sdk-35.0`) and ephemeral Blood caches (`BLOOD_DB`, `BLOOD_PKG_CACHE`, `XDG_CACHE_HOME`) are stored strictly outside the Git checkout under `${AIRLOCK_TOOLCHAIN_CACHE:-${TMPDIR:-/tmp}/airlock-core-toolchains}` and `${TMPDIR:-/tmp}/al9-engine-cache.*`. Override `BLOOD_BIN`, `WASI_SDK_DIR`, or `BLOOD_SEED_PKG_CACHE` if toolchains live elsewhere.

```bash
# 1. Fetch & SHA-256-verify pinned Blood v0.0.24 and wasi-sdk-35.0 (outside Git)
bash ./scripts/fetch-toolchains.sh

# 2. Full check + lint (0 findings) + native Blood tests + 8 WASM builds + manifest + SHA256SUMS
cd packages/engine
bash ./scripts/build.sh

# 3. Comprehensive Node.js regression suite (determinism, Python & JS oracle parity, bounds, replay, worker lifecycle)
npm test

# 4. Verify cryptographic checksums
shasum -a 256 -c SHA256SUMS
```

> **Note on `reference/`:** `reference/oracle.py` and `reference/oracle.mjs` are independent test/reference oracles used solely to cross-check Blood `v0.0.24` WASM outputs. They are **never** substituted for Blood in production execution.
