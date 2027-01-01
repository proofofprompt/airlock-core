# Airlock Core Minimal TypeScript SDK Reference (`@al9/sdk`)

> Licensed under [CC-BY-4.0](../LICENSE-DOCS).

`@al9/sdk` is the minimal, offline, zero-dependency TypeScript/ESM programmatic API for Airlock Core. It wraps `@al9/engine`, `@al9/evidence`, and `@al9/cli`'s curated Mode A model registry/codecs so Node.js and TypeScript applications can run finite-state verification, independently replay canonical `al9.evidence-bundle.v1` bundles, render audit-boundary summaries, and execute typed trace conformance checks with bit-for-bit parity against the `airlock` CLI.

- **Runtime:** Node.js `>= 22.0.0` (built-ins + workspace packages only)
- **Third-party runtime dependencies:** `0`
- **Network calls:** `0` (strictly local & offline)
- **Package exports:** `"types": "./types/index.d.ts"` and `"import": "./src/index.js"`

> [!NOTE]
> **TypeScript Typechecking Disclosure:** `@al9/sdk` ships strict `.d.ts` declarations (`packages/sdk/types/index.d.ts`) and pure ESM runtime code (`packages/sdk/src/index.js`) with zero dev/runtime dependencies. Our automated test suite validates an isolated external `.ts` consumer using Node.js 22's built-in type-stripping runtime (`node --experimental-strip-types`). Full static typechecking (`tsc --noEmit`) requires a host TypeScript compiler (`tsc`), which is not bundled in this zero-dependency repository.

---

## Core Guarantees

1. **Non-false-pass discipline:** `checkModel()` never returns `PASS` unless exploration terminates with `EXHAUSTED` and remains within the configured `timeoutMs` budget. Runs exceeding `maxStates`, `maxEdges`, `maxDepth`, or `timeoutMs` return `INCONCLUSIVE`.
2. **Bit-for-bit CLI parity:** `checkModel()` and `replayBundle()` / `replayBundleJson()` produce identical `verdict`, `discoveredStates`, `examinedEdges`, RFC 8785 `bundleDigest`, `replayStatus`, and `shortestPathStatus` values as `airlock check --json` and `airlock replay --json`.
3. **Explicit finite-model non-audit boundary:** Every check, replay, summary, and conformance result includes an explicit disclosure stating that finite-state model verification and trace conformance do **not** audit or prove deployed Solana Rust/BPF smart-contract bytecode or untested runtime paths.

---

## API Surface

### `listCuratedModels(): readonly CuratedModelInfo[]`

Returns frozen metadata descriptors for all curated Mode A models bundled in `@al9/engine`:

- `m0-guarded`, `m0-teaching`
- `m1-guarded`, `m1-teaching`
- `m2-guarded`, `m2-teaching`
- `m3-guarded`, `m3-teaching`

Each entry includes `modelKey`, `modelId`, `shortId`, `title`, `variant`, `description`, `wasmSha256`, `sourceBundleSha256`, `actions`, `assumptions`, and `invariants`.

---

### `checkModel(modelId: ModelId, options?: CheckOptions): Promise<CheckResult>`

Runs offline Mode A verification on a curated model and builds a canonical `al9.evidence-bundle.v1` bundle.

**Options (`CheckOptions`):**
- `maxStates?: number` — Maximum discovered states bound (integer `>= 1`).
- `maxEdges?: number` — Maximum examined edges bound (integer `>= 1`).
- `maxDepth?: number` — Maximum BFS depth bound (integer `>= 0`).
- `timeoutMs?: number` — Post-run wall-clock budget in milliseconds (integer `1..3600000`). If `solveMs > timeoutMs`, the run is downgraded to `INCONCLUSIVE` / `TIME_LIMIT`.
- `exportedAtUtc?: string` — Optional ISO-8601 UTC timestamp placed in volatile `nonDeterministicObservation` (excluded from all digests).

**Returns (`CheckResult`):**
- `modelKey`, `modelId`, `variant`
- `verdict`: `"PASS" | "FAIL" | "INCONCLUSIVE" | "ERROR" | "CANCELLED" | "COMPILE_ERROR"`
- `terminationReason`: `"EXHAUSTED" | "VIOLATION_FOUND" | "STATE_LIMIT" | "EDGE_LIMIT" | "DEPTH_LIMIT" | "TIME_LIMIT" | ...`
- `discoveredStates`, `examinedEdges`, `maxStateDepth`, `rawVerifyDepth`
- `violatedInvariantId`, `witnessStepCount`, `witnessActions`
- `limits`: resolved numeric limits
- `digests`: `{ descriptorDigest, buildDigest, witnessDigest, reportDigest, bundleDigest }`
- `bundleDigest`: canonical RFC 8785 SHA-256 digest of the deterministic core
- `bundle`: full `EvidenceBundleV1` object
- `canonicalJson`: compact RFC 8785 canonical JSON string
- `prettyJson`: formatted JSON string
- `disclaimer`: `MODEL_VS_CONTRACT_DISCLOSURE`

---

### `replayBundle(bundle: EvidenceBundleV1, options?: ReplayOptions): Promise<ReplayResult>`
### `replayBundleJson(rawJson: string, options?: ReplayOptions): Promise<ReplayResult>`

Independently parses, schema-validates, verifies all five RFC 8785 digests, matches the installed SHA-256-verified curated WASM build, and replays the bundle offline.

**Options (`ReplayOptions`):**
- `checkShortestPath?: boolean` — Re-run BFS to confirm witness minimality (`SHORTEST_PATH_CONFIRMED` vs `NON_MINIMAL_WITNESS` / `BFS_DISAGREEMENT`). Defaults to `false`.
- `recheckPass?: boolean` — Exhaustively re-run exploration for `PASS` bundles (`PASS_RECHECKED` vs `PASS_UNRECHECKED`). Defaults to `true`.

**Returns (`ReplayResult`):**
- `ok`: `boolean` (`false` on any parse, schema, digest, build, replay, PASS recheck, or shortest-path failure)
- `status` / `replayStatus`: `ReplayStatus` (e.g. `REPLAY_VERIFIED`, `PASS_RECHECKED`, `PASS_UNRECHECKED`, `INCOMPLETE_UNVERIFIED`, `DIGEST_REJECTED`, `REPLAY_REJECTED`, `UNKNOWN_BUILD`)
- `shortestPathStatus`: `ShortestPathStatus` (`NOT_CHECKED`, `SHORTEST_PATH_CONFIRMED`, `NON_MINIMAL_WITNESS`, `BFS_DISAGREEMENT`)
- `modelVerdict`, `terminationReason`, `shortestPath`, `passRecheck`, `buildCompatibility`, `replay`, `digests`, `bundleDigest`, `bundle`, `errors`, `disclaimer`

---

### `summarizeBundle(bundle: EvidenceBundleV1, replayResult?: ReplayResult | null, options?: SummarizeOptions): EvidenceSummary`

Produces a structured summary object plus a rendered Markdown (`format: "markdown"`, default) or plain-text (`format: "text"`) report via `@al9/evidence`'s `formatHumanSummary`.

Always includes an explicit non-audit boundary object:

```ts
nonAuditBoundary: {
  audited: false,
  disclosure: MODEL_VS_CONTRACT_DISCLOSURE,
}
```

---

### `verifyConformanceTrace<TState, TAction>(spec, adapter): Promise<ConformanceTraceResult<TState, TAction>>`

Minimal typed conformance hook designed to feed downstream implementation-conformance harnesses (`CORE-016`).

Given a `ConformanceTraceSpec<TState, TAction>` (initial expected state, sequence of `{ action, expectedState }` steps, and optional `declaredActions`) and a `ConformanceAdapter<TState, TAction>` (`reset()`, `applyAction(action)`, `observeState()`, optional `compareState(expected, observed)`):

1. Calls `adapter.reset()` and compares `adapter.observeState()` against `spec.initialExpectedState`.
2. Steps sequentially through each `{ action, expectedState }`, comparing expected vs. observed state using `adapter.compareState` or RFC 8785 canonical JSON equality.
3. Fails fast on the first mismatch or adapter error, recording `firstDivergence` with per-field `diff`.
4. Computes `coveredActions` and `uncoveredActions` (relative to `spec.declaredActions`).
5. Always attaches `nonAuditBoundary: { audited: false, provesUntestedPaths: false, disclosure: ... }` so callers never conflate finite trace conformance with exhaustive proof or bytecode audit.

---

## Example: Conformance Trace Hook

```ts
import {
  verifyConformanceTrace,
  type ConformanceAdapter,
  type ConformanceTraceSpec,
} from "@al9/sdk";

interface DoorState {
  inner: boolean;
  outer: boolean;
}
type DoorAction = "open_inner" | "open_outer" | "close_inner" | "close_outer";

let inner = false;
let outer = false;

const adapter: ConformanceAdapter<DoorState, DoorAction> = {
  name: "SyntheticAirlockImpl",
  reset() {
    inner = false;
    outer = false;
  },
  applyAction(action) {
    if (action === "open_inner" && !inner && !outer) inner = true;
    else if (action === "open_outer" && !outer && !inner) outer = true;
    else if (action === "close_inner" && inner) inner = false;
    else if (action === "close_outer" && outer) outer = false;
  },
  observeState() {
    return { inner, outer };
  },
};

const spec: ConformanceTraceSpec<DoorState, DoorAction> = {
  traceId: "m0-open-close-inner",
  modelId: "m0-guarded",
  declaredActions: ["open_inner", "open_outer", "close_inner", "close_outer"],
  initialExpectedState: { inner: false, outer: false },
  steps: [
    { action: "open_inner", expectedState: { inner: true, outer: false } },
    { action: "close_inner", expectedState: { inner: false, outer: false } },
  ],
};

const result = await verifyConformanceTrace(spec, adapter);
// result.ok === true
// result.status === "TRACE_CONFORMANT"
// result.uncoveredActions === ["open_outer", "close_outer"]
```
