# ITF (Informal Trace Format) Interoperability & Independent Verification

> Licensed under [CC-BY-4.0](../LICENSE-DOCS).

This document evaluates bidirectional trace exchange between Airlock Core's canonical evidence format (`al9.evidence-bundle.v1`) and the **Informal Trace Format (ITF)** used by Apalache and Quint (Apalache ADR-015), and documents the independent Python interoperability consumer (`tools/interop/verify_evidence.py`).

---

## 1. Core Security & Non-False-Pass Invariant

> **Mandatory Invariant:** Any imported ITF trace MUST be treated as **`UNVERIFIED`** until independently replayed against a pinned model and engine. An ITF import MUST NEVER be promoted to `REPLAY_VERIFIED` or `PASS` on import alone.

### Why ITF Traces Cannot Be Trusted on Import
1. **No Cryptographic Binding:** ITF JSON has no canonical digest scheme, no pinned WASM/compiler/VFS SHA-256 hashes, and no binding to `model.sourceSha256` or `limits`.
2. **Untrusted Origin:** An ITF file may be hand-edited, truncated, synthesized by a simulator, or generated from a different model revision or weaker assumption set.
3. **Single-Path Semantics:** Even after successful step-by-step replay against a pinned engine, an ITF trace can at most establish `REPLAY_VERIFIED` (a valid concrete execution path ending in an invariant violation). A single trace can **never** establish `PASS` (exhaustive absence of violations) or `SHORTEST_PATH_CONFIRMED` (which requires a separate BFS minimality check).
4. **No Fabricated Exports:** Exporting to ITF is permitted **only** for `FAIL` evidence bundles with a non-null `witness` (or an explicit counterexample witness). `PASS`, `INCONCLUSIVE`, `CANCELLED`, `ERROR`, and `COMPILE_ERROR` bundles MUST be rejected by the ITF exporter.

---

## 2. Structural Mapping: `al9.evidence-bundle.v1` ↔ Apalache/Quint ITF

### 2.1 Top-Level Mapping

| Airlock Core (`al9.evidence-bundle.v1`) | Apalache / Quint ITF JSON | Mapping Notes |
|---|---|---|
| `model.id`, `model.variant`, `digests.bundleDigest`, `digests.witnessDigest`, `witness.violatedInvariantId` | `#meta` (`format`, `format-description`, `source`, `description`, `airlock` metadata) | Informational only on import; never trusted without pinned replay. |
| Union of keys across `witness.states` | `vars` (`string[]`, deterministic UTF-16 sorted) | Airlock state records are flat or nested JSON objects; top-level keys map to ITF state variables. |
| `witness.states[0..N]` (`N = stepCount`) | `states[0..N]` where each state carries `#meta: { index: i }` | 0-indexed state sequence. `states[0]` equals `witness.initialState`. |
| `witness.actions[0..N-1]` and `witness.steps[i].action` | `states[i]["mbt::actionTaken"]` (Quint MBT convention) and `states[i]["#meta"]["action"]` | Core Apalache ITF has no mandatory action-label field; Quint emits `mbt::actionTaken`. See §2.3. |
| `witness.steps[i].changedFields` | Not present in ITF | Deterministically recomputed on import via `computeStateDiff(states[i-1], states[i])`. |
| `digests.*` (5 RFC 8785 SHA-256 digests) | Not present in ITF | Cannot be reconstructed from ITF alone; requires full `al9.evidence-bundle.v1` bundle. |

### 2.2 Value-Type Mapping

| Domain Type | Airlock Core JSON | Apalache / Quint ITF JSON | Fidelity & Limitations |
|---|---|---|---|
| Boolean | `true` / `false` | `true` / `false` | **Lossless** |
| String / Enum | `"Live"`, `"A"` | `"Live"`, `"A"` | **Lossless** |
| Finite-Domain Integer | JSON integer (`0`, `2`, `42`) | `{ "#bigint": "42" }` (or JSON integer) | **Lossless** within IEEE-754 safe integer range (`[-2^53+1, 2^53-1]`). Larger bigints remain canonical decimal strings on import to prevent precision loss. |
| Solana `u64` | Canonical decimal string (`"18446744073709551615"`) | `{ "#bigint": "18446744073709551615" }` | **Lossless** when decoded as canonical decimal string for integers outside JS safe integer range. |
| Record / Struct | Plain JSON object `{ "inner": false, "outer": false }` | Plain JSON object `{ "inner": false, "outer": false }` | **Lossless** (keys starting with `#` are reserved in ITF). |
| Set | Sorted JSON array (e.g. M3 `members: ["A", "B", "C"]`) | `{ "#set": ["A", "B", "C"] }` | **Lossy directionally:** JSON arrays do not distinguish sets from sequences unless schema metadata is consulted. Importer decodes `#set` to a JSON array. |
| Tuple | JSON array `[a, b]` | `{ "#tup": [a, b] }` | **Lossy directionally:** Same JSON array ambiguity as sets on export without type annotations. |
| Map / Function | Plain JSON object (string keys) | `{ "#map": [[k, v], ...] }` | **Lossy for non-string keys:** String-keyed `#map` decodes to a plain object; non-string-keyed `#map` is preserved as an array of `[key, value]` pairs. |
| Nullable / Option | `null` (e.g. M2 `withdrawnSlot: null`, M3 `voteEpochA: null`) | Quint sum type `{ "tag": "None", "value": { "#tup": [] } }` / `{ "tag": "Some", "value": v }` or JSON `null` | **Convention-dependent:** Core TLA+/ITF has no native `null`. Exporter supports both direct `null` (default for clean JSON round-trip) and Quint `Option` sum-type encoding (`encodeOptionNulls: true`); importer decodes both. |
| Unserializable values | Not permitted in `al9.evidence-bundle.v1` | `{ "#unserializable": "..." }` | **Rejected on import** (cannot be faithfully replayed in finite-state JSON). |

### 2.3 Action / Transition Label Handling

Core Apalache ITF traces are **state-only** sequences (`states[0], states[1], ..., states[N]`). In contrast, `al9.evidence-bundle.v1` requires explicit action labels (`witness.actions` of length `N` and `witness.steps[i].action`) so that `model_step(state, action)` can be replayed deterministically without searching for an action witness.

`tools/interop/itf.mjs` handles this cleanly:
- **On Export:** Emits the action label in `states[i]["#meta"].action` (for `i >= 1`) and, by default (`actionEncoding: "both"`), includes the Quint Model-Based Testing convention variable `"mbt::actionTaken"` in `vars` (`"init"` at state 0, `actions[i - 1]` at state `i`).
- **On Import:**
  1. Checks `states[i]["#meta"].action`, then `"mbt::actionTaken"`, then `"action_taken"` (or a caller-specified `actionVar`).
  2. Strips the synthetic action variable from the decoded state objects so state records match Airlock's model state schema.
  3. If an imported ITF trace is state-only (no action labels present), the importer still succeeds and sets `hasCompleteActionLabels: false` and `actions: [null, ...]`. Such a trace remains strictly `UNVERIFIED` and cannot be replayed by an action-indexed WASM driver until actions are resolved and independently verified.

### 2.4 Reference Model Coverage (M0–M3)

| Model | Variant | States in Witness | ITF Export / Import Parity | Notes |
|---|---|---|---|---|
| **M0** (`M0-two-door-airlock`) | `teaching` | 3 (`stepCount: 2`) | Full lossless round-trip | Booleans (`inner`, `outer`) + optional string `code`. |
| **M1** (`M1-escrow-release`) | `teaching` | 3 (`stepCount: 2`) | Full lossless round-trip | Booleans + small `u8` ints (`#bigint` ↔ integer). |
| **M2** (`M2-timelock-expiry`) | `teaching` | 2 (`stepCount: 1`) | Full lossless round-trip | Includes `null` fields (`withdrawnSlot`, etc.) tested with both `null` and Quint `Option` encoding. |
| **M3** (`M3-multisig-2of3`) | `teaching` | 5 (`stepCount: 4`) | Full lossless round-trip | Includes array (`members`), nullable ints (`voteEpochA..D`), enums (`status`), and `epoch`. |

---

## 3. Prototype Tooling

### 3.1 Zero-Dependency ITF Exporter & Importer (`tools/interop/itf.mjs`)
- **`exportWitnessToItf(bundleOrWitness, options)`**: Converts a `FAIL` `al9.evidence-bundle.v1` bundle or witness into valid ITF JSON (`canonicalJson`, `prettyJson`, `itf`). Rejects `PASS` or non-`FAIL` bundles.
- **`importItfTrace(itfInput, options)`**: Parses untrusted ITF JSON with `@al9/evidence`'s strict RFC 8259 parser (`parseStrictJson`), decodes ITF value wrappers, computes deterministic `changedFields`, and returns an explicitly **`UNVERIFIED`** candidate trace (`verificationStatus: "UNVERIFIED"`, `replayVerified: false`, `establishesModelTruth: false`).
- **`replayItfCandidateTrace(candidate, options)`**: Replays an `UNVERIFIED` candidate trace step-by-step against a pinned `wasmDriver` (`step` + `checkState`). Promotes to `REPLAY_VERIFIED` **only** if every transition is enabled, every resulting state matches byte-for-byte under RFC 8785 JCS, and the terminal state violates the expected invariant; otherwise returns `REPLAY_REJECTED`.

### 3.2 Independent Python Interoperability Consumer (`tools/interop/verify_evidence.py`)
To validate that `al9.evidence-bundle.v1` is genuinely portable and free of single-implementation bias, `tools/interop/verify_evidence.py` implements a standalone verifier in **Python 3.9+ standard library only** (zero `pip` packages):
- Independent recursive-descent strict RFC 8259 JSON parser (1 MiB cap, max depth 64, duplicate-key rejection including `__proto__`, lone UTF-16 surrogate rejection, non-finite number rejection, trailing-data rejection).
- Independent RFC 8785 JCS canonicalizer with UTF-16-BE code-unit key sorting and exact ES2015+ IEEE-754 shortest round-trip number formatting (`-0` → `0`, `1e20` → `100000000000000000000`, `1e21` → `1e+21`, `1e-6` → `0.000001`, `1e-7` → `1e-7`).
- Independent recomputation of all 5 canonical SHA-256 digests (`descriptorDigest`, `buildDigest`, `witnessDigest`, `reportDigest`, `bundleDigest`) plus embedded `model.sourceText` SHA-256 verification.
- Structural and non-false-pass invariant checks (`witness === null` when `verdict !== "FAIL"`, `steps.length === actions.length === stepCount`, `states.length === stepCount + 1`, sequential 1-based step indices, state-chain continuity).
- Structured JSON report (`al9.interop-report.v1`) summarizing canonical-byte parity, digest agreement, and any discrepancies.

---

## 4. Running Interoperability Verification

```bash
# Run full ITF + independent Python consumer test suite
npm run test:interop

# Run the standalone Python consumer directly on one or more evidence bundles
python3 tools/interop/verify_evidence.py path/to/bundle.json
```

---

## 5. Known Limitations & Future Work

1. **No Live Apalache/Quint Runtime in Offline CI:** The offline interoperability suite validates ITF structure against Apalache ADR-015 and Quint MBT conventions without requiring a JVM or Quint binary in CI. Live cross-tool execution with `quint run --out-itf` / `apalache-mc` is a follow-on integration step.
2. **Typed Schema Hints for Sets vs. Arrays:** Because JSON lacks a native set type, exporting an Airlock array field as `{ "#set": [...] }` requires optional field-type hints (`setFields: ["members"]`); otherwise arrays export as JSON arrays or `#tup`.
3. **Python Consumer Scope:** `tools/interop/verify_evidence.py` independently verifies strict JSON syntax, schema/non-false-pass invariants, RFC 8785 JCS canonicalization, and all 5 cryptographic digests. It does **not** execute WASM binaries; dynamic transition replay remains the responsibility of a pinned WASM runtime (`@al9/engine` + `@al9/evidence`).
