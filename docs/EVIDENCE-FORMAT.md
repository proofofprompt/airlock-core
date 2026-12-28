# Evidence Bundle Format & Replay Semantics

> Licensed under [CC-BY-4.0](../LICENSE-DOCS).

Airlock Core uses a single canonical JSON evidence format (`al9.evidence-bundle.v1`) implemented in zero-dependency `@al9/evidence` (`packages/evidence/`, JSON Schema Draft 2020-12 at `packages/evidence/schemas/al9.evidence-bundle.v1.schema.json`) shared across Mode A (`curated-wasm`) and Mode B (`authored-bir`).

---

## 1. Bundle Structure (`al9.evidence-bundle.v1`)

```json
{
  "schema": "al9.evidence-bundle.v1",
  "mode": "curated-wasm | authored-bir",
  "model": { "...": "id, revision, variant, sourceSha256, finiteDomains, initialState, assumptions, invariants, sourceText (Mode B)" },
  "engine": { "...": "engineId, compilerVersion, verifyVersion, buildId, wasmSha256, vfsSha256 (Mode B), abi, hostImportsCount: 0" },
  "limits": { "...": "maxStates, maxEdges, maxDepth, maxBytes, wallTimeMs, maxSteps (Mode B), maxAllocs (Mode B)" },
  "report": {
    "verdict": "PASS | FAIL | INCONCLUSIVE | ERROR | CANCELLED | COMPILE_ERROR",
    "terminationReason": "EXHAUSTED | VIOLATION_FOUND | STATE_LIMIT | EDGE_LIMIT | DEPTH_LIMIT | STEP_LIMIT | MEMORY_LIMIT | ALLOC_LIMIT | TIME_LIMIT | CANCELLED | COMPILE_ERROR | TRAP | ERROR",
    "discoveredStates": 4,
    "examinedEdges": 6,
    "maxStateDepth": 2,
    "rawVerifyDepth": 2,
    "witnessDigest": "<64-char lower-case sha256 or null>",
    "violatedInvariantId": "M0_MUTUAL_EXCLUSION"
  },
  "witness": {
    "violatedInvariantId": "M0_MUTUAL_EXCLUSION",
    "stepCount": 2,
    "initialState": { "code": "00", "inner": false, "outer": false },
    "actions": ["open_inner", "open_outer"],
    "states": [ { "...": "step 0" }, { "...": "step 1" }, { "...": "step 2" } ],
    "steps": [
      {
        "index": 1,
        "action": "open_inner",
        "fromState": { "...": "" },
        "resultingState": { "...": "" },
        "changedFields": [{ "field": "inner", "from": false, "to": true }],
        "invariantOk": true,
        "violatedInvariantId": null
      }
    ]
  },
  "digests": {
    "descriptorDigest": "<64-char lower-case sha256>",
    "buildDigest": "<64-char lower-case sha256>",
    "witnessDigest": "<64-char lower-case sha256 or null>",
    "reportDigest": "<64-char lower-case sha256>",
    "bundleDigest": "<64-char lower-case sha256>"
  },
  "nonDeterministicObservation": {
    "exportedAtUtc": "2026-12-28T00:00:00Z",
    "solveMs": 1.4,
    "memoryAfterBytes": 1179648
  }
}
```

### Mandatory Structural & Input Safety Rules
- **No Fabricated Witnesses:** `witness` MUST be `null` whenever `report.verdict !== "FAIL"`. On `FAIL`, `steps.length === actions.length`, `states.length === actions.length + 1`, and `stepCount === actions.length`.
- **Strict RFC 8259 JSON Parser (`strict-json.js`):** Enforces a `1,048,576`-byte (`1 MiB`) input cap and maximum nesting depth `64`; rejects duplicate object keys at any depth (including `__proto__`), lone UTF-16 surrogates, unescaped control characters, trailing tokens, and non-finite numbers.

---

## 2. RFC 8785 JCS Canonicalization & Digest Formulas

All digests are lowercase 64-hex SHA-256 over **RFC 8785 JSON Canonicalization Scheme (JCS)** UTF-8 bytes (`packages/evidence/src/jcs.js`), cross-checked byte-for-byte against an independent Python standard-library implementation in `packages/evidence/test/run-tests.mjs`:

- **Key Ordering:** Lexicographic sort by UTF-16 code units (RFC 8785 §3.2.3).
- **Numbers:** ES2015+ IEEE-754 shortest round-trip serialization; `-0` canonicalizes to `0`; `NaN`, `Infinity`, and `BigInt` are rejected.
- **Strings:** Minimal RFC 8785 §3.2.2.2 escaping; lone surrogates are rejected.

### Deterministic Digests (`computeBundleDigests`)

| Digest Field | Formula |
|---|---|
| `descriptorDigest` | `SHA-256(JCS(model))` |
| `buildDigest` | `SHA-256(JCS(engine))` |
| `witnessDigest` | `null` if `witness === null`, else `SHA-256(JCS(witness))` |
| `reportDigest` | `SHA-256(JCS({ descriptorDigest, buildDigest, limits, report }))` |
| `bundleDigest` | `SHA-256(JCS({ schema, mode, model, engine, limits, report, witness }))` |

### Strict Volatile Exclusion
Both `digests` (preventing self-referential hashing) and `nonDeterministicObservation` (timestamps, `solveMs`, host memory telemetry, user-agent strings) are strictly excluded from all five digests. Identical verification runs on different operating systems, browsers, or timestamps produce **bit-identical** digests.

---

## 3. Orthogonal Verification Claims (Replay vs. Shortest-Path vs. On-Chain)

`packages/evidence/src/replay.js` strictly separates three independent verification dimensions:

| Dimension | Statuses | What It Establishes | What It Does **NOT** Establish |
|---|---|---|---|
| **1. Independent Replay / Re-Verification** (`REPLAY_STATUS`) | `REPLAY_VERIFIED`, `PASS_RECHECKED`, `PASS_UNRECHECKED`, `INCOMPLETE_UNVERIFIED`, `UNKNOWN_BUILD` (`"Matching build unavailable."`), `UNKNOWN_COMPILER`, `UNKNOWN_VFS`, `DIGEST_REJECTED`, `REPLAY_REJECTED`, `REPRODUCTION_*_MISMATCH` | **Mode A:** Re-executes every step against the pinned WASM `model_step` & `model_check_state` (or full re-exploration for `PASS_RECHECKED`). **Mode B:** Locally recompiles `model.sourceText` under pinned compiler + VFS digests and checks verdict, counts, witness, and digests. | Does not prove shortest-path minimality and does not audit deployed smart-contract bytecode. |
| **2. Shortest-Path Minimality** (`SHORTEST_PATH_STATUS`) | `NOT_CHECKED`, `SHORTEST_PATH_CONFIRMED`, `NON_MINIMAL_WITNESS`, `BFS_DISAGREEMENT` | Confirmed **only** when a separate BFS search proves no shorter violating trace exists. | Independent of on-chain registration. |
| **3. On-Chain Digest Commitment** (`ON_CHAIN_STATUS`) | `ON_CHAIN_COMMITTED`, `ON_CHAIN_MISMATCH`, `ON_CHAIN_NOT_FOUND` | Confirms a finalized Devnet `airlock_registry` PDA stores matching canonical digests. Always returns `establishesModelTruth: false`. | Does **not** prove model truth, off-chain artifact availability, or smart-contract audit status. |
