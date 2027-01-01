# Evidence Bundle Format (`al9.evidence-bundle.v1`), Canonicalization, Version Negotiation & Replay Semantics

> Licensed under [CC-BY-4.0](../LICENSE-DOCS).

Airlock Core uses a single canonical JSON evidence format (`al9.evidence-bundle.v1`) implemented in zero-dependency `@al9/evidence` (`packages/evidence/`, JSON Schema Draft 2020-12 at [`packages/evidence/schemas/al9.evidence-bundle.v1.schema.json`](../packages/evidence/schemas/al9.evidence-bundle.v1.schema.json)) shared across Mode A (`curated-wasm`) and Mode B (`authored-bir`).

---

## 1. Normative Bundle Structure (`al9.evidence-bundle.v1`)

Every native v1 evidence bundle is a UTF-8 JSON object conforming to `al9.evidence-bundle.v1.schema.json`. All structured objects (`$`, `$.model`, `$.engine`, `$.limits`, `$.report`, `$.witness`, `$.witness.steps[*]`, `$.digests`) enforce `additionalProperties: false`.

```json
{
  "schema": "al9.evidence-bundle.v1",
  "mode": "curated-wasm | authored-bir",
  "model": { "...": "model identity, sourceSha256, initialState, finiteDomains, assumptions, invariants" },
  "engine": { "...": "engineId, compilerVersion, verifyVersion, buildId, wasmSha256, vfsSha256, abi, hostImportsCount" },
  "limits": { "...": "maxStates, maxEdges, maxDepth, maxBytes, wallTimeMs, maxSteps, maxAllocs" },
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
    "initialState": { "inner": false, "outer": false },
    "actions": ["open_inner", "open_outer"],
    "states": [
      { "inner": false, "outer": false },
      { "inner": true, "outer": false },
      { "inner": true, "outer": true }
    ],
    "steps": [
      {
        "index": 1,
        "action": "open_inner",
        "fromState": { "inner": false, "outer": false },
        "resultingState": { "inner": true, "outer": false },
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
    "exportedAtUtc": "2026-12-31T00:00:00.000Z",
    "solveMs": 1.4,
    "memoryAfterBytes": 1179648
  }
}
```

### 1.1 Section-by-Section Required & Optional Fields

| Section | Required Fields | Optional Fields | Key Constraints |
|---|---|---|---|
| Root (`$`) | `schema`, `mode`, `model`, `engine`, `limits`, `report`, `witness`, `digests` | `nonDeterministicObservation` (`object \| null`) | `schema === "al9.evidence-bundle.v1"`; `mode ∈ {"curated-wasm", "authored-bir"}` |
| `model` | `id`, `revision`, `variant`, `sourceSha256`, `assumptions`, `initialState`, `finiteDomains`, `invariants` | `sourceText`, `name`, `title`, `namespace`, `entry`, `actions`, `stateFields`, `exclusions`, `semanticsVersion`, `sourcePath`, `sourceFiles` | `id` matches `^[A-Za-z0-9._-]+$`; `sourceSha256` is 64-char lowercase hex; if `sourceText` is a string, `SHA-256(sourceText)` MUST equal `sourceSha256` |
| `engine` | `engineId`, `compilerVersion`, `verifyVersion`, `buildId`, `wasmSha256`, `abi` | `vfsSha256`, `wasmBytes`, `vfsBytes`, `flags`, `dependencyLockDigest`, `hostImportsCount`, `target`, `emit`, `entry`, `modulePath`, `pkgVerifyMounted` | `wasmSha256` is 64-char lowercase hex; `verifyVersion` is non-empty string or `null`; `vfsSha256` and `dependencyLockDigest` are 64-char lowercase hex or `null` |
| `limits` | `maxStates`, `maxEdges`, `maxDepth`, `maxBytes`, `wallTimeMs` | `maxSteps`, `maxAllocs` | All required fields are non-negative integers; `maxSteps` and `maxAllocs` are non-negative integers or `null` |
| `report` | `verdict`, `terminationReason`, `discoveredStates`, `examinedEdges`, `maxStateDepth`, `rawVerifyDepth`, `witnessDigest` | `violatedInvariantId`, `vmSteps`, `diagnostics`, `provenance` | `rawVerifyDepth` and `vmSteps` are non-negative integers or `null`; `report.witnessDigest` MUST equal `digests.witnessDigest` |
| `witness` | When `verdict === "FAIL"`: `violatedInvariantId`, `stepCount`, `initialState`, `actions`, `states`, `steps`. Otherwise: `null`. | `provenance` (`string`) | `actions.length === stepCount`; `steps.length === stepCount`; `states.length === stepCount + 1`; `states[0]` equals `initialState` (by JCS equality); `steps[i].index === i + 1` |
| `digests` | `descriptorDigest`, `buildDigest`, `witnessDigest`, `reportDigest`, `bundleDigest` | *(none)* | All 64-char lowercase hex; `witnessDigest` is `null` iff `witness === null` |
| `nonDeterministicObservation` | *(optional)* | Any volatile runtime telemetry (`exportedAtUtc`, `solveMs`, `memoryAfterBytes`, `legacyImport`, etc.) | Strictly excluded from all 5 canonical digests |

### 1.2 Mandatory Structural & Input Safety Rules

1. **No Fabricated Witnesses (`FABRICATED_PASS_WITNESS` / `UNEXPECTED_WITNESS` / `MISSING_FAIL_WITNESS`):**
   - Whenever `report.verdict !== "FAIL"`, `witness` MUST be `null`, `report.witnessDigest` MUST be `null`, and `digests.witnessDigest` MUST be `null`.
   - Whenever `report.verdict === "FAIL"`, `witness` MUST be a valid witness object and both `report.witnessDigest` and `digests.witnessDigest` MUST be 64-char lowercase hex matching `SHA-256(JCS(witness))`.
2. **Non-False-Pass Invariant:**
   - Bounded, timed-out, cancelled, trapped, or errored runs MUST report `INCONCLUSIVE`, `CANCELLED`, `ERROR`, or `COMPILE_ERROR` — never `PASS`.
   - Compilation failures MUST report `COMPILE_ERROR`, never `FAIL`.
3. **Witness Step Consistency:**
   - `steps.length === actions.length === stepCount` and `states.length === stepCount + 1`.
   - `states[0]` MUST equal `witness.initialState` under canonical JCS equality.
   - For each `i` in `0..stepCount-1`: `steps[i].index === i + 1`, `steps[i].action === actions[i]`, `steps[i].resultingState` equals `states[i + 1]`, and if `steps[i].fromState` is present it MUST equal `states[i]`.
4. **Finite-Domain & Solana `u64` Validation:**
   - When `model.finiteDomains` is a structured object (arrays, `{ enum }`, `{ type: "bool"|"boolean" }`, or `{ type: "int"|"integer", min, max }`), `model.initialState`, `witness.initialState`, `witness.states[*]`, and `witness.steps[*].resultingState` are validated against it (`OUT_OF_DOMAIN`).
   - Any Solana `u64` value validated via `validateU64String` MUST be a canonical unsigned base-10 decimal string matching `^(0|[1-9][0-9]*)$` within `[0, 18446744073709551615]`.
5. **Embedded Source Integrity (`TAMPERED_SOURCE_DIGEST`):**
   - Whenever `model.sourceText` is a string, `SHA-256(UTF-8(model.sourceText))` MUST exactly equal `model.sourceSha256`.
6. **Strict RFC 8259 JSON Parsing (`packages/evidence/src/strict-json.js`):**
   - Input is treated as untrusted data (zero code execution, zero network I/O).
   - Enforces a `1,048,576`-byte (`1 MiB`) UTF-8 ceiling (`PAYLOAD_TOO_LARGE`) and maximum nesting depth `64` (`MAX_DEPTH_EXCEEDED`).
   - Rejects duplicate object keys at any nesting depth, including `__proto__` (`DUPLICATE_KEY`), and defines properties via `Object.defineProperty` to prevent prototype pollution.
   - Rejects lone UTF-16 surrogates — both raw and `\uXXXX`-escaped (`LONE_SURROGATE`), unescaped control characters `< 0x20` (`UNESCAPED_CONTROL_CHAR`), trailing bytes/tokens (`TRAILING_DATA`), invalid escapes, and non-finite numbers (`NON_FINITE_NUMBER`).

---

## 2. Canonical Byte Serialization (RFC 8785 JCS) & Digest Formulas

All cryptographic digests in `al9.evidence-bundle.v1` are lowercase 64-character hexadecimal SHA-256 digests computed over **RFC 8785 JSON Canonicalization Scheme (JCS)** UTF-8 byte sequences (`packages/evidence/src/jcs.js`), cross-checked byte-for-byte against an independent Python standard-library implementation in `packages/evidence/test/run-tests.mjs`.

### 2.1 Canonical Byte Rules

- **Encoding:** UTF-8 without BOM; zero insignificant whitespace outside strings.
- **Object Key Ordering (RFC 8785 §3.2.3):** Keys are sorted lexicographically by **UTF-16 code units** (`compareUtf16CodeUnits`), NOT UTF-8 bytes or Unicode scalar values. In particular, supplementary-plane characters encoded as surrogate pairs (e.g., `U+1F600` = `0xD83D 0xDE00`) sort **before** BMP code points `>= U+E000` (e.g., `U+FB33`).
- **Numbers (RFC 8785 §3.2.2.3):** ECMAScript ES2015+ IEEE-754 shortest round-trip representation; `-0` canonicalizes to `0`; `NaN`, `Infinity`, `-Infinity`, and `BigInt` are rejected (`TypeError`).
- **Strings (RFC 8785 §3.2.2.2):** Minimal escaping (`\"`, `\\`, `\b`, `\t`, `\n`, `\f`, `\r`, and lowercase `\u00xx` for other control characters `< 0x20`). Forward slash `/` is NOT escaped. Lone UTF-16 surrogates are rejected (`TypeError`).
- **Unsupported Values:** Cycles, functions, symbols, and `undefined` array elements are rejected; `undefined` object properties are omitted during serialization.

### 2.2 Deterministic Core & Exact Digest Formulas (`computeBundleDigests`)

Let `deterministicCore` be:
```json
{
  "schema": "<bundle.schema>",
  "mode": "<bundle.mode>",
  "model": "<bundle.model>",
  "engine": "<bundle.engine>",
  "limits": "<bundle.limits>",
  "report": "<bundle.report with report.witnessDigest set to computed witnessDigest>",
  "witness": "<bundle.witness or null>"
}
```

| Digest Field | Exact Formula |
|---|---|
| `descriptorDigest` | `SHA-256(UTF-8(JCS(model)))` |
| `buildDigest` | `SHA-256(UTF-8(JCS(engine)))` |
| `witnessDigest` | `null` if `witness === null`, else `SHA-256(UTF-8(JCS(witness)))` |
| `reportDigest` | `SHA-256(UTF-8(JCS({ descriptorDigest, buildDigest, limits, report: normalizedReport })))` |
| `bundleDigest` | `SHA-256(UTF-8(JCS({ schema, mode, model, engine, limits, report: normalizedReport, witness })))` |

### 2.3 Strict Volatile Exclusion

Both `digests` (preventing self-referential hashing) and `nonDeterministicObservation` (timestamps, `solveMs`, host memory telemetry, user-agent strings, legacy import notices) are **strictly excluded** from all five digests. Identical verification runs on different operating systems, browsers, or timestamps produce **bit-identical** canonical digests.

---

## 3. Schema Version Negotiation & Compatibility Rules

Version negotiation is implemented in `packages/evidence/src/version.js` (`parseSchemaVersion`, `negotiateSchemaVersion`, `SCHEMA_NEGOTIATION_STATUS`, `SCHEMA_NEGOTIATION_CODES`, `SUPPORTED_SCHEMA_VERSION`) and invoked automatically by `parseAndValidateBundle` and `validateBundleStructure`.

### 3.1 Schema Identifier Grammar

Airlock Core evidence bundle schema identifiers follow:

```text
al9.evidence-bundle.v<major>[.<minor>]
```

- `<major>` and `<minor>` are canonical unsigned base-10 integers (`0` or `[1-9][0-9]*`, no leading zeros).
- **Canonical minor-0 rule:** Minor version `0` MUST omit `.0`. Thus `al9.evidence-bundle.v1` is canonical for `(major=1, minor=0)`, whereas `al9.evidence-bundle.v1.0` is rejected as `NON_CANONICAL_SCHEMA_VERSION`.

### 3.2 Fail-Closed Negotiation Decision Table (`v1.0` Verifier)

| Input `schema` | `negotiateSchemaVersion` `status` | `negotiateSchemaVersion` `code` | `parseAndValidateBundle` Outcome |
|---|---|---|---|
| `"al9.evidence-bundle.v1"` | `SUPPORTED` | `NATIVE_V1` | Proceeds natively to structural & digest validation |
| `"al9.evidence-bundle.v0"`, `"al9.evidence-bundle.v2"`, `"al9.evidence-bundle.v99"` | `REJECTED` | `UNSUPPORTED_MAJOR_VERSION` | `status: "SCHEMA_REJECTED"`, `code: "UNKNOWN_SCHEMA_VERSION"`, `schemaNegotiation.code: "UNSUPPORTED_MAJOR_VERSION"` |
| `"al9.evidence-bundle.v1.1"`, `"al9.evidence-bundle.v1.2"` | `REJECTED` | `UNSUPPORTED_MINOR_VERSION` | `status: "SCHEMA_REJECTED"`, `code: "UNKNOWN_SCHEMA_VERSION"`, `schemaNegotiation.code: "UNSUPPORTED_MINOR_VERSION"` |
| `"al9.evidence-bundle.v1.0"` | `REJECTED` | `NON_CANONICAL_SCHEMA_VERSION` | `status: "SCHEMA_REJECTED"`, `code: "UNKNOWN_SCHEMA_VERSION"`, `schemaNegotiation.code: "NON_CANONICAL_SCHEMA_VERSION"` |
| Recognized legacy schemas (`airlock-nine.portable-export.v1`, `an-r01.portable-artifact.v1`, `an-r02.evidence-bundle.v1`, `airlock-nine.authoring-evidence.v1`) with `allowLegacyAdapters: true` | `LEGACY_ADAPTATION_REQUIRED` | `LEGACY_SCHEMA_SUPPORTED` | Verifies original legacy digests first, then adapts into `al9.evidence-bundle.v1` with explicit `legacyAdapted: true` and `nonDeterministicObservation.legacyImport` |
| Recognized legacy schemas with `allowLegacyAdapters: false` | `REJECTED` | `LEGACY_ADAPTERS_DISABLED` | `status: "SCHEMA_REJECTED"`, `code: "UNKNOWN_SCHEMA_VERSION"`, `schemaNegotiation.code: "LEGACY_ADAPTERS_DISABLED"` |
| Missing, empty, or non-string (`null`, `undefined`, `""`, `123`) | `REJECTED` | `MISSING_SCHEMA_VERSION` | `status: "SCHEMA_REJECTED"`, `code: "UNKNOWN_SCHEMA_VERSION"`, `schemaNegotiation.code: "MISSING_SCHEMA_VERSION"` |
| Any other unrecognized string | `REJECTED` | `UNKNOWN_SCHEMA_VERSION` | `status: "SCHEMA_REJECTED"`, `code: "UNKNOWN_SCHEMA_VERSION"`, `schemaNegotiation.code: "UNKNOWN_SCHEMA_VERSION"` |

### 3.3 Forward & Backward Compatibility Contract

1. **Fail-Closed on Unknown Minor Versions (`v1.x` in a `v1.0` verifier):** Because `al9.evidence-bundle.v1` enforces `additionalProperties: false` and hashes the entire deterministic core (including `schema`), a `v1.0` verifier MUST NOT silently drop unrecognized fields or guess the semantics of a `v1.x` (`x >= 1`) extension. It MUST reject `v1.x` with `UNSUPPORTED_MINOR_VERSION`.
2. **Backward Compatibility for Future `v1.x` Verifiers:** Any future `v1.x` verifier MUST continue to accept `al9.evidence-bundle.v1` natively, MUST preserve all five digest formulas over the exact `schema` string present in the bundle, and MAY only introduce additive optional fields whose absence preserves exact `v1.0` semantics.
3. **Breaking Major Versions (`v2+` / `v0`):** Any breaking change to required fields, enum semantics, canonicalization rules, or digest formulas requires a major version bump (`al9.evidence-bundle.v2`). Verifiers MUST reject any unsupported major version with `UNSUPPORTED_MAJOR_VERSION` — never silently downgrade or partially parse.

---

## 4. Orthogonal Verification Dimensions (Integrity vs. Replay vs. Exhaustive Recheck vs. Shortest-Path vs. On-Chain)

`@al9/evidence` strictly separates independent verification claims so that passing a weaker check is **never** conflated with passing a stronger check:

| Layer | Function & Statuses | What It Establishes | What It Does **NOT** Establish (Concrete Counterexample) |
|---|---|---|---|
| **1. Digest & Structural Integrity** | `parseAndValidateBundle`: `VALID` (`DIGESTS_VERIFIED`) vs. `PARSE_REJECTED`, `SCHEMA_REJECTED`, `DIGEST_REJECTED` | Strict RFC 8259 JSON syntax, schema compliance, version negotiation, embedded `sourceSha256` match, and internal RFC 8785 digest consistency. | Does **NOT** establish transition validity or model truth. A **forged `PASS` verdict on `m0-teaching`** or a **tampered witness step** with recomputed digests passes Layer 1 (`VALID`). |
| **2. Independent Witness Replay** | `verifyModeABundle` / `verifyModeBBundle`: `REPLAY_VERIFIED` vs. `REPLAY_REJECTED`, `UNKNOWN_BUILD` (`"Matching build unavailable."`), `UNKNOWN_COMPILER`, `UNKNOWN_VFS`, `REPRODUCTION_*_MISMATCH` | **Mode A:** Re-executes every step against pinned trusted WASM `model_step` & `model_check_state`. **Mode B:** Locally recompiles `model.sourceText` under pinned compiler + VFS digests and checks verdict, counts, witness, and digests. | Does **NOT** prove shortest-path minimality (a valid 4-step trace on `m0-teaching` is `REPLAY_VERIFIED` even though a 2-step trace exists) and does **NOT** audit deployed smart-contract bytecode. |
| **3. Exhaustive Recheck & Completeness** | `PASS_RECHECKED` vs. `PASS_UNRECHECKED` vs. `INCOMPLETE_UNVERIFIED` vs. `REPLAY_REJECTED` (`PASS_RECHECK_MISMATCH`) | `PASS` bundles carry no witness; `PASS_RECHECKED` is granted **only** after a full exhaustive re-exploration against the pinned build reproduces `verdict === "PASS"`, `terminationReason === "EXHAUSTED"`, and exact state/edge/depth counts. Without re-exploration, status stays `PASS_UNRECHECKED`. `INCONCLUSIVE` / `CANCELLED` always yield `INCOMPLETE_UNVERIFIED` (never `PASS`). | A forged `PASS` on `m0-teaching` with valid digests is `PASS_UNRECHECKED` when `recheckPass: false`, and is caught as `PASS_RECHECK_MISMATCH` when `recheckPass: true`. |
| **4. Shortest-Path Minimality** | `SHORTEST_PATH_STATUS`: `SHORTEST_PATH_CONFIRMED`, `NON_MINIMAL_WITNESS`, `NOT_CHECKED`, `BFS_DISAGREEMENT` | Confirmed **only** when a separate BFS search proves no shorter violating trace exists. | Strictly orthogonal to replay: a valid non-minimal witness returns `replay.status === "REPLAY_VERIFIED"` and `shortestPath.status === "NON_MINIMAL_WITNESS"`. |
| **5. On-Chain Digest Commitment** | `evaluateOnChainCommitment` (`ON_CHAIN_STATUS`): `ON_CHAIN_COMMITTED`, `ON_CHAIN_MISMATCH`, `ON_CHAIN_NOT_FOUND` | Confirms a finalized Devnet `airlock_registry` PDA stores matching canonical digests. Always returns `establishesModelTruth: false`. | Does **NOT** prove model truth, replay validity, off-chain artifact availability, or deployed smart-contract safety. |

---

## 5. Publishable Positive & Negative Fixture Corpus

A machine-readable conformance corpus is published at [`packages/evidence/test/fixtures/corpus/`](../packages/evidence/test/fixtures/corpus/) with index [`manifest.json`](../packages/evidence/test/fixtures/corpus/manifest.json) (22 fixtures: 6 positive, 16 negative):

- **Positive fixtures (`positive/`):**
  - Mode A `FAIL`: `m0-teaching-fail.bundle.json` (2-step witness), `m3-teaching-fail.bundle.json` (4-step stale-quorum witness)
  - Mode A `PASS`: `m0-guarded-pass.bundle.json`, `m3-guarded-pass.bundle.json`
  - Mode A `INCONCLUSIVE`: `m0-guarded-inconclusive.bundle.json` (bounded `maxStates=2`, `STATE_LIMIT`)
  - Canonical RFC 8785 JCS byte vectors: `jcs-canonical-vectors.json`
- **Negative fixtures (`negative/`):**
  - Tampered digests: `tampered-bundle-digest`, `tampered-witness-digest`, `tampered-report-digest` (`DIGEST_REJECTED`)
  - Strict JSON rejections: `strict-json-duplicate-key`, `strict-json-proto-duplicate`, `strict-json-trailing-bytes`, `strict-json-lone-surrogate` (`PARSE_REJECTED`)
  - Version negotiation rejections: `unsupported-schema-v2`, `unsupported-schema-v0` (`UNSUPPORTED_MAJOR_VERSION`), `unsupported-schema-v1-1` (`UNSUPPORTED_MINOR_VERSION`)
  - Structural witness violations: `fabricated-pass-witness` (`FABRICATED_PASS_WITNESS`), `missing-fail-witness` (`MISSING_FAIL_WITNESS`)
  - Orthogonal layer-separation attacks (all with 100% valid recomputed digests):
    - `forged-pass-on-m0-teaching`: passes integrity (`VALID`), fails exhaustive recheck (`PASS_RECHECK_MISMATCH`)
    - `tampered-witness-step-recomputed`: passes integrity (`VALID`), fails witness replay (`ALTERED_STATE`)
    - `non-minimal-witness-m0-teaching`: passes integrity (`VALID`) + witness replay (`REPLAY_VERIFIED`), fails shortest-path check (`NON_MINIMAL_WITNESS`)
    - `unknown-build-m0-teaching`: passes integrity (`VALID`), fails build compatibility (`UNKNOWN_BUILD` / `"Matching build unavailable."`)

Every fixture in `manifest.json` is verified automatically by `npm run test:evidence` against the real compiled Blood v0.0.24 WASM models in `packages/engine/dist/models/`.
