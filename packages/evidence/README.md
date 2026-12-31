# `@al9/evidence` — Shared Deterministic Evidence, Serialization & Replay Library

- **License:** Apache-2.0
- **Schema Version:** `al9.evidence-bundle.v1`
- **Runtime Targets:** Node.js `v22+` and modern browsers (Chromium, Firefox, WebKit)
- **External Dependencies:** `0` (`dependencies: {}`, `devDependencies: {}`)
- **Cryptography:** Standard WebCrypto (`crypto.subtle`) SHA-256 with lazy `node:crypto` fallback (zero custom crypto primitives)
- **Network / Privacy:** Zero network APIs (`fetch`, `XMLHttpRequest`, `WebSocket`, `sendBeacon`, `node:http*`, `node:net`) anywhere in `packages/evidence/src/`.

---

## 1. Directory Layout

```text
packages/evidence/
├── package.json
├── README.md
├── SHA256SUMS
├── schemas/
│   └── al9.evidence-bundle.v1.schema.json
├── src/
│   ├── index.js          # Unified ES module entrypoint (re-exports all public APIs)
│   ├── strict-json.js    # Strict RFC 8259 JSON parser (duplicate keys incl. __proto__, lone surrogates, 1 MiB cap)
│   ├── jcs.js            # Complete RFC 8785 JCS canonicalizer + WebCrypto/node:crypto SHA-256
│   ├── version.js        # Deterministic schema version parser & fail-closed negotiation
│   ├── constants.js      # Schema/status constants, deterministic core extraction, computeBundleDigests, computeStateDiff
│   ├── validator.js      # Schema, digest, finite-domain, and Solana u64 decimal string validators
│   ├── bundle.js         # Deterministic createEvidenceBundle assembler
│   ├── adapters.js       # Backwards-compatible legacy import adapters
│   ├── summary.js        # Human-readable Markdown/plain-text audit summary formatter
│   └── replay.js         # Unified Mode A + Mode B independent replay & re-verification engine
└── test/
    ├── run-tests.mjs     # Comprehensive automated test suite (30 tests incl. Python cross-check & 22-fixture corpus)
    └── fixtures/
        └── corpus/       # Publishable positive & negative conformance corpus + manifest.json
```

---

## 2. Public ES Module Exports

Import either from the root entrypoint (`packages/evidence/src/index.js`) or individual subpath modules:

### 2.1 `strict-json.js` (`@al9/evidence/strict-json`)
- `DEFAULT_MAX_IMPORT_BYTES` (`1048576` = `1 MiB`)
- `DEFAULT_MAX_JSON_DEPTH` (`64`)
- `StrictJsonError` (`{ name: 'StrictJsonError', code, message, offset }`)
- `parseStrictJson(text, { maxBytes?, maxDepth? } = {})`
  - Rejects duplicate keys at any depth (including `__proto__`), lone surrogates (raw or `\uXXXX`), unescaped control characters, trailing tokens, non-finite numbers, nesting > `maxDepth`, and UTF-8 payloads > `maxBytes`.

### 2.2 `jcs.js` (`@al9/evidence/jcs`)
- `serializeJcsString(str)` — RFC 8785 §3.2.2.2 string escaping (rejects lone surrogates).
- `compareUtf16CodeUnits(a, b)` — RFC 8785 §3.2.3 UTF-16 code-unit comparator.
- `canonicalizeJcs(value)` — Full RFC 8785 JCS serializer (`-0 → 0`, ES2015+ IEEE-754 shortest form, UTF-16 key sort, rejects `NaN`/`Infinity`/`BigInt`/cycles).
- `sha256Bytes(input)` → `Promise<Uint8Array>` (32 bytes, accepts `string | Uint8Array | ArrayBuffer`).
- `sha256Hex(input)` → `Promise<string>` (64-char lower-case hex).
- `canonicalHash(value)` → `Promise<{ canonical: string, digest: string }>`.

### 2.3 `bundle.js` & `constants.js` (`@al9/evidence/bundle`)
- `EVIDENCE_BUNDLE_SCHEMA` (`"al9.evidence-bundle.v1"`)
- `LEGACY_SCHEMAS` (`AN_R01_PORTABLE_EXPORT`, `AN_R01_BROWSER_ARTIFACT`, `AN_R02_EVIDENCE_BUNDLE`, `AN_R02_AUTHORING_EVIDENCE`)
- `MODES` (`{ CURATED_WASM: 'curated-wasm', AUTHORED_BIR: 'authored-bir' }`)
- `VERDICTS` (`PASS`, `FAIL`, `INCONCLUSIVE`, `ERROR`, `CANCELLED`, `COMPILE_ERROR`)
- `TERMINATION_REASONS` (`EXHAUSTED`, `VIOLATION_FOUND`, `STATE_LIMIT`, `EDGE_LIMIT`, `DEPTH_LIMIT`, `STEP_LIMIT`, `MEMORY_LIMIT`, `ALLOC_LIMIT`, `TIME_LIMIT`, `CANCELLED`, `COMPILE_ERROR`, `TRAP`, `ERROR`)
- `computeBundleDigests(core)` → `Promise<{ descriptorDigest, buildDigest, witnessDigest, reportDigest, bundleDigest }>`
  - `descriptorDigest = SHA-256(JCS(model))`
  - `buildDigest = SHA-256(JCS(engine))`
  - `witnessDigest = witness === null ? null : SHA-256(JCS(witness))`
  - `reportDigest = SHA-256(JCS({ descriptorDigest, buildDigest, limits, report }))`
  - `bundleDigest = SHA-256(JCS({ schema, mode, model, engine, limits, report, witness }))`
  - Strictly excludes `digests` (no self-digest) and strictly excludes `nonDeterministicObservation`.
- `extractDeterministicCore(bundle)` → `{ schema, mode, model, engine, limits, report, witness }`
- `computeStateDiff(prevState, nextState)` → `Array<{ field, from, to }>`
- `canonicalValuesEqual(a, b)` → `boolean`
- `createEvidenceBundle({ mode, model, engine, limits, report, witness = null, nonDeterministicObservation })` → `Promise<{ bundle, digests, canonicalJson, deterministicJson, prettyJson }>`

### 2.3a `version.js` (`@al9/evidence/version`)
- `EVIDENCE_SCHEMA_FAMILY` (`"al9.evidence-bundle"`), `SUPPORTED_SCHEMA_MAJOR` (`1`), `SUPPORTED_SCHEMA_MINOR` (`0`), `SUPPORTED_SCHEMA_VERSION`
- `SCHEMA_NEGOTIATION_STATUS` (`SUPPORTED`, `LEGACY_ADAPTATION_REQUIRED`, `REJECTED`)
- `SCHEMA_NEGOTIATION_CODES` (`NATIVE_V1`, `LEGACY_SCHEMA_SUPPORTED`, `LEGACY_ADAPTERS_DISABLED`, `MISSING_SCHEMA_VERSION`, `NON_CANONICAL_SCHEMA_VERSION`, `UNSUPPORTED_MAJOR_VERSION`, `UNSUPPORTED_MINOR_VERSION`, `UNKNOWN_SCHEMA_VERSION`)
- `parseSchemaVersion(schema)` — parses `al9.evidence-bundle.v<major>[.<minor>]` identifiers.
- `negotiateSchemaVersion(schema, { allowLegacyAdapters = true } = {})` — deterministic fail-closed version negotiation.

### 2.4 `validator.js` (`@al9/evidence/validator`)
- `MAX_U64_BIGINT` (`18446744073709551615n`)
- `validateU64String(value, fieldName = 'u64')` → `{ ok: true, value, bigint }` | `{ ok: false, code, message }` (Solana `u64` canonical decimal strings)
- `isValidU64String(value)` → `boolean`
- `assertValidU64String(value, fieldName = 'u64')` → `bigint` (throws with `.code` on invalid input)
- `isSha256Hex(value)` → `boolean`
- `validateStateAgainstFiniteDomains(state, finiteDomains, path, errors)`
- `validateBundleStructure(bundle, { domainValidator? } = {})` → `Array<{ code, path, message }>`
- `parseAndValidateBundle(jsonText, { maxBytes?, allowLegacyAdapters = true, domainValidator? } = {})` → `Promise<{ ok, status, code, message, errors, bundle, recomputedDigests, legacyAdapted, originalSchema, originalDigests }>`

### 2.5 `adapters.js` (`@al9/evidence/adapters`)
- `isLegacySchema(schema)` → `boolean`
- `adaptLegacyBundle(raw)` — Verifies original RFC 8785 digests of supported legacy evidence schemas (`airlock-nine.portable-export.v1`, `an-r01.portable-artifact.v1`, `an-r02.evidence-bundle.v1`, and `airlock-nine.authoring-evidence.v1`), then adapts into `al9.evidence-bundle.v1` with explicit `legacyAdapted: true` and `nonDeterministicObservation.legacyImport` labeling.

### 2.6 `summary.js` (`@al9/evidence/summary`)
- `MODEL_VS_CONTRACT_DISCLOSURE`, `ON_CHAIN_TRUTH_DISCLOSURE`
- `formatHumanSummary(bundle, { format = 'markdown' | 'text', verificationResult?, onChainCommitment? } = {})` → `string`

### 2.7 `replay.js` (`@al9/evidence/replay`)
- `COMPATIBILITY_MESSAGES`:
  - `MATCHING_BUILD_UNAVAILABLE: "Matching build unavailable."`
  - `MATCHING_COMPILER_UNAVAILABLE: "Matching compiler unavailable."`
  - `MATCHING_VFS_UNAVAILABLE: "Matching VFS unavailable."`
- `REPLAY_STATUS`: `REPLAY_VERIFIED`, `PASS_RECHECKED`, `PASS_UNRECHECKED`, `INCOMPLETE_UNVERIFIED`, `ERROR`, `COMPILE_ERROR`, `PARSE_REJECTED`, `SCHEMA_REJECTED`, `DIGEST_REJECTED`, `MODE_MISMATCH`, `UNKNOWN_BUILD`, `UNKNOWN_COMPILER`, `UNKNOWN_VFS`, `REPLAY_REJECTED`, `REPRODUCTION_VERDICT_MISMATCH`, `REPRODUCTION_COUNTS_MISMATCH`, `REPRODUCTION_WITNESS_MISMATCH`, `REPRODUCTION_DIGEST_MISMATCH`.
- `SHORTEST_PATH_STATUS`: `NOT_CHECKED`, `SHORTEST_PATH_CONFIRMED`, `NON_MINIMAL_WITNESS`, `BFS_DISAGREEMENT`.
- `ON_CHAIN_STATUS`: `ON_CHAIN_COMMITTED`, `ON_CHAIN_MISMATCH`, `ON_CHAIN_NOT_FOUND`.
- `TrustedBuildRegistry` (`register`, `registerFromBundle`, `lookup`, `list`)
- `createWasmStepAdapter({ model_step, model_check_state, encodeState, decodeState, encodeAction, invariantId, resolveViolatedInvariant? })`
- `evaluateOnChainCommitment(bundle, onChainRecord)` → `{ status, committed, establishesModelTruth: false, cluster, programId, accountAddress, mismatches, disclosure }`
- `verifyModeABundle(input, { trustedBuilds, wasmDriver?, confirmShortestPath?, runBfsShortestPath?, recheckPass?, runFullExploration?, onChainRecord?, maxBytes?, allowLegacyAdapters?, domainValidator? })`
- `verifyModeBBundle(input, { installedRuntime: { wasmSha256, vfsSha256? }, recompileAndVerify, onChainRecord?, maxBytes?, allowLegacyAdapters?, domainValidator? })`

---

## 3. Running Tests

```bash
npm --prefix packages/evidence test
# or:
node packages/evidence/test/run-tests.mjs
```
