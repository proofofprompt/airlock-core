# Public API Reference

> Licensed under [CC-BY-4.0](../LICENSE-DOCS).

All four Airlock Core packages export pure ES modules (`"type": "module"`) compatible with **Node.js `>= 22.0.0`** and modern browsers with **zero third-party runtime dependencies**.

---

## 1. `@al9/engine` (`packages/engine/src/index.js`)

Mode A curated precompiled WebAssembly verification runtime (`al9-engine-v1`).

### Constants (`src/constants.js`)
- `ABI_VERSION` (`"al9-engine-v1"`), `MODEL_ROOT_MAGIC` (`0x414c3931`)
- `MODEL_KEYS`: `["m0-guarded", "m0-teaching", "m1-guarded", "m1-teaching", "m2-guarded", "m2-teaching", "m3-guarded", "m3-teaching"]`
- `REQUIRED_WASM_EXPORTS`: `["memory", "blood_alloc", "blood_free", "model_root", "model_metadata", "model_verify_run", "model_step", "model_check_state", "model_actions_mask"]`
- `DEFAULT_MAX_STATES` (`100000`), `DEFAULT_MAX_EDGES` (`1000000`), `DEFAULT_MAX_DEPTH` (`UNLIMITED`), `HARD_WASM_MEMORY_BYTES` (`67108864`), `UNLIMITED` (`0xFFFFFFFF`)
- `VERDICTS`: `{ PASS, FAIL, INCONCLUSIVE, ERROR, CANCELLED }`

### WASM Runtime (`src/wasm-runtime.js`)
- `compileAndValidateWasm(wasmBytes, { expectedSha256 })` → Verifies optional SHA-256, compiles WASM, enforces `0` host imports and all required `al9-engine-v1` exports.
- `instantiateCompiledModel(compiled)` / `instantiateModel(wasmBytes, { expectedSha256 })` → Instantiates the module, checks `model_root(0) === 0x414c3931`, reads `model_metadata`, and returns an `instanceHandle`.
- `readModelMetadata(inst)` → Parses the JSON descriptor embedded in the module.
- `runModelVerification(instanceHandle, { maxStates, maxEdges, maxDepth, outCap })` → Executes `model_verify_run`, enforces the non-false-pass exhaustion guard, computes `resultDigest`, and separates `volatile` timing/memory metrics.
- `stepModel(inst, stateId, actionId)` → Calls `model_step`; returns `{ enabled, nextStateId }`.
- `checkModelState(inst, stateId)` → Calls `model_check_state`; returns `{ validDomain, holds, code }`.
- `getModelActionsMask(inst, stateId, actionOrder)` → Calls `model_actions_mask`; returns `{ mask, enabledActionIds, enabledActions }`.
- `replayActionsInWasm(instanceHandle, { initialStateId, actions })` → Independently steps through an action sequence via `model_step`, `model_check_state`, and `model_actions_mask`.

### Worker Client & JCS (`src/engine-client.js`, `src/worker.js`, `src/jcs.js`)
- `new EngineClient({ workerFactory, manifest, ... })` → Manages dedicated Web Worker lifecycle, wall-time termination (`worker.terminate()`), monotonic `runId` late-message discard, and memory-threshold worker recycling (`> 16 MiB`).
- `createWorkerMessageHandler(options)` → Pure worker message handler (`RUN`, `REPLAY`, `CANCEL`).
- `canonicalizeJson(value)`, `canonicalDigest(value)`, `sha256HexFromBytes(bytes)` → RFC 8785 JCS and SHA-256 helpers.

---

## 2. `@al9/authoring` (`packages/authoring/src/index.js`)

Mode B browser-native Blood `v0.0.24` authoring and BIR Bytecode VM runtime.

### Limits & Pins (`src/limits.js`)
- `ARTIFACT_PINS` → Pinned SHA-256 digests and sizes for `browser-compiler.wasm` and `stdlib-verify-v0.0.24.vfs`.
- `MODE_B_LIMITS` → Operational defaults (`maxSourceBytes: 262144`, `maxStates: 2000`, `hardMaxStates: 5000`, `maxEdges: 10000`, `maxSteps: 5000000`, `maxBytes: 16777216`, `maxAllocs: 250000`, `vfsDeadlineMs: 25000`, `standaloneDeadlineMs: 5000`).
- `resolveModeBLimits(overrides)` → Clamps user-supplied limits to hard safety ceilings.

### Capability Gating (`src/capabilities.js`)
- `MIN_DESKTOP_VIEWPORT_WIDTH` (`768`), `MIN_DEVICE_MEMORY_GIB` (`4`)
- `probeBrowserFeatures()` → Probes WebAssembly Core, SIMD128, Bulk Memory, BigInt64, Web Workers, and WebCrypto.
- `inspectDeviceProfile()` → Reads viewport, touch/mobile indicators, and `navigator.deviceMemory`.
- `detectAuthoringCapabilities()` → Returns `{ supported, tier2Eligible, desktopQualified, modeAAvailable, offlineCacheSupported, reasonCode, missingFeatures, headline, explanation, features, device }`, gating missing features, mobile or narrow viewports, and low-memory devices (`reasonCode`: `OK`, `MISSING_REQUIRED_FEATURES`, `MOBILE_VIEWPORT`, `MOBILE_DEVICE`, or `LOW_DEVICE_MEMORY`).

### Source Inspection & Compiler Runtime (`src/model-inspector.js`, `src/compiler-core.js`, `src/authoring-client.js`)
- `inspectBloodSource(sourceText)` → Extracts `// @model-id`, `@title`, `@variant`, `@domain`, `@assumption`, `@exclusion`, `@invariant`, `@actions`, and `pub fn run() -> str`.
- `computeChangedFields(prevState, nextState)` → Deterministic per-step state field diff.
- `BloodAuthoringRuntime` → Low-level WASM + `AL9VFS1` compiler/BIR VM driver.
- `normalizeVerdict(...)`, `normalizeCompilerDiagnostic(...)`, `normalizeStructuredWitness(...)`, `sha256Hex(input)`.
- `AuthoringClient`, `INSTALL_STATES` (`NOT_INSTALLED`, `DOWNLOADING`, `VERIFYING`, `OFFLINE_READY`, `UNSUPPORTED_DEVICE`, `ERROR`) → Manages opt-in Tier-2 Cache Storage installation, dedicated worker execution, cancellation, and automatic worker recycling (`> 400 MiB` VFS / `> 64 MiB` standalone).

---

## 3. `@al9/evidence` (`packages/evidence/src/index.js`)

Shared deterministic evidence serialization, strict validation, and independent replay library.

### Strict JSON & RFC 8785 JCS (`src/strict-json.js`, `src/jcs.js`)
- `parseStrictJson(text, { maxBytes, maxDepth })`, `StrictJsonError`, `DEFAULT_MAX_IMPORT_BYTES` (`1048576`), `DEFAULT_MAX_JSON_DEPTH` (`64`).
- `canonicalizeJcs(value)`, `serializeJcsString(str)`, `compareUtf16CodeUnits(a, b)`, `sha256Bytes(bytes)`, `sha256Hex(input)`, `canonicalHash(value)`.

### Schema Version Negotiation (`src/version.js`)
- `EVIDENCE_SCHEMA_FAMILY`, `SUPPORTED_SCHEMA_MAJOR`, `SUPPORTED_SCHEMA_MINOR`, `SUPPORTED_SCHEMA_VERSION`.
- `SCHEMA_NEGOTIATION_STATUS`, `SCHEMA_NEGOTIATION_CODES`.
- `parseSchemaVersion(schema)` → Parses an `al9.evidence-bundle.v<major>[.<minor>]` schema string into `{ family, major, minor, explicitMinor, canonical, raw }`, or returns `null` for any other string.
- `negotiateSchemaVersion(schema, options)` → Returns `{ ok, status, code, requiresAdapter, receivedSchema, parsed, supportedSchema, supportedMajor, supportedMinor, message }` for a candidate bundle schema; `options.allowLegacyAdapters` defaults to `true`.

### Bundle Assembly & Validation (`src/bundle.js`, `src/validator.js`, `src/constants.js`, `src/adapters.js`, `src/summary.js`)
- `createEvidenceBundle({ mode, model, engine, limits, report, witness, nonDeterministicObservation })` → Normalizes witness diffs, validates structure, computes all 5 RFC 8785 SHA-256 digests (`descriptorDigest`, `buildDigest`, `witnessDigest`, `reportDigest`, `bundleDigest`), and returns `{ bundle, digests, canonicalJson, deterministicJson, prettyJson }`.
- `parseAndValidateBundle(jsonString, options)` → Strictly parses JSON, validates against `al9.evidence-bundle.v1` structural invariants, and recomputes/checks all 5 digests.
- `validateBundleStructure(bundle)`, `validateStateAgainstFiniteDomains(state, domains)`, `validateU64String(s)`, `isSha256Hex(s)`.
- `isLegacySchema(obj)`, `adaptLegacyBundle(obj)` → Digest-verifies and adapts legacy schema formats with `legacyAdapted: true`.
- `formatHumanSummary(bundle, { verificationResult, onChainCommitment })` → Formats a deterministic human-readable report including explicit scope disclosures.
- Status enums: `EVIDENCE_BUNDLE_SCHEMA`, `MODES`, `VERDICTS`, `TERMINATION_REASONS`, `REPLAY_STATUS`, `SHORTEST_PATH_STATUS`, `ON_CHAIN_STATUS`, `COMPATIBILITY_MESSAGES`.

### Independent Replay (`src/replay.js`)
- `TrustedBuildRegistry` → Maps trusted installed `buildDigest` and `wasmSha256` entries to WASM drivers and optional BFS / full-exploration runners.
- `createWasmStepAdapter(config)` → Adapts an `@al9/engine` WASM instance for `verifyModeABundle`; `config` carries `model_step`, `model_check_state`, `encodeState`, `decodeState`, `encodeAction`, and optional `invariantId` / `resolveViolatedInvariant`.
- `verifyModeABundle(jsonOrBundle, { trustedBuilds, confirmShortestPath, recheckPass, onChainRecord })` → Independently replays Mode A witnesses via `model_step`/`model_check_state`, optionally confirms shortest path via separate BFS, and separately evaluates on-chain digest commitments.
- `verifyModeBBundle(jsonOrBundle, { compilerSha256, vfsSha256, recompileAndRun, onChainRecord })` → Verifies Mode B compiler/VFS pins and `sourceText` SHA-256, locally recompiles and re-executes, and rejects forged verdicts (`REPRODUCTION_VERDICT_MISMATCH`).
- `evaluateOnChainCommitment(bundle, onChainRecord)` → Compares canonical digests against a finalized on-chain record (`establishesModelTruth: false`).

---

## 4. `@airlock-nine/snapshots` (`packages/snapshots/src/index.js`)

Deterministic synthetic snapshot verification, Merkle Format v1 (`al9.merkle.v1`), and privacy-preserving local eligibility lookup.

### Base58, SHA-256 & JCS (`src/base58.js`, `src/sha256.js`, `src/jcs.js`)
- `decodeBase58(str)`, `encodeBase58(bytes)`, `decodeSolanaPubkey32(str)`, `isValidSolanaPubkey(str)`, `compareBytesLex(a, b)`
- `sha256(input)`, `sha256Hex(input)`, `bytesEqual(a, b)`, `toBytes(input)`
- `canonicalizeJson(value)`, `parseStrictJson(text)`

### Merkle Format v1 (`src/merkle.js`)
- `MERKLE_VERSION` (`"al9.merkle.v1"`), `MAX_U64`, `parseU64(val, label)`
- `computeLeafHash({ programId, epochId, mint, claimant, amount })` → 32-byte SHA-256 digest of a 113-byte domain-separated (`0x00`) leaf preimage.
- `computeParentHash(left, right)` → 32-byte SHA-256 digest of a 65-byte domain-separated (`0x01`) commutative sorted-pair preimage.
- `buildMerkleTree(leaves)` → Builds tree and proofs with odd-node promotion.
- `verifyClaimProof({ programId, epochId, mint, claimant, amount, proof, root })` → Returns `boolean`.

### Local Eligibility Client (`src/eligibility-client.js`)
- `ELIGIBILITY_STATES`: `{ PENDING, INVALID, VERIFYING, ELIGIBLE, ABSENT, EXPIRED, UNAVAILABLE }`
- `DROP_EPOCH_DISCRIMINATOR`, `DROP_EPOCH_ACCOUNT_LEN` (`218`), `decodeDropEpochAccount(rawBytes)`
- `verifySnapshotPayload({ snapshotBytes, expectedSnapshotSha256, expectedMerkleRoot })` → Synchronously validates SHA-256, strict JSON, raw 32-byte pubkey ordering, leaf hashes, allocation sum, and Merkle root.
- `loadEligibilitySession(options)` → Async initializer that verifies the snapshot (and optional finalized `DropEpoch` PDA via read-only RPC) and returns a session with synchronous, 100% local `session.lookupAddress(address, { currentSlot })`.
