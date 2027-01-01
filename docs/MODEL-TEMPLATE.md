# Reference Model Template & Automated Checks (`al9.model-package.v1`)

> Licensed under [CC-BY-4.0](../LICENSE-DOCS).

Every reference model entry in Airlock Core must pair a **plain-language safety rule** with a **formal finite-state model**, explicit **assumptions**, **bounds**, and **exclusions**, a **failing teaching case** (`FAIL` with shortest counterexample witness), a **corrected guarded case** (`PASS` via exhaustive exploration), **reproducible `al9.evidence-bundle.v1` evidence** for both variants, and **automated regression tests**.

> **Mandatory Non-Audit Disclosure:** Finite-state model verification checks the declared finite-state Blood model under its explicit bounds and assumptions only. It does **not** audit, prove, or guarantee deployed Solana Rust/BPF smart-contract bytecode, account loading, CPIs, transaction scheduling, or off-model runtime behavior.

---

## 1. Directory Layout

The canonical template assets live under `templates/model-template/`:

```text
templates/model-template/
├── al9.model-package.v1.schema.json   # JSON Schema for al9.model-package.v1 manifests
├── example-m0/                        # Complete, replay-verified M0 reference example
│   ├── model.json
│   ├── README.md
│   ├── models/
│   │   ├── guarded.blood
│   │   └── teaching.blood
│   └── evidence/
│       ├── guarded.evidence.json      # al9.evidence-bundle.v1 (PASS)
│       └── teaching.evidence.json     # al9.evidence-bundle.v1 (FAIL + witness)
└── scaffold/                          # Reusable authoring scaffold for new models (M4–M7)
    ├── model.json
    ├── README.md
    ├── models/
    │   ├── guarded.blood
    │   └── teaching.blood
    ├── evidence/
    │   └── README.md
    └── test/
        └── regression.test.mjs
```

---

## 2. Manifest Specification (`al9.model-package.v1`)

Every model package contains a strict JSON manifest named `model.json` (parsed with `parseStrictJson` from `@al9/evidence` — duplicate keys, trailing bytes, and non-finite numbers are rejected).

### Required Top-Level Fields

| Field | Type | Requirement |
|---|---|---|
| `schema` | `string` | Must equal `"al9.model-package.v1"`. |
| `id` | `string` | Non-empty canonical model ID (e.g., `"M0-two-door-airlock"`). Must match `model.id` in both linked evidence bundles. |
| `name` | `string` | Non-empty human-readable title (e.g., `"M0 · Two-Door Airlock"`). |
| `plainLanguageRule` | `string` | Non-empty plain-language statement of the safety property. |
| `assumptions` | `string[]` | Non-empty array of non-empty modeling assumptions. |
| `bounds` | `object` | Explicit positive integers: `{ maxStates, maxEdges, maxDepth }`. |
| `exclusions` | `string[]` | Non-empty array of non-empty out-of-scope exclusions. |
| `invariants` | `object[]` | Non-empty array of `{ id, description, formula? }` objects (`id` and `description` must be non-empty strings). |
| `variants` | `object` | Must contain both `guarded` and `teaching` variant objects (see below). |
| `nonAuditDisclosure` | `string` | Non-empty non-audit scope disclosure. |

### `variants.guarded`

| Field | Type | Requirement |
|---|---|---|
| `expectedVerdict` | `"PASS"` | Must be `"PASS"`. |
| `modelPath` | `string` | Contained relative path to the guarded formal model file (must exist and be non-empty). |
| `evidenceBundlePath` | `string` | Contained relative path to the guarded `al9.evidence-bundle.v1` JSON file. |
| `expectedDiscoveredStates` | `integer` (optional) | If present, must match `report.discoveredStates` in the guarded bundle. |
| `expectedExaminedEdges` | `integer` (optional) | If present, must match `report.examinedEdges` in the guarded bundle. |
| `expectedMaxStateDepth` | `integer` (optional) | If present, must match `report.maxStateDepth` in the guarded bundle. |

### `variants.teaching`

| Field | Type | Requirement |
|---|---|---|
| `expectedVerdict` | `"FAIL"` | Must be `"FAIL"`. |
| `expectedViolatedInvariantId` | `string` | Non-empty invariant ID declared in `invariants[]`; must match `witness.violatedInvariantId` in the teaching bundle. |
| `expectedWitnessActions` | `string[]` | Non-empty array of action names; must match `witness.actions` in the teaching bundle in exact order. |
| `modelPath` | `string` | Contained relative path to the teaching formal model file (must exist and be non-empty). |
| `evidenceBundlePath` | `string` | Contained relative path to the teaching `al9.evidence-bundle.v1` JSON file. |

---

## 3. Automated Validation (`npm run validate:model`)

The zero-dependency validator at `tools/model-template/validate-model.mjs` checks every model package offline:

```bash
# Validate the default M0 reference example
npm run validate:model

# Validate any model package directory (or direct model.json path)
npm run validate:model -- templates/model-template/example-m0 --require-replay

# Machine-readable JSON output for CI
npm run validate:model -- templates/model-template/example-m0 --json
```

### Verification Stages

1. **Strict JSON & Schema Validation:** Parses `model.json` via `parseStrictJson` and enforces all required fields, invariants, assumptions, exclusions, bounds, and variant expectations.
2. **Artifact Containment & Presence:** Verifies `modelPath` and `evidenceBundlePath` stay inside the model package directory and exist on disk.
3. **Evidence Integrity:** Validates both guarded and teaching `al9.evidence-bundle.v1` files with `parseAndValidateBundle` (RFC 8785 JCS canonicalization and all five SHA-256 digests).
4. **Manifest-to-Evidence Parity:** Verifies `model.id`, `model.variant`, `report.verdict`, `witness.violatedInvariantId`, `witness.actions`, and optional guarded exploration counts match the manifest.
5. **Independent WASM Replay:** Whenever a pinned curated WASM build matching `engine.wasmSha256` is installed in `@al9/engine`, independently replays both bundles via `verifyModeABundle`:
   - Guarded (`PASS`): must achieve `PASS_RECHECKED` via full exhaustive re-exploration.
   - Teaching (`FAIL`): must achieve `REPLAY_VERIFIED` **and** `SHORTEST_PATH_CONFIRMED`.
   - Pass `--require-replay` to treat an unavailable pinned WASM build as a hard failure (`REPLAY_REJECTED`).

### Deterministic Error Codes

| Error Code | Condition |
|---|---|
| `PARSE_ERROR` | `model.json` fails strict JSON parsing (syntax error, duplicate keys, trailing bytes, non-finite number). |
| `INVALID_SCHEMA` | Missing/wrong `schema`, non-object root, or missing `id`, `name`, `plainLanguageRule`, or `nonAuditDisclosure`. |
| `MISSING_INVARIANT` | `invariants` is missing, empty, or contains an item without non-empty `id` and `description`. |
| `MISSING_WITNESS` | Teaching variant is missing/empty `expectedWitnessActions`, or the teaching `FAIL` bundle lacks a non-empty `witness`. |
| `MISSING_EXPECTED_RESULT` | Missing `variants`, missing `guarded`/`teaching` entry, missing/invalid `expectedVerdict`, or teaching missing `expectedViolatedInvariantId`. |
| `MISSING_ASSUMPTIONS_OR_EXCLUSIONS` | `assumptions` or `exclusions` is missing, empty, or contains blank/non-string items. |
| `MISSING_BOUNDS` | `bounds` is missing or any of `maxStates`, `maxEdges`, `maxDepth` is not a positive integer. |
| `MISSING_MODEL_FILE` | `modelPath` is missing, escapes the package directory, does not exist, or is empty. |
| `MISSING_EVIDENCE_FILE` | `evidenceBundlePath` is missing, escapes the package directory, or does not exist. |
| `INVALID_EVIDENCE_BUNDLE` | Linked evidence bundle fails `parseAndValidateBundle` (schema, bounds, or SHA-256 digest mismatch). |
| `EVIDENCE_MISMATCH` | Validated evidence bundle disagrees with manifest (`expectedVerdict`, `model.id`, `model.variant`, `expectedViolatedInvariantId`, `expectedWitnessActions`, or expected counts), or `expectedViolatedInvariantId` is not declared in `invariants`. |
| `REPLAY_REJECTED` | Independent WASM replay fails (`PASS_RECHECKED` not met for guarded, or `REPLAY_VERIFIED` + `SHORTEST_PATH_CONFIRMED` not met for teaching), or `--require-replay` is set with no installed pinned WASM build. |

---

## 4. Authoring New Reference Models (`M4`–`M7`)

1. Copy the scaffold:
   ```bash
   cp -r templates/model-template/scaffold models/<model-id>
   ```
2. Complete `model.json`, `models/guarded.blood`, and `models/teaching.blood`.
3. Once compiled and registered in `packages/engine/dist/models-manifest.json` (and `packages/cli/src/model-registry.js` for state codecs), generate deterministic evidence bundles:
   ```bash
   node packages/cli/bin/airlock.mjs check <model-key>-guarded --out models/<model-id>/evidence/guarded.evidence.json --pretty
   node packages/cli/bin/airlock.mjs check <model-key>-teaching --out models/<model-id>/evidence/teaching.evidence.json --pretty
   ```
4. Validate with live WASM replay and run the test suite:
   ```bash
   npm run validate:model -- models/<model-id> --require-replay
   npm run test:model-template
   npm run hygiene
   ```
