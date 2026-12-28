/**
 * Shared schema constants, enums, deterministic core extraction, state diffing,
 * and RFC 8785 canonical digest computation for Airlock Nine evidence bundles.
 */

import { canonicalizeJcs, canonicalHash } from './jcs.js';

export const EVIDENCE_BUNDLE_SCHEMA = 'al9.evidence-bundle.v1';

export const LEGACY_SCHEMAS = Object.freeze({
  AN_R01_PORTABLE_EXPORT: 'airlock-nine.portable-export.v1',
  AN_R01_BROWSER_ARTIFACT: 'an-r01.portable-artifact.v1',
  AN_R02_EVIDENCE_BUNDLE: 'an-r02.evidence-bundle.v1',
  AN_R02_AUTHORING_EVIDENCE: 'airlock-nine.authoring-evidence.v1',
});

export const MODES = Object.freeze({
  CURATED_WASM: 'curated-wasm',
  AUTHORED_BIR: 'authored-bir',
});

export const VALID_MODES = new Set(Object.values(MODES));

export const VERDICTS = Object.freeze({
  PASS: 'PASS',
  FAIL: 'FAIL',
  INCONCLUSIVE: 'INCONCLUSIVE',
  ERROR: 'ERROR',
  CANCELLED: 'CANCELLED',
  COMPILE_ERROR: 'COMPILE_ERROR',
});

export const VALID_VERDICTS = new Set(Object.values(VERDICTS));

export const TERMINATION_REASONS = Object.freeze({
  EXHAUSTED: 'EXHAUSTED',
  VIOLATION_FOUND: 'VIOLATION_FOUND',
  STATE_LIMIT: 'STATE_LIMIT',
  EDGE_LIMIT: 'EDGE_LIMIT',
  DEPTH_LIMIT: 'DEPTH_LIMIT',
  STEP_LIMIT: 'STEP_LIMIT',
  MEMORY_LIMIT: 'MEMORY_LIMIT',
  ALLOC_LIMIT: 'ALLOC_LIMIT',
  TIME_LIMIT: 'TIME_LIMIT',
  CANCELLED: 'CANCELLED',
  COMPILE_ERROR: 'COMPILE_ERROR',
  TRAP: 'TRAP',
  ERROR: 'ERROR',
});

export const VALID_TERMINATION_REASONS = new Set(Object.values(TERMINATION_REASONS));

export const COMPATIBILITY_MESSAGES = Object.freeze({
  MATCHING_BUILD_UNAVAILABLE: 'Matching build unavailable.',
  MATCHING_COMPILER_UNAVAILABLE: 'Matching compiler unavailable.',
  MATCHING_VFS_UNAVAILABLE: 'Matching VFS unavailable.',
});

export const REPLAY_STATUS = Object.freeze({
  REPLAY_VERIFIED: 'REPLAY_VERIFIED',
  PASS_RECHECKED: 'PASS_RECHECKED',
  PASS_UNRECHECKED: 'PASS_UNRECHECKED',
  INCOMPLETE_UNVERIFIED: 'INCOMPLETE_UNVERIFIED',
  ERROR: 'ERROR',
  COMPILE_ERROR: 'COMPILE_ERROR',
  PARSE_REJECTED: 'PARSE_REJECTED',
  SCHEMA_REJECTED: 'SCHEMA_REJECTED',
  DIGEST_REJECTED: 'DIGEST_REJECTED',
  MODE_MISMATCH: 'MODE_MISMATCH',
  UNKNOWN_BUILD: 'UNKNOWN_BUILD',
  UNKNOWN_COMPILER: 'UNKNOWN_COMPILER',
  UNKNOWN_VFS: 'UNKNOWN_VFS',
  REPLAY_REJECTED: 'REPLAY_REJECTED',
  REPRODUCTION_VERDICT_MISMATCH: 'REPRODUCTION_VERDICT_MISMATCH',
  REPRODUCTION_COUNTS_MISMATCH: 'REPRODUCTION_COUNTS_MISMATCH',
  REPRODUCTION_WITNESS_MISMATCH: 'REPRODUCTION_WITNESS_MISMATCH',
  REPRODUCTION_DIGEST_MISMATCH: 'REPRODUCTION_DIGEST_MISMATCH',
});

export const SHORTEST_PATH_STATUS = Object.freeze({
  NOT_CHECKED: 'NOT_CHECKED',
  SHORTEST_PATH_CONFIRMED: 'SHORTEST_PATH_CONFIRMED',
  NON_MINIMAL_WITNESS: 'NON_MINIMAL_WITNESS',
  BFS_DISAGREEMENT: 'BFS_DISAGREEMENT',
});

export const ON_CHAIN_STATUS = Object.freeze({
  ON_CHAIN_COMMITTED: 'ON_CHAIN_COMMITTED',
  ON_CHAIN_MISMATCH: 'ON_CHAIN_MISMATCH',
  ON_CHAIN_NOT_FOUND: 'ON_CHAIN_NOT_FOUND',
});

export const MODEL_VS_CONTRACT_DISCLOSURE =
  'Finite-model verification checks the declared finite-state Blood model under its explicit bounds and assumptions only; it does NOT audit, prove, or guarantee deployed Solana Rust/BPF smart-contract bytecode or off-model runtime behavior.';

export const ON_CHAIN_TRUTH_DISCLOSURE =
  'On-chain commitment confirms only that these digests were recorded on Solana; it does NOT establish model truth, replay validity, shortest-path minimality, or deployed smart-contract safety.';

/**
 * Defensive deep clone for JSON-compatible values (strips undefined object properties).
 *
 * @template T
 * @param {T} value
 * @returns {T}
 */
export function cloneJsonValue(value) {
  if (value === null || typeof value !== 'object') {
    if (typeof value === 'number' && Object.is(value, -0)) return /** @type {any} */ (0);
    return value;
  }
  if (Array.isArray(value)) {
    return /** @type {any} */ (value.map((item) => cloneJsonValue(item)));
  }
  const out = {};
  for (const key of Object.keys(value)) {
    if (value[key] !== undefined) {
      Object.defineProperty(out, key, {
        value: cloneJsonValue(value[key]),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
  }
  return /** @type {any} */ (out);
}

/**
 * Extract the strictly deterministic core of an evidence bundle (excludes `digests`
 * and excludes volatile `nonDeterministicObservation`).
 *
 * @param {object} bundle
 * @returns {object}
 */
export function extractDeterministicCore(bundle) {
  return {
    schema: bundle.schema,
    mode: bundle.mode,
    model: bundle.model,
    engine: bundle.engine,
    limits: bundle.limits,
    report: bundle.report,
    witness: bundle.witness,
  };
}

/**
 * Compute all five canonical RFC 8785 SHA-256 digests for an `al9.evidence-bundle.v1` bundle.
 * Volatile `nonDeterministicObservation` and self-digests are strictly excluded.
 *
 * Formulas:
 * - `descriptorDigest`: SHA-256(JCS(model))
 * - `buildDigest`:      SHA-256(JCS(engine))
 * - `witnessDigest`:    witness === null ? null : SHA-256(JCS(witness))
 * - `reportDigest`:     SHA-256(JCS({ descriptorDigest, buildDigest, limits, report }))
 * - `bundleDigest`:     SHA-256(JCS({ schema, mode, model, engine, limits, report, witness }))
 *
 * @param {{ schema: string, mode: string, model: object, engine: object, limits: object, report: object, witness: object | null }} core
 * @returns {Promise<{ descriptorDigest: string, buildDigest: string, witnessDigest: string | null, reportDigest: string, bundleDigest: string }>}
 */
export async function computeBundleDigests(core) {
  const { digest: descriptorDigest } = await canonicalHash(core.model);
  const { digest: buildDigest } = await canonicalHash(core.engine);
  const witnessDigest =
    core.witness === null || core.witness === undefined
      ? null
      : (await canonicalHash(core.witness)).digest;

  const normalizedReport = {
    ...core.report,
    witnessDigest,
  };

  const { digest: reportDigest } = await canonicalHash({
    descriptorDigest,
    buildDigest,
    limits: core.limits,
    report: normalizedReport,
  });

  const { digest: bundleDigest } = await canonicalHash({
    schema: core.schema,
    mode: core.mode,
    model: core.model,
    engine: core.engine,
    limits: core.limits,
    report: normalizedReport,
    witness: core.witness ?? null,
  });

  return {
    descriptorDigest,
    buildDigest,
    witnessDigest,
    reportDigest,
    bundleDigest,
  };
}

/**
 * Compare two JSON-compatible values by canonical RFC 8785 equality.
 *
 * @param {any} a
 * @param {any} b
 * @returns {boolean}
 */
export function canonicalValuesEqual(a, b) {
  return canonicalizeJcs(a) === canonicalizeJcs(b);
}

/**
 * Compute deterministic per-step field diffs between two state objects,
 * sorted by UTF-16 code units.
 *
 * @param {Record<string, any>} prevState
 * @param {Record<string, any>} nextState
 * @returns {Array<{ field: string, from: any, to: any }>}
 */
export function computeStateDiff(prevState, nextState) {
  const keys = new Set([
    ...Object.keys(prevState ?? {}),
    ...Object.keys(nextState ?? {}),
  ]);
  const sortedKeys = Array.from(keys).sort((a, b) => (a === b ? 0 : a < b ? -1 : 1));
  const diffs = [];
  for (const field of sortedKeys) {
    const hasPrev = prevState != null && Object.prototype.hasOwnProperty.call(prevState, field);
    const hasNext = nextState != null && Object.prototype.hasOwnProperty.call(nextState, field);
    const fromVal = hasPrev ? prevState[field] : null;
    const toVal = hasNext ? nextState[field] : null;
    if (!hasPrev || !hasNext || !canonicalValuesEqual(fromVal, toVal)) {
      diffs.push({
        field,
        from: cloneJsonValue(fromVal),
        to: cloneJsonValue(toVal),
      });
    }
  }
  return diffs;
}
