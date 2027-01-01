/**
 * Strict schema, digest, u64, finite-domain, and untrusted-import validator
 * for `al9.evidence-bundle.v1` (Mode A + Mode B).
 *
 * Security invariants:
 * - Treats all imported JSON strictly as untrusted data (zero code execution, zero network I/O).
 * - Enforces 1 MiB byte cap and duplicate-key rejection via `parseStrictJson`.
 * - Strictly rejects fabricated witnesses on `PASS` (and any non-`FAIL` verdict).
 * - Verifies exact `sourceSha256` whenever `model.sourceText` is embedded.
 * - Recomputes all 5 canonical RFC 8785 SHA-256 digests without self-digest and
 *   strictly excluding `nonDeterministicObservation`.
 */

import { parseStrictJson, StrictJsonError, DEFAULT_MAX_IMPORT_BYTES } from './strict-json.js';
import { sha256Hex } from './jcs.js';
import {
  EVIDENCE_BUNDLE_SCHEMA,
  VALID_MODES,
  VALID_VERDICTS,
  VALID_TERMINATION_REASONS,
  computeBundleDigests,
  canonicalValuesEqual,
} from './constants.js';
import { isLegacySchema, adaptLegacyBundle } from './adapters.js';
import { negotiateSchemaVersion } from './version.js';

const HEX64_RE = /^[0-9a-f]{64}$/;
const MODEL_ID_RE = /^[A-Za-z0-9._-]+$/;
const CANONICAL_U64_RE = /^(0|[1-9][0-9]*)$/;
export const MAX_U64_BIGINT = 18446744073709551615n; // 2^64 - 1

/**
 * Strict canonical decimal string validator for Solana `u64` fields.
 * Rejects numbers, leading zeros ("01", "00"), signs ("+1", "-1"), whitespace,
 * scientific notation, hex, and integers > 2^64 - 1.
 *
 * @param {unknown} value
 * @param {string} [fieldName]
 * @returns {{ ok: true, value: string, bigint: bigint } | { ok: false, code: string, message: string }}
 */
export function validateU64String(value, fieldName = 'u64') {
  if (typeof value !== 'string') {
    return {
      ok: false,
      code: 'INVALID_U64_STRING',
      message: `${fieldName} must be a canonical decimal string (got ${typeof value}).`,
    };
  }
  if (!CANONICAL_U64_RE.test(value)) {
    return {
      ok: false,
      code: 'INVALID_U64_STRING',
      message: `${fieldName} '${value}' is not a canonical unsigned base-10 integer string.`,
    };
  }
  let parsed;
  try {
    parsed = BigInt(value);
  } catch {
    return {
      ok: false,
      code: 'INVALID_U64_STRING',
      message: `${fieldName} '${value}' could not be parsed as BigInt.`,
    };
  }
  if (parsed < 0n || parsed > MAX_U64_BIGINT) {
    return {
      ok: false,
      code: 'U64_OUT_OF_RANGE',
      message: `${fieldName} '${value}' exceeds u64 maximum (${MAX_U64_BIGINT.toString()}).`,
    };
  }
  return { ok: true, value, bigint: parsed };
}

/**
 * Boolean convenience wrapper around `validateU64String`.
 *
 * @param {unknown} value
 * @returns {boolean}
 */
export function isValidU64String(value) {
  return validateU64String(value).ok;
}

/**
 * Throwing convenience wrapper around `validateU64String`.
 *
 * @param {unknown} value
 * @param {string} [fieldName]
 * @returns {bigint}
 */
export function assertValidU64String(value, fieldName = 'u64') {
  const res = validateU64String(value, fieldName);
  if (!res.ok) {
    const err = new Error(res.message);
    err.code = res.code;
    throw err;
  }
  return res.bigint;
}

/**
 * Check whether a value is a 64-character lower-case hexadecimal SHA-256 digest.
 *
 * @param {unknown} value
 * @returns {boolean}
 */
export function isSha256Hex(value) {
  return typeof value === 'string' && HEX64_RE.test(value);
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isNonNegInt(value) {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0;
}

function isNullableNonNegInt(value) {
  return value === null || value === undefined || isNonNegInt(value);
}

function isNonEmptyString(value) {
  return typeof value === 'string' && value.length > 0;
}

function checkAllowedKeys(obj, requiredKeys, optionalKeys, path, errors) {
  const allowed = new Set([...requiredKeys, ...optionalKeys]);
  for (const key of requiredKeys) {
    if (!Object.prototype.hasOwnProperty.call(obj, key)) {
      errors.push({
        code: 'MISSING_FIELD',
        path: `${path}.${key}`,
        message: `Missing required field '${key}'.`,
      });
    }
  }
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      errors.push({
        code: 'UNEXPECTED_FIELD',
        path: `${path}.${key}`,
        message: `Unexpected field '${key}' at ${path}.`,
      });
    }
  }
}

/**
 * Validate a state object against structured finite domain declarations if present.
 * Supports per-field arrays (`[false, true]`), `{ enum: [...] }`, `{ type: 'bool'|'boolean' }`,
 * `{ type: 'int'|'integer', min?, max? }`, or `{ min, max }` specs.
 *
 * @param {object} state
 * @param {any} finiteDomains
 * @param {string} path
 * @param {Array<object>} errors
 */
export function validateStateAgainstFiniteDomains(state, finiteDomains, path, errors) {
  if (!isPlainObject(state) || !isPlainObject(finiteDomains)) return;

  for (const [field, spec] of Object.entries(finiteDomains)) {
    if (!Object.prototype.hasOwnProperty.call(state, field)) continue;
    const val = state[field];

    if (Array.isArray(spec)) {
      const matched = spec.some((allowed) => canonicalValuesEqual(val, allowed));
      if (!matched) {
        errors.push({
          code: 'OUT_OF_DOMAIN',
          path: `${path}.${field}`,
          message: `Value ${JSON.stringify(val)} for '${field}' is outside declared finite domain ${JSON.stringify(spec)}.`,
        });
      }
      continue;
    }

    if (isPlainObject(spec)) {
      if (Array.isArray(spec.enum)) {
        const matched = spec.enum.some((allowed) => canonicalValuesEqual(val, allowed));
        if (!matched) {
          errors.push({
            code: 'OUT_OF_DOMAIN',
            path: `${path}.${field}`,
            message: `Value ${JSON.stringify(val)} for '${field}' is outside enum domain ${JSON.stringify(spec.enum)}.`,
          });
        }
        continue;
      }
      if (spec.type === 'bool' || spec.type === 'boolean') {
        if (typeof val !== 'boolean') {
          errors.push({
            code: 'OUT_OF_DOMAIN',
            path: `${path}.${field}`,
            message: `Field '${field}' must be boolean (got ${JSON.stringify(val)}).`,
          });
        }
        continue;
      }
      if (
        spec.type === 'int' ||
        spec.type === 'integer' ||
        typeof spec.min === 'number' ||
        typeof spec.max === 'number'
      ) {
        if (typeof val !== 'number' || !Number.isInteger(val)) {
          errors.push({
            code: 'OUT_OF_DOMAIN',
            path: `${path}.${field}`,
            message: `Field '${field}' must be an integer (got ${JSON.stringify(val)}).`,
          });
        } else {
          if (typeof spec.min === 'number' && val < spec.min) {
            errors.push({
              code: 'OUT_OF_DOMAIN',
              path: `${path}.${field}`,
              message: `Field '${field}' value ${val} is below minimum ${spec.min}.`,
            });
          }
          if (typeof spec.max === 'number' && val > spec.max) {
            errors.push({
              code: 'OUT_OF_DOMAIN',
              path: `${path}.${field}`,
              message: `Field '${field}' value ${val} exceeds maximum ${spec.max}.`,
            });
          }
        }
      }
    }
  }
}

/**
 * Structurally validate an `al9.evidence-bundle.v1` object (without recomputing SHA-256 digests).
 *
 * @param {any} bundle
 * @param {{ domainValidator?: (state: object, model: object, path: string) => string | null }} [options]
 * @returns {Array<{ code: string, path: string, message: string }>}
 */
export function validateBundleStructure(bundle, options = {}) {
  const errors = [];
  const domainValidator = typeof options.domainValidator === 'function' ? options.domainValidator : null;

  if (!isPlainObject(bundle)) {
    return [{ code: 'INVALID_ROOT', path: '$', message: 'Evidence bundle root must be a JSON object.' }];
  }

  if (bundle.schema !== EVIDENCE_BUNDLE_SCHEMA) {
    const negotiation = negotiateSchemaVersion(bundle.schema, { allowLegacyAdapters: false });
    errors.push({
      code: 'UNKNOWN_SCHEMA_VERSION',
      negotiationCode: negotiation.code,
      path: '$.schema',
      message: negotiation.message,
    });
    return errors;
  }

  checkAllowedKeys(
    bundle,
    ['schema', 'mode', 'model', 'engine', 'limits', 'report', 'witness', 'digests'],
    ['nonDeterministicObservation'],
    '$',
    errors
  );

  if (!VALID_MODES.has(bundle.mode)) {
    errors.push({
      code: 'OUT_OF_DOMAIN',
      path: '$.mode',
      message: `Invalid mode ${JSON.stringify(bundle.mode)}; expected 'curated-wasm' or 'authored-bir'.`,
    });
  }

  // Validate model
  const model = bundle.model;
  if (!isPlainObject(model)) {
    errors.push({ code: 'INVALID_TYPE', path: '$.model', message: 'model must be an object.' });
  } else {
    checkAllowedKeys(
      model,
      ['id', 'revision', 'variant', 'sourceSha256', 'assumptions', 'initialState', 'finiteDomains', 'invariants'],
      ['sourceText', 'name', 'title', 'namespace', 'entry', 'actions', 'stateFields', 'exclusions', 'semanticsVersion', 'sourcePath', 'sourceFiles'],
      '$.model',
      errors
    );
    if (typeof model.id !== 'string' || !MODEL_ID_RE.test(model.id)) {
      errors.push({ code: 'INVALID_FIELD', path: '$.model.id', message: 'model.id must match /^[A-Za-z0-9._-]+$/.' });
    }
    if (!isNonEmptyString(model.revision)) {
      errors.push({ code: 'INVALID_FIELD', path: '$.model.revision', message: 'model.revision must be a non-empty string.' });
    }
    if (!isNonEmptyString(model.variant)) {
      errors.push({ code: 'INVALID_FIELD', path: '$.model.variant', message: 'model.variant must be a non-empty string.' });
    }
    if (!isSha256Hex(model.sourceSha256)) {
      errors.push({ code: 'INVALID_DIGEST', path: '$.model.sourceSha256', message: 'model.sourceSha256 must be 64-char lower-case hex.' });
    }
    if (model.sourceText !== undefined && model.sourceText !== null && typeof model.sourceText !== 'string') {
      errors.push({ code: 'INVALID_TYPE', path: '$.model.sourceText', message: 'model.sourceText must be a string or null.' });
    }
    if (!Array.isArray(model.assumptions) || model.assumptions.some((a) => typeof a !== 'string')) {
      errors.push({ code: 'INVALID_FIELD', path: '$.model.assumptions', message: 'model.assumptions must be an array of strings.' });
    }
    if (model.initialState !== null && !isPlainObject(model.initialState)) {
      errors.push({ code: 'INVALID_FIELD', path: '$.model.initialState', message: 'model.initialState must be an object or null.' });
    }
    if (!isPlainObject(model.finiteDomains) && !Array.isArray(model.finiteDomains)) {
      errors.push({ code: 'INVALID_FIELD', path: '$.model.finiteDomains', message: 'model.finiteDomains must be an object or array.' });
    }
    if (!Array.isArray(model.invariants)) {
      errors.push({ code: 'INVALID_FIELD', path: '$.model.invariants', message: 'model.invariants must be an array.' });
    } else {
      for (let i = 0; i < model.invariants.length; i++) {
        const inv = model.invariants[i];
        const okStr = isNonEmptyString(inv);
        const okObj = isPlainObject(inv) && isNonEmptyString(inv.id);
        if (!okStr && !okObj) {
          errors.push({
            code: 'INVALID_FIELD',
            path: `$.model.invariants[${i}]`,
            message: 'Invariant entry must be a non-empty string or object with non-empty id.',
          });
        }
      }
    }
    for (const k of ['name', 'title', 'namespace', 'entry', 'semanticsVersion', 'sourcePath']) {
      if (model[k] !== undefined && typeof model[k] !== 'string') {
        errors.push({ code: 'INVALID_TYPE', path: `$.model.${k}`, message: `model.${k} must be a string when present.` });
      }
    }
    if (model.actions !== undefined) {
      if (!Array.isArray(model.actions) || model.actions.some((a) => !isNonEmptyString(a))) {
        errors.push({ code: 'INVALID_TYPE', path: '$.model.actions', message: 'model.actions must be an array of non-empty strings when present.' });
      }
    }
    if (model.stateFields !== undefined) {
      if (!Array.isArray(model.stateFields) || model.stateFields.some((f) => typeof f !== 'string' && !isPlainObject(f))) {
        errors.push({ code: 'INVALID_TYPE', path: '$.model.stateFields', message: 'model.stateFields must be an array of strings or objects when present.' });
      }
    }
    if (model.exclusions !== undefined) {
      if (!Array.isArray(model.exclusions) || model.exclusions.some((e) => typeof e !== 'string')) {
        errors.push({ code: 'INVALID_TYPE', path: '$.model.exclusions', message: 'model.exclusions must be an array of strings when present.' });
      }
    }
    if (model.sourceFiles !== undefined && !isPlainObject(model.sourceFiles)) {
      errors.push({ code: 'INVALID_TYPE', path: '$.model.sourceFiles', message: 'model.sourceFiles must be a plain object when present.' });
    }
    if (model.initialState !== null && isPlainObject(model.initialState)) {
      validateStateAgainstFiniteDomains(model.initialState, model.finiteDomains, '$.model.initialState', errors);
      if (domainValidator) {
        const msg = domainValidator(model.initialState, model, '$.model.initialState');
        if (msg) errors.push({ code: 'OUT_OF_DOMAIN', path: '$.model.initialState', message: msg });
      }
    }
  }

  // Validate engine
  const engine = bundle.engine;
  if (!isPlainObject(engine)) {
    errors.push({ code: 'INVALID_TYPE', path: '$.engine', message: 'engine must be an object.' });
  } else {
    checkAllowedKeys(
      engine,
      ['engineId', 'compilerVersion', 'verifyVersion', 'buildId', 'wasmSha256', 'abi'],
      ['vfsSha256', 'wasmBytes', 'vfsBytes', 'flags', 'dependencyLockDigest', 'hostImportsCount', 'target', 'emit', 'entry', 'modulePath', 'pkgVerifyMounted'],
      '$.engine',
      errors
    );
    if (!isNonEmptyString(engine.engineId)) {
      errors.push({ code: 'INVALID_FIELD', path: '$.engine.engineId', message: 'engine.engineId must be a non-empty string.' });
    }
    if (!isNonEmptyString(engine.compilerVersion)) {
      errors.push({ code: 'INVALID_FIELD', path: '$.engine.compilerVersion', message: 'engine.compilerVersion must be a non-empty string.' });
    }
    if (engine.verifyVersion !== null && !isNonEmptyString(engine.verifyVersion)) {
      errors.push({ code: 'INVALID_FIELD', path: '$.engine.verifyVersion', message: 'engine.verifyVersion must be a non-empty string or null.' });
    }
    if (!isNonEmptyString(engine.buildId)) {
      errors.push({ code: 'INVALID_FIELD', path: '$.engine.buildId', message: 'engine.buildId must be a non-empty string.' });
    }
    if (!isSha256Hex(engine.wasmSha256)) {
      errors.push({ code: 'INVALID_DIGEST', path: '$.engine.wasmSha256', message: 'engine.wasmSha256 must be 64-char lower-case hex.' });
    }
    if (engine.vfsSha256 !== undefined && engine.vfsSha256 !== null && !isSha256Hex(engine.vfsSha256)) {
      errors.push({ code: 'INVALID_DIGEST', path: '$.engine.vfsSha256', message: 'engine.vfsSha256 must be 64-char lower-case hex or null.' });
    }
    if (!isNonEmptyString(engine.abi)) {
      errors.push({ code: 'INVALID_FIELD', path: '$.engine.abi', message: 'engine.abi must be a non-empty string.' });
    }
    if (!isNullableNonNegInt(engine.wasmBytes)) {
      errors.push({ code: 'INVALID_FIELD', path: '$.engine.wasmBytes', message: 'engine.wasmBytes must be a non-negative integer or null.' });
    }
    if (!isNullableNonNegInt(engine.vfsBytes)) {
      errors.push({ code: 'INVALID_FIELD', path: '$.engine.vfsBytes', message: 'engine.vfsBytes must be a non-negative integer or null.' });
    }
    if (!isNullableNonNegInt(engine.hostImportsCount)) {
      errors.push({ code: 'INVALID_FIELD', path: '$.engine.hostImportsCount', message: 'engine.hostImportsCount must be a non-negative integer or null.' });
    }
    if (engine.flags !== undefined && (!Array.isArray(engine.flags) || engine.flags.some((f) => typeof f !== 'string'))) {
      errors.push({ code: 'INVALID_TYPE', path: '$.engine.flags', message: 'engine.flags must be an array of strings when present.' });
    }
    if (engine.dependencyLockDigest !== undefined && engine.dependencyLockDigest !== null && !isSha256Hex(engine.dependencyLockDigest)) {
      errors.push({ code: 'INVALID_DIGEST', path: '$.engine.dependencyLockDigest', message: 'engine.dependencyLockDigest must be 64-char lower-case hex or null.' });
    }
    for (const k of ['target', 'emit', 'entry', 'modulePath']) {
      if (engine[k] !== undefined && typeof engine[k] !== 'string') {
        errors.push({ code: 'INVALID_TYPE', path: `$.engine.${k}`, message: `engine.${k} must be a string when present.` });
      }
    }
    if (engine.pkgVerifyMounted !== undefined && typeof engine.pkgVerifyMounted !== 'boolean') {
      errors.push({ code: 'INVALID_TYPE', path: '$.engine.pkgVerifyMounted', message: 'engine.pkgVerifyMounted must be a boolean when present.' });
    }
  }

  // Validate limits
  const limits = bundle.limits;
  if (!isPlainObject(limits)) {
    errors.push({ code: 'INVALID_TYPE', path: '$.limits', message: 'limits must be an object.' });
  } else {
    checkAllowedKeys(
      limits,
      ['maxStates', 'maxEdges', 'maxDepth', 'maxBytes', 'wallTimeMs'],
      ['maxSteps', 'maxAllocs'],
      '$.limits',
      errors
    );
    for (const k of ['maxStates', 'maxEdges', 'maxDepth', 'maxBytes', 'wallTimeMs']) {
      if (!isNonNegInt(limits[k])) {
        errors.push({ code: 'INVALID_FIELD', path: `$.limits.${k}`, message: `limits.${k} must be a non-negative integer.` });
      }
    }
    for (const k of ['maxSteps', 'maxAllocs']) {
      if (!isNullableNonNegInt(limits[k])) {
        errors.push({ code: 'INVALID_FIELD', path: `$.limits.${k}`, message: `limits.${k} must be a non-negative integer or null.` });
      }
    }
  }

  // Validate report
  const report = bundle.report;
  if (!isPlainObject(report)) {
    errors.push({ code: 'INVALID_TYPE', path: '$.report', message: 'report must be an object.' });
  } else {
    checkAllowedKeys(
      report,
      ['verdict', 'terminationReason', 'discoveredStates', 'examinedEdges', 'maxStateDepth', 'rawVerifyDepth', 'witnessDigest'],
      ['violatedInvariantId', 'vmSteps', 'diagnostics', 'provenance'],
      '$.report',
      errors
    );
    if (!VALID_VERDICTS.has(report.verdict)) {
      errors.push({
        code: 'OUT_OF_DOMAIN',
        path: '$.report.verdict',
        message: `Invalid verdict ${JSON.stringify(report.verdict)}.`,
      });
    }
    if (!VALID_TERMINATION_REASONS.has(report.terminationReason)) {
      errors.push({
        code: 'OUT_OF_DOMAIN',
        path: '$.report.terminationReason',
        message: `Invalid terminationReason ${JSON.stringify(report.terminationReason)}.`,
      });
    }
    for (const k of ['discoveredStates', 'examinedEdges', 'maxStateDepth']) {
      if (!isNonNegInt(report[k])) {
        errors.push({ code: 'INVALID_FIELD', path: `$.report.${k}`, message: `report.${k} must be a non-negative integer.` });
      }
    }
    if (!isNullableNonNegInt(report.rawVerifyDepth)) {
      errors.push({ code: 'INVALID_FIELD', path: '$.report.rawVerifyDepth', message: 'report.rawVerifyDepth must be a non-negative integer or null.' });
    }
    if (!isNullableNonNegInt(report.vmSteps)) {
      errors.push({ code: 'INVALID_FIELD', path: '$.report.vmSteps', message: 'report.vmSteps must be a non-negative integer or null.' });
    }
    if (report.violatedInvariantId !== undefined && report.violatedInvariantId !== null && !isNonEmptyString(report.violatedInvariantId)) {
      errors.push({ code: 'INVALID_TYPE', path: '$.report.violatedInvariantId', message: 'report.violatedInvariantId must be a non-empty string or null when present.' });
    }
    if (report.diagnostics !== undefined) {
      if (!Array.isArray(report.diagnostics) || report.diagnostics.some((d) => typeof d !== 'string' && !isPlainObject(d))) {
        errors.push({
          code: 'INVALID_TYPE',
          path: '$.report.diagnostics',
          message: 'report.diagnostics must be an array of strings or objects when present.',
        });
      }
    }
    if (report.provenance !== undefined && !isPlainObject(report.provenance)) {
      errors.push({
        code: 'INVALID_TYPE',
        path: '$.report.provenance',
        message: 'report.provenance must be a plain object when present.',
      });
    }
  }

  // Validate witness & strict verdict-witness coupling
  const witness = bundle.witness;
  const verdict = isPlainObject(report) ? report.verdict : null;

  if (verdict === 'PASS' && witness !== null) {
    errors.push({
      code: 'FABRICATED_PASS_WITNESS',
      path: '$.witness',
      message: 'Rejected: PASS evidence bundle MUST NOT carry a witness (must be null).',
    });
  } else if (verdict && verdict !== 'FAIL' && witness !== null) {
    errors.push({
      code: 'UNEXPECTED_WITNESS',
      path: '$.witness',
      message: `Rejected: verdict '${verdict}' MUST have witness === null.`,
    });
  } else if (verdict === 'FAIL') {
    if (!isPlainObject(witness)) {
      errors.push({
        code: 'MISSING_FAIL_WITNESS',
        path: '$.witness',
        message: 'FAIL evidence bundle MUST include a witness object.',
      });
    } else {
      checkAllowedKeys(
        witness,
        ['violatedInvariantId', 'stepCount', 'initialState', 'actions', 'states', 'steps'],
        ['provenance'],
        '$.witness',
        errors
      );
      if (!isNonEmptyString(witness.violatedInvariantId)) {
        errors.push({ code: 'INVALID_FIELD', path: '$.witness.violatedInvariantId', message: 'witness.violatedInvariantId must be a non-empty string.' });
      }
      if (witness.provenance !== undefined && typeof witness.provenance !== 'string') {
        errors.push({ code: 'INVALID_TYPE', path: '$.witness.provenance', message: 'witness.provenance must be a string when present.' });
      }
      if (!isNonNegInt(witness.stepCount)) {
        errors.push({ code: 'INVALID_FIELD', path: '$.witness.stepCount', message: 'witness.stepCount must be a non-negative integer.' });
      }
      if (!isPlainObject(witness.initialState)) {
        errors.push({ code: 'INVALID_FIELD', path: '$.witness.initialState', message: 'witness.initialState must be an object.' });
      } else if (isPlainObject(model)) {
        validateStateAgainstFiniteDomains(witness.initialState, model.finiteDomains, '$.witness.initialState', errors);
        if (domainValidator) {
          const msg = domainValidator(witness.initialState, model, '$.witness.initialState');
          if (msg) errors.push({ code: 'OUT_OF_DOMAIN', path: '$.witness.initialState', message: msg });
        }
      }
      if (!Array.isArray(witness.actions) || witness.actions.some((a) => !isNonEmptyString(a))) {
        errors.push({ code: 'INVALID_FIELD', path: '$.witness.actions', message: 'witness.actions must be an array of non-empty strings.' });
      } else if (isNonNegInt(witness.stepCount) && witness.actions.length !== witness.stepCount) {
        errors.push({ code: 'STEP_COUNT_MISMATCH', path: '$.witness.actions', message: `witness.actions length (${witness.actions.length}) !== stepCount (${witness.stepCount}).` });
      }
      if (!Array.isArray(witness.states) || witness.states.length < 1 || witness.states.some((s) => !isPlainObject(s))) {
        errors.push({ code: 'INVALID_FIELD', path: '$.witness.states', message: 'witness.states must be a non-empty array of state objects.' });
      } else {
        if (isNonNegInt(witness.stepCount) && witness.states.length !== witness.stepCount + 1) {
          errors.push({ code: 'STEP_COUNT_MISMATCH', path: '$.witness.states', message: `witness.states length (${witness.states.length}) !== stepCount + 1 (${witness.stepCount + 1}).` });
        }
        if (isPlainObject(witness.initialState) && !canonicalValuesEqual(witness.states[0], witness.initialState)) {
          errors.push({ code: 'INITIAL_STATE_MISMATCH', path: '$.witness.states[0]', message: 'witness.states[0] must match witness.initialState.' });
        }
        if (isPlainObject(model)) {
          for (let i = 0; i < witness.states.length; i++) {
            validateStateAgainstFiniteDomains(witness.states[i], model.finiteDomains, `$.witness.states[${i}]`, errors);
            if (domainValidator) {
              const msg = domainValidator(witness.states[i], model, `$.witness.states[${i}]`);
              if (msg) errors.push({ code: 'OUT_OF_DOMAIN', path: `$.witness.states[${i}]`, message: msg });
            }
          }
        }
      }
      if (!Array.isArray(witness.steps)) {
        errors.push({ code: 'INVALID_FIELD', path: '$.witness.steps', message: 'witness.steps must be an array.' });
      } else {
        if (isNonNegInt(witness.stepCount) && witness.steps.length !== witness.stepCount) {
          errors.push({ code: 'STEP_COUNT_MISMATCH', path: '$.witness.steps', message: `witness.steps length (${witness.steps.length}) !== stepCount (${witness.stepCount}).` });
        }
        for (let i = 0; i < witness.steps.length; i++) {
          const step = witness.steps[i];
          const stepPath = `$.witness.steps[${i}]`;
          if (!isPlainObject(step)) {
            errors.push({ code: 'INVALID_TYPE', path: stepPath, message: 'Witness step must be an object.' });
            continue;
          }
          checkAllowedKeys(
            step,
            ['index', 'action', 'resultingState'],
            ['args', 'fromState', 'changedFields', 'invariantOk', 'violatedInvariantId'],
            stepPath,
            errors
          );
          if (step.index !== i + 1) {
            errors.push({ code: 'INVALID_STEP_INDEX', path: `${stepPath}.index`, message: `Expected 1-based sequential index ${i + 1}, got ${JSON.stringify(step.index)}.` });
          }
          if (!isNonEmptyString(step.action)) {
            errors.push({ code: 'INVALID_FIELD', path: `${stepPath}.action`, message: 'step.action must be a non-empty string.' });
          } else if (Array.isArray(witness.actions) && witness.actions[i] !== step.action) {
            errors.push({ code: 'ACTION_MISMATCH', path: `${stepPath}.action`, message: `step.action '${step.action}' !== witness.actions[${i}] '${witness.actions[i]}'.` });
          }
          if (step.fromState !== undefined) {
            if (!isPlainObject(step.fromState)) {
              errors.push({ code: 'INVALID_FIELD', path: `${stepPath}.fromState`, message: 'step.fromState must be an object when present.' });
            } else if (Array.isArray(witness.states) && witness.states[i] && !canonicalValuesEqual(step.fromState, witness.states[i])) {
              errors.push({ code: 'STATE_MISMATCH', path: `${stepPath}.fromState`, message: `step.fromState does not match witness.states[${i}].` });
            }
          }
          if (!isPlainObject(step.resultingState)) {
            errors.push({ code: 'INVALID_FIELD', path: `${stepPath}.resultingState`, message: 'step.resultingState must be an object.' });
          } else {
            if (Array.isArray(witness.states) && witness.states[i + 1] && !canonicalValuesEqual(step.resultingState, witness.states[i + 1])) {
              errors.push({ code: 'STATE_MISMATCH', path: `${stepPath}.resultingState`, message: `step.resultingState does not match witness.states[${i + 1}].` });
            }
            if (isPlainObject(model)) {
              validateStateAgainstFiniteDomains(step.resultingState, model.finiteDomains, `${stepPath}.resultingState`, errors);
              if (domainValidator) {
                const msg = domainValidator(step.resultingState, model, `${stepPath}.resultingState`);
                if (msg) errors.push({ code: 'OUT_OF_DOMAIN', path: `${stepPath}.resultingState`, message: msg });
              }
            }
          }
        }
      }
    }
  }

  // Validate digests section
  const digests = bundle.digests;
  if (!isPlainObject(digests)) {
    errors.push({ code: 'INVALID_TYPE', path: '$.digests', message: 'digests must be an object.' });
  } else {
    checkAllowedKeys(
      digests,
      ['descriptorDigest', 'buildDigest', 'witnessDigest', 'reportDigest', 'bundleDigest'],
      [],
      '$.digests',
      errors
    );
    for (const k of ['descriptorDigest', 'buildDigest', 'reportDigest', 'bundleDigest']) {
      if (!isSha256Hex(digests[k])) {
        errors.push({ code: 'INVALID_DIGEST', path: `$.digests.${k}`, message: `digests.${k} must be 64-char lower-case hex.` });
      }
    }
    if (verdict === 'FAIL') {
      if (!isSha256Hex(digests.witnessDigest)) {
        errors.push({ code: 'INVALID_DIGEST', path: '$.digests.witnessDigest', message: 'FAIL bundle digests.witnessDigest must be 64-char lower-case hex.' });
      }
      if (isPlainObject(report) && !isSha256Hex(report.witnessDigest)) {
        errors.push({ code: 'INVALID_DIGEST', path: '$.report.witnessDigest', message: 'FAIL bundle report.witnessDigest must be 64-char lower-case hex.' });
      }
    } else {
      if (digests.witnessDigest !== null) {
        errors.push({ code: 'UNEXPECTED_WITNESS_DIGEST', path: '$.digests.witnessDigest', message: 'Non-FAIL bundle digests.witnessDigest must be null.' });
      }
      if (isPlainObject(report) && report.witnessDigest !== null) {
        errors.push({ code: 'UNEXPECTED_WITNESS_DIGEST', path: '$.report.witnessDigest', message: 'Non-FAIL bundle report.witnessDigest must be null.' });
      }
    }
  }

  if (
    bundle.nonDeterministicObservation !== undefined &&
    bundle.nonDeterministicObservation !== null &&
    !isPlainObject(bundle.nonDeterministicObservation)
  ) {
    errors.push({
      code: 'INVALID_TYPE',
      path: '$.nonDeterministicObservation',
      message: 'nonDeterministicObservation must be an object or null if provided.',
    });
  }

  return errors;
}

/**
 * Parse untrusted JSON text with strict size cap (`1 MiB`), strict duplicate-key rejection,
 * optional legacy-schema adaptation, schema & finite-domain validation, source SHA-256 check,
 * and full RFC 8785 self-digest verification.
 *
 * @param {string} jsonText
 * @param {{
 *   maxBytes?: number,
 *   allowLegacyAdapters?: boolean,
 *   domainValidator?: (state: object, model: object, path: string) => string | null
 * }} [options]
 * @returns {Promise<{
 *   ok: boolean,
 *   status: string,
 *   code: string,
 *   message: string,
 *   errors: Array<{ code: string, path: string, message: string }>,
 *   bundle: object | null,
 *   recomputedDigests: object | null,
 *   legacyAdapted: boolean,
 *   originalSchema: string | null,
 *   originalDigests: object | null
 * }>}
 */
export async function parseAndValidateBundle(jsonText, options = {}) {
  const {
    maxBytes = DEFAULT_MAX_IMPORT_BYTES,
    allowLegacyAdapters = true,
    domainValidator = null,
  } = options;

  let parsed;
  try {
    parsed = parseStrictJson(jsonText, { maxBytes });
  } catch (err) {
    const code = err instanceof StrictJsonError ? err.code : 'PARSE_ERROR';
    return {
      ok: false,
      status: 'PARSE_REJECTED',
      code,
      message: `Strict JSON parser rejected input (${code}): ${err.message}`,
      errors: [{ code, path: '$', message: err.message }],
      bundle: null,
      recomputedDigests: null,
      legacyAdapted: false,
      originalSchema: null,
      originalDigests: null,
      schemaNegotiation: null,
    };
  }

  let candidate = parsed;
  let legacyAdapted = false;
  let originalSchema = null;
  let originalDigests = null;
  const schemaNegotiation = isPlainObject(parsed)
    ? negotiateSchemaVersion(parsed.schema, { allowLegacyAdapters })
    : null;

  if (schemaNegotiation && !schemaNegotiation.ok) {
    const err = {
      code: 'UNKNOWN_SCHEMA_VERSION',
      negotiationCode: schemaNegotiation.code,
      path: '$.schema',
      message: schemaNegotiation.message,
    };
    return {
      ok: false,
      status: 'SCHEMA_REJECTED',
      code: err.code,
      message: `Schema validation failed (${err.code}): ${err.message}`,
      errors: [err],
      bundle: null,
      recomputedDigests: null,
      legacyAdapted: false,
      originalSchema: typeof parsed.schema === 'string' ? parsed.schema : null,
      originalDigests: null,
      schemaNegotiation,
    };
  }

  if (allowLegacyAdapters && isPlainObject(parsed) && isLegacySchema(parsed.schema)) {
    const adapted = await adaptLegacyBundle(parsed);
    if (!adapted.ok) {
      const firstErr = adapted.errors?.[0] ?? { code: 'LEGACY_ADAPT_FAILED', path: '$', message: 'Legacy adaptation failed.' };
      return {
        ok: false,
        status: adapted.status ?? 'SCHEMA_REJECTED',
        code: firstErr.code,
        message: firstErr.message,
        errors: adapted.errors ?? [firstErr],
        bundle: null,
        recomputedDigests: null,
        legacyAdapted: true,
        originalSchema: parsed.schema,
        originalDigests: null,
        schemaNegotiation,
      };
    }
    candidate = adapted.bundle;
    legacyAdapted = true;
    originalSchema = adapted.originalSchema;
    originalDigests = adapted.originalDigests;
  }

  const schemaErrors = validateBundleStructure(candidate, { domainValidator });
  if (schemaErrors.length > 0) {
    return {
      ok: false,
      status: 'SCHEMA_REJECTED',
      code: schemaErrors[0].code,
      message: `Schema validation failed (${schemaErrors[0].code}): ${schemaErrors[0].message}`,
      errors: schemaErrors,
      bundle: null,
      recomputedDigests: null,
      legacyAdapted,
      originalSchema,
      originalDigests,
      schemaNegotiation,
    };
  }

  // Verify embedded sourceText SHA-256 if present
  if (typeof candidate.model.sourceText === 'string') {
    const actualSourceSha = await sha256Hex(candidate.model.sourceText);
    if (actualSourceSha !== candidate.model.sourceSha256) {
      const err = {
        code: 'TAMPERED_SOURCE_DIGEST',
        path: '$.model.sourceSha256',
        message: `Embedded model.sourceText SHA-256 (${actualSourceSha}) does not match model.sourceSha256 (${candidate.model.sourceSha256}).`,
      };
      return {
        ok: false,
        status: 'DIGEST_REJECTED',
        code: err.code,
        message: err.message,
        errors: [err],
        bundle: null,
        recomputedDigests: null,
        legacyAdapted,
        originalSchema,
        originalDigests,
        schemaNegotiation,
      };
    }
  }

  // Recompute all 5 canonical RFC 8785 SHA-256 digests
  const recomputedDigests = await computeBundleDigests(candidate);

  const digestErrors = [];
  const checks = [
    ['$.digests.descriptorDigest', candidate.digests.descriptorDigest, recomputedDigests.descriptorDigest],
    ['$.digests.buildDigest', candidate.digests.buildDigest, recomputedDigests.buildDigest],
    ['$.digests.witnessDigest', candidate.digests.witnessDigest, recomputedDigests.witnessDigest],
    ['$.report.witnessDigest', candidate.report.witnessDigest, recomputedDigests.witnessDigest],
    ['$.digests.reportDigest', candidate.digests.reportDigest, recomputedDigests.reportDigest],
    ['$.digests.bundleDigest', candidate.digests.bundleDigest, recomputedDigests.bundleDigest],
  ];

  for (const [path, declared, expected] of checks) {
    if (declared !== expected) {
      digestErrors.push({
        code: 'DIGEST_MISMATCH',
        path,
        message: `Canonical digest mismatch at ${path}: declared ${JSON.stringify(declared)}, recomputed ${JSON.stringify(expected)}.`,
      });
    }
  }

  if (digestErrors.length > 0) {
    return {
      ok: false,
      status: 'DIGEST_REJECTED',
      code: 'DIGEST_MISMATCH',
      message: `Digest verification failed: ${digestErrors[0].message}`,
      errors: digestErrors,
      bundle: null,
      recomputedDigests,
      legacyAdapted,
      originalSchema,
      originalDigests,
      schemaNegotiation,
    };
  }

  return {
    ok: true,
    status: 'VALID',
    code: 'DIGESTS_VERIFIED',
    message: legacyAdapted
      ? `Validated and adapted legacy '${originalSchema}' bundle into '${EVIDENCE_BUNDLE_SCHEMA}' with verified RFC 8785 digests.`
      : `Evidence bundle '${EVIDENCE_BUNDLE_SCHEMA}' validated with verified RFC 8785 digests.`,
    errors: [],
    bundle: candidate,
    recomputedDigests,
    legacyAdapted,
    originalSchema,
    originalDigests,
    schemaNegotiation,
  };
}
