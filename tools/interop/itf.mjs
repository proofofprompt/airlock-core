/**
 * Airlock Core — Informal Trace Format (ITF, Apalache ADR-015 / Quint)
 * Zero-Dependency Exporter, Importer, and Pinned-Replay Bridge.
 *
 * Core Invariant:
 *   Any imported ITF trace MUST be treated as `UNVERIFIED` until independently
 *   replayed against a pinned model and engine. Import alone MUST NEVER promote
 *   a trace to `REPLAY_VERIFIED` or `PASS`.
 *
 * Zero third-party dependencies; reuses `@al9/evidence` strict JSON & RFC 8785 JCS.
 */

import {
  EVIDENCE_BUNDLE_SCHEMA,
  REPLAY_STATUS,
  VERDICTS,
  canonicalValuesEqual,
  canonicalizeJcs,
  compareUtf16CodeUnits,
  computeStateDiff,
  parseStrictJson,
} from '../../packages/evidence/src/index.js';

export const ITF_FORMAT_DESCRIPTION =
  'https://apalache-mc.org/docs/adr/015adr-trace.html';

export const ITF_CANDIDATE_SCHEMA = 'al9.itf-candidate-trace.v1';
export const ITF_IMPORT_STATUS = Object.freeze({
  UNVERIFIED: 'UNVERIFIED',
});

export const DEFAULT_ACTION_VAR = 'mbt::actionTaken';
const FALLBACK_ACTION_VARS = [DEFAULT_ACTION_VAR, 'action_taken', 'action'];
const CANONICAL_INT_RE = /^-?(0|[1-9][0-9]*)$/;

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Encode an Airlock JSON value into an ITF-compatible JSON value.
 *
 * @param {any} value
 * @param {{
 *   encodeBigInts?: boolean,
 *   encodeOptionNulls?: boolean,
 *   setFields?: Set<string>,
 *   fieldName?: string | null
 * }} opts
 * @returns {any}
 */
export function encodeItfValue(value, opts = {}) {
  const {
    encodeBigInts = true,
    encodeOptionNulls = false,
    setFields = new Set(),
    fieldName = null,
  } = opts;

  if (value === null) {
    if (encodeOptionNulls) {
      return { tag: 'None', value: { '#tup': [] } };
    }
    return null;
  }

  if (typeof value === 'boolean' || typeof value === 'string') {
    return value;
  }

  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new TypeError(`Cannot ITF-encode non-finite number: ${value}`);
    }
    if (Number.isInteger(value) && encodeBigInts) {
      const normalized = Object.is(value, -0) ? 0 : value;
      return { '#bigint': String(normalized) };
    }
    return Object.is(value, -0) ? 0 : value;
  }

  if (typeof value === 'bigint') {
    return { '#bigint': value.toString(10) };
  }

  if (Array.isArray(value)) {
    const encoded = value.map((item) =>
      encodeItfValue(item, { encodeBigInts, encodeOptionNulls, setFields, fieldName: null })
    );
    if (fieldName && setFields.has(fieldName)) {
      return { '#set': encoded };
    }
    return encoded;
  }

  if (isPlainObject(value)) {
    const out = {};
    const keys = Object.keys(value).sort(compareUtf16CodeUnits);
    for (const k of keys) {
      if (value[k] === undefined) continue;
      out[k] = encodeItfValue(value[k], {
        encodeBigInts,
        encodeOptionNulls,
        setFields,
        fieldName: k,
      });
    }
    return out;
  }

  throw new TypeError(`Unsupported value type for ITF encoding: ${typeof value}`);
}

/**
 * Decode an ITF JSON value back into a standard Airlock JSON value.
 * Handles `#bigint`, `#set`, `#tup`, `#map`, and optional Quint Option (`None`/`Some`).
 * Rejects `#unserializable` because it cannot be faithfully replayed in finite-state JSON.
 *
 * @param {any} value
 * @param {{ decodeOptionNulls?: boolean }} [opts]
 * @returns {any}
 */
export function decodeItfValue(value, opts = {}) {
  const { decodeOptionNulls = true } = opts;

  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return value;
  }

  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error(`Invalid non-finite number in ITF trace: ${value}`);
    }
    return Object.is(value, -0) ? 0 : value;
  }

  if (Array.isArray(value)) {
    return value.map((item) => decodeItfValue(item, opts));
  }

  if (isPlainObject(value)) {
    const keys = Object.keys(value);

    if (keys.length === 1 && Object.prototype.hasOwnProperty.call(value, '#unserializable')) {
      throw new Error(
        `ITF trace contains #unserializable value (${JSON.stringify(value['#unserializable'])}), which cannot be faithfully imported.`
      );
    }

    if (keys.length === 1 && Object.prototype.hasOwnProperty.call(value, '#bigint')) {
      const raw = value['#bigint'];
      if (typeof raw !== 'string' || !CANONICAL_INT_RE.test(raw)) {
        throw new Error(`Invalid ITF #bigint value: ${JSON.stringify(raw)}`);
      }
      const bi = BigInt(raw);
      if (bi >= BigInt(Number.MIN_SAFE_INTEGER) && bi <= BigInt(Number.MAX_SAFE_INTEGER)) {
        return Number(bi);
      }
      // Preserve out-of-safe-integer bigints as canonical decimal strings (no precision loss).
      return bi.toString(10);
    }

    if (keys.length === 1 && Object.prototype.hasOwnProperty.call(value, '#set')) {
      if (!Array.isArray(value['#set'])) {
        throw new Error('ITF #set value must be an array.');
      }
      return value['#set'].map((item) => decodeItfValue(item, opts));
    }

    if (keys.length === 1 && Object.prototype.hasOwnProperty.call(value, '#tup')) {
      if (!Array.isArray(value['#tup'])) {
        throw new Error('ITF #tup value must be an array.');
      }
      return value['#tup'].map((item) => decodeItfValue(item, opts));
    }

    if (keys.length === 1 && Object.prototype.hasOwnProperty.call(value, '#map')) {
      const entries = value['#map'];
      if (!Array.isArray(entries)) {
        throw new Error('ITF #map value must be an array of [key, value] pairs.');
      }
      const allStringKeys = entries.every(
        (pair) => Array.isArray(pair) && pair.length === 2 && typeof pair[0] === 'string'
      );
      if (allStringKeys) {
        const obj = {};
        for (const [k, v] of entries) {
          Object.defineProperty(obj, k, {
            value: decodeItfValue(v, opts),
            enumerable: true,
            writable: true,
            configurable: true,
          });
        }
        return obj;
      }
      return entries.map((pair) => {
        if (!Array.isArray(pair) || pair.length !== 2) {
          throw new Error('ITF #map entry must be a 2-element [key, value] array.');
        }
        return [decodeItfValue(pair[0], opts), decodeItfValue(pair[1], opts)];
      });
    }

    // Optional Quint Option[T] sum-type decoding: { tag: "None", value: { "#tup": [] } } / { tag: "Some", value: v }
    if (decodeOptionNulls && keys.length === 2 && typeof value.tag === 'string' && Object.prototype.hasOwnProperty.call(value, 'value')) {
      if (
        value.tag === 'None' &&
        isPlainObject(value.value) &&
        Array.isArray(value.value['#tup']) &&
        value.value['#tup'].length === 0
      ) {
        return null;
      }
      if (value.tag === 'Some') {
        return decodeItfValue(value.value, opts);
      }
    }

    const out = {};
    for (const k of keys) {
      if (k === '#meta') continue;
      Object.defineProperty(out, k, {
        value: decodeItfValue(value[k], opts),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return out;
  }

  throw new Error(`Unsupported ITF value type: ${typeof value}`);
}

/**
 * Export an `al9.evidence-bundle.v1` FAIL bundle (or standalone witness) to Apalache/Quint ITF JSON.
 *
 * Non-false-pass invariant: refuses to export PASS, INCONCLUSIVE, CANCELLED, ERROR,
 * or COMPILE_ERROR bundles (or any bundle with witness === null).
 *
 * @param {object} bundleOrWitness
 * @param {{
 *   encodeBigInts?: boolean,
 *   encodeOptionNulls?: boolean,
 *   actionEncoding?: 'both' | 'meta' | 'mbt' | 'none',
 *   actionVar?: string,
 *   setFields?: string[],
 *   source?: string,
 *   description?: string
 * }} [options]
 * @returns {{ itf: object, canonicalJson: string, prettyJson: string }}
 */
export function exportWitnessToItf(bundleOrWitness, options = {}) {
  const {
    encodeBigInts = true,
    encodeOptionNulls = false,
    actionEncoding = 'both',
    actionVar = DEFAULT_ACTION_VAR,
    setFields = [],
    source = null,
    description = null,
  } = options;

  if (!isPlainObject(bundleOrWitness)) {
    throw new TypeError('exportWitnessToItf requires an evidence bundle or witness object.');
  }

  let witness;
  let bundleMeta = null;

  if (bundleOrWitness.schema === EVIDENCE_BUNDLE_SCHEMA) {
    if (bundleOrWitness.report?.verdict !== VERDICTS.FAIL) {
      throw new Error(
        `Cannot export ITF trace from non-FAIL bundle (verdict=${JSON.stringify(bundleOrWitness.report?.verdict)}).`
      );
    }
    if (!isPlainObject(bundleOrWitness.witness)) {
      throw new Error('Cannot export ITF trace: FAIL bundle has null or missing witness.');
    }
    witness = bundleOrWitness.witness;
    bundleMeta = {
      schema: bundleOrWitness.schema,
      mode: bundleOrWitness.mode,
      modelId: bundleOrWitness.model?.id ?? null,
      revision: bundleOrWitness.model?.revision ?? null,
      variant: bundleOrWitness.model?.variant ?? null,
      violatedInvariantId: witness.violatedInvariantId ?? null,
      bundleDigest: bundleOrWitness.digests?.bundleDigest ?? null,
      witnessDigest: bundleOrWitness.digests?.witnessDigest ?? null,
    };
  } else {
    witness = bundleOrWitness;
  }

  if (!Array.isArray(witness.states) || witness.states.length === 0) {
    throw new Error('Witness must contain a non-empty states array.');
  }
  const actions = Array.isArray(witness.actions) ? witness.actions : [];
  if (actions.length !== witness.states.length - 1) {
    throw new Error(
      `Witness actions length (${actions.length}) must equal states.length - 1 (${witness.states.length - 1}).`
    );
  }

  const varSet = new Set();
  for (const st of witness.states) {
    if (!isPlainObject(st)) {
      throw new Error('Every witness state must be a plain JSON object.');
    }
    for (const k of Object.keys(st)) {
      if (k === '#meta') {
        throw new Error('Witness state cannot contain reserved ITF key "#meta".');
      }
      varSet.add(k);
    }
  }

  const includeActionVar = actionEncoding === 'both' || actionEncoding === 'mbt';
  const includeMetaAction = actionEncoding === 'both' || actionEncoding === 'meta';
  if (includeActionVar) {
    varSet.add(actionVar);
  }

  const vars = Array.from(varSet).sort(compareUtf16CodeUnits);
  const setFieldSet = new Set(setFields);

  const states = witness.states.map((st, idx) => {
    const stateMeta = { index: idx };
    if (includeMetaAction && idx > 0) {
      stateMeta.action = actions[idx - 1];
    }
    const encoded = { '#meta': stateMeta };
    const stateKeys = Object.keys(st).sort(compareUtf16CodeUnits);
    for (const k of stateKeys) {
      encoded[k] = encodeItfValue(st[k], {
        encodeBigInts,
        encodeOptionNulls,
        setFields: setFieldSet,
        fieldName: k,
      });
    }
    if (includeActionVar) {
      encoded[actionVar] = idx === 0 ? 'init' : actions[idx - 1];
    }
    return encoded;
  });

  const meta = {
    format: 'ITF',
    'format-description': ITF_FORMAT_DESCRIPTION,
    source:
      source ??
      (bundleMeta?.modelId
        ? `${bundleMeta.modelId}${bundleMeta.variant ? ` (${bundleMeta.variant})` : ''}`
        : 'airlock-core'),
    description:
      description ??
      (witness.violatedInvariantId
        ? `Counterexample violating ${witness.violatedInvariantId}`
        : 'Airlock Core exported trace'),
  };
  if (bundleMeta) {
    meta.airlock = bundleMeta;
  }

  const itf = {
    '#meta': meta,
    vars,
    states,
  };

  return {
    itf,
    canonicalJson: canonicalizeJcs(itf),
    prettyJson: JSON.stringify(itf, null, 2),
  };
}

/**
 * Import an untrusted ITF JSON string (or parsed object) as an explicitly `UNVERIFIED`
 * candidate trace ready for independent replay against a pinned model and engine.
 *
 * Security & Non-False-Pass Guarantees:
 * - String inputs are parsed strictly via `parseStrictJson` (1 MiB cap, duplicate-key
 *   rejection, lone-surrogate rejection, trailing-data rejection).
 * - ALWAYS returns `verificationStatus: "UNVERIFIED"`, `replayVerified: false`,
 *   `promotedToPass: false`, and `establishesModelTruth: false`.
 *
 * @param {string | object} itfInput
 * @param {{
 *   actionVar?: string,
 *   decodeOptionNulls?: boolean,
 *   maxBytes?: number
 * }} [options]
 * @returns {object}
 */
export function importItfTrace(itfInput, options = {}) {
  const {
    actionVar = null,
    decodeOptionNulls = true,
    maxBytes = undefined,
  } = options;

  let parsed;
  if (typeof itfInput === 'string') {
    parsed = parseStrictJson(itfInput, maxBytes ? { maxBytes } : undefined);
  } else if (isPlainObject(itfInput)) {
    parsed = itfInput;
  } else {
    throw new TypeError('importItfTrace requires a JSON string or plain object.');
  }

  if (!isPlainObject(parsed)) {
    throw new Error('ITF root must be a JSON object.');
  }
  if (!Array.isArray(parsed.vars) || parsed.vars.some((v) => typeof v !== 'string')) {
    throw new Error('ITF trace must include a "vars" array of strings.');
  }
  if (!Array.isArray(parsed.states) || parsed.states.length === 0) {
    throw new Error('ITF trace must include a non-empty "states" array.');
  }

  const meta = isPlainObject(parsed['#meta']) ? parsed['#meta'] : {};
  const candidateActionVars = actionVar ? [actionVar, ...FALLBACK_ACTION_VARS] : FALLBACK_ACTION_VARS;
  const detectedActionVar = candidateActionVars.find((v) => parsed.vars.includes(v)) ?? null;

  const decodedStates = [];
  const actions = [];

  for (let i = 0; i < parsed.states.length; i++) {
    const rawState = parsed.states[i];
    if (!isPlainObject(rawState)) {
      throw new Error(`ITF states[${i}] must be a JSON object.`);
    }
    const stateMeta = rawState['#meta'];
    if (stateMeta !== undefined) {
      if (!isPlainObject(stateMeta)) {
        throw new Error(`ITF states[${i}]["#meta"] must be an object when present.`);
      }
      if (stateMeta.index !== undefined && stateMeta.index !== i) {
        throw new Error(
          `ITF states[${i}]["#meta"].index mismatch: expected ${i}, got ${JSON.stringify(stateMeta.index)}.`
        );
      }
    }

    if (i > 0) {
      let actionLabel = null;
      if (isPlainObject(stateMeta) && typeof stateMeta.action === 'string' && stateMeta.action.length > 0) {
        actionLabel = stateMeta.action;
      } else if (
        detectedActionVar &&
        typeof rawState[detectedActionVar] === 'string' &&
        rawState[detectedActionVar].length > 0
      ) {
        actionLabel = rawState[detectedActionVar];
      }
      actions.push(actionLabel);
    }

    const cleanState = {};
    for (const k of Object.keys(rawState)) {
      if (k === '#meta') continue;
      if (detectedActionVar && k === detectedActionVar) continue;
      Object.defineProperty(cleanState, k, {
        value: decodeItfValue(rawState[k], { decodeOptionNulls }),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    decodedStates.push(cleanState);
  }

  const stateVars = parsed.vars.filter((v) => v !== detectedActionVar);
  const hasCompleteActionLabels = actions.every((a) => typeof a === 'string' && a.length > 0);
  const initialState = decodedStates[0];
  const stepCount = decodedStates.length - 1;

  const steps = [];
  for (let i = 0; i < stepCount; i++) {
    const fromState = decodedStates[i];
    const resultingState = decodedStates[i + 1];
    steps.push({
      index: i + 1,
      action: actions[i],
      fromState,
      resultingState,
      changedFields: computeStateDiff(fromState, resultingState),
      invariantOk: null,
      violatedInvariantId: null,
    });
  }

  const claimedInvariant =
    (isPlainObject(meta.airlock) && typeof meta.airlock.violatedInvariantId === 'string'
      ? meta.airlock.violatedInvariantId
      : null);

  return {
    schema: ITF_CANDIDATE_SCHEMA,
    verificationStatus: ITF_IMPORT_STATUS.UNVERIFIED,
    replayVerified: false,
    promotedToPass: false,
    establishesModelTruth: false,
    warning:
      'Imported ITF trace is UNVERIFIED until independently replayed against a pinned model and engine.',
    sourceFormat: 'ITF',
    meta,
    vars: stateVars,
    detectedActionVar,
    hasCompleteActionLabels,
    stepCount,
    initialState,
    actions,
    states: decodedStates,
    steps,
    candidateWitness: {
      violatedInvariantId: claimedInvariant,
      stepCount,
      initialState,
      actions,
      states: decodedStates,
      steps,
      provenance: 'itf-import-unverified',
    },
  };
}

/**
 * Independently replay an `UNVERIFIED` imported ITF candidate trace against a pinned
 * Mode A WASM driver (`{ step, checkState }`).
 *
 * - Never returns `PASS` (a concrete trace only witnesses a single execution path).
 * - Returns `REPLAY_VERIFIED` ONLY when every step is enabled, matches the pinned
 *   driver's resulting state under RFC 8785 JCS equality, and the terminal state
 *   violates the model invariant.
 * - Returns `REPLAY_REJECTED` on missing action labels, disabled transitions,
 *   state mismatches, or if the terminal state does not violate the invariant.
 *
 * @param {object} candidate
 * @param {{
 *   wasmDriver: { step: Function, checkState: Function },
 *   expectedViolatedInvariantId?: string | null
 * }} options
 * @returns {object}
 */
export function replayItfCandidateTrace(candidate, options) {
  if (!isPlainObject(candidate) || candidate.schema !== ITF_CANDIDATE_SCHEMA) {
    throw new TypeError(`Expected an ${ITF_CANDIDATE_SCHEMA} candidate trace object.`);
  }
  const wasmDriver = options?.wasmDriver;
  if (!wasmDriver || typeof wasmDriver.step !== 'function' || typeof wasmDriver.checkState !== 'function') {
    throw new TypeError('replayItfCandidateTrace requires a pinned wasmDriver with step() and checkState().');
  }

  if (!candidate.hasCompleteActionLabels) {
    return {
      ok: false,
      status: REPLAY_STATUS.REPLAY_REJECTED,
      verificationStatus: ITF_IMPORT_STATUS.UNVERIFIED,
      replayVerified: false,
      establishesModelTruth: false,
      reason: 'State-only ITF trace lacks complete action labels required for deterministic WASM step replay.',
      replayedSteps: [],
    };
  }

  const expectedInvariant =
    options?.expectedViolatedInvariantId ?? candidate.candidateWitness?.violatedInvariantId ?? null;

  let currentState = candidate.initialState;
  const initCheck = wasmDriver.checkState(currentState);
  const replayedSteps = [];

  for (let i = 0; i < candidate.steps.length; i++) {
    const step = candidate.steps[i];
    let stepRes;
    try {
      stepRes = wasmDriver.step(currentState, step.action);
    } catch (err) {
      return {
        ok: false,
        status: REPLAY_STATUS.REPLAY_REJECTED,
        verificationStatus: ITF_IMPORT_STATUS.UNVERIFIED,
        replayVerified: false,
        establishesModelTruth: false,
        reason: `Step ${step.index} ('${step.action}') threw in pinned driver: ${err.message}`,
        replayedSteps,
      };
    }

    if (!stepRes || !stepRes.enabled) {
      return {
        ok: false,
        status: REPLAY_STATUS.REPLAY_REJECTED,
        verificationStatus: ITF_IMPORT_STATUS.UNVERIFIED,
        replayVerified: false,
        establishesModelTruth: false,
        reason: `Step ${step.index} ('${step.action}') is disabled in pinned model: ${stepRes?.reason ?? 'disabled'}`,
        replayedSteps,
      };
    }

    if (!canonicalValuesEqual(stepRes.nextState, step.resultingState)) {
      return {
        ok: false,
        status: REPLAY_STATUS.REPLAY_REJECTED,
        verificationStatus: ITF_IMPORT_STATUS.UNVERIFIED,
        replayVerified: false,
        establishesModelTruth: false,
        reason: `Step ${step.index} ('${step.action}') resultingState diverged from pinned model.`,
        expectedState: stepRes.nextState,
        importedState: step.resultingState,
        replayedSteps,
      };
    }

    const chk = wasmDriver.checkState(stepRes.nextState);
    replayedSteps.push({
      index: step.index,
      action: step.action,
      fromState: currentState,
      resultingState: stepRes.nextState,
      changedFields: computeStateDiff(currentState, stepRes.nextState),
      invariantOk: Boolean(chk.ok),
      violatedInvariantId: chk.ok ? null : (chk.violatedInvariantId ?? null),
    });
    currentState = stepRes.nextState;
  }

  const finalCheck =
    replayedSteps.length > 0
      ? {
          ok: replayedSteps[replayedSteps.length - 1].invariantOk,
          violatedInvariantId: replayedSteps[replayedSteps.length - 1].violatedInvariantId,
        }
      : { ok: Boolean(initCheck.ok), violatedInvariantId: initCheck.ok ? null : (initCheck.violatedInvariantId ?? null) };

  if (finalCheck.ok) {
    return {
      ok: false,
      status: REPLAY_STATUS.REPLAY_REJECTED,
      verificationStatus: ITF_IMPORT_STATUS.UNVERIFIED,
      replayVerified: false,
      establishesModelTruth: false,
      reason: 'Imported ITF trace replayed cleanly but terminal state did NOT violate any invariant.',
      replayedSteps,
    };
  }

  if (expectedInvariant && finalCheck.violatedInvariantId && finalCheck.violatedInvariantId !== expectedInvariant) {
    return {
      ok: false,
      status: REPLAY_STATUS.REPLAY_REJECTED,
      verificationStatus: ITF_IMPORT_STATUS.UNVERIFIED,
      replayVerified: false,
      establishesModelTruth: false,
      reason: `Violated invariant mismatch: expected '${expectedInvariant}', pinned model reported '${finalCheck.violatedInvariantId}'.`,
      replayedSteps,
    };
  }

  return {
    ok: true,
    status: REPLAY_STATUS.REPLAY_VERIFIED,
    verificationStatus: REPLAY_STATUS.REPLAY_VERIFIED,
    replayVerified: true,
    establishesModelTruth: true,
    violatedInvariantId: finalCheck.violatedInvariantId ?? expectedInvariant,
    stepCount: replayedSteps.length,
    replayedSteps,
  };
}
