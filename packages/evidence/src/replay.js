/**
 * Unified Independent Replay & Re-Verification Engine (Mode A + Mode B).
 *
 * Guarantees:
 * - Mode A (`verifyModeABundle`):
 *   - Verifies installed build compatibility (`buildDigest` + `wasmSha256`), returning
 *     exact `"Matching build unavailable."` when absent or mismatched.
 *   - Replays witness transitions step-by-step against trusted WASM `model_step` and
 *     `model_check_state`, computing deterministic per-step field diffs (`computeStateDiff`).
 *   - Strictly separates:
 *     - `REPLAY_VERIFIED` (valid transition sequence ending in claimed invariant violation)
 *     - `SHORTEST_PATH_CONFIRMED` vs `NON_MINIMAL_WITNESS` (separate full BFS re-run)
 *     - `PASS_RECHECKED` (separate full exhaustive exploration re-run)
 *     - `INCOMPLETE_UNVERIFIED` (`INCONCLUSIVE` / `CANCELLED` — never PASS!)
 *     - `ON_CHAIN_COMMITTED` (distinct status noting on-chain digest commitment does NOT establish model truth)
 *
 * - Mode B (`verifyModeBBundle`):
 *   - Verifies compiler & VFS compatibility (`"Matching compiler unavailable."` /
 *     `"Matching VFS unavailable."`), checks embedded `sourceText` SHA-256, and invokes an
 *     injected local Mode B compiler callback to independently recompile & re-execute.
 *   - Compares recomputed verdict, counts, witness, and canonical RFC 8785 digests —
 *     catching forged verdicts EVEN when an attacker recomputed all SHA-256 digests
 *     (`REPRODUCTION_VERDICT_MISMATCH`)!
 *
 * Privacy rule: ZERO network calls anywhere in this module.
 */

import { sha256Hex } from './jcs.js';
import {
  MODES,
  VERDICTS,
  COMPATIBILITY_MESSAGES,
  REPLAY_STATUS,
  SHORTEST_PATH_STATUS,
  ON_CHAIN_STATUS,
  ON_CHAIN_TRUTH_DISCLOSURE,
  canonicalValuesEqual,
  computeStateDiff,
} from './constants.js';
import { parseAndValidateBundle } from './validator.js';
import { createEvidenceBundle } from './bundle.js';

export {
  COMPATIBILITY_MESSAGES,
  REPLAY_STATUS,
  SHORTEST_PATH_STATUS,
  ON_CHAIN_STATUS,
  ON_CHAIN_TRUTH_DISCLOSURE,
  computeStateDiff,
};

/**
 * Local trusted build registry for Mode A curated WASM modules.
 */
export class TrustedBuildRegistry {
  constructor() {
    /** @type {Map<string, object>} */
    this.byBuildDigest = new Map();
    /** @type {Map<string, object>} */
    this.byWasmSha256 = new Map();
  }

  /**
   * Register a trusted installed build entry.
   *
   * @param {{
   *   buildDigest: string,
   *   wasmSha256: string,
   *   descriptorDigest?: string,
   *   modelId?: string,
   *   variant?: string,
   *   revision?: string,
   *   label?: string,
   *   wasmDriver?: { step: Function, checkState: Function },
   *   runFullExploration?: Function,
   *   runBfsShortestPath?: Function
   * }} entry
   */
  register(entry) {
    if (!entry || typeof entry.buildDigest !== 'string' || typeof entry.wasmSha256 !== 'string') {
      throw new TypeError('Trusted build entry requires buildDigest and wasmSha256.');
    }
    const stored = { ...entry };
    this.byBuildDigest.set(stored.buildDigest, stored);
    this.byWasmSha256.set(stored.wasmSha256, stored);
  }

  /**
   * Convenience registration from a trusted local bundle.
   *
   * @param {object} bundle
   * @param {object} [extras]
   */
  registerFromBundle(bundle, extras = {}) {
    this.register({
      buildDigest: bundle.digests.buildDigest,
      descriptorDigest: bundle.digests.descriptorDigest,
      wasmSha256: bundle.engine.wasmSha256,
      modelId: bundle.model.id,
      variant: bundle.model.variant,
      revision: bundle.model.revision,
      label: extras.label ?? `${bundle.model.id} (${bundle.model.variant}, ${bundle.model.revision})`,
      ...extras,
    });
  }

  /**
   * Look up a trusted installed build matching the bundle's `buildDigest` AND `wasmSha256`
   * (plus `descriptorDigest` and model identity when pinned on the installed entry).
   *
   * @param {object} bundle
   * @returns {{ trusted: true, entry: object } | { trusted: false, reason: string }}
   */
  lookup(bundle) {
    const buildDigest = bundle?.digests?.buildDigest;
    const wasmSha256 = bundle?.engine?.wasmSha256;
    const entry = this.byBuildDigest.get(buildDigest);
    if (!entry) {
      return {
        trusted: false,
        reason: `buildDigest '${buildDigest}' is not present in installed trusted builds.`,
      };
    }
    if (entry.wasmSha256 !== wasmSha256) {
      return {
        trusted: false,
        reason: `wasmSha256 mismatch (bundle=${wasmSha256}, installed=${entry.wasmSha256}).`,
      };
    }
    if (entry.descriptorDigest && entry.descriptorDigest !== bundle.digests.descriptorDigest) {
      return {
        trusted: false,
        reason: `descriptorDigest mismatch (bundle=${bundle.digests.descriptorDigest}, installed=${entry.descriptorDigest}).`,
      };
    }
    if (entry.modelId && entry.modelId !== bundle.model.id) {
      return {
        trusted: false,
        reason: `model.id mismatch (bundle=${bundle.model.id}, installed=${entry.modelId}).`,
      };
    }
    if (entry.variant && entry.variant !== bundle.model.variant) {
      return {
        trusted: false,
        reason: `model.variant mismatch (bundle=${bundle.model.variant}, installed=${entry.variant}).`,
      };
    }
    return { trusted: true, entry };
  }

  list() {
    return Array.from(this.byBuildDigest.values());
  }
}

/**
 * Create a standardized `{ step, checkState }` replay driver wrapping low-level
 * Blood WASM exports `model_step(stateInt, actionId)` and `model_check_state(stateInt)`.
 *
 * @param {{
 *   model_step: (stateInt: number, actionId: number) => number,
 *   model_check_state: (stateInt: number) => number | boolean,
 *   encodeState: (stateObj: object) => number,
 *   decodeState: (stateInt: number) => object,
 *   encodeAction: (actionName: string, args?: object) => number,
 *   invariantId?: string,
 *   resolveViolatedInvariant?: (stateObj: object, checkCode: number | boolean) => string | null
 * }} config
 * @returns {{ step: (state: object, action: string, args?: object) => { enabled: boolean, nextState?: object, reason?: string }, checkState: (state: object) => { ok: boolean, violatedInvariantId: string | null } }}
 */
export function createWasmStepAdapter(config) {
  const {
    model_step,
    model_check_state,
    encodeState,
    decodeState,
    encodeAction,
    invariantId = 'invariant_violation',
    resolveViolatedInvariant = null,
  } = config;

  return {
    step(state, action, args = {}) {
      const stateInt = encodeState(state);
      const actionId = encodeAction(action, args);
      if (!Number.isInteger(actionId) || actionId < 0) {
        return { enabled: false, reason: `Unknown action '${action}'.` };
      }
      const nextInt = model_step(stateInt, actionId);
      if (nextInt < 0) {
        return { enabled: false, reason: `WASM model_step rejected disabled transition '${action}'.` };
      }
      return { enabled: true, nextState: decodeState(nextInt) };
    },
    checkState(state) {
      const stateInt = encodeState(state);
      const res = model_check_state(stateInt);
      const ok = res === 1 || res === true;
      if (ok) {
        return { ok: true, violatedInvariantId: null };
      }
      const violated = resolveViolatedInvariant
        ? resolveViolatedInvariant(state, res)
        : invariantId;
      return { ok: false, violatedInvariantId: violated };
    },
  };
}

/**
 * Evaluate read-only on-chain commitment status against an evidence bundle.
 * Strictly separated from `REPLAY_VERIFIED`, `SHORTEST_PATH_CONFIRMED`, and `PASS_RECHECKED`:
 * on-chain digest commitment does NOT establish model truth!
 *
 * @param {object} bundle
 * @param {{
 *   cluster?: string,
 *   programId?: string,
 *   accountAddress?: string,
 *   slot?: number | string,
 *   bundleDigest?: string,
 *   reportDigest?: string,
 *   descriptorDigest?: string,
 *   buildDigest?: string,
 *   witnessDigest?: string | null
 * } | null} onChainRecord
 * @returns {{
 *   status: string,
 *   committed: boolean,
 *   establishesModelTruth: false,
 *   cluster: string | null,
 *   programId: string | null,
 *   accountAddress: string | null,
 *   mismatches: string[],
 *   disclosure: string
 * }}
 */
export function evaluateOnChainCommitment(bundle, onChainRecord) {
  if (!onChainRecord) {
    return {
      status: ON_CHAIN_STATUS.ON_CHAIN_NOT_FOUND,
      committed: false,
      establishesModelTruth: false,
      cluster: null,
      programId: null,
      accountAddress: null,
      mismatches: [],
      disclosure: ON_CHAIN_TRUTH_DISCLOSURE,
    };
  }

  const mismatches = [];
  const checkField = (field) => {
    if (onChainRecord[field] !== undefined && onChainRecord[field] !== bundle.digests[field]) {
      mismatches.push(
        `${field} mismatch (onChain=${String(onChainRecord[field])}, bundle=${String(bundle.digests[field])})`
      );
    }
  };
  checkField('bundleDigest');
  checkField('reportDigest');
  checkField('descriptorDigest');
  checkField('buildDigest');
  checkField('witnessDigest');

  const hasAtLeastOneDigest =
    onChainRecord.bundleDigest !== undefined ||
    onChainRecord.reportDigest !== undefined ||
    onChainRecord.descriptorDigest !== undefined;

  const committed = hasAtLeastOneDigest && mismatches.length === 0;

  return {
    status: committed ? ON_CHAIN_STATUS.ON_CHAIN_COMMITTED : ON_CHAIN_STATUS.ON_CHAIN_MISMATCH,
    committed,
    establishesModelTruth: false,
    cluster: onChainRecord.cluster ?? null,
    programId: onChainRecord.programId ?? null,
    accountAddress: onChainRecord.accountAddress ?? null,
    mismatches,
    disclosure: ON_CHAIN_TRUTH_DISCLOSURE,
  };
}

/**
 * Internal helper: normalize raw JSON string or already-parsed bundle object.
 */
async function resolveInputBundle(input, options = {}) {
  if (typeof input === 'string') {
    return parseAndValidateBundle(input, options);
  }
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return {
      ok: false,
      status: REPLAY_STATUS.SCHEMA_REJECTED,
      code: 'INVALID_ROOT',
      message: 'Evidence bundle input must be a JSON string or plain object.',
      errors: [{ code: 'INVALID_ROOT', path: '$', message: 'Evidence bundle input must be a JSON string or plain object.' }],
      bundle: null,
      recomputedDigests: null,
      legacyAdapted: false,
      originalSchema: null,
      originalDigests: null,
    };
  }
  return parseAndValidateBundle(JSON.stringify(input), options);
}

function lookupTrustedBuild(trustedBuilds, bundle) {
  if (!trustedBuilds) {
    return { trusted: false, reason: 'No trusted build registry provided.' };
  }
  if (trustedBuilds instanceof TrustedBuildRegistry) {
    return trustedBuilds.lookup(bundle);
  }
  if (typeof trustedBuilds === 'function') {
    const entry = trustedBuilds(bundle);
    if (!entry) return { trusted: false, reason: 'Custom trusted build lookup returned null.' };
    if (entry.buildDigest && entry.buildDigest !== bundle.digests.buildDigest) {
      return { trusted: false, reason: 'buildDigest mismatch.' };
    }
    if (entry.wasmSha256 && entry.wasmSha256 !== bundle.engine.wasmSha256) {
      return { trusted: false, reason: 'wasmSha256 mismatch.' };
    }
    return { trusted: true, entry };
  }
  if (Array.isArray(trustedBuilds)) {
    const reg = new TrustedBuildRegistry();
    for (const item of trustedBuilds) reg.register(item);
    return reg.lookup(bundle);
  }
  return { trusted: false, reason: 'Unsupported trustedBuilds provider.' };
}

/**
 * Mode A Independent Replay & Re-Verification (`curated-wasm`).
 *
 * @param {string | object} input Raw JSON text or evidence bundle object
 * @param {{
 *   trustedBuilds: TrustedBuildRegistry | Array<object> | ((bundle: object) => object | null),
 *   wasmDriver?: { step: Function, checkState: Function },
 *   confirmShortestPath?: boolean,
 *   runBfsShortestPath?: (bundle: object, buildEntry: object) => Promise<object> | object,
 *   recheckPass?: boolean,
 *   runFullExploration?: (bundle: object, buildEntry: object) => Promise<object> | object,
 *   onChainRecord?: object | null,
 *   maxBytes?: number,
 *   allowLegacyAdapters?: boolean,
 *   domainValidator?: Function
 * }} options
 */
export async function verifyModeABundle(input, options = {}) {
  const parsedRes = await resolveInputBundle(input, options);
  const baseResult = {
    ok: false,
    mode: MODES.CURATED_WASM,
    status: parsedRes.status,
    code: parsedRes.code,
    message: parsedRes.message,
    errors: [...parsedRes.errors],
    bundle: parsedRes.bundle,
    recomputedDigests: parsedRes.recomputedDigests,
    legacyAdapted: parsedRes.legacyAdapted,
    originalSchema: parsedRes.originalSchema,
    schemaNegotiation: parsedRes.schemaNegotiation ?? null,
    buildCompatibility: {
      checked: false,
      compatible: false,
      message: '',
      matchedBuild: null,
    },
    replay: {
      status: 'NOT_RUN',
      steps: [],
    },
    shortestPath: {
      status: SHORTEST_PATH_STATUS.NOT_CHECKED,
      witnessStepCount: null,
      bfsShortestStepCount: null,
      canonicalWitnessMatch: null,
    },
    passRecheck: {
      status: 'NOT_APPLICABLE',
      recheckedCounts: null,
    },
    onChain: null,
  };

  if (!parsedRes.ok || !parsedRes.bundle) {
    return baseResult;
  }

  const bundle = parsedRes.bundle;
  if (options.onChainRecord !== undefined) {
    baseResult.onChain = evaluateOnChainCommitment(bundle, options.onChainRecord);
  }

  if (bundle.mode !== MODES.CURATED_WASM) {
    baseResult.status = REPLAY_STATUS.MODE_MISMATCH;
    baseResult.code = 'MODE_MISMATCH';
    baseResult.message = `verifyModeABundle requires mode '${MODES.CURATED_WASM}', got '${bundle.mode}'.`;
    baseResult.errors.push({ code: 'MODE_MISMATCH', path: '$.mode', message: baseResult.message });
    return baseResult;
  }

  // 1. Check installed build compatibility
  baseResult.buildCompatibility.checked = true;
  const trustLookup = lookupTrustedBuild(options.trustedBuilds, bundle);
  if (!trustLookup.trusted) {
    baseResult.status = REPLAY_STATUS.UNKNOWN_BUILD;
    baseResult.code = 'UNKNOWN_BUILD';
    baseResult.message = COMPATIBILITY_MESSAGES.MATCHING_BUILD_UNAVAILABLE;
    baseResult.buildCompatibility.compatible = false;
    baseResult.buildCompatibility.message = COMPATIBILITY_MESSAGES.MATCHING_BUILD_UNAVAILABLE;
    baseResult.errors.push({
      code: 'UNKNOWN_BUILD',
      path: '$.digests.buildDigest',
      message: `${COMPATIBILITY_MESSAGES.MATCHING_BUILD_UNAVAILABLE} (${trustLookup.reason})`,
    });
    return baseResult;
  }

  const matchedBuild = trustLookup.entry;
  baseResult.buildCompatibility.compatible = true;
  baseResult.buildCompatibility.message = `Matched installed trusted build (${matchedBuild.label ?? matchedBuild.buildDigest}).`;
  baseResult.buildCompatibility.matchedBuild = {
    buildDigest: matchedBuild.buildDigest,
    wasmSha256: matchedBuild.wasmSha256,
    label: matchedBuild.label ?? null,
  };

  const verdict = bundle.report.verdict;

  // 2. Non-PASS / non-FAIL verdicts
  if (verdict === VERDICTS.INCONCLUSIVE || verdict === VERDICTS.CANCELLED) {
    baseResult.ok = true;
    baseResult.status = REPLAY_STATUS.INCOMPLETE_UNVERIFIED;
    baseResult.code = REPLAY_STATUS.INCOMPLETE_UNVERIFIED;
    baseResult.replay.status = REPLAY_STATUS.INCOMPLETE_UNVERIFIED;
    baseResult.message = `Bundle has incomplete verdict '${verdict}' (${bundle.report.terminationReason}); exploration did not finish and safety is NOT verified.`;
    return baseResult;
  }

  if (verdict === VERDICTS.ERROR || verdict === VERDICTS.COMPILE_ERROR) {
    baseResult.ok = false;
    baseResult.status = verdict;
    baseResult.code = verdict;
    baseResult.replay.status = 'NOT_APPLICABLE';
    baseResult.message = `Bundle records ${verdict} (${bundle.report.terminationReason}); cannot be verified as PASS or replayed as FAIL.`;
    return baseResult;
  }

  // 3. PASS requires separate full exhaustive exploration re-run
  if (verdict === VERDICTS.PASS) {
    baseResult.replay.status = 'NO_WITNESS_PASS';
    const recheckPass = options.recheckPass !== false;
    const runFull = options.runFullExploration ?? matchedBuild.runFullExploration ?? null;

    if (!recheckPass || typeof runFull !== 'function') {
      baseResult.ok = true;
      baseResult.status = REPLAY_STATUS.PASS_UNRECHECKED;
      baseResult.code = REPLAY_STATUS.PASS_UNRECHECKED;
      baseResult.passRecheck.status = 'NOT_CHECKED';
      baseResult.message = 'PASS bundle digests and build verified, but full exhaustive exploration re-run was not executed.';
      return baseResult;
    }

    const fresh = await runFull(bundle, matchedBuild);
    const freshDepth = fresh.maxStateDepth ?? fresh.maxDepth;
    const matches =
      fresh.verdict === VERDICTS.PASS &&
      fresh.terminationReason === 'EXHAUSTED' &&
      fresh.discoveredStates === bundle.report.discoveredStates &&
      fresh.examinedEdges === bundle.report.examinedEdges &&
      freshDepth === bundle.report.maxStateDepth;

    baseResult.passRecheck.recheckedCounts = {
      verdict: fresh.verdict,
      terminationReason: fresh.terminationReason,
      discoveredStates: fresh.discoveredStates,
      examinedEdges: fresh.examinedEdges,
      maxStateDepth: freshDepth,
    };

    if (!matches) {
      baseResult.ok = false;
      baseResult.status = REPLAY_STATUS.REPLAY_REJECTED;
      baseResult.code = 'PASS_RECHECK_MISMATCH';
      baseResult.passRecheck.status = 'PASS_RECHECK_MISMATCH';
      baseResult.message = `Rejected: full exhaustive re-run disagreed with claimed PASS report (recomputed verdict=${fresh.verdict}, states=${fresh.discoveredStates}, edges=${fresh.examinedEdges}, depth=${freshDepth}).`;
      baseResult.errors.push({ code: 'PASS_RECHECK_MISMATCH', path: '$.report', message: baseResult.message });
      return baseResult;
    }

    baseResult.ok = true;
    baseResult.status = REPLAY_STATUS.PASS_RECHECKED;
    baseResult.code = REPLAY_STATUS.PASS_RECHECKED;
    baseResult.passRecheck.status = REPLAY_STATUS.PASS_RECHECKED;
    baseResult.message = `PASS independently rechecked via full exhaustive exploration (${fresh.discoveredStates} states, ${fresh.examinedEdges} edges, depth ${freshDepth}).`;
    return baseResult;
  }

  // 4. FAIL witness step-by-step replay against trusted WASM model_step / model_check_state
  const driver = options.wasmDriver ?? matchedBuild.wasmDriver ?? null;
  if (!driver || typeof driver.step !== 'function' || typeof driver.checkState !== 'function') {
    baseResult.ok = false;
    baseResult.status = REPLAY_STATUS.REPLAY_REJECTED;
    baseResult.code = 'MISSING_WASM_DRIVER';
    baseResult.message = 'Trusted WASM step/check driver (model_step / model_check_state) is required to replay FAIL witness.';
    baseResult.errors.push({ code: 'MISSING_WASM_DRIVER', path: '$', message: baseResult.message });
    return baseResult;
  }

  const witness = bundle.witness;
  if (bundle.model.initialState !== null && !canonicalValuesEqual(witness.initialState, bundle.model.initialState)) {
    baseResult.status = REPLAY_STATUS.REPLAY_REJECTED;
    baseResult.code = 'INITIAL_STATE_MISMATCH';
    baseResult.replay.status = REPLAY_STATUS.REPLAY_REJECTED;
    baseResult.message = 'Rejected: witness.initialState does not match model.initialState.';
    baseResult.errors.push({ code: 'INITIAL_STATE_MISMATCH', path: '$.witness.initialState', message: baseResult.message });
    return baseResult;
  }

  let currentState = witness.initialState;
  const initCheck = await driver.checkState(currentState);
  const replayedSteps = [
    {
      stepIndex: 0,
      action: null,
      state: currentState,
      changedFields: [],
      invariantOk: Boolean(initCheck.ok),
      violatedInvariantId: initCheck.ok ? null : (initCheck.violatedInvariantId ?? witness.violatedInvariantId),
    },
  ];

  if (!initCheck.ok && witness.steps.length > 0) {
    baseResult.status = REPLAY_STATUS.REPLAY_REJECTED;
    baseResult.code = 'PREMATURE_VIOLATION';
    baseResult.replay.status = REPLAY_STATUS.REPLAY_REJECTED;
    baseResult.message = 'Rejected: initial state already violates invariant, so witness cannot contain additional steps.';
    baseResult.errors.push({ code: 'PREMATURE_VIOLATION', path: '$.witness.initialState', message: baseResult.message });
    return baseResult;
  }

  for (let i = 0; i < witness.steps.length; i++) {
    const step = witness.steps[i];
    const stepRes = await driver.step(currentState, step.action, step.args ?? {});
    if (!stepRes || !stepRes.enabled) {
      baseResult.status = REPLAY_STATUS.REPLAY_REJECTED;
      baseResult.code = 'DISABLED_ACTION';
      baseResult.replay.status = REPLAY_STATUS.REPLAY_REJECTED;
      baseResult.message = `Rejected at step ${step.index}: action '${step.action}' is disabled (${stepRes?.reason ?? 'not enabled'}).`;
      baseResult.errors.push({ code: 'DISABLED_ACTION', path: `$.witness.steps[${i}].action`, message: baseResult.message });
      return baseResult;
    }

    if (!canonicalValuesEqual(stepRes.nextState, step.resultingState)) {
      baseResult.status = REPLAY_STATUS.REPLAY_REJECTED;
      baseResult.code = 'ALTERED_STATE';
      baseResult.replay.status = REPLAY_STATUS.REPLAY_REJECTED;
      baseResult.message = `Rejected altered state at step ${step.index}: trusted WASM transition '${step.action}' produced ${JSON.stringify(stepRes.nextState)}, but witness claimed ${JSON.stringify(step.resultingState)}.`;
      baseResult.errors.push({ code: 'ALTERED_STATE', path: `$.witness.steps[${i}].resultingState`, message: baseResult.message });
      return baseResult;
    }

    const changedFields = computeStateDiff(currentState, stepRes.nextState);
    const invCheck = await driver.checkState(stepRes.nextState);
    const isFinalStep = i === witness.steps.length - 1;

    replayedSteps.push({
      stepIndex: step.index,
      action: step.action,
      state: stepRes.nextState,
      changedFields,
      invariantOk: Boolean(invCheck.ok),
      violatedInvariantId: invCheck.ok ? null : (invCheck.violatedInvariantId ?? null),
    });

    if (!isFinalStep && !invCheck.ok) {
      baseResult.status = REPLAY_STATUS.REPLAY_REJECTED;
      baseResult.code = 'PREMATURE_VIOLATION';
      baseResult.replay.status = REPLAY_STATUS.REPLAY_REJECTED;
      baseResult.message = `Rejected: intermediate step ${step.index} already violates invariant before final step ${witness.stepCount}.`;
      baseResult.errors.push({ code: 'PREMATURE_VIOLATION', path: `$.witness.steps[${i}]`, message: baseResult.message });
      return baseResult;
    }

    currentState = stepRes.nextState;
  }

  const finalCheck = await driver.checkState(currentState);
  if (finalCheck.ok) {
    baseResult.status = REPLAY_STATUS.REPLAY_REJECTED;
    baseResult.code = 'NO_FINAL_VIOLATION';
    baseResult.replay.status = REPLAY_STATUS.REPLAY_REJECTED;
    baseResult.message = `Rejected: final state does NOT violate '${witness.violatedInvariantId}'.`;
    baseResult.errors.push({ code: 'NO_FINAL_VIOLATION', path: '$.witness', message: baseResult.message });
    return baseResult;
  }

  if (finalCheck.violatedInvariantId && finalCheck.violatedInvariantId !== witness.violatedInvariantId) {
    baseResult.status = REPLAY_STATUS.REPLAY_REJECTED;
    baseResult.code = 'VIOLATED_INVARIANT_MISMATCH';
    baseResult.replay.status = REPLAY_STATUS.REPLAY_REJECTED;
    baseResult.message = `Rejected: claimed violatedInvariantId '${witness.violatedInvariantId}' does not match observed '${finalCheck.violatedInvariantId}'.`;
    baseResult.errors.push({ code: 'VIOLATED_INVARIANT_MISMATCH', path: '$.witness.violatedInvariantId', message: baseResult.message });
    return baseResult;
  }

  baseResult.ok = true;
  baseResult.status = REPLAY_STATUS.REPLAY_VERIFIED;
  baseResult.code = REPLAY_STATUS.REPLAY_VERIFIED;
  baseResult.replay.status = REPLAY_STATUS.REPLAY_VERIFIED;
  baseResult.replay.steps = replayedSteps;
  baseResult.message = `Witness transitions and final invariant violation '${witness.violatedInvariantId}' verified across ${witness.stepCount} step(s).`;

  // 5. Optional strictly separated BFS shortest-path confirmation
  const runBfs = options.runBfsShortestPath ?? matchedBuild.runBfsShortestPath ?? options.runFullExploration ?? matchedBuild.runFullExploration ?? null;
  if (options.confirmShortestPath && typeof runBfs === 'function') {
    const bfs = await runBfs(bundle, matchedBuild);
    baseResult.shortestPath.witnessStepCount = witness.stepCount;
    baseResult.shortestPath.bfsShortestStepCount = bfs?.witness ? bfs.witness.stepCount : null;

    if (!bfs || bfs.verdict !== VERDICTS.FAIL || !bfs.witness) {
      baseResult.shortestPath.status = SHORTEST_PATH_STATUS.BFS_DISAGREEMENT;
      baseResult.shortestPath.canonicalWitnessMatch = false;
    } else if (witness.stepCount === bfs.witness.stepCount) {
      const bfsActions = bfs.witness.actions ?? bfs.witness.steps?.map((s) => s.action) ?? [];
      const sameSeq =
        witness.actions.length === bfsActions.length &&
        witness.actions.every((a, idx) => a === bfsActions[idx]);
      baseResult.shortestPath.status = SHORTEST_PATH_STATUS.SHORTEST_PATH_CONFIRMED;
      baseResult.shortestPath.canonicalWitnessMatch = sameSeq;
    } else if (witness.stepCount > bfs.witness.stepCount) {
      // Witness replay stays REPLAY_VERIFIED, while shortestPath is strictly labeled NON_MINIMAL_WITNESS!
      baseResult.shortestPath.status = SHORTEST_PATH_STATUS.NON_MINIMAL_WITNESS;
      baseResult.shortestPath.canonicalWitnessMatch = false;
    } else {
      baseResult.shortestPath.status = SHORTEST_PATH_STATUS.BFS_DISAGREEMENT;
      baseResult.shortestPath.canonicalWitnessMatch = false;
    }
  }

  return baseResult;
}

/**
 * Mode B Independent Local Recompilation & Re-Verification (`authored-bir`).
 *
 * Verifies compiler WASM & VFS compatibility, checks embedded `model.sourceText` SHA-256,
 * and invokes the injected local Mode B compiler callback to independently recompile and
 * re-execute the Blood source — catching forged verdicts even if all SHA-256 digests
 * were recomputed by an attacker!
 *
 * @param {string | object} input Raw JSON text or evidence bundle object
 * @param {{
 *   installedRuntime: { wasmSha256: string, vfsSha256?: string | null, compilerVersion?: string },
 *   recompileAndVerify: (ctx: { sourceText: string, model: object, engine: object, limits: object, bundle: object }) => Promise<{
 *     report: object,
 *     witness: object | null,
 *     model?: object,
 *     engine?: object
 *   }>,
 *   onChainRecord?: object | null,
 *   maxBytes?: number,
 *   allowLegacyAdapters?: boolean,
 *   domainValidator?: Function
 * }} options
 */
export async function verifyModeBBundle(input, options = {}) {
  const parsedRes = await resolveInputBundle(input, options);
  const baseResult = {
    ok: false,
    mode: MODES.AUTHORED_BIR,
    status: parsedRes.status,
    code: parsedRes.code,
    message: parsedRes.message,
    errors: [...parsedRes.errors],
    bundle: parsedRes.bundle,
    recomputedDigests: parsedRes.recomputedDigests,
    reproducedDigests: null,
    reproductionStatus: 'NOT_RUN',
    legacyAdapted: parsedRes.legacyAdapted,
    originalSchema: parsedRes.originalSchema,
    schemaNegotiation: parsedRes.schemaNegotiation ?? null,
    runtimeCompatibility: {
      checked: false,
      compilerCompatible: false,
      vfsCompatible: false,
      message: '',
    },
    replay: {
      status: 'NOT_RUN',
      steps: [],
    },
    onChain: null,
  };

  if (!parsedRes.ok || !parsedRes.bundle) {
    return baseResult;
  }

  const bundle = parsedRes.bundle;
  if (options.onChainRecord !== undefined) {
    baseResult.onChain = evaluateOnChainCommitment(bundle, options.onChainRecord);
  }

  if (bundle.mode !== MODES.AUTHORED_BIR) {
    baseResult.status = REPLAY_STATUS.MODE_MISMATCH;
    baseResult.code = 'MODE_MISMATCH';
    baseResult.message = `verifyModeBBundle requires mode '${MODES.AUTHORED_BIR}', got '${bundle.mode}'.`;
    baseResult.errors.push({ code: 'MODE_MISMATCH', path: '$.mode', message: baseResult.message });
    return baseResult;
  }

  // 1. Verify embedded sourceText is present and matches sourceSha256
  if (typeof bundle.model.sourceText !== 'string' || bundle.model.sourceText.length === 0) {
    baseResult.status = REPLAY_STATUS.SCHEMA_REJECTED;
    baseResult.code = 'MISSING_SOURCE';
    baseResult.message = 'Mode B evidence bundle must embed non-empty model.sourceText for independent reproduction.';
    baseResult.errors.push({ code: 'MISSING_SOURCE', path: '$.model.sourceText', message: baseResult.message });
    return baseResult;
  }
  const actualSourceSha = await sha256Hex(bundle.model.sourceText);
  if (actualSourceSha !== bundle.model.sourceSha256) {
    baseResult.status = REPLAY_STATUS.DIGEST_REJECTED;
    baseResult.code = 'TAMPERED_SOURCE_DIGEST';
    baseResult.message = `Source SHA-256 mismatch (computed=${actualSourceSha}, declared=${bundle.model.sourceSha256}).`;
    baseResult.errors.push({ code: 'TAMPERED_SOURCE_DIGEST', path: '$.model.sourceSha256', message: baseResult.message });
    return baseResult;
  }

  // 2. Verify compiler WASM & VFS compatibility
  const runtime = options.installedRuntime;
  baseResult.runtimeCompatibility.checked = true;
  if (!runtime || bundle.engine.wasmSha256 !== runtime.wasmSha256) {
    baseResult.status = REPLAY_STATUS.UNKNOWN_COMPILER;
    baseResult.code = 'MATCHING_COMPILER_UNAVAILABLE';
    baseResult.message = COMPATIBILITY_MESSAGES.MATCHING_COMPILER_UNAVAILABLE;
    baseResult.runtimeCompatibility.compilerCompatible = false;
    baseResult.runtimeCompatibility.message = COMPATIBILITY_MESSAGES.MATCHING_COMPILER_UNAVAILABLE;
    baseResult.errors.push({
      code: 'MATCHING_COMPILER_UNAVAILABLE',
      path: '$.engine.wasmSha256',
      message: COMPATIBILITY_MESSAGES.MATCHING_COMPILER_UNAVAILABLE,
    });
    return baseResult;
  }
  baseResult.runtimeCompatibility.compilerCompatible = true;

  if (bundle.engine.vfsSha256 !== null && bundle.engine.vfsSha256 !== undefined) {
    if (!runtime.vfsSha256 || bundle.engine.vfsSha256 !== runtime.vfsSha256) {
      baseResult.status = REPLAY_STATUS.UNKNOWN_VFS;
      baseResult.code = 'MATCHING_VFS_UNAVAILABLE';
      baseResult.message = COMPATIBILITY_MESSAGES.MATCHING_VFS_UNAVAILABLE;
      baseResult.runtimeCompatibility.vfsCompatible = false;
      baseResult.runtimeCompatibility.message = COMPATIBILITY_MESSAGES.MATCHING_VFS_UNAVAILABLE;
      baseResult.errors.push({
        code: 'MATCHING_VFS_UNAVAILABLE',
        path: '$.engine.vfsSha256',
        message: COMPATIBILITY_MESSAGES.MATCHING_VFS_UNAVAILABLE,
      });
      return baseResult;
    }
  }
  baseResult.runtimeCompatibility.vfsCompatible = true;
  baseResult.runtimeCompatibility.message = 'Installed Mode B compiler WASM and VFS pack match evidence bundle.';

  // 3. Invoke injected local Mode B compiler callback to independently recompile & re-execute
  if (typeof options.recompileAndVerify !== 'function') {
    baseResult.status = REPLAY_STATUS.REPLAY_REJECTED;
    baseResult.code = 'MISSING_RECOMPILE_CALLBACK';
    baseResult.message = 'Mode B verification requires an injected local recompileAndVerify callback.';
    baseResult.errors.push({ code: 'MISSING_RECOMPILE_CALLBACK', path: '$', message: baseResult.message });
    return baseResult;
  }

  const fresh = await options.recompileAndVerify({
    sourceText: bundle.model.sourceText,
    model: bundle.model,
    engine: bundle.engine,
    limits: bundle.limits,
    bundle,
  });

  if (!fresh || !fresh.report) {
    baseResult.status = REPLAY_STATUS.REPLAY_REJECTED;
    baseResult.code = 'INVALID_RECOMPILE_RESULT';
    baseResult.message = 'Local recompileAndVerify callback did not return a report.';
    baseResult.errors.push({ code: 'INVALID_RECOMPILE_RESULT', path: '$', message: baseResult.message });
    return baseResult;
  }

  // 4. Compare verdict first (catches forged verdicts even with recomputed digests!)
  if (fresh.report.verdict !== bundle.report.verdict) {
    baseResult.status = REPLAY_STATUS.REPRODUCTION_VERDICT_MISMATCH;
    baseResult.code = 'REPRODUCTION_VERDICT_MISMATCH';
    baseResult.reproductionStatus = 'REPRODUCTION_VERDICT_MISMATCH';
    baseResult.message = `Forged or mismatched verdict detected: independent local recompilation produced '${fresh.report.verdict}', but imported bundle claimed '${bundle.report.verdict}'.`;
    baseResult.errors.push({ code: 'REPRODUCTION_VERDICT_MISMATCH', path: '$.report.verdict', message: baseResult.message });
    return baseResult;
  }

  // 5. Compare exploration counts & termination reason
  const countsMatch =
    fresh.report.terminationReason === bundle.report.terminationReason &&
    fresh.report.discoveredStates === bundle.report.discoveredStates &&
    fresh.report.examinedEdges === bundle.report.examinedEdges &&
    fresh.report.maxStateDepth === bundle.report.maxStateDepth;

  if (!countsMatch) {
    baseResult.status = REPLAY_STATUS.REPRODUCTION_COUNTS_MISMATCH;
    baseResult.code = 'REPRODUCTION_COUNTS_MISMATCH';
    baseResult.reproductionStatus = 'REPRODUCTION_COUNTS_MISMATCH';
    baseResult.message = `Exploration counts mismatch upon independent recompilation: imported=(${bundle.report.terminationReason}, ${bundle.report.discoveredStates}, ${bundle.report.examinedEdges}, ${bundle.report.maxStateDepth}) vs reproduced=(${fresh.report.terminationReason}, ${fresh.report.discoveredStates}, ${fresh.report.examinedEdges}, ${fresh.report.maxStateDepth}).`;
    baseResult.errors.push({ code: 'REPRODUCTION_COUNTS_MISMATCH', path: '$.report', message: baseResult.message });
    return baseResult;
  }

  // 6. Reassemble canonical bundle via createEvidenceBundle and compare witness, report, and bundle digests
  const freshWitness = fresh.witness ?? null;
  let rebuilt;
  try {
    rebuilt = await createEvidenceBundle({
      mode: MODES.AUTHORED_BIR,
      model: fresh.model ?? bundle.model,
      engine: fresh.engine ?? bundle.engine,
      limits: bundle.limits,
      report: fresh.report,
      witness: freshWitness,
    });
  } catch (err) {
    baseResult.status = REPLAY_STATUS.REPRODUCTION_DIGEST_MISMATCH;
    baseResult.code = 'REPRODUCTION_INVALID_OUTPUT';
    baseResult.reproductionStatus = 'REPRODUCTION_INVALID_OUTPUT';
    baseResult.message = `Reproduced output failed canonical bundle assembly: ${err.message}`;
    baseResult.errors.push({ code: 'REPRODUCTION_INVALID_OUTPUT', path: '$', message: baseResult.message });
    return baseResult;
  }
  baseResult.reproducedDigests = rebuilt.digests;

  if (rebuilt.digests.witnessDigest !== bundle.digests.witnessDigest) {
    baseResult.status = REPLAY_STATUS.REPRODUCTION_WITNESS_MISMATCH;
    baseResult.code = 'REPRODUCTION_WITNESS_MISMATCH';
    baseResult.reproductionStatus = 'REPRODUCTION_WITNESS_MISMATCH';
    baseResult.message = `Witness digest mismatch upon independent recompilation (imported=${bundle.digests.witnessDigest}, reproduced=${rebuilt.digests.witnessDigest}).`;
    baseResult.errors.push({ code: 'REPRODUCTION_WITNESS_MISMATCH', path: '$.witness', message: baseResult.message });
    return baseResult;
  }

  if (
    rebuilt.digests.reportDigest !== bundle.digests.reportDigest ||
    rebuilt.digests.bundleDigest !== bundle.digests.bundleDigest
  ) {
    baseResult.status = REPLAY_STATUS.REPRODUCTION_DIGEST_MISMATCH;
    baseResult.code = 'REPRODUCTION_DIGEST_MISMATCH';
    baseResult.reproductionStatus = 'REPRODUCTION_DIGEST_MISMATCH';
    baseResult.message = 'Canonical reportDigest or bundleDigest mismatch upon independent recompilation.';
    baseResult.errors.push({ code: 'REPRODUCTION_DIGEST_MISMATCH', path: '$.digests', message: baseResult.message });
    return baseResult;
  }

  baseResult.reproductionStatus = 'INDEPENDENTLY_REPRODUCED';

  if (bundle.report.verdict === VERDICTS.FAIL && bundle.witness) {
    const steps = [
      {
        stepIndex: 0,
        action: null,
        state: bundle.witness.initialState,
        changedFields: [],
        invariantOk: true,
        violatedInvariantId: null,
      },
    ];
    let prev = bundle.witness.initialState;
    for (let i = 0; i < bundle.witness.steps.length; i++) {
      const s = bundle.witness.steps[i];
      steps.push({
        stepIndex: s.index,
        action: s.action,
        state: s.resultingState,
        changedFields: computeStateDiff(prev, s.resultingState),
        invariantOk: i < bundle.witness.steps.length - 1,
        violatedInvariantId: i === bundle.witness.steps.length - 1 ? bundle.witness.violatedInvariantId : null,
      });
      prev = s.resultingState;
    }
    baseResult.ok = true;
    baseResult.status = REPLAY_STATUS.REPLAY_VERIFIED;
    baseResult.code = REPLAY_STATUS.REPLAY_VERIFIED;
    baseResult.replay.status = REPLAY_STATUS.REPLAY_VERIFIED;
    baseResult.replay.steps = steps;
    baseResult.message = `Independently recompiled and reproduced FAIL counterexample (${bundle.witness.stepCount} steps) with bit-for-bit RFC 8785 digest parity.`;
    return baseResult;
  }

  if (bundle.report.verdict === VERDICTS.PASS) {
    baseResult.ok = true;
    baseResult.status = REPLAY_STATUS.PASS_RECHECKED;
    baseResult.code = REPLAY_STATUS.PASS_RECHECKED;
    baseResult.replay.status = 'NO_WITNESS_PASS';
    baseResult.message = `Independently recompiled and reproduced PASS (${bundle.report.discoveredStates} states, ${bundle.report.examinedEdges} edges) with bit-for-bit RFC 8785 digest parity.`;
    return baseResult;
  }

  if (bundle.report.verdict === VERDICTS.INCONCLUSIVE || bundle.report.verdict === VERDICTS.CANCELLED) {
    baseResult.ok = true;
    baseResult.status = REPLAY_STATUS.INCOMPLETE_UNVERIFIED;
    baseResult.code = REPLAY_STATUS.INCOMPLETE_UNVERIFIED;
    baseResult.replay.status = REPLAY_STATUS.INCOMPLETE_UNVERIFIED;
    baseResult.message = `Independently reproduced incomplete verdict '${bundle.report.verdict}' (${bundle.report.terminationReason}); safety is NOT verified.`;
    return baseResult;
  }

  baseResult.ok = false;
  baseResult.status = bundle.report.verdict;
  baseResult.code = bundle.report.verdict;
  baseResult.replay.status = 'NOT_APPLICABLE';
  baseResult.message = `Independently reproduced ${bundle.report.verdict} (${bundle.report.terminationReason}).`;
  return baseResult;
}
