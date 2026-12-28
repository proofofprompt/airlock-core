/**
 * Deterministic `al9.evidence-bundle.v1` bundle assembler.
 *
 * Computes all five RFC 8785 JCS SHA-256 digests (`descriptorDigest`, `buildDigest`,
 * `witnessDigest`, `reportDigest`, `bundleDigest`) strictly without self-digests and
 * strictly excluding volatile `nonDeterministicObservation`.
 */

import { canonicalizeJcs, sha256Hex } from './jcs.js';
import {
  EVIDENCE_BUNDLE_SCHEMA,
  MODES,
  VERDICTS,
  cloneJsonValue,
  computeBundleDigests,
  computeStateDiff,
  extractDeterministicCore,
} from './constants.js';
import { validateBundleStructure } from './validator.js';

export {
  EVIDENCE_BUNDLE_SCHEMA,
  MODES,
  VERDICTS,
  computeBundleDigests,
  extractDeterministicCore,
};

/**
 * Normalize a witness object so `stepCount`, `actions`, `states`, and `steps` are
 * strictly synchronized and carry deterministic per-step diffs.
 *
 * @param {object} rawWitness
 * @returns {object}
 */
function normalizeWitness(rawWitness) {
  const initialState = cloneJsonValue(rawWitness.initialState);
  const rawSteps = Array.isArray(rawWitness.steps) ? rawWitness.steps : [];
  const actions = Array.isArray(rawWitness.actions)
    ? [...rawWitness.actions]
    : rawSteps.map((s) => s.action);

  const states = Array.isArray(rawWitness.states) && rawWitness.states.length > 0
    ? rawWitness.states.map((s) => cloneJsonValue(s))
    : [initialState, ...rawSteps.map((s) => cloneJsonValue(s.resultingState))];

  const steps = rawSteps.map((s, idx) => {
    const prev = s.fromState ? cloneJsonValue(s.fromState) : states[idx];
    const next = cloneJsonValue(s.resultingState);
    const stepObj = {
      index: s.index ?? idx + 1,
      action: s.action,
      resultingState: next,
    };
    if (s.args !== undefined) stepObj.args = cloneJsonValue(s.args);
    if (prev !== undefined) stepObj.fromState = prev;
    stepObj.changedFields = Array.isArray(s.changedFields)
      ? cloneJsonValue(s.changedFields)
      : computeStateDiff(prev, next);
    if (typeof s.invariantOk === 'boolean') stepObj.invariantOk = s.invariantOk;
    if (s.violatedInvariantId !== undefined) stepObj.violatedInvariantId = s.violatedInvariantId;
    return stepObj;
  });

  const normalized = {
    violatedInvariantId: rawWitness.violatedInvariantId,
    stepCount: rawWitness.stepCount ?? steps.length,
    initialState,
    actions,
    states,
    steps,
  };
  if (typeof rawWitness.provenance === 'string') {
    normalized.provenance = rawWitness.provenance;
  }
  return normalized;
}

/**
 * Assemble a canonical `al9.evidence-bundle.v1` evidence bundle with verified
 * RFC 8785 JCS SHA-256 digests.
 *
 * @param {{
 *   mode: 'curated-wasm' | 'authored-bir',
 *   model: object,
 *   engine: object,
 *   limits: object,
 *   report: object,
 *   witness?: object | null,
 *   nonDeterministicObservation?: object | null
 * }} input
 * @returns {Promise<{
 *   bundle: object,
 *   digests: { descriptorDigest: string, buildDigest: string, witnessDigest: string | null, reportDigest: string, bundleDigest: string },
 *   canonicalJson: string,
 *   deterministicJson: string,
 *   prettyJson: string
 * }>}
 */
export async function createEvidenceBundle({
  mode,
  model,
  engine,
  limits,
  report,
  witness = null,
  nonDeterministicObservation = undefined,
}) {
  if (!report || typeof report !== 'object') {
    throw new TypeError('createEvidenceBundle requires a report object.');
  }
  if (report.verdict === VERDICTS.PASS && witness !== null) {
    throw new Error('Cannot attach a witness to a PASS verdict (FABRICATED_PASS_WITNESS).');
  }
  if (report.verdict !== VERDICTS.FAIL && witness !== null) {
    throw new Error(`Cannot attach a witness to non-FAIL verdict '${report.verdict}'.`);
  }
  if (report.verdict === VERDICTS.FAIL && witness === null) {
    throw new Error('FAIL verdict requires a non-null witness object.');
  }

  const cleanModel = cloneJsonValue(model);
  if (typeof cleanModel.sourceText === 'string' && !cleanModel.sourceSha256) {
    cleanModel.sourceSha256 = await sha256Hex(cleanModel.sourceText);
  }
  if (cleanModel.sourceText === undefined) {
    cleanModel.sourceText = null;
  }
  if (!Array.isArray(cleanModel.assumptions)) {
    cleanModel.assumptions = [];
  }

  const cleanEngine = cloneJsonValue(engine);
  if (cleanEngine.verifyVersion === undefined) {
    cleanEngine.verifyVersion = null;
  }
  if (cleanEngine.vfsSha256 === undefined) {
    cleanEngine.vfsSha256 = null;
  }

  const cleanLimits = cloneJsonValue(limits);
  if (cleanLimits.maxSteps === undefined) cleanLimits.maxSteps = null;
  if (cleanLimits.maxAllocs === undefined) cleanLimits.maxAllocs = null;

  const cleanWitness = witness === null ? null : normalizeWitness(witness);

  const cleanReport = cloneJsonValue(report);
  if (cleanReport.rawVerifyDepth === undefined) cleanReport.rawVerifyDepth = null;
  cleanReport.witnessDigest = null;

  const core = {
    schema: EVIDENCE_BUNDLE_SCHEMA,
    mode,
    model: cleanModel,
    engine: cleanEngine,
    limits: cleanLimits,
    report: cleanReport,
    witness: cleanWitness,
  };

  const digests = await computeBundleDigests(core);
  core.report.witnessDigest = digests.witnessDigest;

  const bundle = {
    ...core,
    digests,
  };
  if (nonDeterministicObservation !== undefined && nonDeterministicObservation !== null) {
    bundle.nonDeterministicObservation = cloneJsonValue(nonDeterministicObservation);
  }

  const errors = validateBundleStructure(bundle);
  if (errors.length > 0) {
    const err = new Error(`Assembled bundle failed schema validation (${errors[0].code} at ${errors[0].path}): ${errors[0].message}`);
    err.errors = errors;
    throw err;
  }

  const canonicalJson = canonicalizeJcs(bundle);
  const deterministicJson = canonicalizeJcs(extractDeterministicCore(bundle));
  const prettyJson = JSON.stringify(bundle, null, 2);

  return {
    bundle,
    digests,
    canonicalJson,
    deterministicJson,
    prettyJson,
  };
}
