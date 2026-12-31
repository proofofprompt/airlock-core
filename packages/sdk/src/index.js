/**
 * Airlock Core Minimal TypeScript/ESM SDK (`@al9/sdk`).
 *
 * Zero third-party runtime dependencies; zero network calls.
 * Wraps `@al9/engine`, `@al9/evidence`, and `@al9/cli` curated model registry/codecs.
 */

import {
  DEFAULT_MAX_DEPTH,
  DEFAULT_MAX_EDGES,
  DEFAULT_MAX_STATES,
  DEFAULT_WALL_TIME_MS,
  runModelVerification,
} from "../../engine/src/index.js";
import {
  MODEL_VS_CONTRACT_DISCLOSURE,
  REPLAY_STATUS,
  SHORTEST_PATH_STATUS,
  TERMINATION_REASONS,
  TrustedBuildRegistry,
  VERDICTS,
  canonicalValuesEqual,
  cloneJsonValue,
  computeStateDiff,
  formatHumanSummary,
  parseAndValidateBundle,
  verifyModeABundle,
} from "../../evidence/src/index.js";
import { normalizeTerminationReason } from "../../cli/src/constants.js";
import {
  buildCuratedEvidenceBundle,
  createInstalledTrustedBuildResolver,
  getModelDescriptor,
  listCuratedModelKeys,
  loadCuratedModelInstance,
  loadModelsManifest,
} from "../../cli/src/model-registry.js";

export const SDK_VERSION = "0.1.0";

export const CONFORMANCE_SCOPE_DISCLOSURE =
  "Trace conformance checks only the executed finite sequence of actions under the adapter's state projection; it does NOT prove safety for untested paths, uncovered actions, concurrent interleavings, or deployed smart-contract bytecode.";

export {
  MODEL_VS_CONTRACT_DISCLOSURE,
  REPLAY_STATUS,
  SHORTEST_PATH_STATUS,
  TERMINATION_REASONS,
  VERDICTS,
};

function validateIntLimit(name, value, { min = 0, max = 0xffffffff } = {}) {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < min || value > max) {
    throw new RangeError(
      `Invalid limit '${name}': expected an integer between ${min} and ${max}, got ${JSON.stringify(value)}.`
    );
  }
  return value;
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/**
 * List all curated Mode A models bundled with `@al9/engine`.
 */
export function listCuratedModels() {
  const manifest = loadModelsManifest();
  return Object.freeze(
    manifest.models.map((m) =>
      Object.freeze({
        modelKey: m.modelKey,
        modelId: m.modelId,
        shortId: m.shortId,
        title: m.title,
        variant: m.variant,
        description: m.description,
        wasmSha256: m.wasmSha256,
        sourceBundleSha256: m.sourceBundleSha256,
        actions: Object.freeze([...m.actionOrder]),
        assumptions: Object.freeze([...(m.assumptions ?? [])]),
        invariants: Object.freeze(
          (m.invariants ?? []).map((inv) =>
            Object.freeze({
              id: inv.id,
              expression: inv.formula,
              description: inv.description,
            })
          )
        ),
      })
    )
  );
}

/**
 * Run offline Mode A finite-state verification on a curated model, enforce
 * non-false-pass discipline, and return structured results plus canonical
 * `al9.evidence-bundle.v1` JSON and RFC 8785 `bundleDigest`.
 *
 * @param {string} modelId Curated model key (e.g. "m0-guarded", "m3-teaching")
 * @param {{ maxStates?: number, maxEdges?: number, maxDepth?: number, timeoutMs?: number, exportedAtUtc?: string }} [options]
 */
export async function checkModel(modelId, options = {}) {
  if (typeof modelId !== "string" || modelId.length === 0) {
    throw new TypeError("modelId must be a non-empty curated model key string.");
  }
  if (!isPlainObject(options)) {
    throw new TypeError("options must be an object when provided.");
  }

  const descriptor = getModelDescriptor(modelId);
  if (!descriptor) {
    throw new RangeError(
      `Unknown curated model '${modelId}'. Available models: ${listCuratedModelKeys().join(", ")}`
    );
  }

  const maxStates =
    options.maxStates !== undefined
      ? validateIntLimit("maxStates", options.maxStates, { min: 1 })
      : DEFAULT_MAX_STATES;
  const maxEdges =
    options.maxEdges !== undefined
      ? validateIntLimit("maxEdges", options.maxEdges, { min: 1 })
      : DEFAULT_MAX_EDGES;
  const maxDepth =
    options.maxDepth !== undefined
      ? validateIntLimit("maxDepth", options.maxDepth, { min: 0 })
      : DEFAULT_MAX_DEPTH;
  const timeoutMs =
    options.timeoutMs !== undefined
      ? validateIntLimit("timeoutMs", options.timeoutMs, { min: 1, max: 3_600_000 })
      : DEFAULT_WALL_TIME_MS;

  const handle = await loadCuratedModelInstance(descriptor);
  const verification = await runModelVerification(handle, {
    maxStates,
    maxEdges,
    maxDepth,
  });

  // Post-run non-false-pass wall-clock guard: if elapsed solveMs exceeded timeoutMs,
  // downgrade to INCONCLUSIVE / TIME_LIMIT and never report PASS.
  let effectiveVerification = verification;
  if (verification.volatile.solveMs > timeoutMs) {
    effectiveVerification = {
      ...verification,
      verdict: VERDICTS.INCONCLUSIVE,
      terminationReason: TERMINATION_REASONS.TIME_LIMIT,
      spaceExhausted: false,
      violatedInvariantId: null,
      witnessStepCount: null,
      witnessActions: null,
      witness: null,
    };
  }

  let terminationReason = normalizeTerminationReason(
    effectiveVerification.terminationReason,
    effectiveVerification.verdict
  );

  // Defense-in-depth non-false-pass invariant: PASS requires EXHAUSTED exploration.
  if (
    effectiveVerification.verdict === VERDICTS.PASS &&
    terminationReason !== TERMINATION_REASONS.EXHAUSTED
  ) {
    effectiveVerification = {
      ...effectiveVerification,
      verdict: VERDICTS.INCONCLUSIVE,
      spaceExhausted: false,
    };
  }

  const limits = Object.freeze({ maxStates, maxEdges, maxDepth, timeoutMs });
  const bundleBuilt = await buildCuratedEvidenceBundle({
    descriptor,
    verification: effectiveVerification,
    limits,
    ...(options.exportedAtUtc !== undefined ? { exportedAtUtc: options.exportedAtUtc } : {}),
  });

  terminationReason = bundleBuilt.bundle.report.terminationReason;

  return {
    modelKey: descriptor.modelKey,
    modelId: descriptor.modelId,
    variant: descriptor.variant,
    verdict: effectiveVerification.verdict,
    terminationReason,
    discoveredStates: effectiveVerification.discoveredStates,
    examinedEdges: effectiveVerification.examinedEdges,
    maxStateDepth: effectiveVerification.maxStateDepth,
    rawVerifyDepth: effectiveVerification.rawVerifyDepth,
    violatedInvariantId: effectiveVerification.violatedInvariantId ?? null,
    witnessStepCount: effectiveVerification.witnessStepCount ?? null,
    witnessActions: effectiveVerification.witnessActions ?? null,
    limits,
    digests: bundleBuilt.digests,
    bundleDigest: bundleBuilt.digests.bundleDigest,
    bundle: bundleBuilt.bundle,
    canonicalJson: bundleBuilt.canonicalJson,
    prettyJson: bundleBuilt.prettyJson,
    disclaimer: MODEL_VS_CONTRACT_DISCLOSURE,
  };
}

/**
 * Independently validate and replay a raw `al9.evidence-bundle.v1` JSON string
 * offline against installed curated `@al9/engine` WASM modules.
 *
 * @param {string} rawJson
 * @param {{ checkShortestPath?: boolean, recheckPass?: boolean }} [options]
 */
export async function replayBundleJson(rawJson, options = {}) {
  if (typeof rawJson !== "string") {
    throw new TypeError("rawJson must be a JSON string.");
  }
  if (!isPlainObject(options)) {
    throw new TypeError("options must be an object when provided.");
  }

  const checkShortestPath = Boolean(options.checkShortestPath);
  const recheckPass = options.recheckPass !== false;

  const parsed = await parseAndValidateBundle(rawJson);
  const registry = new TrustedBuildRegistry();

  if (parsed.ok && parsed.bundle) {
    const resolveBuild = createInstalledTrustedBuildResolver();
    const matched = await resolveBuild(parsed.bundle);
    if (matched) {
      registry.register(matched);
    }
  }

  const result = await verifyModeABundle(rawJson, {
    trustedBuilds: registry,
    confirmShortestPath: checkShortestPath,
    recheckPass,
  });

  const shortestPathStatus =
    result.shortestPath?.status ?? SHORTEST_PATH_STATUS.NOT_CHECKED;
  const shortestPathFailed =
    shortestPathStatus === SHORTEST_PATH_STATUS.NON_MINIMAL_WITNESS ||
    shortestPathStatus === SHORTEST_PATH_STATUS.BFS_DISAGREEMENT;

  return {
    ok: Boolean(result.ok) && !shortestPathFailed,
    status: result.status,
    replayStatus: result.status,
    code: result.code,
    message: result.message,
    modelVerdict: result.bundle?.report?.verdict ?? null,
    terminationReason: result.bundle?.report?.terminationReason ?? null,
    shortestPathStatus,
    shortestPath: result.shortestPath,
    passRecheck: result.passRecheck,
    buildCompatibility: result.buildCompatibility,
    replay: result.replay,
    digests: result.recomputedDigests ?? null,
    bundleDigest:
      result.recomputedDigests?.bundleDigest ??
      result.bundle?.digests?.bundleDigest ??
      null,
    bundle: result.bundle ?? null,
    errors: result.errors ?? [],
    disclaimer: MODEL_VS_CONTRACT_DISCLOSURE,
  };
}

/**
 * Independently validate and replay an `al9.evidence-bundle.v1` object offline
 * against installed curated `@al9/engine` WASM modules.
 *
 * @param {object} bundle
 * @param {{ checkShortestPath?: boolean, recheckPass?: boolean }} [options]
 */
export async function replayBundle(bundle, options = {}) {
  if (!isPlainObject(bundle)) {
    throw new TypeError("bundle must be an al9.evidence-bundle.v1 object.");
  }
  const rawJson = JSON.stringify(bundle);
  return replayBundleJson(rawJson, options);
}

/**
 * Summarize an `al9.evidence-bundle.v1` bundle with optional independent replay
 * results and explicit finite-model non-audit boundary disclosure.
 *
 * @param {object} bundle
 * @param {object | null} [replayResult]
 * @param {{ format?: 'markdown' | 'text' }} [options]
 */
export function summarizeBundle(bundle, replayResult = null, options = {}) {
  if (!isPlainObject(bundle) || !isPlainObject(bundle.model) || !isPlainObject(bundle.report)) {
    throw new TypeError("bundle must be a valid al9.evidence-bundle.v1 object.");
  }
  if (replayResult !== null && replayResult !== undefined && !isPlainObject(replayResult)) {
    throw new TypeError("replayResult must be a ReplayResult object or null/undefined.");
  }
  if (!isPlainObject(options)) {
    throw new TypeError("options must be an object when provided.");
  }

  const format = options.format ?? "markdown";
  if (format !== "markdown" && format !== "text") {
    throw new RangeError(
      `Invalid format '${String(format)}': expected 'markdown' or 'text'.`
    );
  }

  const hasReplay = Boolean(replayResult);
  const replayStatus = hasReplay
    ? (replayResult.replayStatus ?? replayResult.status ?? "NOT_RUN")
    : "NOT_RUN";
  const shortestPathStatus = hasReplay
    ? (replayResult.shortestPathStatus ??
        replayResult.shortestPath?.status ??
        SHORTEST_PATH_STATUS.NOT_CHECKED)
    : SHORTEST_PATH_STATUS.NOT_CHECKED;
  const replayMessage = hasReplay
    ? (replayResult.message ?? "")
    : "Independent replay was not supplied (call replayBundle or replayBundleJson to verify against installed WASM).";

  const text = formatHumanSummary(bundle, {
    format,
    verificationResult: {
      status: replayStatus,
      message: replayMessage,
      shortestPath: { status: shortestPathStatus },
    },
  });

  return {
    schema: bundle.schema,
    mode: bundle.mode,
    model: {
      id: bundle.model.id,
      revision: bundle.model.revision,
      variant: bundle.model.variant,
      sourceSha256: bundle.model.sourceSha256,
      assumptions: [...(bundle.model.assumptions ?? [])],
      invariants: [...(bundle.model.invariants ?? [])],
    },
    verdict: bundle.report.verdict,
    terminationReason: bundle.report.terminationReason,
    counts: {
      discoveredStates: bundle.report.discoveredStates,
      examinedEdges: bundle.report.examinedEdges,
      maxStateDepth: bundle.report.maxStateDepth,
      rawVerifyDepth: bundle.report.rawVerifyDepth ?? null,
    },
    witness: bundle.witness
      ? {
          violatedInvariantId: bundle.witness.violatedInvariantId,
          stepCount: bundle.witness.stepCount,
          actions: [...(bundle.witness.actions ?? [])],
        }
      : null,
    digests: cloneJsonValue(bundle.digests),
    replay: {
      executed: hasReplay,
      status: replayStatus,
      shortestPathStatus,
      message: replayMessage,
    },
    nonAuditBoundary: Object.freeze({
      audited: false,
      disclosure: MODEL_VS_CONTRACT_DISCLOSURE,
    }),
    text,
  };
}

function diffStatesIfObjects(expected, observed) {
  if (isPlainObject(expected) && isPlainObject(observed)) {
    return computeStateDiff(expected, observed);
  }
  return [
    {
      field: "$",
      from: cloneJsonValue(expected),
      to: cloneJsonValue(observed),
    },
  ];
}

/**
 * Minimal typed conformance verification hook (feeds CORE-016).
 *
 * Steps an implementation adapter through a sequence of abstract model actions,
 * comparing expected vs. observed state at each step and reporting the first
 * divergence plus uncovered actions. Never claims safety for untested paths or
 * deployed bytecode.
 *
 * @template TState
 * @template {string} TAction
 * @param {{
 *   traceId?: string,
 *   modelId?: string,
 *   declaredActions?: readonly TAction[],
 *   initialExpectedState: TState,
 *   steps: readonly { action: TAction, expectedState: TState }[]
 * }} spec
 * @param {{
 *   name?: string,
 *   reset: () => Promise<void> | void,
 *   applyAction: (action: TAction) => Promise<void> | void,
 *   observeState: () => Promise<TState> | TState,
 *   compareState?: (expected: TState, observed: TState) => boolean
 * }} adapter
 */
export async function verifyConformanceTrace(spec, adapter) {
  if (!isPlainObject(spec) || !Array.isArray(spec.steps)) {
    throw new TypeError("spec must be an object with initialExpectedState and a steps array.");
  }
  if (spec.initialExpectedState === undefined) {
    throw new TypeError("spec.initialExpectedState is required.");
  }
  if (
    !isPlainObject(adapter) ||
    typeof adapter.reset !== "function" ||
    typeof adapter.applyAction !== "function" ||
    typeof adapter.observeState !== "function"
  ) {
    throw new TypeError(
      "adapter must implement reset(), applyAction(action), and observeState()."
    );
  }

  const compare =
    typeof adapter.compareState === "function"
      ? (expected, observed) => Boolean(adapter.compareState(expected, observed))
      : canonicalValuesEqual;

  const adapterName = typeof adapter.name === "string" && adapter.name.length > 0
    ? adapter.name
    : "unnamed-adapter";
  const traceId = typeof spec.traceId === "string" ? spec.traceId : null;
  const modelId = typeof spec.modelId === "string" ? spec.modelId : null;
  const declaredActions = Array.isArray(spec.declaredActions) ? [...spec.declaredActions] : [];

  const coveredSet = new Set();
  const stepResults = [];
  let initialStateMatched = false;
  let initialObservedState = null;
  let firstDivergence = null;
  let status = "TRACE_CONFORMANT";

  const nonAuditBoundary = Object.freeze({
    audited: false,
    provesUntestedPaths: false,
    disclosure: `${CONFORMANCE_SCOPE_DISCLOSURE} ${MODEL_VS_CONTRACT_DISCLOSURE}`,
  });

  // 1. Reset and check initial state
  try {
    await adapter.reset();
    initialObservedState = cloneJsonValue(await adapter.observeState());
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    status = "ADAPTER_ERROR";
    firstDivergence = {
      stepIndex: 0,
      action: null,
      expectedState: cloneJsonValue(spec.initialExpectedState),
      observedState: null,
      diff: [],
      error: message,
    };
    return {
      ok: false,
      status,
      adapterName,
      traceId,
      modelId,
      totalSteps: spec.steps.length,
      executedSteps: 0,
      initialStateMatched: false,
      initialObservedState: null,
      steps: stepResults,
      firstDivergence,
      coveredActions: [],
      uncoveredActions: declaredActions,
      nonAuditBoundary,
    };
  }

  initialStateMatched = compare(spec.initialExpectedState, initialObservedState);
  if (!initialStateMatched) {
    status = "DIVERGENCE_DETECTED";
    firstDivergence = {
      stepIndex: 0,
      action: null,
      expectedState: cloneJsonValue(spec.initialExpectedState),
      observedState: initialObservedState,
      diff: diffStatesIfObjects(spec.initialExpectedState, initialObservedState),
      error: null,
    };
    return {
      ok: false,
      status,
      adapterName,
      traceId,
      modelId,
      totalSteps: spec.steps.length,
      executedSteps: 0,
      initialStateMatched: false,
      initialObservedState,
      steps: stepResults,
      firstDivergence,
      coveredActions: [],
      uncoveredActions: declaredActions,
      nonAuditBoundary,
    };
  }

  // 2. Step through each action in order, failing fast on first divergence
  for (let i = 0; i < spec.steps.length; i++) {
    const step = spec.steps[i];
    const stepIndex = i + 1;
    coveredSet.add(step.action);

    let observedState = null;
    try {
      await adapter.applyAction(step.action);
      observedState = cloneJsonValue(await adapter.observeState());
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      status = "ADAPTER_ERROR";
      const entry = {
        stepIndex,
        action: step.action,
        matched: false,
        expectedState: cloneJsonValue(step.expectedState),
        observedState: null,
        diff: [],
        error: message,
      };
      stepResults.push(entry);
      firstDivergence = {
        stepIndex,
        action: step.action,
        expectedState: entry.expectedState,
        observedState: null,
        diff: [],
        error: message,
      };
      break;
    }

    const matched = compare(step.expectedState, observedState);
    const diff = matched ? [] : diffStatesIfObjects(step.expectedState, observedState);
    const entry = {
      stepIndex,
      action: step.action,
      matched,
      expectedState: cloneJsonValue(step.expectedState),
      observedState,
      diff,
      error: null,
    };
    stepResults.push(entry);

    if (!matched) {
      status = "DIVERGENCE_DETECTED";
      firstDivergence = {
        stepIndex,
        action: step.action,
        expectedState: entry.expectedState,
        observedState,
        diff,
        error: null,
      };
      break;
    }
  }

  const coveredActions = Array.from(coveredSet);
  const uncoveredActions = declaredActions.filter((a) => !coveredSet.has(a));

  return {
    ok: status === "TRACE_CONFORMANT",
    status,
    adapterName,
    traceId,
    modelId,
    totalSteps: spec.steps.length,
    executedSteps: stepResults.length,
    initialStateMatched,
    initialObservedState,
    steps: stepResults,
    firstDivergence,
    coveredActions,
    uncoveredActions,
    nonAuditBoundary,
  };
}
