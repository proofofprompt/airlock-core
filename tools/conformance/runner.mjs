/**
 * Airlock Core — Synthetic TypeScript Implementation Conformance Runner &
 * Independent Replay Engine (CORE-016).
 *
 * Zero third-party runtime dependencies; built exclusively on Node.js built-ins,
 * `@al9/sdk` (`verifyConformanceTrace`), and `@al9/evidence` (RFC 8785 JCS,
 * strict JSON parsing, SHA-256 hashing, and canonical state comparison).
 *
 * Explicitly separates:
 *   (a) Model verdict / expectation
 *   (b) Observed conformance agreement or divergence
 *   (c) Action & state coverage (including uncovered actions)
 *   (d) RFC 8785 JCS artifact integrity (`reportDigest` / `conformanceDigest`)
 *   (e) Independent replay verification (`REPLAY_VERIFIED` / `REPLAY_MISMATCH`)
 */

import {
  CONFORMANCE_SCOPE_DISCLOSURE,
  MODEL_VS_CONTRACT_DISCLOSURE,
  verifyConformanceTrace,
} from "../../packages/sdk/src/index.js";
import {
  StrictJsonError,
  canonicalHash,
  canonicalValuesEqual,
  canonicalizeJcs,
  cloneJsonValue,
  isSha256Hex,
  parseStrictJson,
} from "../../packages/evidence/src/index.js";

export const CONFORMANCE_REPORT_SCHEMA = "al9.conformance-report.v1";

export const CONFORMANCE_OUTCOME = Object.freeze({
  CONFORMANT: "CONFORMANT",
  DIVERGENCE_DETECTED: "DIVERGENCE_DETECTED",
  ADAPTER_ERROR: "ADAPTER_ERROR",
});

export const REPLAY_VERIFICATION_STATUS = Object.freeze({
  REPLAY_VERIFIED: "REPLAY_VERIFIED",
  REPLAY_MISMATCH: "REPLAY_MISMATCH",
  DIGEST_REJECTED: "DIGEST_REJECTED",
  PARSE_REJECTED: "PARSE_REJECTED",
  SCHEMA_REJECTED: "SCHEMA_REJECTED",
});

export const CONFORMANCE_NON_AUDIT_DISCLOSURE = `${CONFORMANCE_SCOPE_DISCLOSURE} ${MODEL_VS_CONTRACT_DISCLOSURE}`;

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function mapSdkStatusToOutcome(sdkStatus) {
  if (sdkStatus === "TRACE_CONFORMANT") {
    return CONFORMANCE_OUTCOME.CONFORMANT;
  }
  if (sdkStatus === "DIVERGENCE_DETECTED") {
    return CONFORMANCE_OUTCOME.DIVERGENCE_DETECTED;
  }
  return CONFORMANCE_OUTCOME.ADAPTER_ERROR;
}

function computeCoverageMetrics(spec, traceResult) {
  const declaredActions = Array.isArray(spec.declaredActions)
    ? [...spec.declaredActions]
    : [];
  const coveredActions = [...traceResult.coveredActions];
  const uncoveredActions = [...traceResult.uncoveredActions];

  const declaredActionCount = declaredActions.length;
  const coveredActionCount = coveredActions.length;
  const coverageRatio =
    declaredActionCount === 0
      ? 1
      : Number((coveredActionCount / declaredActionCount).toFixed(6));

  const observedStateSet = new Set();
  if (traceResult.initialObservedState !== null && traceResult.initialObservedState !== undefined) {
    observedStateSet.add(canonicalizeJcs(traceResult.initialObservedState));
  }
  for (const step of traceResult.steps) {
    if (step.observedState !== null && step.observedState !== undefined) {
      observedStateSet.add(canonicalizeJcs(step.observedState));
    }
  }

  const expectedStateSet = new Set();
  expectedStateSet.add(canonicalizeJcs(spec.initialExpectedState));
  for (const step of spec.steps) {
    expectedStateSet.add(canonicalizeJcs(step.expectedState));
  }

  const uncoveredBehaviorNote =
    uncoveredActions.length > 0
      ? `Uncovered declared actions in this trace: ${uncoveredActions.join(", ")}. No conformance claim is made for uncovered actions or untested state transitions.`
      : "All declared model actions appeared at least once in this finite trace; untested interleavings, state combinations, and unmodeled runtime behaviors remain uncovered.";

  return {
    declaredActions,
    coveredActions,
    uncoveredActions,
    declaredActionCount,
    coveredActionCount,
    coverageRatio,
    distinctObservedStatesCount: observedStateSet.size,
    distinctExpectedStatesCount: expectedStateSet.size,
    uncoveredBehaviorNote,
  };
}

/**
 * Helper to map abstract finite-state model actions to concrete TypeScript
 * operations on a synthetic implementation subject, returning a
 * `ConformanceAdapter` compatible with `@al9/sdk`'s `verifyConformanceTrace`.
 *
 * @template TSubject
 * @template TState
 * @template {string} TAction
 * @param {{
 *   name: string,
 *   createSubject: () => TSubject,
 *   operations: Record<TAction, (subject: TSubject) => Promise<void> | void>,
 *   projectState: (subject: TSubject) => Promise<TState> | TState,
 *   compareState?: (expected: TState, observed: TState) => boolean
 * }} config
 */
export function createOperationAdapter(config) {
  if (
    !isPlainObject(config) ||
    typeof config.name !== "string" ||
    config.name.length === 0 ||
    typeof config.createSubject !== "function" ||
    !isPlainObject(config.operations) ||
    typeof config.projectState !== "function"
  ) {
    throw new TypeError(
      "createOperationAdapter requires { name, createSubject, operations, projectState }."
    );
  }

  let subject = null;

  const adapter = {
    name: config.name,
    reset() {
      subject = config.createSubject();
    },
    async applyAction(action) {
      if (subject === null) {
        throw new Error(`Adapter '${config.name}' applyAction('${String(action)}') called before reset().`);
      }
      const op = config.operations[action];
      if (typeof op !== "function") {
        throw new Error(`Adapter '${config.name}' has no operation mapped for action '${String(action)}'.`);
      }
      await op(subject);
    },
    async observeState() {
      if (subject === null) {
        throw new Error(`Adapter '${config.name}' observeState() called before reset().`);
      }
      return config.projectState(subject);
    },
  };

  if (typeof config.compareState === "function") {
    adapter.compareState = config.compareState;
  }

  return adapter;
}

function extractReportCore(report) {
  return {
    schema: report.schema,
    model: report.model,
    trace: report.trace,
    conformance: report.conformance,
    coverage: report.coverage,
    nonAuditBoundary: report.nonAuditBoundary,
  };
}

function extractTraceCore(report) {
  return {
    schema: report.schema,
    model: report.model,
    trace: report.trace,
  };
}

/**
 * Execute a synthetic TypeScript conformance check against a finite-state
 * model trace and build a canonical, self-contained, replayable
 * `al9.conformance-report.v1` JSON evidence artifact with RFC 8785 SHA-256
 * digest integrity.
 *
 * @param {{
 *   traceId: string,
 *   modelId: string,
 *   modelVerdict?: string,
 *   modelSummary?: string,
 *   declaredActions: readonly string[],
 *   initialExpectedState: unknown,
 *   steps: readonly { action: string, expectedState: unknown }[]
 * }} spec
 * @param {{
 *   name?: string,
 *   reset: () => Promise<void> | void,
 *   applyAction: (action: string) => Promise<void> | void,
 *   observeState: () => Promise<unknown> | unknown,
 *   compareState?: (expected: unknown, observed: unknown) => boolean
 * }} adapter
 * @param {{
 *   subjectId?: string,
 *   subjectVariant?: string,
 *   exportedAtUtc?: string
 * }} [options]
 */
export async function runConformanceCheck(spec, adapter, options = {}) {
  if (!isPlainObject(spec) || typeof spec.modelId !== "string" || spec.modelId.length === 0) {
    throw new TypeError("spec must be an object with a non-empty modelId.");
  }
  if (typeof spec.traceId !== "string" || spec.traceId.length === 0) {
    throw new TypeError("spec must include a non-empty traceId.");
  }
  if (!Array.isArray(spec.declaredActions)) {
    throw new TypeError("spec.declaredActions must be an array of model action names.");
  }
  if (!isPlainObject(options)) {
    throw new TypeError("options must be an object when provided.");
  }

  const traceResult = await verifyConformanceTrace(spec, adapter);
  const outcome = mapSdkStatusToOutcome(traceResult.status);
  const coverage = computeCoverageMetrics(spec, traceResult);

  const modelSection = {
    modelId: spec.modelId,
    traceId: spec.traceId,
    modelVerdict: typeof spec.modelVerdict === "string" ? spec.modelVerdict : "PASS",
    modelSummary:
      typeof spec.modelSummary === "string"
        ? spec.modelSummary
        : "Finite-state abstract model expectation trace.",
    declaredActions: [...spec.declaredActions],
  };

  const traceSection = {
    initialExpectedState: cloneJsonValue(spec.initialExpectedState),
    steps: spec.steps.map((s) => ({
      action: s.action,
      expectedState: cloneJsonValue(s.expectedState),
    })),
  };

  const conformanceSection = {
    ok: outcome === CONFORMANCE_OUTCOME.CONFORMANT,
    status: outcome,
    adapterName: traceResult.adapterName,
    subjectId: typeof options.subjectId === "string" ? options.subjectId : traceResult.adapterName,
    subjectVariant: typeof options.subjectVariant === "string" ? options.subjectVariant : "unspecified",
    totalSteps: traceResult.totalSteps,
    executedSteps: traceResult.executedSteps,
    initialStateMatched: traceResult.initialStateMatched,
    initialObservedState: cloneJsonValue(traceResult.initialObservedState),
    steps: cloneJsonValue(traceResult.steps),
    firstDivergence: cloneJsonValue(traceResult.firstDivergence),
  };

  const nonAuditBoundary = {
    audited: false,
    provesUntestedPaths: false,
    disclosure: CONFORMANCE_NON_AUDIT_DISCLOSURE,
  };

  const core = {
    schema: CONFORMANCE_REPORT_SCHEMA,
    model: modelSection,
    trace: traceSection,
    conformance: conformanceSection,
    coverage,
    nonAuditBoundary,
  };

  const traceDigest = (await canonicalHash(extractTraceCore(core))).digest;
  const reportDigest = (await canonicalHash(core)).digest;

  const report = {
    ...core,
    digests: {
      canonicalization: "RFC8785-JCS",
      hashAlgorithm: "SHA-256",
      traceDigest,
      reportDigest,
      conformanceDigest: reportDigest,
    },
    ...(options.exportedAtUtc !== undefined
      ? {
          nonDeterministicObservation: {
            exportedAtUtc: options.exportedAtUtc,
          },
        }
      : {}),
  };

  const canonicalJson = canonicalizeJcs(report);
  const prettyJson = `${JSON.stringify(report, null, 2)}\n`;

  return {
    report,
    canonicalJson,
    prettyJson,
    reportDigest,
    conformanceDigest: reportDigest,
    traceDigest,
    traceResult,
  };
}

/**
 * Serialize a conformance report (or `runConformanceCheck` result) to canonical
 * and pretty-printed JSON along with its RFC 8785 SHA-256 digests.
 */
export function exportConformanceReport(reportOrResult) {
  const report =
    isPlainObject(reportOrResult) && isPlainObject(reportOrResult.report)
      ? reportOrResult.report
      : reportOrResult;
  if (!isPlainObject(report) || report.schema !== CONFORMANCE_REPORT_SCHEMA) {
    throw new TypeError(`Expected an ${CONFORMANCE_REPORT_SCHEMA} report object.`);
  }
  return {
    canonicalJson: canonicalizeJcs(report),
    prettyJson: `${JSON.stringify(report, null, 2)}\n`,
    reportDigest: report.digests?.reportDigest ?? null,
    conformanceDigest: report.digests?.conformanceDigest ?? null,
  };
}

function validateReportStructure(report) {
  const errors = [];
  if (!isPlainObject(report)) {
    return ["Report root must be a JSON object."];
  }
  if (report.schema !== CONFORMANCE_REPORT_SCHEMA) {
    errors.push(`Unsupported schema '${String(report.schema)}'; expected '${CONFORMANCE_REPORT_SCHEMA}'.`);
  }
  if (!isPlainObject(report.model)) {
    errors.push("Missing or invalid 'model' object.");
  } else {
    if (typeof report.model.modelId !== "string" || report.model.modelId.length === 0) {
      errors.push("model.modelId must be a non-empty string.");
    }
    if (typeof report.model.traceId !== "string" || report.model.traceId.length === 0) {
      errors.push("model.traceId must be a non-empty string.");
    }
    if (typeof report.model.modelVerdict !== "string" || report.model.modelVerdict.length === 0) {
      errors.push("model.modelVerdict must be a non-empty string.");
    }
    if (!Array.isArray(report.model.declaredActions)) {
      errors.push("model.declaredActions must be an array.");
    }
  }
  if (!isPlainObject(report.trace)) {
    errors.push("Missing or invalid 'trace' object.");
  } else {
    if (report.trace.initialExpectedState === undefined) {
      errors.push("trace.initialExpectedState is required.");
    }
    if (!Array.isArray(report.trace.steps)) {
      errors.push("trace.steps must be an array.");
    } else {
      for (let i = 0; i < report.trace.steps.length; i++) {
        const s = report.trace.steps[i];
        if (!isPlainObject(s) || typeof s.action !== "string" || s.expectedState === undefined) {
          errors.push(`trace.steps[${i}] must have string 'action' and 'expectedState'.`);
        }
      }
    }
  }
  if (!isPlainObject(report.conformance)) {
    errors.push("Missing or invalid 'conformance' object.");
  } else {
    if (!Object.values(CONFORMANCE_OUTCOME).includes(report.conformance.status)) {
      errors.push(`Invalid conformance.status '${String(report.conformance.status)}'.`);
    }
    if (!Array.isArray(report.conformance.steps)) {
      errors.push("conformance.steps must be an array.");
    }
  }
  if (!isPlainObject(report.coverage)) {
    errors.push("Missing or invalid 'coverage' object.");
  } else {
    if (!Array.isArray(report.coverage.coveredActions) || !Array.isArray(report.coverage.uncoveredActions)) {
      errors.push("coverage.coveredActions and coverage.uncoveredActions must be arrays.");
    }
  }
  if (!isPlainObject(report.nonAuditBoundary)) {
    errors.push("Missing or invalid 'nonAuditBoundary' object.");
  } else {
    if (report.nonAuditBoundary.audited !== false) {
      errors.push("nonAuditBoundary.audited must be false.");
    }
    if (report.nonAuditBoundary.provesUntestedPaths !== false) {
      errors.push("nonAuditBoundary.provesUntestedPaths must be false.");
    }
  }
  if (!isPlainObject(report.digests)) {
    errors.push("Missing or invalid 'digests' object.");
  } else {
    if (!isSha256Hex(report.digests.reportDigest)) {
      errors.push("digests.reportDigest must be a 64-char lowercase hex SHA-256 string.");
    }
    if (!isSha256Hex(report.digests.conformanceDigest)) {
      errors.push("digests.conformanceDigest must be a 64-char lowercase hex SHA-256 string.");
    }
    if (!isSha256Hex(report.digests.traceDigest)) {
      errors.push("digests.traceDigest must be a 64-char lowercase hex SHA-256 string.");
    }
  }
  return errors;
}

/**
 * Parse (with strict RFC 8259 duplicate-key rejection), schema-validate, and
 * verify RFC 8785 JCS SHA-256 digest integrity of an exported
 * `al9.conformance-report.v1` JSON string or object.
 */
export async function verifyConformanceReportIntegrity(reportJsonOrObject) {
  let report;
  if (typeof reportJsonOrObject === "string") {
    try {
      report = parseStrictJson(reportJsonOrObject);
    } catch (err) {
      const message = err instanceof StrictJsonError || err instanceof Error ? err.message : String(err);
      return {
        ok: false,
        status: REPLAY_VERIFICATION_STATUS.PARSE_REJECTED,
        errors: [message],
        report: null,
        recomputedReportDigest: null,
        recomputedTraceDigest: null,
      };
    }
  } else if (isPlainObject(reportJsonOrObject)) {
    report = cloneJsonValue(reportJsonOrObject);
  } else {
    return {
      ok: false,
      status: REPLAY_VERIFICATION_STATUS.PARSE_REJECTED,
      errors: ["Conformance report must be a JSON string or object."],
      report: null,
      recomputedReportDigest: null,
      recomputedTraceDigest: null,
    };
  }

  const schemaErrors = validateReportStructure(report);
  if (schemaErrors.length > 0) {
    return {
      ok: false,
      status: REPLAY_VERIFICATION_STATUS.SCHEMA_REJECTED,
      errors: schemaErrors,
      report,
      recomputedReportDigest: null,
      recomputedTraceDigest: null,
    };
  }

  const core = extractReportCore(report);
  const recomputedTraceDigest = (await canonicalHash(extractTraceCore(core))).digest;
  const recomputedReportDigest = (await canonicalHash(core)).digest;

  const digestErrors = [];
  if (report.digests.reportDigest !== recomputedReportDigest) {
    digestErrors.push(
      `reportDigest mismatch: recorded=${report.digests.reportDigest}, recomputed=${recomputedReportDigest}`
    );
  }
  if (report.digests.conformanceDigest !== recomputedReportDigest) {
    digestErrors.push(
      `conformanceDigest mismatch: recorded=${report.digests.conformanceDigest}, recomputed=${recomputedReportDigest}`
    );
  }
  if (report.digests.traceDigest !== recomputedTraceDigest) {
    digestErrors.push(
      `traceDigest mismatch: recorded=${report.digests.traceDigest}, recomputed=${recomputedTraceDigest}`
    );
  }

  if (digestErrors.length > 0) {
    return {
      ok: false,
      status: REPLAY_VERIFICATION_STATUS.DIGEST_REJECTED,
      errors: digestErrors,
      report,
      recomputedReportDigest,
      recomputedTraceDigest,
    };
  }

  return {
    ok: true,
    status: "INTEGRITY_VERIFIED",
    errors: [],
    report,
    recomputedReportDigest,
    recomputedTraceDigest,
  };
}

/**
 * Independently reload and replay an exported `al9.conformance-report.v1` JSON
 * artifact without the author's session, verifying:
 *   1. Strict JSON parsing & schema validity
 *   2. RFC 8785 JCS SHA-256 digest integrity (rejects tampered reports)
 *   3. Fresh execution of the recorded action trace against the adapter produced
 *      by `adapterFactory(report)`
 *   4. Exact reproduction of conformance status (`CONFORMANT` / `DIVERGENCE_DETECTED` / `ADAPTER_ERROR`),
 *      every observed step state, `firstDivergence`, and coverage metrics.
 *
 * @param {string | object} reportJsonOrObject
 * @param {((report: object) => object | Promise<object>) | object} adapterFactory
 */
export async function replayConformanceReport(reportJsonOrObject, adapterFactory) {
  const integrity = await verifyConformanceReportIntegrity(reportJsonOrObject);
  if (!integrity.ok) {
    return {
      ok: false,
      replayStatus: integrity.status,
      conformanceStatus: null,
      recordedConformanceStatus: integrity.report?.conformance?.status ?? null,
      modelVerdict: integrity.report?.model?.modelVerdict ?? null,
      reportDigest: integrity.report?.digests?.reportDigest ?? null,
      recomputedReportDigest: integrity.recomputedReportDigest,
      conformanceDigest: integrity.report?.digests?.conformanceDigest ?? null,
      firstDivergence: null,
      coverage: null,
      differences: integrity.errors,
      nonAuditBoundary: {
        audited: false,
        provesUntestedPaths: false,
        disclosure: CONFORMANCE_NON_AUDIT_DISCLOSURE,
      },
    };
  }

  const report = integrity.report;
  const adapter =
    typeof adapterFactory === "function" ? await adapterFactory(report) : adapterFactory;

  const spec = {
    traceId: report.model.traceId,
    modelId: report.model.modelId,
    declaredActions: report.model.declaredActions,
    initialExpectedState: report.trace.initialExpectedState,
    steps: report.trace.steps,
  };

  const replayedTrace = await verifyConformanceTrace(spec, adapter);
  const replayedStatus = mapSdkStatusToOutcome(replayedTrace.status);
  const replayedCoverage = computeCoverageMetrics(spec, replayedTrace);

  const differences = [];
  if (replayedStatus !== report.conformance.status) {
    differences.push(
      `conformance.status mismatch: recorded=${report.conformance.status}, replayed=${replayedStatus}`
    );
  }
  if (replayedTrace.initialStateMatched !== report.conformance.initialStateMatched) {
    differences.push(
      `conformance.initialStateMatched mismatch: recorded=${report.conformance.initialStateMatched}, replayed=${replayedTrace.initialStateMatched}`
    );
  }
  if (!canonicalValuesEqual(replayedTrace.initialObservedState, report.conformance.initialObservedState)) {
    differences.push("conformance.initialObservedState mismatch.");
  }
  if (replayedTrace.executedSteps !== report.conformance.executedSteps) {
    differences.push(
      `conformance.executedSteps mismatch: recorded=${report.conformance.executedSteps}, replayed=${replayedTrace.executedSteps}`
    );
  }
  if (!canonicalValuesEqual(replayedTrace.steps, report.conformance.steps)) {
    differences.push("conformance.steps mismatch between recorded report and independent replay.");
  }
  if (!canonicalValuesEqual(replayedTrace.firstDivergence, report.conformance.firstDivergence)) {
    differences.push("conformance.firstDivergence mismatch between recorded report and independent replay.");
  }
  if (!canonicalValuesEqual(replayedCoverage, report.coverage)) {
    differences.push("coverage metrics mismatch between recorded report and independent replay.");
  }

  const ok = differences.length === 0;
  return {
    ok,
    replayStatus: ok
      ? REPLAY_VERIFICATION_STATUS.REPLAY_VERIFIED
      : REPLAY_VERIFICATION_STATUS.REPLAY_MISMATCH,
    conformanceStatus: replayedStatus,
    recordedConformanceStatus: report.conformance.status,
    modelVerdict: report.model.modelVerdict,
    reportDigest: report.digests.reportDigest,
    recomputedReportDigest: integrity.recomputedReportDigest,
    conformanceDigest: report.digests.conformanceDigest,
    firstDivergence: cloneJsonValue(replayedTrace.firstDivergence),
    coverage: replayedCoverage,
    differences,
    nonAuditBoundary: cloneJsonValue(report.nonAuditBoundary),
  };
}
