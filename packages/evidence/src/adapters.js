/**
 * Backwards-compatible legacy import adapters for historical research artifacts:
 * - `airlock-nine.portable-export.v1` (legacy v0 portable-export)
 * - `an-r01.portable-artifact.v1` (legacy v0 portable-artifact)
 * - `an-r02.evidence-bundle.v1` & `airlock-nine.authoring-evidence.v1` (legacy v0 authoring-evidence)
 *
 * Every adapter first verifies the legacy artifact's original RFC 8785 digests
 * before converting it into `al9.evidence-bundle.v1` with explicit `legacyAdapted`
 * labeling so historical bundles are never silently misrepresented as native v1 exports.
 */

import { canonicalHash, sha256Hex } from './jcs.js';
import {
  EVIDENCE_BUNDLE_SCHEMA,
  LEGACY_SCHEMAS,
  MODES,
  computeBundleDigests,
  computeStateDiff,
  cloneJsonValue,
} from './constants.js';

const LEGACY_SCHEMA_SET = new Set(Object.values(LEGACY_SCHEMAS));

/**
 * Returns true if `schema` is a recognized legacy research schema.
 *
 * @param {any} schema
 * @returns {boolean}
 */
export function isLegacySchema(schema) {
  return typeof schema === 'string' && LEGACY_SCHEMA_SET.has(schema);
}

function normalizeLegacyTerminationReason(reason, verdict) {
  switch (reason) {
    case 'EXHAUSTED':
    case 'EXHAUSTIVE':
      return 'EXHAUSTED';
    case 'VIOLATION_FOUND':
    case 'VIOLATION':
      return 'VIOLATION_FOUND';
    case 'STATE_LIMIT':
    case 'MAX_STATES':
      return 'STATE_LIMIT';
    case 'EDGE_LIMIT':
    case 'EDGE_LIMIT_EXCEEDED':
      return 'EDGE_LIMIT';
    case 'DEPTH_LIMIT':
    case 'MAX_DEPTH':
      return 'DEPTH_LIMIT';
    case 'STEP_LIMIT':
    case 'MAX_STEPS':
      return 'STEP_LIMIT';
    case 'MEMORY_LIMIT':
    case 'OOM':
      return 'MEMORY_LIMIT';
    case 'ALLOC_LIMIT':
      return 'ALLOC_LIMIT';
    case 'TIME_LIMIT':
    case 'TIMEOUT':
      return 'TIME_LIMIT';
    case 'CANCELLED':
      return 'CANCELLED';
    case 'COMPILE_ERROR':
      return 'COMPILE_ERROR';
    case 'TRAP':
      return 'TRAP';
    default:
      if (verdict === 'PASS') return 'EXHAUSTED';
      if (verdict === 'FAIL') return 'VIOLATION_FOUND';
      return 'ERROR';
  }
}

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

/**
 * Verify and adapt an `legacy v0 portable-export` (`airlock-nine.portable-export.v1`) bundle.
 */
async function adaptAnR01PortableExport(raw) {
  const errors = [];
  for (const key of ['descriptor', 'manifest', 'report', 'digests']) {
    if (!isPlainObject(raw[key])) {
      errors.push({ code: 'MISSING_FIELD', path: `$.${key}`, message: `Legacy v0 portable-export bundle missing '${key}'.` });
    }
  }
  if (errors.length > 0) return { ok: false, status: 'SCHEMA_REJECTED', errors };

  if (raw.report.verdict === 'PASS' && raw.witness !== null) {
    return {
      ok: false,
      status: 'SCHEMA_REJECTED',
      errors: [{ code: 'FABRICATED_PASS_WITNESS', path: '$.witness', message: 'Legacy PASS bundle cannot carry a witness.' }],
    };
  }

  // Verify original RFC 8785 digests before adapting
  const descHash = (await canonicalHash(raw.descriptor)).digest;
  const buildHash = (await canonicalHash(raw.manifest)).digest;
  const reportHash = (await canonicalHash(raw.report)).digest;
  const witnessHash = raw.witness ? (await canonicalHash(raw.witness)).digest : null;

  if (
    raw.digests.descriptorDigest !== descHash ||
    raw.digests.buildDigest !== buildHash ||
    raw.digests.reportDigest !== reportHash ||
    raw.digests.witnessDigest !== witnessHash
  ) {
    return {
      ok: false,
      status: 'DIGEST_REJECTED',
      errors: [{
        code: 'DIGEST_MISMATCH',
        path: '$.digests',
        message: 'Legacy v0 portable-export bundle failed original RFC 8785 digest verification.',
      }],
    };
  }

  const descriptor = raw.descriptor;
  const manifest = raw.manifest;
  const wasmSha256 = manifest.wasmSha256 ?? manifest.wasmDigest;

  let witness = null;
  if (raw.witness) {
    const initialState = cloneJsonValue(raw.witness.initialState);
    const states = [initialState];
    const actions = [];
    const steps = [];
    let prev = initialState;
    for (let i = 0; i < raw.witness.steps.length; i++) {
      const s = raw.witness.steps[i];
      const next = cloneJsonValue(s.resultingState);
      actions.push(s.action);
      states.push(next);
      steps.push({
        index: s.index ?? i + 1,
        action: s.action,
        args: cloneJsonValue(s.args ?? {}),
        fromState: cloneJsonValue(prev),
        resultingState: next,
        changedFields: computeStateDiff(prev, next),
        invariantOk: i < raw.witness.steps.length - 1,
        violatedInvariantId: i === raw.witness.steps.length - 1 ? raw.witness.violatedInvariantId : null,
      });
      prev = next;
    }
    witness = {
      violatedInvariantId: raw.witness.violatedInvariantId,
      stepCount: steps.length,
      initialState,
      actions,
      states,
      steps,
    };
  }

  const compilerVersion = isPlainObject(manifest.compiler)
    ? `${manifest.compiler.name ?? 'blood'} ${manifest.compiler.version ?? 'unknown'}${manifest.compiler.commit ? ` (${manifest.compiler.commit})` : ''}`
    : String(manifest.compilerRevision ?? 'unknown');

  const verifyVersion = isPlainObject(manifest.verifyLibrary)
    ? `pkg/${manifest.verifyLibrary.name ?? 'verify'} ${manifest.verifyLibrary.version ?? 'unknown'}`
    : null;

  const model = {
    id: descriptor.id,
    revision: descriptor.revision,
    variant: descriptor.variant,
    sourceSha256: descriptor.sourceDigest,
    sourceText: null,
    assumptions: [],
    initialState: cloneJsonValue(descriptor.initialState),
    finiteDomains: cloneJsonValue(descriptor.finiteParameters ?? {}),
    invariants: Array.isArray(descriptor.invariantIds) ? [...descriptor.invariantIds] : [],
    actions: Array.isArray(descriptor.actionOrder) ? [...descriptor.actionOrder] : [],
  };
  if (typeof descriptor.name === 'string') model.name = descriptor.name;
  if (typeof descriptor.semanticsVersion === 'string') model.semanticsVersion = descriptor.semanticsVersion;
  if (typeof descriptor.sourcePath === 'string') model.sourcePath = descriptor.sourcePath;
  if (isPlainObject(descriptor.sourceFiles)) model.sourceFiles = cloneJsonValue(descriptor.sourceFiles);

  const engine = {
    engineId: raw.provenance?.engineMode === 'blood-wasm' ? 'al9-mode-a-wasm' : `legacy-${raw.provenance?.engineMode ?? 'unknown'}`,
    compilerVersion,
    verifyVersion,
    buildId: `legacy:${buildHash}`,
    wasmSha256,
    vfsSha256: null,
    abi: manifest.abiVersion ?? 'an-r01-legacy-v1',
  };
  if (Array.isArray(manifest.flags)) engine.flags = [...manifest.flags];
  if (typeof manifest.dependencyLockDigest === 'string') engine.dependencyLockDigest = manifest.dependencyLockDigest;
  if (typeof manifest.wasmBytes === 'number') engine.wasmBytes = manifest.wasmBytes;
  if (Array.isArray(manifest.imports)) engine.hostImportsCount = manifest.imports.length;

  const rawLimits = raw.report.limits ?? {};
  const limits = {
    maxStates: rawLimits.maxStates ?? 100000,
    maxEdges: rawLimits.maxExaminedEdges ?? rawLimits.maxEdges ?? 1000000,
    maxDepth: rawLimits.maxDepth ?? 64,
    maxSteps: null,
    maxBytes: rawLimits.maxMemoryBytes ?? 64 * 1024 * 1024,
    maxAllocs: null,
    wallTimeMs: rawLimits.maxWallTimeMs ?? 5000,
  };

  const report = {
    verdict: raw.report.verdict,
    terminationReason: normalizeLegacyTerminationReason(raw.report.terminationReason, raw.report.verdict),
    discoveredStates: raw.report.counts?.discoveredStates ?? 0,
    examinedEdges: raw.report.counts?.examinedEdges ?? 0,
    maxStateDepth: raw.report.counts?.maxDepth ?? 0,
    rawVerifyDepth: raw.nonDeterministicObservation?.rawVerifyDepth ?? null,
    witnessDigest: null,
    violatedInvariantId: witness ? witness.violatedInvariantId : null,
  };

  const core = {
    schema: EVIDENCE_BUNDLE_SCHEMA,
    mode: MODES.CURATED_WASM,
    model,
    engine,
    limits,
    report,
    witness,
  };

  const digests = await computeBundleDigests(core);
  core.report.witnessDigest = digests.witnessDigest;

  const nonDeterministicObservation = {
    ...(isPlainObject(raw.nonDeterministicObservation) ? cloneJsonValue(raw.nonDeterministicObservation) : {}),
    legacyImport: {
      adapted: true,
      originalSchema: raw.schema,
      originalDigests: {
        descriptorDigest: descHash,
        buildDigest: buildHash,
        reportDigest: reportHash,
        witnessDigest: witnessHash,
      },
      notice: `Adapted from legacy ${raw.schema} format; original RFC 8785 digests verified prior to conversion.`,
    },
  };

  return {
    ok: true,
    legacyAdapted: true,
    originalSchema: raw.schema,
    originalDigests: {
      descriptorDigest: descHash,
      buildDigest: buildHash,
      reportDigest: reportHash,
      witnessDigest: witnessHash,
    },
    bundle: {
      ...core,
      digests,
      nonDeterministicObservation,
    },
  };
}

/**
 * Verify and adapt an legacy `an-r01.portable-artifact.v1` browser export.
 */
async function adaptAnR01BrowserArtifact(raw) {
  const errors = [];
  for (const key of ['descriptor', 'buildManifest', 'report']) {
    if (!isPlainObject(raw[key])) {
      errors.push({ code: 'MISSING_FIELD', path: `$.${key}`, message: `Legacy v0 portable-artifact bundle missing '${key}'.` });
    }
  }
  if (errors.length > 0) return { ok: false, status: 'SCHEMA_REJECTED', errors };

  if (raw.report.verdict === 'PASS' && raw.witness !== null) {
    return {
      ok: false,
      status: 'SCHEMA_REJECTED',
      errors: [{ code: 'FABRICATED_PASS_WITNESS', path: '$.witness', message: 'Legacy PASS bundle cannot carry a witness.' }],
    };
  }

  const { descriptorDigest: declaredDescDigest, ...cleanDescriptor } = raw.descriptor;
  const { buildDigest: declaredBuildDigest, ...cleanBuild } = raw.buildManifest;
  const descHash = (await canonicalHash(cleanDescriptor)).digest;
  const buildHash = (await canonicalHash(cleanBuild)).digest;
  const reportHash = (await canonicalHash(raw.report)).digest;
  const witnessHash = raw.witness ? (await canonicalHash(raw.witness)).digest : null;

  if (
    (declaredDescDigest && declaredDescDigest !== descHash) ||
    (declaredBuildDigest && declaredBuildDigest !== buildHash) ||
    raw.report.descriptorDigest !== descHash ||
    raw.report.buildDigest !== buildHash ||
    (raw.witness && raw.report.witnessDigest !== witnessHash)
  ) {
    return {
      ok: false,
      status: 'DIGEST_REJECTED',
      errors: [{
        code: 'DIGEST_MISMATCH',
        path: '$.report',
        message: 'Legacy v0 portable-artifact failed original RFC 8785 digest verification.',
      }],
    };
  }

  let witness = null;
  if (raw.witness) {
    const initialState = cloneJsonValue(raw.witness.initialState ?? raw.descriptor.initialState ?? {});
    const rawSteps = Array.isArray(raw.witness.steps) ? raw.witness.steps : [];
    const states = [initialState];
    const actions = [];
    const steps = [];
    let prev = initialState;
    for (let i = 0; i < rawSteps.length; i++) {
      const s = rawSteps[i];
      const next = cloneJsonValue(s.resultingState ?? s.state ?? {});
      const act = s.action;
      actions.push(act);
      states.push(next);
      steps.push({
        index: s.index ?? i + 1,
        action: act,
        args: cloneJsonValue(s.args ?? {}),
        fromState: cloneJsonValue(prev),
        resultingState: next,
        changedFields: computeStateDiff(prev, next),
        invariantOk: i < rawSteps.length - 1,
        violatedInvariantId: i === rawSteps.length - 1 ? (raw.witness.violatedInvariantId ?? raw.witness.invariant ?? 'invariant') : null,
      });
      prev = next;
    }
    witness = {
      violatedInvariantId: raw.witness.violatedInvariantId ?? raw.witness.invariant ?? 'invariant',
      stepCount: steps.length,
      initialState,
      actions,
      states,
      steps,
    };
  }

  const compiler = raw.buildManifest.compiler;
  const compilerVersion = isPlainObject(compiler)
    ? `${compiler.name ?? 'blood'} ${compiler.version ?? 'unknown'}${compiler.commit ? ` (${compiler.commit})` : ''}`
    : 'blood 0.0.24';

  const model = {
    id: cleanDescriptor.id,
    revision: cleanDescriptor.revision,
    variant: cleanDescriptor.variant,
    sourceSha256: cleanDescriptor.sourceDigest,
    sourceText: null,
    assumptions: [],
    initialState: cloneJsonValue(cleanDescriptor.initialState),
    finiteDomains: cloneJsonValue(cleanDescriptor.finiteParameters ?? {}),
    invariants: Array.isArray(cleanDescriptor.invariantIds) ? [...cleanDescriptor.invariantIds] : [],
    actions: Array.isArray(cleanDescriptor.actionOrder) ? [...cleanDescriptor.actionOrder] : [],
  };

  const engine = {
    engineId: 'al9-mode-a-wasm',
    compilerVersion,
    verifyVersion: isPlainObject(cleanBuild.verifyLibrary)
      ? `pkg/${cleanBuild.verifyLibrary.name ?? 'verify'} ${cleanBuild.verifyLibrary.version ?? '0.1.0'}`
      : null,
    buildId: `legacy:${buildHash}`,
    wasmSha256: cleanBuild.wasmSha256,
    vfsSha256: null,
    abi: cleanBuild.abiVersion ?? 'an-r01-legacy-v1',
  };

  const limits = {
    maxStates: raw.report.limits?.maxStates ?? 100000,
    maxEdges: raw.report.limits?.maxExaminedEdges ?? raw.report.limits?.maxEdges ?? 1000000,
    maxDepth: raw.report.limits?.maxDepth ?? 64,
    maxSteps: null,
    maxBytes: raw.report.limits?.maxMemoryBytes ?? 64 * 1024 * 1024,
    maxAllocs: null,
    wallTimeMs: raw.report.limits?.maxWallTimeMs ?? 5000,
  };

  const report = {
    verdict: raw.report.verdict,
    terminationReason: normalizeLegacyTerminationReason(raw.report.terminationReason, raw.report.verdict),
    discoveredStates: raw.report.discoveredStates ?? raw.report.counts?.discoveredStates ?? 0,
    examinedEdges: raw.report.examinedEdges ?? raw.report.counts?.examinedEdges ?? 0,
    maxStateDepth: raw.report.maxStateDepth ?? raw.report.counts?.maxDepth ?? 0,
    rawVerifyDepth: raw.report.rawVerifyDepth ?? null,
    witnessDigest: null,
    violatedInvariantId: witness ? witness.violatedInvariantId : null,
  };

  const core = {
    schema: EVIDENCE_BUNDLE_SCHEMA,
    mode: MODES.CURATED_WASM,
    model,
    engine,
    limits,
    report,
    witness,
  };

  const digests = await computeBundleDigests(core);
  core.report.witnessDigest = digests.witnessDigest;

  return {
    ok: true,
    legacyAdapted: true,
    originalSchema: raw.schema,
    originalDigests: {
      descriptorDigest: descHash,
      buildDigest: buildHash,
      reportDigest: reportHash,
      witnessDigest: witnessHash,
    },
    bundle: {
      ...core,
      digests,
      nonDeterministicObservation: {
        legacyImport: {
          adapted: true,
          originalSchema: raw.schema,
          originalDigests: {
            descriptorDigest: descHash,
            buildDigest: buildHash,
            reportDigest: reportHash,
            witnessDigest: witnessHash,
          },
          notice: `Adapted from legacy ${raw.schema} format; original RFC 8785 digests verified prior to conversion.`,
        },
      },
    },
  };
}

/**
 * Verify and adapt an legacy (`an-r02.evidence-bundle.v1` or `airlock-nine.authoring-evidence.v1`) bundle.
 */
async function adaptAnR02AuthoringBundle(raw) {
  const errors = [];
  for (const key of ['compiler', 'model', 'limits', 'report', 'digests']) {
    if (!isPlainObject(raw[key])) {
      errors.push({ code: 'MISSING_FIELD', path: `$.${key}`, message: `Legacy v0 authoring bundle missing '${key}'.` });
    }
  }
  if (errors.length > 0) return { ok: false, status: 'SCHEMA_REJECTED', errors };

  if (raw.report.verdict === 'PASS' && raw.witness !== null) {
    return {
      ok: false,
      status: 'SCHEMA_REJECTED',
      errors: [{ code: 'FABRICATED_PASS_WITNESS', path: '$.witness', message: 'Legacy PASS bundle cannot carry a witness.' }],
    };
  }

  const sourceText = typeof raw.model.source === 'string' ? raw.model.source : raw.model.sourceText;
  if (typeof sourceText !== 'string' || sourceText.length === 0) {
    return {
      ok: false,
      status: 'SCHEMA_REJECTED',
      errors: [{ code: 'MISSING_SOURCE', path: '$.model.source', message: 'Legacy v0 authoring bundle missing source text.' }],
    };
  }

  // Verify original RFC 8785 digests
  const actualSourceSha = await sha256Hex(sourceText);
  const actualModelDigest = (await canonicalHash(raw.model)).digest;
  const actualWitnessDigest = raw.witness ? (await canonicalHash(raw.witness)).digest : null;
  const actualReportDigest = (await canonicalHash(raw.report)).digest;
  const coreLegacy = {
    schema: raw.schema,
    compiler: raw.compiler,
    model: raw.model,
    limits: raw.limits,
    report: raw.report,
    witness: raw.witness ?? null,
  };
  const actualBundleDigest = (await canonicalHash(coreLegacy)).digest;

  if (
    actualSourceSha !== raw.model.sourceSha256 ||
    actualSourceSha !== raw.digests.sourceSha256 ||
    actualModelDigest !== raw.digests.modelDigest ||
    actualWitnessDigest !== raw.digests.witnessDigest ||
    actualReportDigest !== raw.digests.reportDigest ||
    actualBundleDigest !== raw.digests.bundleDigest
  ) {
    return {
      ok: false,
      status: 'DIGEST_REJECTED',
      errors: [{
        code: 'DIGEST_MISMATCH',
        path: '$.digests',
        message: `Legacy ${raw.schema} bundle failed original RFC 8785 digest verification.`,
      }],
    };
  }

  let witness = null;
  if (raw.witness) {
    const initialState = cloneJsonValue(raw.witness.initialState ?? {});
    const rawSteps = Array.isArray(raw.witness.steps) ? raw.witness.steps : [];
    const states = [initialState];
    const actions = [];
    const steps = [];
    let prev = initialState;
    const violatedId = raw.witness.violatedInvariant ?? raw.witness.violatedInvariantId ?? raw.report.violatedInvariant ?? 'invariant';
    for (let i = 0; i < rawSteps.length; i++) {
      const s = rawSteps[i];
      const next = cloneJsonValue(s.toState ?? s.resultingState ?? {});
      actions.push(s.action);
      states.push(next);
      steps.push({
        index: s.stepIndex ?? s.index ?? i + 1,
        action: s.action,
        fromState: cloneJsonValue(s.fromState ?? prev),
        resultingState: next,
        changedFields: Array.isArray(s.changedFields)
          ? cloneJsonValue(s.changedFields)
          : computeStateDiff(prev, next),
        invariantOk: typeof s.invariantOk === 'boolean' ? s.invariantOk : i < rawSteps.length - 1,
        violatedInvariantId: i === rawSteps.length - 1 ? violatedId : null,
      });
      prev = next;
    }
    witness = {
      violatedInvariantId: violatedId,
      stepCount: steps.length,
      initialState,
      actions,
      states,
      steps,
    };
    if (typeof raw.witness.stateExtractionProvenance === 'string') {
      witness.provenance = raw.witness.stateExtractionProvenance;
    }
  }

  const model = {
    id: raw.model.modelId ?? raw.model.id ?? 'legacy-authored-model',
    revision: raw.model.revision ?? '1.0.0-legacy',
    variant: raw.model.variant ?? 'custom',
    sourceSha256: actualSourceSha,
    sourceText,
    assumptions: Array.isArray(raw.model.assumptions) ? [...raw.model.assumptions] : [],
    initialState: witness ? cloneJsonValue(witness.initialState) : (raw.model.initialState ? cloneJsonValue(raw.model.initialState) : {}),
    finiteDomains: cloneJsonValue(raw.model.finiteDomains ?? []),
    invariants: cloneJsonValue(raw.model.invariants ?? []),
  };
  if (typeof raw.model.title === 'string') model.title = raw.model.title;
  if (typeof raw.model.namespace === 'string') model.namespace = raw.model.namespace;
  if (typeof raw.model.entry === 'string') model.entry = raw.model.entry;
  if (Array.isArray(raw.model.actions)) model.actions = [...raw.model.actions];
  if (Array.isArray(raw.model.stateFields)) model.stateFields = cloneJsonValue(raw.model.stateFields);
  if (Array.isArray(raw.model.exclusions)) model.exclusions = [...raw.model.exclusions];

  const engine = {
    engineId: 'al9-mode-b-bir-vm',
    compilerVersion: `blood ${raw.compiler.bloodVersion ?? '0.0.24'}`,
    verifyVersion: raw.compiler.verifyVersion ? `pkg/verify ${raw.compiler.verifyVersion}` : null,
    buildId: raw.compiler.enginePhase ?? `legacy:${raw.compiler.wasmSha256.slice(0, 12)}`,
    wasmSha256: raw.compiler.wasmSha256,
    vfsSha256: raw.compiler.vfsSha256 ?? null,
    abi: raw.compiler.abi ?? 'an-r02-compiler-v1',
  };
  if (typeof raw.compiler.wasmBytes === 'number') engine.wasmBytes = raw.compiler.wasmBytes;
  if (typeof raw.compiler.vfsBytes === 'number') engine.vfsBytes = raw.compiler.vfsBytes;
  if (typeof raw.compiler.hostImportsCount === 'number') engine.hostImportsCount = raw.compiler.hostImportsCount;
  if (typeof raw.compiler.pkgVerifyMounted === 'boolean') engine.pkgVerifyMounted = raw.compiler.pkgVerifyMounted;

  const limits = {
    maxStates: raw.limits.maxStates ?? 2000,
    maxEdges: raw.limits.maxEdges ?? 10000,
    maxDepth: raw.limits.maxDepth ?? 64,
    maxSteps: raw.limits.maxSteps ?? 50000000,
    maxBytes: raw.limits.maxVmBytes ?? raw.limits.maxBytes ?? 16 * 1024 * 1024,
    maxAllocs: raw.limits.maxAllocs ?? null,
    wallTimeMs: raw.limits.wallTimeMs ?? 25000,
  };

  const counts = raw.report.counts ?? {};
  const report = {
    verdict: raw.report.verdict,
    terminationReason: normalizeLegacyTerminationReason(raw.report.terminationReason, raw.report.verdict),
    discoveredStates: counts.discovered ?? counts.discoveredStates ?? 0,
    examinedEdges: counts.examinedEdges ?? 0,
    maxStateDepth: counts.maxDepth ?? counts.maxStateDepth ?? 0,
    rawVerifyDepth: counts.rawVerifyDepth ?? null,
    witnessDigest: null,
    violatedInvariantId: witness ? witness.violatedInvariantId : null,
    vmSteps: counts.vmSteps ?? null,
  };

  const core = {
    schema: EVIDENCE_BUNDLE_SCHEMA,
    mode: MODES.AUTHORED_BIR,
    model,
    engine,
    limits,
    report,
    witness,
  };

  const digests = await computeBundleDigests(core);
  core.report.witnessDigest = digests.witnessDigest;

  const nonDeterministicObservation = {
    ...(isPlainObject(raw.nonDeterministicMeta) ? cloneJsonValue(raw.nonDeterministicMeta) : {}),
    ...(isPlainObject(raw.nonDeterministicObservation) ? cloneJsonValue(raw.nonDeterministicObservation) : {}),
    legacyImport: {
      adapted: true,
      originalSchema: raw.schema,
      originalDigests: {
        sourceSha256: actualSourceSha,
        modelDigest: actualModelDigest,
        reportDigest: actualReportDigest,
        witnessDigest: actualWitnessDigest,
        bundleDigest: actualBundleDigest,
      },
      notice: `Adapted from legacy ${raw.schema} format; original RFC 8785 digests verified prior to conversion.`,
    },
  };

  return {
    ok: true,
    legacyAdapted: true,
    originalSchema: raw.schema,
    originalDigests: {
      sourceSha256: actualSourceSha,
      modelDigest: actualModelDigest,
      reportDigest: actualReportDigest,
      witnessDigest: actualWitnessDigest,
      bundleDigest: actualBundleDigest,
    },
    bundle: {
      ...core,
      digests,
      nonDeterministicObservation,
    },
  };
}

/**
 * Adapt a recognized legacy bundle object after verifying its original digests.
 *
 * @param {object} raw
 * @returns {Promise<{ ok: boolean, legacyAdapted?: boolean, originalSchema?: string, originalDigests?: object, bundle?: object, status?: string, errors?: Array<object> }>}
 */
export async function adaptLegacyBundle(raw) {
  if (!isPlainObject(raw) || typeof raw.schema !== 'string') {
    return {
      ok: false,
      status: 'SCHEMA_REJECTED',
      errors: [{ code: 'UNKNOWN_SCHEMA_VERSION', path: '$.schema', message: 'Not a recognized legacy schema.' }],
    };
  }
  if (raw.schema === LEGACY_SCHEMAS.AN_R01_PORTABLE_EXPORT) {
    return adaptAnR01PortableExport(raw);
  }
  if (raw.schema === LEGACY_SCHEMAS.AN_R01_BROWSER_ARTIFACT) {
    return adaptAnR01BrowserArtifact(raw);
  }
  if (
    raw.schema === LEGACY_SCHEMAS.AN_R02_EVIDENCE_BUNDLE ||
    raw.schema === LEGACY_SCHEMAS.AN_R02_AUTHORING_EVIDENCE
  ) {
    return adaptAnR02AuthoringBundle(raw);
  }
  return {
    ok: false,
    status: 'SCHEMA_REJECTED',
    errors: [{
      code: 'UNKNOWN_SCHEMA_VERSION',
      path: '$.schema',
      message: `Unsupported schema '${raw.schema}'.`,
    }],
  };
}
