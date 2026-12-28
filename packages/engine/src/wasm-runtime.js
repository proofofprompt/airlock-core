// Pure freestanding WebAssembly runtime adapter for `al9-engine-v1` modules.
// Enforces 0 host imports, validates unified exports, handles WASM memory growth safely,
// and exposes verification + interactive step/check/mask + independent witness replay.

import {
  ABI_VERSION,
  DEFAULT_MAX_DEPTH,
  DEFAULT_MAX_EDGES,
  DEFAULT_MAX_STATES,
  MODEL_ROOT_MAGIC,
  OUT_BUFFER_CAPACITY_BYTES,
  REQUIRED_WASM_EXPORTS,
  UNLIMITED,
  VERDICTS,
} from "./constants.js";
import { canonicalDigest, sha256HexFromBytes } from "./jcs.js";

const decoder = new TextDecoder("utf-8", { fatal: true });

function normalizeLimit(value, fallback) {
  if (value === null || value === undefined) return fallback;
  if (value === Infinity) return UNLIMITED;
  const n = Number(value);
  if (!Number.isInteger(n) || n < 0 || n > UNLIMITED) {
    throw new RangeError(`Invalid limit value: ${value}`);
  }
  return n >>> 0;
}

export async function compileAndValidateWasm(wasmBytes, { expectedSha256 = null } = {}) {
  const bytes = wasmBytes instanceof Uint8Array ? wasmBytes : new Uint8Array(wasmBytes);
  const actualSha256 = await sha256HexFromBytes(bytes);
  if (expectedSha256 && actualSha256 !== expectedSha256) {
    const err = new Error(
      `WASM SHA-256 mismatch: expected ${expectedSha256}, got ${actualSha256}`
    );
    err.code = "WASM_DIGEST_MISMATCH";
    throw err;
  }

  const mod = await WebAssembly.compile(bytes);
  const imports = WebAssembly.Module.imports(mod);
  if (imports.length !== 0) {
    const err = new Error(
      `Zero-import policy violated: module declares ${imports.length} host import(s)`
    );
    err.code = "NONZERO_WASM_IMPORTS";
    throw err;
  }

  const exportsList = WebAssembly.Module.exports(mod)
    .map((e) => e.name)
    .sort();
  for (const req of REQUIRED_WASM_EXPORTS) {
    if (!exportsList.includes(req)) {
      const err = new Error(`Missing required al9-engine-v1 export: ${req}`);
      err.code = "MISSING_WASM_EXPORT";
      throw err;
    }
  }

  return {
    mod,
    wasmBytesLength: bytes.byteLength,
    wasmSha256: actualSha256,
    importsCount: 0,
    exportsList,
  };
}

export async function instantiateCompiledModel(compiled) {
  const inst = await WebAssembly.instantiate(compiled.mod, {});
  const ex = inst.exports;
  if (typeof ex.__wasm_call_ctors === "function") {
    ex.__wasm_call_ctors();
  }
  const magic = ex.model_root(0) >>> 0;
  if (magic !== MODEL_ROOT_MAGIC) {
    const err = new Error(
      `Invalid model_root(0) magic: 0x${magic.toString(16)} (expected 0x${MODEL_ROOT_MAGIC.toString(16)})`
    );
    err.code = "INVALID_ABI_MAGIC";
    throw err;
  }

  const initialMemoryBytes = ex.memory.buffer.byteLength;
  const metadata = readModelMetadata(inst);
  if (metadata.abiVersion !== ABI_VERSION) {
    const err = new Error(
      `Incompatible ABI version: ${metadata.abiVersion} (expected ${ABI_VERSION})`
    );
    err.code = "INCOMPATIBLE_ABI_VERSION";
    throw err;
  }

  return {
    inst,
    wasmBytesLength: compiled.wasmBytesLength,
    wasmSha256: compiled.wasmSha256,
    importsCount: compiled.importsCount,
    exportsList: compiled.exportsList,
    initialMemoryBytes,
    initialMemoryPages: initialMemoryBytes / 65536,
    metadata,
  };
}

export async function instantiateModel(wasmBytes, options = {}) {
  const compiled = await compileAndValidateWasm(wasmBytes, options);
  return instantiateCompiledModel(compiled);
}

function callJsonExport(inst, cap, invoker) {
  const ex = inst.exports;
  const ptr = ex.blood_alloc(cap, 16) >>> 0;
  if (ptr === 0) {
    const err = new Error(`blood_alloc(${cap}) returned null pointer`);
    err.code = "WASM_ALLOC_FAILED";
    throw err;
  }
  try {
    const written = invoker(ex, ptr, cap);
    if (written < 0) {
      const err = new Error(`WASM JSON output buffer too small (cap=${cap}, ret=${written})`);
      err.code = "OUTPUT_BUFFER_TOO_SMALL";
      throw err;
    }
    // Always re-read ex.memory.buffer after WASM execution in case memory.grow detached old buffers.
    const rawSlice = new Uint8Array(ex.memory.buffer, ptr, written).slice();
    const rawJson = decoder.decode(rawSlice);
    return { rawJson, parsed: JSON.parse(rawJson) };
  } finally {
    ex.blood_free(ptr, cap);
  }
}

export function readModelMetadata(inst, outCap = OUT_BUFFER_CAPACITY_BYTES) {
  const { parsed } = callJsonExport(inst, outCap, (ex, ptr, cap) =>
    ex.model_metadata(ptr, cap)
  );
  return parsed;
}

export async function runModelVerification(
  instanceHandle,
  {
    maxStates = DEFAULT_MAX_STATES,
    maxEdges = DEFAULT_MAX_EDGES,
    maxDepth = DEFAULT_MAX_DEPTH,
    outCap = OUT_BUFFER_CAPACITY_BYTES,
  } = {}
) {
  const maxStatesU32 = normalizeLimit(maxStates, DEFAULT_MAX_STATES);
  const maxEdgesU32 = normalizeLimit(maxEdges, DEFAULT_MAX_EDGES);
  const maxDepthU32 = normalizeLimit(maxDepth, DEFAULT_MAX_DEPTH);

  const inst = instanceHandle.inst || instanceHandle;
  const ex = inst.exports;
  const memoryBeforeBytes = ex.memory.buffer.byteLength;

  const t0 = performance.now();
  const { rawJson, parsed } = callJsonExport(inst, outCap, (exportsObj, ptr, cap) =>
    exportsObj.model_verify_run(maxStatesU32, maxEdgesU32, maxDepthU32, ptr, cap)
  );
  const solveMs = Number((performance.now() - t0).toFixed(3));
  const memoryAfterBytes = ex.memory.buffer.byteLength;

  // Hard non-false-pass safety invariant: PASS is ONLY valid when spaceExhausted === true and terminationReason === "EXHAUSTIVE".
  let verdict = parsed.verdict;
  let terminationReason = parsed.terminationReason;
  if (
    verdict === VERDICTS.PASS &&
    (!parsed.spaceExhausted || terminationReason !== "EXHAUSTIVE")
  ) {
    verdict = VERDICTS.ERROR;
    terminationReason = "INVALID_PASS_WITHOUT_EXHAUSTION";
  }

  const deterministicPayload = {
    abiVersion: parsed.abiVersion,
    compilerVersion: parsed.compilerVersion,
    verifyLibrary: parsed.verifyLibrary,
    engine: parsed.engine,
    semantics: parsed.semantics,
    modelKey: parsed.modelKey,
    modelId: parsed.modelId,
    shortId: parsed.shortId,
    variant: parsed.variant,
    bounds: {
      maxStates: maxStatesU32 === UNLIMITED ? null : maxStatesU32,
      maxEdges: maxEdgesU32 === UNLIMITED ? null : maxEdgesU32,
      maxDepth: maxDepthU32 === UNLIMITED ? null : maxDepthU32,
    },
    verdict,
    verifyProofKind: parsed.verifyProofKind,
    terminationReason,
    discoveredStates: parsed.discoveredStates,
    examinedEdges: parsed.examinedEdges,
    maxStateDepth: parsed.maxStateDepth,
    rawVerifyDepth: parsed.rawVerifyDepth,
    spaceExhausted: parsed.spaceExhausted,
    positiveReachability: parsed.positiveReachability ?? null,
    violatedInvariantId: parsed.violatedInvariantId ?? null,
    witnessStepCount: parsed.witnessStepCount ?? null,
    witnessActions: parsed.witnessActions ?? null,
    witness: parsed.witness ?? null,
  };

  const { sha256: resultDigest } = await canonicalDigest(deterministicPayload);

  return {
    ...deterministicPayload,
    resultDigest,
    rawJson,
    // Volatile runtime metrics strictly separated from deterministic verification output & digests
    volatile: {
      solveMs,
      memoryBeforeBytes,
      memoryAfterBytes,
      memoryPagesBefore: memoryBeforeBytes / 65536,
      memoryPagesAfter: memoryAfterBytes / 65536,
      memoryDeltaBytes: memoryAfterBytes - memoryBeforeBytes,
      wasmBytesLength: instanceHandle.wasmBytesLength ?? null,
      wasmSha256: instanceHandle.wasmSha256 ?? null,
      importsCount: instanceHandle.importsCount ?? 0,
    },
  };
}

export function stepModel(inst, stateId, actionId) {
  const ex = (inst.inst || inst).exports;
  if (!Number.isInteger(stateId) || stateId < 0 || !Number.isInteger(actionId) || actionId < 0) {
    return { enabled: false, nextStateId: -1 };
  }
  const next = ex.model_step(stateId >>> 0, actionId >>> 0);
  return { enabled: next >= 0, nextStateId: next };
}

export function checkModelState(inst, stateId) {
  const ex = (inst.inst || inst).exports;
  if (!Number.isInteger(stateId) || stateId < 0) {
    return { validDomain: false, holds: false, code: -1 };
  }
  const code = ex.model_check_state(stateId >>> 0);
  return {
    validDomain: code !== -1,
    holds: code === 1,
    code,
  };
}

export function getModelActionsMask(inst, stateId, actionOrder = []) {
  const ex = (inst.inst || inst).exports;
  if (!Number.isInteger(stateId) || stateId < 0) {
    return { mask: 0, enabledActionIds: [], enabledActions: [] };
  }
  const mask = ex.model_actions_mask(stateId >>> 0) >>> 0;
  const enabledActionIds = [];
  const enabledActions = [];
  for (let i = 0; i < 32; i++) {
    if ((mask & (1 << i)) !== 0) {
      enabledActionIds.push(i);
      if (actionOrder[i] !== undefined) {
        enabledActions.push(actionOrder[i]);
      }
    }
  }
  return { mask, enabledActionIds, enabledActions };
}

export function replayActionsInWasm(
  instanceHandle,
  { initialStateId = 0, actions = [] } = {}
) {
  const inst = instanceHandle.inst || instanceHandle;
  const metadata = instanceHandle.metadata || readModelMetadata(inst);
  const actionOrder = metadata.actionOrder || [];

  const initCheck = checkModelState(inst, initialStateId);
  if (!initCheck.validDomain) {
    return {
      valid: false,
      error: `Invalid initialStateId: ${initialStateId}`,
      violated: false,
      violatedAtStep: null,
      finalStateId: null,
      steps: [],
    };
  }

  let currentStateId = initialStateId;
  let violated = !initCheck.holds;
  let violatedAtStep = violated ? 0 : null;

  const initMask = getModelActionsMask(inst, currentStateId, actionOrder);
  const steps = [
    {
      step: 0,
      action: null,
      actionId: null,
      stateId: currentStateId,
      invariantHolds: initCheck.holds,
      enabledActionsMask: initMask.mask,
      enabledActions: initMask.enabledActions,
    },
  ];

  for (let i = 0; i < actions.length; i++) {
    const rawAct = actions[i];
    const actionId =
      typeof rawAct === "number" ? rawAct : actionOrder.indexOf(rawAct);
    const actionName =
      typeof rawAct === "string" ? rawAct : actionOrder[actionId] ?? null;

    if (!Number.isInteger(actionId) || actionId < 0 || actionId >= actionOrder.length) {
      return {
        valid: false,
        error: `Unknown action at step ${i + 1}: ${String(rawAct)}`,
        violated,
        violatedAtStep,
        finalStateId: currentStateId,
        steps,
      };
    }

    const maskBefore = getModelActionsMask(inst, currentStateId, actionOrder);
    const stepRes = stepModel(inst, currentStateId, actionId);
    const bitEnabled = (maskBefore.mask & (1 << actionId)) !== 0;

    if (!stepRes.enabled || !bitEnabled) {
      return {
        valid: false,
        error: `Disabled transition at step ${i + 1}: action "${actionName}" (id=${actionId}) from stateId=${currentStateId}`,
        violated,
        violatedAtStep,
        finalStateId: currentStateId,
        steps,
      };
    }

    currentStateId = stepRes.nextStateId;
    const chk = checkModelState(inst, currentStateId);
    if (!chk.validDomain) {
      return {
        valid: false,
        error: `Transition produced out-of-domain stateId=${currentStateId} at step ${i + 1}`,
        violated,
        violatedAtStep,
        finalStateId: currentStateId,
        steps,
      };
    }
    if (!chk.holds && !violated) {
      violated = true;
      violatedAtStep = i + 1;
    }

    const maskAfter = getModelActionsMask(inst, currentStateId, actionOrder);
    steps.push({
      step: i + 1,
      action: actionName,
      actionId,
      stateId: currentStateId,
      invariantHolds: chk.holds,
      enabledActionsMask: maskAfter.mask,
      enabledActions: maskAfter.enabledActions,
    });
  }

  return {
    valid: true,
    error: null,
    modelKey: metadata.modelKey,
    modelId: metadata.modelId,
    variant: metadata.variant,
    stepCount: actions.length,
    violated,
    violatedAtStep,
    finalStateId: currentStateId,
    steps,
  };
}
