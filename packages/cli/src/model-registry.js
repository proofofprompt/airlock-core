/**
 * Curated Mode A model registry, WASM loader, bijective state codecs (M0-M3),
 * evidence bundle builder, and trusted build provider for `@al9/cli`.
 *
 * Zero network calls, zero third-party dependencies.
 */

import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  DEFAULT_MAX_DEPTH,
  DEFAULT_MAX_EDGES,
  DEFAULT_MAX_STATES,
  DEFAULT_WALL_TIME_MS,
  HARD_WASM_MEMORY_BYTES,
  UNLIMITED,
  instantiateModel,
  runModelVerification,
} from "../../engine/src/index.js";
import {
  MODES,
  VERDICTS,
  createEvidenceBundle,
  createWasmStepAdapter,
} from "../../evidence/src/index.js";
import { normalizeTerminationReason } from "./constants.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
export const ENGINE_PACKAGE_DIR = resolve(__dirname, "../../engine");
export const MODELS_MANIFEST_PATH = resolve(ENGINE_PACKAGE_DIR, "dist/models-manifest.json");

let cachedManifest = null;

/**
 * Load the bundled `models-manifest.json` from `@al9/engine`.
 *
 * @returns {object}
 */
export function loadModelsManifest() {
  if (!cachedManifest) {
    cachedManifest = JSON.parse(readFileSync(MODELS_MANIFEST_PATH, "utf8"));
  }
  return cachedManifest;
}

/**
 * List all curated Mode A model keys in manifest order.
 *
 * @returns {string[]}
 */
export function listCuratedModelKeys() {
  return loadModelsManifest().models.map((m) => m.modelKey);
}

/**
 * Look up a curated model descriptor by `modelKey`.
 *
 * @param {string} modelKey
 * @returns {object | null}
 */
export function getModelDescriptor(modelKey) {
  const manifest = loadModelsManifest();
  return manifest.models.find((m) => m.modelKey === modelKey) ?? null;
}

/**
 * Look up a curated model descriptor by `wasmSha256`.
 *
 * @param {string} wasmSha256
 * @returns {object | null}
 */
export function getModelDescriptorByWasmSha256(wasmSha256) {
  const manifest = loadModelsManifest();
  return manifest.models.find((m) => m.wasmSha256 === wasmSha256) ?? null;
}

/**
 * Instantiate a curated Mode A WASM model with SHA-256 verification.
 *
 * @param {object} descriptor
 */
export async function loadCuratedModelInstance(descriptor) {
  const wasmAbsPath = resolve(ENGINE_PACKAGE_DIR, descriptor.wasmPath);
  const wasmBytes = readFileSync(wasmAbsPath);
  return instantiateModel(wasmBytes, {
    expectedSha256: descriptor.wasmSha256,
  });
}

// ---------------------------------------------------------------------------
// Exact Bijective State Codecs Matching Blood `m0_core` .. `m3_core`
// ---------------------------------------------------------------------------

function encodeM0State(s) {
  if (typeof s?.inner !== "boolean" || typeof s?.outer !== "boolean") {
    throw new Error(`Invalid M0 state object: ${JSON.stringify(s)}`);
  }
  return (s.inner ? 2 : 0) | (s.outer ? 1 : 0);
}

function decodeM0State(id, includeCode) {
  if (!Number.isInteger(id) || id < 0 || id > 3) {
    throw new Error(`Invalid M0 stateId: ${id}`);
  }
  const inner = (id & 2) !== 0;
  const outer = (id & 1) !== 0;
  if (includeCode) {
    const code = inner ? (outer ? "11" : "10") : outer ? "01" : "00";
    return { code, inner, outer };
  }
  return { inner, outer };
}

function encodeM1State(s) {
  const rem = s?.remainingUnits;
  const rel = s?.releasedUnits;
  const ref = s?.refundedUnits;
  if (
    !Number.isInteger(rem) ||
    rem < 0 ||
    rem > 2 ||
    !Number.isInteger(rel) ||
    rel < 0 ||
    rel > 2 ||
    !Number.isInteger(ref) ||
    ref < 0 ||
    ref > 2 ||
    typeof s?.released !== "boolean" ||
    typeof s?.refunded !== "boolean"
  ) {
    throw new Error(`Invalid M1 state object: ${JSON.stringify(s)}`);
  }
  const remIdx = 2 - rem;
  const relB = s.released ? 1 : 0;
  const refB = s.refunded ? 1 : 0;
  return (((remIdx * 3 + rel) * 3 + ref) * 2 + relB) * 2 + refB;
}

function decodeM1State(id) {
  if (!Number.isInteger(id) || id < 0 || id >= 108) {
    throw new Error(`Invalid M1 stateId: ${id}`);
  }
  let x = id;
  const refB = x % 2;
  x = Math.floor(x / 2);
  const relB = x % 2;
  x = Math.floor(x / 2);
  const refU = x % 3;
  x = Math.floor(x / 3);
  const relU = x % 3;
  x = Math.floor(x / 3);
  const remIdx = x;
  return {
    remainingUnits: 2 - remIdx,
    releasedUnits: relU,
    refundedUnits: refU,
    released: relB !== 0,
    refunded: refB !== 0,
  };
}

function encodeActor(v, nullable = false) {
  if (v === null && nullable) return 0;
  if (v === "A") return nullable ? 1 : 0;
  if (v === "B") return nullable ? 2 : 1;
  throw new Error(`Invalid M2 authority/actor value: ${JSON.stringify(v)}`);
}

function decodeOptActor(idx) {
  if (idx === 0) return null;
  if (idx === 1) return "A";
  if (idx === 2) return "B";
  throw new Error(`Invalid M2 optActor index: ${idx}`);
}

function encodeM2State(s) {
  const slot = s?.slot;
  const unlockSlot = s?.unlockSlot;
  if (
    !Number.isInteger(slot) ||
    slot < 0 ||
    slot > 4 ||
    !Number.isInteger(unlockSlot) ||
    unlockSlot < 2 ||
    unlockSlot > 4 ||
    typeof s?.withdrawn !== "boolean"
  ) {
    throw new Error(`Invalid M2 state object: ${JSON.stringify(s)}`);
  }
  const unlockI = unlockSlot - 2;
  const authI = encodeActor(s.authority, false);
  const wI = s.withdrawn ? 1 : 0;
  const waI = encodeActor(s.withdrawnActor, true);
  const wauI = encodeActor(s.withdrawnAuthority, true);
  const wsI = s.withdrawnSlot === null ? 0 : s.withdrawnSlot + 1;
  const wuI = s.withdrawnUnlockSlot === null ? 0 : s.withdrawnUnlockSlot - 1;
  return (
    ((((((slot * 3 + unlockI) * 2 + authI) * 2 + wI) * 3 + waI) * 3 + wauI) * 6 + wsI) * 4 + wuI
  );
}

function decodeM2State(id) {
  if (!Number.isInteger(id) || id < 0 || id >= 12960) {
    throw new Error(`Invalid M2 stateId: ${id}`);
  }
  let x = id;
  const wuI = x % 4;
  x = Math.floor(x / 4);
  const wsI = x % 6;
  x = Math.floor(x / 6);
  const wauI = x % 3;
  x = Math.floor(x / 3);
  const waI = x % 3;
  x = Math.floor(x / 3);
  const wI = x % 2;
  x = Math.floor(x / 2);
  const authI = x % 2;
  x = Math.floor(x / 2);
  const unlockI = x % 3;
  x = Math.floor(x / 3);
  const slotI = x;
  return {
    slot: slotI,
    unlockSlot: unlockI + 2,
    authority: authI === 0 ? "A" : "B",
    withdrawn: wI !== 0,
    withdrawnActor: decodeOptActor(waI),
    withdrawnAuthority: decodeOptActor(wauI),
    withdrawnSlot: wsI === 0 ? null : wsI - 1,
    withdrawnUnlockSlot: wuI === 0 ? null : wuI + 1,
  };
}

const M3_MEMBER_SETS = [
  ["A", "B", "C"],
  ["B", "C", "D"],
  ["A", "C", "D"],
  ["A", "B", "D"],
];

const M3_STATUSES = ["Live", "Cancelled", "Executed"];

function encodeM3Members(members, nullable = false) {
  if (members === null) {
    if (!nullable) throw new Error("M3 members cannot be null");
    return 0;
  }
  if (!Array.isArray(members) || members.length !== 3) {
    throw new Error(`Invalid M3 members array: ${JSON.stringify(members)}`);
  }
  const key = members.join(",");
  for (let i = 0; i < M3_MEMBER_SETS.length; i++) {
    if (M3_MEMBER_SETS[i].join(",") === key) {
      return nullable ? i + 1 : i;
    }
  }
  throw new Error(`Unknown M3 member set: ${JSON.stringify(members)}`);
}

function encodeOptEpoch(v) {
  if (v === null) return 0;
  if (v === 0) return 1;
  if (v === 1) return 2;
  throw new Error(`Invalid M3 optEpoch: ${JSON.stringify(v)}`);
}

function decodeOptEpoch(idx) {
  if (idx === 0) return null;
  return idx - 1;
}

function encodeM3State(s) {
  if (s?.epoch !== 0 && s?.epoch !== 1) {
    throw new Error(`Invalid M3 epoch: ${JSON.stringify(s?.epoch)}`);
  }
  const statusIdx = M3_STATUSES.indexOf(s?.status);
  if (statusIdx < 0) {
    throw new Error(`Invalid M3 status: ${JSON.stringify(s?.status)}`);
  }
  let x = s.epoch;
  x = x * 4 + encodeM3Members(s.members, false);
  x = x * 3 + statusIdx;
  x = x * 3 + encodeOptEpoch(s.voteEpochA);
  x = x * 3 + encodeOptEpoch(s.voteEpochB);
  x = x * 3 + encodeOptEpoch(s.voteEpochC);
  x = x * 3 + encodeOptEpoch(s.voteEpochD);
  x = x * 3 + encodeOptEpoch(s.execEpoch);
  x = x * 5 + encodeM3Members(s.execMembers, true);
  x = x * 3 + encodeOptEpoch(s.execVoteEpochA);
  x = x * 3 + encodeOptEpoch(s.execVoteEpochB);
  x = x * 3 + encodeOptEpoch(s.execVoteEpochC);
  x = x * 3 + encodeOptEpoch(s.execVoteEpochD);
  return x;
}

function decodeM3State(id) {
  if (!Number.isInteger(id) || id < 0 || id >= 2361960) {
    throw new Error(`Invalid M3 stateId: ${id}`);
  }
  let x = id;
  const evd = x % 3;
  x = Math.floor(x / 3);
  const evc = x % 3;
  x = Math.floor(x / 3);
  const evb = x % 3;
  x = Math.floor(x / 3);
  const eva = x % 3;
  x = Math.floor(x / 3);
  const em = x % 5;
  x = Math.floor(x / 5);
  const ee = x % 3;
  x = Math.floor(x / 3);
  const vd = x % 3;
  x = Math.floor(x / 3);
  const vc = x % 3;
  x = Math.floor(x / 3);
  const vb = x % 3;
  x = Math.floor(x / 3);
  const va = x % 3;
  x = Math.floor(x / 3);
  const st = x % 3;
  x = Math.floor(x / 3);
  const mem = x % 4;
  x = Math.floor(x / 4);
  const ep = x;
  return {
    epoch: ep,
    members: [...M3_MEMBER_SETS[mem]],
    status: M3_STATUSES[st],
    voteEpochA: decodeOptEpoch(va),
    voteEpochB: decodeOptEpoch(vb),
    voteEpochC: decodeOptEpoch(vc),
    voteEpochD: decodeOptEpoch(vd),
    execEpoch: decodeOptEpoch(ee),
    execMembers: em === 0 ? null : [...M3_MEMBER_SETS[em - 1]],
    execVoteEpochA: decodeOptEpoch(eva),
    execVoteEpochB: decodeOptEpoch(evb),
    execVoteEpochC: decodeOptEpoch(evc),
    execVoteEpochD: decodeOptEpoch(evd),
  };
}

/**
 * Create a WASM step/check adapter for any curated Mode A model (M0-M3).
 *
 * @param {object} descriptor
 * @param {object} instanceHandle
 * @param {{ includeM0Code?: boolean, invariantId?: string }} [opts]
 */
export function createCuratedWasmDriver(descriptor, instanceHandle, opts = {}) {
  const actionOrder = descriptor.actionOrder;
  const defaultInvariantId =
    opts.invariantId ??
    descriptor.expectedOutcome?.violatedInvariantId ??
    descriptor.invariants?.[0]?.id ??
    "invariant_violation";

  const includeM0Code = opts.includeM0Code !== false;

  let encodeState;
  let decodeState;
  switch (descriptor.shortId) {
    case "M0":
      encodeState = encodeM0State;
      decodeState = (id) => decodeM0State(id, includeM0Code);
      break;
    case "M1":
      encodeState = encodeM1State;
      decodeState = decodeM1State;
      break;
    case "M2":
      encodeState = encodeM2State;
      decodeState = decodeM2State;
      break;
    case "M3":
      encodeState = encodeM3State;
      decodeState = decodeM3State;
      break;
    default:
      throw new Error(`Unsupported curated model family: ${descriptor.shortId}`);
  }

  return createWasmStepAdapter({
    model_step: instanceHandle.inst.exports.model_step,
    model_check_state: instanceHandle.inst.exports.model_check_state,
    encodeState,
    decodeState,
    encodeAction: (actionName) => actionOrder.indexOf(actionName),
    invariantId: defaultInvariantId,
  });
}

/**
 * Build a canonical `al9.evidence-bundle.v1` bundle from a curated Mode A verification run.
 *
 * @param {{
 *   descriptor: object,
 *   verification: object,
 *   limits: { maxStates: number, maxEdges: number, maxDepth: number, timeoutMs: number },
 *   exportedAtUtc?: string
 * }} params
 */
export async function buildCuratedEvidenceBundle({
  descriptor,
  verification,
  limits,
  exportedAtUtc = new Date().toISOString(),
}) {
  const manifest = loadModelsManifest();
  const terminationReason = normalizeTerminationReason(
    verification.terminationReason,
    verification.verdict
  );

  const report = {
    verdict: verification.verdict,
    terminationReason,
    discoveredStates: verification.discoveredStates,
    examinedEdges: verification.examinedEdges,
    maxStateDepth: verification.maxStateDepth,
    rawVerifyDepth: verification.rawVerifyDepth,
  };
  if (verification.verdict === VERDICTS.FAIL && verification.violatedInvariantId) {
    report.violatedInvariantId = verification.violatedInvariantId;
  }

  let witness = null;
  if (verification.verdict === VERDICTS.FAIL && verification.witness) {
    const rawSteps = verification.witness.steps ?? [];
    witness = {
      violatedInvariantId:
        verification.witness.violatedInvariantId ?? verification.violatedInvariantId,
      stepCount: verification.witness.stepCount ?? verification.witnessStepCount,
      initialState: verification.witness.initialState,
      actions: verification.witness.actions ?? verification.witnessActions,
      states: rawSteps.map((s) => s.state),
      steps: rawSteps.slice(1).map((s) => ({
        index: s.step,
        action: s.action,
        resultingState: s.state,
      })),
    };
  }

  const normalizedLimits = {
    maxStates: limits.maxStates ?? DEFAULT_MAX_STATES,
    maxEdges: limits.maxEdges ?? DEFAULT_MAX_EDGES,
    maxDepth: limits.maxDepth === null || limits.maxDepth === undefined ? UNLIMITED : limits.maxDepth,
    maxSteps: null,
    maxBytes: descriptor.memoryLimits?.maxBytes ?? HARD_WASM_MEMORY_BYTES,
    maxAllocs: null,
    wallTimeMs: limits.timeoutMs ?? DEFAULT_WALL_TIME_MS,
  };

  return createEvidenceBundle({
    mode: MODES.CURATED_WASM,
    model: {
      id: descriptor.modelId,
      revision: manifest.engineVersion ?? "1.0.0",
      variant: descriptor.variant,
      sourceSha256: descriptor.sourceBundleSha256,
      assumptions: descriptor.assumptions ?? [],
      initialState: descriptor.initialState,
      finiteDomains: descriptor.finiteDomains,
      invariants: (descriptor.invariants ?? []).map((inv) => ({
        id: inv.id,
        expression: inv.formula,
        description: inv.description,
      })),
      actions: descriptor.actionOrder,
    },
    engine: {
      engineId: "al9-mode-a-wasm",
      compilerVersion: verification.compilerVersion,
      verifyVersion: verification.verifyLibrary,
      buildId: descriptor.modelKey,
      wasmSha256: descriptor.wasmSha256,
      vfsSha256: null,
      abi: verification.abiVersion,
      hostImportsCount: descriptor.hostImports ?? 0,
    },
    limits: normalizedLimits,
    report,
    witness,
    nonDeterministicObservation: {
      solveMs: verification.volatile.solveMs,
      memoryAfterBytes: verification.volatile.memoryAfterBytes,
      exportedAtUtc,
    },
  });
}

/**
 * Create a trusted-build resolver function for `verifyModeABundle` backed by
 * the installed `@al9/engine` curated WASM binaries (SHA-256 verified on load).
 */
export function createInstalledTrustedBuildResolver() {
  const instanceCache = new Map();

  async function getHandle(descriptor) {
    if (!instanceCache.has(descriptor.modelKey)) {
      const handle = await loadCuratedModelInstance(descriptor);
      instanceCache.set(descriptor.modelKey, handle);
    }
    return instanceCache.get(descriptor.modelKey);
  }

  /**
   * Pre-resolve and return an async trusted build lookup for a validated bundle.
   *
   * @param {object} bundle
   */
  return async function resolveTrustedBuildForBundle(bundle) {
    const wasmSha256 = bundle?.engine?.wasmSha256;
    if (typeof wasmSha256 !== "string") return null;

    const descriptor = getModelDescriptorByWasmSha256(wasmSha256);
    if (!descriptor) return null;

    // Enforce model identity consistency against installed curated descriptor
    if (bundle.model?.id !== descriptor.modelId) return null;
    if (bundle.model?.variant !== descriptor.variant) return null;
    if (bundle.engine?.buildId && bundle.engine.buildId !== descriptor.modelKey) return null;

    const handle = await getHandle(descriptor);
    const includeM0Code =
      descriptor.shortId === "M0" &&
      bundle.model?.initialState != null &&
      Object.prototype.hasOwnProperty.call(bundle.model.initialState, "code");

    const wasmDriver = createCuratedWasmDriver(descriptor, handle, {
      includeM0Code,
      invariantId: bundle.witness?.violatedInvariantId ?? descriptor.expectedOutcome?.violatedInvariantId,
    });

    const runVerificationWithBundleLimits = async (b) => {
      const fresh = await runModelVerification(handle, {
        maxStates: b.limits?.maxStates ?? DEFAULT_MAX_STATES,
        maxEdges: b.limits?.maxEdges ?? DEFAULT_MAX_EDGES,
        maxDepth: b.limits?.maxDepth ?? DEFAULT_MAX_DEPTH,
      });
      return {
        verdict: fresh.verdict,
        terminationReason: normalizeTerminationReason(fresh.terminationReason, fresh.verdict),
        discoveredStates: fresh.discoveredStates,
        examinedEdges: fresh.examinedEdges,
        maxStateDepth: fresh.maxStateDepth,
        witness: fresh.witness
          ? {
              stepCount: fresh.witnessStepCount,
              actions: fresh.witnessActions,
            }
          : null,
      };
    };

    return {
      buildDigest: bundle.digests.buildDigest,
      wasmSha256: descriptor.wasmSha256,
      modelId: descriptor.modelId,
      variant: descriptor.variant,
      label: `${descriptor.modelKey} (${descriptor.modelId})`,
      wasmDriver,
      runFullExploration: runVerificationWithBundleLimits,
      runBfsShortestPath: runVerificationWithBundleLimits,
    };
  };
}
