/**
 * Curated Mode A model registry, WASM loader, bijective state codecs (M0-M7),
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

function encodeM4State(s) {
  const slot = s?.slot;
  const claimed = s?.claimed;
  if (
    !Number.isInteger(slot) ||
    slot < 0 ||
    slot > 3 ||
    !Number.isInteger(claimed) ||
    claimed < 0 ||
    claimed > 3 ||
    typeof s?.revoked !== "boolean" ||
    typeof s?.claimedBeforeCliff !== "boolean"
  ) {
    throw new Error(`Invalid M4 state object: ${JSON.stringify(s)}`);
  }
  const revI = s.revoked ? 1 : 0;
  let varI;
  if (s.vestedAtRevocation === null) {
    varI = 0;
  } else if (Number.isInteger(s.vestedAtRevocation) && s.vestedAtRevocation >= 0 && s.vestedAtRevocation <= 3) {
    varI = s.vestedAtRevocation + 1;
  } else {
    throw new Error(`Invalid M4 vestedAtRevocation: ${JSON.stringify(s.vestedAtRevocation)}`);
  }
  const cbcI = s.claimedBeforeCliff ? 1 : 0;
  return (((slot * 4 + claimed) * 2 + revI) * 5 + varI) * 2 + cbcI;
}

function decodeM4State(id) {
  if (!Number.isInteger(id) || id < 0 || id >= 320) {
    throw new Error(`Invalid M4 stateId: ${id}`);
  }
  let x = id;
  const cbcI = x % 2;
  x = Math.floor(x / 2);
  const varI = x % 5;
  x = Math.floor(x / 5);
  const revI = x % 2;
  x = Math.floor(x / 2);
  const claimedI = x % 4;
  x = Math.floor(x / 4);
  const slotI = x;
  return {
    slot: slotI,
    claimed: claimedI,
    revoked: revI !== 0,
    vestedAtRevocation: varI === 0 ? null : varI - 1,
    claimedBeforeCliff: cbcI !== 0,
  };
}

const M5_PHASES = ["Pending", "Voting", "Queued", "Executed", "Cancelled", "Expired"];

function encodeM5State(s) {
  const phaseI = M5_PHASES.indexOf(s?.phase);
  if (
    phaseI < 0 ||
    !Number.isInteger(s?.votes) ||
    s.votes < 0 ||
    s.votes > 2 ||
    typeof s?.queuedFlag !== "boolean" ||
    typeof s?.cancelled !== "boolean" ||
    typeof s?.expired !== "boolean" ||
    typeof s?.executed !== "boolean" ||
    !Number.isInteger(s?.execCount) ||
    s.execCount < 0 ||
    s.execCount > 2
  ) {
    throw new Error(`Invalid M5 state object: ${JSON.stringify(s)}`);
  }
  const qI = s.queuedFlag ? 1 : 0;
  const cI = s.cancelled ? 1 : 0;
  const expI = s.expired ? 1 : 0;
  const exeI = s.executed ? 1 : 0;
  return ((((((phaseI * 3 + s.votes) * 2 + qI) * 2 + cI) * 2 + expI) * 2 + exeI) * 3) + s.execCount;
}

function decodeM5State(id) {
  if (!Number.isInteger(id) || id < 0 || id >= 864) {
    throw new Error(`Invalid M5 stateId: ${id}`);
  }
  let x = id;
  const ecI = x % 3;
  x = Math.floor(x / 3);
  const exeI = x % 2;
  x = Math.floor(x / 2);
  const expI = x % 2;
  x = Math.floor(x / 2);
  const cI = x % 2;
  x = Math.floor(x / 2);
  const qI = x % 2;
  x = Math.floor(x / 2);
  const votesI = x % 3;
  x = Math.floor(x / 3);
  const phaseI = x;
  return {
    phase: M5_PHASES[phaseI],
    votes: votesI,
    queuedFlag: qI !== 0,
    cancelled: cI !== 0,
    expired: expI !== 0,
    executed: exeI !== 0,
    execCount: ecI,
  };
}

function encodeM6OptRev(v) {
  if (v === null) return 0;
  if (v === 1 || v === 2) return v;
  throw new Error(`Invalid M6 optional revision: ${JSON.stringify(v)}`);
}

function encodeM6State(s) {
  if (
    (s?.stagedRevision !== 1 && s?.stagedRevision !== 2) ||
    typeof s?.approved !== "boolean" ||
    typeof s?.deployed !== "boolean"
  ) {
    throw new Error(`Invalid M6 state object: ${JSON.stringify(s)}`);
  }
  const srI = s.stagedRevision - 1;
  const appI = s.approved ? 1 : 0;
  const arI = encodeM6OptRev(s.approvedRevision);
  const depI = s.deployed ? 1 : 0;
  const drI = encodeM6OptRev(s.deployedRevision);
  return (((srI * 2 + appI) * 3 + arI) * 2 + depI) * 3 + drI;
}

function decodeM6State(id) {
  if (!Number.isInteger(id) || id < 0 || id >= 72) {
    throw new Error(`Invalid M6 stateId: ${id}`);
  }
  let x = id;
  const drI = x % 3;
  x = Math.floor(x / 3);
  const depI = x % 2;
  x = Math.floor(x / 2);
  const arI = x % 3;
  x = Math.floor(x / 3);
  const appI = x % 2;
  x = Math.floor(x / 2);
  const srI = x;
  return {
    stagedRevision: srI + 1,
    approved: appI !== 0,
    approvedRevision: arI === 0 ? null : arI,
    deployed: depI !== 0,
    deployedRevision: drI === 0 ? null : drI,
  };
}

function encodeM7State(s) {
  if (
    typeof s?.allowRead !== "boolean" ||
    typeof s?.allowPrivileged !== "boolean" ||
    typeof s?.cachedPrivilegedGrant !== "boolean" ||
    typeof s?.scopeRevoked !== "boolean" ||
    typeof s?.readActionExecuted !== "boolean" ||
    typeof s?.privilegedActionExecuted !== "boolean"
  ) {
    throw new Error(`Invalid M7 state object: ${JSON.stringify(s)}`);
  }
  const arI = s.allowRead ? 0 : 1;
  const apI = s.allowPrivileged ? 0 : 1;
  const cgI = s.cachedPrivilegedGrant ? 1 : 0;
  const srI = s.scopeRevoked ? 1 : 0;
  const raI = s.readActionExecuted ? 1 : 0;
  const paI = s.privilegedActionExecuted ? 1 : 0;
  return (((((arI * 2 + apI) * 2 + cgI) * 2 + srI) * 2 + raI) * 2) + paI;
}

function decodeM7State(id) {
  if (!Number.isInteger(id) || id < 0 || id >= 64) {
    throw new Error(`Invalid M7 stateId: ${id}`);
  }
  return {
    allowRead: (id & 32) === 0,
    allowPrivileged: (id & 16) === 0,
    cachedPrivilegedGrant: (id & 8) !== 0,
    scopeRevoked: (id & 4) !== 0,
    readActionExecuted: (id & 2) !== 0,
    privilegedActionExecuted: (id & 1) !== 0,
  };
}

/**
 * Create a WASM step/check adapter for any curated Mode A model (M0-M7).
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
    case "M4":
      encodeState = encodeM4State;
      decodeState = decodeM4State;
      break;
    case "M5":
      encodeState = encodeM5State;
      decodeState = decodeM5State;
      break;
    case "M6":
      encodeState = encodeM6State;
      decodeState = decodeM6State;
      break;
    case "M7":
      encodeState = encodeM7State;
      decodeState = decodeM7State;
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
