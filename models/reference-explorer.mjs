#!/usr/bin/env node
/**
 * Airlock Core — Deterministic JavaScript Reference BFS Explorer & Step Replayer (M4–M7)
 *
 * Zero third-party runtime dependencies (Node.js >= 22 built-ins + workspace `@al9/evidence` only).
 *
 * Scientific integrity disclosure:
 *   This module provides an independent, deterministic finite-state BFS oracle and
 *   step-by-step witness replayer for reference models M4–M7 while Blood `v0.0.24`
 *   Path C WASM compilation is pending. Exported `al9.evidence-bundle.v1` bundles
 *   explicitly identify `engine.engineId = "al9-reference-js-bfs-v1"` and set
 *   `engine.wasmSha256` to the all-zero placeholder (`000...000`).
 */

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  MODES,
  TERMINATION_REASONS,
  VERDICTS,
  canonicalValuesEqual,
  canonicalizeJcs,
  cloneJsonValue,
  computeStateDiff,
  createEvidenceBundle,
  sha256Hex,
} from "../packages/evidence/src/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = resolve(__dirname, "..");

export const PENDING_WASM_SHA256 = "0".repeat(64);
export const REFERENCE_ENGINE_ID = "al9-reference-js-bfs-v1";
export const REFERENCE_ENGINE_ABI =
  "al9-reference-js-bfs-v1 (pending Path C Blood v0.0.24 WASM compilation)";

export const DEFAULT_LIMITS = Object.freeze({
  maxStates: 100000,
  maxEdges: 1000000,
  maxDepth: 64,
  maxSteps: null,
  maxBytes: 67108864,
  maxAllocs: null,
  wallTimeMs: 5000,
});

// ---------------------------------------------------------------------------
// M4 · Token Vesting
// ---------------------------------------------------------------------------
function m4VestedAt(slot) {
  return slot < 1 ? 0 : slot;
}

const M4_SPEC = {
  key: "m4-token-vesting",
  id: "M4-token-vesting",
  name: "M4 · Token Vesting",
  revision: "1.0.0",
  packageDir: "models/m4-token-vesting",
  assumptions: [
    "Discrete monotonic slot horizon 0..3 with cliff at slot 1 and linear vesting schedule (slot 0 -> 0, slot 1 -> 1, slot 2 -> 2, slot 3 -> 3 tokens).",
    "Single beneficiary and single revocable vesting schedule with unit-sized claims.",
    "At most one revocation event; in the guarded model revocation freezes the claimable ceiling at vestedAt(slot).",
    "Verified by deterministic JS reference BFS oracle (models/reference-explorer.mjs) pending Path C Blood v0.0.24 WASM compilation.",
  ],
  exclusions: [
    "Excludes SPL token accounts, PDA derivation, clock sysvar drift, CPI side effects, and arbitrary u64 arithmetic widths.",
    "Synthetic finite-state abstraction; does not audit deployed smart-contract bytecode.",
  ],
  finiteDomains: {
    slot: { type: "int", min: 0, max: 3 },
    claimed: { type: "int", min: 0, max: 3 },
    revoked: { type: "bool" },
    vestedAtRevocation: { enum: [null, 0, 1, 2, 3] },
    claimedBeforeCliff: { type: "bool" },
  },
  invariants: [
    {
      id: "M4_VESTING_CAP",
      expression: "!claimedBeforeCliff && claimed <= (revoked ? vestedAtRevocation : vestedAt(slot))",
      description:
        "Beneficiary cannot claim tokens before cliff slot (slot 1) and cumulative claimed tokens must never exceed vested entitlement after revocation.",
    },
  ],
  actions: ["revoke", "tick", "claim_one"],
  initialState() {
    return {
      slot: 0,
      claimed: 0,
      revoked: false,
      vestedAtRevocation: null,
      claimedBeforeCliff: false,
    };
  },
  step(state, action, { guarded }) {
    if (action === "revoke") {
      if (state.revoked) return null;
      return {
        ...state,
        revoked: true,
        vestedAtRevocation: m4VestedAt(state.slot),
      };
    }
    if (action === "tick") {
      if (state.slot >= 3) return null;
      return {
        ...state,
        slot: state.slot + 1,
      };
    }
    if (action === "claim_one") {
      if (state.slot < 1) return null;
      const cap = guarded
        ? state.revoked
          ? state.vestedAtRevocation
          : m4VestedAt(state.slot)
        : m4VestedAt(state.slot);
      if (state.claimed >= cap) return null;
      return {
        ...state,
        claimed: state.claimed + 1,
        claimedBeforeCliff: state.claimedBeforeCliff || state.slot < 1,
      };
    }
    return null;
  },
  checkInvariants(state) {
    const cap = state.revoked ? state.vestedAtRevocation : m4VestedAt(state.slot);
    if (state.claimedBeforeCliff || state.claimed > cap) {
      return "M4_VESTING_CAP";
    }
    return null;
  },
};

// ---------------------------------------------------------------------------
// M5 · Governance Proposal Lifecycle
// ---------------------------------------------------------------------------
const M5_SPEC = {
  key: "m5-governance-lifecycle",
  id: "M5-governance-lifecycle",
  name: "M5 · Governance Proposal Lifecycle",
  revision: "1.0.0",
  packageDir: "models/m5-governance-lifecycle",
  assumptions: [
    "Single governance proposal with discrete phases: Pending, Voting, Queued, Executed, Cancelled, Expired.",
    "Quorum threshold is 2 votes; voting closes deterministically into Queued (votes >= 2) or Expired (votes < 2).",
    "Cancellation is permitted before execution (Pending, Voting, or Queued) and must permanently prevent execution.",
    "Verified by deterministic JS reference BFS oracle (models/reference-explorer.mjs) pending Path C Blood v0.0.24 WASM compilation.",
  ],
  exclusions: [
    "Excludes token-weighted voting power, vote delegation, flash-loan governance attacks, timelock delays, and on-chain CPI execution.",
    "Synthetic finite-state abstraction; does not audit deployed smart-contract bytecode.",
  ],
  finiteDomains: {
    phase: { enum: ["Pending", "Voting", "Queued", "Executed", "Cancelled", "Expired"] },
    votes: { type: "int", min: 0, max: 2 },
    queuedFlag: { type: "bool" },
    cancelled: { type: "bool" },
    expired: { type: "bool" },
    executed: { type: "bool" },
    execCount: { type: "int", min: 0, max: 2 },
  },
  invariants: [
    {
      id: "M5_NO_EXECUTE_CANCELLED",
      expression: "(!executed || (!cancelled && !expired && votes >= 2)) && execCount <= 1",
      description:
        "A governance proposal may execute only once, after voting closes with quorum met, and never after cancellation or expiration.",
    },
  ],
  actions: [
    "open_voting",
    "cast_vote",
    "close_and_queue",
    "cancel",
    "expire_queued",
    "execute",
  ],
  initialState() {
    return {
      phase: "Pending",
      votes: 0,
      queuedFlag: false,
      cancelled: false,
      expired: false,
      executed: false,
      execCount: 0,
    };
  },
  step(state, action, { guarded }) {
    if (action === "open_voting") {
      if (state.phase !== "Pending") return null;
      return { ...state, phase: "Voting" };
    }
    if (action === "cast_vote") {
      if (state.phase !== "Voting" || state.votes >= 2) return null;
      return { ...state, votes: state.votes + 1 };
    }
    if (action === "close_and_queue") {
      if (state.phase !== "Voting") return null;
      if (state.votes >= 2) {
        return { ...state, phase: "Queued", queuedFlag: true };
      }
      return { ...state, phase: "Expired", expired: true, queuedFlag: false };
    }
    if (action === "cancel") {
      if (state.phase !== "Pending" && state.phase !== "Voting" && state.phase !== "Queued") {
        return null;
      }
      return {
        ...state,
        phase: "Cancelled",
        cancelled: true,
        queuedFlag: guarded ? false : state.queuedFlag,
      };
    }
    if (action === "expire_queued") {
      if (state.phase !== "Queued") return null;
      return { ...state, phase: "Expired", expired: true, queuedFlag: false };
    }
    if (action === "execute") {
      const canExec = guarded
        ? state.phase === "Queued" &&
          state.queuedFlag &&
          !state.cancelled &&
          !state.expired &&
          state.execCount === 0
        : state.queuedFlag && !state.expired && state.execCount === 0;
      if (!canExec) return null;
      return {
        ...state,
        phase: "Executed",
        executed: true,
        queuedFlag: false,
        execCount: state.execCount + 1,
      };
    }
    return null;
  },
  checkInvariants(state) {
    if (state.execCount > 1) return "M5_NO_EXECUTE_CANCELLED";
    if (state.executed && (state.cancelled || state.expired || state.votes < 2)) {
      return "M5_NO_EXECUTE_CANCELLED";
    }
    return null;
  },
};

// ---------------------------------------------------------------------------
// M6 · Revision-Bound Deployment Approval
// ---------------------------------------------------------------------------
const M6_SPEC = {
  key: "m6-revision-deployment-approval",
  id: "M6-revision-deployment-approval",
  name: "M6 · Revision-Bound Deployment Approval",
  revision: "1.0.0",
  packageDir: "models/m6-revision-deployment-approval",
  assumptions: [
    "Single deployment pipeline staging monotonic revisions 1 and 2, with at most one production deployment.",
    "Approval actions bind an approval record to the currently staged revision.",
    "Staging a new revision (edit_to_rev2) must invalidate any approval granted for a previous revision.",
    "Verified by deterministic JS reference BFS oracle (models/reference-explorer.mjs) pending Path C Blood v0.0.24 WASM compilation.",
  ],
  exclusions: [
    "Excludes cryptographic signature verification, CI/CD runner compromise, rollback workflows, and multi-environment promotion.",
    "Synthetic finite-state abstraction; does not audit deployed smart-contract bytecode or CI/CD infrastructure.",
  ],
  finiteDomains: {
    stagedRevision: { enum: [1, 2] },
    approved: { type: "bool" },
    approvedRevision: { enum: [null, 1, 2] },
    deployed: { type: "bool" },
    deployedRevision: { enum: [null, 1, 2] },
  },
  invariants: [
    {
      id: "M6_REVISION_BOUND_APPROVAL",
      expression: "!deployed || (approved && deployedRevision == approvedRevision)",
      description:
        "Production deployment of revision R requires an active approval bound specifically to revision R; editing/staging a new revision invalidates prior approvals.",
    },
  ],
  actions: ["approve_rev1", "approve_rev2", "edit_to_rev2", "deploy"],
  initialState() {
    return {
      stagedRevision: 1,
      approved: false,
      approvedRevision: null,
      deployed: false,
      deployedRevision: null,
    };
  },
  step(state, action, { guarded }) {
    if (state.deployed) return null;
    if (action === "approve_rev1") {
      if (state.stagedRevision !== 1 || (state.approved && state.approvedRevision === 1)) {
        return null;
      }
      return { ...state, approved: true, approvedRevision: 1 };
    }
    if (action === "approve_rev2") {
      if (state.stagedRevision !== 2 || (state.approved && state.approvedRevision === 2)) {
        return null;
      }
      return { ...state, approved: true, approvedRevision: 2 };
    }
    if (action === "edit_to_rev2") {
      if (state.stagedRevision !== 1) return null;
      if (guarded) {
        return {
          ...state,
          stagedRevision: 2,
          approved: false,
          approvedRevision: null,
        };
      }
      return {
        ...state,
        stagedRevision: 2,
      };
    }
    if (action === "deploy") {
      const canDeploy = guarded
        ? state.approved && state.approvedRevision === state.stagedRevision
        : state.approved;
      if (!canDeploy) return null;
      return {
        ...state,
        deployed: true,
        deployedRevision: state.stagedRevision,
      };
    }
    return null;
  },
  checkInvariants(state) {
    if (state.deployed && (!state.approved || state.deployedRevision !== state.approvedRevision)) {
      return "M6_REVISION_BOUND_APPROVAL";
    }
    return null;
  },
};

// ---------------------------------------------------------------------------
// M7 · Autonomous Agent Permissions
// ---------------------------------------------------------------------------
const M7_SPEC = {
  key: "m7-agent-permissions",
  id: "M7-agent-permissions",
  name: "M7 · Autonomous Agent Permissions",
  revision: "1.0.0",
  packageDir: "models/m7-agent-permissions",
  assumptions: [
    "Single autonomous agent session initialized with both read and privileged tool scopes enabled.",
    "Agent may cache a privileged tool grant while privileged scope is active; session scope may be narrowed/revoked at any time before privileged execution.",
    "Guarded runtime invalidates cached grants immediately upon scope narrowing and checks active scope on every privileged invocation.",
    "Verified by deterministic JS reference BFS oracle (models/reference-explorer.mjs) pending Path C Blood v0.0.24 WASM compilation.",
  ],
  exclusions: [
    "Excludes OS-level sandboxing, prompt-injection detection, network egress filtering, and multi-agent delegation chains.",
    "Synthetic finite-state abstraction; does not audit deployed smart-contract bytecode or host agent runtimes.",
  ],
  finiteDomains: {
    allowRead: { type: "bool" },
    allowPrivileged: { type: "bool" },
    cachedPrivilegedGrant: { type: "bool" },
    scopeRevoked: { type: "bool" },
    readActionExecuted: { type: "bool" },
    privilegedActionExecuted: { type: "bool" },
  },
  invariants: [
    {
      id: "M7_ACTIVE_SCOPE_ONLY",
      expression: "!privilegedActionExecuted || (allowPrivileged && !scopeRevoked)",
      description:
        "An autonomous agent may execute a privileged tool action only if the tool is in its active session allowlist and has not been revoked/narrowed.",
    },
  ],
  actions: [
    "cache_privileged_grant",
    "narrow_revoke_privileged",
    "exec_read_tool",
    "exec_privileged_tool",
  ],
  initialState() {
    return {
      allowRead: true,
      allowPrivileged: true,
      cachedPrivilegedGrant: false,
      scopeRevoked: false,
      readActionExecuted: false,
      privilegedActionExecuted: false,
    };
  },
  step(state, action, { guarded }) {
    if (action === "cache_privileged_grant") {
      if (state.privilegedActionExecuted || !state.allowPrivileged || state.cachedPrivilegedGrant) {
        return null;
      }
      return { ...state, cachedPrivilegedGrant: true };
    }
    if (action === "narrow_revoke_privileged") {
      if (state.privilegedActionExecuted || !state.allowPrivileged) return null;
      return {
        ...state,
        allowPrivileged: false,
        scopeRevoked: true,
        cachedPrivilegedGrant: guarded ? false : state.cachedPrivilegedGrant,
      };
    }
    if (action === "exec_read_tool") {
      if (!state.allowRead || state.readActionExecuted) return null;
      return { ...state, readActionExecuted: true };
    }
    if (action === "exec_privileged_tool") {
      const canExec = guarded
        ? !state.privilegedActionExecuted && state.allowPrivileged && !state.scopeRevoked
        : !state.privilegedActionExecuted && (state.allowPrivileged || state.cachedPrivilegedGrant);
      if (!canExec) return null;
      return { ...state, privilegedActionExecuted: true };
    }
    return null;
  },
  checkInvariants(state) {
    if (state.privilegedActionExecuted && (!state.allowPrivileged || state.scopeRevoked)) {
      return "M7_ACTIVE_SCOPE_ONLY";
    }
    return null;
  },
};

export const MODEL_SPECS = Object.freeze({
  "m4-token-vesting": M4_SPEC,
  "m5-governance-lifecycle": M5_SPEC,
  "m6-revision-deployment-approval": M6_SPEC,
  "m7-agent-permissions": M7_SPEC,
});

export const MODEL_KEYS = Object.freeze(Object.keys(MODEL_SPECS));

// ---------------------------------------------------------------------------
// Deterministic BFS Explorer
// ---------------------------------------------------------------------------
function reconstructWitness(spec, nodes, targetKey, violatedInvariantId) {
  const chain = [];
  let cursor = targetKey;
  while (cursor !== null) {
    const node = nodes.get(cursor);
    chain.push(node);
    cursor = node.parentKey;
  }
  chain.reverse();

  const initialState = cloneJsonValue(chain[0].state);
  const actions = [];
  const states = [initialState];
  const steps = [];

  for (let i = 1; i < chain.length; i++) {
    const prev = chain[i - 1].state;
    const curr = chain[i].state;
    const action = chain[i].viaAction;
    const isFinal = i === chain.length - 1;
    actions.push(action);
    states.push(cloneJsonValue(curr));
    const stepObj = {
      index: i,
      action,
      fromState: cloneJsonValue(prev),
      resultingState: cloneJsonValue(curr),
      changedFields: computeStateDiff(prev, curr),
      invariantOk: !isFinal,
    };
    if (isFinal) {
      stepObj.violatedInvariantId = violatedInvariantId;
    }
    steps.push(stepObj);
  }

  return {
    violatedInvariantId,
    stepCount: actions.length,
    initialState,
    actions,
    states,
    steps,
  };
}

/**
 * Exhaustively explore a finite-state reference model via deterministic FIFO BFS.
 *
 * @param {string} modelKey
 * @param {'guarded' | 'teaching'} variant
 * @param {{ maxStates?: number, maxEdges?: number, maxDepth?: number }} [limits]
 */
export function exploreModel(modelKey, variant, limits = DEFAULT_LIMITS) {
  const spec = MODEL_SPECS[modelKey];
  if (!spec) {
    throw new Error(`Unknown modelKey '${modelKey}'.`);
  }
  if (variant !== "guarded" && variant !== "teaching") {
    throw new Error(`Unknown variant '${variant}'; expected 'guarded' or 'teaching'.`);
  }

  const guarded = variant === "guarded";
  const maxStates = limits.maxStates ?? DEFAULT_LIMITS.maxStates;
  const maxEdges = limits.maxEdges ?? DEFAULT_LIMITS.maxEdges;
  const maxDepth = limits.maxDepth ?? DEFAULT_LIMITS.maxDepth;

  const init = spec.initialState();
  const initKey = canonicalizeJcs(init);
  const nodes = new Map();
  nodes.set(initKey, { state: init, depth: 0, parentKey: null, viaAction: null });

  let examinedEdges = 0;
  let maxStateDepth = 0;

  const initViolation = spec.checkInvariants(init);
  if (initViolation) {
    const witness = reconstructWitness(spec, nodes, initKey, initViolation);
    return {
      verdict: VERDICTS.FAIL,
      terminationReason: TERMINATION_REASONS.VIOLATION_FOUND,
      discoveredStates: nodes.size,
      examinedEdges,
      maxStateDepth,
      rawVerifyDepth: maxStateDepth,
      violatedInvariantId: initViolation,
      witness,
    };
  }

  const queue = [initKey];
  let qHead = 0;

  while (qHead < queue.length) {
    const currentKey = queue[qHead++];
    const current = nodes.get(currentKey);

    if (current.depth >= maxDepth) {
      return {
        verdict: VERDICTS.INCONCLUSIVE,
        terminationReason: TERMINATION_REASONS.DEPTH_LIMIT,
        discoveredStates: nodes.size,
        examinedEdges,
        maxStateDepth,
        rawVerifyDepth: maxStateDepth,
        violatedInvariantId: null,
        witness: null,
      };
    }

    for (const action of spec.actions) {
      const next = spec.step(current.state, action, { guarded });
      if (next === null) continue;

      examinedEdges += 1;
      if (examinedEdges > maxEdges) {
        return {
          verdict: VERDICTS.INCONCLUSIVE,
          terminationReason: TERMINATION_REASONS.EDGE_LIMIT,
          discoveredStates: nodes.size,
          examinedEdges,
          maxStateDepth,
          rawVerifyDepth: maxStateDepth,
          violatedInvariantId: null,
          witness: null,
        };
      }

      const nextKey = canonicalizeJcs(next);
      if (!nodes.has(nextKey)) {
        const nextDepth = current.depth + 1;
        if (nextDepth > maxStateDepth) maxStateDepth = nextDepth;
        nodes.set(nextKey, {
          state: next,
          depth: nextDepth,
          parentKey: currentKey,
          viaAction: action,
        });

        if (nodes.size > maxStates) {
          return {
            verdict: VERDICTS.INCONCLUSIVE,
            terminationReason: TERMINATION_REASONS.STATE_LIMIT,
            discoveredStates: nodes.size,
            examinedEdges,
            maxStateDepth,
            rawVerifyDepth: maxStateDepth,
            violatedInvariantId: null,
            witness: null,
          };
        }

        const violated = spec.checkInvariants(next);
        if (violated) {
          const witness = reconstructWitness(spec, nodes, nextKey, violated);
          return {
            verdict: VERDICTS.FAIL,
            terminationReason: TERMINATION_REASONS.VIOLATION_FOUND,
            discoveredStates: nodes.size,
            examinedEdges,
            maxStateDepth,
            rawVerifyDepth: maxStateDepth,
            violatedInvariantId: violated,
            witness,
          };
        }

        queue.push(nextKey);
      }
    }
  }

  return {
    verdict: VERDICTS.PASS,
    terminationReason: TERMINATION_REASONS.EXHAUSTED,
    discoveredStates: nodes.size,
    examinedEdges,
    maxStateDepth,
    rawVerifyDepth: maxStateDepth,
    violatedInvariantId: null,
    witness: null,
  };
}

// ---------------------------------------------------------------------------
// Independent Step-by-Step Witness Replayer (No BFS)
// ---------------------------------------------------------------------------
/**
 * Independently replay a `FAIL` witness step-by-step against the model transition
 * function and invariant checker without invoking BFS.
 *
 * @param {string} modelKey
 * @param {'guarded' | 'teaching'} variant
 * @param {object} witness
 */
export function replayWitness(modelKey, variant, witness) {
  const spec = MODEL_SPECS[modelKey];
  if (!spec) {
    return { ok: false, message: `Unknown modelKey '${modelKey}'.` };
  }
  const guarded = variant === "guarded";
  const expectedInit = spec.initialState();

  if (!canonicalValuesEqual(witness.initialState, expectedInit)) {
    return { ok: false, message: "Witness initialState does not match model initialState." };
  }
  if (!Array.isArray(witness.states) || !canonicalValuesEqual(witness.states[0], expectedInit)) {
    return { ok: false, message: "Witness states[0] does not match model initialState." };
  }

  let current = expectedInit;
  const initViolation = spec.checkInvariants(current);
  if (witness.actions.length === 0) {
    if (initViolation === witness.violatedInvariantId) {
      return { ok: true, stepCount: 0, violatedInvariantId: initViolation };
    }
    return { ok: false, message: "Zero-step witness did not reproduce declared violation." };
  }
  if (initViolation !== null) {
    return { ok: false, message: `Initial state already violates '${initViolation}'.` };
  }

  for (let i = 0; i < witness.actions.length; i++) {
    const action = witness.actions[i];
    const next = spec.step(current, action, { guarded });
    if (next === null) {
      return { ok: false, message: `Step ${i + 1} action '${action}' is disabled in current state.` };
    }
    if (!canonicalValuesEqual(next, witness.states[i + 1])) {
      return { ok: false, message: `Step ${i + 1} resulting state disagrees with witness.states[${i + 1}].` };
    }
    if (witness.steps?.[i] && !canonicalValuesEqual(next, witness.steps[i].resultingState)) {
      return { ok: false, message: `Step ${i + 1} resulting state disagrees with witness.steps[${i}].resultingState.` };
    }

    const violated = spec.checkInvariants(next);
    const isFinal = i === witness.actions.length - 1;
    if (!isFinal && violated !== null) {
      return {
        ok: false,
        message: `Intermediate step ${i + 1} already violates '${violated}' (witness is non-minimal).`,
      };
    }
    if (isFinal) {
      if (violated !== witness.violatedInvariantId) {
        return {
          ok: false,
          message: `Final step ${i + 1} violated '${String(violated)}', expected '${witness.violatedInvariantId}'.`,
        };
      }
    }
    current = next;
  }

  return {
    ok: true,
    stepCount: witness.actions.length,
    violatedInvariantId: witness.violatedInvariantId,
  };
}

// ---------------------------------------------------------------------------
// Evidence Bundle Export (`al9.evidence-bundle.v1`)
// ---------------------------------------------------------------------------
export async function buildEvidenceBundle(modelKey, variant, options = {}) {
  const spec = MODEL_SPECS[modelKey];
  if (!spec) {
    throw new Error(`Unknown modelKey '${modelKey}'.`);
  }
  const sourcePath =
    options.sourcePath ??
    resolve(REPO_ROOT, spec.packageDir, "models", `${variant}.blood`);
  const sourceText = readFileSync(sourcePath, "utf8");
  const sourceSha256 = await sha256Hex(sourceText);

  const run = exploreModel(modelKey, variant, DEFAULT_LIMITS);
  const report = {
    verdict: run.verdict,
    terminationReason: run.terminationReason,
    discoveredStates: run.discoveredStates,
    examinedEdges: run.examinedEdges,
    maxStateDepth: run.maxStateDepth,
    rawVerifyDepth: run.rawVerifyDepth,
    provenance: {
      oracle: "models/reference-explorer.mjs",
      status: "js-reference-bfs-pending-blood-wasm",
      wasmCompiled: false,
      note: "Generated by deterministic JS reference BFS oracle pending Path C Blood v0.0.24 WASM compilation; wasmSha256 is an explicit all-zero placeholder.",
    },
  };
  if (run.violatedInvariantId) {
    report.violatedInvariantId = run.violatedInvariantId;
  }

  return createEvidenceBundle({
    mode: MODES.CURATED_WASM,
    model: {
      id: spec.id,
      revision: spec.revision,
      variant,
      sourceSha256,
      assumptions: spec.assumptions,
      exclusions: spec.exclusions,
      initialState: spec.initialState(),
      finiteDomains: spec.finiteDomains,
      invariants: spec.invariants,
      actions: spec.actions,
      sourceText: null,
    },
    engine: {
      engineId: REFERENCE_ENGINE_ID,
      compilerVersion: "pending-blood-0.0.24",
      verifyVersion: "js-reference-bfs-v1",
      buildId: `${spec.key}-${variant}-js-reference-pending-wasm`,
      wasmSha256: PENDING_WASM_SHA256,
      vfsSha256: null,
      abi: REFERENCE_ENGINE_ABI,
      hostImportsCount: 0,
    },
    limits: DEFAULT_LIMITS,
    report,
    witness: run.witness,
    nonDeterministicObservation: {
      solveMs: 0,
      memoryAfterBytes: 0,
      exportedAtUtc: "2026-01-01T00:00:00.000Z",
    },
  });
}

async function main() {
  const writeMode = process.argv.includes("--write");
  const summary = [];

  for (const key of MODEL_KEYS) {
    const spec = MODEL_SPECS[key];
    for (const variant of ["guarded", "teaching"]) {
      const assembled = await buildEvidenceBundle(key, variant);
      const { bundle } = assembled;
      if (writeMode) {
        const outPath = resolve(REPO_ROOT, spec.packageDir, "evidence", `${variant}.evidence.json`);
        mkdirSync(dirname(outPath), { recursive: true });
        writeFileSync(outPath, `${assembled.prettyJson}\n`, "utf8");
      }
      summary.push({
        key,
        variant,
        verdict: bundle.report.verdict,
        discoveredStates: bundle.report.discoveredStates,
        examinedEdges: bundle.report.examinedEdges,
        maxStateDepth: bundle.report.maxStateDepth,
        witnessActions: bundle.witness ? bundle.witness.actions : null,
        bundleDigest: bundle.digests.bundleDigest,
        witnessDigest: bundle.digests.witnessDigest,
      });
    }
  }

  console.log(JSON.stringify(summary, null, 2));
}

const isDirectEntry =
  process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isDirectEntry) {
  await main();
}
