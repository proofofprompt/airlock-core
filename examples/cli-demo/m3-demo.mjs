#!/usr/bin/env node
/**
 * Airlock Core — Dedicated M3 (2-of-3 Multisig) Flagship CLI Demonstration
 *
 * Reproduces the canonical 4-step stale-quorum counterexample on `m3-teaching`,
 * verifies the guarded correction on `m3-guarded`, builds canonical
 * `al9.evidence-bundle.v1` bundles, and independently replays the witness via
 * `@al9/engine` and `@al9/evidence` with zero network calls and zero npm install.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  canonicalizeJson,
  instantiateModel,
  runModelVerification,
} from "../../packages/engine/src/index.js";
import {
  MODES,
  REPLAY_STATUS,
  SHORTEST_PATH_STATUS,
  TrustedBuildRegistry,
  VERDICTS,
  createEvidenceBundle,
  createWasmStepAdapter,
  parseAndValidateBundle,
  verifyModeABundle,
} from "../../packages/evidence/src/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "../..");

const SIGNERS = ["A", "B", "C", "D"];
const M3_ACTIONS = [
  "approve_A",
  "approve_B",
  "approve_C",
  "approve_D",
  "rotate_replace_A",
  "rotate_replace_B",
  "rotate_replace_C",
  "cancel",
  "execute",
];

function summarizeApprovals(state) {
  const activeSet = new Set(state.members);
  const votes = {
    A: state.voteEpochA,
    B: state.voteEpochB,
    C: state.voteEpochC,
    D: state.voteEpochD,
  };
  const stored = SIGNERS.filter((s) => votes[s] !== null);
  const retainedHistoricalMembers = stored.filter((s) => activeSet.has(s));
  const currentEpochQualifying = stored.filter(
    (s) => activeSet.has(s) && votes[s] === state.epoch
  );
  return {
    stored,
    retainedHistoricalMembers,
    currentEpochQualifying,
    votes,
  };
}

function formatVotes(votes) {
  const entries = SIGNERS.filter((s) => votes[s] !== null).map(
    (s) => `${s}@ep${votes[s]}`
  );
  return entries.length > 0 ? entries.join(", ") : "none";
}

function buildStateIdMap(handle, witnessSteps) {
  const byJson = new Map();
  const byId = new Map();
  for (const s of witnessSteps) {
    byJson.set(canonicalizeJson(s.state), s.stateId);
    byId.set(s.stateId, s.state);
  }
  return {
    encodeState(state) {
      const id = byJson.get(canonicalizeJson(state));
      if (id === undefined) {
        throw new Error(`Unmapped M3 state: ${JSON.stringify(state)}`);
      }
      return id;
    },
    decodeState(stateId) {
      const st = byId.get(stateId);
      if (!st) {
        throw new Error(`Unmapped M3 stateId: ${stateId}`);
      }
      return st;
    },
    encodeAction(actionName) {
      const idx = M3_ACTIONS.indexOf(actionName);
      if (idx < 0) throw new Error(`Unknown M3 action: ${actionName}`);
      return idx;
    },
    model_step: handle.inst.exports.model_step,
    model_check_state: handle.inst.exports.model_check_state,
  };
}

async function main() {
  console.log("=== Airlock Core — M3 2-of-3 Multisig Demonstration ===\n");

  const manifestPath = resolve(REPO_ROOT, "packages/engine/dist/models-manifest.json");
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  const byKey = new Map(manifest.models.map((m) => [m.modelKey, m]));

  const teachingMeta = byKey.get("m3-teaching");
  const guardedMeta = byKey.get("m3-guarded");
  assert.ok(teachingMeta && guardedMeta, "Expected m3-teaching and m3-guarded in models-manifest.json");

  const teachingHandle = await instantiateModel(
    readFileSync(resolve(REPO_ROOT, "packages/engine", teachingMeta.wasmPath)),
    { expectedSha256: teachingMeta.wasmSha256 }
  );
  const guardedHandle = await instantiateModel(
    readFileSync(resolve(REPO_ROOT, "packages/engine", guardedMeta.wasmPath)),
    { expectedSha256: guardedMeta.wasmSha256 }
  );

  // 1. Run m3-teaching
  const teachingRes = await runModelVerification(teachingHandle);
  assert.equal(teachingRes.verdict, VERDICTS.FAIL);
  assert.equal(teachingRes.discoveredStates, 229);
  assert.equal(teachingRes.examinedEdges, 302);
  assert.equal(teachingRes.violatedInvariantId, "M3_QUALIFYING_QUORUM");
  assert.equal(teachingRes.witnessStepCount, 4);
  assert.deepEqual(teachingRes.witnessActions, [
    "approve_A",
    "approve_B",
    "rotate_replace_A",
    "execute",
  ]);

  console.log("[1] Teaching Model (m3-teaching) — Stale-Quorum Counterexample");
  console.log(
    `    verdict=${teachingRes.verdict}  states=${teachingRes.discoveredStates}  transitions=${teachingRes.examinedEdges}  invariant=${teachingRes.violatedInvariantId}  depth=${teachingRes.witnessStepCount}`
  );
  console.log("    Counterexample trace:");
  for (const step of teachingRes.witness.steps) {
    const counts = summarizeApprovals(step.state);
    const label = step.step === 0 ? "init" : step.action;
    console.log(
      `      Step ${step.step} (${label.padEnd(16)}): epoch=${step.state.epoch} members={${step.state.members.join(",")}} status=${step.state.status} votes=[${formatVotes(counts.votes)}] stored=${counts.stored.length} activeHistorical=${counts.retainedHistoricalMembers.length} qualifying=${counts.currentEpochQualifying.length}/2 invariant=${step.invariantHolds ? "OK" : "VIOLATED"}`
    );
  }

  const afterRotate = summarizeApprovals(teachingRes.witness.steps[3].state);
  assert.equal(teachingRes.witness.steps[3].state.epoch, 1);
  assert.deepEqual(teachingRes.witness.steps[3].state.members, ["B", "C", "D"]);
  assert.equal(afterRotate.stored.length, 2);
  assert.deepEqual(afterRotate.retainedHistoricalMembers, ["B"]);
  assert.equal(afterRotate.currentEpochQualifying.length, 0);

  console.log("\n    Post-rotation quorum breakdown (Epoch 1, Active = {B, C, D}, Threshold = 2):");
  console.log(`      - Stored approvals:                         ${afterRotate.stored.length} (${formatVotes(afterRotate.votes)})`);
  console.log(`      - Historical approvers retaining membership: ${afterRotate.retainedHistoricalMembers.length} (${afterRotate.retainedHistoricalMembers.join(", ")})`);
  console.log(`      - Current-epoch qualifying approvals:        ${afterRotate.currentEpochQualifying.length} / 2 required`);

  // 2. Run m3-guarded
  const guardedRes = await runModelVerification(guardedHandle);
  assert.equal(guardedRes.verdict, VERDICTS.PASS);
  assert.equal(guardedRes.discoveredStates, 80);
  assert.equal(guardedRes.examinedEdges, 120);
  assert.equal(guardedRes.witness, null);

  console.log("\n[2] Guarded Model (m3-guarded) — Current-Epoch Quorum Enforced");
  console.log(
    `    verdict=${guardedRes.verdict}  states=${guardedRes.discoveredStates}  transitions=${guardedRes.examinedEdges}  maxStateDepth=${guardedRes.maxStateDepth}  rawVerifyDepth=${guardedRes.rawVerifyDepth}`
  );
  console.log(
    "    Rotation clears all prior-epoch approvals; execute requires >= 2 active current-epoch approvals."
  );

  // 3. Build portable evidence bundle & independently replay via WASM exports
  const teachingBundle = await createEvidenceBundle({
    mode: MODES.CURATED_WASM,
    model: {
      id: "M3-multisig-2of3",
      revision: "1.0.0",
      variant: "teaching",
      sourceSha256: teachingMeta.sourceBundleSha256,
      assumptions: [
        "Single live proposal; initial active set {A,B,C} in epoch 0; at most one rotation replacing A, B, or C with D in epoch 1; threshold 2.",
      ],
      initialState: teachingRes.witness.initialState,
      finiteDomains: {
        epoch: [0, 1],
        status: ["Live", "Cancelled", "Executed"],
        threshold: 2,
      },
      invariants: [
        {
          id: "M3_QUALIFYING_QUORUM",
          expression:
            "status == Executed => count(s in execMembers where execVoteEpoch[s] == execEpoch) >= 2",
        },
      ],
      actions: M3_ACTIONS,
    },
    engine: {
      engineId: "al9-mode-a-wasm",
      compilerVersion: teachingRes.compilerVersion,
      verifyVersion: teachingRes.verifyLibrary,
      buildId: "m3-teaching",
      wasmSha256: teachingMeta.wasmSha256,
      vfsSha256: null,
      abi: teachingRes.abiVersion,
      hostImportsCount: 0,
    },
    limits: {
      maxStates: 100000,
      maxEdges: 1000000,
      maxDepth: 64,
      maxSteps: null,
      maxBytes: 64 * 1024 * 1024,
      maxAllocs: null,
      wallTimeMs: 5000,
    },
    report: {
      verdict: VERDICTS.FAIL,
      terminationReason: "VIOLATION_FOUND",
      discoveredStates: teachingRes.discoveredStates,
      examinedEdges: teachingRes.examinedEdges,
      maxStateDepth: teachingRes.maxStateDepth,
      rawVerifyDepth: teachingRes.rawVerifyDepth,
      violatedInvariantId: teachingRes.violatedInvariantId,
    },
    witness: {
      violatedInvariantId: teachingRes.violatedInvariantId,
      stepCount: teachingRes.witnessStepCount,
      initialState: teachingRes.witness.initialState,
      actions: teachingRes.witness.actions,
      states: teachingRes.witness.steps.map((s) => s.state),
      steps: teachingRes.witness.steps.slice(1).map((s) => ({
        index: s.step,
        action: s.action,
        resultingState: s.state,
      })),
    },
    nonDeterministicObservation: {
      solveMs: teachingRes.volatile.solveMs,
      memoryAfterBytes: teachingRes.volatile.memoryAfterBytes,
      exportedAtUtc: new Date().toISOString(),
    },
  });

  const validated = await parseAndValidateBundle(teachingBundle.canonicalJson);
  assert.equal(validated.ok, true);

  const adapterCfg = buildStateIdMap(teachingHandle, teachingRes.witness.steps);
  const registry = new TrustedBuildRegistry();
  registry.registerFromBundle(teachingBundle.bundle, {
    wasmDriver: createWasmStepAdapter({
      model_step: adapterCfg.model_step,
      model_check_state: adapterCfg.model_check_state,
      encodeState: adapterCfg.encodeState,
      decodeState: adapterCfg.decodeState,
      encodeAction: adapterCfg.encodeAction,
      invariantId: "M3_QUALIFYING_QUORUM",
    }),
    runBfsShortestPath: async () => {
      const fresh = await runModelVerification(teachingHandle);
      return {
        verdict: fresh.verdict,
        witness: { stepCount: fresh.witnessStepCount, actions: fresh.witnessActions },
      };
    },
  });

  const replay = await verifyModeABundle(teachingBundle.canonicalJson, {
    trustedBuilds: registry,
    confirmShortestPath: true,
  });
  assert.equal(replay.ok, true, `M3 replay failed: ${JSON.stringify(replay)}`);
  assert.equal(replay.status, REPLAY_STATUS.REPLAY_VERIFIED);
  assert.equal(replay.shortestPath.status, SHORTEST_PATH_STATUS.SHORTEST_PATH_CONFIRMED);

  console.log("\n[3] Portable Evidence & Independent Replay (@al9/evidence)");
  console.log(`    bundleDigest:  ${teachingBundle.digests.bundleDigest}`);
  console.log(`    replayStatus:  ${replay.status}`);
  console.log(`    shortestPath:  ${replay.shortestPath.status}`);
  console.log("\nM3 demonstration complete (0 network calls, 0 external dependencies).");
}

await main();
