#!/usr/bin/env node
/**
 * Airlock Core — Standalone Zero-Dependency CLI Demo
 *
 * Exercises @al9/engine, @al9/evidence, and @airlock-nine/snapshots end-to-end
 * in pure Node.js (>= 22.0.0) with zero third-party dependencies and zero network calls.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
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
import {
  ELIGIBILITY_STATES,
  loadEligibilitySession,
} from "../../packages/snapshots/src/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "../..");

const M0_ACTIONS = ["open_inner", "open_outer", "close_inner", "close_outer"];

function encodeM0State(state) {
  return (state.inner ? 2 : 0) | (state.outer ? 1 : 0);
}

function decodeM0State(stateId) {
  return {
    inner: (stateId & 2) !== 0,
    outer: (stateId & 1) !== 0,
  };
}

function encodeM0Action(actionName) {
  const idx = M0_ACTIONS.indexOf(actionName);
  if (idx < 0) throw new Error(`Unknown M0 action: ${actionName}`);
  return idx;
}

async function runModeADemo() {
  console.log("=== 1. Mode A Verification (@al9/engine) ===");

  const manifestPath = resolve(REPO_ROOT, "packages/engine/dist/models-manifest.json");
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  const byKey = new Map(manifest.models.map((m) => [m.modelKey, m]));

  const guardedMeta = byKey.get("m0-guarded");
  const teachingMeta = byKey.get("m0-teaching");
  assert.ok(guardedMeta && teachingMeta, "Expected m0-guarded and m0-teaching in models-manifest.json");

  const guardedWasm = readFileSync(resolve(REPO_ROOT, "packages/engine", guardedMeta.wasmPath));
  const teachingWasm = readFileSync(resolve(REPO_ROOT, "packages/engine", teachingMeta.wasmPath));

  const guardedHandle = await instantiateModel(guardedWasm, {
    expectedSha256: guardedMeta.wasmSha256,
  });
  const teachingHandle = await instantiateModel(teachingWasm, {
    expectedSha256: teachingMeta.wasmSha256,
  });

  const guardedRes = await runModelVerification(guardedHandle);
  const teachingRes = await runModelVerification(teachingHandle);

  assert.equal(guardedRes.verdict, VERDICTS.PASS);
  assert.equal(guardedRes.discoveredStates, 3);
  assert.equal(guardedRes.examinedEdges, 4);
  assert.equal(guardedRes.witness, null);

  assert.equal(teachingRes.verdict, VERDICTS.FAIL);
  assert.equal(teachingRes.discoveredStates, 4);
  assert.equal(teachingRes.examinedEdges, 6);
  assert.deepEqual(teachingRes.witnessActions, ["open_inner", "open_outer"]);

  console.log(
    `  [PASS] m0-guarded:  verdict=${guardedRes.verdict} states=${guardedRes.discoveredStates} edges=${guardedRes.examinedEdges} maxStateDepth=${guardedRes.maxStateDepth} rawVerifyDepth=${guardedRes.rawVerifyDepth} imports=${guardedHandle.importsCount}`
  );
  console.log(
    `  [PASS] m0-teaching: verdict=${teachingRes.verdict} states=${teachingRes.discoveredStates} edges=${teachingRes.examinedEdges} invariant=${teachingRes.violatedInvariantId} witness=[${teachingRes.witnessActions.join(" -> ")}]`
  );

  return {
    guardedMeta,
    teachingMeta,
    guardedHandle,
    teachingHandle,
    guardedRes,
    teachingRes,
  };
}

async function runEvidenceDemo(modeA) {
  console.log("\n=== 2. Portable Evidence & Independent Replay (@al9/evidence) ===");

  const guardedSourceSha = modeA.guardedMeta.sourceBundleSha256;
  const teachingSourceSha = modeA.teachingMeta.sourceBundleSha256;

  const invariantId = modeA.teachingRes.violatedInvariantId || "M0_MUTUAL_EXCLUSION";

  const teachingBundleBuilt = await createEvidenceBundle({
    mode: MODES.CURATED_WASM,
    model: {
      id: "M0-two-door-airlock",
      revision: "1.0.0",
      variant: "teaching",
      sourceSha256: teachingSourceSha,
      assumptions: ["Two discrete boolean doors; atomic single-door actuation."],
      initialState: { inner: false, outer: false },
      finiteDomains: { inner: [false, true], outer: [false, true] },
      invariants: [{ id: invariantId, expression: "!(inner && outer)" }],
      actions: M0_ACTIONS,
    },
    engine: {
      engineId: "al9-mode-a-wasm",
      compilerVersion: modeA.teachingRes.compilerVersion,
      verifyVersion: modeA.teachingRes.verifyLibrary,
      buildId: "m0-teaching",
      wasmSha256: modeA.teachingMeta.wasmSha256,
      vfsSha256: null,
      abi: modeA.teachingRes.abiVersion,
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
      discoveredStates: modeA.teachingRes.discoveredStates,
      examinedEdges: modeA.teachingRes.examinedEdges,
      maxStateDepth: modeA.teachingRes.maxStateDepth,
      rawVerifyDepth: modeA.teachingRes.rawVerifyDepth,
      violatedInvariantId: invariantId,
    },
    witness: {
      violatedInvariantId: invariantId,
      stepCount: 2,
      initialState: { inner: false, outer: false },
      actions: ["open_inner", "open_outer"],
      states: [
        { inner: false, outer: false },
        { inner: true, outer: false },
        { inner: true, outer: true },
      ],
      steps: [
        { index: 1, action: "open_inner", resultingState: { inner: true, outer: false } },
        { index: 2, action: "open_outer", resultingState: { inner: true, outer: true } },
      ],
    },
    nonDeterministicObservation: {
      solveMs: modeA.teachingRes.volatile.solveMs,
      memoryAfterBytes: modeA.teachingRes.volatile.memoryAfterBytes,
      exportedAtUtc: new Date().toISOString(),
    },
  });

  const guardedBundleBuilt = await createEvidenceBundle({
    mode: MODES.CURATED_WASM,
    model: {
      id: "M0-two-door-airlock",
      revision: "1.0.0",
      variant: "guarded",
      sourceSha256: guardedSourceSha,
      assumptions: ["Interlock prevents opening either door while opposite door is open."],
      initialState: { inner: false, outer: false },
      finiteDomains: { inner: [false, true], outer: [false, true] },
      invariants: [{ id: invariantId, expression: "!(inner && outer)" }],
      actions: M0_ACTIONS,
    },
    engine: {
      engineId: "al9-mode-a-wasm",
      compilerVersion: modeA.guardedRes.compilerVersion,
      verifyVersion: modeA.guardedRes.verifyLibrary,
      buildId: "m0-guarded",
      wasmSha256: modeA.guardedMeta.wasmSha256,
      vfsSha256: null,
      abi: modeA.guardedRes.abiVersion,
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
      verdict: VERDICTS.PASS,
      terminationReason: "EXHAUSTED",
      discoveredStates: modeA.guardedRes.discoveredStates,
      examinedEdges: modeA.guardedRes.examinedEdges,
      maxStateDepth: modeA.guardedRes.maxStateDepth,
      rawVerifyDepth: modeA.guardedRes.rawVerifyDepth,
    },
    witness: null,
    nonDeterministicObservation: {
      solveMs: modeA.guardedRes.volatile.solveMs,
      memoryAfterBytes: modeA.guardedRes.volatile.memoryAfterBytes,
      exportedAtUtc: new Date().toISOString(),
    },
  });

  // Verify volatile observation exclusion: mutating nonDeterministicObservation keeps all 5 digests identical
  const mutatedObs = structuredClone(teachingBundleBuilt.bundle);
  mutatedObs.nonDeterministicObservation = { solveMs: 9999, exportedAtUtc: "2099-01-01T00:00:00Z" };
  const validatedMutated = await parseAndValidateBundle(JSON.stringify(mutatedObs));
  assert.equal(validatedMutated.ok, true);
  assert.deepEqual(validatedMutated.recomputedDigests, teachingBundleBuilt.digests);

  // Register trusted local builds backed by the real WASM exports
  const registry = new TrustedBuildRegistry();
  registry.registerFromBundle(teachingBundleBuilt.bundle, {
    wasmDriver: createWasmStepAdapter({
      model_step: modeA.teachingHandle.inst.exports.model_step,
      model_check_state: modeA.teachingHandle.inst.exports.model_check_state,
      encodeState: encodeM0State,
      decodeState: decodeM0State,
      encodeAction: encodeM0Action,
      invariantId,
    }),
    runBfsShortestPath: async () => {
      const fresh = await runModelVerification(modeA.teachingHandle);
      return {
        verdict: fresh.verdict,
        witness: { stepCount: fresh.witnessStepCount, actions: fresh.witnessActions },
      };
    },
  });

  registry.registerFromBundle(guardedBundleBuilt.bundle, {
    wasmDriver: createWasmStepAdapter({
      model_step: modeA.guardedHandle.inst.exports.model_step,
      model_check_state: modeA.guardedHandle.inst.exports.model_check_state,
      encodeState: encodeM0State,
      decodeState: decodeM0State,
      encodeAction: encodeM0Action,
      invariantId,
    }),
    runFullExploration: async () => {
      const fresh = await runModelVerification(modeA.guardedHandle);
      return {
        verdict: fresh.verdict,
        terminationReason: "EXHAUSTED",
        discoveredStates: fresh.discoveredStates,
        examinedEdges: fresh.examinedEdges,
        maxStateDepth: fresh.maxStateDepth,
      };
    },
  });

  const teachingReplay = await verifyModeABundle(teachingBundleBuilt.canonicalJson, {
    trustedBuilds: registry,
    confirmShortestPath: true,
  });
  assert.equal(teachingReplay.ok, true);
  assert.equal(teachingReplay.status, REPLAY_STATUS.REPLAY_VERIFIED);
  assert.equal(teachingReplay.shortestPath.status, SHORTEST_PATH_STATUS.SHORTEST_PATH_CONFIRMED);

  const guardedRecheck = await verifyModeABundle(guardedBundleBuilt.canonicalJson, {
    trustedBuilds: registry,
    recheckPass: true,
  });
  assert.equal(guardedRecheck.ok, true);
  assert.equal(guardedRecheck.status, REPLAY_STATUS.PASS_RECHECKED);

  console.log(
    `  [PASS] m0-teaching bundle: bundleDigest=${teachingBundleBuilt.digests.bundleDigest.slice(0, 16)}... replay=${teachingReplay.status} shortestPath=${teachingReplay.shortestPath.status}`
  );
  console.log(
    `  [PASS] m0-guarded  bundle: bundleDigest=${guardedBundleBuilt.digests.bundleDigest.slice(0, 16)}... recheck=${guardedRecheck.status}`
  );
}

async function runSnapshotDemo() {
  console.log("\n=== 3. Synthetic Snapshot & Merkle v1 Verification (@airlock-nine/snapshots) ===");

  const manifestPath = resolve(REPO_ROOT, "packages/snapshots/dist/season-1-synthetic.manifest.json");
  const snapshotPath = resolve(REPO_ROOT, "packages/snapshots/dist/season-1-synthetic.snapshot.json");
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  const snapshotBytes = readFileSync(snapshotPath);
  const snapshotObj = JSON.parse(snapshotBytes.toString("utf8"));

  const session = await loadEligibilitySession({
    manifest,
    snapshotBytes: new Uint8Array(snapshotBytes),
    currentSlot: BigInt(manifest.expirySlot) - 10n,
  });

  assert.equal(session.ready, true);
  assert.equal(session.merkleRoot, manifest.merkleRoot);
  assert.equal(session.snapshotSha256, manifest.snapshotSha256);

  const firstClaimant = snapshotObj.entries[0].address;
  const eligibleRes = session.lookupAddress(firstClaimant);
  assert.equal(eligibleRes.state, ELIGIBILITY_STATES.ELIGIBLE);
  assert.equal(eligibleRes.syntheticTestTokenOnly, true);

  const expiredRes = session.lookupAddress(firstClaimant, {
    currentSlot: BigInt(manifest.expirySlot),
  });
  assert.equal(expiredRes.state, ELIGIBILITY_STATES.EXPIRED);

  const absentRes = session.lookupAddress("11111111111111111111111111111111");
  assert.equal(absentRes.state, ELIGIBILITY_STATES.ABSENT);

  const invalidRes = session.lookupAddress("not-a-valid-pubkey");
  assert.equal(invalidRes.state, ELIGIBILITY_STATES.INVALID);

  console.log(
    `  [PASS] Verified snapshot: claimants=${session.claimantCount} totalAllocation=${session.totalAllocation} merkleRoot=${session.merkleRoot.slice(0, 16)}...`
  );
  console.log(
    `  [PASS] Local in-memory lookups: eligible=${eligibleRes.state} expired=${expiredRes.state} absent=${absentRes.state} invalid=${invalidRes.state}`
  );
}

const modeA = await runModeADemo();
await runEvidenceDemo(modeA);
await runSnapshotDemo();
console.log("\nAll standalone CLI demo checks passed (0 network calls, 0 external dependencies).");
