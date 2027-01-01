#!/usr/bin/env node
/**
 * Airlock Core — M4–M7 Reference Model Package, Compiled WASM Replay & Oracle Parity Regression Suite
 *
 * Verifies:
 *   1. All 4 reference model packages (M4–M7) pass `tools/model-template/validate-model.mjs --require-replay`
 *      with 0 errors (`PASS_RECHECKED` for guarded; `REPLAY_VERIFIED` + `SHORTEST_PATH_CONFIRMED` for teaching).
 *   2. Real compiled Blood `v0.0.24` WASM provenance (`engineId = "al9-mode-a-wasm"`, `compilerVersion = "0.0.24"`,
 *      0 host imports, real SHA-256 matching `packages/engine/dist/models-manifest.json`, zero placeholder hashes).
 *   3. 100% behavioral parity between compiled M4–M7 `.wasm` modules (both bounded-edge driver and
 *      `pkg/verify 0.1.0`) and `models/reference-explorer.mjs` (`exploreModel` + `replayWitness`).
 *   4. Bit-for-bit `bundleDigest` and `witnessDigest` parity between freshly generated WASM evidence bundles
 *      and committed `evidence/*.evidence.json` files.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  DEFAULT_MAX_EDGES,
  DEFAULT_MAX_STATES,
  UNLIMITED,
  runModelVerification,
} from "../../packages/engine/src/index.js";
import {
  REPLAY_STATUS,
  SHORTEST_PATH_STATUS,
  VERDICTS,
  parseAndValidateBundle,
} from "../../packages/evidence/src/index.js";
import {
  buildCuratedEvidenceBundle,
  getModelDescriptor,
  loadCuratedModelInstance,
} from "../../packages/cli/src/model-registry.js";
import { validateModelPackage } from "../../tools/model-template/validate-model.mjs";
import {
  MODEL_KEYS,
  MODEL_SPECS,
  PENDING_WASM_SHA256,
  exploreModel,
  replayWitness,
} from "../reference-explorer.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "../..");

const WASM_KEY_PREFIX = Object.freeze({
  "m4-token-vesting": "m4",
  "m5-governance-lifecycle": "m5",
  "m6-revision-deployment-approval": "m6",
  "m7-agent-permissions": "m7",
});

for (const key of MODEL_KEYS) {
  const spec = MODEL_SPECS[key];
  const pkgDir = resolve(REPO_ROOT, spec.packageDir);
  const wasmPrefix = WASM_KEY_PREFIX[key];

  test(`${spec.name}: passes al9.model-package.v1 validator with --require-replay and 0 errors`, async () => {
    const res = await validateModelPackage(pkgDir, { requireReplay: true });
    assert.equal(
      res.ok,
      true,
      `Expected 0 validation errors for ${key}, got: ${JSON.stringify(res.errors)}`
    );
    assert.equal(res.errors.length, 0);
    assert.equal(res.modelId, spec.id);
    assert.equal(res.variants.guarded.verdict, VERDICTS.PASS);
    assert.equal(res.variants.guarded.replay.executed, true);
    assert.equal(res.variants.guarded.replay.status, REPLAY_STATUS.PASS_RECHECKED);
    assert.equal(res.variants.teaching.verdict, VERDICTS.FAIL);
    assert.equal(res.variants.teaching.replay.executed, true);
    assert.equal(res.variants.teaching.replay.status, REPLAY_STATUS.REPLAY_VERIFIED);
    assert.equal(
      res.variants.teaching.replay.shortestPathStatus,
      SHORTEST_PATH_STATUS.SHORTEST_PATH_CONFIRMED
    );
  });

  test(`${spec.name}: guarded compiled WASM matches JS oracle 100% with bit-for-bit bundleDigest parity`, async () => {
    const modelKey = `${wasmPrefix}-guarded`;
    const descriptor = getModelDescriptor(modelKey);
    assert.ok(descriptor, `Missing manifest descriptor for ${modelKey}`);

    const committedPath = resolve(pkgDir, "evidence/guarded.evidence.json");
    const committedRaw = readFileSync(committedPath, "utf8");
    const validated = await parseAndValidateBundle(committedRaw);
    assert.equal(validated.ok, true, validated.message);
    const committed = validated.bundle;

    // Real compiled Blood v0.0.24 WASM provenance
    assert.equal(committed.engine.engineId, "al9-mode-a-wasm");
    assert.equal(committed.engine.compilerVersion, "0.0.24");
    assert.equal(committed.engine.verifyVersion, "pkg/verify 0.1.0");
    assert.equal(committed.engine.buildId, modelKey);
    assert.equal(committed.engine.wasmSha256, descriptor.wasmSha256);
    assert.notEqual(committed.engine.wasmSha256, PENDING_WASM_SHA256);
    assert.equal(committed.engine.hostImportsCount, 0);

    // Run live compiled WASM (both bounded-edge driver and pkg/verify) + JS reference oracle
    const handle = await loadCuratedModelInstance(descriptor);
    const limits = { maxStates: DEFAULT_MAX_STATES, maxEdges: DEFAULT_MAX_EDGES, maxDepth: 64, timeoutMs: 5000 };
    const wasmBounded = await runModelVerification(handle, limits);
    const wasmPkg = await runModelVerification(handle, {
      maxStates: DEFAULT_MAX_STATES,
      maxEdges: UNLIMITED,
      maxDepth: 64,
    });
    const jsRun = exploreModel(key, "guarded");

    for (const run of [wasmBounded, wasmPkg, jsRun]) {
      assert.equal(run.verdict, VERDICTS.PASS);
      assert.equal(run.witness, null);
      assert.equal(run.discoveredStates, committed.report.discoveredStates);
      assert.equal(run.examinedEdges, committed.report.examinedEdges);
      assert.equal(run.maxStateDepth, committed.report.maxStateDepth);
    }

    // Bit-for-bit bundleDigest & witnessDigest parity
    const rebuilt = await buildCuratedEvidenceBundle({
      descriptor,
      verification: wasmBounded,
      limits,
      exportedAtUtc: "2026-01-01T00:00:00.000Z",
    });
    assert.equal(rebuilt.digests.witnessDigest, null);
    assert.equal(rebuilt.digests.witnessDigest, committed.digests.witnessDigest);
    assert.equal(rebuilt.digests.bundleDigest, committed.digests.bundleDigest);
  });

  test(`${spec.name}: teaching compiled WASM matches JS oracle 100% and reproduces shortest counterexample`, async () => {
    const modelKey = `${wasmPrefix}-teaching`;
    const descriptor = getModelDescriptor(modelKey);
    assert.ok(descriptor, `Missing manifest descriptor for ${modelKey}`);

    const committedPath = resolve(pkgDir, "evidence/teaching.evidence.json");
    const committedRaw = readFileSync(committedPath, "utf8");
    const validated = await parseAndValidateBundle(committedRaw);
    assert.equal(validated.ok, true, validated.message);
    const committed = validated.bundle;

    // Real compiled Blood v0.0.24 WASM provenance
    assert.equal(committed.engine.engineId, "al9-mode-a-wasm");
    assert.equal(committed.engine.compilerVersion, "0.0.24");
    assert.equal(committed.engine.verifyVersion, "pkg/verify 0.1.0");
    assert.equal(committed.engine.buildId, modelKey);
    assert.equal(committed.engine.wasmSha256, descriptor.wasmSha256);
    assert.notEqual(committed.engine.wasmSha256, PENDING_WASM_SHA256);
    assert.equal(committed.engine.hostImportsCount, 0);

    // 1. Independent JS step-by-step witness replay (no BFS)
    const replay = replayWitness(key, "teaching", committed.witness);
    assert.equal(replay.ok, true, replay.message);
    assert.equal(replay.stepCount, committed.witness.stepCount);
    assert.equal(replay.violatedInvariantId, committed.witness.violatedInvariantId);

    // 2. Compiled WASM (bounded-edge + pkg/verify) vs JS oracle parity
    const handle = await loadCuratedModelInstance(descriptor);
    const limits = { maxStates: DEFAULT_MAX_STATES, maxEdges: DEFAULT_MAX_EDGES, maxDepth: 64, timeoutMs: 5000 };
    const wasmBounded = await runModelVerification(handle, limits);
    const wasmPkg = await runModelVerification(handle, {
      maxStates: DEFAULT_MAX_STATES,
      maxEdges: UNLIMITED,
      maxDepth: 64,
    });
    const jsRun = exploreModel(key, "teaching");

    for (const run of [wasmBounded, wasmPkg]) {
      assert.equal(run.verdict, VERDICTS.FAIL);
      assert.equal(run.discoveredStates, jsRun.discoveredStates);
      assert.equal(run.examinedEdges, jsRun.examinedEdges);
      assert.equal(run.maxStateDepth, jsRun.maxStateDepth);
      assert.equal(run.violatedInvariantId, jsRun.violatedInvariantId);
      assert.deepEqual(run.witnessActions, jsRun.witness.actions);
      assert.deepEqual(run.witnessActions, committed.witness.actions);
    }

    // 3. Bit-for-bit witnessDigest & bundleDigest parity
    const rebuilt = await buildCuratedEvidenceBundle({
      descriptor,
      verification: wasmBounded,
      limits,
      exportedAtUtc: "2026-01-01T00:00:00.000Z",
    });
    assert.equal(rebuilt.digests.witnessDigest, committed.digests.witnessDigest);
    assert.equal(rebuilt.digests.bundleDigest, committed.digests.bundleDigest);
  });
}
