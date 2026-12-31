#!/usr/bin/env node
/**
 * Airlock Core — M4–M7 Reference Model Package & Oracle Parity Regression Suite
 *
 * Verifies:
 *   1. All 4 reference model packages (M4–M7) pass `tools/model-template/validate-model.mjs` with 0 errors.
 *   2. Independent step-by-step witness replay (`replayWitness`) reproduces every teaching counterexample.
 *   3. Independent deterministic BFS (`exploreModel`) confirms shortest-path minimality for every teaching
 *      counterexample and exhaustively rechecks every guarded model (`PASS`).
 *   4. Bit-for-bit `bundleDigest` and `witnessDigest` parity between freshly built bundles and committed
 *      `evidence/*.evidence.json` files.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { VERDICTS, parseAndValidateBundle } from "../../packages/evidence/src/index.js";
import { validateModelPackage } from "../../tools/model-template/validate-model.mjs";
import {
  MODEL_KEYS,
  MODEL_SPECS,
  PENDING_WASM_SHA256,
  REFERENCE_ENGINE_ID,
  buildEvidenceBundle,
  exploreModel,
  replayWitness,
} from "../reference-explorer.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "../..");

for (const key of MODEL_KEYS) {
  const spec = MODEL_SPECS[key];
  const pkgDir = resolve(REPO_ROOT, spec.packageDir);

  test(`${spec.name}: passes al9.model-package.v1 template validator with 0 errors`, async () => {
    const res = await validateModelPackage(pkgDir);
    assert.equal(
      res.ok,
      true,
      `Expected 0 validation errors for ${key}, got: ${JSON.stringify(res.errors)}`
    );
    assert.equal(res.errors.length, 0);
    assert.equal(res.modelId, spec.id);
    assert.equal(res.variants.guarded.verdict, VERDICTS.PASS);
    assert.equal(res.variants.teaching.verdict, VERDICTS.FAIL);
  });

  test(`${spec.name}: guarded variant exhaustively rechecks PASS with bit-for-bit digest parity`, async () => {
    const committedPath = resolve(pkgDir, "evidence/guarded.evidence.json");
    const committedRaw = readFileSync(committedPath, "utf8");
    const validated = await parseAndValidateBundle(committedRaw);
    assert.equal(validated.ok, true, validated.message);
    const committed = validated.bundle;

    // Honest provenance check: JS reference BFS pending Path C Blood WASM compilation
    assert.equal(committed.engine.engineId, REFERENCE_ENGINE_ID);
    assert.equal(committed.engine.wasmSha256, PENDING_WASM_SHA256);
    assert.equal(committed.report.provenance?.wasmCompiled, false);

    // Exhaustive BFS recheck
    const run = exploreModel(key, "guarded");
    assert.equal(run.verdict, VERDICTS.PASS);
    assert.equal(run.witness, null);
    assert.equal(run.discoveredStates, committed.report.discoveredStates);
    assert.equal(run.examinedEdges, committed.report.examinedEdges);
    assert.equal(run.maxStateDepth, committed.report.maxStateDepth);

    // Bit-for-bit bundleDigest & witnessDigest parity
    const rebuilt = await buildEvidenceBundle(key, "guarded");
    assert.equal(rebuilt.digests.witnessDigest, null);
    assert.equal(rebuilt.digests.witnessDigest, committed.digests.witnessDigest);
    assert.equal(rebuilt.digests.bundleDigest, committed.digests.bundleDigest);
  });

  test(`${spec.name}: teaching variant reproduces shortest FAIL counterexample with bit-for-bit digest parity`, async () => {
    const committedPath = resolve(pkgDir, "evidence/teaching.evidence.json");
    const committedRaw = readFileSync(committedPath, "utf8");
    const validated = await parseAndValidateBundle(committedRaw);
    assert.equal(validated.ok, true, validated.message);
    const committed = validated.bundle;

    assert.equal(committed.engine.engineId, REFERENCE_ENGINE_ID);
    assert.equal(committed.engine.wasmSha256, PENDING_WASM_SHA256);
    assert.equal(committed.report.provenance?.wasmCompiled, false);

    // 1. Independent step-by-step witness replay (no BFS)
    const replay = replayWitness(key, "teaching", committed.witness);
    assert.equal(replay.ok, true, replay.message);
    assert.equal(replay.stepCount, committed.witness.stepCount);
    assert.equal(replay.violatedInvariantId, committed.witness.violatedInvariantId);

    // 2. Independent BFS shortest-path confirmation
    const bfs = exploreModel(key, "teaching");
    assert.equal(bfs.verdict, VERDICTS.FAIL);
    assert.notEqual(bfs.witness, null);
    assert.equal(bfs.witness.stepCount, committed.witness.stepCount);
    assert.deepEqual(bfs.witness.actions, committed.witness.actions);
    assert.equal(bfs.witness.violatedInvariantId, committed.witness.violatedInvariantId);

    // 3. Bit-for-bit witnessDigest & bundleDigest parity
    const rebuilt = await buildEvidenceBundle(key, "teaching");
    assert.equal(rebuilt.digests.witnessDigest, committed.digests.witnessDigest);
    assert.equal(rebuilt.digests.bundleDigest, committed.digests.bundleDigest);
  });
}
