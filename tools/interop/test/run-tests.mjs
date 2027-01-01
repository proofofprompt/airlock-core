#!/usr/bin/env node
/**
 * Airlock Core — CORE-013 Interoperability Automated Test Suite
 *
 * Covers:
 *  1. ITF (Apalache ADR-015 / Quint) exporter & importer across real M0-M3 Mode A witnesses
 *  2. Strict UNVERIFIED-on-import invariant and pinned WASM replay verification
 *  3. Independent Python 3.9+ stdlib consumer (`tools/interop/verify_evidence.py`):
 *     - RFC 8785 JCS byte-for-byte parity (numbers + UTF-16 key sorting)
 *     - Strict RFC 8259 JSON parser rejections (duplicate keys, non-finite, depth, size, trailing, lone surrogates)
 *     - Full 5-digest & canonical-byte parity across all 8 M0-M3 Mode A bundles + 2 adapted @al9/evidence fixtures
 *     - Negative tamper & non-false-pass invariant rejections
 */

import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  canonicalizeJson,
  instantiateModel,
  runModelVerification,
} from '../../../packages/engine/src/index.js';
import {
  MODES,
  REPLAY_STATUS,
  StrictJsonError,
  VERDICTS,
  canonicalHash,
  canonicalValuesEqual,
  canonicalizeJcs,
  createEvidenceBundle,
  createWasmStepAdapter,
  parseAndValidateBundle,
} from '../../../packages/evidence/src/index.js';
import {
  ITF_CANDIDATE_SCHEMA,
  ITF_IMPORT_STATUS,
  decodeItfValue,
  exportWitnessToItf,
  importItfTrace,
  replayItfCandidateTrace,
} from '../itf.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '../../..');
const PY_VERIFIER = path.join(REPO_ROOT, 'tools/interop/verify_evidence.py');

let passed = 0;
let failed = 0;

async function test(name, fn) {
  const start = performance.now();
  try {
    await fn();
    const ms = (performance.now() - start).toFixed(2);
    passed += 1;
    console.log(`  [PASS] ${name} (${ms} ms)`);
  } catch (err) {
    const ms = (performance.now() - start).toFixed(2);
    failed += 1;
    console.error(`  [FAIL] ${name} (${ms} ms): ${err.stack || err.message}`);
  }
}

function runPythonVerifier(args, stdinText = undefined) {
  const res = spawnSync('python3', [PY_VERIFIER, ...args], {
    input: stdinText,
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024,
  });
  if (res.error) throw res.error;
  return {
    status: res.status,
    stdout: res.stdout,
    stderr: res.stderr,
    json: res.stdout.trim() ? JSON.parse(res.stdout) : null,
  };
}

/**
 * Build real Mode A bundles for all 16 curated models (M0-M7 guarded & teaching).
 */
async function buildAllModeABundles() {
  const manifestPath = path.join(REPO_ROOT, 'packages/engine/dist/models-manifest.json');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  const bundles = new Map();
  const handles = new Map();
  const results = new Map();

  for (const meta of manifest.models) {
    const wasmBytes = fs.readFileSync(path.join(REPO_ROOT, 'packages/engine', meta.wasmPath));
    const handle = await instantiateModel(wasmBytes, { expectedSha256: meta.wasmSha256 });
    const res = await runModelVerification(handle);
    handles.set(meta.modelKey, handle);
    results.set(meta.modelKey, res);

    const isFail = res.verdict === VERDICTS.FAIL;
    const witness = isFail
      ? {
          violatedInvariantId: res.violatedInvariantId,
          stepCount: res.witnessStepCount,
          initialState: res.witness.initialState,
          actions: res.witness.actions,
          states: res.witness.steps.map((s) => s.state),
          steps: res.witness.steps.slice(1).map((s) => ({
            index: s.step,
            action: s.action,
            resultingState: s.state,
          })),
        }
      : null;

    const built = await createEvidenceBundle({
      mode: MODES.CURATED_WASM,
      model: {
        id: meta.modelId,
        revision: '1.0.0',
        variant: meta.variant,
        sourceSha256: meta.sourceBundleSha256,
        assumptions: meta.assumptions,
        initialState: meta.initialState,
        finiteDomains: meta.finiteDomains,
        invariants: meta.invariants.map((inv) => ({
          id: inv.id,
          expression: inv.formula,
        })),
        actions: meta.actionOrder,
      },
      engine: {
        engineId: 'al9-mode-a-wasm',
        compilerVersion: res.compilerVersion,
        verifyVersion: res.verifyLibrary,
        buildId: meta.modelKey,
        wasmSha256: meta.wasmSha256,
        vfsSha256: null,
        abi: res.abiVersion,
        hostImportsCount: handle.importsCount,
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
        verdict: res.verdict,
        terminationReason: isFail ? 'VIOLATION_FOUND' : 'EXHAUSTED',
        discoveredStates: res.discoveredStates,
        examinedEdges: res.examinedEdges,
        maxStateDepth: res.maxStateDepth,
        rawVerifyDepth: res.rawVerifyDepth,
        ...(isFail ? { violatedInvariantId: res.violatedInvariantId } : {}),
      },
      witness,
      nonDeterministicObservation: {
        solveMs: res.volatile.solveMs,
        memoryAfterBytes: res.volatile.memoryAfterBytes,
        exportedAtUtc: '2026-12-31T00:00:00Z',
      },
    });

    bundles.set(meta.modelKey, built);
  }

  return { manifest, bundles, handles, results };
}

console.log('Airlock Core — CORE-013 Interoperability Test Suite');
console.log('===================================================');

const pyVer = execFileSync('python3', ['--version'], { encoding: 'utf8' }).trim();
console.log(`Runtimes: Node ${process.version}, ${pyVer}`);

const modeA = await buildAllModeABundles();

// ---------------------------------------------------------------------------
// 1. ITF Exporter / Importer & Unverified-Import Invariant Tests
// ---------------------------------------------------------------------------

await test('itf: exports M0-M3 teaching FAIL witnesses to valid ITF JSON and round-trips as strictly UNVERIFIED', () => {
  for (const key of ['m0-teaching', 'm1-teaching', 'm2-teaching', 'm3-teaching']) {
    const built = modeA.bundles.get(key);
    assert.ok(built, `Expected bundle for ${key}`);
    const exported = exportWitnessToItf(built.bundle, {
      encodeBigInts: true,
      encodeOptionNulls: key === 'm2-teaching',
      setFields: key === 'm3-teaching' ? ['members'] : [],
    });

    assert.equal(exported.itf['#meta'].format, 'ITF');
    assert.equal(exported.itf.states.length, built.bundle.witness.states.length);
    for (let i = 0; i < exported.itf.states.length; i++) {
      assert.equal(exported.itf.states[i]['#meta'].index, i);
    }

    const imported = importItfTrace(exported.canonicalJson);
    assert.equal(imported.schema, ITF_CANDIDATE_SCHEMA);
    // Core invariant: imported ITF trace MUST ALWAYS be UNVERIFIED
    assert.equal(imported.verificationStatus, ITF_IMPORT_STATUS.UNVERIFIED);
    assert.equal(imported.replayVerified, false);
    assert.equal(imported.promotedToPass, false);
    assert.equal(imported.establishesModelTruth, false);
    assert.equal(imported.hasCompleteActionLabels, true);
    assert.equal(imported.stepCount, built.bundle.witness.stepCount);
    assert.deepEqual(imported.actions, built.bundle.witness.actions);
    assert.equal(canonicalValuesEqual(imported.states, built.bundle.witness.states), true);
  }
});

await test('itf: refuses to export PASS or non-FAIL bundles (no fabricated witnesses)', () => {
  for (const key of ['m0-guarded', 'm1-guarded', 'm2-guarded', 'm3-guarded']) {
    const built = modeA.bundles.get(key);
    assert.throws(() => exportWitnessToItf(built.bundle), /Cannot export ITF trace from non-FAIL bundle/);
  }
});

await test('itf: decodes #bigint (incl. > MAX_SAFE_INTEGER), #set, #tup, #map, Quint Option, and rejects #unserializable', () => {
  assert.equal(decodeItfValue({ '#bigint': '42' }), 42);
  assert.equal(decodeItfValue({ '#bigint': '-7' }), -7);
  assert.equal(decodeItfValue({ '#bigint': '18446744073709551615' }), '18446744073709551615');
  assert.deepEqual(decodeItfValue({ '#set': ['A', 'B'] }), ['A', 'B']);
  assert.deepEqual(decodeItfValue({ '#tup': [1, true] }), [1, true]);
  assert.deepEqual(decodeItfValue({ '#map': [['k1', { '#bigint': '1' }], ['k2', { '#bigint': '2' }]] }), {
    k1: 1,
    k2: 2,
  });
  assert.deepEqual(decodeItfValue({ '#map': [[{ '#bigint': '1' }, 'one']] }), [[1, 'one']]);
  assert.equal(decodeItfValue({ tag: 'None', value: { '#tup': [] } }), null);
  assert.equal(decodeItfValue({ tag: 'Some', value: { '#bigint': '5' } }), 5);
  assert.throws(() => decodeItfValue({ '#unserializable': 'Int' }), /#unserializable/);
});

await test('itf: rejects untrusted ITF JSON with duplicate keys or trailing data', () => {
  assert.throws(
    () => importItfTrace('{"vars":["x"],"vars":["y"],"states":[{"x":1}]}'),
    (err) => err instanceof StrictJsonError && err.code === 'DUPLICATE_KEY'
  );
  assert.throws(
    () => importItfTrace('{"vars":["x"],"states":[{"x":1}]} trailing'),
    (err) => err instanceof StrictJsonError && err.code === 'TRAILING_DATA'
  );
});

await test('itf: state-only ITF trace imports as UNVERIFIED and cannot be promoted without actions', () => {
  const stateOnlyItf = JSON.stringify({
    '#meta': { format: 'ITF', source: 'apalache-state-only' },
    vars: ['inner', 'outer'],
    states: [
      { '#meta': { index: 0 }, inner: false, outer: false },
      { '#meta': { index: 1 }, inner: true, outer: false },
      { '#meta': { index: 2 }, inner: true, outer: true },
    ],
  });

  const imported = importItfTrace(stateOnlyItf);
  assert.equal(imported.verificationStatus, ITF_IMPORT_STATUS.UNVERIFIED);
  assert.equal(imported.hasCompleteActionLabels, false);
  assert.deepEqual(imported.actions, [null, null]);

  const m0Handle = modeA.handles.get('m0-teaching');
  const m0Actions = ['open_inner', 'open_outer', 'close_inner', 'close_outer'];
  const driver = createWasmStepAdapter({
    model_step: m0Handle.inst.exports.model_step,
    model_check_state: m0Handle.inst.exports.model_check_state,
    encodeState: (s) => (s.inner ? 2 : 0) | (s.outer ? 1 : 0),
    decodeState: (id) => ({ inner: (id & 2) !== 0, outer: (id & 1) !== 0 }),
    encodeAction: (a) => m0Actions.indexOf(a),
    invariantId: 'M0_MUTUAL_EXCLUSION',
  });

  const replayRes = replayItfCandidateTrace(imported, { wasmDriver: driver });
  assert.equal(replayRes.ok, false);
  assert.equal(replayRes.status, REPLAY_STATUS.REPLAY_REJECTED);
  assert.equal(replayRes.verificationStatus, ITF_IMPORT_STATUS.UNVERIFIED);
});

await test('itf: pinned WASM replay verifies valid M0 & M3 imported ITF traces and rejects tampered ITF traces', () => {
  // M0 replay
  const m0Bundle = modeA.bundles.get('m0-teaching').bundle;
  const m0Handle = modeA.handles.get('m0-teaching');
  const m0Actions = ['open_inner', 'open_outer', 'close_inner', 'close_outer'];
  const m0Driver = createWasmStepAdapter({
    model_step: m0Handle.inst.exports.model_step,
    model_check_state: m0Handle.inst.exports.model_check_state,
    encodeState: (s) => (s.inner ? 2 : 0) | (s.outer ? 1 : 0),
    decodeState: (id) => ({
      code: `${(id & 2) !== 0 ? '1' : '0'}${(id & 1) !== 0 ? '1' : '0'}`,
      inner: (id & 2) !== 0,
      outer: (id & 1) !== 0,
    }),
    encodeAction: (a) => m0Actions.indexOf(a),
    invariantId: 'M0_MUTUAL_EXCLUSION',
  });

  const m0Exported = exportWitnessToItf(m0Bundle);
  const m0Imported = importItfTrace(m0Exported.canonicalJson);
  assert.equal(m0Imported.verificationStatus, ITF_IMPORT_STATUS.UNVERIFIED);

  const m0Replayed = replayItfCandidateTrace(m0Imported, { wasmDriver: m0Driver });
  assert.equal(m0Replayed.ok, true);
  assert.equal(m0Replayed.status, REPLAY_STATUS.REPLAY_VERIFIED);
  assert.equal(m0Replayed.violatedInvariantId, 'M0_MUTUAL_EXCLUSION');
  assert.notEqual(m0Replayed.status, VERDICTS.PASS);

  // Tampered M0 ITF trace (forged intermediate state) -> REPLAY_REJECTED
  const tamperedItf = structuredClone(m0Exported.itf);
  tamperedItf.states[1].outer = true;
  const tamperedImported = importItfTrace(tamperedItf);
  const tamperedReplay = replayItfCandidateTrace(tamperedImported, { wasmDriver: m0Driver });
  assert.equal(tamperedReplay.ok, false);
  assert.equal(tamperedReplay.status, REPLAY_STATUS.REPLAY_REJECTED);
  assert.equal(tamperedReplay.verificationStatus, ITF_IMPORT_STATUS.UNVERIFIED);

  // M3 replay
  const m3Bundle = modeA.bundles.get('m3-teaching').bundle;
  const m3Handle = modeA.handles.get('m3-teaching');
  const m3Res = modeA.results.get('m3-teaching');
  const m3Actions = [
    'approve_A',
    'approve_B',
    'approve_C',
    'approve_D',
    'rotate_replace_A',
    'rotate_replace_B',
    'rotate_replace_C',
    'cancel',
    'execute',
  ];
  const byJson = new Map();
  const byId = new Map();
  for (const s of m3Res.witness.steps) {
    byJson.set(canonicalizeJson(s.state), s.stateId);
    byId.set(s.stateId, s.state);
  }
  const m3Driver = createWasmStepAdapter({
    model_step: m3Handle.inst.exports.model_step,
    model_check_state: m3Handle.inst.exports.model_check_state,
    encodeState: (st) => {
      const id = byJson.get(canonicalizeJson(st));
      if (id === undefined) throw new Error('Unmapped M3 state');
      return id;
    },
    decodeState: (id) => byId.get(id),
    encodeAction: (a) => m3Actions.indexOf(a),
    invariantId: 'M3_QUALIFYING_QUORUM',
  });

  const m3Exported = exportWitnessToItf(m3Bundle);
  const m3Imported = importItfTrace(m3Exported.canonicalJson);
  assert.equal(m3Imported.verificationStatus, ITF_IMPORT_STATUS.UNVERIFIED);
  const m3Replayed = replayItfCandidateTrace(m3Imported, { wasmDriver: m3Driver });
  assert.equal(m3Replayed.ok, true);
  assert.equal(m3Replayed.status, REPLAY_STATUS.REPLAY_VERIFIED);
  assert.equal(m3Replayed.stepCount, 4);
  assert.equal(m3Replayed.violatedInvariantId, 'M3_QUALIFYING_QUORUM');
});

// ---------------------------------------------------------------------------
// 2. Independent Python Consumer: RFC 8785 JCS & Strict JSON Parity
// ---------------------------------------------------------------------------

await test('python-consumer: byte-for-byte RFC 8785 JCS parity on official number & UTF-16 key-sort vectors', async () => {
  const vectors = [
    {
      numbers: [333333333.33333329, 1e30, 4.5, 2e-3, 0.000000000000000000000000001, -0],
      boundaries: [1e20, 1e21, 1e-6, 1e-7, 1.23e-7, -1e-7, 0, -0],
    },
    {
      '\u20ac': 'Euro Sign',
      '\r': 'Carriage Return',
      '1': 'One',
      '\u0080': 'Control',
      '\ufb33': 'Hebrew Letter Dalet With Dagesh',
      '\ud83d\ude00': 'Emoji: Grinning Face',
      '\u00f6': 'Latin Small Letter O With Diaeresis',
    },
    {
      controls: '\b\t\n\f\r\u0000\u0001\u001f"\\/',
      nested: [{ b: true, a: false, c: null }],
    },
  ];

  for (const vec of vectors) {
    const nodeHash = await canonicalHash(vec);
    const pyRes = runPythonVerifier(['--jcs'], JSON.stringify(vec));
    assert.equal(pyRes.status, 0, `Python JCS failed: ${pyRes.stderr}`);
    assert.equal(pyRes.json.ok, true);
    assert.equal(pyRes.json.canonical, nodeHash.canonical);
    assert.equal(pyRes.json.sha256, nodeHash.digest);
  }
});

await test('python-consumer: strict RFC 8259 JSON parser rejects duplicate keys, non-finite numbers, trailing data, lone surrogates, excessive depth, and >1 MiB', () => {
  const negativeCases = [
    ['duplicate top-level key', '{"a":1,"a":2}', 'DUPLICATE_KEY'],
    ['duplicate nested key', '{"x":[{"k":1,"k":2}]}', 'DUPLICATE_KEY'],
    ['duplicate __proto__', '{"__proto__":{},"__proto__":{}}', 'DUPLICATE_KEY'],
    ['non-finite NaN', '{"x":NaN}', 'UNEXPECTED_TOKEN'],
    ['non-finite Infinity', '{"x":Infinity}', 'UNEXPECTED_TOKEN'],
    ['overflow float 1e309', '{"x":1e309}', 'NON_FINITE_NUMBER'],
    ['trailing data', '{"a":1} extra', 'TRAILING_DATA'],
    ['unescaped control char', '{"a":"line\nbreak"}', 'UNESCAPED_CONTROL_CHAR'],
    ['lone high surrogate', '"\\ud800"', 'LONE_SURROGATE'],
    ['lone low surrogate', '"\\udc00"', 'LONE_SURROGATE'],
    ['excessive depth > 64', '['.repeat(70) + ']'.repeat(70), 'MAX_DEPTH_EXCEEDED'],
    ['oversized > 1 MiB', `{"a":"${'x'.repeat(1048576)}"}`, 'PAYLOAD_TOO_LARGE'],
  ];

  for (const [label, payload, expectedCode] of negativeCases) {
    const pyRes = runPythonVerifier(['--jcs'], payload);
    assert.equal(pyRes.status, 1, `Expected rejection for ${label}`);
    assert.equal(pyRes.json.ok, false, `Expected ok=false for ${label}`);
    assert.equal(pyRes.json.code, expectedCode, `Wrong code for ${label}: ${JSON.stringify(pyRes.json)}`);
  }
});

// ---------------------------------------------------------------------------
// 3. Independent Python Consumer: Full M0-M3 + Fixture Bundle Parity
// ---------------------------------------------------------------------------

await test('python-consumer: verifies all 16 M0-M7 Mode A bundles + 2 adapted @al9/evidence fixtures with 100% 5-digest & canonical-byte parity', async () => {
  assert.equal(modeA.bundles.size, 16, 'Expected 16 curated Mode A bundles (M0-M7)');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'al9-core-013-interop-'));
  try {
    const expectedByFile = new Map();
    const filePaths = [];

    // 1. All 16 real M0-M7 Mode A bundles
    for (const [key, built] of modeA.bundles.entries()) {
      const filePath = path.join(tmpDir, `${key}.bundle.json`);
      fs.writeFileSync(filePath, built.prettyJson, 'utf8');
      filePaths.push(filePath);
      const nodeCanon = await canonicalHash(built.bundle);
      expectedByFile.set(filePath, {
        digests: built.digests,
        canonicalSha256: nodeCanon.digest,
        canonicalBytesLength: Buffer.byteLength(nodeCanon.canonical, 'utf8'),
      });
    }

    // 2. Existing @al9/evidence legacy fixtures adapted to al9.evidence-bundle.v1
    const fixtureFiles = [
      'packages/evidence/test/fixtures/m0-unguarded.blood.json',
      'packages/evidence/test/fixtures/phase2-exported-airlock-fail.json',
    ];
    for (const rel of fixtureFiles) {
      const raw = fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8');
      const adapted = await parseAndValidateBundle(raw);
      assert.equal(adapted.ok, true, `Fixture ${rel} should adapt cleanly`);
      const outPath = path.join(tmpDir, `${path.basename(rel)}.v1.json`);
      fs.writeFileSync(outPath, JSON.stringify(adapted.bundle, null, 2), 'utf8');
      filePaths.push(outPath);
      const nodeCanon = await canonicalHash(adapted.bundle);
      expectedByFile.set(outPath, {
        digests: adapted.recomputedDigests,
        canonicalSha256: nodeCanon.digest,
        canonicalBytesLength: Buffer.byteLength(nodeCanon.canonical, 'utf8'),
      });
    }

    const pyRes = runPythonVerifier(filePaths);
    assert.equal(pyRes.status, 0, `Python verifier failed: ${pyRes.stdout}\n${pyRes.stderr}`);
    const report = pyRes.json;
    assert.equal(report.schema, 'al9.interop-report.v1');
    assert.equal(report.consumer.language, 'python');
    assert.deepEqual(report.consumer.thirdPartyDependencies, []);
    const expectedTotal = modeA.bundles.size + fixtureFiles.length;
    assert.equal(report.summary.totalBundles, expectedTotal);
    assert.equal(report.summary.passed, expectedTotal);
    assert.equal(report.summary.failed, 0);
    assert.deepEqual(report.discrepancies, []);

    for (const entry of report.results) {
      const exp = expectedByFile.get(entry.source);
      assert.ok(exp, `Unexpected result source: ${entry.source}`);
      assert.equal(entry.ok, true);
      assert.equal(entry.status, 'DIGEST_VERIFIED');
      assert.deepEqual(entry.recomputedDigests, exp.digests);
      assert.equal(entry.canonicalSha256, exp.canonicalSha256);
      assert.equal(entry.canonicalBytesLength, exp.canonicalBytesLength);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

await test('python-consumer: volatile nonDeterministicObservation mutation preserves all 5 digests', () => {
  const original = modeA.bundles.get('m3-teaching').bundle;
  const mutated = structuredClone(original);
  mutated.nonDeterministicObservation = {
    solveMs: 99999.5,
    exportedAtUtc: '2099-01-01T00:00:00Z',
    hostNote: 'different-os-and-clock',
  };
  const pyRes = runPythonVerifier(['-'], JSON.stringify(mutated));
  assert.equal(pyRes.status, 0);
  assert.equal(pyRes.json.results[0].ok, true);
  assert.deepEqual(pyRes.json.results[0].recomputedDigests, original.digests);
});

await test('python-consumer: rejects negative tamper & non-false-pass violations', () => {
  const passBundle = modeA.bundles.get('m0-guarded').bundle;
  const failBundle = modeA.bundles.get('m0-teaching').bundle;

  // 1. Fabricated witness on PASS bundle
  const fabricatedPass = structuredClone(passBundle);
  fabricatedPass.witness = structuredClone(failBundle.witness);
  let pyRes = runPythonVerifier(['-'], JSON.stringify(fabricatedPass));
  assert.equal(pyRes.status, 1);
  assert.equal(pyRes.json.results[0].status, 'SCHEMA_REJECTED');
  assert.equal(pyRes.json.results[0].code, 'FABRICATED_PASS_WITNESS');

  // 2. Witness attached to INCONCLUSIVE bundle
  const badInconclusive = structuredClone(passBundle);
  badInconclusive.report.verdict = 'INCONCLUSIVE';
  badInconclusive.report.terminationReason = 'STATE_LIMIT';
  badInconclusive.witness = structuredClone(failBundle.witness);
  pyRes = runPythonVerifier(['-'], JSON.stringify(badInconclusive));
  assert.equal(pyRes.status, 1);
  assert.equal(pyRes.json.results[0].status, 'SCHEMA_REJECTED');
  assert.equal(pyRes.json.results[0].code, 'UNEXPECTED_WITNESS');

  // 3. Missing witness on FAIL bundle
  const missingWitness = structuredClone(failBundle);
  missingWitness.witness = null;
  pyRes = runPythonVerifier(['-'], JSON.stringify(missingWitness));
  assert.equal(pyRes.status, 1);
  assert.equal(pyRes.json.results[0].status, 'SCHEMA_REJECTED');
  assert.equal(pyRes.json.results[0].code, 'MISSING_FAIL_WITNESS');

  // 4. steps.length !== actions.length
  const badSteps = structuredClone(failBundle);
  badSteps.witness.steps = badSteps.witness.steps.slice(0, 1);
  pyRes = runPythonVerifier(['-'], JSON.stringify(badSteps));
  assert.equal(pyRes.status, 1);
  assert.equal(pyRes.json.results[0].status, 'SCHEMA_REJECTED');
  assert.equal(pyRes.json.results[0].code, 'STEP_COUNT_MISMATCH');

  // 5. Tampered report count without recomputing digests
  const tamperedReport = structuredClone(failBundle);
  tamperedReport.report.discoveredStates = 999;
  pyRes = runPythonVerifier(['-'], JSON.stringify(tamperedReport));
  assert.equal(pyRes.status, 1);
  assert.equal(pyRes.json.results[0].status, 'DIGEST_REJECTED');
  assert.equal(pyRes.json.results[0].code, 'DIGEST_MISMATCH');

  // 6. Tampered model.sourceText vs model.sourceSha256
  const tamperedSource = structuredClone(passBundle);
  tamperedSource.model.sourceText = 'fn forged() {}';
  pyRes = runPythonVerifier(['-'], JSON.stringify(tamperedSource));
  assert.equal(pyRes.status, 1);
  assert.equal(pyRes.json.results[0].status, 'DIGEST_REJECTED');
  assert.equal(pyRes.json.results[0].code, 'TAMPERED_SOURCE_DIGEST');

  // 7. Boolean step.index (Python True == 1 edge case) must be rejected
  const boolStepIndex = structuredClone(failBundle);
  boolStepIndex.witness.steps[0].index = true;
  pyRes = runPythonVerifier(['-'], JSON.stringify(boolStepIndex));
  assert.equal(pyRes.status, 1);
  assert.equal(pyRes.json.results[0].status, 'SCHEMA_REJECTED');
  assert.equal(pyRes.json.results[0].code, 'INVALID_STEP_INDEX');
});

console.log(`\nCORE-013 Interoperability Test Summary: ${passed} passed, ${failed} failed.`);
if (failed > 0) {
  process.exit(1);
}
