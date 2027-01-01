#!/usr/bin/env node
/**
 * Airlock Core — Cross-Branch Integration Interoperability Corpus Rerun (CORE-013)
 *
 * Independently runs `tools/interop/verify_evidence.py` (Python 3.9+ stdlib only)
 * across the complete integrated corpus:
 *   1. All 22 CORE-007 evidence corpus fixtures (`packages/evidence/test/fixtures/corpus/manifest.json`)
 *   2. All 8 compiled CORE-006 M4-M7 evidence bundles (`models/m{4..7}-* /evidence/*.evidence.json`)
 *   3. All 16 live M0-M7 bundles exported by `@al9/cli` (`airlock check --all`)
 *   4. All 16 live M0-M7 bundles exported by `@al9/sdk` (`checkModel`)
 */

import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  canonicalHash,
  parseAndValidateBundle,
} from '../../../packages/evidence/src/index.js';
import {
  checkModel,
  listCuratedModels,
} from '../../../packages/sdk/src/index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '../../..');
const PY_VERIFIER = path.join(REPO_ROOT, 'tools/interop/verify_evidence.py');
const CLI_BIN = path.join(REPO_ROOT, 'packages/cli/bin/airlock.mjs');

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
    maxBuffer: 32 * 1024 * 1024,
  });
  if (res.error) throw res.error;
  return {
    status: res.status,
    stdout: res.stdout,
    stderr: res.stderr,
    json: res.stdout.trim() ? JSON.parse(res.stdout) : null,
  };
}

console.log('Airlock Core — CORE-013 Integrated Interoperability Corpus Rerun');
console.log('================================================================');
const pyVer = execFileSync('python3', ['--version'], { encoding: 'utf8' }).trim();
console.log(`Runtimes: Node ${process.version}, ${pyVer}`);

// ---------------------------------------------------------------------------
// 1. All 22 CORE-007 Evidence Corpus Fixtures
// ---------------------------------------------------------------------------

await test('core-007 corpus: exact Python parity across all 22 positive & negative corpus fixtures', async () => {
  const corpusDir = path.join(REPO_ROOT, 'packages/evidence/test/fixtures/corpus');
  const manifest = JSON.parse(fs.readFileSync(path.join(corpusDir, 'manifest.json'), 'utf8'));
  assert.equal(manifest.fixtures.length, 22, 'Expected 22 CORE-007 corpus fixtures');

  let checkedCount = 0;
  let validBundlesChecked = 0;
  let jcsVectorsChecked = 0;
  let rejectedBundlesChecked = 0;

  for (const fx of manifest.fixtures) {
    const filePath = path.join(corpusDir, fx.file);
    assert.equal(fs.existsSync(filePath), true, `Missing fixture file: ${fx.file}`);

    if (fx.kind === 'jcs-vectors') {
      const vecDoc = JSON.parse(fs.readFileSync(filePath, 'utf8'));
      assert.ok(Array.isArray(vecDoc.vectors) && vecDoc.vectors.length > 0);
      for (const vec of vecDoc.vectors) {
        const pyRes = runPythonVerifier(['--jcs'], JSON.stringify(vec.input));
        assert.equal(pyRes.status, 0, `JCS vector ${vec.id} failed in Python: ${pyRes.stderr}`);
        assert.equal(pyRes.json.ok, true);
        assert.equal(pyRes.json.canonical, vec.expectedCanonicalJson, `JCS canonical mismatch for ${vec.id}`);
        assert.equal(
          Buffer.from(pyRes.json.canonical, 'utf8').toString('hex'),
          vec.expectedUtf8Hex,
          `JCS UTF-8 hex mismatch for ${vec.id}`
        );
        assert.equal(pyRes.json.sha256, vec.expectedSha256, `JCS SHA-256 mismatch for ${vec.id}`);
        jcsVectorsChecked += 1;
      }
      checkedCount += 1;
      continue;
    }

    const pyRes = runPythonVerifier(['--report-only', filePath]);
    assert.equal(pyRes.status, 0, `Python --report-only crashed on ${fx.id}: ${pyRes.stderr}`);
    assert.equal(pyRes.json.results.length, 1);
    const entry = pyRes.json.results[0];

    const rawText = fs.readFileSync(filePath, 'utf8');
    const nodeRes = await parseAndValidateBundle(rawText);

    if (fx.expected.integrityStatus === 'VALID') {
      assert.equal(entry.ok, true, `${fx.id}: expected Python DIGEST_VERIFIED, got ${JSON.stringify(entry)}`);
      assert.equal(entry.status, 'DIGEST_VERIFIED', `${fx.id}: wrong Python status`);
      assert.equal(nodeRes.ok, true, `${fx.id}: expected Node VALID`);
      assert.deepEqual(entry.recomputedDigests, nodeRes.recomputedDigests, `${fx.id}: 5-digest mismatch`);
      const nodeCanon = await canonicalHash(nodeRes.bundle);
      assert.equal(entry.canonicalSha256, nodeCanon.digest, `${fx.id}: canonicalSha256 mismatch`);
      assert.equal(
        entry.canonicalBytesLength,
        Buffer.byteLength(nodeCanon.canonical, 'utf8'),
        `${fx.id}: canonicalBytesLength mismatch`
      );
      validBundlesChecked += 1;
    } else {
      assert.equal(entry.ok, false, `${fx.id}: expected Python rejection (${fx.expected.integrityStatus})`);
      assert.equal(
        entry.status,
        fx.expected.integrityStatus,
        `${fx.id}: status mismatch (expected ${fx.expected.integrityStatus}, got ${entry.status})`
      );
      assert.equal(
        entry.code,
        fx.expected.integrityCode,
        `${fx.id}: code mismatch (expected ${fx.expected.integrityCode}, got ${entry.code})`
      );
      assert.equal(nodeRes.ok, false, `${fx.id}: expected Node rejection`);
      rejectedBundlesChecked += 1;
    }

    checkedCount += 1;
  }

  assert.equal(checkedCount, 22);
  assert.equal(validBundlesChecked, 9, 'Expected 5 positive + 4 integrity-valid/replay-caught bundles');
  assert.equal(rejectedBundlesChecked, 12, 'Expected 12 integrity-rejected negative fixtures');
  assert.ok(jcsVectorsChecked >= 5, 'Expected all JCS canonical vectors verified');
});

// ---------------------------------------------------------------------------
// 2. All 8 Compiled CORE-006 M4-M7 Evidence Bundles
// ---------------------------------------------------------------------------

await test('core-006 m4-m7 bundles: 100% 5-digest & canonical-byte parity across all 8 compiled M4-M7 evidence files', async () => {
  const m4m7Dirs = [
    'models/m4-token-vesting',
    'models/m5-governance-lifecycle',
    'models/m6-revision-deployment-approval',
    'models/m7-agent-permissions',
  ];
  const filePaths = [];
  for (const dir of m4m7Dirs) {
    for (const variant of ['guarded', 'teaching']) {
      const p = path.join(REPO_ROOT, dir, 'evidence', `${variant}.evidence.json`);
      assert.equal(fs.existsSync(p), true, `Missing M4-M7 evidence bundle: ${p}`);
      filePaths.push(p);
    }
  }
  assert.equal(filePaths.length, 8);

  const pyRes = runPythonVerifier(filePaths);
  assert.equal(pyRes.status, 0, `Python verifier failed on M4-M7 bundles: ${pyRes.stdout}\n${pyRes.stderr}`);
  const report = pyRes.json;
  assert.equal(report.summary.totalBundles, 8);
  assert.equal(report.summary.passed, 8);
  assert.equal(report.summary.failed, 0);
  assert.deepEqual(report.discrepancies, []);

  for (const entry of report.results) {
    const raw = fs.readFileSync(entry.source, 'utf8');
    const nodeRes = await parseAndValidateBundle(raw);
    assert.equal(nodeRes.ok, true, `Node failed to validate ${entry.source}`);
    const nodeCanon = await canonicalHash(nodeRes.bundle);

    assert.equal(entry.ok, true);
    assert.equal(entry.status, 'DIGEST_VERIFIED');
    assert.deepEqual(entry.recomputedDigests, nodeRes.recomputedDigests);
    assert.equal(entry.canonicalSha256, nodeCanon.digest);
    assert.equal(entry.canonicalBytesLength, Buffer.byteLength(nodeCanon.canonical, 'utf8'));
  }
});

// ---------------------------------------------------------------------------
// 3. All 16 Live M0-M7 Bundles from @al9/cli (`airlock check --all`) & @al9/sdk (`checkModel`)
// ---------------------------------------------------------------------------

await test('live cli & sdk m0-m7: 100% Python 5-digest & canonical-byte parity across all 16 @al9/cli and 16 @al9/sdk bundles', async () => {
  const curated = listCuratedModels();
  assert.equal(curated.length, 16, 'Expected 16 curated M0-M7 models from @al9/sdk');

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'al9-core-013-live-'));
  const cliOutDir = path.join(tmpDir, 'cli');
  const sdkOutDir = path.join(tmpDir, 'sdk');
  fs.mkdirSync(cliOutDir, { recursive: true });
  fs.mkdirSync(sdkOutDir, { recursive: true });

  try {
    // A. Run `@al9/cli`: `airlock check --all --out <cliOutDir> --json`
    // Exit code 1 is expected because teaching variants produce FAIL verdicts (valid findings).
    const cliRun = spawnSync(
      process.execPath,
      [CLI_BIN, 'check', '--all', '--out', cliOutDir, '--json'],
      { cwd: REPO_ROOT, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 }
    );
    assert.equal(
      cliRun.status,
      1,
      `Expected exit code 1 (teaching FAILs present) from airlock check --all, got ${cliRun.status}\nstderr: ${cliRun.stderr}`
    );
    const cliReport = JSON.parse(cliRun.stdout);
    assert.equal(cliReport.results.length, 16, 'Expected 16 CLI check results');

    const cliFiles = [];
    const cliDigestByKey = new Map();
    for (const item of cliReport.results) {
      assert.ok(
        item.exportedBundlePath && fs.existsSync(item.exportedBundlePath),
        `Missing CLI bundle for ${item.modelKey}`
      );
      cliFiles.push(item.exportedBundlePath);
      cliDigestByKey.set(item.modelKey, item.digests.bundleDigest);
    }
    assert.equal(cliFiles.length, 16);

    const pyCliRes = runPythonVerifier(cliFiles);
    assert.equal(pyCliRes.status, 0, `Python failed on CLI bundles:\n${pyCliRes.stdout}\n${pyCliRes.stderr}`);
    assert.equal(pyCliRes.json.summary.totalBundles, 16);
    assert.equal(pyCliRes.json.summary.passed, 16);
    assert.equal(pyCliRes.json.summary.failed, 0);
    assert.deepEqual(pyCliRes.json.discrepancies, []);

    const pyCliBySource = new Map(pyCliRes.json.results.map((r) => [r.source, r]));
    for (const item of cliReport.results) {
      const pyEntry = pyCliBySource.get(item.exportedBundlePath);
      assert.ok(pyEntry, `Missing Python entry for CLI bundle ${item.modelKey}`);
      const nodeRes = await parseAndValidateBundle(fs.readFileSync(item.exportedBundlePath, 'utf8'));
      assert.equal(nodeRes.ok, true);
      const nodeCanon = await canonicalHash(nodeRes.bundle);
      assert.deepEqual(pyEntry.recomputedDigests, nodeRes.recomputedDigests);
      assert.equal(pyEntry.recomputedDigests.bundleDigest, item.digests.bundleDigest);
      assert.equal(pyEntry.canonicalSha256, nodeCanon.digest);
      assert.equal(pyEntry.canonicalBytesLength, Buffer.byteLength(nodeCanon.canonical, 'utf8'));
    }

    // B. Run `@al9/sdk`: `checkModel(key)` for all 16 models
    const sdkFiles = [];
    const sdkByFile = new Map();
    for (const desc of curated) {
      const res = await checkModel(desc.modelKey);
      const outFile = path.join(sdkOutDir, `${desc.modelKey}.bundle.json`);
      fs.writeFileSync(outFile, res.canonicalJson, 'utf8');
      sdkFiles.push(outFile);
      sdkByFile.set(outFile, { desc, res });

      // Cross-check SDK bundleDigest === CLI bundleDigest bit-for-bit!
      assert.equal(
        res.digests.bundleDigest,
        cliDigestByKey.get(desc.modelKey),
        `CLI vs SDK bundleDigest mismatch for ${desc.modelKey}`
      );
    }
    assert.equal(sdkFiles.length, 16);

    const pySdkRes = runPythonVerifier(sdkFiles);
    assert.equal(pySdkRes.status, 0, `Python failed on SDK bundles:\n${pySdkRes.stdout}\n${pySdkRes.stderr}`);
    assert.equal(pySdkRes.json.summary.totalBundles, 16);
    assert.equal(pySdkRes.json.summary.passed, 16);
    assert.equal(pySdkRes.json.summary.failed, 0);
    assert.deepEqual(pySdkRes.json.discrepancies, []);

    for (const pyEntry of pySdkRes.json.results) {
      const { res } = sdkByFile.get(pyEntry.source);
      const nodeCanon = await canonicalHash(res.bundle);
      assert.equal(pyEntry.ok, true);
      assert.equal(pyEntry.status, 'DIGEST_VERIFIED');
      assert.deepEqual(pyEntry.recomputedDigests, res.digests);
      assert.equal(pyEntry.canonicalSha256, nodeCanon.digest);
      assert.equal(pyEntry.canonicalBytesLength, Buffer.byteLength(nodeCanon.canonical, 'utf8'));
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

console.log(`\nCORE-013 Integrated Corpus Rerun Summary: ${passed} passed, ${failed} failed.`);
if (failed > 0) {
  process.exit(1);
}
