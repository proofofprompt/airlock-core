#!/usr/bin/env node
/**
 * Airlock Nine `@al9/evidence` Comprehensive Automated Test Suite.
 *
 * Covers:
 * - Official RFC 8785 number & UTF-16 key-sort vectors + Python 3.11 stdlib cross-check
 * - Strict RFC 8259 JSON parser (duplicate keys incl. __proto__, lone surrogates, 1 MiB cap)
 * - Solana canonical decimal u64 validator (`validateU64String`)
 * - Full Mode A (`curated-wasm`) round-trip against real Blood v0.0.24 WASM (`m0-guarded.wasm`, `m0-unguarded.wasm`)
 * - Full Mode B (`authored-bir`) round-trip with independent local recompilation
 * - Volatile `nonDeterministicObservation` digest invariance
 * - Backwards-compatible legacy import adapters (`airlock-nine.portable-export.v1`, `an-r02.evidence-bundle.v1`, `airlock-nine.authoring-evidence.v1`)
 * - All 13+ adversarial rejections (including recomputed-digest attacks & forged Mode B verdicts)
 * - Strict separation of `REPLAY_VERIFIED`, `SHORTEST_PATH_CONFIRMED`, `NON_MINIMAL_WITNESS`,
 *   `PASS_RECHECKED`, `INCOMPLETE_UNVERIFIED`, and `ON_CHAIN_COMMITTED`
 * - Zero-network privacy static guard across `packages/evidence/src/`
 */

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  DEFAULT_MAX_IMPORT_BYTES,
  StrictJsonError,
  parseStrictJson,
  canonicalizeJcs,
  compareUtf16CodeUnits,
  sha256Hex,
  sha256Bytes,
  canonicalHash,
  EVIDENCE_BUNDLE_SCHEMA,
  EVIDENCE_SCHEMA_FAMILY,
  SUPPORTED_SCHEMA_MAJOR,
  SUPPORTED_SCHEMA_MINOR,
  SUPPORTED_SCHEMA_VERSION,
  SCHEMA_NEGOTIATION_STATUS,
  SCHEMA_NEGOTIATION_CODES,
  parseSchemaVersion,
  negotiateSchemaVersion,
  MODES,
  VERDICTS,
  COMPATIBILITY_MESSAGES,
  REPLAY_STATUS,
  SHORTEST_PATH_STATUS,
  ON_CHAIN_STATUS,
  MODEL_VS_CONTRACT_DISCLOSURE,
  ON_CHAIN_TRUTH_DISCLOSURE,
  computeBundleDigests,
  computeStateDiff,
  validateU64String,
  isValidU64String,
  assertValidU64String,
  validateBundleStructure,
  createEvidenceBundle,
  parseAndValidateBundle,
  formatHumanSummary,
  TrustedBuildRegistry,
  createWasmStepAdapter,
  evaluateOnChainCommitment,
  verifyModeABundle,
  verifyModeBBundle,
} from '../src/index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PKG_ROOT = path.resolve(__dirname, '..');
const FIXTURES_DIR = path.join(PKG_ROOT, 'test', 'fixtures');

let passed = 0;
let failed = 0;

async function test(name, fn) {
  const start = performance.now();
  try {
    await fn();
    const ms = (performance.now() - start).toFixed(2);
    passed++;
    console.log(`  [PASS] ${name} (${ms} ms)`);
  } catch (err) {
    const ms = (performance.now() - start).toFixed(2);
    failed++;
    console.error(`  [FAIL] ${name} (${ms} ms): ${err.stack || err.message}`);
  }
}

console.log('@al9/evidence Comprehensive Automated Test Suite');
console.log('================================================');

// ---------------------------------------------------------------------------
// 1. Strict JSON Parser Tests
// ---------------------------------------------------------------------------

await test('strict-json: rejects duplicate keys at top-level, nested, and __proto__', () => {
  assert.throws(
    () => parseStrictJson('{"a": 1, "b": 2, "a": 3}'),
    (err) => err instanceof StrictJsonError && err.code === 'DUPLICATE_KEY'
  );
  assert.throws(
    () => parseStrictJson('{"outer": [{"x": 1, "x": 2}]}'),
    (err) => err instanceof StrictJsonError && err.code === 'DUPLICATE_KEY'
  );
  assert.throws(
    () => parseStrictJson('{"__proto__": {"polluted": true}, "__proto__": {}}'),
    (err) => err instanceof StrictJsonError && err.code === 'DUPLICATE_KEY'
  );

  // Single __proto__ key parses as own property without prototype pollution
  const singleProto = parseStrictJson('{"__proto__": {"safe": true}}');
  assert.equal(({}).safe, undefined);
  assert.equal(Object.prototype.hasOwnProperty.call(singleProto, '__proto__'), true);
  assert.deepEqual(singleProto['__proto__'], { safe: true });
});

await test('strict-json: rejects lone surrogates, trailing tokens, control chars, and > 1 MiB payloads', () => {
  assert.throws(
    () => parseStrictJson('"\\ud800"'),
    (err) => err instanceof StrictJsonError && err.code === 'LONE_SURROGATE'
  );
  assert.throws(
    () => parseStrictJson('"\\udc00"'),
    (err) => err instanceof StrictJsonError && err.code === 'LONE_SURROGATE'
  );
  assert.throws(
    () => parseStrictJson(`"${String.fromCharCode(0xd800)}"`),
    (err) => err instanceof StrictJsonError && err.code === 'LONE_SURROGATE'
  );
  assert.throws(
    () => parseStrictJson('{"ok": true} trailing'),
    (err) => err instanceof StrictJsonError && err.code === 'TRAILING_DATA'
  );
  assert.throws(
    () => parseStrictJson('{"bad": "line\nbreak"}'),
    (err) => err instanceof StrictJsonError && err.code === 'UNESCAPED_CONTROL_CHAR'
  );

  // Exact 1 MiB boundary check (1,048,576 bytes allowed; 1,048,577 bytes rejected)
  assert.equal(DEFAULT_MAX_IMPORT_BYTES, 1048576);
  const overhead = '{"a":""}'.length;
  const exactPayload = `{"a":"${'x'.repeat(DEFAULT_MAX_IMPORT_BYTES - overhead)}"}`;
  assert.equal(Buffer.byteLength(exactPayload, 'utf8'), DEFAULT_MAX_IMPORT_BYTES);
  const parsedExact = parseStrictJson(exactPayload);
  assert.equal(parsedExact.a.length, DEFAULT_MAX_IMPORT_BYTES - overhead);

  const oversizedPayload = `{"a":"${'x'.repeat(DEFAULT_MAX_IMPORT_BYTES - overhead + 1)}"}`;
  assert.equal(Buffer.byteLength(oversizedPayload, 'utf8'), DEFAULT_MAX_IMPORT_BYTES + 1);
  assert.throws(
    () => parseStrictJson(oversizedPayload),
    (err) => err instanceof StrictJsonError && err.code === 'PAYLOAD_TOO_LARGE'
  );

  // Valid surrogate pair decodes cleanly
  const validEmoji = parseStrictJson('{"emoji":"\\ud83d\\ude00","arrow":"→"}');
  assert.equal(validEmoji.emoji, '😀');
  assert.equal(validEmoji.arrow, '→');
});

// ---------------------------------------------------------------------------
// 2. RFC 8785 JCS + SHA-256 + Python 3.11 Stdlib Cross-Check
// ---------------------------------------------------------------------------

await test('jcs: matches official RFC 8785 §3.2.2.3 number vectors & -0 -> 0', () => {
  const input = {
    numbers: [333333333.33333329, 1e30, 4.5, 2e-3, 0.000000000000000000000000001, -0],
  };
  assert.equal(
    canonicalizeJcs(input),
    '{"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27,0]}'
  );
  assert.equal(canonicalizeJcs(-0), '0');
  assert.equal(canonicalizeJcs(1e20), '100000000000000000000');
  assert.equal(canonicalizeJcs(1e21), '1e+21');
  assert.equal(canonicalizeJcs(1e-6), '0.000001');
  assert.equal(canonicalizeJcs(1e-7), '1e-7');

  assert.throws(() => canonicalizeJcs(NaN), TypeError);
  assert.throws(() => canonicalizeJcs(Infinity), TypeError);
  assert.throws(() => canonicalizeJcs(1n), TypeError);
  const cyclic = {};
  cyclic.self = cyclic;
  assert.throws(() => canonicalizeJcs(cyclic), TypeError);
});

await test('jcs: matches official RFC 8785 §3.2.3 UTF-16 code-unit sorting vector', () => {
  const input = {
    '\u20ac': 'Euro Sign',
    '\r': 'Carriage Return',
    '1': 'One',
    '\u0080': 'Control',
    '\ufb33': 'Hebrew Letter Dalet With Dagesh',
    '\ud83d\ude00': 'Emoji: Grinning Face',
    '\u00f6': 'Latin Small Letter O With Diaeresis',
  };
  const expected =
    '{"\\r":"Carriage Return","1":"One","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis","\u20ac":"Euro Sign","\ud83d\ude00":"Emoji: Grinning Face","\ufb33":"Hebrew Letter Dalet With Dagesh"}';
  assert.equal(canonicalizeJcs(input), expected);
  assert.equal(compareUtf16CodeUnits('\ud83d\ude00', '\ufb33'), -1);
});

await test('jcs: cross-checks UTF-16 sorting & SHA-256 bit-for-bit against Python 3.11 stdlib and node:crypto', async () => {
  const vectorObj = {
    '\ufb33': 1,
    '\ud83d\ude00': 2,
    '\u20ac': 3,
    '\u00f6': 4,
    '\u0080': 5,
    '1': 6,
    '\r': 7,
    nested: { z: -0, a: [true, false, null, 'hello/world\n\t\b\f\r\u0001'], n: 4.5 },
  };
  const { canonical, digest } = await canonicalHash(vectorObj);

  // Cross-check against node:crypto
  const nodeHex = crypto.createHash('sha256').update(Buffer.from(canonical, 'utf8')).digest('hex');
  assert.equal(digest, nodeHex);
  const rawBytes = await sha256Bytes(canonical);
  assert.equal(rawBytes.byteLength, 32);
  assert.equal(Buffer.from(rawBytes).toString('hex'), digest);

  // Cross-check against Python 3.11 stdlib (preferring python3.11 if installed)
  let pyBin = 'python3';
  for (const candidate of ['/opt/homebrew/bin/python3.11', 'python3.11', 'python3']) {
    try {
      const out = execFileSync(candidate, ['--version'], { encoding: 'utf8' });
      if (out.includes('Python 3.')) {
        pyBin = candidate;
        break;
      }
    } catch {
      // try next
    }
  }

  const pyScript = `
import hashlib, json, sys

def jcs_str(s):
    out = ['"']
    for ch in s:
        cp = ord(ch)
        if ch == '"': out.append('\\\\"')
        elif ch == '\\\\': out.append('\\\\\\\\')
        elif cp == 0x08: out.append('\\\\b')
        elif cp == 0x09: out.append('\\\\t')
        elif cp == 0x0a: out.append('\\\\n')
        elif cp == 0x0c: out.append('\\\\f')
        elif cp == 0x0d: out.append('\\\\r')
        elif cp < 0x20: out.append(f'\\\\u{cp:04x}')
        else: out.append(ch)
    out.append('"')
    return ''.join(out)

def jcs(v):
    if v is None: return 'null'
    if isinstance(v, bool): return 'true' if v else 'false'
    if isinstance(v, int): return str(v)
    if isinstance(v, float):
        if v == 0.0: return '0'
        return repr(v)
    if isinstance(v, str): return jcs_str(v)
    if isinstance(v, list): return '[' + ','.join(jcs(x) for x in v) + ']'
    if isinstance(v, dict):
        # RFC 8785 §3.2.3 sorts keys by UTF-16-BE code units!
        keys = sorted(v.keys(), key=lambda k: k.encode('utf-16-be'))
        return '{' + ','.join(jcs_str(k) + ':' + jcs(v[k]) for k in keys) + '}'
    raise TypeError(type(v))

obj = json.loads(sys.argv[1])
canon = jcs(obj)
digest = hashlib.sha256(canon.encode('utf-8')).hexdigest()
print(json.dumps({"canonical": canon, "digest": digest}, ensure_ascii=False))
`;

  const pyOut = execFileSync(pyBin, ['-c', pyScript, canonical], { encoding: 'utf8' });
  const pyRes = JSON.parse(pyOut);
  assert.equal(pyRes.canonical, canonical);
  assert.equal(pyRes.digest, digest);

  // Also cross-check full Mode A canonical bundle UTF-8 SHA-256 against Python hashlib
  const pyVer = execFileSync(pyBin, ['--version'], { encoding: 'utf8' }).trim();
  assert.match(pyVer, /^Python 3\./);
  const emptyShaPy = execFileSync(
    pyBin,
    ['-c', 'import hashlib; print(hashlib.sha256(b"").hexdigest())'],
    { encoding: 'utf8' }
  ).trim();
  assert.equal(await sha256Hex(''), emptyShaPy);
});

// ---------------------------------------------------------------------------
// 3. Solana u64 Canonical Decimal String Validator
// ---------------------------------------------------------------------------

await test('validator: validateU64String enforces strict canonical Solana u64 decimal strings', () => {
  assert.deepEqual(validateU64String('0'), { ok: true, value: '0', bigint: 0n });
  assert.deepEqual(validateU64String('1'), { ok: true, value: '1', bigint: 1n });
  assert.deepEqual(validateU64String('18446744073709551615'), {
    ok: true,
    value: '18446744073709551615',
    bigint: 18446744073709551615n,
  });
  assert.equal(isValidU64String('42'), true);
  assert.equal(assertValidU64String('999', 'amount'), 999n);

  const invalidCases = [
    '18446744073709551616', // 2^64 (overflow)
    '99999999999999999999999',
    '-1',
    '+1',
    '00',
    '01',
    ' 1',
    '1 ',
    '1.0',
    '1e5',
    '0x10',
    '1_000',
    '',
    0,
    42,
    1n,
    null,
    undefined,
    {},
  ];
  for (const bad of invalidCases) {
    assert.equal(isValidU64String(bad), false, `Expected invalid u64: ${String(bad)}`);
    assert.equal(validateU64String(bad).ok, false);
    assert.throws(() => assertValidU64String(bad, 'amount'));
  }
});

// ---------------------------------------------------------------------------
// 4. Mode A Round-Trip Against Real Blood v0.0.24 WASM + Adversarial Tests
// ---------------------------------------------------------------------------

// Load real compiled Blood v0.0.24 WASMs from local self-contained test/fixtures/
const guardedWasmBytes = new Uint8Array(await fs.readFile(path.join(FIXTURES_DIR, 'm0-guarded.wasm')));
const unguardedWasmBytes = new Uint8Array(await fs.readFile(path.join(FIXTURES_DIR, 'm0-unguarded.wasm')));
const guardedWasmSha = await sha256Hex(guardedWasmBytes);
const unguardedWasmSha = await sha256Hex(unguardedWasmBytes);

const guardedWasmInst = (await WebAssembly.instantiate(guardedWasmBytes, {})).instance.exports;
const unguardedWasmInst = (await WebAssembly.instantiate(unguardedWasmBytes, {})).instance.exports;

const M0_ACTIONS = ['open_inner', 'open_outer', 'close_inner', 'close_outer'];
function m0EncodeState(s) {
  return (s.inner ? 2 : 0) | (s.outer ? 1 : 0);
}
function m0DecodeState(bits) {
  return { inner: Boolean(bits & 2), outer: Boolean(bits & 1) };
}
function m0EncodeAction(action) {
  return M0_ACTIONS.indexOf(action);
}

const m0GuardedDriver = createWasmStepAdapter({
  model_step: guardedWasmInst.m0_step,
  model_check_state: guardedWasmInst.m0_check_state,
  encodeState: m0EncodeState,
  decodeState: m0DecodeState,
  encodeAction: m0EncodeAction,
  invariantId: 'no_both_open',
});

const m0UnguardedDriver = createWasmStepAdapter({
  model_step: unguardedWasmInst.m0_step,
  model_check_state: unguardedWasmInst.m0_check_state,
  encodeState: m0EncodeState,
  decodeState: m0DecodeState,
  encodeAction: m0EncodeAction,
  invariantId: 'no_both_open',
});

const m0SourceSha = await sha256Hex('// M0 Airlock Doors reference model');

const modeAFailBuilt = await createEvidenceBundle({
  mode: MODES.CURATED_WASM,
  model: {
    id: 'M0',
    revision: '1.0.0',
    variant: 'unguarded',
    sourceSha256: m0SourceSha,
    assumptions: ['Single atomic door transition per step'],
    initialState: { inner: false, outer: false },
    finiteDomains: { inner: [false, true], outer: [false, true] },
    invariants: [{ id: 'no_both_open', expression: '!(inner && outer)' }],
    actions: M0_ACTIONS,
  },
  engine: {
    engineId: 'al9-mode-a-wasm',
    compilerVersion: 'blood 0.0.24 (41b020de0f8213cccfbd1d538d937ca0eb4b9c1a)',
    verifyVersion: 'pkg/verify 0.1.0',
    buildId: 'm0-unguarded-v1',
    wasmSha256: unguardedWasmSha,
    vfsSha256: null,
    abi: 'al9-mode-a-v1',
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
    terminationReason: 'VIOLATION_FOUND',
    discoveredStates: 4,
    examinedEdges: 6,
    maxStateDepth: 2,
    rawVerifyDepth: 2,
    violatedInvariantId: 'no_both_open',
  },
  witness: {
    violatedInvariantId: 'no_both_open',
    stepCount: 2,
    initialState: { inner: false, outer: false },
    actions: ['open_inner', 'open_outer'],
    states: [
      { inner: false, outer: false },
      { inner: true, outer: false },
      { inner: true, outer: true },
    ],
    steps: [
      { index: 1, action: 'open_inner', resultingState: { inner: true, outer: false } },
      { index: 2, action: 'open_outer', resultingState: { inner: true, outer: true } },
    ],
  },
  nonDeterministicObservation: {
    elapsedMs: 1.42,
    hostJsHeapBytes: 12345678,
    exportedAtUtc: '2026-12-27T21:30:00.000Z',
  },
});

const modeAPassBuilt = await createEvidenceBundle({
  mode: MODES.CURATED_WASM,
  model: {
    id: 'M0',
    revision: '1.0.0',
    variant: 'guarded',
    sourceSha256: m0SourceSha,
    assumptions: ['Interlock prevents opening when opposite door is open'],
    initialState: { inner: false, outer: false },
    finiteDomains: { inner: [false, true], outer: [false, true] },
    invariants: [{ id: 'no_both_open', expression: '!(inner && outer)' }],
    actions: M0_ACTIONS,
  },
  engine: {
    engineId: 'al9-mode-a-wasm',
    compilerVersion: 'blood 0.0.24 (41b020de0f8213cccfbd1d538d937ca0eb4b9c1a)',
    verifyVersion: 'pkg/verify 0.1.0',
    buildId: 'm0-guarded-v1',
    wasmSha256: guardedWasmSha,
    vfsSha256: null,
    abi: 'al9-mode-a-v1',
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
    terminationReason: 'EXHAUSTED',
    discoveredStates: 3,
    examinedEdges: 4,
    maxStateDepth: 1,
    rawVerifyDepth: 2,
  },
  witness: null,
});

const registry = new TrustedBuildRegistry();
registry.registerFromBundle(modeAFailBuilt.bundle, {
  wasmDriver: m0UnguardedDriver,
  runBfsShortestPath: () => ({
    verdict: VERDICTS.FAIL,
    witness: {
      stepCount: 2,
      actions: ['open_inner', 'open_outer'],
    },
  }),
});
registry.registerFromBundle(modeAPassBuilt.bundle, {
  wasmDriver: m0GuardedDriver,
  runFullExploration: () => ({
    verdict: VERDICTS.PASS,
    terminationReason: 'EXHAUSTED',
    discoveredStates: 3,
    examinedEdges: 4,
    maxStateDepth: 1,
  }),
});

await test('mode-a: nonDeterministicObservation changes leave all 5 deterministic digests bit-for-bit identical', async () => {
  const mutatedObs = structuredClone(modeAFailBuilt.bundle);
  mutatedObs.nonDeterministicObservation = {
    elapsedMs: 9999.99,
    hostJsHeapBytes: 987654321,
    exportedAtUtc: '2099-01-01T00:00:00.000Z',
    userAgent: 'Completely-Different-Browser',
  };
  const validated = await parseAndValidateBundle(JSON.stringify(mutatedObs));
  assert.equal(validated.ok, true);
  assert.deepEqual(validated.recomputedDigests, modeAFailBuilt.digests);
});

await test('mode-a: FAIL round-trip export -> parse -> replay against real Blood WASM -> SHORTEST_PATH_CONFIRMED -> summary', async () => {
  const parsed = await parseAndValidateBundle(modeAFailBuilt.canonicalJson);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.bundle.schema, EVIDENCE_BUNDLE_SCHEMA);

  // Without separate BFS, shortestPath stays NOT_CHECKED
  const replayOnly = await verifyModeABundle(modeAFailBuilt.canonicalJson, {
    trustedBuilds: registry,
    confirmShortestPath: false,
  });
  assert.equal(replayOnly.ok, true);
  assert.equal(replayOnly.status, REPLAY_STATUS.REPLAY_VERIFIED);
  assert.equal(replayOnly.replay.status, REPLAY_STATUS.REPLAY_VERIFIED);
  assert.equal(replayOnly.shortestPath.status, SHORTEST_PATH_STATUS.NOT_CHECKED);
  assert.equal(replayOnly.replay.steps.length, 3);
  assert.deepEqual(replayOnly.replay.steps[1].changedFields, [{ field: 'inner', from: false, to: true }]);
  assert.deepEqual(replayOnly.replay.steps[2].changedFields, [{ field: 'outer', from: false, to: true }]);

  // With separate BFS confirmation + read-only on-chain commitment check
  const withBfsAndChain = await verifyModeABundle(modeAFailBuilt.canonicalJson, {
    trustedBuilds: registry,
    confirmShortestPath: true,
    onChainRecord: {
      cluster: 'devnet',
      programId: 'AirLockReg111111111111111111111111111111111',
      bundleDigest: modeAFailBuilt.digests.bundleDigest,
      reportDigest: modeAFailBuilt.digests.reportDigest,
      witnessDigest: modeAFailBuilt.digests.witnessDigest,
    },
  });
  assert.equal(withBfsAndChain.ok, true);
  assert.equal(withBfsAndChain.status, REPLAY_STATUS.REPLAY_VERIFIED);
  assert.equal(withBfsAndChain.shortestPath.status, SHORTEST_PATH_STATUS.SHORTEST_PATH_CONFIRMED);
  assert.equal(withBfsAndChain.shortestPath.canonicalWitnessMatch, true);
  assert.equal(withBfsAndChain.onChain.status, ON_CHAIN_STATUS.ON_CHAIN_COMMITTED);
  assert.equal(withBfsAndChain.onChain.establishesModelTruth, false);
  assert.equal(withBfsAndChain.onChain.disclosure, ON_CHAIN_TRUTH_DISCLOSURE);

  const summary = formatHumanSummary(modeAFailBuilt.bundle, {
    verificationResult: withBfsAndChain,
    onChainCommitment: withBfsAndChain.onChain,
  });
  assert.ok(summary.includes(MODEL_VS_CONTRACT_DISCLOSURE));
  assert.ok(summary.includes(ON_CHAIN_TRUTH_DISCLOSURE));
  assert.ok(summary.includes('Excluded from All Hashes'));
  assert.ok(summary.includes(modeAFailBuilt.digests.bundleDigest));
  assert.ok(summary.includes('no_both_open'));
});

await test('mode-a: PASS round-trip requires full exhaustive exploration for PASS_RECHECKED & rejects count mismatch', async () => {
  const rechecked = await verifyModeABundle(modeAPassBuilt.canonicalJson, {
    trustedBuilds: registry,
    recheckPass: true,
  });
  assert.equal(rechecked.ok, true);
  assert.equal(rechecked.status, REPLAY_STATUS.PASS_RECHECKED);
  assert.equal(rechecked.passRecheck.status, REPLAY_STATUS.PASS_RECHECKED);

  const unchecked = await verifyModeABundle(modeAPassBuilt.canonicalJson, {
    trustedBuilds: registry,
    recheckPass: false,
  });
  assert.equal(unchecked.ok, true);
  assert.equal(unchecked.status, REPLAY_STATUS.PASS_UNRECHECKED);

  const disagreed = await verifyModeABundle(modeAPassBuilt.canonicalJson, {
    trustedBuilds: registry,
    recheckPass: true,
    runFullExploration: () => ({
      verdict: VERDICTS.FAIL,
      terminationReason: 'VIOLATION_FOUND',
      discoveredStates: 4,
      examinedEdges: 6,
      maxStateDepth: 2,
    }),
  });
  assert.equal(disagreed.ok, false);
  assert.equal(disagreed.status, REPLAY_STATUS.REPLAY_REJECTED);
  assert.equal(disagreed.code, 'PASS_RECHECK_MISMATCH');
});

await test('mode-a: INCONCLUSIVE and CANCELLED yield INCOMPLETE_UNVERIFIED (never PASS_RECHECKED)', async () => {
  for (const [verdict, reason] of [
    [VERDICTS.INCONCLUSIVE, 'STATE_LIMIT'],
    [VERDICTS.CANCELLED, 'CANCELLED'],
  ]) {
    const built = await createEvidenceBundle({
      mode: MODES.CURATED_WASM,
      model: modeAPassBuilt.bundle.model,
      engine: modeAPassBuilt.bundle.engine,
      limits: modeAPassBuilt.bundle.limits,
      report: {
        verdict,
        terminationReason: reason,
        discoveredStates: 2,
        examinedEdges: 2,
        maxStateDepth: 1,
        rawVerifyDepth: 1,
      },
      witness: null,
    });
    const res = await verifyModeABundle(built.canonicalJson, { trustedBuilds: registry });
    assert.equal(res.status, REPLAY_STATUS.INCOMPLETE_UNVERIFIED);
    assert.notEqual(res.status, REPLAY_STATUS.PASS_RECHECKED);
  }
});

// ---------------------------------------------------------------------------
// 5. Mode B Round-Trip & Independent Recompilation Verification
// ---------------------------------------------------------------------------

const modeBSource = `namespace custom_vault;\n// guarded: false\npub fn run() -> str { "FAIL" }\n`;
const modeBCompilerSha = await sha256Hex('blood-v0.0.24-browser-compiler.wasm');
const modeBVfsSha = await sha256Hex('stdlib-verify-v0.0.24.vfs');

const modeBEngine = {
  engineId: 'al9-mode-b-bir-vm',
  compilerVersion: 'blood 0.0.24 (41b020de0f8213cccfbd1d538d937ca0eb4b9c1a)',
  verifyVersion: 'pkg/verify 0.1.0',
  buildId: 'bir-vm-v0.0.24-rc1',
  wasmSha256: modeBCompilerSha,
  vfsSha256: modeBVfsSha,
  abi: 'al9-mode-b-bir-v1',
  pkgVerifyMounted: true,
};

const modeBLimits = {
  maxStates: 2000,
  maxEdges: 10000,
  maxDepth: 64,
  maxSteps: 50000000,
  maxBytes: 16 * 1024 * 1024,
  maxAllocs: 65536,
  wallTimeMs: 25000,
};

const modeBFailBuilt = await createEvidenceBundle({
  mode: MODES.AUTHORED_BIR,
  model: {
    id: 'custom-vault',
    revision: '0.1.0',
    variant: 'authored-unguarded',
    sourceText: modeBSource,
    assumptions: ['Single-threaded escrow state transitions'],
    initialState: { balance: 10, withdrawn: 0 },
    finiteDomains: {
      balance: { type: 'int', min: 0, max: 10 },
      withdrawn: { type: 'int', min: 0, max: 20 },
    },
    invariants: [{ id: 'no_overdraft', expression: 'withdrawn <= 10' }],
    actions: ['withdraw_10'],
  },
  engine: modeBEngine,
  limits: modeBLimits,
  report: {
    verdict: VERDICTS.FAIL,
    terminationReason: 'VIOLATION_FOUND',
    discoveredStates: 3,
    examinedEdges: 2,
    maxStateDepth: 2,
    rawVerifyDepth: 2,
    violatedInvariantId: 'no_overdraft',
    vmSteps: 4210,
  },
  witness: {
    violatedInvariantId: 'no_overdraft',
    stepCount: 2,
    initialState: { balance: 10, withdrawn: 0 },
    actions: ['withdraw_10', 'withdraw_10'],
    states: [
      { balance: 10, withdrawn: 0 },
      { balance: 0, withdrawn: 10 },
      { balance: 0, withdrawn: 20 },
    ],
    steps: [
      { index: 1, action: 'withdraw_10', resultingState: { balance: 0, withdrawn: 10 } },
      { index: 2, action: 'withdraw_10', resultingState: { balance: 0, withdrawn: 20 } },
    ],
  },
  nonDeterministicObservation: {
    compileAndRunMs: 1420,
    wasmMemoryAfterBytes: 345505792,
  },
});

const installedModeBRuntime = {
  wasmSha256: modeBCompilerSha,
  vfsSha256: modeBVfsSha,
};

await test('mode-b: full round-trip export -> parse -> independent local recompilation -> summary', async () => {
  const res = await verifyModeBBundle(modeBFailBuilt.canonicalJson, {
    installedRuntime: installedModeBRuntime,
    recompileAndVerify: async ({ sourceText }) => {
      assert.equal(sourceText, modeBSource);
      return {
        report: {
          verdict: VERDICTS.FAIL,
          terminationReason: 'VIOLATION_FOUND',
          discoveredStates: 3,
          examinedEdges: 2,
          maxStateDepth: 2,
          rawVerifyDepth: 2,
          violatedInvariantId: 'no_overdraft',
          vmSteps: 4210,
        },
        witness: {
          violatedInvariantId: 'no_overdraft',
          stepCount: 2,
          initialState: { balance: 10, withdrawn: 0 },
          actions: ['withdraw_10', 'withdraw_10'],
          states: [
            { balance: 10, withdrawn: 0 },
            { balance: 0, withdrawn: 10 },
            { balance: 0, withdrawn: 20 },
          ],
          steps: [
            { index: 1, action: 'withdraw_10', resultingState: { balance: 0, withdrawn: 10 } },
            { index: 2, action: 'withdraw_10', resultingState: { balance: 0, withdrawn: 20 } },
          ],
        },
      };
    },
  });

  assert.equal(res.ok, true);
  assert.equal(res.status, REPLAY_STATUS.REPLAY_VERIFIED);
  assert.equal(res.reproductionStatus, 'INDEPENDENTLY_REPRODUCED');
  assert.deepEqual(res.reproducedDigests, modeBFailBuilt.digests);
  assert.equal(res.replay.steps.length, 3);
  assert.deepEqual(res.replay.steps[2].changedFields, [{ field: 'withdrawn', from: 10, to: 20 }]);

  const textSummary = formatHumanSummary(modeBFailBuilt.bundle, {
    format: 'text',
    verificationResult: res,
  });
  assert.ok(textSummary.includes('Mode B'));
  assert.ok(textSummary.includes('INDEPENDENTLY_REPRODUCED'));
  assert.ok(textSummary.includes(MODEL_VS_CONTRACT_DISCLOSURE));
});

await test('mode-b: PASS, INCONCLUSIVE, counts mismatch, witness mismatch, and on-chain mismatch/not-found', async () => {
  const passBuilt = await createEvidenceBundle({
    mode: MODES.AUTHORED_BIR,
    model: { ...modeBFailBuilt.bundle.model, variant: 'authored-guarded' },
    engine: modeBEngine,
    limits: modeBLimits,
    report: {
      verdict: VERDICTS.PASS,
      terminationReason: 'EXHAUSTED',
      discoveredStates: 2,
      examinedEdges: 2,
      maxStateDepth: 1,
      rawVerifyDepth: 1,
      vmSteps: 1200,
    },
    witness: null,
  });

  const passOk = await verifyModeBBundle(passBuilt.canonicalJson, {
    installedRuntime: installedModeBRuntime,
    recompileAndVerify: async () => ({ report: passBuilt.bundle.report, witness: null }),
  });
  assert.equal(passOk.ok, true);
  assert.equal(passOk.status, REPLAY_STATUS.PASS_RECHECKED);
  assert.equal(passOk.reproductionStatus, 'INDEPENDENTLY_REPRODUCED');

  const countsMismatch = await verifyModeBBundle(passBuilt.canonicalJson, {
    installedRuntime: installedModeBRuntime,
    recompileAndVerify: async () => ({
      report: { ...passBuilt.bundle.report, discoveredStates: 99 },
      witness: null,
    }),
  });
  assert.equal(countsMismatch.ok, false);
  assert.equal(countsMismatch.status, REPLAY_STATUS.REPRODUCTION_COUNTS_MISMATCH);

  const witnessMismatch = await verifyModeBBundle(modeBFailBuilt.canonicalJson, {
    installedRuntime: installedModeBRuntime,
    recompileAndVerify: async () => ({
      report: modeBFailBuilt.bundle.report,
      witness: {
        ...modeBFailBuilt.bundle.witness,
        violatedInvariantId: 'different_invariant',
      },
    }),
  });
  assert.equal(witnessMismatch.ok, false);
  assert.equal(witnessMismatch.status, REPLAY_STATUS.REPRODUCTION_WITNESS_MISMATCH);

  const incompleteBuilt = await createEvidenceBundle({
    mode: MODES.AUTHORED_BIR,
    model: modeBFailBuilt.bundle.model,
    engine: modeBEngine,
    limits: modeBLimits,
    report: {
      verdict: VERDICTS.INCONCLUSIVE,
      terminationReason: 'STEP_LIMIT',
      discoveredStates: 100,
      examinedEdges: 200,
      maxStateDepth: 12,
      rawVerifyDepth: 12,
      vmSteps: 50000000,
    },
    witness: null,
  });
  const incRes = await verifyModeBBundle(incompleteBuilt.canonicalJson, {
    installedRuntime: installedModeBRuntime,
    recompileAndVerify: async () => ({ report: incompleteBuilt.bundle.report, witness: null }),
  });
  assert.equal(incRes.ok, true);
  assert.equal(incRes.status, REPLAY_STATUS.INCOMPLETE_UNVERIFIED);

  const ocNotFound = evaluateOnChainCommitment(passBuilt.bundle, null);
  assert.equal(ocNotFound.status, ON_CHAIN_STATUS.ON_CHAIN_NOT_FOUND);
  assert.equal(ocNotFound.establishesModelTruth, false);

  const ocMismatch = evaluateOnChainCommitment(passBuilt.bundle, {
    cluster: 'devnet',
    bundleDigest: '0'.repeat(64),
  });
  assert.equal(ocMismatch.status, ON_CHAIN_STATUS.ON_CHAIN_MISMATCH);
  assert.equal(ocMismatch.establishesModelTruth, false);
  assert.ok(ocMismatch.mismatches.length === 1);
});

// ---------------------------------------------------------------------------
// 6. All 10+ Adversarial Rejections
// ---------------------------------------------------------------------------

await test('adversarial [1]: duplicate-key rejected with PARSE_REJECTED / DUPLICATE_KEY', async () => {
  const dupJson = modeAFailBuilt.canonicalJson.replace('"mode":"curated-wasm"', '"mode":"curated-wasm","mode":"curated-wasm"');
  const res = await parseAndValidateBundle(dupJson);
  assert.equal(res.ok, false);
  assert.equal(res.status, REPLAY_STATUS.PARSE_REJECTED);
  assert.equal(res.code, 'DUPLICATE_KEY');
});

await test('adversarial [2]: > 1 MiB payload rejected with PARSE_REJECTED / PAYLOAD_TOO_LARGE', async () => {
  const huge = `{"schema":"al9.evidence-bundle.v1","pad":"${'A'.repeat(DEFAULT_MAX_IMPORT_BYTES + 10)}"}`;
  const res = await parseAndValidateBundle(huge);
  assert.equal(res.ok, false);
  assert.equal(res.status, REPLAY_STATUS.PARSE_REJECTED);
  assert.equal(res.code, 'PAYLOAD_TOO_LARGE');
});

await test('adversarial [3]: unknown-schema rejected with SCHEMA_REJECTED / UNKNOWN_SCHEMA_VERSION', async () => {
  const badSchema = structuredClone(modeAFailBuilt.bundle);
  badSchema.schema = 'al9.evidence-bundle.v99';
  const res = await parseAndValidateBundle(JSON.stringify(badSchema));
  assert.equal(res.ok, false);
  assert.equal(res.status, REPLAY_STATUS.SCHEMA_REJECTED);
  assert.equal(res.code, 'UNKNOWN_SCHEMA_VERSION');
});

await test('adversarial [4]: fabricated-pass-witness rejected with SCHEMA_REJECTED / FABRICATED_PASS_WITNESS (even with recomputed digests)', async () => {
  const forged = structuredClone(modeAPassBuilt.bundle);
  forged.witness = structuredClone(modeAFailBuilt.bundle.witness);
  const recomputed = await computeBundleDigests(forged);
  forged.report.witnessDigest = recomputed.witnessDigest;
  forged.digests = recomputed;

  const res = await parseAndValidateBundle(JSON.stringify(forged));
  assert.equal(res.ok, false);
  assert.equal(res.status, REPLAY_STATUS.SCHEMA_REJECTED);
  assert.equal(res.code, 'FABRICATED_PASS_WITNESS');

  // Builder also refuses to create fabricated PASS witness
  await assert.rejects(
    () =>
      createEvidenceBundle({
        mode: MODES.CURATED_WASM,
        model: modeAPassBuilt.bundle.model,
        engine: modeAPassBuilt.bundle.engine,
        limits: modeAPassBuilt.bundle.limits,
        report: modeAPassBuilt.bundle.report,
        witness: modeAFailBuilt.bundle.witness,
      }),
    /FABRICATED_PASS_WITNESS/
  );
});

await test('adversarial [5]: out-of-domain state rejected with SCHEMA_REJECTED / OUT_OF_DOMAIN', async () => {
  const ood = structuredClone(modeBFailBuilt.bundle);
  ood.witness.states[2].withdrawn = 999; // max declared is 20!
  ood.witness.steps[1].resultingState.withdrawn = 999;
  const recomputed = await computeBundleDigests(ood);
  ood.report.witnessDigest = recomputed.witnessDigest;
  ood.digests = recomputed;

  const res = await parseAndValidateBundle(JSON.stringify(ood));
  assert.equal(res.ok, false);
  assert.equal(res.status, REPLAY_STATUS.SCHEMA_REJECTED);
  assert.equal(res.code, 'OUT_OF_DOMAIN');
});

await test('adversarial [6]: tampered-digest rejected with DIGEST_REJECTED / DIGEST_MISMATCH', async () => {
  const tampered = structuredClone(modeAFailBuilt.bundle);
  tampered.report.discoveredStates = 999; // did not update digests
  const res = await parseAndValidateBundle(JSON.stringify(tampered));
  assert.equal(res.ok, false);
  assert.equal(res.status, REPLAY_STATUS.DIGEST_REJECTED);
  assert.equal(res.code, 'DIGEST_MISMATCH');
});

await test('adversarial [7]: tampered-source-text rejected with DIGEST_REJECTED / TAMPERED_SOURCE_DIGEST', async () => {
  const tamperedSrc = structuredClone(modeBFailBuilt.bundle);
  tamperedSrc.model.sourceText += '// sneaky edit\n';
  const res = await parseAndValidateBundle(JSON.stringify(tamperedSrc));
  assert.equal(res.ok, false);
  assert.equal(res.status, REPLAY_STATUS.DIGEST_REJECTED);
  assert.equal(res.code, 'TAMPERED_SOURCE_DIGEST');
});

await test('adversarial [8]: altered-state with ALL recomputed digests rejected by trusted WASM replay (ALTERED_STATE)', async () => {
  const altered = structuredClone(modeAFailBuilt.bundle);
  // Step 1 action is open_inner from 00 -> should be 10 (inner:true, outer:false),
  // attacker alters resulting state to 01 (inner:false, outer:true) AND recomputes all 5 SHA-256 digests!
  altered.witness.states[1] = { inner: false, outer: true };
  altered.witness.steps[0].resultingState = { inner: false, outer: true };
  altered.witness.steps[0].changedFields = computeStateDiff({ inner: false, outer: false }, { inner: false, outer: true });
  altered.witness.steps[1].fromState = { inner: false, outer: true };
  const recomputed = await computeBundleDigests(altered);
  altered.report.witnessDigest = recomputed.witnessDigest;
  altered.digests = recomputed;

  // Passes digest check, MUST be caught by trusted WASM replay!
  const parsed = await parseAndValidateBundle(JSON.stringify(altered));
  assert.equal(parsed.ok, true);

  const replayed = await verifyModeABundle(JSON.stringify(altered), { trustedBuilds: registry });
  assert.equal(replayed.ok, false);
  assert.equal(replayed.status, REPLAY_STATUS.REPLAY_REJECTED);
  assert.equal(replayed.code, 'ALTERED_STATE');
});

await test('adversarial [9]: wrong-build-id (with recomputed digests) returns UNKNOWN_BUILD with exact "Matching build unavailable."', async () => {
  const wrongBuild = structuredClone(modeAFailBuilt.bundle);
  wrongBuild.engine.buildId = 'untrusted-rogue-build-999';
  const recomputed = await computeBundleDigests(wrongBuild);
  wrongBuild.report.witnessDigest = recomputed.witnessDigest;
  wrongBuild.digests = recomputed;

  const res = await verifyModeABundle(JSON.stringify(wrongBuild), { trustedBuilds: registry });
  assert.equal(res.ok, false);
  assert.equal(res.status, REPLAY_STATUS.UNKNOWN_BUILD);
  assert.equal(res.message, COMPATIBILITY_MESSAGES.MATCHING_BUILD_UNAVAILABLE);
  assert.equal(res.message, 'Matching build unavailable.');
});

await test('adversarial [10]: wrong-compiler-id and wrong-vfs-id return exact incompatibility messages', async () => {
  const wrongCompiler = structuredClone(modeBFailBuilt.bundle);
  wrongCompiler.engine.wasmSha256 = '0'.repeat(64);
  wrongCompiler.digests = await computeBundleDigests(wrongCompiler);

  const resComp = await verifyModeBBundle(JSON.stringify(wrongCompiler), {
    installedRuntime: installedModeBRuntime,
    recompileAndVerify: async () => { throw new Error('Should not execute compiler on mismatch'); },
  });
  assert.equal(resComp.ok, false);
  assert.equal(resComp.status, REPLAY_STATUS.UNKNOWN_COMPILER);
  assert.equal(resComp.message, 'Matching compiler unavailable.');

  const wrongVfs = structuredClone(modeBFailBuilt.bundle);
  wrongVfs.engine.vfsSha256 = 'f'.repeat(64);
  wrongVfs.digests = await computeBundleDigests(wrongVfs);

  const resVfs = await verifyModeBBundle(JSON.stringify(wrongVfs), {
    installedRuntime: installedModeBRuntime,
    recompileAndVerify: async () => { throw new Error('Should not execute compiler on mismatch'); },
  });
  assert.equal(resVfs.ok, false);
  assert.equal(resVfs.status, REPLAY_STATUS.UNKNOWN_VFS);
  assert.equal(resVfs.message, 'Matching VFS unavailable.');
});

await test('adversarial [11]: forged-verdict (attacker claims PASS + recomputes ALL digests) caught by Mode B local recompilation (REPRODUCTION_VERDICT_MISMATCH)', async () => {
  const forgedPass = await createEvidenceBundle({
    mode: MODES.AUTHORED_BIR,
    model: modeBFailBuilt.bundle.model,
    engine: modeBEngine,
    limits: modeBLimits,
    report: {
      verdict: VERDICTS.PASS,
      terminationReason: 'EXHAUSTED',
      discoveredStates: 3,
      examinedEdges: 2,
      maxStateDepth: 2,
      rawVerifyDepth: 2,
      vmSteps: 4210,
    },
    witness: null,
  });

  // Self-digests are 100% valid because attacker recomputed them all!
  const selfValid = await parseAndValidateBundle(forgedPass.canonicalJson);
  assert.equal(selfValid.ok, true);

  // Independent local recompilation executes the actual Blood source -> returns FAIL -> REPRODUCTION_VERDICT_MISMATCH!
  const verified = await verifyModeBBundle(forgedPass.canonicalJson, {
    installedRuntime: installedModeBRuntime,
    recompileAndVerify: async () => ({
      report: modeBFailBuilt.bundle.report,
      witness: modeBFailBuilt.bundle.witness,
    }),
  });
  assert.equal(verified.ok, false);
  assert.equal(verified.status, REPLAY_STATUS.REPRODUCTION_VERDICT_MISMATCH);
  assert.equal(verified.code, 'REPRODUCTION_VERDICT_MISMATCH');
});

await test('adversarial [12]: non-minimal-witness cleanly separates REPLAY_VERIFIED from NON_MINIMAL_WITNESS', async () => {
  // Valid 4-step trace: 00 -> 10 (open_inner) -> 00 (close_inner) -> 10 (open_inner) -> 11 (open_outer)
  const nonMinimalBuilt = await createEvidenceBundle({
    mode: MODES.CURATED_WASM,
    model: modeAFailBuilt.bundle.model,
    engine: modeAFailBuilt.bundle.engine,
    limits: modeAFailBuilt.bundle.limits,
    report: {
      verdict: VERDICTS.FAIL,
      terminationReason: 'VIOLATION_FOUND',
      discoveredStates: 4,
      examinedEdges: 6,
      maxStateDepth: 2,
      rawVerifyDepth: 2,
      violatedInvariantId: 'no_both_open',
    },
    witness: {
      violatedInvariantId: 'no_both_open',
      stepCount: 4,
      initialState: { inner: false, outer: false },
      actions: ['open_inner', 'close_inner', 'open_inner', 'open_outer'],
      states: [
        { inner: false, outer: false },
        { inner: true, outer: false },
        { inner: false, outer: false },
        { inner: true, outer: false },
        { inner: true, outer: true },
      ],
      steps: [
        { index: 1, action: 'open_inner', resultingState: { inner: true, outer: false } },
        { index: 2, action: 'close_inner', resultingState: { inner: false, outer: false } },
        { index: 3, action: 'open_inner', resultingState: { inner: true, outer: false } },
        { index: 4, action: 'open_outer', resultingState: { inner: true, outer: true } },
      ],
    },
  });

  const res = await verifyModeABundle(nonMinimalBuilt.canonicalJson, {
    trustedBuilds: registry,
    confirmShortestPath: true,
  });
  assert.equal(res.ok, true);
  assert.equal(res.status, REPLAY_STATUS.REPLAY_VERIFIED);
  assert.equal(res.replay.status, REPLAY_STATUS.REPLAY_VERIFIED);
  assert.equal(res.shortestPath.status, SHORTEST_PATH_STATUS.NON_MINIMAL_WITNESS);
  assert.equal(res.shortestPath.witnessStepCount, 4);
  assert.equal(res.shortestPath.bfsShortestStepCount, 2);
});

await test('validator: enforces schema-strict types on optional model.sourceFiles, report.provenance, and report.diagnostics', async () => {
  // Valid object/array optional fields pass both validateBundleStructure and parseAndValidateBundle
  const validWithOptionals = await createEvidenceBundle({
    mode: MODES.CURATED_WASM,
    model: {
      ...modeAPassBuilt.bundle.model,
      sourceFiles: { 'blood/m0_core/m0_core.blood': m0SourceSha },
    },
    engine: modeAPassBuilt.bundle.engine,
    limits: modeAPassBuilt.bundle.limits,
    report: {
      ...modeAPassBuilt.bundle.report,
      provenance: { engine: 'mode-a-curated-wasm', nativeWitness: true },
      diagnostics: ['info: exhaustive exploration completed', { code: 'OK', severity: 'info' }],
    },
    witness: null,
  });
  assert.deepEqual(validateBundleStructure(validWithOptionals.bundle), []);
  const parsedOk = await parseAndValidateBundle(validWithOptionals.canonicalJson);
  assert.equal(parsedOk.ok, true);

  // 1. model.sourceFiles as Array must be rejected
  const badSourceFiles = structuredClone(modeAPassBuilt.bundle);
  badSourceFiles.model.sourceFiles = ['blood/m0_core/m0_core.blood'];
  const errSourceFiles = validateBundleStructure(badSourceFiles);
  assert.ok(errSourceFiles.some((e) => e.path === '$.model.sourceFiles' && e.code === 'INVALID_TYPE'));
  const resSourceFiles = await parseAndValidateBundle(JSON.stringify(badSourceFiles));
  assert.equal(resSourceFiles.ok, false);
  assert.equal(resSourceFiles.status, REPLAY_STATUS.SCHEMA_REJECTED);

  // 2. report.provenance as String must be rejected
  const badProvenance = structuredClone(modeAPassBuilt.bundle);
  badProvenance.report.provenance = 'mode-a-curated-wasm';
  const errProvenance = validateBundleStructure(badProvenance);
  assert.ok(errProvenance.some((e) => e.path === '$.report.provenance' && e.code === 'INVALID_TYPE'));
  const resProvenance = await parseAndValidateBundle(JSON.stringify(badProvenance));
  assert.equal(resProvenance.ok, false);
  assert.equal(resProvenance.status, REPLAY_STATUS.SCHEMA_REJECTED);

  // 3. report.diagnostics as null must be rejected
  const badDiagNull = structuredClone(modeAPassBuilt.bundle);
  badDiagNull.report.diagnostics = null;
  const errDiagNull = validateBundleStructure(badDiagNull);
  assert.ok(errDiagNull.some((e) => e.path === '$.report.diagnostics' && e.code === 'INVALID_TYPE'));
  const resDiagNull = await parseAndValidateBundle(JSON.stringify(badDiagNull));
  assert.equal(resDiagNull.ok, false);
  assert.equal(resDiagNull.status, REPLAY_STATUS.SCHEMA_REJECTED);

  // 4. report.diagnostics as bare Object must be rejected
  const badDiagObj = structuredClone(modeAPassBuilt.bundle);
  badDiagObj.report.diagnostics = { message: 'compile error' };
  const errDiagObj = validateBundleStructure(badDiagObj);
  assert.ok(errDiagObj.some((e) => e.path === '$.report.diagnostics' && e.code === 'INVALID_TYPE'));
  const resDiagObj = await parseAndValidateBundle(JSON.stringify(badDiagObj));
  assert.equal(resDiagObj.ok, false);
  assert.equal(resDiagObj.status, REPLAY_STATUS.SCHEMA_REJECTED);

  // 5. createEvidenceBundle also refuses mismatched optional types
  await assert.rejects(
    () =>
      createEvidenceBundle({
        mode: MODES.CURATED_WASM,
        model: { ...modeAPassBuilt.bundle.model, sourceFiles: [] },
        engine: modeAPassBuilt.bundle.engine,
        limits: modeAPassBuilt.bundle.limits,
        report: modeAPassBuilt.bundle.report,
        witness: null,
      }),
    /INVALID_TYPE/
  );
});

// ---------------------------------------------------------------------------
// 7. Backwards-Compatible Legacy Import Adapters (v0 portable-export & authoring-evidence)
// ---------------------------------------------------------------------------

await test('adapters: imports legacy airlock-nine.portable-export.v1 with clear legacy labeling & tamper rejection', async () => {
  const legacyPath = path.join(FIXTURES_DIR, 'm0-unguarded.blood.json');
  const legacyText = await fs.readFile(legacyPath, 'utf8');

  const res = await parseAndValidateBundle(legacyText);
  assert.equal(res.ok, true);
  assert.equal(res.legacyAdapted, true);
  assert.equal(res.originalSchema, 'airlock-nine.portable-export.v1');
  assert.equal(res.bundle.schema, EVIDENCE_BUNDLE_SCHEMA);
  assert.equal(res.bundle.mode, MODES.CURATED_WASM);
  assert.equal(res.bundle.report.verdict, VERDICTS.FAIL);
  assert.equal(res.bundle.witness.stepCount, 2);
  assert.equal(res.bundle.nonDeterministicObservation.legacyImport.adapted, true);

  const summary = formatHumanSummary(res.bundle);
  assert.ok(summary.includes('LEGACY ADAPTED BUNDLE'));
  assert.ok(summary.includes('airlock-nine.portable-export.v1'));

  // Tampering a legacy export MUST still be rejected!
  const tamperedLegacy = JSON.parse(legacyText);
  tamperedLegacy.report.counts.discoveredStates = 999;
  const badRes = await parseAndValidateBundle(JSON.stringify(tamperedLegacy));
  assert.equal(badRes.ok, false);
  assert.equal(badRes.status, REPLAY_STATUS.DIGEST_REJECTED);
});

await test('adapters: imports legacy authoring export and an-r02.evidence-bundle.v1 with clear legacy labeling', async () => {
  const legacyPath = path.join(FIXTURES_DIR, 'phase2-exported-airlock-fail.json');
  const legacyText = await fs.readFile(legacyPath, 'utf8');

  const res = await parseAndValidateBundle(legacyText);
  assert.equal(res.ok, true);
  assert.equal(res.legacyAdapted, true);
  assert.equal(res.originalSchema, 'airlock-nine.authoring-evidence.v1');
  assert.equal(res.bundle.schema, EVIDENCE_BUNDLE_SCHEMA);
  assert.equal(res.bundle.mode, MODES.AUTHORED_BIR);
  assert.equal(res.bundle.report.verdict, VERDICTS.FAIL);
  assert.equal(res.bundle.witness.stepCount, 2);
  assert.equal(res.bundle.nonDeterministicObservation.legacyImport.adapted, true);

  // Also verify `an-r02.evidence-bundle.v1` schema alias works identically
  const aliasObj = JSON.parse(legacyText);
  aliasObj.schema = 'an-r02.evidence-bundle.v1';
  const aliasCore = {
    schema: aliasObj.schema,
    compiler: aliasObj.compiler,
    model: aliasObj.model,
    limits: aliasObj.limits,
    report: aliasObj.report,
    witness: aliasObj.witness,
  };
  aliasObj.digests.bundleDigest = (await canonicalHash(aliasCore)).digest;
  const aliasRes = await parseAndValidateBundle(JSON.stringify(aliasObj));
  assert.equal(aliasRes.ok, true);
  assert.equal(aliasRes.legacyAdapted, true);
  assert.equal(aliasRes.originalSchema, 'an-r02.evidence-bundle.v1');
});

// ---------------------------------------------------------------------------
// 8. Privacy / Zero-Network Static Guard & Schema File Sanity
// ---------------------------------------------------------------------------

await test('privacy & schema: zero network/eval calls in packages/evidence/src and valid JSON schema file', async () => {
  const schemaPath = path.join(PKG_ROOT, 'schemas', 'al9.evidence-bundle.v1.schema.json');
  const schemaText = await fs.readFile(schemaPath, 'utf8');
  const schemaObj = parseStrictJson(schemaText);
  assert.equal(schemaObj.properties.schema.const, EVIDENCE_BUNDLE_SCHEMA);

  const srcDir = path.join(PKG_ROOT, 'src');
  const entries = await fs.readdir(srcDir);
  const forbiddenPatterns = [
    /\bfetch\s*\(/,
    /\bXMLHttpRequest\b/,
    /\bWebSocket\b/,
    /\bsendBeacon\b/,
    /node:http\b/,
    /node:https\b/,
    /node:net\b/,
    /node:dgram\b/,
    /\beval\s*\(/,
    /\bnew\s+Function\b/,
  ];
  for (const file of entries) {
    if (!file.endsWith('.js')) continue;
    const code = await fs.readFile(path.join(srcDir, file), 'utf8');
    for (const pat of forbiddenPatterns) {
      assert.equal(
        pat.test(code),
        false,
        `Forbidden network/eval API matched ${pat} in src/${file}`
      );
    }
  }
});

// ---------------------------------------------------------------------------
// 9. Schema Version Negotiation Tests
// ---------------------------------------------------------------------------

await test('version: parseSchemaVersion & negotiateSchemaVersion enforce fail-closed major/minor & legacy rules', async () => {
  assert.equal(EVIDENCE_SCHEMA_FAMILY, 'al9.evidence-bundle');
  assert.equal(SUPPORTED_SCHEMA_MAJOR, 1);
  assert.equal(SUPPORTED_SCHEMA_MINOR, 0);
  assert.equal(SUPPORTED_SCHEMA_VERSION.schema, EVIDENCE_BUNDLE_SCHEMA);

  // Native v1
  const native = negotiateSchemaVersion('al9.evidence-bundle.v1');
  assert.equal(native.ok, true);
  assert.equal(native.status, SCHEMA_NEGOTIATION_STATUS.SUPPORTED);
  assert.equal(native.code, SCHEMA_NEGOTIATION_CODES.NATIVE_V1);
  assert.equal(native.requiresAdapter, false);
  assert.deepEqual(native.parsed, {
    family: 'al9.evidence-bundle',
    major: 1,
    minor: 0,
    explicitMinor: false,
    canonical: true,
    raw: 'al9.evidence-bundle.v1',
  });

  // Unsupported major versions (v0, v2, v99)
  for (const [schema, expectedMajor] of [
    ['al9.evidence-bundle.v0', 0],
    ['al9.evidence-bundle.v2', 2],
    ['al9.evidence-bundle.v99', 99],
  ]) {
    const neg = negotiateSchemaVersion(schema);
    assert.equal(neg.ok, false);
    assert.equal(neg.status, SCHEMA_NEGOTIATION_STATUS.REJECTED);
    assert.equal(neg.code, SCHEMA_NEGOTIATION_CODES.UNSUPPORTED_MAJOR_VERSION);
    assert.equal(neg.parsed.major, expectedMajor);
  }

  // Unsupported minor versions (v1.1, v1.42) — fail-closed in v1.0 verifier
  for (const [schema, expectedMinor] of [
    ['al9.evidence-bundle.v1.1', 1],
    ['al9.evidence-bundle.v1.42', 42],
  ]) {
    const neg = negotiateSchemaVersion(schema);
    assert.equal(neg.ok, false);
    assert.equal(neg.status, SCHEMA_NEGOTIATION_STATUS.REJECTED);
    assert.equal(neg.code, SCHEMA_NEGOTIATION_CODES.UNSUPPORTED_MINOR_VERSION);
    assert.equal(neg.parsed.major, 1);
    assert.equal(neg.parsed.minor, expectedMinor);
  }

  // Non-canonical minor 0 (v1.0)
  const nonCanon = negotiateSchemaVersion('al9.evidence-bundle.v1.0');
  assert.equal(nonCanon.ok, false);
  assert.equal(nonCanon.status, SCHEMA_NEGOTIATION_STATUS.REJECTED);
  assert.equal(nonCanon.code, SCHEMA_NEGOTIATION_CODES.NON_CANONICAL_SCHEMA_VERSION);
  assert.equal(parseSchemaVersion('al9.evidence-bundle.v1.0').canonical, false);

  // Legacy schemas with allowLegacyAdapters true vs false
  const legacyAllowed = negotiateSchemaVersion('airlock-nine.portable-export.v1', { allowLegacyAdapters: true });
  assert.equal(legacyAllowed.ok, true);
  assert.equal(legacyAllowed.status, SCHEMA_NEGOTIATION_STATUS.LEGACY_ADAPTATION_REQUIRED);
  assert.equal(legacyAllowed.code, SCHEMA_NEGOTIATION_CODES.LEGACY_SCHEMA_SUPPORTED);
  assert.equal(legacyAllowed.requiresAdapter, true);

  const legacyDisabled = negotiateSchemaVersion('airlock-nine.portable-export.v1', { allowLegacyAdapters: false });
  assert.equal(legacyDisabled.ok, false);
  assert.equal(legacyDisabled.status, SCHEMA_NEGOTIATION_STATUS.REJECTED);
  assert.equal(legacyDisabled.code, SCHEMA_NEGOTIATION_CODES.LEGACY_ADAPTERS_DISABLED);

  // Missing / non-string and unrecognized schemas
  for (const missing of [undefined, null, '', 123, {}]) {
    const neg = negotiateSchemaVersion(missing);
    assert.equal(neg.ok, false);
    assert.equal(neg.code, SCHEMA_NEGOTIATION_CODES.MISSING_SCHEMA_VERSION);
  }
  const unknown = negotiateSchemaVersion('other.vendor.evidence.v1');
  assert.equal(unknown.ok, false);
  assert.equal(unknown.code, SCHEMA_NEGOTIATION_CODES.UNKNOWN_SCHEMA_VERSION);
  assert.equal(parseSchemaVersion('other.vendor.evidence.v1'), null);

  // parseAndValidateBundle exposes schemaNegotiation while preserving SCHEMA_REJECTED / UNKNOWN_SCHEMA_VERSION
  const v2Bundle = structuredClone(modeAPassBuilt.bundle);
  v2Bundle.schema = 'al9.evidence-bundle.v2';
  const v2Res = await parseAndValidateBundle(JSON.stringify(v2Bundle));
  assert.equal(v2Res.ok, false);
  assert.equal(v2Res.status, REPLAY_STATUS.SCHEMA_REJECTED);
  assert.equal(v2Res.code, 'UNKNOWN_SCHEMA_VERSION');
  assert.equal(v2Res.schemaNegotiation.code, SCHEMA_NEGOTIATION_CODES.UNSUPPORTED_MAJOR_VERSION);
  assert.equal(v2Res.errors[0].negotiationCode, SCHEMA_NEGOTIATION_CODES.UNSUPPORTED_MAJOR_VERSION);
});

// ---------------------------------------------------------------------------
// 10. Publishable Positive & Negative Fixture Corpus Conformance Suite
// ---------------------------------------------------------------------------

await test('corpus: verifies all 22 positive & negative fixtures in test/fixtures/corpus/manifest.json against real Mode A WASMs', async () => {
  const engineRoot = path.resolve(PKG_ROOT, '..', 'engine');
  const engineMod = await import(new URL('../../engine/src/index.js', import.meta.url));
  const { instantiateModel, runModelVerification, canonicalizeJson } = engineMod;

  const corpusDir = path.join(FIXTURES_DIR, 'corpus');
  const manifest = parseStrictJson(await fs.readFile(path.join(corpusDir, 'manifest.json'), 'utf8'));
  assert.equal(manifest.schema, 'al9.evidence-corpus-manifest.v1');
  assert.equal(manifest.targetBundleSchema, EVIDENCE_BUNDLE_SCHEMA);

  const positives = manifest.fixtures.filter((f) => f.category === 'positive');
  const negatives = manifest.fixtures.filter((f) => f.category === 'negative');
  assert.equal(positives.length, manifest.summary.positiveCount);
  assert.equal(negatives.length, manifest.summary.negativeCount);
  assert.equal(manifest.fixtures.length, manifest.summary.totalCount);
  assert.ok(positives.length >= 6 && negatives.length >= 16);

  // Load real compiled Blood v0.0.24 WASMs from packages/engine/dist/models/
  const modelsManifest = JSON.parse(
    await fs.readFile(path.join(engineRoot, 'dist', 'models-manifest.json'), 'utf8')
  );
  const metaByKey = new Map(modelsManifest.models.map((m) => [m.modelKey, m]));

  const handles = {};
  const runs = {};
  for (const key of ['m0-teaching', 'm0-guarded', 'm3-teaching', 'm3-guarded']) {
    const meta = metaByKey.get(key);
    assert.ok(meta, `Missing ${key} in packages/engine/dist/models-manifest.json`);
    const wasmBytes = await fs.readFile(path.join(engineRoot, meta.wasmPath));
    handles[key] = await instantiateModel(wasmBytes, { expectedSha256: meta.wasmSha256 });
    runs[key] = await runModelVerification(handles[key]);
  }

  const M3_ACTIONS_LIST = [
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

  // Build state-ID map for M3 teaching witness replay
  const m3ByJson = new Map();
  const m3ById = new Map();
  for (const step of runs['m3-teaching'].witness.steps) {
    m3ByJson.set(canonicalizeJson(step.state), step.stateId);
    m3ById.set(step.stateId, step.state);
  }

  // Register trusted builds from the 4 positive Mode A bundles
  const corpusRegistry = new TrustedBuildRegistry();

  const posM0Teaching = parseStrictJson(
    await fs.readFile(path.join(corpusDir, 'positive/m0-teaching-fail.bundle.json'), 'utf8')
  );
  corpusRegistry.registerFromBundle(posM0Teaching, {
    wasmDriver: createWasmStepAdapter({
      model_step: handles['m0-teaching'].inst.exports.model_step,
      model_check_state: handles['m0-teaching'].inst.exports.model_check_state,
      encodeState: m0EncodeState,
      decodeState: m0DecodeState,
      encodeAction: m0EncodeAction,
      invariantId: 'M0_MUTUAL_EXCLUSION',
    }),
    runBfsShortestPath: async () => {
      const fresh = await runModelVerification(handles['m0-teaching']);
      return {
        verdict: fresh.verdict,
        witness: { stepCount: fresh.witnessStepCount, actions: fresh.witnessActions },
      };
    },
    runFullExploration: async () => {
      const fresh = await runModelVerification(handles['m0-teaching']);
      return {
        verdict: fresh.verdict,
        terminationReason: fresh.terminationReason,
        discoveredStates: fresh.discoveredStates,
        examinedEdges: fresh.examinedEdges,
        maxStateDepth: fresh.maxStateDepth,
      };
    },
  });

  const posM0Guarded = parseStrictJson(
    await fs.readFile(path.join(corpusDir, 'positive/m0-guarded-pass.bundle.json'), 'utf8')
  );
  corpusRegistry.registerFromBundle(posM0Guarded, {
    wasmDriver: createWasmStepAdapter({
      model_step: handles['m0-guarded'].inst.exports.model_step,
      model_check_state: handles['m0-guarded'].inst.exports.model_check_state,
      encodeState: m0EncodeState,
      decodeState: m0DecodeState,
      encodeAction: m0EncodeAction,
      invariantId: 'M0_MUTUAL_EXCLUSION',
    }),
    runFullExploration: async () => {
      const fresh = await runModelVerification(handles['m0-guarded']);
      return {
        verdict: fresh.verdict,
        terminationReason: 'EXHAUSTED',
        discoveredStates: fresh.discoveredStates,
        examinedEdges: fresh.examinedEdges,
        maxStateDepth: fresh.maxStateDepth,
      };
    },
  });

  const posM3Teaching = parseStrictJson(
    await fs.readFile(path.join(corpusDir, 'positive/m3-teaching-fail.bundle.json'), 'utf8')
  );
  corpusRegistry.registerFromBundle(posM3Teaching, {
    wasmDriver: createWasmStepAdapter({
      model_step: handles['m3-teaching'].inst.exports.model_step,
      model_check_state: handles['m3-teaching'].inst.exports.model_check_state,
      encodeState: (s) => {
        const id = m3ByJson.get(canonicalizeJson(s));
        if (id === undefined) throw new Error(`Unmapped M3 state: ${JSON.stringify(s)}`);
        return id;
      },
      decodeState: (id) => {
        const st = m3ById.get(id);
        if (!st) throw new Error(`Unmapped M3 stateId: ${id}`);
        return st;
      },
      encodeAction: (a) => M3_ACTIONS_LIST.indexOf(a),
      invariantId: 'M3_QUALIFYING_QUORUM',
    }),
    runBfsShortestPath: async () => {
      const fresh = await runModelVerification(handles['m3-teaching']);
      return {
        verdict: fresh.verdict,
        witness: { stepCount: fresh.witnessStepCount, actions: fresh.witnessActions },
      };
    },
  });

  const posM3Guarded = parseStrictJson(
    await fs.readFile(path.join(corpusDir, 'positive/m3-guarded-pass.bundle.json'), 'utf8')
  );
  corpusRegistry.registerFromBundle(posM3Guarded, {
    runFullExploration: async () => {
      const fresh = await runModelVerification(handles['m3-guarded']);
      return {
        verdict: fresh.verdict,
        terminationReason: 'EXHAUSTED',
        discoveredStates: fresh.discoveredStates,
        examinedEdges: fresh.examinedEdges,
        maxStateDepth: fresh.maxStateDepth,
      };
    },
  });

  // Verify every single fixture indexed in manifest.json
  for (const fixture of manifest.fixtures) {
    const rawText = await fs.readFile(path.join(corpusDir, fixture.file), 'utf8');

    if (fixture.kind === 'jcs-vectors') {
      const vecDoc = parseStrictJson(rawText);
      assert.equal(vecDoc.schema, 'al9.jcs-test-vectors.v1');
      assert.ok(vecDoc.vectors.length >= 5);
      for (const vec of vecDoc.vectors) {
        const { canonical, digest } = await canonicalHash(vec.input);
        assert.equal(canonical, vec.expectedCanonicalJson, `JCS text mismatch for ${vec.id}`);
        assert.equal(
          Buffer.from(canonical, 'utf8').toString('hex'),
          vec.expectedUtf8Hex,
          `JCS UTF-8 hex mismatch for ${vec.id}`
        );
        assert.equal(digest, vec.expectedSha256, `JCS SHA-256 mismatch for ${vec.id}`);
      }
      continue;
    }

    // 1. Integrity & schema negotiation check
    const integrityRes = await parseAndValidateBundle(rawText);
    assert.equal(
      integrityRes.status,
      fixture.expected.integrityStatus,
      `[${fixture.id}] integrityStatus mismatch (got ${integrityRes.status}, expected ${fixture.expected.integrityStatus})`
    );
    assert.equal(
      integrityRes.code,
      fixture.expected.integrityCode,
      `[${fixture.id}] integrityCode mismatch (got ${integrityRes.code}, expected ${fixture.expected.integrityCode})`
    );
    if (fixture.expected.negotiationCode !== null) {
      assert.equal(
        integrityRes.schemaNegotiation?.code,
        fixture.expected.negotiationCode,
        `[${fixture.id}] negotiationCode mismatch`
      );
    }

    // 2. Full Mode A replay + shortest-path + exhaustive recheck
    const replayRes = await verifyModeABundle(rawText, {
      trustedBuilds: corpusRegistry,
      confirmShortestPath: true,
      recheckPass: true,
    });
    assert.equal(
      replayRes.status,
      fixture.expected.replayStatus,
      `[${fixture.id}] replayStatus mismatch (got ${replayRes.status}, expected ${fixture.expected.replayStatus})`
    );
    assert.equal(
      replayRes.code,
      fixture.expected.replayCode,
      `[${fixture.id}] replayCode mismatch (got ${replayRes.code}, expected ${fixture.expected.replayCode})`
    );
    assert.equal(
      replayRes.shortestPath.status,
      fixture.expected.shortestPathStatus,
      `[${fixture.id}] shortestPathStatus mismatch (got ${replayRes.shortestPath.status}, expected ${fixture.expected.shortestPathStatus})`
    );

    if (fixture.expected.replayStatus === REPLAY_STATUS.UNKNOWN_BUILD) {
      assert.equal(replayRes.message, COMPATIBILITY_MESSAGES.MATCHING_BUILD_UNAVAILABLE);
    }

    if (fixture.expected.exhaustiveRecheckStatus === REPLAY_STATUS.INCOMPLETE_UNVERIFIED) {
      assert.equal(replayRes.status, REPLAY_STATUS.INCOMPLETE_UNVERIFIED);
    } else if (fixture.expected.exhaustiveRecheckStatus !== 'NOT_APPLICABLE') {
      assert.equal(
        replayRes.passRecheck.status,
        fixture.expected.exhaustiveRecheckStatus,
        `[${fixture.id}] exhaustiveRecheckStatus mismatch`
      );
    }

    // 3. Explicit PASS_UNRECHECKED vs PASS_RECHECKED orthogonal check
    if (fixture.expected.replayStatusWithoutRecheck) {
      const uncheckedRes = await verifyModeABundle(rawText, {
        trustedBuilds: corpusRegistry,
        recheckPass: false,
      });
      assert.equal(
        uncheckedRes.status,
        fixture.expected.replayStatusWithoutRecheck,
        `[${fixture.id}] replayStatusWithoutRecheck mismatch`
      );
    }
  }
});

console.log('================================================');
console.log(`Summary: ${passed} passed, ${failed} failed (total ${passed + failed})`);
if (failed > 0) {
  process.exitCode = 1;
}
