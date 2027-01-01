#!/usr/bin/env node
/**
 * Airlock Core — Automated Test Suite for Model Template & Validator (CORE-005)
 *
 * Covers:
 *   - Positive: complete M0 reference example with live WASM replay
 *     (guarded PASS_RECHECKED, teaching REPLAY_VERIFIED + SHORTEST_PATH_CONFIRMED)
 *   - Negative (programmatic + CLI non-zero exit + exact error code):
 *     (a) Missing invariant (empty array + omitted) -> MISSING_INVARIANT
 *     (b) Missing witness (empty expectedWitnessActions + teaching bundle missing witness) -> MISSING_WITNESS
 *     (c) Missing expected result (missing expectedVerdict + missing expectedViolatedInvariantId) -> MISSING_EXPECTED_RESULT
 *     (d) Missing exclusions/assumptions -> MISSING_ASSUMPTIONS_OR_EXCLUSIONS, and missing bounds -> MISSING_BOUNDS
 *     (e) Mismatched expected verdict vs evidence bundle + mismatched witness actions -> EVIDENCE_MISMATCH
 *     (f) Tampered evidence bundle digest -> INVALID_EVIDENCE_BUNDLE, duplicate JSON key -> PARSE_ERROR
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  DEFAULT_MODEL_DIR,
  ERROR_CODES,
  validateModelPackage,
} from "../validate-model.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const VALIDATOR_BIN = resolve(__dirname, "../validate-model.mjs");

let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log(`  [PASS] ${name}`);
  } catch (err) {
    failed += 1;
    console.error(`  [FAIL] ${name}`);
    console.error(`         ${err.stack || err.message}`);
  }
}

function runCli(args) {
  return spawnSync(process.execPath, [VALIDATOR_BIN, ...args], {
    encoding: "utf8",
  });
}

async function withMutatedExample(mutator, fn) {
  const workDir = mkdtempSync(join(tmpdir(), "al9-model-template-test-"));
  try {
    const pkgDir = join(workDir, "pkg");
    cpSync(DEFAULT_MODEL_DIR, pkgDir, { recursive: true });
    const manifestPath = join(pkgDir, "model.json");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    await mutator({ pkgDir, manifestPath, manifest });
    writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n", "utf8");
    return await fn(pkgDir);
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
}

console.log("=== Airlock Core — Model Template Validator Test Suite ===");

// ---------------------------------------------------------------------------
// 1. Positive Tests (M0 Reference Example + Live WASM Replay)
// ---------------------------------------------------------------------------

await test("Positive: M0 reference example passes programmatic validation with live WASM replay", async () => {
  const res = await validateModelPackage(DEFAULT_MODEL_DIR, { requireReplay: true });
  assert.equal(res.ok, true, `Expected PASS, got errors: ${JSON.stringify(res.errors)}`);
  assert.equal(res.errors.length, 0);
  assert.equal(res.modelId, "M0-two-door-airlock");
  assert.equal(res.variants.guarded.verdict, "PASS");
  assert.equal(res.variants.guarded.replay.executed, true);
  assert.equal(res.variants.guarded.replay.status, "PASS_RECHECKED");
  assert.equal(res.variants.teaching.verdict, "FAIL");
  assert.equal(res.variants.teaching.replay.executed, true);
  assert.equal(res.variants.teaching.replay.status, "REPLAY_VERIFIED");
  assert.equal(res.variants.teaching.replay.shortestPathStatus, "SHORTEST_PATH_CONFIRMED");
});

await test("Positive: CLI exits 0 on M0 reference example with --require-replay and --json", async () => {
  const proc = runCli([DEFAULT_MODEL_DIR, "--require-replay", "--json"]);
  assert.equal(proc.status, 0, `Expected exit 0, got ${proc.status}: ${proc.stderr}`);
  const parsed = JSON.parse(proc.stdout);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.variants.guarded.replay.status, "PASS_RECHECKED");
  assert.equal(parsed.variants.teaching.replay.status, "REPLAY_VERIFIED");
  assert.equal(parsed.variants.teaching.replay.shortestPathStatus, "SHORTEST_PATH_CONFIRMED");
});

// ---------------------------------------------------------------------------
// 2. Negative Tests — Exact Error Codes & Non-Zero CLI Exit
// ---------------------------------------------------------------------------

await test("Negative (a): rejects empty invariants array with MISSING_INVARIANT", async () => {
  await withMutatedExample(
    ({ manifest }) => {
      manifest.invariants = [];
    },
    async (pkgDir) => {
      const res = await validateModelPackage(pkgDir);
      assert.equal(res.ok, false);
      assert.ok(
        res.errors.some((e) => e.code === ERROR_CODES.MISSING_INVARIANT),
        `Expected MISSING_INVARIANT, got: ${JSON.stringify(res.errors)}`
      );

      const cli = runCli([pkgDir, "--json"]);
      assert.notEqual(cli.status, 0);
      const cliJson = JSON.parse(cli.stdout);
      assert.ok(cliJson.errors.some((e) => e.code === ERROR_CODES.MISSING_INVARIANT));
    }
  );
});

await test("Negative (a2): rejects omitted invariants field with MISSING_INVARIANT", async () => {
  await withMutatedExample(
    ({ manifest }) => {
      delete manifest.invariants;
    },
    async (pkgDir) => {
      const res = await validateModelPackage(pkgDir);
      assert.equal(res.ok, false);
      assert.ok(res.errors.some((e) => e.code === ERROR_CODES.MISSING_INVARIANT));
    }
  );
});

await test("Negative (b1): rejects missing expectedWitnessActions on teaching variant with MISSING_WITNESS", async () => {
  await withMutatedExample(
    ({ manifest }) => {
      manifest.variants.teaching.expectedWitnessActions = [];
    },
    async (pkgDir) => {
      const res = await validateModelPackage(pkgDir);
      assert.equal(res.ok, false);
      assert.ok(
        res.errors.some((e) => e.code === ERROR_CODES.MISSING_WITNESS),
        `Expected MISSING_WITNESS, got: ${JSON.stringify(res.errors)}`
      );

      const cli = runCli([pkgDir]);
      assert.notEqual(cli.status, 0);
      assert.match(cli.stderr, /MISSING_WITNESS/);
    }
  );
});

await test("Negative (b2): rejects teaching FAIL bundle missing witness object with MISSING_WITNESS", async () => {
  await withMutatedExample(
    ({ pkgDir }) => {
      const bundlePath = join(pkgDir, "evidence/teaching.evidence.json");
      const bundle = JSON.parse(readFileSync(bundlePath, "utf8"));
      bundle.witness = null;
      writeFileSync(bundlePath, JSON.stringify(bundle, null, 2) + "\n", "utf8");
    },
    async (pkgDir) => {
      const res = await validateModelPackage(pkgDir);
      assert.equal(res.ok, false);
      assert.ok(
        res.errors.some((e) => e.code === ERROR_CODES.MISSING_WITNESS),
        `Expected MISSING_WITNESS, got: ${JSON.stringify(res.errors)}`
      );

      const cli = runCli([pkgDir]);
      assert.notEqual(cli.status, 0);
      assert.match(cli.stderr, /MISSING_WITNESS/);
    }
  );
});

await test("Negative (c1): rejects missing expectedVerdict with MISSING_EXPECTED_RESULT", async () => {
  await withMutatedExample(
    ({ manifest }) => {
      delete manifest.variants.guarded.expectedVerdict;
    },
    async (pkgDir) => {
      const res = await validateModelPackage(pkgDir);
      assert.equal(res.ok, false);
      assert.ok(
        res.errors.some((e) => e.code === ERROR_CODES.MISSING_EXPECTED_RESULT),
        `Expected MISSING_EXPECTED_RESULT, got: ${JSON.stringify(res.errors)}`
      );

      const cli = runCli([pkgDir]);
      assert.notEqual(cli.status, 0);
      assert.match(cli.stderr, /MISSING_EXPECTED_RESULT/);
    }
  );
});

await test("Negative (c2): rejects missing expectedViolatedInvariantId on teaching variant with MISSING_EXPECTED_RESULT", async () => {
  await withMutatedExample(
    ({ manifest }) => {
      delete manifest.variants.teaching.expectedViolatedInvariantId;
    },
    async (pkgDir) => {
      const res = await validateModelPackage(pkgDir);
      assert.equal(res.ok, false);
      assert.ok(
        res.errors.some((e) => e.code === ERROR_CODES.MISSING_EXPECTED_RESULT),
        `Expected MISSING_EXPECTED_RESULT, got: ${JSON.stringify(res.errors)}`
      );
    }
  );
});

await test("Negative (d1): rejects missing exclusions with MISSING_ASSUMPTIONS_OR_EXCLUSIONS", async () => {
  await withMutatedExample(
    ({ manifest }) => {
      manifest.exclusions = [];
    },
    async (pkgDir) => {
      const res = await validateModelPackage(pkgDir);
      assert.equal(res.ok, false);
      assert.ok(
        res.errors.some((e) => e.code === ERROR_CODES.MISSING_ASSUMPTIONS_OR_EXCLUSIONS),
        `Expected MISSING_ASSUMPTIONS_OR_EXCLUSIONS, got: ${JSON.stringify(res.errors)}`
      );

      const cli = runCli([pkgDir]);
      assert.notEqual(cli.status, 0);
      assert.match(cli.stderr, /MISSING_ASSUMPTIONS_OR_EXCLUSIONS/);
    }
  );
});

await test("Negative (d2): rejects missing assumptions with MISSING_ASSUMPTIONS_OR_EXCLUSIONS", async () => {
  await withMutatedExample(
    ({ manifest }) => {
      delete manifest.assumptions;
    },
    async (pkgDir) => {
      const res = await validateModelPackage(pkgDir);
      assert.equal(res.ok, false);
      assert.ok(
        res.errors.some((e) => e.code === ERROR_CODES.MISSING_ASSUMPTIONS_OR_EXCLUSIONS),
        `Expected MISSING_ASSUMPTIONS_OR_EXCLUSIONS, got: ${JSON.stringify(res.errors)}`
      );
    }
  );
});

await test("Negative (d3): rejects missing bounds with MISSING_BOUNDS", async () => {
  await withMutatedExample(
    ({ manifest }) => {
      delete manifest.bounds.maxDepth;
    },
    async (pkgDir) => {
      const res = await validateModelPackage(pkgDir);
      assert.equal(res.ok, false);
      assert.ok(
        res.errors.some((e) => e.code === ERROR_CODES.MISSING_BOUNDS),
        `Expected MISSING_BOUNDS, got: ${JSON.stringify(res.errors)}`
      );
    }
  );
});

await test("Negative (e1): rejects mismatched expected verdict vs evidence bundle with EVIDENCE_MISMATCH", async () => {
  await withMutatedExample(
    ({ manifest }) => {
      // Point guarded variant (expects PASS) to the teaching FAIL evidence bundle
      manifest.variants.guarded.evidenceBundlePath = "evidence/teaching.evidence.json";
    },
    async (pkgDir) => {
      const res = await validateModelPackage(pkgDir);
      assert.equal(res.ok, false);
      assert.ok(
        res.errors.some((e) => e.code === ERROR_CODES.EVIDENCE_MISMATCH),
        `Expected EVIDENCE_MISMATCH, got: ${JSON.stringify(res.errors)}`
      );

      const cli = runCli([pkgDir]);
      assert.notEqual(cli.status, 0);
      assert.match(cli.stderr, /EVIDENCE_MISMATCH/);
    }
  );
});

await test("Negative (e2): rejects mismatched witness actions vs teaching evidence bundle with EVIDENCE_MISMATCH", async () => {
  await withMutatedExample(
    ({ manifest }) => {
      manifest.variants.teaching.expectedWitnessActions = ["open_outer", "open_inner"];
    },
    async (pkgDir) => {
      const res = await validateModelPackage(pkgDir);
      assert.equal(res.ok, false);
      assert.ok(
        res.errors.some((e) => e.code === ERROR_CODES.EVIDENCE_MISMATCH),
        `Expected EVIDENCE_MISMATCH, got: ${JSON.stringify(res.errors)}`
      );
    }
  );
});

await test("Negative (f): rejects tampered evidence bundle digest with INVALID_EVIDENCE_BUNDLE", async () => {
  await withMutatedExample(
    ({ pkgDir }) => {
      const bundlePath = join(pkgDir, "evidence/guarded.evidence.json");
      const bundle = JSON.parse(readFileSync(bundlePath, "utf8"));
      bundle.report.discoveredStates = 999;
      writeFileSync(bundlePath, JSON.stringify(bundle, null, 2) + "\n", "utf8");
    },
    async (pkgDir) => {
      const res = await validateModelPackage(pkgDir);
      assert.equal(res.ok, false);
      assert.ok(
        res.errors.some((e) => e.code === ERROR_CODES.INVALID_EVIDENCE_BUNDLE),
        `Expected INVALID_EVIDENCE_BUNDLE, got: ${JSON.stringify(res.errors)}`
      );
    }
  );
});

await test("Negative (g): rejects duplicate JSON keys in model.json with PARSE_ERROR", async () => {
  const workDir = mkdtempSync(join(tmpdir(), "al9-model-template-dup-"));
  try {
    const manifestPath = join(workDir, "model.json");
    writeFileSync(
      manifestPath,
      '{"schema":"al9.model-package.v1","id":"M0","id":"M0-dup"}\n',
      "utf8"
    );
    const res = await validateModelPackage(workDir);
    assert.equal(res.ok, false);
    assert.ok(
      res.errors.some((e) => e.code === ERROR_CODES.PARSE_ERROR),
      `Expected PARSE_ERROR, got: ${JSON.stringify(res.errors)}`
    );
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

console.log(`\nSummary: ${passed}/${passed + failed} tests passed.`);
if (failed > 0) {
  process.exit(1);
}
