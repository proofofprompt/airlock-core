#!/usr/bin/env node
/**
 * Airlock Core — Automated Test Suite for Offline Release & Rollback Rehearsal
 *
 * Licensed under the Apache License, Version 2.0 (LICENSE).
 * Zero third-party runtime dependencies (Node.js 22+ built-ins only).
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "..");
const REHEARSE_SCRIPT = join(REPO_ROOT, "scripts", "rehearse-release.mjs");

let checks = 0;

function pass(label, detail = "") {
  checks += 1;
  console.log(`  [PASS] ${label}${detail ? ` — ${detail}` : ""}`);
}

function runRehearse(args) {
  return spawnSync(process.execPath, [REHEARSE_SCRIPT, ...args], {
    cwd: REPO_ROOT,
    encoding: "utf8",
    maxBuffer: 20 * 1024 * 1024,
  });
}

console.log("=== Airlock Core — Release & Rollback Rehearsal Test Suite ===");

// 1. Negative checks: publish/push/registry flags must be strictly rejected
const forbiddenFlags = [
  ["--publish"],
  ["--publish=true"],
  ["--push"],
  ["--registry=https://registry.npmjs.org"],
  ["publish"],
];

for (const flagArgs of forbiddenFlags) {
  const res = runRehearse(flagArgs);
  assert.equal(
    res.status,
    2,
    `Expected exit code 2 for forbidden flag ${flagArgs.join(" ")}, got ${res.status}\nstderr: ${res.stderr}`
  );
  assert.match(
    res.stderr,
    /strictly prohibited/i,
    `Expected prohibition message for ${flagArgs.join(" ")}`
  );
}
pass(
  "Publish/network flags strictly rejected",
  `${forbiddenFlags.length} forbidden flag forms blocked with exit code 2`
);

// 2. Negative check: --out-dir inside the git repository must be rejected
{
  const res = runRehearse(["--out-dir", join(REPO_ROOT, "tmp-rehearsal-test")]);
  assert.equal(res.status, 1, `Expected exit code 1 for in-repo --out-dir, got ${res.status}`);
  assert.match(res.stderr, /must be outside the git repository/i);
  assert.equal(
    existsSync(join(REPO_ROOT, "tmp-rehearsal-test")),
    false,
    "In-repo --out-dir must not be created"
  );
  pass("In-repo --out-dir rejected", "prevents accidental git working tree pollution");
}

// 3. End-to-end offline rehearsal (with --out-dir outside git)
const outDir1 = mkdtempSync(join(tmpdir(), "airlock-core-test-rehearsal-1-"));
const outDir2 = mkdtempSync(join(tmpdir(), "airlock-core-test-rehearsal-2-"));

try {
  // Check if working tree is currently dirty so the test works both pre-commit and post-commit
  const gitStatus = spawnSync("git", ["status", "--porcelain"], {
    cwd: REPO_ROOT,
    encoding: "utf8",
  });
  const isDirty = gitStatus.stdout.trim().length > 0;
  const baseArgs = isDirty ? ["--allow-dirty"] : [];

  const run1 = runRehearse([...baseArgs, "--out-dir", outDir1]);
  assert.equal(
    run1.status,
    0,
    `Expected rehearsal exit 0, got ${run1.status}\nstdout:\n${run1.stdout}\nstderr:\n${run1.stderr}`
  );

  // Verify all 4 generated files exist
  const matrixPath = join(outDir1, "compatibility-matrix.json");
  const notesPath = join(outDir1, "RELEASE-NOTES.md");
  const migrationPath = join(outDir1, "MIGRATION-AND-ROLLBACK.md");
  const reportPath = join(outDir1, "rehearsal-report.json");

  for (const p of [matrixPath, notesPath, migrationPath, reportPath]) {
    assert.equal(existsSync(p), true, `Missing generated artifact: ${p}`);
  }
  pass("Generated all 4 rehearsal artifacts", "matrix, release notes, migration/rollback, report");

  // Inspect rehearsal-report.json
  const report = JSON.parse(readFileSync(reportPath, "utf8"));
  assert.equal(report.schema, "al9.release-rehearsal-report.v1");
  assert.equal(report.publishAttempted, false, "publishAttempted must be false");
  assert.equal(report.networkUsed, false, "networkUsed must be false");
  assert.equal(report.overallPassed, true, "overallPassed must be true");
  assert.equal(report.fallback.ref, "v0.1.0");
  assert.equal(
    report.fallback.verifiedHeadCommit,
    "8ae902a5b23bf920dee258d37fb1675b8be5d8ed",
    "Rollback must verify exact v0.1.0 commit SHA"
  );
  assert.equal(report.fallback.validationPassed, true, "Rollback validation must pass");
  assert.equal(report.gates.length, 7, "Expected 7 rehearsal gates");
  assert.equal(
    report.gates.every((g) => g.passed === true),
    true,
    "All 7 rehearsal gates must pass"
  );
  assert.equal(report.packages.length, 4, "Expected 4 packed core packages");
  assert.equal(
    report.packages.every((p) => p.passed === true && p.issues.length === 0),
    true,
    "All 4 packages must pass offline pack dry-run"
  );
  pass(
    "Rehearsal report & rollback verified",
    `7/7 gates passed, fallback HEAD=${report.fallback.verifiedHeadCommit.slice(0, 12)}`
  );

  // Inspect compatibility-matrix.json
  const matrixRaw1 = readFileSync(matrixPath, "utf8");
  const matrix = JSON.parse(matrixRaw1);
  assert.equal(matrix.schema, "al9.compatibility-matrix.v1");
  assert.equal(matrix.packages.length, 4);
  assert.equal(
    matrix.packages.every((p) => p.runtimeDependencyCount === 0),
    true,
    "All core packages must have 0 runtime dependencies"
  );
  assert.ok(matrix.formats["al9-engine-v1"]);
  assert.ok(matrix.formats["al9.evidence-bundle.v1"]);
  assert.ok(matrix.formats["al9.merkle.v1"]);
  assert.ok(matrix.formats.AL9VFS1);
  assert.match(matrix.matrixDigestSha256, /^[0-9a-f]{64}$/);
  assert.equal(report.matrixDigestSha256, matrix.matrixDigestSha256);
  pass(
    "Compatibility matrix schema & invariants verified",
    `4 packages, 4 formats, digest=${matrix.matrixDigestSha256.slice(0, 16)}...`
  );

  // Inspect RELEASE-NOTES.md and MIGRATION-AND-ROLLBACK.md
  const notes = readFileSync(notesPath, "utf8");
  const migration = readFileSync(migrationPath, "utf8");
  assert.match(notes, /NO PUBLISHING PERFORMED/);
  assert.match(notes, /8ae902a5b23bf920dee258d37fb1675b8be5d8ed/);
  assert.match(notes, /@al9\/engine/);
  assert.match(notes, /@al9\/evidence/);
  assert.match(notes, /@al9\/authoring/);
  assert.match(notes, /@airlock-nine\/snapshots/);
  assert.match(migration, /8ae902a5b23bf920dee258d37fb1675b8be5d8ed/);
  assert.match(migration, /npm run validate:artifacts/);
  pass("Release notes & migration/rollback drafts verified", "all packages and fallback SHA present");

  // 4. Determinism check: second run produces byte-for-byte identical compatibility-matrix.json
  const run2 = runRehearse([...baseArgs, "--out-dir", outDir2]);
  assert.equal(run2.status, 0, `Second rehearsal run failed: ${run2.stderr}`);
  const matrixRaw2 = readFileSync(join(outDir2, "compatibility-matrix.json"), "utf8");
  assert.equal(
    matrixRaw1,
    matrixRaw2,
    "compatibility-matrix.json must be byte-for-byte deterministic across runs"
  );
  pass("Byte-for-byte deterministic compatibility matrix", "identical across two independent runs");
} finally {
  rmSync(outDir1, { recursive: true, force: true });
  rmSync(outDir2, { recursive: true, force: true });
}

console.log(`\nRelease rehearsal tests complete: ${checks}/${checks} checks passed.`);
