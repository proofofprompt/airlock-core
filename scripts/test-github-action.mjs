#!/usr/bin/env node
/**
 * Airlock Core — Offline GitHub Action Automated Test Suite (`scripts/test-github-action.mjs`).
 *
 * Tests `scripts/ci-action-run.mjs` offline in isolated temporary directories simulating
 * GitHub Actions (`GITHUB_OUTPUT`, `GITHUB_STEP_SUMMARY`, `INPUT_*` env vars), plus
 * static security hardening checks on `action.yml` and `examples/github-action/verify-pr.yml`.
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { parseAndValidateBundle } from "../packages/evidence/src/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "..");
const ACTION_RUNNER = resolve(REPO_ROOT, "scripts/ci-action-run.mjs");
const ACTION_YML_PATH = resolve(REPO_ROOT, "action.yml");
const EXAMPLE_WORKFLOW_PATH = resolve(REPO_ROOT, "examples/github-action/verify-pr.yml");

let passed = 0;
let failed = 0;

async function runTest(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log(`  [PASS] ${name}`);
  } catch (err) {
    failed += 1;
    console.error(`  [FAIL] ${name}`);
    console.error(`         ${err instanceof Error ? err.stack || err.message : String(err)}`);
  }
}

function parseGithubOutputFile(filePath) {
  const raw = readFileSync(filePath, "utf8");
  const outputs = {};
  for (const line of raw.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const eqIdx = line.indexOf("=");
    assert.ok(eqIdx > 0, `Malformed GITHUB_OUTPUT line: ${line}`);
    outputs[line.slice(0, eqIdx)] = line.slice(eqIdx + 1);
  }
  return outputs;
}

function invokeActionInTempDir(inputEnv) {
  const workDir = mkdtempSync(join(tmpdir(), "airlock-action-test-"));
  const githubOutput = join(workDir, "github_output.txt");
  const githubSummary = join(workDir, "github_step_summary.md");
  const evidenceDir = join(workDir, "evidence");

  const env = {
    PATH: process.env.PATH,
    HOME: process.env.HOME,
    GITHUB_OUTPUT: githubOutput,
    GITHUB_STEP_SUMMARY: githubSummary,
    INPUT_EVIDENCE_DIR: evidenceDir,
    ...inputEnv,
  };

  const proc = spawnSync(process.execPath, [ACTION_RUNNER], {
    cwd: workDir,
    env,
    encoding: "utf8",
  });

  return {
    workDir,
    githubOutput,
    githubSummary,
    evidenceDir,
    status: proc.status,
    stdout: proc.stdout,
    stderr: proc.stderr,
    cleanup: () => rmSync(workDir, { recursive: true, force: true }),
  };
}

/**
 * Extract all `run:` block contents from a YAML workflow/action file (single-line and block scalars).
 */
function extractYamlRunBlocks(yamlText) {
  const lines = yamlText.split(/\r?\n/);
  const blocks = [];

  for (let i = 0; i < lines.length; i += 1) {
    const match = lines[i].match(/^(\s*)run:\s*(.*)$/);
    if (!match) continue;
    const indent = match[1].length;
    const rest = match[2].trim();

    if (rest === "|" || rest === "|-" || rest === ">" || rest === ">-") {
      const collected = [];
      for (let j = i + 1; j < lines.length; j += 1) {
        const line = lines[j];
        if (line.trim() === "") {
          collected.push("");
          continue;
        }
        const lineIndent = line.match(/^(\s*)/)[1].length;
        if (lineIndent <= indent) break;
        collected.push(line);
        i = j;
      }
      blocks.push(collected.join("\n"));
    } else {
      blocks.push(rest);
    }
  }

  return blocks;
}

console.log("=== Airlock Core GitHub Action Offline Test Suite ===");

// ---------------------------------------------------------------------------
// 1. Clean Guarded PR (`m0-guarded,m3-guarded`) -> exit 0
// ---------------------------------------------------------------------------
await runTest("Clean guarded PR (m0-guarded,m3-guarded) -> exit 0, verified bundles, outputs & summary", async () => {
  const run = invokeActionInTempDir({
    INPUT_MODELS: "m0-guarded,m3-guarded",
    INPUT_CHECK_SHORTEST_PATH: "true",
    INPUT_FAIL_ON_VIOLATION: "true",
    INPUT_FAIL_ON_INCONCLUSIVE: "true",
  });

  try {
    assert.equal(run.status, 0, `Expected exit 0, got ${run.status}. stderr=${run.stderr}`);
    assert.ok(existsSync(run.githubOutput), "GITHUB_OUTPUT file should be created");
    assert.ok(existsSync(run.githubSummary), "GITHUB_STEP_SUMMARY file should be created");

    const outputs = parseGithubOutputFile(run.githubOutput);
    assert.equal(outputs.verdict, "PASS");
    assert.equal(outputs["exit-code"], "0");
    assert.equal(outputs["evidence-dir"], run.evidenceDir);
    assert.equal(outputs["summary-json"], join(run.evidenceDir, "summary.json"));

    const summary = JSON.parse(readFileSync(outputs["summary-json"], "utf8"));
    assert.equal(summary.schema, "al9.ci-action-summary.v1");
    assert.equal(summary.verdict, "PASS");
    assert.equal(summary.exitCode, 0);
    assert.equal(summary.counts.total, 2);
    assert.equal(summary.counts.pass, 2);
    assert.equal(summary.results.length, 2);

    for (const modelKey of ["m0-guarded", "m3-guarded"]) {
      const bundlePath = join(run.evidenceDir, `${modelKey}.evidence.json`);
      assert.ok(existsSync(bundlePath), `Missing bundle ${bundlePath}`);
      const parsed = await parseAndValidateBundle(readFileSync(bundlePath, "utf8"));
      assert.equal(parsed.ok, true, `Bundle ${modelKey} failed schema/digest validation`);
      const row = summary.results.find((r) => r.modelKey === modelKey);
      assert.equal(row.verdict, "PASS");
      assert.equal(row.replayStatus, "PASS_RECHECKED");
    }

    const md = readFileSync(run.githubSummary, "utf8");
    assert.match(md, /Overall Verdict:\*\* `PASS`/);
    assert.match(md, /m0-guarded/);
    assert.match(md, /m3-guarded/);
    assert.match(md, /PASS_RECHECKED/);
    assert.match(md, /Scope Disclosure/);
  } finally {
    run.cleanup();
  }
});

// ---------------------------------------------------------------------------
// 2. Failing Teaching PR (`m3-teaching`) -> exit 1
// ---------------------------------------------------------------------------
await runTest("Failing teaching PR (m3-teaching) -> exit 1, M3_QUALIFYING_QUORUM & REPLAY_VERIFIED", async () => {
  const run = invokeActionInTempDir({
    INPUT_MODELS: "m3-teaching",
    INPUT_CHECK_SHORTEST_PATH: "true",
    INPUT_FAIL_ON_VIOLATION: "true",
    INPUT_FAIL_ON_INCONCLUSIVE: "true",
  });

  try {
    assert.equal(run.status, 1, `Expected exit 1, got ${run.status}. stderr=${run.stderr}`);

    const outputs = parseGithubOutputFile(run.githubOutput);
    assert.equal(outputs.verdict, "FAIL");
    assert.equal(outputs["exit-code"], "1");

    const bundlePath = join(run.evidenceDir, "m3-teaching.evidence.json");
    assert.ok(existsSync(bundlePath), "Downloadable m3-teaching counterexample bundle must exist");
    const parsed = await parseAndValidateBundle(readFileSync(bundlePath, "utf8"));
    assert.equal(parsed.ok, true, "m3-teaching bundle must pass canonical schema/digest validation");
    assert.equal(parsed.bundle.report.verdict, "FAIL");
    assert.equal(parsed.bundle.report.violatedInvariantId, "M3_QUALIFYING_QUORUM");

    const summary = JSON.parse(readFileSync(outputs["summary-json"], "utf8"));
    assert.equal(summary.verdict, "FAIL");
    assert.equal(summary.exitCode, 1);
    assert.equal(summary.counts.fail, 1);
    assert.equal(summary.results[0].violatedInvariantId, "M3_QUALIFYING_QUORUM");
    assert.equal(summary.results[0].replayStatus, "REPLAY_VERIFIED");
    assert.equal(summary.results[0].shortestPathStatus, "SHORTEST_PATH_CONFIRMED");

    const md = readFileSync(run.githubSummary, "utf8");
    assert.match(md, /Overall Verdict:\*\* `FAIL`/);
    assert.match(md, /M3_QUALIFYING_QUORUM/);
    assert.match(md, /REPLAY_VERIFIED/);
    assert.match(md, /SHORTEST_PATH_CONFIRMED/);
  } finally {
    run.cleanup();
  }
});

// ---------------------------------------------------------------------------
// 3. Bounded Incomplete Run (`max-states: 1`) -> exit 2 (INCONCLUSIVE, never 0)
// ---------------------------------------------------------------------------
await runTest("Bounded incomplete run (max-states=1) -> exit 2 (INCONCLUSIVE, never 0)", async () => {
  const run = invokeActionInTempDir({
    INPUT_MODELS: "m0-guarded",
    INPUT_MAX_STATES: "1",
    INPUT_FAIL_ON_INCONCLUSIVE: "true",
  });

  try {
    assert.equal(run.status, 2, `Expected exit 2, got ${run.status}. stderr=${run.stderr}`);
    assert.notEqual(run.status, 0, "Bounded incomplete run must NEVER exit 0");

    const outputs = parseGithubOutputFile(run.githubOutput);
    assert.equal(outputs.verdict, "INCONCLUSIVE");
    assert.equal(outputs["exit-code"], "2");

    const summary = JSON.parse(readFileSync(outputs["summary-json"], "utf8"));
    assert.equal(summary.verdict, "INCONCLUSIVE");
    assert.equal(summary.exitCode, 2);
    assert.equal(summary.counts.inconclusive, 1);
    assert.equal(summary.results[0].verdict, "INCONCLUSIVE");
    assert.equal(summary.results[0].replayStatus, "INCOMPLETE_UNVERIFIED");

    const md = readFileSync(run.githubSummary, "utf8");
    assert.match(md, /Overall Verdict:\*\* `INCONCLUSIVE`/);
    assert.match(md, /INCOMPLETE_UNVERIFIED/);
  } finally {
    run.cleanup();
  }
});

// ---------------------------------------------------------------------------
// 4. Invalid Input / Flag Smuggling Rejected -> exit 4 (ERROR)
// ---------------------------------------------------------------------------
await runTest("Invalid model input / flag smuggling rejected -> exit 4 (ERROR)", async () => {
  const run = invokeActionInTempDir({
    INPUT_MODELS: "--all",
  });

  try {
    assert.equal(run.status, 4, `Expected exit 4, got ${run.status}`);
    const outputs = parseGithubOutputFile(run.githubOutput);
    assert.equal(outputs.verdict, "ERROR");
    assert.equal(outputs["exit-code"], "4");
    const summary = JSON.parse(readFileSync(outputs["summary-json"], "utf8"));
    assert.equal(summary.verdict, "ERROR");
    assert.equal(summary.error.code, "ACTION_INPUT_ERROR");
  } finally {
    run.cleanup();
  }
});

// ---------------------------------------------------------------------------
// 5. Static Security Audit on `action.yml` & `examples/github-action/verify-pr.yml`
// ---------------------------------------------------------------------------
await runTest("Static security audit: zero ${{ inputs.* }} in run:, minimal permissions, SHA-pinned uses:", async () => {
  const actionYml = readFileSync(ACTION_YML_PATH, "utf8");
  const workflowYml = readFileSync(EXAMPLE_WORKFLOW_PATH, "utf8");

  // 5a. Zero `${{ inputs.` inside any `run:` block across both files
  for (const [label, content] of [
    ["action.yml", actionYml],
    ["examples/github-action/verify-pr.yml", workflowYml],
  ]) {
    const runBlocks = extractYamlRunBlocks(content);
    for (const block of runBlocks) {
      assert.equal(
        /\$\{\{\s*inputs\./.test(block),
        false,
        `Security violation in ${label}: found '\${{ inputs.' interpolated inside run: block:\n${block}`
      );
      assert.equal(
        /\$\{\{/.test(block),
        false,
        `Security violation in ${label}: found '\${{' expression interpolated inside run: block:\n${block}`
      );
    }
  }

  // 5b. `examples/github-action/verify-pr.yml` must explicitly restrict `permissions:` to `contents: read`
  const permMatch = workflowYml.match(/^permissions:\s*\n((?:[ \t]+\S.*\n?)+)/m);
  assert.ok(permMatch, "examples/github-action/verify-pr.yml must declare top-level permissions:");
  const permLines = permMatch[1]
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#"));
  assert.deepEqual(
    permLines,
    ["contents: read"],
    `Expected permissions restricted strictly to ['contents: read'], got ${JSON.stringify(permLines)}`
  );

  // 5c. Every `uses:` in both `action.yml` and `examples/github-action/verify-pr.yml` must be pinned
  // to a full 40-char hexadecimal commit SHA (no floating @main, @master, @v1..@v9 tags).
  const usesRe = /^\s*(?:-\s*)?uses:\s*([^\s#]+)/gm;
  for (const [label, content] of [
    ["action.yml", actionYml],
    ["examples/github-action/verify-pr.yml", workflowYml],
  ]) {
    let match;
    let usesCount = 0;
    while ((match = usesRe.exec(content)) !== null) {
      usesCount += 1;
      const ref = match[1].replace(/^['"]|['"]$/g, "");
      const atIdx = ref.lastIndexOf("@");
      assert.ok(atIdx > 0, `Unpinned action reference in ${label}: ${ref}`);
      const version = ref.slice(atIdx + 1);
      assert.match(
        version,
        /^[0-9a-f]{40}$/,
        `Floating or non-SHA action pin in ${label}: '${ref}' (must be a 40-char hex commit SHA)`
      );
    }
    if (label === "examples/github-action/verify-pr.yml") {
      assert.ok(usesCount >= 4, `Expected >= 4 SHA-pinned uses: entries in ${label}, found ${usesCount}`);
    }
  }
});

console.log(`\nGitHub Action test summary: ${passed}/${passed + failed} passed.`);
if (failed > 0) {
  process.exit(1);
}
