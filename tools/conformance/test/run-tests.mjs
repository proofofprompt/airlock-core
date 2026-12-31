#!/usr/bin/env node
/**
 * Airlock Core — Synthetic TypeScript Implementation Conformance Test Suite (CORE-016).
 *
 * Verifies:
 *   1. Real TypeScript execution (`node --experimental-strip-types`) of both
 *      public development examples:
 *      - M6 (`examples/conformance/m6-revision-deploy.ts`):
 *        Correct control (`GuardedRevisionDeployController`) + deliberate
 *        stale-revision approval mismatch (`BuggyRevisionDeployController`),
 *        including direct confirmation that `BuggyRevisionDeployController`
 *        illegally deploys `rev2` without `rev2` approval.
 *      - M7 (`examples/conformance/m7-agent-permissions.ts`):
 *        Correct control (`GuardedAgentPermissionGate`) + deliberate stale
 *        cached write-grant mismatch (`BuggyAgentPermissionGate`).
 *   2. Export of canonical `al9.conformance-report.v1` JSON artifacts to a
 *      temporary directory, RFC 8785 JCS SHA-256 `reportDigest` / `conformanceDigest`
 *      verification, `uncoveredActions` & `coverageRatio` reporting, and
 *      explicit `nonAuditBoundary: { audited: false, provesUntestedPaths: false }`.
 *   3. Independent replay of all exported JSON artifacts in a completely fresh
 *      Node.js `--experimental-strip-types` subprocess (zero shared session),
 *      confirming 100% reproduction of both controls (`CONFORMANT` + `REPLAY_VERIFIED`)
 *      and both deliberate mismatches (`DIVERGENCE_DETECTED` + exact `firstDivergence`
 *      + `REPLAY_VERIFIED`).
 *   4. Negative tests:
 *      - Tampered report digest / mutated field -> `DIGEST_REJECTED`
 *      - Tampered `nonAuditBoundary.audited = true` -> `SCHEMA_REJECTED`
 *      - Duplicate JSON keys / invalid JSON -> `PARSE_REJECTED`
 *      - Cross-variant replay (mismatch report against control adapter) -> `REPLAY_MISMATCH`
 *      - Volatile `exportedAtUtc` does not perturb deterministic `reportDigest`.
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  CONFORMANCE_OUTCOME,
  CONFORMANCE_REPORT_SCHEMA,
  REPLAY_VERIFICATION_STATUS,
  verifyConformanceReportIntegrity,
} from "../runner.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "../../..");
const RUNNER_URL = pathToFileURL(resolve(REPO_ROOT, "tools/conformance/runner.mjs")).href;
const M6_TS_URL = pathToFileURL(resolve(REPO_ROOT, "examples/conformance/m6-revision-deploy.ts")).href;
const M7_TS_URL = pathToFileURL(resolve(REPO_ROOT, "examples/conformance/m7-agent-permissions.ts")).href;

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

function runTsScript(scriptPath, args = []) {
  const proc = spawnSync(
    process.execPath,
    ["--experimental-strip-types", "--no-warnings", scriptPath, ...args],
    {
      cwd: REPO_ROOT,
      encoding: "utf8",
    }
  );
  assert.equal(proc.error, undefined, `Subprocess spawn failed: ${proc.error?.message}`);
  assert.equal(
    proc.status,
    0,
    `TypeScript subprocess exited with status ${proc.status}\nSTDOUT:\n${proc.stdout}\nSTDERR:\n${proc.stderr}`
  );
  return JSON.parse(proc.stdout);
}

console.log("=== Airlock Core — Synthetic TypeScript Conformance Suite (CORE-016) ===");

const workDir = mkdtempSync(join(tmpdir(), "airlock-core-016-conformance-"));

try {
  // 1. Producer TypeScript script: executes M6 & M7 controls and mismatches,
  //    exports all 4 `al9.conformance-report.v1` JSON artifacts to disk, and
  //    also directly verifies the illegal `rev2` deploy on BuggyRevisionDeployController.
  const producerScriptPath = join(workDir, "produce-reports.ts");
  writeFileSync(
    producerScriptPath,
    `import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { runConformanceCheck } from ${JSON.stringify(RUNNER_URL)};
import {
  BuggyRevisionDeployController,
  GuardedRevisionDeployController,
  M6_REVISION_DEPLOY_SPEC,
  createM6Adapter,
} from ${JSON.stringify(M6_TS_URL)};
import {
  M7_AGENT_PERMISSIONS_SPEC,
  createM7Adapter,
} from ${JSON.stringify(M7_TS_URL)};

const outDir = process.argv[2];

const m6Control = await runConformanceCheck(
  M6_REVISION_DEPLOY_SPEC,
  createM6Adapter("control"),
  {
    subjectId: "m6-guarded-ts",
    subjectVariant: "control",
    exportedAtUtc: "2026-01-01T00:00:00.000Z",
  }
);
const m6ControlLaterTimestamp = await runConformanceCheck(
  M6_REVISION_DEPLOY_SPEC,
  createM6Adapter("control"),
  {
    subjectId: "m6-guarded-ts",
    subjectVariant: "control",
    exportedAtUtc: "2026-12-31T23:59:59.000Z",
  }
);
const m6Mismatch = await runConformanceCheck(
  M6_REVISION_DEPLOY_SPEC,
  createM6Adapter("mismatch"),
  { subjectId: "m6-buggy-ts", subjectVariant: "mismatch" }
);

const m7Control = await runConformanceCheck(
  M7_AGENT_PERMISSIONS_SPEC,
  createM7Adapter("control"),
  { subjectId: "m7-guarded-ts", subjectVariant: "control" }
);
const m7Mismatch = await runConformanceCheck(
  M7_AGENT_PERMISSIONS_SPEC,
  createM7Adapter("mismatch"),
  { subjectId: "m7-buggy-ts", subjectVariant: "mismatch" }
);

// Direct check of M6 stale-approval illegal rev2 deploy behavior
const guardedDirect = new GuardedRevisionDeployController();
guardedDirect.approveCurrent();
guardedDirect.bumpRevision();
guardedDirect.deploy();

const buggyDirect = new BuggyRevisionDeployController();
buggyDirect.approveCurrent();
buggyDirect.bumpRevision();
buggyDirect.deploy();

const files = {
  m6Control: join(outDir, "m6-control.conformance.json"),
  m6Mismatch: join(outDir, "m6-mismatch.conformance.json"),
  m7Control: join(outDir, "m7-control.conformance.json"),
  m7Mismatch: join(outDir, "m7-mismatch.conformance.json"),
};

writeFileSync(files.m6Control, m6Control.prettyJson, "utf8");
writeFileSync(files.m6Mismatch, m6Mismatch.prettyJson, "utf8");
writeFileSync(files.m7Control, m7Control.prettyJson, "utf8");
writeFileSync(files.m7Mismatch, m7Mismatch.prettyJson, "utf8");

process.stdout.write(
  JSON.stringify({
    files,
    digests: {
      m6Control: m6Control.reportDigest,
      m6ControlLaterTimestamp: m6ControlLaterTimestamp.reportDigest,
      m6Mismatch: m6Mismatch.reportDigest,
      m7Control: m7Control.reportDigest,
      m7Mismatch: m7Mismatch.reportDigest,
    },
    directCheck: {
      guardedAfterBumpDeploy: guardedDirect.snapshot(),
      buggyAfterBumpDeploy: buggyDirect.snapshot(),
    },
  }) + "\\n"
);
`,
    "utf8"
  );

  // 2. Independent Replay TypeScript script: runs in a completely fresh subprocess,
  //    loading only exported JSON files from disk and instantiating adapters from
  //    `report.model.modelId` + `report.conformance.subjectVariant`.
  const replayerScriptPath = join(workDir, "independent-replay.ts");
  writeFileSync(
    replayerScriptPath,
    `import { readFileSync } from "node:fs";
import { replayConformanceReport } from ${JSON.stringify(RUNNER_URL)};
import { createM6Adapter } from ${JSON.stringify(M6_TS_URL)};
import { createM7Adapter } from ${JSON.stringify(M7_TS_URL)};

const reportPath = process.argv[2];
const overrideVariant = process.argv[3] || null;
const rawJson = readFileSync(reportPath, "utf8");

const result = await replayConformanceReport(rawJson, (report) => {
  const variant =
    overrideVariant ??
    (report.conformance.subjectVariant === "control" ? "control" : "mismatch");
  if (report.model.modelId === "m6-revision-deploy") {
    return createM6Adapter(variant === "control" ? "control" : "mismatch");
  }
  if (report.model.modelId === "m7-agent-permissions") {
    return createM7Adapter(variant === "control" ? "control" : "mismatch");
  }
  throw new Error(\`Unknown modelId: \${report.model.modelId}\`);
});

process.stdout.write(JSON.stringify(result) + "\\n");
`,
    "utf8"
  );

  let produced;

  await runTest("Execute M6 & M7 synthetic TypeScript subjects and export canonical reports", async () => {
    produced = runTsScript(producerScriptPath, [workDir]);

    // Volatile exportedAtUtc must not alter deterministic reportDigest
    assert.equal(
      produced.digests.m6Control,
      produced.digests.m6ControlLaterTimestamp,
      "Volatile exportedAtUtc must be excluded from RFC 8785 reportDigest"
    );

    // Direct verification that BuggyRevisionDeployController illegally deploys rev2
    assert.equal(produced.directCheck.guardedAfterBumpDeploy.currentRevision, "rev2");
    assert.equal(produced.directCheck.guardedAfterBumpDeploy.approvedRevision, null);
    assert.equal(produced.directCheck.guardedAfterBumpDeploy.deployedRevision, null);
    assert.equal(produced.directCheck.guardedAfterBumpDeploy.lastDeployRejected, true);

    assert.equal(produced.directCheck.buggyAfterBumpDeploy.currentRevision, "rev2");
    assert.equal(produced.directCheck.buggyAfterBumpDeploy.approvedRevision, "rev1");
    assert.equal(produced.directCheck.buggyAfterBumpDeploy.deployedRevision, "rev2");
    assert.equal(produced.directCheck.buggyAfterBumpDeploy.lastDeployRejected, false);
  });

  await runTest("Verify exported M6 & M7 report structure, RFC 8785 digests, coverage, and non-audit boundary", async () => {
    const m6ControlRaw = readFileSync(produced.files.m6Control, "utf8");
    const m6MismatchRaw = readFileSync(produced.files.m6Mismatch, "utf8");
    const m7ControlRaw = readFileSync(produced.files.m7Control, "utf8");
    const m7MismatchRaw = readFileSync(produced.files.m7Mismatch, "utf8");

    for (const [label, raw] of [
      ["m6Control", m6ControlRaw],
      ["m6Mismatch", m6MismatchRaw],
      ["m7Control", m7ControlRaw],
      ["m7Mismatch", m7MismatchRaw],
    ]) {
      const check = await verifyConformanceReportIntegrity(raw);
      assert.equal(check.ok, true, `${label} integrity check failed: ${check.errors.join("; ")}`);
      assert.equal(check.report.schema, CONFORMANCE_REPORT_SCHEMA);
      assert.equal(check.report.digests.reportDigest, check.report.digests.conformanceDigest);
      assert.equal(check.report.digests.reportDigest, check.recomputedReportDigest);
      assert.equal(check.report.nonAuditBoundary.audited, false);
      assert.equal(check.report.nonAuditBoundary.provesUntestedPaths, false);
    }

    const m6Control = JSON.parse(m6ControlRaw);
    assert.equal(m6Control.model.modelVerdict, "PASS");
    assert.equal(m6Control.conformance.status, CONFORMANCE_OUTCOME.CONFORMANT);
    assert.equal(m6Control.conformance.firstDivergence, null);
    assert.deepEqual(m6Control.coverage.uncoveredActions, ["revoke_approval", "rollback"]);
    assert.equal(m6Control.coverage.coverageRatio, 0.6);

    const m6Mismatch = JSON.parse(m6MismatchRaw);
    assert.equal(m6Mismatch.conformance.status, CONFORMANCE_OUTCOME.DIVERGENCE_DETECTED);
    assert.equal(m6Mismatch.conformance.firstDivergence.stepIndex, 2);
    assert.equal(m6Mismatch.conformance.firstDivergence.action, "bump_revision");
    assert.deepEqual(m6Mismatch.conformance.firstDivergence.diff, [
      { field: "approvedRevision", from: null, to: "rev1" },
    ]);
    assert.deepEqual(m6Mismatch.coverage.uncoveredActions, ["deploy", "revoke_approval", "rollback"]);

    const m7Control = JSON.parse(m7ControlRaw);
    assert.equal(m7Control.conformance.status, CONFORMANCE_OUTCOME.CONFORMANT);
    assert.equal(m7Control.conformance.firstDivergence, null);
    assert.deepEqual(m7Control.coverage.uncoveredActions, ["revoke_all", "grant_admin"]);

    const m7Mismatch = JSON.parse(m7MismatchRaw);
    assert.equal(m7Mismatch.conformance.status, CONFORMANCE_OUTCOME.DIVERGENCE_DETECTED);
    assert.equal(m7Mismatch.conformance.firstDivergence.stepIndex, 5);
    assert.equal(m7Mismatch.conformance.firstDivergence.action, "invoke_write");
    assert.deepEqual(m7Mismatch.conformance.firstDivergence.diff, [
      { field: "executedWriteCount", from: 1, to: 2 },
      { field: "lastActionAllowed", from: false, to: true },
    ]);
  });

  await runTest("Independent fresh-subprocess replay of M6 control (CONFORMANT + REPLAY_VERIFIED)", async () => {
    const replay = runTsScript(replayerScriptPath, [produced.files.m6Control]);
    assert.equal(replay.ok, true);
    assert.equal(replay.replayStatus, REPLAY_VERIFICATION_STATUS.REPLAY_VERIFIED);
    assert.equal(replay.conformanceStatus, CONFORMANCE_OUTCOME.CONFORMANT);
    assert.equal(replay.firstDivergence, null);
    assert.equal(replay.reportDigest, produced.digests.m6Control);
    assert.deepEqual(replay.differences, []);
  });

  await runTest("Independent fresh-subprocess replay of M6 mismatch (DIVERGENCE_DETECTED + REPLAY_VERIFIED)", async () => {
    const replay = runTsScript(replayerScriptPath, [produced.files.m6Mismatch]);
    assert.equal(replay.ok, true);
    assert.equal(replay.replayStatus, REPLAY_VERIFICATION_STATUS.REPLAY_VERIFIED);
    assert.equal(replay.conformanceStatus, CONFORMANCE_OUTCOME.DIVERGENCE_DETECTED);
    assert.equal(replay.firstDivergence.stepIndex, 2);
    assert.equal(replay.firstDivergence.action, "bump_revision");
    assert.deepEqual(replay.firstDivergence.diff, [
      { field: "approvedRevision", from: null, to: "rev1" },
    ]);
    assert.equal(replay.reportDigest, produced.digests.m6Mismatch);
  });

  await runTest("Independent fresh-subprocess replay of M7 control (CONFORMANT + REPLAY_VERIFIED)", async () => {
    const replay = runTsScript(replayerScriptPath, [produced.files.m7Control]);
    assert.equal(replay.ok, true);
    assert.equal(replay.replayStatus, REPLAY_VERIFICATION_STATUS.REPLAY_VERIFIED);
    assert.equal(replay.conformanceStatus, CONFORMANCE_OUTCOME.CONFORMANT);
    assert.equal(replay.firstDivergence, null);
    assert.equal(replay.reportDigest, produced.digests.m7Control);
  });

  await runTest("Independent fresh-subprocess replay of M7 mismatch (DIVERGENCE_DETECTED + REPLAY_VERIFIED)", async () => {
    const replay = runTsScript(replayerScriptPath, [produced.files.m7Mismatch]);
    assert.equal(replay.ok, true);
    assert.equal(replay.replayStatus, REPLAY_VERIFICATION_STATUS.REPLAY_VERIFIED);
    assert.equal(replay.conformanceStatus, CONFORMANCE_OUTCOME.DIVERGENCE_DETECTED);
    assert.equal(replay.firstDivergence.stepIndex, 5);
    assert.equal(replay.firstDivergence.action, "invoke_write");
    assert.deepEqual(replay.firstDivergence.diff, [
      { field: "executedWriteCount", from: 1, to: 2 },
      { field: "lastActionAllowed", from: false, to: true },
    ]);
    assert.equal(replay.reportDigest, produced.digests.m7Mismatch);
  });

  await runTest("Negative: cross-variant replay (M6 mismatch report against control adapter) returns REPLAY_MISMATCH", async () => {
    const replay = runTsScript(replayerScriptPath, [produced.files.m6Mismatch, "control"]);
    assert.equal(replay.ok, false);
    assert.equal(replay.replayStatus, REPLAY_VERIFICATION_STATUS.REPLAY_MISMATCH);
    assert.equal(replay.recordedConformanceStatus, CONFORMANCE_OUTCOME.DIVERGENCE_DETECTED);
    assert.equal(replay.conformanceStatus, CONFORMANCE_OUTCOME.CONFORMANT);
    assert.ok(replay.differences.length > 0);
  });

  await runTest("Negative: tampered conformance report digest is rejected (DIGEST_REJECTED)", async () => {
    const tampered = JSON.parse(readFileSync(produced.files.m6Mismatch, "utf8"));
    tampered.conformance.status = CONFORMANCE_OUTCOME.CONFORMANT;
    tampered.conformance.ok = true;
    const tamperedPath = join(workDir, "m6-tampered.conformance.json");
    writeFileSync(tamperedPath, JSON.stringify(tampered, null, 2), "utf8");

    const replay = runTsScript(replayerScriptPath, [tamperedPath]);
    assert.equal(replay.ok, false);
    assert.equal(replay.replayStatus, REPLAY_VERIFICATION_STATUS.DIGEST_REJECTED);
    assert.ok(replay.differences.some((d) => d.includes("reportDigest mismatch")));
  });

  await runTest("Negative: tampered nonAuditBoundary.audited=true is rejected (SCHEMA_REJECTED)", async () => {
    const badBoundary = JSON.parse(readFileSync(produced.files.m6Control, "utf8"));
    badBoundary.nonAuditBoundary.audited = true;
    const badPath = join(workDir, "m6-bad-boundary.conformance.json");
    writeFileSync(badPath, JSON.stringify(badBoundary, null, 2), "utf8");

    const replay = runTsScript(replayerScriptPath, [badPath]);
    assert.equal(replay.ok, false);
    assert.equal(replay.replayStatus, REPLAY_VERIFICATION_STATUS.SCHEMA_REJECTED);
  });

  await runTest("Negative: duplicate JSON key in conformance report is rejected (PARSE_REJECTED)", async () => {
    const dupPath = join(workDir, "dup-key.conformance.json");
    writeFileSync(dupPath, '{"schema":"al9.conformance-report.v1","schema":"al9.conformance-report.v1"}', "utf8");

    const replay = runTsScript(replayerScriptPath, [dupPath]);
    assert.equal(replay.ok, false);
    assert.equal(replay.replayStatus, REPLAY_VERIFICATION_STATUS.PARSE_REJECTED);
  });

  await runTest("Direct standalone execution of examples/conformance/m6-revision-deploy.ts & m7-agent-permissions.ts", async () => {
    const m6Out = runTsScript(resolve(REPO_ROOT, "examples/conformance/m6-revision-deploy.ts"));
    assert.equal(m6Out.control.status, CONFORMANCE_OUTCOME.CONFORMANT);
    assert.equal(m6Out.mismatch.status, CONFORMANCE_OUTCOME.DIVERGENCE_DETECTED);

    const m7Out = runTsScript(resolve(REPO_ROOT, "examples/conformance/m7-agent-permissions.ts"));
    assert.equal(m7Out.control.status, CONFORMANCE_OUTCOME.CONFORMANT);
    assert.equal(m7Out.mismatch.status, CONFORMANCE_OUTCOME.DIVERGENCE_DETECTED);
  });
} finally {
  rmSync(workDir, { recursive: true, force: true });
}

console.log(`\nConformance suite summary: ${passed}/${passed + failed} tests passed.`);
if (failed > 0) {
  process.exit(1);
}
