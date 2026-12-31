/**
 * Comprehensive automated test suite for `@al9/cli`.
 *
 * Covers:
 * - All 4 subcommands: `init`, `check`, `replay`, `report`
 * - `--ci` / `--json` machine-readable output (`al9.cli-result.v1`)
 * - All 5 strict non-overlapping exit code classes:
 *     0: PASS / REPLAY_VERIFIED / PASS_RECHECKED
 *     1: FAIL (valid verification finding on teaching models, incl. m3-teaching)
 *     2: INCONCLUSIVE / INCOMPLETE_UNVERIFIED / PASS_UNRECHECKED (never exit 0!)
 *     3: DIGEST_REJECTED / REPLAY_REJECTED / NON_MINIMAL_WITNESS / UNKNOWN_BUILD / SCHEMA_REJECTED
 *     4: Invalid CLI arguments / unknown command / missing file / already-initialized without --force
 * - Roundtrip check -> export -> replay -> report across all 4 curated model families (M0..M3)
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  createEvidenceBundle,
  parseAndValidateBundle,
} from "../../evidence/src/index.js";
import { CLI_RESULT_SCHEMA, EXIT_CODES } from "../src/constants.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const CLI_BIN = resolve(__dirname, "../bin/airlock.mjs");

function runAirlock(args, { cwd = process.cwd() } = {}) {
  const res = spawnSync(process.execPath, [CLI_BIN, ...args], {
    cwd,
    encoding: "utf8",
  });
  return {
    status: res.status,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

function makeTempDir(prefix = "airlock-cli-test-") {
  return mkdtempSync(join(tmpdir(), prefix));
}

test("global --help and --version exit 0", () => {
  const helpRes = runAirlock(["--help"]);
  assert.equal(helpRes.status, EXIT_CODES.PASS);
  assert.match(helpRes.stdout, /Airlock Core Standalone Offline Verification CLI/);
  assert.match(helpRes.stdout, /Exit Codes:/);

  const verRes = runAirlock(["--version", "--json"]);
  assert.equal(verRes.status, EXIT_CODES.PASS);
  const parsed = JSON.parse(verRes.stdout);
  assert.equal(parsed.schema, CLI_RESULT_SCHEMA);
  assert.equal(parsed.command, "version");
  assert.equal(parsed.exitCode, 0);
});

test("airlock init scaffolds workspace offline, refuses clobber without --force, and supports check from config", () => {
  const dir = makeTempDir();
  try {
    const initRes = runAirlock(["init", dir, "--ci"]);
    assert.equal(initRes.status, EXIT_CODES.PASS);
    const initJson = JSON.parse(initRes.stdout);
    assert.equal(initJson.schema, CLI_RESULT_SCHEMA);
    assert.equal(initJson.command, "init");
    assert.equal(initJson.ok, true);
    assert.equal(initJson.exitCode, 0);
    assert.ok(existsSync(join(dir, "airlock.config.json")));
    assert.ok(existsSync(join(dir, "evidence/.gitkeep")));
    assert.ok(existsSync(join(dir, "README.md")));

    // Second init without --force must fail with exit 4
    const secondRes = runAirlock(["init", dir, "--json"]);
    assert.equal(secondRes.status, EXIT_CODES.ERROR);
    const secondJson = JSON.parse(secondRes.stdout);
    assert.equal(secondJson.exitCode, 4);
    assert.equal(secondJson.code, "ALREADY_INITIALIZED");

    // With --force succeeds with exit 0
    const forceRes = runAirlock(["init", dir, "--force", "--json"]);
    assert.equal(forceRes.status, EXIT_CODES.PASS);

    // Running `airlock check` inside initialized workspace uses airlock.config.json (m0-guarded + m3-guarded -> PASS -> exit 0)
    const checkFromConfig = runAirlock(["check", "--ci"], { cwd: dir });
    assert.equal(checkFromConfig.status, EXIT_CODES.PASS);
    const cfgCheckJson = JSON.parse(checkFromConfig.stdout);
    assert.equal(cfgCheckJson.summary.total, 2);
    assert.equal(cfgCheckJson.summary.pass, 2);
    assert.equal(cfgCheckJson.exitCode, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("airlock check m3-guarded exits 0 (PASS), exports valid bundle, and replays as PASS_RECHECKED (exit 0) or PASS_UNRECHECKED (exit 2)", async () => {
  const dir = makeTempDir();
  try {
    const outPath = join(dir, "m3-guarded.evidence.json");
    const checkRes = runAirlock(["check", "m3-guarded", "--out", outPath, "--ci"]);
    assert.equal(checkRes.status, EXIT_CODES.PASS);
    const checkJson = JSON.parse(checkRes.stdout);
    assert.equal(checkJson.schema, CLI_RESULT_SCHEMA);
    assert.equal(checkJson.command, "check");
    assert.equal(checkJson.ok, true);
    assert.equal(checkJson.exitCode, 0);
    assert.equal(checkJson.results[0].verdict, "PASS");
    assert.equal(checkJson.results[0].discoveredStates, 80);
    assert.equal(checkJson.results[0].examinedEdges, 120);
    assert.ok(existsSync(outPath));

    // Validate exported bundle directly with @al9/evidence
    const rawBundle = readFileSync(outPath, "utf8");
    const validated = await parseAndValidateBundle(rawBundle);
    assert.equal(validated.ok, true);
    assert.equal(validated.bundle.report.verdict, "PASS");
    assert.equal(validated.bundle.witness, null);

    // Replay with default exhaustive PASS recheck -> PASS_RECHECKED (exit 0)
    const replayRes = runAirlock(["replay", outPath, "--ci"]);
    assert.equal(replayRes.status, EXIT_CODES.PASS);
    const replayJson = JSON.parse(replayRes.stdout);
    assert.equal(replayJson.status, "PASS_RECHECKED");
    assert.equal(replayJson.exitCode, 0);

    // Replay with --no-recheck-pass -> PASS_UNRECHECKED (exit 2, NEVER 0!)
    const unrecRes = runAirlock(["replay", outPath, "--no-recheck-pass", "--ci"]);
    assert.equal(unrecRes.status, EXIT_CODES.INCONCLUSIVE);
    const unrecJson = JSON.parse(unrecRes.stdout);
    assert.equal(unrecJson.status, "PASS_UNRECHECKED");
    assert.equal(unrecJson.exitCode, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("airlock check m3-teaching exits 1 (FAIL), replays with --check-shortest-path (exit 0), and reports clearly", () => {
  const dir = makeTempDir();
  try {
    const outPath = join(dir, "m3-teaching.evidence.json");
    const checkRes = runAirlock(["check", "m3-teaching", "--out", outPath, "--ci"]);
    assert.equal(checkRes.status, EXIT_CODES.FAIL);
    const checkJson = JSON.parse(checkRes.stdout);
    assert.equal(checkJson.exitCode, 1);
    assert.equal(checkJson.results[0].verdict, "FAIL");
    assert.equal(checkJson.results[0].violatedInvariantId, "M3_QUALIFYING_QUORUM");
    assert.deepEqual(checkJson.results[0].witnessActions, [
      "approve_A",
      "approve_B",
      "rotate_replace_A",
      "execute",
    ]);

    // Replay + shortest-path confirmation -> REPLAY_VERIFIED + SHORTEST_PATH_CONFIRMED -> exit 0
    const replayRes = runAirlock(["replay", outPath, "--check-shortest-path", "--ci"]);
    assert.equal(replayRes.status, EXIT_CODES.PASS);
    const replayJson = JSON.parse(replayRes.stdout);
    assert.equal(replayJson.replayStatus, "REPLAY_VERIFIED");
    assert.equal(replayJson.shortestPath.status, "SHORTEST_PATH_CONFIRMED");
    assert.equal(replayJson.shortestPath.canonicalWitnessMatch, true);
    assert.equal(replayJson.exitCode, 0);

    // Report (human-readable text)
    const reportTextRes = runAirlock(["report", outPath]);
    assert.equal(reportTextRes.status, EXIT_CODES.PASS);
    assert.match(reportTextRes.stdout, /Verdict: FAIL/);
    assert.match(reportTextRes.stdout, /Verification Status: NOT_RUN/);
    assert.match(reportTextRes.stdout, /Shortest-Path BFS Status: NOT_CHECKED/);
    assert.match(reportTextRes.stdout, /does NOT audit/);

    // Report (--replay --check-shortest-path --json)
    const reportJsonRes = runAirlock([
      "report",
      outPath,
      "--replay",
      "--check-shortest-path",
      "--json",
    ]);
    assert.equal(reportJsonRes.status, EXIT_CODES.PASS);
    const reportJson = JSON.parse(reportJsonRes.stdout);
    assert.equal(reportJson.schema, CLI_RESULT_SCHEMA);
    assert.equal(reportJson.command, "report");
    assert.equal(reportJson.report.verdict, "FAIL");
    assert.equal(reportJson.replay.executed, true);
    assert.equal(reportJson.replay.status, "REPLAY_VERIFIED");
    assert.equal(reportJson.shortestPath.status, "SHORTEST_PATH_CONFIRMED");
    assert.equal(reportJson.nonAuditBoundary.audited, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("forced INCONCLUSIVE via --max-states 1 exits 2 on check and 2 (INCOMPLETE_UNVERIFIED) on replay", () => {
  const dir = makeTempDir();
  try {
    const outPath = join(dir, "m3-inconclusive.evidence.json");
    const checkRes = runAirlock([
      "check",
      "m3-guarded",
      "--max-states",
      "1",
      "--out",
      outPath,
      "--ci",
    ]);
    assert.equal(checkRes.status, EXIT_CODES.INCONCLUSIVE);
    const checkJson = JSON.parse(checkRes.stdout);
    assert.equal(checkJson.exitCode, 2);
    assert.equal(checkJson.results[0].verdict, "INCONCLUSIVE");
    assert.equal(checkJson.results[0].terminationReason, "STATE_LIMIT");

    // Replaying an INCONCLUSIVE bundle MUST exit 2 (INCOMPLETE_UNVERIFIED), never 0!
    const replayRes = runAirlock(["replay", outPath, "--ci"]);
    assert.equal(replayRes.status, EXIT_CODES.INCONCLUSIVE);
    const replayJson = JSON.parse(replayRes.stdout);
    assert.equal(replayJson.status, "INCOMPLETE_UNVERIFIED");
    assert.equal(replayJson.exitCode, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("tampered bundle digest, forged PASS verdict, altered witness state, and non-minimal witness all exit 3", async () => {
  const dir = makeTempDir();
  try {
    // 1. Export genuine m0-teaching bundle
    const validPath = join(dir, "m0-teaching.evidence.json");
    const checkRes = runAirlock(["check", "m0-teaching", "--out", validPath, "--ci"]);
    assert.equal(checkRes.status, EXIT_CODES.FAIL);
    const original = JSON.parse(readFileSync(validPath, "utf8"));

    // 1a. Tampered field without updating digest -> DIGEST_REJECTED (exit 3) on both replay and report
    const tamperedDigest = structuredClone(original);
    tamperedDigest.report.discoveredStates = 999;
    const tamperedDigestPath = join(dir, "tampered-digest.json");
    writeFileSync(tamperedDigestPath, JSON.stringify(tamperedDigest, null, 2), "utf8");

    const replayTampered = runAirlock(["replay", tamperedDigestPath, "--ci"]);
    assert.equal(replayTampered.status, EXIT_CODES.INTEGRITY_REJECTED);
    assert.equal(JSON.parse(replayTampered.stdout).status, "DIGEST_REJECTED");

    const reportTampered = runAirlock(["report", tamperedDigestPath, "--ci"]);
    assert.equal(reportTampered.status, EXIT_CODES.INTEGRITY_REJECTED);
    assert.equal(JSON.parse(reportTampered.stdout).status, "DIGEST_REJECTED");

    // 1b. Forged PASS on m0-teaching with freshly recomputed valid digests -> REPLAY_REJECTED (exit 3)
    const forgedPassBuilt = await createEvidenceBundle({
      mode: original.mode,
      model: original.model,
      engine: original.engine,
      limits: original.limits,
      report: {
        verdict: "PASS",
        terminationReason: "EXHAUSTED",
        discoveredStates: 3,
        examinedEdges: 4,
        maxStateDepth: 1,
        rawVerifyDepth: 2,
      },
      witness: null,
    });
    const forgedPassPath = join(dir, "forged-pass.json");
    writeFileSync(forgedPassPath, forgedPassBuilt.canonicalJson + "\n", "utf8");

    const replayForgedPass = runAirlock(["replay", forgedPassPath, "--ci"]);
    assert.equal(replayForgedPass.status, EXIT_CODES.INTEGRITY_REJECTED);
    assert.equal(JSON.parse(replayForgedPass.stdout).status, "REPLAY_REJECTED");

    // 1c. Altered witness state with recomputed valid digests -> REPLAY_REJECTED (exit 3)
    const alteredWitness = structuredClone(original.witness);
    alteredWitness.steps[0].resultingState = { code: "01", inner: false, outer: true };
    alteredWitness.states[1] = { code: "01", inner: false, outer: true };
    for (const s of alteredWitness.steps) {
      delete s.fromState;
      delete s.changedFields;
    }
    const alteredBuilt = await createEvidenceBundle({
      mode: original.mode,
      model: original.model,
      engine: original.engine,
      limits: original.limits,
      report: {
        verdict: "FAIL",
        terminationReason: "VIOLATION_FOUND",
        discoveredStates: original.report.discoveredStates,
        examinedEdges: original.report.examinedEdges,
        maxStateDepth: original.report.maxStateDepth,
        rawVerifyDepth: original.report.rawVerifyDepth,
        violatedInvariantId: original.report.violatedInvariantId,
      },
      witness: alteredWitness,
    });
    const alteredPath = join(dir, "altered-witness.json");
    writeFileSync(alteredPath, alteredBuilt.canonicalJson + "\n", "utf8");

    const replayAltered = runAirlock(["replay", alteredPath, "--ci"]);
    assert.equal(replayAltered.status, EXIT_CODES.INTEGRITY_REJECTED);
    assert.equal(JSON.parse(replayAltered.stdout).status, "REPLAY_REJECTED");

    // 1d. Valid but non-minimal witness (4 steps: open_inner -> close_inner -> open_inner -> open_outer)
    //     Replays cleanly without --check-shortest-path (exit 0), but exits 3 (NON_MINIMAL_WITNESS) with --check-shortest-path!
    const nonMinBuilt = await createEvidenceBundle({
      mode: original.mode,
      model: original.model,
      engine: original.engine,
      limits: original.limits,
      report: {
        verdict: "FAIL",
        terminationReason: "VIOLATION_FOUND",
        discoveredStates: original.report.discoveredStates,
        examinedEdges: original.report.examinedEdges,
        maxStateDepth: original.report.maxStateDepth,
        rawVerifyDepth: original.report.rawVerifyDepth,
        violatedInvariantId: original.report.violatedInvariantId,
      },
      witness: {
        violatedInvariantId: original.report.violatedInvariantId,
        stepCount: 4,
        initialState: { code: "00", inner: false, outer: false },
        actions: ["open_inner", "close_inner", "open_inner", "open_outer"],
        steps: [
          { index: 1, action: "open_inner", resultingState: { code: "10", inner: true, outer: false } },
          { index: 2, action: "close_inner", resultingState: { code: "00", inner: false, outer: false } },
          { index: 3, action: "open_inner", resultingState: { code: "10", inner: true, outer: false } },
          { index: 4, action: "open_outer", resultingState: { code: "11", inner: true, outer: true } },
        ],
      },
    });
    const nonMinPath = join(dir, "non-minimal.json");
    writeFileSync(nonMinPath, nonMinBuilt.canonicalJson + "\n", "utf8");

    const replayNonMinNoCheck = runAirlock(["replay", nonMinPath, "--ci"]);
    assert.equal(replayNonMinNoCheck.status, EXIT_CODES.PASS);
    assert.equal(JSON.parse(replayNonMinNoCheck.stdout).status, "REPLAY_VERIFIED");

    const replayNonMinWithCheck = runAirlock([
      "replay",
      nonMinPath,
      "--check-shortest-path",
      "--ci",
    ]);
    assert.equal(replayNonMinWithCheck.status, EXIT_CODES.INTEGRITY_REJECTED);
    const nonMinJson = JSON.parse(replayNonMinWithCheck.stdout);
    assert.equal(nonMinJson.replayStatus, "REPLAY_VERIFIED");
    assert.equal(nonMinJson.shortestPath.status, "NON_MINIMAL_WITNESS");
    assert.equal(nonMinJson.exitCode, 3);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("airlock check --all exports all 8 curated models and every exported bundle replays cleanly", () => {
  const dir = makeTempDir();
  try {
    const outDir = join(dir, "all-evidence");
    const checkAllRes = runAirlock(["check", "--all", "--out", outDir, "--ci"]);
    // 4 guarded (PASS) + 4 teaching (FAIL) => aggregate exit code 1
    assert.equal(checkAllRes.status, EXIT_CODES.FAIL);
    const checkAllJson = JSON.parse(checkAllRes.stdout);
    assert.equal(checkAllJson.summary.total, 8);
    assert.equal(checkAllJson.summary.pass, 4);
    assert.equal(checkAllJson.summary.fail, 4);
    assert.equal(checkAllJson.summary.inconclusive, 0);

    // Independently replay every single exported bundle (M0, M1, M2, M3 — both guarded and teaching!)
    for (const item of checkAllJson.results) {
      const replayRes = runAirlock([
        "replay",
        item.exportedBundlePath,
        "--check-shortest-path",
        "--ci",
      ]);
      assert.equal(
        replayRes.status,
        EXIT_CODES.PASS,
        `Expected exit 0 replaying ${item.modelKey}, got ${replayRes.status}: ${replayRes.stdout}`
      );
      const replayJson = JSON.parse(replayRes.stdout);
      if (item.verdict === "PASS") {
        assert.equal(replayJson.replayStatus, "PASS_RECHECKED");
      } else {
        assert.equal(replayJson.replayStatus, "REPLAY_VERIFIED");
        assert.equal(replayJson.shortestPath.status, "SHORTEST_PATH_CONFIRMED");
      }
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("invalid CLI arguments, unknown commands, and missing files exit 4", () => {
  const unknownCmd = runAirlock(["bogus-cmd", "--json"]);
  assert.equal(unknownCmd.status, EXIT_CODES.ERROR);
  assert.equal(JSON.parse(unknownCmd.stdout).exitCode, 4);

  const unknownModel = runAirlock(["check", "m99-does-not-exist", "--ci"]);
  assert.equal(unknownModel.status, EXIT_CODES.ERROR);
  assert.equal(JSON.parse(unknownModel.stdout).exitCode, 4);

  const badLimit = runAirlock(["check", "m0-guarded", "--max-states", "0", "--ci"]);
  assert.equal(badLimit.status, EXIT_CODES.ERROR);
  assert.equal(JSON.parse(badLimit.stdout).exitCode, 4);

  const missingReplay = runAirlock(["replay", "/nonexistent/path/bundle.json", "--ci"]);
  assert.equal(missingReplay.status, EXIT_CODES.ERROR);
  assert.equal(JSON.parse(missingReplay.stdout).exitCode, 4);

  const missingReport = runAirlock(["report", "/nonexistent/path/bundle.json", "--ci"]);
  assert.equal(missingReport.status, EXIT_CODES.ERROR);
  assert.equal(JSON.parse(missingReport.stdout).exitCode, 4);

  const badFormat = runAirlock(["report", "some.json", "--format", "xml", "--ci"]);
  assert.equal(badFormat.status, EXIT_CODES.ERROR);
  assert.equal(JSON.parse(badFormat.stdout).exitCode, 4);
});

test("malformed airlock.config.json limits are rejected with exit 4", () => {
  const dir = makeTempDir();
  try {
    const badConfigs = [
      { models: ["m0-guarded"], limits: { maxStates: 0 } },
      { models: ["m0-guarded"], limits: { maxEdges: -5 } },
      { models: ["m0-guarded"], limits: { maxDepth: "64" } },
      { models: ["m0-guarded"], limits: { timeoutMs: 1.5 } },
      { models: ["m0-guarded"], limits: "not-an-object" },
    ];

    for (let i = 0; i < badConfigs.length; i++) {
      const cfgPath = join(dir, `bad-config-${i}.json`);
      writeFileSync(cfgPath, JSON.stringify(badConfigs[i]), "utf8");
      const res = runAirlock(["check", "--config", cfgPath, "--ci"]);
      assert.equal(
        res.status,
        EXIT_CODES.ERROR,
        `Expected exit 4 for malformed config ${JSON.stringify(badConfigs[i])}, got ${res.status}`
      );
      const parsed = JSON.parse(res.stdout);
      assert.equal(parsed.exitCode, 4);
      assert.equal(parsed.code, "INVALID_CLI_ARGS");
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
