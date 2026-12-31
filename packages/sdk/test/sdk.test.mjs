/**
 * `@al9/sdk` Test Suite — External TypeScript Consumer & CLI Fixture Parity.
 *
 * Verifies:
 *   1. Isolated external TypeScript consumer (outside repo tree, in os.tmpdir())
 *      importing `@al9/sdk` and running under `node --experimental-strip-types`.
 *   2. Bit-for-bit parity between SDK outputs and `airlock` CLI fixtures across:
 *      - m0-guarded (PASS / PASS_RECHECKED)
 *      - m0-teaching (FAIL / REPLAY_VERIFIED / SHORTEST_PATH_CONFIRMED)
 *      - m3-guarded (PASS / PASS_RECHECKED)
 *      - m3-teaching (FAIL / REPLAY_VERIFIED / SHORTEST_PATH_CONFIRMED)
 *      - m3-guarded with maxStates: 1 (INCONCLUSIVE / INCOMPLETE_UNVERIFIED)
 *   3. Negative tamper detection (DIGEST_REJECTED on raw JSON and object replay).
 *   4. PASS_UNRECHECKED when `recheckPass: false`.
 *   5. `summarizeBundle` structured output and explicit non-audit boundary.
 *   6. `verifyConformanceTrace` pass, uncovered actions, divergence detection,
 *      initial-state mismatch, and adapter error handling.
 *   7. Package exports & strict `.d.ts` declaration integrity (noting honestly that
 *      full static `tsc --noEmit` requires a host TypeScript compiler).
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  MODEL_VS_CONTRACT_DISCLOSURE,
  REPLAY_STATUS,
  SHORTEST_PATH_STATUS,
  VERDICTS,
  checkModel,
  listCuratedModels,
  replayBundle,
  replayBundleJson,
  summarizeBundle,
  verifyConformanceTrace,
} from "../src/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const SDK_PACKAGE_DIR = resolve(__dirname, "..");
const REPO_ROOT = resolve(SDK_PACKAGE_DIR, "../..");
const CLI_BIN = resolve(REPO_ROOT, "packages/cli/bin/airlock.mjs");

function runCliJson(args, cwd) {
  const proc = spawnSync(process.execPath, [CLI_BIN, ...args], {
    cwd,
    encoding: "utf8",
  });
  assert.equal(
    proc.error,
    undefined,
    `CLI spawn failed: ${proc.error ? proc.error.message : ""}`
  );
  let parsed;
  try {
    parsed = JSON.parse(proc.stdout);
  } catch (err) {
    assert.fail(
      `Failed to parse CLI JSON stdout (exit=${proc.status}): ${err.message}\nSTDOUT:\n${proc.stdout}\nSTDERR:\n${proc.stderr}`
    );
  }
  return { status: proc.status, json: parsed, stderr: proc.stderr };
}

describe("@al9/sdk — External TypeScript Consumer & CLI Fixture Parity", () => {
  test("isolated external .ts consumer matches CLI fixtures bit-for-bit across M0, M3, INCONCLUSIVE, tamper, PASS_UNRECHECKED, and conformance", () => {
    const workDir = mkdtempSync(join(tmpdir(), "airlock-sdk-ts-consumer-"));
    try {
      const fixtureDir = join(workDir, "cli-fixtures");
      const consumerDir = join(workDir, "external-consumer");
      mkdirSync(fixtureDir, { recursive: true });
      mkdirSync(join(consumerDir, "node_modules", "@al9"), { recursive: true });

      // Stage `@al9/sdk` inside the isolated external consumer's node_modules
      // so `import ... from "@al9/sdk"` resolves through package.json "exports".
      symlinkSync(SDK_PACKAGE_DIR, join(consumerDir, "node_modules", "@al9", "sdk"), "dir");

      writeFileSync(
        join(consumerDir, "package.json"),
        JSON.stringify(
          {
            name: "airlock-external-ts-consumer",
            version: "0.0.0",
            private: true,
            type: "module",
          },
          null,
          2
        ) + "\n",
        "utf8"
      );

      // 1. Produce ground-truth CLI fixtures for all 5 required verification scenarios
      const scenarios = [
        {
          id: "m0-guarded",
          modelId: "m0-guarded",
          checkArgs: ["check", "m0-guarded", "--json"],
          replayArgs: ["replay"],
          checkShortestPath: false,
          limits: {},
        },
        {
          id: "m0-teaching",
          modelId: "m0-teaching",
          checkArgs: ["check", "m0-teaching", "--json"],
          replayArgs: ["replay", "--check-shortest-path"],
          checkShortestPath: true,
          limits: {},
        },
        {
          id: "m3-guarded",
          modelId: "m3-guarded",
          checkArgs: ["check", "m3-guarded", "--json"],
          replayArgs: ["replay"],
          checkShortestPath: false,
          limits: {},
        },
        {
          id: "m3-teaching",
          modelId: "m3-teaching",
          checkArgs: ["check", "m3-teaching", "--json"],
          replayArgs: ["replay", "--check-shortest-path"],
          checkShortestPath: true,
          limits: {},
        },
        {
          id: "m3-inconclusive",
          modelId: "m3-guarded",
          checkArgs: ["check", "m3-guarded", "--max-states", "1", "--json"],
          replayArgs: ["replay"],
          checkShortestPath: false,
          limits: { maxStates: 1 },
        },
      ];

      const cliFixtures = {};
      for (const sc of scenarios) {
        const bundleFile = join(fixtureDir, `${sc.id}.bundle.json`);
        const checkOut = runCliJson([...sc.checkArgs, "--out", bundleFile], fixtureDir);
        assert.equal(checkOut.json.command, "check");
        assert.equal(checkOut.json.results.length, 1);
        const checkRow = checkOut.json.results[0];

        const replayOut = runCliJson([...sc.replayArgs, bundleFile, "--json"], fixtureDir);
        assert.equal(replayOut.json.command, "replay");

        cliFixtures[sc.id] = {
          verdict: checkRow.verdict,
          discoveredStates: checkRow.discoveredStates,
          examinedEdges: checkRow.examinedEdges,
          bundleDigest: checkRow.digests.bundleDigest,
          replayStatus: replayOut.json.replayStatus,
          shortestPathStatus: replayOut.json.shortestPath.status,
        };
      }

      // 2. Write a genuine external TypeScript consumer using strict type annotations
      const consumerTs = `
import {
  checkModel,
  listCuratedModels,
  replayBundle,
  replayBundleJson,
  summarizeBundle,
  verifyConformanceTrace,
  type CheckResult,
  type ConformanceAdapter,
  type ConformanceTraceResult,
  type ConformanceTraceSpec,
  type EvidenceSummary,
  type ModelId,
  type ReplayResult,
  type VerificationLimits,
} from "@al9/sdk";

interface ScenarioInput {
  id: string;
  modelId: ModelId;
  limits: VerificationLimits;
  checkShortestPath: boolean;
}

interface AirlockState {
  inner: boolean;
  outer: boolean;
}

type AirlockAction = "open_inner" | "open_outer" | "close_inner" | "close_outer";

const scenarios: ScenarioInput[] = [
  { id: "m0-guarded", modelId: "m0-guarded", limits: {}, checkShortestPath: false },
  { id: "m0-teaching", modelId: "m0-teaching", limits: {}, checkShortestPath: true },
  { id: "m3-guarded", modelId: "m3-guarded", limits: {}, checkShortestPath: false },
  { id: "m3-teaching", modelId: "m3-teaching", limits: {}, checkShortestPath: true },
  { id: "m3-inconclusive", modelId: "m3-guarded", limits: { maxStates: 1 }, checkShortestPath: false },
];

const curatedModels = listCuratedModels();
const parityResults: Record<string, {
  verdict: string;
  discoveredStates: number;
  examinedEdges: number;
  bundleDigest: string;
  replayStatus: string;
  shortestPathStatus: string;
}> = {};

let m0GuardedCheck: CheckResult | null = null;
let m0TeachingCheck: CheckResult | null = null;

for (const sc of scenarios) {
  const checkRes: CheckResult = await checkModel(sc.modelId, sc.limits);
  const replayRes: ReplayResult = await replayBundleJson(checkRes.canonicalJson, {
    checkShortestPath: sc.checkShortestPath,
  });

  if (sc.id === "m0-guarded") m0GuardedCheck = checkRes;
  if (sc.id === "m0-teaching") m0TeachingCheck = checkRes;

  parityResults[sc.id] = {
    verdict: checkRes.verdict,
    discoveredStates: checkRes.discoveredStates,
    examinedEdges: checkRes.examinedEdges,
    bundleDigest: checkRes.bundleDigest,
    replayStatus: replayRes.replayStatus,
    shortestPathStatus: replayRes.shortestPathStatus,
  };
}

if (!m0GuardedCheck || !m0TeachingCheck) {
  throw new Error("Expected m0-guarded and m0-teaching check results.");
}

// Negative tamper test (mutate discoveredStates without updating digests -> DIGEST_REJECTED)
const tamperedBundle = JSON.parse(m0TeachingCheck.canonicalJson);
tamperedBundle.report.discoveredStates = tamperedBundle.report.discoveredStates + 1;
const tamperedJsonReplay: ReplayResult = await replayBundleJson(JSON.stringify(tamperedBundle));
const tamperedObjReplay: ReplayResult = await replayBundle(tamperedBundle);

// PASS_UNRECHECKED test when recheckPass: false
const unrecheckedReplay: ReplayResult = await replayBundle(m0GuardedCheck.bundle, {
  recheckPass: false,
});

// Summary test
const teachingReplay: ReplayResult = await replayBundle(m0TeachingCheck.bundle, {
  checkShortestPath: true,
});
const summary: EvidenceSummary = summarizeBundle(m0TeachingCheck.bundle, teachingReplay);

// Synthetic conformance trace tests (pass + mismatch)
let inner = false;
let outer = false;

const conformantAdapter: ConformanceAdapter<AirlockState, AirlockAction> = {
  name: "SyntheticGuardedAirlock",
  reset() {
    inner = false;
    outer = false;
  },
  applyAction(action: AirlockAction) {
    if (action === "open_inner" && !inner && !outer) inner = true;
    else if (action === "open_outer" && !outer && !inner) outer = true;
    else if (action === "close_inner" && inner) inner = false;
    else if (action === "close_outer" && outer) outer = false;
  },
  observeState(): AirlockState {
    return { inner, outer };
  },
};

const buggyAdapter: ConformanceAdapter<AirlockState, AirlockAction> = {
  name: "SyntheticBuggyAirlock",
  reset() {
    inner = false;
    outer = false;
  },
  applyAction(action: AirlockAction) {
    // Bug: opens outer even when inner is already open!
    if (action === "open_inner") inner = true;
    else if (action === "open_outer") outer = true;
    else if (action === "close_inner") inner = false;
    else if (action === "close_outer") outer = false;
  },
  observeState(): AirlockState {
    return { inner, outer };
  },
};

const traceSpec: ConformanceTraceSpec<AirlockState, AirlockAction> = {
  traceId: "m0-guarded-interlock-trace",
  modelId: "m0-guarded",
  declaredActions: ["open_inner", "open_outer", "close_inner", "close_outer"],
  initialExpectedState: { inner: false, outer: false },
  steps: [
    { action: "open_inner", expectedState: { inner: true, outer: false } },
    { action: "open_outer", expectedState: { inner: true, outer: false } },
    { action: "close_inner", expectedState: { inner: false, outer: false } },
  ],
};

const conformancePass: ConformanceTraceResult<AirlockState, AirlockAction> =
  await verifyConformanceTrace(traceSpec, conformantAdapter);
const conformanceFail: ConformanceTraceResult<AirlockState, AirlockAction> =
  await verifyConformanceTrace(traceSpec, buggyAdapter);

process.stdout.write(
  JSON.stringify({
    curatedModelKeys: curatedModels.map((m) => m.modelKey),
    parityResults,
    tamperedJsonStatus: tamperedJsonReplay.replayStatus,
    tamperedJsonOk: tamperedJsonReplay.ok,
    tamperedObjStatus: tamperedObjReplay.replayStatus,
    tamperedObjOk: tamperedObjReplay.ok,
    unrecheckedStatus: unrecheckedReplay.replayStatus,
    summaryAudited: summary.nonAuditBoundary.audited,
    summaryHasDisclosure: summary.nonAuditBoundary.disclosure.length > 0,
    summaryReplayStatus: summary.replay.status,
    summaryShortestPathStatus: summary.replay.shortestPathStatus,
    conformancePass,
    conformanceFail,
  }) + "\\n"
);
`;

      const consumerFile = join(consumerDir, "consumer.ts");
      writeFileSync(consumerFile, consumerTs, "utf8");

      // 3. Execute the external .ts consumer via Node 22 built-in TypeScript stripping
      const exec = spawnSync(
        process.execPath,
        ["--experimental-strip-types", "--no-warnings", consumerFile],
        {
          cwd: consumerDir,
          encoding: "utf8",
        }
      );

      assert.equal(
        exec.status,
        0,
        `External TypeScript consumer failed (exit=${exec.status}):\nSTDERR:\n${exec.stderr}\nSTDOUT:\n${exec.stdout}`
      );

      const sdkOut = JSON.parse(exec.stdout);

      // 4. Assert curated model registry (all 16 compiled M0-M7 models)
      assert.deepEqual(sdkOut.curatedModelKeys, [
        "m0-guarded",
        "m0-teaching",
        "m1-guarded",
        "m1-teaching",
        "m2-guarded",
        "m2-teaching",
        "m3-guarded",
        "m3-teaching",
        "m4-guarded",
        "m4-teaching",
        "m5-guarded",
        "m5-teaching",
        "m6-guarded",
        "m6-teaching",
        "m7-guarded",
        "m7-teaching",
      ]);

      // 5. Assert BIT-FOR-BIT parity with CLI fixtures across all 5 scenarios
      for (const sc of scenarios) {
        const expected = cliFixtures[sc.id];
        const actual = sdkOut.parityResults[sc.id];
        assert.ok(actual, `Missing SDK output for scenario ${sc.id}`);
        assert.strictEqual(actual.verdict, expected.verdict, `${sc.id}: verdict mismatch`);
        assert.strictEqual(
          actual.discoveredStates,
          expected.discoveredStates,
          `${sc.id}: discoveredStates mismatch`
        );
        assert.strictEqual(
          actual.examinedEdges,
          expected.examinedEdges,
          `${sc.id}: examinedEdges mismatch`
        );
        assert.strictEqual(
          actual.bundleDigest,
          expected.bundleDigest,
          `${sc.id}: bundleDigest mismatch`
        );
        assert.strictEqual(
          actual.replayStatus,
          expected.replayStatus,
          `${sc.id}: replayStatus mismatch`
        );
        assert.strictEqual(
          actual.shortestPathStatus,
          expected.shortestPathStatus,
          `${sc.id}: shortestPathStatus mismatch`
        );
      }

      // Confirm expected concrete verdicts for the 5 scenarios
      assert.strictEqual(sdkOut.parityResults["m0-guarded"].verdict, VERDICTS.PASS);
      assert.strictEqual(sdkOut.parityResults["m0-guarded"].replayStatus, REPLAY_STATUS.PASS_RECHECKED);
      assert.strictEqual(sdkOut.parityResults["m0-teaching"].verdict, VERDICTS.FAIL);
      assert.strictEqual(sdkOut.parityResults["m0-teaching"].replayStatus, REPLAY_STATUS.REPLAY_VERIFIED);
      assert.strictEqual(
        sdkOut.parityResults["m0-teaching"].shortestPathStatus,
        SHORTEST_PATH_STATUS.SHORTEST_PATH_CONFIRMED
      );
      assert.strictEqual(sdkOut.parityResults["m3-guarded"].verdict, VERDICTS.PASS);
      assert.strictEqual(sdkOut.parityResults["m3-guarded"].replayStatus, REPLAY_STATUS.PASS_RECHECKED);
      assert.strictEqual(sdkOut.parityResults["m3-teaching"].verdict, VERDICTS.FAIL);
      assert.strictEqual(sdkOut.parityResults["m3-teaching"].replayStatus, REPLAY_STATUS.REPLAY_VERIFIED);
      assert.strictEqual(
        sdkOut.parityResults["m3-teaching"].shortestPathStatus,
        SHORTEST_PATH_STATUS.SHORTEST_PATH_CONFIRMED
      );
      assert.strictEqual(sdkOut.parityResults["m3-inconclusive"].verdict, VERDICTS.INCONCLUSIVE);
      assert.strictEqual(
        sdkOut.parityResults["m3-inconclusive"].replayStatus,
        REPLAY_STATUS.INCOMPLETE_UNVERIFIED
      );

      // 6. Negative tamper detection (DIGEST_REJECTED)
      assert.strictEqual(sdkOut.tamperedJsonStatus, REPLAY_STATUS.DIGEST_REJECTED);
      assert.strictEqual(sdkOut.tamperedJsonOk, false);
      assert.strictEqual(sdkOut.tamperedObjStatus, REPLAY_STATUS.DIGEST_REJECTED);
      assert.strictEqual(sdkOut.tamperedObjOk, false);

      // 7. PASS_UNRECHECKED when recheckPass: false
      assert.strictEqual(sdkOut.unrecheckedStatus, REPLAY_STATUS.PASS_UNRECHECKED);

      // 8. Summary & non-audit boundary
      assert.strictEqual(sdkOut.summaryAudited, false);
      assert.strictEqual(sdkOut.summaryHasDisclosure, true);
      assert.strictEqual(sdkOut.summaryReplayStatus, REPLAY_STATUS.REPLAY_VERIFIED);
      assert.strictEqual(
        sdkOut.summaryShortestPathStatus,
        SHORTEST_PATH_STATUS.SHORTEST_PATH_CONFIRMED
      );

      // 9. Conformance trace pass + mismatch assertions
      assert.strictEqual(sdkOut.conformancePass.ok, true);
      assert.strictEqual(sdkOut.conformancePass.status, "TRACE_CONFORMANT");
      assert.strictEqual(sdkOut.conformancePass.firstDivergence, null);
      assert.deepEqual(sdkOut.conformancePass.uncoveredActions, ["close_outer"]);
      assert.strictEqual(sdkOut.conformancePass.nonAuditBoundary.audited, false);
      assert.strictEqual(sdkOut.conformancePass.nonAuditBoundary.provesUntestedPaths, false);

      assert.strictEqual(sdkOut.conformanceFail.ok, false);
      assert.strictEqual(sdkOut.conformanceFail.status, "DIVERGENCE_DETECTED");
      assert.strictEqual(sdkOut.conformanceFail.executedSteps, 2);
      assert.strictEqual(sdkOut.conformanceFail.firstDivergence.stepIndex, 2);
      assert.strictEqual(sdkOut.conformanceFail.firstDivergence.action, "open_outer");
      assert.deepEqual(sdkOut.conformanceFail.firstDivergence.diff, [
        { field: "outer", from: false, to: true },
      ]);
      assert.deepEqual(sdkOut.conformanceFail.uncoveredActions, ["close_inner", "close_outer"]);
    } finally {
      rmSync(workDir, { recursive: true, force: true });
    }
  });
});

describe("@al9/sdk — Unit & Contract Tests", () => {
  test("listCuratedModels returns immutable descriptors with SHA-256 hashes", () => {
    const models = listCuratedModels();
    assert.equal(models.length, 16);
    assert.equal(Object.isFrozen(models), true);
    for (const m of models) {
      assert.match(m.wasmSha256, /^[0-9a-f]{64}$/);
      assert.match(m.sourceBundleSha256, /^[0-9a-f]{64}$/);
      assert.ok(m.actions.length > 0);
    }
  });

  test("checkModel rejects unknown models and invalid limits", async () => {
    await assert.rejects(() => checkModel("nonexistent-model"), RangeError);
    await assert.rejects(() => checkModel("m0-guarded", { maxStates: 0 }), RangeError);
    await assert.rejects(() => checkModel("m0-guarded", { maxEdges: -1 }), RangeError);
    await assert.rejects(() => checkModel("m0-guarded", { maxDepth: -1 }), RangeError);
    await assert.rejects(() => checkModel("m0-guarded", { timeoutMs: 0 }), RangeError);
  });

  test("summarizeBundle works without replayResult and enforces nonAuditBoundary", async () => {
    const check = await checkModel("m0-guarded");
    const summary = summarizeBundle(check.bundle, null, { format: "text" });
    assert.equal(summary.verdict, VERDICTS.PASS);
    assert.equal(summary.replay.executed, false);
    assert.equal(summary.replay.status, "NOT_RUN");
    assert.equal(summary.replay.shortestPathStatus, SHORTEST_PATH_STATUS.NOT_CHECKED);
    assert.equal(summary.nonAuditBoundary.audited, false);
    assert.equal(summary.nonAuditBoundary.disclosure, MODEL_VS_CONTRACT_DISCLOSURE);
    assert.ok(summary.text.includes("Airlock Nine Verification Evidence Summary"));
  });

  test("verifyConformanceTrace reports initial-state mismatch and adapter errors cleanly", async () => {
    const initialMismatch = await verifyConformanceTrace(
      {
        traceId: "initial-mismatch",
        declaredActions: ["a", "b"],
        initialExpectedState: { ready: true },
        steps: [{ action: "a", expectedState: { ready: true } }],
      },
      {
        name: "BadInitAdapter",
        reset() {},
        applyAction() {},
        observeState() {
          return { ready: false };
        },
      }
    );
    assert.equal(initialMismatch.ok, false);
    assert.equal(initialMismatch.status, "DIVERGENCE_DETECTED");
    assert.equal(initialMismatch.initialStateMatched, false);
    assert.equal(initialMismatch.executedSteps, 0);
    assert.equal(initialMismatch.firstDivergence.stepIndex, 0);
    assert.equal(initialMismatch.firstDivergence.action, null);
    assert.deepEqual(initialMismatch.uncoveredActions, ["a", "b"]);

    const adapterError = await verifyConformanceTrace(
      {
        traceId: "adapter-error",
        declaredActions: ["a", "b"],
        initialExpectedState: { ready: true },
        steps: [{ action: "a", expectedState: { ready: true } }],
      },
      {
        name: "ThrowingAdapter",
        reset() {},
        applyAction() {
          throw new Error("simulated rpc failure");
        },
        observeState() {
          return { ready: true };
        },
      }
    );
    assert.equal(adapterError.ok, false);
    assert.equal(adapterError.status, "ADAPTER_ERROR");
    assert.equal(adapterError.firstDivergence.stepIndex, 1);
    assert.equal(adapterError.firstDivergence.action, "a");
    assert.equal(adapterError.firstDivergence.error, "simulated rpc failure");
    assert.deepEqual(adapterError.uncoveredActions, ["b"]);
  });

  test("package.json exports both types and import conditions with zero dependencies", () => {
    const pkg = JSON.parse(readFileSync(join(SDK_PACKAGE_DIR, "package.json"), "utf8"));
    assert.equal(pkg.name, "@al9/sdk");
    assert.equal(pkg.type, "module");
    assert.equal(pkg.exports["."].types, "./types/index.d.ts");
    assert.equal(pkg.exports["."].import, "./src/index.js");
    assert.deepEqual(pkg.dependencies, {});
    assert.deepEqual(pkg.devDependencies, {});

    const dts = readFileSync(join(SDK_PACKAGE_DIR, "types/index.d.ts"), "utf8");
    for (const symbol of [
      "export type ModelId",
      "export interface VerificationLimits",
      "export type Verdict",
      "export type TerminationReason",
      "export type ReplayStatus",
      "export type ShortestPathStatus",
      "export interface EvidenceBundleV1",
      "export interface CheckResult",
      "export interface ReplayResult",
      "export interface EvidenceSummary",
      "export interface ConformanceAdapter",
      "export interface ConformanceStepResult",
      "export declare function listCuratedModels",
      "export declare function checkModel",
      "export declare function replayBundle",
      "export declare function replayBundleJson",
      "export declare function summarizeBundle",
      "export declare function verifyConformanceTrace",
    ]) {
      assert.ok(dts.includes(symbol), `types/index.d.ts missing expected declaration: ${symbol}`);
    }
  });
});
