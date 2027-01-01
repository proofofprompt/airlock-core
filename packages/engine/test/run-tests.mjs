#!/usr/bin/env node
/**
 * Airlock Nine Mode A Verification Engine — Comprehensive Regression Suite
 *
 * Verifies:
 * 1. Manifest integrity, 0 host imports, unified al9-engine-v1 exports, --max-memory=64MiB, zero hardcoded /Users/ paths
 * 2. Clean-store byte-exact rebuild determinism
 * 3. 100% parity across all 8 Blood WASM modules (bounded-edge driver + pkg/verify 0.1.0) vs Python & JS oracles
 * 4. Bounded max_states / max_edges / max_depth safety (always INCONCLUSIVE, never PASS)
 * 5. Step / check / mask replay ABI across all 8 models, negative guards, M2 tick persistence, out-of-domain rejection
 * 6. Worker Protocol v1 + EngineClient lifecycle (RUN/PROGRESS/RESULT/REPLAY/CANCEL/timeout/late-message/crash/recycle/tamper)
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  ABI_VERSION,
  DEFAULT_MAX_EDGES,
  DEFAULT_MAX_STATES,
  EngineClient,
  HARD_WASM_MEMORY_BYTES,
  MAX_CACHED_INSTANCES,
  MODEL_KEYS,
  REQUIRED_WASM_EXPORTS,
  UNLIMITED,
  VERDICTS,
  canonicalizeJson,
  checkModelState,
  createWorkerMessageHandler,
  getModelActionsMask,
  instantiateModel,
  replayActionsInWasm,
  runModelVerification,
  stepModel,
} from "../src/index.js";
import { ORACLE_SPECS, exploreOracleBfs } from "../reference/oracle.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ENGINE_ROOT = resolve(__dirname, "..");
const REPO_ROOT = resolve(ENGINE_ROOT, "../..");

let passed = 0;
let failed = 0;
const failures = [];

async function test(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed += 1;
    failures.push({ name, err });
    console.error(`  FAIL  ${name}`);
    console.error(`        ${err && err.stack ? err.stack : err}`);
  }
}

function sha256Buf(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function sha256Text(text) {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function inspectWasmMaxMemoryBytes(bytes) {
  let pos = 8;
  const readLeb = () => {
    let val = 0;
    let shift = 0;
    while (pos < bytes.length) {
      const b = bytes[pos++];
      val |= (b & 0x7f) << shift;
      if ((b & 0x80) === 0) break;
      shift += 7;
    }
    return val >>> 0;
  };
  while (pos < bytes.length) {
    const secId = bytes[pos++];
    const secLen = readLeb();
    const secEnd = pos + secLen;
    if (secId === 5) {
      readLeb(); // count
      const flags = readLeb();
      readLeb(); // initial
      const hasMax = (flags & 0x01) !== 0;
      return hasMax ? readLeb() * 65536 : null;
    }
    pos = secEnd;
  }
  return null;
}

// Async Worker mock wired directly to our real `src/worker.js` message handler
function createAsyncLocalWorker({ behavior = "real" } = {}) {
  let terminated = false;
  const workerObj = {
    onmessage: null,
    onerror: null,
    terminated: false,
    postMessage(msg) {
      if (terminated) return;
      if (behavior === "stall") {
        // Deliberately never reply (tests main-thread CANCEL & WALL_TIME_TIMEOUT)
        return;
      }
      if (behavior === "crash") {
        setTimeout(() => {
          if (terminated) return;
          if (typeof workerObj.onerror === "function") {
            workerObj.onerror({ message: "Simulated unhandled WASM worker crash" });
          }
        }, 5);
        return;
      }
      if (behavior === "late-stale-pass") {
        // Immediately send progress, then delay a fake PASS for this runId
        setTimeout(() => {
          if (terminated) return;
          if (typeof workerObj.onmessage === "function") {
            workerObj.onmessage({
              data: { runId: msg.runId, type: "PROGRESS", phase: "loading" },
            });
          }
        }, 2);
        setTimeout(() => {
          // Even if NOT terminated, emit a stale PASS for old runId
          if (typeof workerObj.onmessage === "function") {
            workerObj.onmessage({
              data: {
                runId: msg.runId,
                type: "RESULT",
                result: {
                  verdict: "PASS",
                  terminationReason: "STALE_LATE_PASS",
                  spaceExhausted: true,
                },
              },
            });
          }
        }, 40);
        return;
      }
      // Real `src/worker.js` handler executed asynchronously (single persistent handler per worker)
      if (!workerObj._realHandler) {
        workerObj._realHandler = createWorkerMessageHandler((outMsg) => {
          if (terminated) return;
          setImmediate(() => {
            if (terminated) return;
            if (typeof workerObj.onmessage === "function") {
              workerObj.onmessage({ data: outMsg });
            }
          });
        });
      }
      const handle = workerObj._realHandler;
      setImmediate(() => {
        if (terminated) return;
        handle(msg);
      });
    },
    terminate() {
      terminated = true;
      workerObj.terminated = true;
    },
  };
  return workerObj;
}

console.log("=== Airlock Nine Mode A Verification Engine Regression Suite ===");

const manifest = JSON.parse(
  readFileSync(resolve(ENGINE_ROOT, "dist/models-manifest.json"), "utf8")
);
const pins = JSON.parse(readFileSync(resolve(ENGINE_ROOT, "pins.json"), "utf8"));
const wasmBytesByKey = new Map();
const handlesByKey = new Map();

// Run independent Python oracle once
const pyOracleRaw = execFileSync(
  "python3",
  [resolve(ENGINE_ROOT, "reference/oracle.py")],
  { encoding: "utf8" }
);
const pyOracle = JSON.parse(pyOracleRaw);

console.log("\n[1] Manifest, Pins, Zero-Import, 64 MiB Cap & Path Hygiene");

await test("Zero hardcoded /Users/ paths anywhere inside packages/engine/", () => {
  const hits = [];
  const walk = (dir) => {
    for (const entry of readdirSync(dir)) {
      const full = join(dir, entry);
      const st = statSync(full);
      if (st.isDirectory()) {
        walk(full);
      } else if (!entry.endsWith(".wasm")) {
        const text = readFileSync(full, "utf8");
        if (text.includes("/Users/")) {
          hits.push(full);
        }
      }
    }
  };
  walk(ENGINE_ROOT);
  // Ignore this test file itself mentioning the literal string "/Users/"
  const nonSelfHits = hits.filter((p) => !p.endsWith("run-tests.mjs"));
  assert.deepEqual(nonSelfHits, [], `Found hardcoded /Users/ paths: ${nonSelfHits.join(", ")}`);
});

await test("models-manifest.json RFC 8785 canonical digest & all 16 model entries valid", () => {
  assert.equal(manifest.schema, "al9.models-manifest.v1");
  assert.equal(manifest.abiVersion, ABI_VERSION);
  assert.equal(manifest.models.length, 16);
  const { manifestDigest, ...body } = manifest;
  assert.equal(sha256Text(canonicalizeJson(body)), manifestDigest);

  const keys = manifest.models.map((m) => m.modelKey);
  assert.deepEqual(keys.slice(0, MODEL_KEYS.length), [...MODEL_KEYS]);

  for (const m of manifest.models) {
    const { descriptorDigest, ...core } = m;
    assert.equal(
      sha256Text(canonicalizeJson(core)),
      descriptorDigest,
      `${m.modelKey} descriptorDigest mismatch`
    );
    const bytes = readFileSync(resolve(ENGINE_ROOT, m.wasmPath));
    wasmBytesByKey.set(m.modelKey, bytes);
    assert.equal(sha256Buf(bytes), m.wasmSha256, `${m.modelKey} wasmSha256 mismatch`);
    assert.equal(m.hostImports, 0, `${m.modelKey} must declare 0 host imports`);
    assert.equal(
      inspectWasmMaxMemoryBytes(bytes),
      HARD_WASM_MEMORY_BYTES,
      `${m.modelKey} must enforce --max-memory=67108864`
    );
    for (const req of REQUIRED_WASM_EXPORTS) {
      assert.ok(m.exports.includes(req), `${m.modelKey} missing export ${req}`);
    }
  }
});

await test("All 8 WASM modules instantiate with 0 imports and full structured metadata", async () => {
  for (const key of MODEL_KEYS) {
    const bytes = wasmBytesByKey.get(key);
    const expectedSha = manifest.models.find((m) => m.modelKey === key).wasmSha256;
    const handle = await instantiateModel(bytes, { expectedSha256: expectedSha });
    handlesByKey.set(key, handle);

    assert.equal(handle.importsCount, 0);
    const md = handle.metadata;
    assert.equal(md.abiVersion, ABI_VERSION);
    assert.equal(md.modelKey, key);
    assert.equal(md.initialStateId, 0);
    assert.ok(typeof md.description === "string" && md.description.length > 20);
    assert.ok(md.initialState && typeof md.initialState === "object");
    assert.ok(Array.isArray(md.finiteDomains) && md.finiteDomains.length >= 2);
    assert.ok(Array.isArray(md.allowedTransitions) && md.allowedTransitions.length >= 2);
    assert.ok(Array.isArray(md.assumptions) && md.assumptions.length >= 2);
    assert.ok(Array.isArray(md.invariants) && md.invariants.length >= 1);
    assert.ok(md.expectedOutcome && (md.expectedOutcome.verdict === "PASS" || md.expectedOutcome.verdict === "FAIL"));
    assert.ok(Array.isArray(md.knownLimitations) && md.knownLimitations.length >= 1);
    assert.ok(
      typeof md.disclaimer === "string" &&
        md.disclaimer.toLowerCase().includes("not audit deployed solana bytecode"),
      `${key} disclaimer must explicitly state it does NOT audit deployed Solana bytecode`
    );
  }
});

const RUN_SOURCE_REBUILD =
  process.argv.includes("--with-source-rebuild") ||
  process.env.AIRLOCK_TEST_SOURCE_REBUILD === "1";

console.log("\n[2] Clean-Store Byte-Exact Rebuild Determinism");

if (!RUN_SOURCE_REBUILD) {
  console.log(
    "  [SKIP] Clean-store Blood source rebuild requires pinned Blood v0.0.24 + wasi-sdk-35.0 (Path C)."
  );
  console.log(
    "         Run 'npm run test:engine:rebuild' (or pass --with-source-rebuild) to verify byte-exact rebuild from source."
  );
} else {
await test("Clean-store Blood rebuild produces byte-exact SHA-256 for m0-guarded and m3-teaching", () => {
  let bloodBin = process.env.BLOOD_BIN || "";
  let wasiDir = process.env.WASI_SDK_DIR || "";
  let toolchainCache =
    process.env.AIRLOCK_TOOLCHAIN_CACHE || join(tmpdir(), "airlock-core-toolchains");

  if (!bloodBin || !wasiDir) {
    const fetchScript = resolve(REPO_ROOT, "scripts/fetch-toolchains.sh");
    const envLines = execFileSync("bash", [fetchScript, "--print-env"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    for (const line of envLines.split(/\r?\n/)) {
      const m = /^export ([A-Z0-9_]+)=(.+)$/.exec(line.trim());
      if (!m) continue;
      const key = m[1];
      const val = m[2].replace(/^['"]|['"]$/g, "").replace(/\\(.)/g, "$1");
      if (key === "BLOOD_BIN" && !bloodBin) bloodBin = val;
      if (key === "WASI_SDK_DIR" && !wasiDir) wasiDir = val;
      if (key === "AIRLOCK_TOOLCHAIN_CACHE") toolchainCache = val;
    }
  }

  const seedPkgs = process.env.BLOOD_SEED_PKG_CACHE || join(toolchainCache, "pkgs");
  mkdirSync(seedPkgs, { recursive: true });

  const detDir = mkdtempSync(join(tmpdir(), "al9-engine-det-"));
  try {
    const verifyHash = pins.verifyPackage.lockHash.replace(/^blake3:/, "");
    const hasReceipt = readdirSync(seedPkgs).some((f) => f.startsWith(".ws-"));
    if (!existsSync(join(seedPkgs, verifyHash)) || !hasReceipt) {
      execFileSync(bloodBin, ["pkg", "fetch"], {
        cwd: resolve(ENGINE_ROOT, "blood"),
        env: {
          ...process.env,
          BLOOD_TOOLCHAIN: "local",
          BLOOD_OBJ_CACHE: "0",
          BLOOD_DB: join(detDir, "seed-db"),
          BLOOD_PKG_CACHE: seedPkgs,
          XDG_CACHE_HOME: join(detDir, "xdg"),
          TMPDIR: detDir,
        },
        stdio: "pipe",
      });
    }
    execFileSync("cp", ["-R", `${seedPkgs}/.`, join(detDir, "pkgs")], { stdio: "pipe" });
    const env = {
      ...process.env,
      BLOOD_TOOLCHAIN: "local",
      BLOOD_OFFLINE: "1",
      BLOOD_OBJ_CACHE: "0",
      BLOOD_DB: join(detDir, "db"),
      BLOOD_PKG_CACHE: join(detDir, "pkgs"),
      XDG_CACHE_HOME: join(detDir, "xdg"),
      TMPDIR: detDir,
      WASI_SDK_DIR: wasiDir,
      MAX_WASM_MEMORY: String(pins.wasmLink.maxMemoryBytes),
      BLOOD_CC: join(wasiDir, "bin/clang"),
      BLOOD_WASM_LD: resolve(ENGINE_ROOT, "scripts/wasm-ld-capped.sh"),
    };
    for (const [entry, key] of [
      ["m0_guarded.root", "m0-guarded"],
      ["m3_teaching.root", "m3-teaching"],
    ]) {
      const outWasm = join(detDir, `${key}.wasm`);
      execFileSync(
        bloodBin,
        [
          "build",
          entry,
          "--frozen",
          "--opt",
          "z",
          "--emit",
          "cdylib",
          "--target",
          "wasm32-unknown-unknown",
          "-o",
          outWasm,
        ],
        { cwd: resolve(ENGINE_ROOT, "blood"), env, stdio: "pipe" }
      );
      const rebuiltSha = sha256Buf(readFileSync(outWasm));
      const expectedSha = manifest.models.find((m) => m.modelKey === key).wasmSha256;
      assert.equal(rebuiltSha, expectedSha, `${key} rebuild was not byte-exact!`);
    }
  } finally {
    rmSync(detDir, { recursive: true, force: true });
  }
});
}

console.log("\n[3] 100% Parity vs Independent Python & JS Oracles (Bounded-Edge Driver & pkg/verify 0.1.0)");

for (const key of MODEL_KEYS) {
  await test(`${key}: Blood bounded-edge driver == Blood pkg/verify == Python oracle == JS oracle`, async () => {
    const handle = handlesByKey.get(key);
    const rBounded = await runModelVerification(handle, {
      maxStates: DEFAULT_MAX_STATES,
      maxEdges: DEFAULT_MAX_EDGES,
      maxDepth: UNLIMITED,
    });
    const rPkg = await runModelVerification(handle, {
      maxStates: DEFAULT_MAX_STATES,
      maxEdges: UNLIMITED,
      maxDepth: UNLIMITED,
    });
    const pyPop = pyOracle.models[key].checkOnPop;
    const jsPop = exploreOracleBfs(ORACLE_SPECS[key], { mode: "check_on_pop" });

    assert.equal(rBounded.engine, "blood-pkg-verify-bounded");
    assert.equal(rPkg.engine, "blood-pkg-verify");

    for (const res of [rBounded, rPkg]) {
      assert.equal(res.verdict, pyPop.verdict);
      assert.equal(res.verdict, jsPop.verdict);
      assert.equal(res.terminationReason, pyPop.terminationReason);
      assert.equal(res.discoveredStates, pyPop.discoveredStates);
      assert.equal(res.discoveredStates, jsPop.discoveredStates);
      assert.equal(res.examinedEdges, pyPop.examinedEdges);
      assert.equal(res.examinedEdges, jsPop.examinedEdges);
      assert.equal(res.maxStateDepth, pyPop.maxStateDepth);
      assert.equal(res.maxStateDepth, jsPop.maxStateDepth);
      assert.equal(res.rawVerifyDepth, pyPop.rawVerifyDepth);
      assert.equal(res.rawVerifyDepth, jsPop.rawVerifyDepth);
      assert.equal(res.spaceExhausted, pyPop.spaceExhausted);
      assert.equal(res.violatedInvariantId, pyPop.violatedInvariantId);
      assert.deepEqual(res.witnessActions, pyPop.witnessActions);
      assert.deepEqual(res.witnessActions, jsPop.witnessActions);
    }

    // Specific model ground-truth checks
    if (key === "m0-guarded") {
      assert.equal(rBounded.verdict, "PASS");
      assert.equal(rBounded.discoveredStates, 3);
      assert.equal(rBounded.examinedEdges, 4);
      assert.equal(rBounded.maxStateDepth, 1);
      assert.equal(rBounded.rawVerifyDepth, 2); // revisit-edge nuance disclosed!
      assert.equal(rBounded.witness, null);
      assert.deepEqual(rBounded.positiveReachability, {
        innerOpenOnly: true,
        outerOpenOnly: true,
      });
    } else if (key === "m0-teaching") {
      assert.equal(rBounded.verdict, "FAIL");
      assert.equal(rBounded.violatedInvariantId, "M0_MUTUAL_EXCLUSION");
      assert.deepEqual(rBounded.witnessActions, ["open_inner", "open_outer"]);
      assert.deepEqual(
        rBounded.witness.steps.map((s) => s.state.code),
        ["00", "10", "11"]
      );
    } else if (key === "m1-guarded") {
      assert.equal(rBounded.verdict, "PASS");
      assert.equal(rBounded.discoveredStates, 4);
      assert.equal(rBounded.examinedEdges, 3);
      assert.equal(rBounded.maxStateDepth, 2);
      assert.deepEqual(rBounded.positiveReachability, {
        fullRelease: true,
        fullRefund: true,
      });
    } else if (key === "m1-teaching") {
      assert.equal(rBounded.verdict, "FAIL");
      assert.equal(rBounded.violatedInvariantId, "M1_MUTUAL_EXCLUSION");
      assert.equal(rBounded.witnessStepCount, 2);
      assert.deepEqual(rBounded.witnessActions, ["release_one", "refund_remaining"]);
    } else if (key === "m2-guarded") {
      assert.equal(rBounded.verdict, "PASS");
      assert.equal(rBounded.discoveredStates, 50);
      assert.equal(rBounded.examinedEdges, 94);
      assert.equal(rBounded.maxStateDepth, 8);
      assert.deepEqual(rBounded.positiveReachability, {
        exactUnlockA: true,
        extendedUnlock3: true,
        rotatedAuthorityB: true,
      });
    } else if (key === "m2-teaching") {
      assert.equal(rBounded.verdict, "FAIL");
      assert.equal(rBounded.violatedInvariantId, "M2_UNLOCK_TIME");
      assert.equal(rBounded.witnessStepCount, 1);
      assert.deepEqual(rBounded.witnessActions, ["withdraw_by_A"]);
    } else if (key === "m3-guarded") {
      assert.equal(rBounded.verdict, "PASS");
      assert.equal(rBounded.discoveredStates, 80);
      assert.equal(rBounded.examinedEdges, 120);
      assert.equal(rBounded.maxStateDepth, 5);
      assert.deepEqual(rBounded.positiveReachability, {
        execEpoch0: true,
        execEpoch1FreshWithD: true,
        cancelled: true,
      });
    } else if (key === "m3-teaching") {
      assert.equal(rBounded.verdict, "FAIL");
      assert.equal(rBounded.violatedInvariantId, "M3_QUALIFYING_QUORUM");
      assert.equal(rBounded.witnessStepCount, 4);
      assert.deepEqual(rBounded.witnessActions, [
        "approve_A",
        "approve_B",
        "rotate_replace_A",
        "execute",
      ]);
    }
  });
}

console.log("\n[4] Bounded-Limit Non-False-Pass Safety (max_states, max_edges, max_depth)");

for (const key of MODEL_KEYS) {
  await test(`${key}: max_states=2, max_edges=1, max_depth=0 all return INCONCLUSIVE (never PASS)`, async () => {
    const handle = handlesByKey.get(key);

    const rStates = await runModelVerification(handle, {
      maxStates: 2,
      maxEdges: DEFAULT_MAX_EDGES,
      maxDepth: UNLIMITED,
    });
    assert.equal(rStates.verdict, VERDICTS.INCONCLUSIVE);
    assert.equal(rStates.terminationReason, "MAX_STATES");
    assert.equal(rStates.spaceExhausted, false);
    assert.equal(rStates.discoveredStates, 2);

    const rEdges = await runModelVerification(handle, {
      maxStates: DEFAULT_MAX_STATES,
      maxEdges: 1,
      maxDepth: UNLIMITED,
    });
    assert.equal(rEdges.verdict, VERDICTS.INCONCLUSIVE);
    assert.equal(rEdges.terminationReason, "MAX_EDGES");
    assert.equal(rEdges.spaceExhausted, false);
    assert.equal(rEdges.examinedEdges, 1);

    const rDepth = await runModelVerification(handle, {
      maxStates: DEFAULT_MAX_STATES,
      maxEdges: DEFAULT_MAX_EDGES,
      maxDepth: 0,
    });
    assert.equal(rDepth.verdict, VERDICTS.INCONCLUSIVE);
    assert.equal(rDepth.terminationReason, "MAX_DEPTH");
    assert.equal(rDepth.spaceExhausted, false);

    // Output buffer too small must return clean error code without WASM trap
    await assert.rejects(
      () => runModelVerification(handle, { outCap: 16 }),
      (err) => err && err.code === "OUTPUT_BUFFER_TOO_SMALL"
    );
  });
}

console.log("\n[5] Step / Check / Mask Replay ABI, Negative Guards & Out-of-Domain Rejection");

for (const key of MODEL_KEYS) {
  await test(`${key}: replay ABI validates initial state, witness (if FAIL), and rejects out-of-domain`, async () => {
    const handle = handlesByKey.get(key);
    const md = handle.metadata;
    const domSize = md.stateIdDomainSize;

    // Initial state check
    const c0 = checkModelState(handle, 0);
    assert.equal(c0.validDomain, true);
    assert.equal(c0.holds, true);

    // Out-of-domain checks
    for (const badId of [domSize, domSize + 1, 0x7fffffff]) {
      assert.equal(checkModelState(handle, badId).validDomain, false);
      assert.equal(stepModel(handle, badId, 0).enabled, false);
      assert.equal(getModelActionsMask(handle, badId, md.actionOrder).mask, 0);
    }
    // Out-of-domain actionId
    assert.equal(stepModel(handle, 0, md.actionOrder.length).enabled, false);
    assert.equal(stepModel(handle, 0, 99).enabled, false);

    const ver = await runModelVerification(handle);
    if (ver.verdict === "FAIL") {
      const rep = replayActionsInWasm(handle, {
        initialStateId: ver.witness.initialStateId,
        actions: ver.witness.actions,
      });
      assert.equal(rep.valid, true);
      assert.equal(rep.violated, true);
      assert.equal(rep.violatedAtStep, ver.witness.stepCount);
      assert.deepEqual(
        rep.steps.map((s) => s.stateId),
        ver.witness.steps.map((s) => s.stateId)
      );
      assert.deepEqual(
        rep.steps.map((s) => s.invariantHolds),
        ver.witness.steps.map((s) => s.invariantHolds)
      );
    }
  });
}

await test("M2 teaching post-violation tick persistence: advancing slot to 4 never erases M2_UNLOCK_TIME", () => {
  const handle = handlesByKey.get("m2-teaching");
  const rep = replayActionsInWasm(handle, {
    initialStateId: 0,
    actions: ["withdraw_by_A", "tick", "tick", "tick", "tick"],
  });
  assert.equal(rep.valid, true);
  assert.equal(rep.violated, true);
  assert.equal(rep.violatedAtStep, 1);
  // Step 0 holds; steps 1..5 (after early withdrawal and 4 ticks up to slot 4) ALL remain violated!
  assert.deepEqual(
    rep.steps.map((s) => s.invariantHolds),
    [true, false, false, false, false, false]
  );
  // Settlement actions frozen; tick disabled at slot 4 -> actions mask is 0
  assert.equal(rep.steps[5].enabledActionsMask, 0);
});

await test("M1/M2/M3 guarded negative guards enforced via WASM step/mask ABI", () => {
  // M1 guarded: release_one disables refund_remaining; second release_one freezes terminal state
  const m1 = handlesByKey.get("m1-guarded");
  const m1s1 = stepModel(m1, 0, 0); // release_one
  assert.equal(m1s1.enabled, true);
  assert.equal(stepModel(m1, m1s1.nextStateId, 1).enabled, false); // refund_remaining denied
  const m1s2 = stepModel(m1, m1s1.nextStateId, 0); // release_one -> terminal
  assert.equal(m1s2.enabled, true);
  assert.equal(getModelActionsMask(m1, m1s2.nextStateId).mask, 0);

  // M2 guarded: 1-slot-early denied; extend_unlock denies slot 2; rotate denies former auth A
  const m2 = handlesByKey.get("m2-guarded");
  const m2s1 = stepModel(m2, 0, 0).nextStateId; // tick -> slot 1
  assert.equal(stepModel(m2, m2s1, 5).enabled, false); // withdraw_by_A at slot 1 denied
  const m2s2 = stepModel(m2, m2s1, 0).nextStateId; // tick -> slot 2
  const m2ext = stepModel(m2, m2s2, 3).nextStateId; // extend_unlock_by_A -> unlock=3
  assert.equal(stepModel(m2, m2ext, 5).enabled, false); // denied at slot 2 when unlock=3
  const m2rot = stepModel(m2, m2s2, 1).nextStateId; // rotate_authority_by_A -> auth=B
  assert.equal(stepModel(m2, m2rot, 5).enabled, false); // withdraw_by_A denied
  assert.equal(stepModel(m2, m2rot, 6).enabled, true);  // withdraw_by_B allowed

  // M3 guarded: duplicate vote denied; 1 vote cannot execute; rotation clears votes & denies A
  const m3 = handlesByKey.get("m3-guarded");
  const m3a = stepModel(m3, 0, 0).nextStateId; // approve_A
  assert.equal(stepModel(m3, m3a, 0).enabled, false); // dup approve_A denied
  assert.equal(stepModel(m3, m3a, 8).enabled, false); // execute with 1 vote denied
  const m3ab = stepModel(m3, m3a, 1).nextStateId; // approve_B
  const m3rot = stepModel(m3, m3ab, 4).nextStateId; // rotate_replace_A
  assert.equal(stepModel(m3, m3rot, 8).enabled, false); // stale votes cleared
  assert.equal(stepModel(m3, m3rot, 0).enabled, false); // replaced A denied
});

await test("M3 regression: distinguishes stored approvals (2), retained active historical member (1: B), and current-epoch qualifying approvals (0)", async () => {
  const teaching = await runModelVerification(handlesByKey.get("m3-teaching"));
  assert.equal(teaching.verdict, VERDICTS.FAIL);
  assert.equal(teaching.discoveredStates, 229);
  assert.equal(teaching.examinedEdges, 302);
  assert.equal(teaching.violatedInvariantId, "M3_QUALIFYING_QUORUM");
  assert.equal(teaching.witnessStepCount, 4);
  assert.deepEqual(teaching.witnessActions, [
    "approve_A",
    "approve_B",
    "rotate_replace_A",
    "execute",
  ]);

  // Step 3 (after rotate_replace_A) and Step 4 (after execute):
  // Active members = {B, C, D}, Epoch = 1, Stored = {A@0, B@0} (2),
  // Historical approvers retaining membership = {B} (1),
  // Current-epoch qualifying approvals = 0 (< 2 required).
  const step3 = teaching.witness.steps[3];
  assert.equal(step3.action, "rotate_replace_A");
  assert.equal(step3.state.epoch, 1);
  assert.deepEqual(step3.state.members, ["B", "C", "D"]);
  const votes3 = {
    A: step3.state.voteEpochA,
    B: step3.state.voteEpochB,
    C: step3.state.voteEpochC,
    D: step3.state.voteEpochD,
  };
  const active3 = new Set(step3.state.members);
  const stored3 = Object.entries(votes3).filter(([, ep]) => ep !== null).map(([s]) => s);
  const retainedActive3 = stored3.filter((s) => active3.has(s));
  const qualifying3 = stored3.filter((s) => active3.has(s) && votes3[s] === step3.state.epoch);
  assert.deepEqual(stored3, ["A", "B"]);
  assert.equal(stored3.length, 2);
  assert.deepEqual(retainedActive3, ["B"]);
  assert.equal(retainedActive3.length, 1);
  assert.deepEqual(qualifying3, []);
  assert.equal(qualifying3.length, 0);

  const step4 = teaching.witness.steps[4];
  assert.equal(step4.action, "execute");
  assert.equal(step4.state.status, "Executed");
  assert.equal(step4.state.execEpoch, 1);
  assert.deepEqual(step4.state.execMembers, ["B", "C", "D"]);
  assert.equal(step4.state.execVoteEpochA, 0);
  assert.equal(step4.state.execVoteEpochB, 0);
  assert.equal(step4.invariantHolds, false);

  // Guarded model must pass (80 states / 120 transitions) and require 2 fresh epoch-1 approvals after rotation
  const guarded = await runModelVerification(handlesByKey.get("m3-guarded"));
  assert.equal(guarded.verdict, VERDICTS.PASS);
  assert.equal(guarded.discoveredStates, 80);
  assert.equal(guarded.examinedEdges, 120);
  assert.equal(guarded.witness, null);

  const gHandle = handlesByKey.get("m3-guarded");
  const s1 = stepModel(gHandle, 0, 0).nextStateId; // approve_A (ep 0)
  const s2 = stepModel(gHandle, s1, 1).nextStateId; // approve_B (ep 0)
  const s3 = stepModel(gHandle, s2, 4).nextStateId; // rotate_replace_A -> ep 1, clears all votes
  assert.equal(stepModel(gHandle, s3, 8).enabled, false); // 0 qualifying -> execute blocked
  const s4 = stepModel(gHandle, s3, 1).nextStateId; // approve_B (ep 1) -> 1 qualifying
  assert.equal(stepModel(gHandle, s4, 8).enabled, false); // 1 qualifying < 2 -> execute still blocked
  const s5 = stepModel(gHandle, s4, 3).nextStateId; // approve_D (ep 1) -> 2 qualifying
  const s6 = stepModel(gHandle, s5, 8); // execute -> enabled and invariant holds
  assert.equal(s6.enabled, true);
  assert.equal(gHandle.inst.exports.model_check_state(s6.nextStateId), 1);
});

console.log("\n[6] Worker Protocol v1 & EngineClient Lifecycle (Offline, Cancel, Late-Msg, Timeout, Fault, Recycle)");

await test("EngineClient RUN / PROGRESS / RESULT / REPLAY / METADATA / STEP zero-network offline", async () => {
  const client = new EngineClient({
    manifest,
    workerFactory: () => createAsyncLocalWorker({ behavior: "real" }),
  });
  for (const key of MODEL_KEYS) {
    client.preloadModelBytes(key, wasmBytesByKey.get(key));
  }

  const phases = [];
  const res = await client.runVerification({
    modelKey: "m3-teaching",
    onProgress: (p) => phases.push(p.phase),
  });
  assert.deepEqual(phases, ["loading", "verifying", "finalizing"]);
  assert.equal(res.verdict, "FAIL");
  assert.equal(res.violatedInvariantId, "M3_QUALIFYING_QUORUM");
  assert.equal(res.witnessStepCount, 4);

  // Confirm deterministic resultDigest matches direct WASM invocation
  const direct = await runModelVerification(handlesByKey.get("m3-teaching"));
  assert.equal(res.resultDigest, direct.resultDigest);

  // REPLAY via worker
  const rep = await client.replayWitness({
    modelKey: "m3-teaching",
    initialStateId: 0,
    actions: res.witnessActions,
  });
  assert.equal(rep.valid, true);
  assert.equal(rep.violated, true);
  assert.equal(rep.violatedAtStep, 4);

  // METADATA via worker
  const mdRes = await client.getModelMetadata({ modelKey: "m0-guarded" });
  assert.equal(mdRes.metadata.modelKey, "m0-guarded");
  assert.equal(mdRes.importsCount, 0);

  // STEP via worker
  const stRes = await client.stepInteractive({
    modelKey: "m0-teaching",
    stateId: 0,
    actionId: 0,
  });
  assert.equal(stRes.step.enabled, true);
  assert.equal(stRes.stateId, 2); // "10"
  assert.equal(stRes.check.holds, true);

  client.dispose();
  assert.equal(client.getStats().activeWorkers, 0);
});

await test("EngineClient rejects tampered WASM digest as ERROR (never PASS) and recycles worker", async () => {
  const client = new EngineClient({
    manifest,
    workerFactory: () => createAsyncLocalWorker({ behavior: "real" }),
  });
  const tampered = Uint8Array.from(wasmBytesByKey.get("m0-guarded"));
  tampered[tampered.length - 1] ^= 0xff;
  const res = await client.runVerification({
    modelKey: "m0-guarded",
    wasmBytes: tampered,
  });
  assert.equal(res.verdict, VERDICTS.ERROR);
  assert.equal(res.terminationReason, "WASM_DIGEST_MISMATCH");
  assert.equal(res.spaceExhausted, false);
  assert.equal(res.volatile.workerRecycledAfterRun, true);
  assert.equal(client.getStats().recycled, 1);

  // Clean recovery on next valid run
  client.preloadModelBytes("m0-guarded", wasmBytesByKey.get("m0-guarded"));
  const okRes = await client.runVerification({ modelKey: "m0-guarded" });
  assert.equal(okRes.verdict, VERDICTS.PASS);
  assert.equal(okRes.discoveredStates, 3);
  client.dispose();
});

await test("EngineClient active CANCEL terminates worker, returns CANCELLED, and recovers identically", async () => {
  let spawnCount = 0;
  let lastStallWorker = null;
  const client = new EngineClient({
    manifest,
    workerFactory: () => {
      spawnCount += 1;
      if (spawnCount === 1) {
        lastStallWorker = createAsyncLocalWorker({ behavior: "stall" });
        return lastStallWorker;
      }
      return createAsyncLocalWorker({ behavior: "real" });
    },
  });
  client.preloadModelBytes("m0-guarded", wasmBytesByKey.get("m0-guarded"));

  const p = client.runVerification({ modelKey: "m0-guarded" });
  const didCancel = client.cancel("USER_CLICKED_CANCEL");
  assert.equal(didCancel, true);
  const cancelledRes = await p;
  assert.equal(cancelledRes.verdict, VERDICTS.CANCELLED);
  assert.equal(cancelledRes.terminationReason, "USER_CLICKED_CANCEL");
  assert.equal(cancelledRes.spaceExhausted, false);
  assert.equal(lastStallWorker.terminated, true);

  // Subsequent valid run reproduces identically
  const direct = await runModelVerification(handlesByKey.get("m0-guarded"));
  const recovered = await client.runVerification({ modelKey: "m0-guarded" });
  assert.equal(recovered.verdict, VERDICTS.PASS);
  assert.equal(recovered.resultDigest, direct.resultDigest);
  client.dispose();
});

await test("EngineClient monotonic runId strictly discards stale late PASS messages", async () => {
  let sharedWorker = null;
  const client = new EngineClient({
    manifest,
    workerFactory: () => {
      // First run uses late-stale-pass worker; after cancel, second run uses real worker
      if (!sharedWorker) {
        sharedWorker = createAsyncLocalWorker({ behavior: "late-stale-pass" });
        return sharedWorker;
      }
      return createAsyncLocalWorker({ behavior: "real" });
    },
  });
  client.preloadModelBytes("m1-teaching", wasmBytesByKey.get("m1-teaching"));

  const p1 = client.runVerification({ modelKey: "m1-teaching" });
  // Simulate a stale message arriving directly on current worker with wrong runId BEFORE cancelling
  const p1Worker = sharedWorker;
  p1Worker.onmessage({
    data: {
      runId: 999999,
      type: "RESULT",
      result: { verdict: "PASS", terminationReason: "FORGED_WRONG_RUNID", spaceExhausted: true },
    },
  });
  assert.equal(client.getStats().lateMessagesDiscarded, 1);

  client.cancel("CANCEL_BEFORE_LATE_PASS");
  const r1 = await p1;
  assert.equal(r1.verdict, VERDICTS.CANCELLED);

  // Wait past the 40ms delayed fake PASS timer and verify next real run gets real FAIL
  await new Promise((r) => setTimeout(r, 60));
  const r2 = await client.runVerification({ modelKey: "m1-teaching" });
  assert.equal(r2.verdict, VERDICTS.FAIL);
  assert.equal(r2.violatedInvariantId, "M1_MUTUAL_EXCLUSION");
  client.dispose();
});

await test("EngineClient wall-time deadline timeout returns INCONCLUSIVE (never PASS) and recovers", async () => {
  let spawnCount = 0;
  const client = new EngineClient({
    manifest,
    defaultWallTimeMs: 40,
    workerFactory: () => {
      spawnCount += 1;
      return createAsyncLocalWorker({ behavior: spawnCount === 1 ? "stall" : "real" });
    },
  });
  client.preloadModelBytes("m2-guarded", wasmBytesByKey.get("m2-guarded"));

  const timedOut = await client.runVerification({ modelKey: "m2-guarded" });
  assert.equal(timedOut.verdict, VERDICTS.INCONCLUSIVE);
  assert.equal(timedOut.terminationReason, "WALL_TIME_TIMEOUT");
  assert.equal(timedOut.spaceExhausted, false);

  const recovered = await client.runVerification({
    modelKey: "m2-guarded",
    timeoutMs: 5000,
  });
  assert.equal(recovered.verdict, VERDICTS.PASS);
  assert.equal(recovered.discoveredStates, 50);
  client.dispose();
});

await test("EngineClient worker crash recovery & >16 MiB memory-threshold recycling", async () => {
  let spawnCount = 0;
  const client = new EngineClient({
    manifest,
    recycleMemoryBytes: 512 * 1024, // lower threshold in test so ~1.2 MiB WASM triggers recycle cleanly
    workerFactory: () => {
      spawnCount += 1;
      return createAsyncLocalWorker({ behavior: spawnCount === 1 ? "crash" : "real" });
    },
  });
  client.preloadModelBytes("m0-guarded", wasmBytesByKey.get("m0-guarded"));

  const crashed = await client.runVerification({ modelKey: "m0-guarded" });
  assert.equal(crashed.verdict, VERDICTS.ERROR);
  assert.equal(crashed.terminationReason, "WORKER_CRASH");
  assert.equal(crashed.spaceExhausted, false);

  const ok = await client.runVerification({ modelKey: "m0-guarded" });
  assert.equal(ok.verdict, VERDICTS.PASS);
  assert.equal(ok.volatile.workerRecycledAfterRun, true);
  assert.equal(client.getStats().recycled, 2); // 1 from crash + 1 from memory threshold
  assert.equal(client.getStats().activeWorkers, 0);
  client.dispose();
});

await test("EngineClient.dispose() terminates worker and subsequent Mode A calls transparently respawn & pass", async () => {
  const spawnedWorkers = [];
  const client = new EngineClient({
    manifest,
    workerFactory: () => {
      const w = createAsyncLocalWorker({ behavior: "real" });
      spawnedWorkers.push(w);
      return w;
    },
  });
  for (const key of MODEL_KEYS) {
    client.preloadModelBytes(key, wasmBytesByKey.get(key));
  }

  const r1 = await client.runVerification({ modelKey: "m0-guarded" });
  assert.equal(r1.verdict, VERDICTS.PASS);
  assert.equal(spawnedWorkers.length, 1);
  assert.equal(spawnedWorkers[0].terminated, false);
  assert.equal(client.getStats().activeWorkers, 1);

  // Switch Mode A -> Mode B: dispose() releases worker & all Mode A Wasm linear memories
  client.dispose();
  assert.equal(spawnedWorkers[0].terminated, true);
  assert.equal(client.getStats().activeWorkers, 0);
  assert.equal(client.getStats().terminated, 1);

  // Switch Mode B -> Mode A: subsequent calls transparently respawn a fresh worker and succeed
  const r2 = await client.runVerification({ modelKey: "m0-guarded" });
  assert.equal(r2.verdict, VERDICTS.PASS);
  assert.equal(r2.resultDigest, r1.resultDigest);
  assert.equal(spawnedWorkers.length, 2);
  assert.equal(spawnedWorkers[1].terminated, false);
  assert.equal(client.getStats().activeWorkers, 1);

  // Also verify replayWitness and stepInteractive work after another dispose()
  client.dispose();
  assert.equal(spawnedWorkers[1].terminated, true);
  const rep = await client.replayWitness({
    modelKey: "m0-teaching",
    initialStateId: 0,
    actions: ["open_inner", "open_outer"],
  });
  assert.equal(rep.valid, true);
  assert.equal(rep.violated, true);
  assert.equal(rep.violatedAtStep, 2);
  assert.equal(spawnedWorkers.length, 3);

  client.dispose();
  const st = await client.stepInteractive({
    modelKey: "m1-guarded",
    stateId: 0,
    actionId: 0,
  });
  assert.equal(st.step.enabled, true);
  assert.equal(st.check.holds, true);
  assert.equal(spawnedWorkers.length, 4);

  client.dispose();
  assert.equal(client.getStats().activeWorkers, 0);
});

await test("worker.js caps live cached WebAssembly.Instance count at MAX_CACHED_INSTANCES=2 across all 8 models", async () => {
  assert.equal(MAX_CACHED_INSTANCES, 2);
  const client = new EngineClient({
    manifest,
    workerFactory: () => createAsyncLocalWorker({ behavior: "real" }),
  });
  for (const key of MODEL_KEYS) {
    client.preloadModelBytes(key, wasmBytesByKey.get(key));
  }

  // Run all 8 curated Mode A models sequentially on the SAME worker
  const firstDigests = new Map();
  for (let i = 0; i < MODEL_KEYS.length; i++) {
    const key = MODEL_KEYS[i];
    const res = await client.runVerification({ modelKey: key });
    assert.ok(res.verdict === VERDICTS.PASS || res.verdict === VERDICTS.FAIL);
    assert.equal(res.volatile.cacheHit, false);
    assert.ok(
      res.volatile.cachedInstancesCount <= MAX_CACHED_INSTANCES,
      `${key}: cachedInstancesCount=${res.volatile.cachedInstancesCount} exceeded MAX_CACHED_INSTANCES=${MAX_CACHED_INSTANCES}`
    );
    assert.equal(res.volatile.cachedInstancesCount, Math.min(i + 1, MAX_CACHED_INSTANCES));
    firstDigests.set(key, res.resultDigest);
  }
  // Confirm single worker stayed alive across all 8 runs
  assert.equal(client.getStats().spawned, 1);

  // Last 2 models (m3-guarded, m3-teaching) MUST be LRU cache hits
  const hit1 = await client.runVerification({ modelKey: "m3-guarded" });
  assert.equal(hit1.volatile.cacheHit, true);
  assert.equal(hit1.volatile.cachedInstancesCount, 2);
  assert.equal(hit1.resultDigest, firstDigests.get("m3-guarded"));

  const hit2 = await client.runVerification({ modelKey: "m3-teaching" });
  assert.equal(hit2.volatile.cacheHit, true);
  assert.equal(hit2.volatile.cachedInstancesCount, 2);
  assert.equal(hit2.resultDigest, firstDigests.get("m3-teaching"));

  // Evicted model (m0-guarded) must miss instance cache, re-instantiate cleanly from moduleCache,
  // reproduce bit-identical resultDigest, and keep cachedInstancesCount === 2
  const miss = await client.runVerification({ modelKey: "m0-guarded" });
  assert.equal(miss.volatile.cacheHit, false);
  assert.equal(miss.volatile.cachedInstancesCount, 2);
  assert.equal(miss.resultDigest, firstDigests.get("m0-guarded"));

  client.dispose();
});

console.log("\n=== Regression Summary ===");
console.log(`Passed: ${passed}`);
console.log(`Failed: ${failed}`);
if (failed > 0) {
  process.exit(1);
}
