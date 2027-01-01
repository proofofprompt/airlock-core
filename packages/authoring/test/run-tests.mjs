#!/usr/bin/env node
/**
 * Automated Verification Test Suite for @al9/authoring (Browser-Hosted BIR VM Runtime).
 *
 * Tests real Blood v0.0.24 `browser-compiler.wasm` + `stdlib-verify-v0.0.24.vfs`
 * across all starter templates, bounded-edge driver, diagnostics, resource traps,
 * stack-cliff recovery, static model inspection, mobile capability gate,
 * AuthoringClient Tier-2 cache / cancellation / worker-recycling lifecycle,
 * and licensing redistribution artifacts.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  ARTIFACT_PINS,
  MODE_B_LIMITS,
  resolveModeBLimits,
  WASM_CORE_PROBE,
  WASM_SIMD128_PROBE,
  WASM_BULK_MEMORY_PROBE,
  WASM_BIGINT64_PROBE,
  probeBrowserFeatures,
  detectAuthoringCapabilities,
  inspectBloodSource,
  BloodAuthoringRuntime,
  sha256Hex,
  AuthoringClient,
  INSTALL_STATES,
} from "../src/index.js";
import { STARTER_TEMPLATES } from "../templates/index.js";
import { decodeVfsPack } from "../scripts/pack_vfs.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_DIR = path.resolve(__dirname, "..");
const DIST_DIR = path.join(PKG_DIR, "dist");
const TEMPLATES_DIR = path.join(PKG_DIR, "templates");

const WASM_PATH = path.join(DIST_DIR, "browser-compiler.wasm");
const VFS_PATH = path.join(DIST_DIR, "stdlib-verify-v0.0.24.vfs");
const MANIFEST_PATH = path.join(DIST_DIR, "authoring-manifest.json");
const NOTICES_PATH = path.join(PKG_DIR, "THIRD-PARTY-NOTICES.txt");
const LICENSING_PATH = path.join(PKG_DIR, "LICENSING.md");

let passed = 0;
let failed = 0;
const results = [];

async function test(name, fn) {
  const t0 = performance.now();
  try {
    const detail = await fn();
    const ms = Number((performance.now() - t0).toFixed(1));
    passed += 1;
    results.push({ name, status: "PASS", ms, detail: detail || null });
    console.log(`  [PASS] ${name} (${ms} ms)${detail ? ` — ${detail}` : ""}`);
  } catch (err) {
    const ms = Number((performance.now() - t0).toFixed(1));
    failed += 1;
    results.push({ name, status: "FAIL", ms, error: String(err && err.stack ? err.stack : err) });
    console.error(`  [FAIL] ${name} (${ms} ms)\n    ${err && err.message ? err.message : err}`);
  }
}

// Helper: in-memory CacheStorage stub for AuthoringClient lifecycle tests
function createMockCacheStorage() {
  const stores = new Map();
  return {
    stores,
    async open(name) {
      if (!stores.has(name)) stores.set(name, new Map());
      const map = stores.get(name);
      return {
        async match(url) {
          const entry = map.get(String(url));
          return entry ? entry.clone() : undefined;
        },
        async put(url, response) {
          map.set(String(url), response.clone());
        },
      };
    },
    async delete(name) {
      return stores.delete(name);
    },
  };
}

console.log("=== @al9/authoring (Browser-Hosted BIR VM) Automated Test Suite ===");

// Fail early with build instructions when the Mode B binaries are missing,
// instead of throwing an ENOENT stack trace at the readFileSync calls below.
const MISSING_MODE_B_ARTIFACTS = [WASM_PATH, VFS_PATH].filter((p) => !fs.existsSync(p));
if (MISSING_MODE_B_ARTIFACTS.length > 0) {
  console.error("Missing Mode B build artifacts:");
  for (const missingPath of MISSING_MODE_B_ARTIFACTS) {
    console.error(`  - ${path.relative(process.cwd(), missingPath) || missingPath}`);
  }
  console.error("Build them locally before running this suite:");
  console.error("  bash scripts/fetch-toolchains.sh --with-source");
  console.error("  sh packages/authoring/scripts/build.sh");
  console.error("See docs/REPRODUCIBILITY.md section 4.3 for the canonical toolchain cache and WASI_DIR settings.");
  process.exit(1);
}

const HASH_MISMATCH_HINT =
  "Rebuild the Mode B binaries with `sh packages/authoring/scripts/build.sh`. A mismatch usually means a stale local build, or wasm built with a non-canonical WASI_DIR; see docs/REPRODUCIBILITY.md section 4.3.";

const wasmBytes = new Uint8Array(fs.readFileSync(WASM_PATH));
const vfsBytes = new Uint8Array(fs.readFileSync(VFS_PATH));

// ---------------------------------------------------------------------------
// 1. Licensing, Manifest, Binary Imports, C Stubs & VFS Integrity
// ---------------------------------------------------------------------------
console.log("\n[1] Licensing, Manifest & Artifact Integrity");

await test("THIRD-PARTY-NOTICES.txt & LICENSING.md present with required notices", async () => {
  assert.equal(fs.existsSync(NOTICES_PATH), true, "THIRD-PARTY-NOTICES.txt must exist");
  assert.equal(fs.existsSync(LICENSING_PATH), true, "LICENSING.md must exist");
  const notices = fs.readFileSync(NOTICES_PATH, "utf8");
  assert.match(notices, /MIT License/);
  assert.match(notices, /Copyright \(c\) 2026 Anomaly/);
  assert.match(notices, /41b020de0f8213cccfbd1d538d937ca0eb4b9c1a/);
  assert.match(notices, /UNICODE LICENSE V3/);
  assert.match(notices, /wasi-sdk/i);
  assert.match(notices, /Apache License/);
  assert.match(notices, /LLVM Exceptions/i);
  return `${notices.length} bytes`;
});

await test("authoring-manifest.json pins --opt 3 SHA-256 & documents AOT NO-GO", async () => {
  const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, "utf8"));
  assert.equal(manifest.schema, "al9.authoring-manifest.v1");
  assert.equal(manifest.compiler.optimization, "--opt 3");
  assert.equal(manifest.compiler.hostImportsCount, 0);
  assert.equal(manifest.compiler.cStubsCount, 0);
  assert.equal(manifest.compiler.closeStubRequired, false);
  assert.equal(manifest.aotWasmEmission.status, "NO-GO");
  assert.equal(manifest.aotWasmEmission.required, false);
  assert.equal(manifest.artifacts.compilerWasm.sha256, ARTIFACT_PINS.compilerWasm.sha256);
  assert.equal(manifest.artifacts.vfsPack.sha256, ARTIFACT_PINS.vfsPack.sha256);
  assert.equal(manifest.artifacts.vfsPack.totalFiles, 404);
  assert.equal(manifest.artifacts.vfsPack.stdFiles, 387);
  assert.equal(manifest.artifacts.vfsPack.verifyFiles, 17);
  return `pinned ${manifest.artifacts.compilerWasm.sha256.slice(0, 12)}...`;
});

await test("browser-compiler.wasm has 0 host imports, 0 C stubs, exact pinned SHA-256", async () => {
  const actualSha = await sha256Hex(wasmBytes);
  assert.ok(
    ARTIFACT_PINS.compilerWasm.acceptedSha256s.includes(actualSha),
    `Unexpected compiler WASM SHA-256: ${actualSha} (expected one of ${ARTIFACT_PINS.compilerWasm.acceptedSha256s.join(", ")}). ${HASH_MISMATCH_HINT}`
  );
  const mod = await WebAssembly.compile(wasmBytes);
  const imports = WebAssembly.Module.imports(mod);
  assert.equal(imports.length, 0, `Expected 0 host imports, got ${imports.length}`);
  const exportsList = WebAssembly.Module.exports(mod).map((e) => e.name);
  assert.ok(exportsList.includes("blood_browser_compile_eval_vfs_budget"));
  assert.ok(exportsList.includes("blood_browser_version"));
  return `0 imports, ${wasmBytes.byteLength} B, sha=${actualSha.slice(0, 12)}...`;
});

await test("stdlib-verify-v0.0.24.vfs has exact SHA-256 and 404 unmodified files (387 std + 17 verify)", async () => {
  const actualSha = await sha256Hex(vfsBytes);
  assert.equal(
    actualSha,
    ARTIFACT_PINS.vfsPack.sha256,
    `Unexpected stdlib VFS SHA-256: ${actualSha} (expected ${ARTIFACT_PINS.vfsPack.sha256}). ${HASH_MISMATCH_HINT}`
  );
  const entries = decodeVfsPack(vfsBytes);
  const stdCount = entries.filter((e) => e.pkg_kind === 0).length;
  const verifyCount = entries.filter((e) => e.pkg_kind === 1).length;
  assert.equal(entries.length, 404);
  assert.equal(stdCount, 387);
  assert.equal(verifyCount, 17);
  return `404 files (${stdCount} std + ${verifyCount} pkg/verify)`;
});

// Initialize real compiler runtime once for template & diagnostic suites
const runtime = new BloodAuthoringRuntime();

await test("BloodAuthoringRuntime rejects tampered WASM/VFS SHA-256", async () => {
  const tampered = new Uint8Array(wasmBytes);
  tampered[tampered.length - 1] ^= 0xff;
  await assert.rejects(
    () =>
      runtime.init({
        wasmBytes: tampered,
        expectedWasmSha256: ARTIFACT_PINS.compilerWasm.acceptedSha256s,
        vfsBytes,
        expectedVfsSha256: ARTIFACT_PINS.vfsPack.sha256,
      }),
    /SHA-256 mismatch/
  );
  return "tamper rejected";
});

await test("BloodAuthoringRuntime initializes cleanly with 0 C stubs", async () => {
  const meta = await runtime.init({
    wasmBytes,
    expectedWasmSha256: ARTIFACT_PINS.compilerWasm.acceptedSha256s,
    vfsBytes,
    expectedVfsSha256: ARTIFACT_PINS.vfsPack.sha256,
  });
  assert.equal(meta.abi, "an-r02-compiler-v1");
  assert.equal(meta.bloodVersion, "0.0.24");
  assert.equal(meta.verifyVersion, "0.1.0");
  assert.equal(meta.closeStubRequired, false);
  assert.equal(meta.hostImportsCount, 0);
  assert.equal(meta.pkgVerifyMounted, true);
  return `init=${meta.initMs}ms, blood=${meta.bloodVersion}`;
});

// ---------------------------------------------------------------------------
// 2. Starter Templates & Bounded-Edge Template Verification
// ---------------------------------------------------------------------------
console.log("\n[2] Starter Templates & Bounded-Edge Verification (Real Blood v0.0.24 + pkg/verify)");

let airlockBuggyBaselineDigest = null;

for (const tpl of STARTER_TEMPLATES) {
  await test(`Template ${tpl.id} (${tpl.expectedVerdict})`, async () => {
    const src = fs.readFileSync(path.join(TEMPLATES_DIR, tpl.file), "utf8");
    const info = inspectBloodSource(src);
    assert.equal(info.provenance, "SOURCE-PARSED");
    assert.equal(info.usesPkgVerify, true);
    assert.equal(info.entry, tpl.entry);

    const res = await runtime.compileAndVerify({ source: src });
    assert.equal(
      res.verdict,
      tpl.expectedVerdict,
      `${tpl.id} expected ${tpl.expectedVerdict}, got ${res.verdict} (${JSON.stringify(res.diagnostics)})`
    );
    assert.equal(res.provenance.vfsFilesMounted, 404);
    assert.ok(res.counts.discovered > 0, "discoveredStates must be > 0");
    assert.ok(res.counts.examinedEdges > 0, "examinedEdges must be > 0");

    if (tpl.expectedVerdict === "PASS") {
      assert.equal(res.witness, null, "PASS must never fabricate a witness");
    }
    if (tpl.expectedVerdict === "FAIL") {
      assert.ok(res.witness && res.witness.steps.length > 0, "FAIL must include witness steps");
      assert.ok(
        res.witness.steps.every((s) => Array.isArray(s.changedFields)),
        "each witness step must include changedFields"
      );
    }

    if (tpl.id === "airlock-buggy") {
      assert.deepEqual(
        res.witness.steps.map((s) => s.action),
        ["open_inner", "open_outer"]
      );
      airlockBuggyBaselineDigest = await sha256Hex(
        new TextEncoder().encode(JSON.stringify(res.rawModelOutput))
      );
    }
    if (tpl.id === "escrow-buggy") {
      assert.deepEqual(
        res.witness.steps.map((s) => s.action),
        ["release_one", "refund_remaining"]
      );
    }
    if (tpl.id === "timelock-buggy") {
      assert.deepEqual(
        res.witness.steps.map((s) => s.action),
        ["withdraw_by_A"]
      );
    }

    return `${res.verdict} (${res.counts.discovered}s/${res.counts.examinedEdges}e, ${res.counts.vmSteps} steps)`;
  });
}

await test("Bounded-edge template produces FAIL with shortest witness when bug enabled", async () => {
  const base = fs.readFileSync(path.join(TEMPLATES_DIR, "bounded-edge-template.blood"), "utf8");
  const buggy = base.replace("enforce_pause: true", "enforce_pause: false");
  const res = await runtime.compileAndVerify({ source: buggy });
  assert.equal(res.verdict, "FAIL");
  assert.equal(res.witness.violatedInvariant, "no_withdraw_when_paused");
  assert.deepEqual(
    res.witness.steps.map((s) => s.action),
    ["pause", "withdraw_small"]
  );
  return `FAIL witness=[${res.witness.steps.map((s) => s.action).join(", ")}]`;
});

await test("Bounded-edge template halts with INCONCLUSIVE/MAX_EDGES at exact edge cap", async () => {
  const base = fs.readFileSync(path.join(TEMPLATES_DIR, "bounded-edge-template.blood"), "utf8");
  const capped = base.replace(
    "explore_bounded(m, 2000u64, 10000u64, 256u64)",
    "explore_bounded(m, 2000u64, 5u64, 256u64)"
  );
  const res = await runtime.compileAndVerify({ source: capped });
  assert.equal(res.verdict, "INCONCLUSIVE");
  assert.equal(res.terminationReason, "MAX_EDGES");
  assert.equal(res.counts.examinedEdges, 5);
  assert.equal(res.witness, null);
  return `INCONCLUSIVE/MAX_EDGES (${res.counts.discovered}s/${res.counts.examinedEdges}e)`;
});

await test("Bounded-edge template halts with INCONCLUSIVE/MAX_STATES at exact state cap", async () => {
  const base = fs.readFileSync(path.join(TEMPLATES_DIR, "bounded-edge-template.blood"), "utf8");
  const capped = base.replace(
    "explore_bounded(m, 2000u64, 10000u64, 256u64)",
    "explore_bounded(m, 4u64, 10000u64, 256u64)"
  );
  const res = await runtime.compileAndVerify({ source: capped });
  assert.equal(res.verdict, "INCONCLUSIVE");
  assert.equal(res.terminationReason, "MAX_STATES");
  assert.equal(res.counts.discovered, 4);
  assert.equal(res.witness, null);
  return `INCONCLUSIVE/MAX_STATES (${res.counts.discovered}s/${res.counts.examinedEdges}e)`;
});

// ---------------------------------------------------------------------------
// 3. Real Compiler Diagnostics (Strictly COMPILE_ERROR, never FAIL or PASS)
// ---------------------------------------------------------------------------
console.log("\n[3] Real Compiler Diagnostics (COMPILE_ERROR vs FAIL Separation)");

await test("Diagnostic: syntax_error reports line, col, span, and COMPILE_ERROR", async () => {
  const src = `namespace diag_syntax;\n\npub fn run() -> u64 {\n    let x: u64 = (42u64 + ;\n    x\n}\n`;
  const res = await runtime.compileAndVerify({ source: src, limits: { forceVfs: true } });
  assert.equal(res.verdict, "COMPILE_ERROR");
  assert.notEqual(res.verdict, "FAIL");
  assert.equal(res.diagnostics.stage, "syntax_or_import");
  assert.equal(res.diagnostics.code, "syntax_error");
  assert.equal(res.diagnostics.line, 4);
  assert.equal(res.diagnostics.col, 27);
  assert.ok(res.diagnostics.span && res.diagnostics.span.lo > 0);
  return `COMPILE_ERROR/${res.diagnostics.code} @ L${res.diagnostics.line}:C${res.diagnostics.col}`;
});

await test("Diagnostic: type_mismatch reports stage=check and COMPILE_ERROR", async () => {
  const src = `namespace diag_type;\n\npub fn run() -> str {\n    let x: u64 = 123u64\n    x\n}\n`;
  const res = await runtime.compileAndVerify({ source: src, limits: { forceVfs: true } });
  assert.equal(res.verdict, "COMPILE_ERROR");
  assert.equal(res.diagnostics.stage, "check");
  assert.equal(res.diagnostics.code, "type_mismatch");
  assert.match(res.diagnostics.message, /str/);
  return `COMPILE_ERROR/${res.diagnostics.code}`;
});

await test("Diagnostic: unbound_name reports COMPILE_ERROR", async () => {
  const src = `namespace diag_unbound;\n\npub fn run() -> u64 {\n    let _ = verify.NoSuchApiSymbol {}\n    0u64\n}\n`;
  const res = await runtime.compileAndVerify({ source: src, limits: { forceVfs: true } });
  assert.equal(res.verdict, "COMPILE_ERROR");
  assert.equal(res.diagnostics.code, "unbound_name");
  return `COMPILE_ERROR/${res.diagnostics.code}`;
});

// ---------------------------------------------------------------------------
// 4. Resource Caps, VM Traps, and Depth 72->80 Stack-Cliff Recovery
// ---------------------------------------------------------------------------
console.log("\n[4] Operational Limits, VM Budget Traps & Stack-Cliff Recovery");

await test("Pre-flight 256 KiB source cap rejects oversized source before WASM alloc", async () => {
  const line = "// 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n";
  const huge = `namespace huge;\n${line.repeat(4500)}pub fn run() -> u64 { 1u64 }\n`;
  assert.ok(Buffer.byteLength(huge, "utf8") > MODE_B_LIMITS.maxSourceBytes);
  const res = await runtime.compileAndVerify({ source: huge });
  assert.equal(res.verdict, "ERROR");
  assert.equal(res.terminationReason, "SOURCE_SIZE_LIMIT_EXCEEDED");
  assert.equal(res.timing.compileAndRunMs, 0);
  return `rejected ${res.sourceBytes} B pre-flight`;
});

await test("max_steps budget trap halts infinite loop with INCONCLUSIVE/STEP_BUDGET_EXHAUSTED", async () => {
  const infSrc = `namespace inf;\npub fn run() -> u64 {\n    let x: u64 = 1u64\n    while x > 0u64 { x = (x + 1u64) | 1u64 }\n    x\n}\n`;
  const res = await runtime.compileAndVerify({
    source: infSrc,
    limits: { forceVfs: false, maxSteps: 200000 },
  });
  assert.equal(res.verdict, "INCONCLUSIVE");
  assert.equal(res.terminationReason, "STEP_BUDGET_EXHAUSTED");
  assert.ok(res.counts.vmSteps >= 200000);
  return `trapped at ${res.counts.vmSteps} steps in ${res.timing.compileAndRunMs} ms`;
});

await test("max_bytes 16 MiB logical cap halts memory storm with INCONCLUSIVE/VM_MEMORY_LIMIT_EXHAUSTED", async () => {
  const memRuntime = new BloodAuthoringRuntime();
  await memRuntime.init({
    wasmBytes,
    expectedWasmSha256: ARTIFACT_PINS.compilerWasm.acceptedSha256s,
    vfsBytes,
    expectedVfsSha256: ARTIFACT_PINS.vfsPack.sha256,
  });
  const memBomb = `namespace mem_bomb;\npub fn run() -> u64 {\n    let acc: u64 = 0u64\n    let i: u64 = 0u64\n    while i < 10000u64 {\n        let a: [u64; 8192] = [i; 8192]\n        acc = acc + a[0]\n        i = i + 1u64\n    }\n    acc\n}\n`;
  const res = await memRuntime.compileAndVerify({
    source: memBomb,
    limits: { forceVfs: false, maxBytes: MODE_B_LIMITS.maxBytes },
  });
  assert.equal(res.verdict, "INCONCLUSIVE");
  assert.equal(res.terminationReason, "VM_MEMORY_LIMIT_EXHAUSTED");
  assert.equal(res.workerMustRecycle, true);
  assert.ok(
    res.memory.afterBytes < 128 * 1024 * 1024,
    `Expected physical memory < 128 MiB at 16 MiB logical cap, got ${res.memory.afterBytes}`
  );
  memRuntime.dispose();
  return `capped at ${(res.memory.afterBytes / 1048576).toFixed(2)} MiB physical`;
});

await test("Stack-cliff depth 72 passes, depth 80 traps cleanly, respawned instance matches bit-identically", async () => {
  const cliffRuntime = new BloodAuthoringRuntime();
  await cliffRuntime.init({
    wasmBytes,
    expectedWasmSha256: ARTIFACT_PINS.compilerWasm.acceptedSha256s,
    vfsBytes,
    expectedVfsSha256: ARTIFACT_PINS.vfsPack.sha256,
  });

  const makeNested = (d) =>
    `namespace nest;\npub fn run() -> u64 {\n    ${"(".repeat(d)}1u64${" + 0u64)".repeat(d)}\n}\n`;

  const r72 = await cliffRuntime.compileAndVerify({
    source: makeNested(72),
    limits: { forceVfs: false },
  });
  assert.equal(r72.verdict, "PASS");
  assert.equal(r72.rawReturnValue, "1");

  const r80 = await cliffRuntime.compileAndVerify({
    source: makeNested(80),
    limits: { forceVfs: false },
  });
  assert.equal(r80.verdict, "ERROR");
  assert.equal(r80.terminationReason, "STACK_OVERFLOW_OR_OOB_TRAP");
  assert.equal(r80.workerMustRecycle, true);
  assert.equal(cliffRuntime.poisoned, true);

  // Dispose & respawn cleanly
  cliffRuntime.dispose();
  await cliffRuntime.init({
    wasmBytes,
    expectedWasmSha256: ARTIFACT_PINS.compilerWasm.acceptedSha256s,
    vfsBytes,
    expectedVfsSha256: ARTIFACT_PINS.vfsPack.sha256,
  });

  const airlockBuggySrc = fs.readFileSync(path.join(TEMPLATES_DIR, "airlock-buggy.blood"), "utf8");
  const recovered = await cliffRuntime.compileAndVerify({ source: airlockBuggySrc });
  assert.equal(recovered.verdict, "FAIL");
  const recoveredDigest = await sha256Hex(
    new TextEncoder().encode(JSON.stringify(recovered.rawModelOutput))
  );
  assert.equal(recoveredDigest, airlockBuggyBaselineDigest, "post-recovery digest must match bit-identically");
  cliffRuntime.dispose();
  return `depth 72 PASS -> depth 80 TRAP -> respawn digest ${recoveredDigest.slice(0, 12)}... MATCH`;
});

// ---------------------------------------------------------------------------
// 5. Static Model Inspector, Capabilities Gate & AuthoringClient Lifecycle
// ---------------------------------------------------------------------------
console.log("\n[5] Model Inspector, Capabilities Gate & AuthoringClient Lifecycle");

await test("model-inspector parses arbitrary unseen Blood source with SOURCE-PARSED badge", async () => {
  const customSrc = `
/// Unseen synthetic protocol for inspector test
namespace synthetic_gate;

const MAX_TOKENS: u8 = 3u8;

@derive(Eq, Hash, Copy, Show)
pub struct GateState {
    pub open: bool,
    pub count: u8,
}

pub enum GateAction {
    Enter,
    Leave,
}

impl verify.Model<GateState, GateAction> for GateModel {
    fn check(_m: GateModel, s: GateState, mut broken: Vec<verify.FailureId>) {
        if s.count > 3u8 {
            broken.push(verify.FailureId.invariant("cap", verify.FailureKind.Custom("max_three_tokens")))
        }
    }
}

pub fn run() -> str { "{}" }
`;
  const info = inspectBloodSource(customSrc);
  assert.equal(info.provenance, "SOURCE-PARSED");
  assert.equal(info.provenanceBadge, "SOURCE-PARSED");
  assert.equal(info.namespace, "synthetic_gate");
  assert.equal(info.entry, "synthetic_gate.run");
  assert.equal(info.hasCanonicalRunStr, true);
  assert.equal(info.usesPkgVerify, true);
  assert.ok(info.invariants.some((inv) => inv.id === "max_three_tokens"));
  assert.deepEqual(info.actions, ["Enter", "Leave"]);
  assert.ok(info.finiteDomains.some((d) => d.includes("GateState")));
  assert.ok(info.declaredAssumptions.some((a) => a.includes("Unseen synthetic protocol")));
  return `ns=${info.namespace}, entry=${info.entry}, invs=${info.invariants.length}`;
});

await test("capabilities.js real WASM binary probes validate without overrides (incl. WASM_BULK_MEMORY_PROBE)", async () => {
  assert.equal(WebAssembly.validate(WASM_CORE_PROBE), true, "WASM_CORE_PROBE must validate");
  assert.equal(WebAssembly.validate(WASM_SIMD128_PROBE), true, "WASM_SIMD128_PROBE must validate");
  assert.equal(
    WebAssembly.validate(WASM_BULK_MEMORY_PROBE),
    true,
    "WASM_BULK_MEMORY_PROBE must validate"
  );
  assert.equal(
    WebAssembly.validate(WASM_BIGINT64_PROBE),
    true,
    "WASM_BIGINT64_PROBE must validate"
  );

  // Verify live probing with ZERO feature overrides
  const liveFeatures = probeBrowserFeatures();
  assert.equal(liveFeatures.wasmCore, true);
  assert.equal(liveFeatures.wasmSimd128, true);
  assert.equal(liveFeatures.wasmBulkMemory, true);
  assert.equal(liveFeatures.wasmBigInt64, true);
  assert.equal(liveFeatures.webCrypto, true);

  // Verify detectAuthoringCapabilities() without WASM feature overrides (only webWorkers stubbed for Node)
  const liveCaps = detectAuthoringCapabilities({
    features: { webWorkers: true },
    device: { viewportWidth: 1440, viewportHeight: 900, deviceMemoryGiB: 8 },
  });
  assert.equal(liveCaps.features.wasmBulkMemory, true);
  assert.equal(liveCaps.supported, true);
  assert.equal(liveCaps.reasonCode, "OK");

  return "core=true, simd128=true, bulkMemory=true, bigint64=true (live WebAssembly.validate)";
});

await test("capabilities.js gates mobile/low-memory/missing-feature devices while preserving Mode A", async () => {
  const fullFeatures = {
    wasmCore: true,
    wasmSimd128: true,
    wasmBulkMemory: true,
    wasmBigInt64: true,
    webWorkers: true,
    serviceWorker: true,
    cacheApi: true,
    webCrypto: true,
  };

  const desktop = detectAuthoringCapabilities({
    features: fullFeatures,
    device: { viewportWidth: 1440, viewportHeight: 900, deviceMemoryGiB: 8, userAgent: "Mozilla/5.0 (Macintosh)" },
  });
  assert.equal(desktop.supported, true);
  assert.equal(desktop.tier2Eligible, true);
  assert.equal(desktop.modeAAvailable, true);
  assert.equal(desktop.reasonCode, "OK");

  const mobileViewport = detectAuthoringCapabilities({
    features: fullFeatures,
    device: { viewportWidth: 360, viewportHeight: 800, maxTouchPoints: 5, coarsePointer: true, userAgent: "Mozilla/5.0 (iPhone)" },
  });
  assert.equal(mobileViewport.supported, false);
  assert.equal(mobileViewport.reasonCode, "MOBILE_VIEWPORT");
  assert.equal(mobileViewport.modeAAvailable, true);
  assert.match(mobileViewport.explanation, /Mode A/);

  const lowMem = detectAuthoringCapabilities({
    features: fullFeatures,
    device: { viewportWidth: 1280, viewportHeight: 800, deviceMemoryGiB: 2, userAgent: "Mozilla/5.0 (Linux)" },
  });
  assert.equal(lowMem.supported, false);
  assert.equal(lowMem.reasonCode, "LOW_DEVICE_MEMORY");
  assert.equal(lowMem.modeAAvailable, true);

  const noSimd = detectAuthoringCapabilities({
    features: { ...fullFeatures, wasmSimd128: false },
    device: { viewportWidth: 1280, viewportHeight: 800, deviceMemoryGiB: 8 },
  });
  assert.equal(noSimd.supported, false);
  assert.equal(noSimd.reasonCode, "MISSING_REQUIRED_FEATURES");
  assert.equal(noSimd.modeAAvailable, true);

  return "desktop=OK, mobile=MOBILE_VIEWPORT, lowMem=LOW_DEVICE_MEMORY, noSimd=gated";
});

await test("limits.js clamps overrides safely within hard Mode B ceilings", async () => {
  assert.equal(
    Number.isInteger(MODE_B_LIMITS.hardMaxDepth) &&
      MODE_B_LIMITS.hardMaxDepth >= MODE_B_LIMITS.maxDepth,
    true,
    "MODE_B_LIMITS.hardMaxDepth must be an integer >= MODE_B_LIMITS.maxDepth"
  );
  assert.equal(MODE_B_LIMITS.hardMaxDepth, 1024);
  const clamped = resolveModeBLimits({
    maxStates: 999999,
    maxDepth: 999999,
    maxBytes: 999999999,
    maxSourceBytes: 9999999,
  });
  assert.equal(clamped.maxStates, MODE_B_LIMITS.hardMaxStates);
  assert.equal(clamped.maxDepth, MODE_B_LIMITS.hardMaxDepth);
  assert.equal(clamped.maxBytes, MODE_B_LIMITS.hardMaxBytes);
  assert.equal(clamped.maxSourceBytes, MODE_B_LIMITS.maxSourceBytes);
  return `clamped states=${clamped.maxStates}, depth=${clamped.maxDepth}, bytes=${clamped.maxBytes}`;
});

await test("AuthoringClient Tier-2 installer state machine, mobile gate & tamper rejection", async () => {
  const fullFeatures = {
    wasmCore: true,
    wasmSimd128: true,
    wasmBulkMemory: true,
    wasmBigInt64: true,
    webWorkers: true,
    serviceWorker: true,
    cacheApi: true,
    webCrypto: true,
  };

  // Mobile client must never fetch a single byte
  let mobileFetchCount = 0;
  const mobileClient = new AuthoringClient({
    capabilityOptions: {
      features: fullFeatures,
      device: { viewportWidth: 390, viewportHeight: 844, userAgent: "iPhone" },
    },
    fetchImpl: async () => {
      mobileFetchCount += 1;
      throw new Error("should not fetch on mobile");
    },
    cachesImpl: createMockCacheStorage(),
  });
  assert.equal(mobileClient.getInstallState().state, INSTALL_STATES.UNSUPPORTED_DEVICE);
  const mobileInstall = await mobileClient.install();
  assert.equal(mobileInstall.state, INSTALL_STATES.UNSUPPORTED_DEVICE);
  assert.equal(mobileFetchCount, 0);

  // Desktop client installs, verifies SHA-256, caches atomically, transitions through states
  const mockWasm = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
  const mockVfs = new Uint8Array([9, 10, 11, 12]);
  const mockWasmSha = await sha256Hex(mockWasm);
  const mockVfsSha = await sha256Hex(mockVfs);
  const cacheStorage = createMockCacheStorage();
  const seenStates = [];

  const client = new AuthoringClient({
    wasmUrl: "/assets/browser-compiler.wasm",
    vfsUrl: "/assets/stdlib-verify.vfs",
    expectedWasmSha256: mockWasmSha,
    expectedVfsSha256: mockVfsSha,
    capabilityOptions: {
      features: fullFeatures,
      device: { viewportWidth: 1440, viewportHeight: 900, deviceMemoryGiB: 8 },
    },
    fetchImpl: async (url) => {
      if (url.includes(".wasm")) return new Response(mockWasm, { status: 200 });
      return new Response(mockVfs, { status: 200 });
    },
    cachesImpl: cacheStorage,
    onStateChange: (s) => seenStates.push(s.state),
  });

  assert.equal(client.getInstallState().state, INSTALL_STATES.NOT_INSTALLED);
  const res = await client.install();
  assert.equal(res.state, INSTALL_STATES.OFFLINE_READY);
  assert.deepEqual(seenStates, [
    INSTALL_STATES.DOWNLOADING,
    INSTALL_STATES.VERIFYING,
    INSTALL_STATES.OFFLINE_READY,
  ]);
  assert.equal(await client.checkInstalled(), true);

  // Tampered download transitions to ERROR and writes nothing to cache
  const badCache = createMockCacheStorage();
  const badClient = new AuthoringClient({
    wasmUrl: "/assets/browser-compiler.wasm",
    vfsUrl: "/assets/stdlib-verify.vfs",
    expectedWasmSha256: mockWasmSha,
    expectedVfsSha256: mockVfsSha,
    capabilityOptions: {
      features: fullFeatures,
      device: { viewportWidth: 1440, viewportHeight: 900, deviceMemoryGiB: 8 },
    },
    fetchImpl: async () => new Response(new Uint8Array([0, 0, 0]), { status: 200 }),
    cachesImpl: badCache,
  });
  const badRes = await badClient.install();
  assert.equal(badRes.state, INSTALL_STATES.ERROR);
  assert.equal(badCache.stores.size, 0, "tampered download must not write to cache");

  return "NOT_INSTALLED->DOWNLOADING->VERIFYING->OFFLINE_READY + mobile 0-byte gate + tamper clean";
});

await test("AuthoringClient CANCEL, monotonic runId late-message discard, timeout & memory/fault recycling", async () => {
  const fullFeatures = {
    wasmCore: true,
    wasmSimd128: true,
    wasmBulkMemory: true,
    wasmBigInt64: true,
    webWorkers: true,
    serviceWorker: true,
    cacheApi: true,
    webCrypto: true,
  };

  let createdWorkers = [];
  let behavior = "hang";

  const makeMockWorker = () => {
    const w = {
      terminated: false,
      onmessage: null,
      onerror: null,
      lastMsg: null,
      terminate() {
        this.terminated = true;
      },
      postMessage(msg) {
        this.lastMsg = msg;
        if (behavior === "hang") {
          // Intentionally never responds until cancelled or timed out
          return;
        }
        if (behavior === "hang_after_init") {
          setTimeout(() => {
            if (this.onmessage) {
              this.onmessage({
                data: {
                  type: "PROGRESS",
                  runId: msg.runId,
                  phase: "COMPILER_READY",
                  discovered: 0,
                  examinedEdges: 0,
                  depth: 0,
                },
              });
            }
          }, 5);
          return;
        }
        if (behavior === "high_mem") {
          setTimeout(() => {
            if (this.onmessage) {
              this.onmessage({
                data: {
                  type: "RESULT",
                  runId: msg.runId,
                  mode: "RUN",
                  result: {
                    verdict: "PASS",
                    terminationReason: "EXHAUSTIVE",
                    counts: { discovered: 3, examinedEdges: 4, maxDepth: 1, vmSteps: 100 },
                    witness: null,
                    memory: { beforeBytes: 1000, afterBytes: MODE_B_LIMITS.recycleVfsAboveBytes + 1024 },
                    workerMustRecycle: false,
                  },
                },
              });
            }
          }, 5);
        } else if (behavior === "fault") {
          setTimeout(() => {
            if (this.onmessage) {
              this.onmessage({
                data: {
                  type: "RESULT",
                  runId: msg.runId,
                  mode: "RUN",
                  result: {
                    verdict: "ERROR",
                    terminationReason: "STACK_OVERFLOW_OR_OOB_TRAP",
                    counts: { discovered: 0, examinedEdges: 0, maxDepth: 0, vmSteps: 0 },
                    witness: null,
                    workerMustRecycle: true,
                  },
                },
              });
            }
          }, 5);
        }
      },
    };
    createdWorkers.push(w);
    return w;
  };

  const client = new AuthoringClient({
    workerFactory: makeMockWorker,
    capabilityOptions: {
      features: fullFeatures,
      device: { viewportWidth: 1440, viewportHeight: 900, deviceMemoryGiB: 8 },
    },
  });

  // 1. Active CANCEL terminates worker immediately & discards late stale PASS message
  behavior = "hang";
  const run1Promise = client.run("namespace a; pub fn run() -> str { \"{}\" }", {
    wallTimeDeadlineMs: 5000,
  });
  const w1 = createdWorkers[0];
  const savedOnMessage = w1.onmessage;
  const cancelled = client.cancel();
  assert.equal(cancelled, true);
  assert.equal(w1.terminated, true);
  const r1 = await run1Promise;
  assert.equal(r1.verdict, "CANCELLED");
  assert.equal(r1.terminationReason, "USER_CANCELLED");

  // Simulate late message from old runId on old worker — must be strictly discarded
  if (savedOnMessage) {
    savedOnMessage({
      data: { type: "RESULT", runId: r1.runId, result: { verdict: "PASS" } },
    });
  }
  assert.ok(client.stats.discardedLateMessages >= 1);

  // 2. Wall-time deadline timeout after COMPILER_READY terminates worker -> INCONCLUSIVE/WALL_TIME_TIMEOUT
  behavior = "hang_after_init";
  const r2 = await client.run("namespace b; pub fn run() -> str { \"{}\" }", {
    coldInitTimeoutMs: 500,
    wallTimeDeadlineMs: 60,
  });
  assert.equal(r2.verdict, "INCONCLUSIVE");
  assert.equal(r2.terminationReason, "WALL_TIME_TIMEOUT");
  assert.equal(createdWorkers[1].terminated, true);

  // 3. Memory high-watermark (> 400 MiB VFS) recycles worker automatically
  behavior = "high_mem";
  const r3 = await client.run("namespace c; pub fn run() -> str { \"{}\" }", {
    limits: { forceVfs: true },
  });
  assert.equal(r3.verdict, "PASS");
  assert.equal(r3.workerRecycled, true);
  assert.equal(createdWorkers[2].terminated, true);
  assert.equal(client.stats.recyclesForMemory, 1);

  // 4. Fault (ERROR) recycles worker automatically
  behavior = "fault";
  const r4 = await client.run("namespace d; pub fn run() -> str { \"{}\" }");
  assert.equal(r4.verdict, "ERROR");
  assert.equal(r4.workerRecycled, true);
  assert.equal(createdWorkers[3].terminated, true);

  client.dispose();
  return `spawned=${client.stats.workersSpawned}, terminated=${client.stats.workersTerminated}, lateDiscarded=${client.stats.discardedLateMessages}`;
});

await test("AuthoringClient separates coldInitTimeoutMs from per-run wallTimeDeadlineMs", async () => {
  assert.equal(MODE_B_LIMITS.coldInitTimeoutMs, 60000);
  assert.equal(MODE_B_LIMITS.vfsDeadlineMs, 25000);
  assert.equal(MODE_B_LIMITS.standaloneDeadlineMs, 5000);

  const fullFeatures = {
    wasmCore: true,
    wasmSimd128: true,
    wasmBulkMemory: true,
    wasmBigInt64: true,
    webWorkers: true,
    serviceWorker: true,
    cacheApi: true,
    webCrypto: true,
  };

  let mode = "slow_init_fast_exec";
  const spawned = [];

  const workerFactory = () => {
    const w = {
      terminated: false,
      onmessage: null,
      onerror: null,
      timers: [],
      terminate() {
        this.terminated = true;
        for (const t of this.timers) clearTimeout(t);
        this.timers = [];
      },
      postMessage(msg) {
        if (mode === "slow_init_fast_exec") {
          // Cold init takes 120ms (> wallTimeDeadlineMs=80ms, < coldInitTimeoutMs=400ms),
          // then execution takes 25ms (< wallTimeDeadlineMs=80ms) -> MUST SUCCEED!
          this.timers.push(
            setTimeout(() => {
              if (this.onmessage) {
                this.onmessage({
                  data: { type: "PROGRESS", runId: msg.runId, phase: "INITIALIZING_COMPILER" },
                });
              }
            }, 5)
          );
          this.timers.push(
            setTimeout(() => {
              if (this.onmessage) {
                this.onmessage({
                  data: { type: "PROGRESS", runId: msg.runId, phase: "COMPILER_READY", compiler: { bloodVersion: "0.0.24" } },
                });
                this.onmessage({
                  data: { type: "PROGRESS", runId: msg.runId, phase: "COMPILING_WITH_PKG_VERIFY" },
                });
              }
            }, 120)
          );
          this.timers.push(
            setTimeout(() => {
              if (this.onmessage) {
                this.onmessage({
                  data: {
                    type: "RESULT",
                    runId: msg.runId,
                    mode: "RUN",
                    result: {
                      verdict: "PASS",
                      terminationReason: "EXHAUSTIVE",
                      counts: { discovered: 3, examinedEdges: 4, maxDepth: 1, vmSteps: 100 },
                      witness: null,
                      memory: { beforeBytes: 1000, afterBytes: 2000 },
                      workerMustRecycle: false,
                    },
                  },
                });
              }
            }, 145)
          );
        } else if (mode === "warm_exec_hang") {
          // Warm worker hangs during execution -> must fire WALL_TIME_TIMEOUT immediately at wallTimeDeadlineMs
          this.timers.push(
            setTimeout(() => {
              if (this.onmessage) {
                this.onmessage({
                  data: { type: "PROGRESS", runId: msg.runId, phase: "COMPILING_WITH_PKG_VERIFY" },
                });
              }
            }, 5)
          );
        } else if (mode === "cold_init_hang") {
          // Cold worker hangs during init -> must fire COLD_INIT_TIMEOUT at coldInitTimeoutMs
          this.timers.push(
            setTimeout(() => {
              if (this.onmessage) {
                this.onmessage({
                  data: { type: "PROGRESS", runId: msg.runId, phase: "INITIALIZING_COMPILER" },
                });
              }
            }, 5)
          );
        } else if (mode === "cold_init_then_exec_hang") {
          // Cold init finishes at 40ms, then execution hangs -> must fire WALL_TIME_TIMEOUT ~60ms later
          this.timers.push(
            setTimeout(() => {
              if (this.onmessage) {
                this.onmessage({
                  data: { type: "PROGRESS", runId: msg.runId, phase: "COMPILING_WITH_PKG_VERIFY" },
                });
              }
            }, 40)
          );
        }
      },
    };
    spawned.push(w);
    return w;
  };

  const client = new AuthoringClient({
    workerFactory,
    capabilityOptions: {
      features: fullFeatures,
      device: { viewportWidth: 1440, viewportHeight: 900, deviceMemoryGiB: 8 },
    },
  });

  // 1. Slow cold init (120ms > wallTimeDeadlineMs 80ms) + fast exec (25ms) -> PASS without false timeout!
  mode = "slow_init_fast_exec";
  const rPass = await client.run("namespace s; pub fn run() -> str { \"{}\" }", {
    coldInitTimeoutMs: 400,
    wallTimeDeadlineMs: 80,
  });
  assert.equal(rPass.verdict, "PASS");
  assert.equal(rPass.workerRecycled, false);
  assert.equal(spawned.length, 1);

  // 2. Warm subsequent run hangs -> fires WALL_TIME_TIMEOUT immediately at 60ms (reusing worker 0, then terminating it)
  mode = "warm_exec_hang";
  const tWarm0 = performance.now();
  const rWarmTimeout = await client.run("namespace w; pub fn run() -> str { \"{}\" }", {
    coldInitTimeoutMs: 500,
    wallTimeDeadlineMs: 60,
  });
  const warmElapsed = performance.now() - tWarm0;
  assert.equal(rWarmTimeout.verdict, "INCONCLUSIVE");
  assert.equal(rWarmTimeout.terminationReason, "WALL_TIME_TIMEOUT");
  assert.equal(spawned.length, 1, "warm run must reuse initialized worker");
  assert.equal(spawned[0].terminated, true);
  assert.ok(warmElapsed < 300, `warm timeout should fire near 60ms, took ${warmElapsed.toFixed(1)}ms`);

  // 3. Cold init hangs -> fires deterministic COLD_INIT_TIMEOUT at 70ms (never infinite, never PASS)
  mode = "cold_init_hang";
  const rColdTimeout = await client.run("namespace c; pub fn run() -> str { \"{}\" }", {
    coldInitTimeoutMs: 70,
    wallTimeDeadlineMs: 500,
  });
  assert.equal(rColdTimeout.verdict, "INCONCLUSIVE");
  assert.equal(rColdTimeout.terminationReason, "COLD_INIT_TIMEOUT");
  assert.equal(spawned[1].terminated, true);

  // 4. Cold init completes (40ms) then execution hangs -> transitions timer and fires WALL_TIME_TIMEOUT (60ms)
  mode = "cold_init_then_exec_hang";
  const rExecTimeout = await client.run("namespace e; pub fn run() -> str { \"{}\" }", {
    coldInitTimeoutMs: 500,
    wallTimeDeadlineMs: 60,
  });
  assert.equal(rExecTimeout.verdict, "INCONCLUSIVE");
  assert.equal(rExecTimeout.terminationReason, "WALL_TIME_TIMEOUT");
  assert.equal(spawned[2].terminated, true);

  // 5. Active cancel during COLD_INIT immediately terminates worker -> CANCELLED
  mode = "cold_init_hang";
  const pCancelCold = client.run("namespace x; pub fn run() -> str { \"{}\" }", {
    coldInitTimeoutMs: 5000,
    wallTimeDeadlineMs: 5000,
  });
  assert.equal(client.cancel(), true);
  const rCancelCold = await pCancelCold;
  assert.equal(rCancelCold.verdict, "CANCELLED");
  assert.equal(rCancelCold.terminationReason, "USER_CANCELLED");
  assert.equal(spawned[3].terminated, true);

  client.dispose();
  return "slowColdInit=PASS, warmExecTimeout=WALL_TIME_TIMEOUT, coldInitHang=COLD_INIT_TIMEOUT, coldCancel=CANCELLED";
});

runtime.dispose();

console.log(`\n=== Summary: ${passed} passed, ${failed} failed ===`);
if (failed > 0) {
  process.exit(1);
}
