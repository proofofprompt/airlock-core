/**
 * Core Blood v0.0.24 Browser Compiler & BIR Bytecode VM Runtime (`an-r02-compiler-v1`).
 *
 * Shared pure-ESM core used by:
 * - `authoring-worker.js` (dedicated browser Web Worker)
 * - Node.js automated test suite (`test/run-tests.mjs`)
 *
 * Enforces all Mode B safety invariants:
 * - Zero host imports (`WebAssembly.Module.imports(mod).length === 0`)
 * - SHA-256 verification of `browser-compiler.wasm` and `stdlib-verify-v0.0.24.vfs`
 * - Pre-flight 256 KiB UTF-8 source byte-length cap before WASM allocation
 * - Configurable BIR VM budgets (`max_steps`, `max_bytes`, `max_allocs`)
 * - Strict verdict separation: `PASS` | `FAIL` | `INCONCLUSIVE` | `COMPILE_ERROR` | `ERROR`
 * - Structured compiler diagnostics (`stage`, `code`, `item`, `line`, `col`, `span`, `message`)
 * - Clean trap handling (e.g. 1 MiB `--stack-first` depth 80 cliff) with `workerMustRecycle: true`
 */

import { ARTIFACT_PINS, resolveModeBLimits } from "./limits.js";
import { inspectBloodSource, computeChangedFields } from "./model-inspector.js";

const enc = new TextEncoder();
const dec = new TextDecoder();

export async function sha256Hex(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", arr);
  const out = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < out.length; i += 1) {
    hex += out[i].toString(16).padStart(2, "0");
  }
  return hex;
}

async function fetchOfflineFirst(url, cacheName = ARTIFACT_PINS.cacheName) {
  let resp = null;
  if (typeof globalThis.caches === "object" && globalThis.caches !== null) {
    try {
      if (cacheName) {
        const cache = await globalThis.caches.open(cacheName);
        resp = await cache.match(url, { ignoreSearch: true });
      }
      if (!resp) {
        resp = await globalThis.caches.match(url, { ignoreSearch: true });
      }
    } catch {
      resp = null;
    }
  }
  if (!resp) {
    resp = await globalThis.fetch(url, { cache: "no-store" });
  }
  if (!resp || !resp.ok) {
    const status = resp ? resp.status : "NO_RESPONSE";
    throw new Error(`Failed to load ${url} (HTTP ${status})`);
  }
  return new Uint8Array(await resp.arrayBuffer());
}

export function normalizeVerdict(rawVerdict, proofKind) {
  const s = String(rawVerdict || proofKind || "").toUpperCase();
  if (s === "PASS" || s === "PROVED" || s === "SAFE") return "PASS";
  if (s === "FAIL" || s === "VIOLATED" || s === "UNSAFE" || s === "COUNTEREXAMPLE") return "FAIL";
  if (s === "INCONCLUSIVE" || s === "BOUNDED" || s === "TRUNCATED" || s === "SAMPLED") {
    return "INCONCLUSIVE";
  }
  return null;
}

/**
 * Normalize structured compiler diagnostics into a consistent shape for Studio UI.
 */
export function normalizeCompilerDiagnostic(parsed, fallbackEntry = null) {
  const spanRaw = parsed && parsed.span && typeof parsed.span === "object" ? parsed.span : null;
  const line = spanRaw && Number.isFinite(spanRaw.line) ? Number(spanRaw.line) : 0;
  const col = spanRaw && Number.isFinite(spanRaw.col) ? Number(spanRaw.col) : 0;
  const lo = spanRaw && Number.isFinite(spanRaw.lo) ? Number(spanRaw.lo) : 0;
  const hi = spanRaw && Number.isFinite(spanRaw.hi) ? Number(spanRaw.hi) : 0;

  return {
    stage: String((parsed && parsed.stage) || "unknown"),
    code: String((parsed && parsed.code) || "unknown"),
    item: String((parsed && parsed.item) || fallbackEntry || "src/app.blood"),
    diagCount: Number((parsed && parsed.diag_count) || 1),
    line,
    col,
    span: spanRaw ? { lo, hi, line, col } : null,
    message: String((parsed && parsed.message) || "Compilation or verification failed."),
  };
}

/**
 * Normalize ANY structured JSON witness emitted by a Blood `pkg/verify` or
 * bounded-edge model into the canonical Trace Player step list. Zero model hardcoding!
 */
export function normalizeStructuredWitness(rawWitness, fallbackInvName = "model_invariant") {
  if (!rawWitness || typeof rawWitness !== "object") return null;

  const invName =
    rawWitness.invariant ||
    rawWitness.violatedInvariant ||
    rawWitness.invariantId ||
    fallbackInvName;

  if (Array.isArray(rawWitness.actions)) {
    const actions = rawWitness.actions;
    const states = Array.isArray(rawWitness.states) ? rawWitness.states : null;
    const initialState =
      states && states.length > 0 && states[0] && typeof states[0] === "object"
        ? states[0]
        : rawWitness.initialState && typeof rawWitness.initialState === "object"
          ? rawWitness.initialState
          : { step: 0 };

    const steps = [];
    let prevState = initialState;
    for (let i = 0; i < actions.length; i += 1) {
      const rawAct = actions[i];
      const actionLabel =
        typeof rawAct === "string"
          ? rawAct
          : rawAct && typeof rawAct === "object"
            ? String(rawAct.action || rawAct.name || JSON.stringify(rawAct))
            : String(rawAct);
      const nextState =
        states && states.length > i + 1 && states[i + 1] && typeof states[i + 1] === "object"
          ? states[i + 1]
          : { step: i + 1 };

      steps.push({
        stepIndex: i + 1,
        action: actionLabel,
        fromState: prevState,
        toState: nextState,
        changedFields: computeChangedFields(prevState, nextState),
        invariantOk: i + 1 < actions.length,
        invariantName: invName,
      });
      prevState = nextState;
    }

    return {
      violatedInvariant: invName,
      stepCount: steps.length,
      initialState,
      initialInvariantOk: steps.length > 0,
      steps,
      stateExtractionProvenance: states
        ? "blood-pkg-verify-native-witness"
        : "blood-pkg-verify-action-trace",
    };
  }

  if (Array.isArray(rawWitness.steps)) {
    const initialState =
      rawWitness.initialState && typeof rawWitness.initialState === "object"
        ? rawWitness.initialState
        : { step: 0 };

    const steps = [];
    let prevState = initialState;
    for (let i = 0; i < rawWitness.steps.length; i += 1) {
      const s = rawWitness.steps[i];
      const toState = (s && (s.toState || s.state || s.resultingState)) || { step: i + 1 };
      const fromState = (s && s.fromState) || prevState;
      const changedFields = Array.isArray(s?.changedFields)
        ? s.changedFields
        : computeChangedFields(fromState, toState);
      const invOk =
        typeof s?.invariantOk === "boolean" ? s.invariantOk : i + 1 < rawWitness.steps.length;

      steps.push({
        stepIndex: typeof s?.stepIndex === "number" ? s.stepIndex : i + 1,
        action: String(s?.action || `step_${i + 1}`),
        fromState,
        toState,
        changedFields,
        invariantOk: invOk,
        invariantName: s?.invariantName || invName,
      });
      prevState = toState;
    }

    return {
      violatedInvariant: invName,
      stepCount: steps.length,
      initialState,
      initialInvariantOk: rawWitness.initialInvariantOk !== false && steps.length > 0,
      steps,
      stateExtractionProvenance: "blood-pkg-verify-native-witness",
    };
  }

  return null;
}

const COMPILE_ERROR_STAGES = new Set([
  "utf8",
  "syntax_or_import",
  "ingest",
  "catalog",
  "resolve_entry",
  "check",
  "close",
  "link",
]);

export class BloodAuthoringRuntime {
  constructor() {
    this.instance = null;
    this.meta = null;
    this.vfsBytes = null;
    this.poisoned = false;
    this.hasUsedVfs = false;
  }

  isInitialized() {
    return Boolean(this.instance && this.meta && !this.poisoned);
  }

  dispose() {
    this.instance = null;
    this.meta = null;
    this.vfsBytes = null;
    this.poisoned = false;
    this.hasUsedVfs = false;
  }

  /**
   * Lazy-load, SHA-256 verify, and instantiate `browser-compiler.wasm` + `stdlib-verify-v0.0.24.vfs`.
   * Accepts either raw bytes (`wasmBytes`, `vfsBytes`) or URLs (`wasmUrl`, `vfsUrl`).
   */
  async init({
    wasmBytes = null,
    wasmUrl = null,
    expectedWasmSha256 = ARTIFACT_PINS.compilerWasm.acceptedSha256s,
    vfsBytes = null,
    vfsUrl = null,
    expectedVfsSha256 = ARTIFACT_PINS.vfsPack.sha256,
    cacheName = ARTIFACT_PINS.cacheName,
  } = {}) {
    this.dispose();
    const t0 = performance.now();

    let wBytes;
    if (wasmBytes) {
      wBytes = wasmBytes instanceof Uint8Array ? wasmBytes : new Uint8Array(wasmBytes);
    } else if (wasmUrl) {
      wBytes = await fetchOfflineFirst(wasmUrl, cacheName);
    } else {
      throw new Error("BloodAuthoringRuntime.init requires wasmBytes or wasmUrl");
    }

    const wasmSha256 = await sha256Hex(wBytes);
    const wasmShaMatches = !expectedWasmSha256
      ? true
      : Array.isArray(expectedWasmSha256)
        ? expectedWasmSha256.includes(wasmSha256)
        : wasmSha256 === expectedWasmSha256;
    if (!wasmShaMatches) {
      const err = new Error(
        `Compiler WASM SHA-256 mismatch: expected=${Array.isArray(expectedWasmSha256) ? expectedWasmSha256.join("|") : expectedWasmSha256}, actual=${wasmSha256}`
      );
      err.code = "INTEGRITY_MISMATCH";
      throw err;
    }

    const tCompile0 = performance.now();
    const mod = await WebAssembly.compile(wBytes);
    const imports = WebAssembly.Module.imports(mod);
    if (imports.length !== 0) {
      const err = new Error(
        `Security invariant violation: expected 0 host imports on browser-compiler.wasm, got ${imports.length}`
      );
      err.code = "HOST_IMPORTS_NOT_ZERO";
      throw err;
    }

    const exportsList = WebAssembly.Module.exports(mod).map((e) => e.name);
    if (!exportsList.includes("blood_browser_compile_eval_vfs_budget")) {
      throw new Error(
        `Unsupported compiler WASM: missing blood_browser_compile_eval_vfs_budget (found: ${exportsList.join(", ")})`
      );
    }

    const inst = await WebAssembly.instantiate(mod, {});
    if (typeof inst.exports.__wasm_call_ctors === "function") {
      inst.exports.__wasm_call_ctors();
    }
    const tCompileEnd = performance.now();

    let versionExport = null;
    if (exportsList.includes("blood_browser_version")) {
      const ex = inst.exports;
      const cap = 4096;
      const ptr = ex.blood_alloc(cap, 1) >>> 0;
      const n = ex.blood_browser_version(ptr, cap) >>> 0;
      const s = dec.decode(new Uint8Array(ex.memory.buffer, ptr, n).slice());
      ex.blood_free(ptr, cap);
      try {
        versionExport = JSON.parse(s);
      } catch {
        versionExport = { raw: s };
      }
    }

    let vBytes = null;
    let vfsSha256 = null;
    let vfsLoadMs = 0;
    if (vfsBytes || vfsUrl) {
      const tv0 = performance.now();
      vBytes = vfsBytes
        ? vfsBytes instanceof Uint8Array
          ? vfsBytes
          : new Uint8Array(vfsBytes)
        : await fetchOfflineFirst(vfsUrl, cacheName);
      vfsSha256 = await sha256Hex(vBytes);
      if (expectedVfsSha256 && vfsSha256 !== expectedVfsSha256) {
        const err = new Error(
          `VFS pack SHA-256 mismatch: expected=${expectedVfsSha256}, actual=${vfsSha256}`
        );
        err.code = "INTEGRITY_MISMATCH";
        throw err;
      }
      vfsLoadMs = Number((performance.now() - tv0).toFixed(2));
    }

    this.instance = inst;
    this.vfsBytes = vBytes;
    this.poisoned = false;
    this.meta = {
      abi: (versionExport && versionExport.abi) || ARTIFACT_PINS.abi,
      bloodVersion: (versionExport && versionExport.blood) || ARTIFACT_PINS.bloodVersion,
      commit: (versionExport && versionExport.commit) || ARTIFACT_PINS.bloodCommit,
      verifyVersion: (versionExport && versionExport.verify) || (vBytes ? ARTIFACT_PINS.verifyVersion : null),
      closeStubRequired: versionExport ? Boolean(versionExport.close_stub_required) : false,
      cStubsCount: versionExport && versionExport.close_stub_required === false ? 0 : 0,
      hostImportsCount: 0,
      hostImports: [],
      pkgVerifyMounted: Boolean(vBytes),
      wasmUrl: wasmUrl || null,
      wasmBytes: wBytes.byteLength,
      wasmSha256,
      vfsUrl: vfsUrl || null,
      vfsBytes: vBytes ? vBytes.byteLength : 0,
      vfsSha256,
      exports: exportsList,
      stackBytes: (versionExport && versionExport.stack_bytes) || 1048576,
      defaultVmMaxBytes: (versionExport && versionExport.default_vm_max_bytes) || 16777216,
      hardVmMaxBytes: (versionExport && versionExport.hard_vm_max_bytes) || 67108864,
      initMs: Number((performance.now() - t0).toFixed(2)),
      compileAndInstantiateMs: Number((tCompileEnd - tCompile0).toFixed(2)),
      vfsLoadMs,
      initialMemoryBytes: inst.exports.memory.buffer.byteLength,
      versionExport,
    };

    return this.meta;
  }

  _allocSlice(bytes) {
    const ex = this.instance.exports;
    const cap = Math.max(bytes.byteLength, 1);
    const ptr = ex.blood_alloc(cap, 1) >>> 0;
    if (!ptr) {
      throw new Error(`blood_alloc(${cap}) returned null pointer`);
    }
    if (bytes.byteLength > 0) {
      new Uint8Array(ex.memory.buffer, ptr, bytes.byteLength).set(bytes);
    }
    return { ptr, len: bytes.byteLength, cap };
  }

  _invokeBudgetRaw({ sourceBytes, entry, useVfs, maxSteps, maxBytes, maxAllocs }) {
    if (!this.instance || this.poisoned) {
      throw new Error("Compiler WASM instance is unavailable or poisoned; respawn required.");
    }
    const ex = this.instance.exports;
    const entryBytes = enc.encode(entry);
    const vfsSliceBytes = useVfs && this.vfsBytes ? this.vfsBytes : new Uint8Array(0);

    const outCap = 262144;
    const outPtr = ex.blood_alloc(outCap, 1) >>> 0;
    if (!outPtr) {
      throw new Error("blood_alloc(outCap) failed");
    }

    let sAlloc = null;
    let eAlloc = null;
    let vAlloc = null;
    const memBefore = ex.memory.buffer.byteLength;
    const t0 = performance.now();

    try {
      sAlloc = this._allocSlice(sourceBytes);
      eAlloc = this._allocSlice(entryBytes);
      vAlloc = this._allocSlice(vfsSliceBytes);

      const written =
        ex.blood_browser_compile_eval_vfs_budget(
          outPtr,
          outCap,
          vAlloc.ptr,
          vAlloc.len,
          sAlloc.ptr,
          sAlloc.len,
          eAlloc.ptr,
          eAlloc.len,
          BigInt(maxSteps),
          BigInt(maxBytes),
          BigInt(maxAllocs)
        ) >>> 0;

      const elapsedMs = Number((performance.now() - t0).toFixed(2));
      const memAfter = ex.memory.buffer.byteLength;
      const outSlice = new Uint8Array(ex.memory.buffer, outPtr, written).slice();
      const rawJson = dec.decode(outSlice);

      ex.blood_free(vAlloc.ptr, vAlloc.cap);
      ex.blood_free(eAlloc.ptr, eAlloc.cap);
      ex.blood_free(sAlloc.ptr, sAlloc.cap);
      ex.blood_free(outPtr, outCap);

      let parsed;
      try {
        parsed = JSON.parse(rawJson);
      } catch {
        throw new Error(
          `Compiler returned malformed JSON (${written} bytes): ${rawJson.slice(0, 200)}`
        );
      }

      return { ok: true, rawJson, parsed, elapsedMs, memBefore, memAfter };
    } catch (err) {
      const elapsedMs = Number((performance.now() - t0).toFixed(2));
      let memAfter = memBefore;
      try {
        memAfter = ex.memory.buffer.byteLength;
      } catch {
        // Memory detached after trap
      }
      // Mark instance poisoned after any WebAssembly RuntimeError / trap
      this.poisoned = true;
      return {
        ok: false,
        trapError: err,
        elapsedMs,
        memBefore,
        memAfter,
      };
    }
  }

  /**
   * Compile and verify arbitrary Blood v0.0.24 source code.
   */
  async compileAndVerify({ source, entry = null, limits = {}, onProgress = null } = {}) {
    const srcStr = typeof source === "string" ? source : "";
    const resolvedLimits = resolveModeBLimits(limits);
    const srcBytes = enc.encode(srcStr);
    const sourceSha256 = await sha256Hex(srcBytes);
    const modelInfo = inspectBloodSource(srcStr);
    const resolvedEntry = entry || modelInfo.entry;

    // 1. Pre-flight 256 KiB UTF-8 source cap BEFORE touching WASM linear memory
    if (srcBytes.byteLength > resolvedLimits.maxSourceBytes) {
      return {
        sourceSha256,
        sourceBytes: srcBytes.byteLength,
        verdict: "ERROR",
        terminationReason: "SOURCE_SIZE_LIMIT_EXCEEDED",
        counts: { discovered: 0, examinedEdges: 0, maxDepth: 0, vmSteps: 0 },
        witness: null,
        diagnostics: {
          stage: "preflight",
          code: "SOURCE_SIZE_LIMIT_EXCEEDED",
          item: "src/app.blood",
          diagCount: 1,
          line: 0,
          col: 0,
          span: null,
          message: `Source size (${srcBytes.byteLength} bytes) exceeds Mode B pre-flight cap (${resolvedLimits.maxSourceBytes} bytes / 256 KiB).`,
        },
        timing: { compileAndRunMs: 0 },
        memory: {
          beforeBytes: this.instance ? this.instance.exports.memory.buffer.byteLength : 0,
          afterBytes: this.instance ? this.instance.exports.memory.buffer.byteLength : 0,
          vmMaxBytes: resolvedLimits.maxBytes,
        },
        workerMustRecycle: false,
        modelInfo,
        compiler: this.meta,
        provenance: {
          engine: "blood-v0.0.24-preflight",
          compilerMode: "preflight",
          vfsFilesMounted: 0,
          pkgVerifyUsed: false,
          inspectorProvenance: modelInfo.provenance,
        },
      };
    }

    if (!this.isInitialized()) {
      throw new Error("BloodAuthoringRuntime is not initialized or requires worker respawn.");
    }

    const useVfs = Boolean(
      this.vfsBytes &&
        (resolvedLimits.forceVfs === true ||
          (resolvedLimits.forceVfs !== false && modelInfo.needsStdVfs))
    );
    if (useVfs) {
      this.hasUsedVfs = true;
    }

    if (typeof onProgress === "function") {
      onProgress({
        phase: useVfs ? "COMPILING_WITH_PKG_VERIFY" : "COMPILING_STANDALONE",
        discovered: 0,
        examinedEdges: 0,
        depth: 0,
      });
    }

    const raw = this._invokeBudgetRaw({
      sourceBytes: srcBytes,
      entry: resolvedEntry,
      useVfs,
      maxSteps: resolvedLimits.maxSteps,
      maxBytes: resolvedLimits.maxBytes,
      maxAllocs: resolvedLimits.maxAllocs,
    });

    const vfsMemoryProfile = useVfs || this.hasUsedVfs;
    const recycleThreshold = vfsMemoryProfile
      ? resolvedLimits.recycleVfsAboveBytes
      : resolvedLimits.recycleStandaloneAboveBytes;

    const baseProvenance = {
      engine: `blood-v${this.meta.bloodVersion}-${useVfs ? "std-pkg-verify" : "standalone"}-bir-vm`,
      compilerMode: useVfs ? "std_and_verify" : "standalone",
      vfsFilesMounted: useVfs ? ARTIFACT_PINS.vfsPack.totalFiles : 0,
      pkgVerifyUsed: Boolean(useVfs && modelInfo.usesPkgVerify),
      inspectorProvenance: modelInfo.provenance,
    };

    // 2. WebAssembly RuntimeError / Stack Cliff / OOM Trap (NEVER PASS!)
    if (!raw.ok) {
      const msg = String(
        raw.trapError && raw.trapError.message ? raw.trapError.message : raw.trapError
      );
      const isStackOrOob = /memory access out of bounds/i.test(msg);
      const reason = isStackOrOob ? "STACK_OVERFLOW_OR_OOB_TRAP" : "WASM_OOM_OR_TRAP";
      return {
        sourceSha256,
        sourceBytes: srcBytes.byteLength,
        verdict: "ERROR",
        terminationReason: reason,
        counts: { discovered: 0, examinedEdges: 0, maxDepth: 0, vmSteps: 0 },
        witness: null,
        diagnostics: {
          stage: "wasm_trap",
          code: reason,
          item: resolvedEntry,
          diagCount: 1,
          line: 0,
          col: 0,
          span: null,
          message: `${msg}. The Web Worker will be recycled cleanly before the next run.`,
        },
        timing: { compileAndRunMs: raw.elapsedMs },
        memory: {
          beforeBytes: raw.memBefore,
          afterBytes: raw.memAfter,
          vmMaxBytes: resolvedLimits.maxBytes,
        },
        workerMustRecycle: true,
        modelInfo,
        compiler: this.meta,
        provenance: baseProvenance,
      };
    }

    const p = raw.parsed;
    const actualProvenance = {
      ...baseProvenance,
      compilerMode: p.mode || baseProvenance.compilerMode,
      vfsFilesMounted: typeof p.vfs_files === "number" ? p.vfs_files : baseProvenance.vfsFilesMounted,
    };

    const memoryOverThreshold = raw.memAfter > recycleThreshold;
    const linearCeiling = vfsMemoryProfile
      ? resolvedLimits.hostLinearMemoryCeilingBytes
      : Math.max(resolvedLimits.recycleStandaloneAboveBytes * 2, 134217728);

    // 3. Enforce host WASM linear memory safety ceiling
    if (raw.memAfter > linearCeiling) {
      return {
        sourceSha256,
        sourceBytes: srcBytes.byteLength,
        verdict: "INCONCLUSIVE",
        terminationReason: "MEMORY_LIMIT_EXCEEDED",
        counts: { discovered: 0, examinedEdges: 0, maxDepth: 0, vmSteps: p.steps || 0 },
        witness: null,
        diagnostics: {
          stage: "memory_limit",
          code: "MEMORY_LIMIT_EXCEEDED",
          item: resolvedEntry,
          diagCount: 1,
          line: 0,
          col: 0,
          span: null,
          message: `WASM linear memory (${raw.memAfter} B) exceeded host ceiling (${linearCeiling} B).`,
        },
        timing: { compileAndRunMs: raw.elapsedMs },
        memory: {
          beforeBytes: raw.memBefore,
          afterBytes: raw.memAfter,
          vmMaxBytes: resolvedLimits.maxBytes,
        },
        workerMustRecycle: true,
        modelInfo,
        compiler: this.meta,
        provenance: actualProvenance,
      };
    }

    // 4. Compiler diagnostics vs VM budget exhaustion vs runtime errors
    if (!p.ok) {
      const codeLower = String(p.code || "").toLowerCase();
      const msgLower = String(p.message || "").toLowerCase();

      // Step budget exhaustion -> INCONCLUSIVE (never PASS, never FAIL)
      if (
        p.stage === "eval_trap" &&
        (codeLower.includes("budget") || codeLower.includes("step") || msgLower.includes("budget"))
      ) {
        return {
          sourceSha256,
          sourceBytes: srcBytes.byteLength,
          verdict: "INCONCLUSIVE",
          terminationReason: "STEP_BUDGET_EXHAUSTED",
          counts: {
            discovered: 0,
            examinedEdges: 0,
            maxDepth: 0,
            vmSteps: p.steps || resolvedLimits.maxSteps,
          },
          witness: null,
          diagnostics: normalizeCompilerDiagnostic(
            {
              ...p,
              code: p.code || "step_budget_exceeded",
              message:
                p.message ||
                `BIR VM step budget exhausted (${p.steps || resolvedLimits.maxSteps} / ${resolvedLimits.maxSteps} steps).`,
            },
            resolvedEntry
          ),
          timing: { compileAndRunMs: raw.elapsedMs },
          memory: {
            beforeBytes: raw.memBefore,
            afterBytes: raw.memAfter,
            vmMaxBytes: resolvedLimits.maxBytes,
          },
          workerMustRecycle: memoryOverThreshold,
          modelInfo,
          compiler: this.meta,
          provenance: actualProvenance,
        };
      }

      // Logical VM byte cap or allocation cap -> INCONCLUSIVE (recycle worker if memory grew)
      if (
        p.stage === "eval_gap" &&
        (msgLower.includes("byte cap") || msgLower.includes("alloc"))
      ) {
        const isAlloc = msgLower.includes("alloc");
        return {
          sourceSha256,
          sourceBytes: srcBytes.byteLength,
          verdict: "INCONCLUSIVE",
          terminationReason: isAlloc ? "VM_ALLOC_LIMIT_EXHAUSTED" : "VM_MEMORY_LIMIT_EXHAUSTED",
          counts: { discovered: 0, examinedEdges: 0, maxDepth: 0, vmSteps: p.steps || 0 },
          witness: null,
          diagnostics: normalizeCompilerDiagnostic(
            {
              ...p,
              code: isAlloc ? "vm_alloc_cap" : "vm_byte_cap",
              message:
                p.message ||
                `BIR VM ${isAlloc ? "allocation" : "byte"} cap spent (${isAlloc ? resolvedLimits.maxAllocs : resolvedLimits.maxBytes}).`,
            },
            resolvedEntry
          ),
          timing: { compileAndRunMs: raw.elapsedMs },
          memory: {
            beforeBytes: raw.memBefore,
            afterBytes: raw.memAfter,
            vmMaxBytes: resolvedLimits.maxBytes,
          },
          workerMustRecycle: true,
          modelInfo,
          compiler: this.meta,
          provenance: actualProvenance,
        };
      }

      // Compiler errors -> strictly COMPILE_ERROR (never FAIL, never PASS)
      if (COMPILE_ERROR_STAGES.has(p.stage)) {
        return {
          sourceSha256,
          sourceBytes: srcBytes.byteLength,
          verdict: "COMPILE_ERROR",
          terminationReason: String(p.code || p.stage || "COMPILE_ERROR").toUpperCase(),
          counts: { discovered: 0, examinedEdges: 0, maxDepth: 0, vmSteps: 0 },
          witness: null,
          diagnostics: normalizeCompilerDiagnostic(p, resolvedEntry),
          timing: { compileAndRunMs: raw.elapsedMs },
          memory: {
            beforeBytes: raw.memBefore,
            afterBytes: raw.memAfter,
            vmMaxBytes: resolvedLimits.maxBytes,
          },
          workerMustRecycle: memoryOverThreshold,
          modelInfo,
          compiler: this.meta,
          provenance: actualProvenance,
        };
      }

      // Other VM runtime traps / gaps -> ERROR
      return {
        sourceSha256,
        sourceBytes: srcBytes.byteLength,
        verdict: "ERROR",
        terminationReason: String(p.code || p.stage || "RUNTIME_ERROR").toUpperCase(),
        counts: { discovered: 0, examinedEdges: 0, maxDepth: 0, vmSteps: p.steps || 0 },
        witness: null,
        diagnostics: normalizeCompilerDiagnostic(p, resolvedEntry),
        timing: { compileAndRunMs: raw.elapsedMs },
        memory: {
          beforeBytes: raw.memBefore,
          afterBytes: raw.memAfter,
          vmMaxBytes: resolvedLimits.maxBytes,
        },
        workerMustRecycle: true,
        modelInfo,
        compiler: this.meta,
        provenance: actualProvenance,
      };
    }

    // 5. Parse structured JSON string returned by `pub fn run() -> str`
    if (p.value_kind === "str" && typeof p.value === "string") {
      let modelOut;
      try {
        modelOut = JSON.parse(p.value);
      } catch {
        return {
          sourceSha256,
          sourceBytes: srcBytes.byteLength,
          verdict: "ERROR",
          terminationReason: "NON_JSON_MODEL_OUTPUT",
          counts: { discovered: 0, examinedEdges: 0, maxDepth: 0, vmSteps: p.steps || 0 },
          witness: null,
          diagnostics: {
            stage: "decode",
            code: "non_json_output",
            item: resolvedEntry,
            diagCount: 1,
            line: 0,
            col: 0,
            span: null,
            message: `Model entry '${resolvedEntry}' returned non-JSON string: ${p.value.slice(0, 200)}`,
          },
          timing: { compileAndRunMs: raw.elapsedMs },
          memory: {
            beforeBytes: raw.memBefore,
            afterBytes: raw.memAfter,
            vmMaxBytes: resolvedLimits.maxBytes,
          },
          workerMustRecycle: memoryOverThreshold,
          modelInfo,
          compiler: this.meta,
          provenance: actualProvenance,
        };
      }

      const verdict = normalizeVerdict(modelOut.verdict, modelOut.proofKind);
      if (!verdict) {
        return {
          sourceSha256,
          sourceBytes: srcBytes.byteLength,
          verdict: "ERROR",
          terminationReason: "UNKNOWN_VERDICT",
          counts: { discovered: 0, examinedEdges: 0, maxDepth: 0, vmSteps: p.steps || 0 },
          witness: null,
          diagnostics: {
            stage: "decode",
            code: "unknown_verdict",
            item: resolvedEntry,
            diagCount: 1,
            line: 0,
            col: 0,
            span: null,
            message: `Unrecognized model verdict in JSON output: ${JSON.stringify(modelOut).slice(0, 240)}`,
          },
          timing: { compileAndRunMs: raw.elapsedMs },
          memory: {
            beforeBytes: raw.memBefore,
            afterBytes: raw.memAfter,
            vmMaxBytes: resolvedLimits.maxBytes,
          },
          workerMustRecycle: memoryOverThreshold,
          modelInfo,
          compiler: this.meta,
          provenance: actualProvenance,
        };
      }

      const counts = {
        discovered: Number(
          modelOut.discoveredStates ??
            modelOut.discovered ??
            modelOut.states ??
            modelOut.counts?.discovered ??
            0
        ),
        examinedEdges: Number(
          modelOut.examinedEdges ?? modelOut.edges ?? modelOut.counts?.examinedEdges ?? 0
        ),
        maxDepth: Number(
          modelOut.maxStateDepth ??
            modelOut.maxDepth ??
            modelOut.rawVerifyDepth ??
            modelOut.depth ??
            modelOut.counts?.maxDepth ??
            0
        ),
        rawVerifyDepth:
          typeof modelOut.rawVerifyDepth === "number" ? modelOut.rawVerifyDepth : null,
        vmSteps: p.steps || 0,
      };

      if (typeof onProgress === "function") {
        onProgress({
          phase: "EXPLORED",
          discovered: counts.discovered,
          examinedEdges: counts.examinedEdges,
          depth: counts.maxDepth,
        });
      }

      // Defense-in-depth host limit checks (exhaustion -> INCONCLUSIVE, never PASS!)
      if (verdict !== "INCONCLUSIVE") {
        if (counts.discovered > resolvedLimits.maxStates) {
          return {
            sourceSha256,
            sourceBytes: srcBytes.byteLength,
            verdict: "INCONCLUSIVE",
            terminationReason: "STATE_LIMIT_EXCEEDED",
            counts,
            witness: null,
            diagnostics: {
              stage: "limits",
              code: "STATE_LIMIT_EXCEEDED",
              item: resolvedEntry,
              diagCount: 1,
              line: 0,
              col: 0,
              span: null,
              message: `Discovered states (${counts.discovered}) exceeded Mode B maxStates cap (${resolvedLimits.maxStates}).`,
            },
            timing: { compileAndRunMs: raw.elapsedMs },
            memory: {
              beforeBytes: raw.memBefore,
              afterBytes: raw.memAfter,
              vmMaxBytes: resolvedLimits.maxBytes,
            },
            workerMustRecycle: memoryOverThreshold,
            modelInfo,
            compiler: this.meta,
            provenance: actualProvenance,
          };
        }
        if (counts.examinedEdges > resolvedLimits.maxEdges) {
          return {
            sourceSha256,
            sourceBytes: srcBytes.byteLength,
            verdict: "INCONCLUSIVE",
            terminationReason: "EDGE_LIMIT_EXCEEDED",
            counts,
            witness: null,
            diagnostics: {
              stage: "limits",
              code: "EDGE_LIMIT_EXCEEDED",
              item: resolvedEntry,
              diagCount: 1,
              line: 0,
              col: 0,
              span: null,
              message: `Examined edges (${counts.examinedEdges}) exceeded Mode B maxEdges cap (${resolvedLimits.maxEdges}).`,
            },
            timing: { compileAndRunMs: raw.elapsedMs },
            memory: {
              beforeBytes: raw.memBefore,
              afterBytes: raw.memAfter,
              vmMaxBytes: resolvedLimits.maxBytes,
            },
            workerMustRecycle: memoryOverThreshold,
            modelInfo,
            compiler: this.meta,
            provenance: actualProvenance,
          };
        }
        if (counts.maxDepth > resolvedLimits.maxDepth) {
          return {
            sourceSha256,
            sourceBytes: srcBytes.byteLength,
            verdict: "INCONCLUSIVE",
            terminationReason: "DEPTH_LIMIT_EXCEEDED",
            counts,
            witness: null,
            diagnostics: {
              stage: "limits",
              code: "DEPTH_LIMIT_EXCEEDED",
              item: resolvedEntry,
              diagCount: 1,
              line: 0,
              col: 0,
              span: null,
              message: `Max exploration depth (${counts.maxDepth}) exceeded Mode B maxDepth cap (${resolvedLimits.maxDepth}).`,
            },
            timing: { compileAndRunMs: raw.elapsedMs },
            memory: {
              beforeBytes: raw.memBefore,
              afterBytes: raw.memAfter,
              vmMaxBytes: resolvedLimits.maxBytes,
            },
            workerMustRecycle: memoryOverThreshold,
            modelInfo,
            compiler: this.meta,
            provenance: actualProvenance,
          };
        }
      }

      const fallbackInv =
        (modelInfo.invariants && modelInfo.invariants[0] && modelInfo.invariants[0].id) ||
        "model_invariant";

      // Never fabricate a witness on PASS or INCONCLUSIVE
      const witness =
        verdict === "FAIL" ? normalizeStructuredWitness(modelOut.witness, fallbackInv) : null;

      const terminationReason = String(
        modelOut.terminationReason ||
          modelOut.reason ||
          (verdict === "PASS" ? "EXHAUSTIVE" : verdict === "FAIL" ? "VIOLATION" : "BOUNDED")
      );

      return {
        sourceSha256,
        sourceBytes: srcBytes.byteLength,
        verdict,
        terminationReason,
        counts,
        witness,
        diagnostics: null,
        rawModelOutput: modelOut,
        birUnits: p.units || 0,
        birFunctions: p.bir_functions || 0,
        timing: { compileAndRunMs: raw.elapsedMs },
        memory: {
          beforeBytes: raw.memBefore,
          afterBytes: raw.memAfter,
          vmMaxBytes: resolvedLimits.maxBytes,
        },
        workerMustRecycle: memoryOverThreshold,
        modelInfo,
        compiler: this.meta,
        provenance: {
          ...actualProvenance,
          proofKind: modelOut.proofKind || null,
          witnessStates: witness ? witness.stateExtractionProvenance : null,
        },
      };
    }

    // 6. Scalar standalone evaluation (e.g. standalone diagnostic/probe expressions returning u64/bool)
    return {
      sourceSha256,
      sourceBytes: srcBytes.byteLength,
      verdict: "PASS",
      terminationReason: "EVAL_OK",
      counts: { discovered: 0, examinedEdges: 0, maxDepth: 0, vmSteps: p.steps || 0 },
      witness: null,
      diagnostics: null,
      rawReturnValue: p.value,
      rawValueKind: p.value_kind,
      birUnits: p.units || 0,
      birFunctions: p.bir_functions || 0,
      timing: { compileAndRunMs: raw.elapsedMs },
      memory: {
        beforeBytes: raw.memBefore,
        afterBytes: raw.memAfter,
        vmMaxBytes: resolvedLimits.maxBytes,
      },
      workerMustRecycle: memoryOverThreshold,
      modelInfo,
      compiler: this.meta,
      provenance: actualProvenance,
    };
  }
}
