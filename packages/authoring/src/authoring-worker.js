/**
 * Airlock Nine Mode B Dedicated Authoring Web Worker (`authoring-worker.js`).
 *
 * Isolation & Security Invariants:
 * - Zero host imports on `browser-compiler.wasm` (instantiated with `{}`)
 * - Zero access to host files, wallets, or external network during verification
 * - Lazy-loads and SHA-256 verifies `browser-compiler.wasm` and `stdlib-verify-v0.0.24.vfs`
 * - Enforces pre-flight 256 KiB source cap before WASM allocation
 * - Strictly separates `PASS` | `FAIL` | `INCONCLUSIVE` | `COMPILE_ERROR` | `ERROR`
 * - Main thread performs hard cancellation / wall-time enforcement via `worker.terminate()`
 *
 * Worker Protocol:
 * - Host -> Worker:
 *   - `INIT`   { runId, wasmUrl?, wasmBytes?, expectedWasmSha256?, vfsUrl?, vfsBytes?, expectedVfsSha256?, cacheName? }
 *   - `RUN`    { runId, source, entry?, limits?, wasmUrl?, expectedWasmSha256?, vfsUrl?, expectedVfsSha256?, cacheName? }
 *   - `REPLAY` { runId, source, entry?, limits?, expected? }
 *   - `PING`   { runId }
 * - Worker -> Host:
 *   - `INIT_OK`    { runId, compiler }
 *   - `INIT_ERROR` { runId, code, error }
 *   - `PROGRESS`   { runId, phase, discovered, examinedEdges, depth }
 *   - `RESULT`     { runId, mode, result, replayReport? }
 *   - `PONG`       { runId, initialized, memoryBytes }
 */

import { BloodAuthoringRuntime } from "./compiler-core.js";
import { ARTIFACT_PINS } from "./limits.js";

const runtime = new BloodAuthoringRuntime();

async function ensureInitialized(msg) {
  if (runtime.isInitialized()) return runtime.meta;
  return runtime.init({
    wasmBytes: msg.wasmBytes || null,
    wasmUrl: msg.wasmUrl || null,
    expectedWasmSha256:
      msg.expectedWasmSha256 !== undefined
        ? msg.expectedWasmSha256
        : ARTIFACT_PINS.compilerWasm.acceptedSha256s,
    vfsBytes: msg.vfsBytes || null,
    vfsUrl: msg.vfsUrl || null,
    expectedVfsSha256:
      msg.expectedVfsSha256 !== undefined
        ? msg.expectedVfsSha256
        : ARTIFACT_PINS.vfsPack.sha256,
    cacheName: msg.cacheName || ARTIFACT_PINS.cacheName,
  });
}

function compareReplayExpectations(result, expected) {
  if (!expected || typeof expected !== "object") {
    return { ok: true, code: "REPRODUCED", mismatches: [] };
  }
  const mismatches = [];
  if (expected.verdict && result.verdict !== expected.verdict) {
    mismatches.push(`verdict expected=${expected.verdict} actual=${result.verdict}`);
  }
  if (expected.sourceSha256 && result.sourceSha256 !== expected.sourceSha256) {
    mismatches.push(
      `sourceSha256 expected=${expected.sourceSha256} actual=${result.sourceSha256}`
    );
  }
  if (expected.counts && result.counts) {
    if (
      typeof expected.counts.discovered === "number" &&
      result.counts.discovered !== expected.counts.discovered
    ) {
      mismatches.push(
        `discovered expected=${expected.counts.discovered} actual=${result.counts.discovered}`
      );
    }
    if (
      typeof expected.counts.examinedEdges === "number" &&
      result.counts.examinedEdges !== expected.counts.examinedEdges
    ) {
      mismatches.push(
        `examinedEdges expected=${expected.counts.examinedEdges} actual=${result.counts.examinedEdges}`
      );
    }
  }
  if (Array.isArray(expected.witnessActions)) {
    const actualActions = result.witness
      ? result.witness.steps.map((s) => s.action)
      : [];
    if (JSON.stringify(actualActions) !== JSON.stringify(expected.witnessActions)) {
      mismatches.push(
        `witnessActions expected=${JSON.stringify(expected.witnessActions)} actual=${JSON.stringify(actualActions)}`
      );
    }
  }
  return {
    ok: mismatches.length === 0,
    code: mismatches.length === 0 ? "REPRODUCED" : "REPLAY_MISMATCH",
    mismatches,
  };
}

if (typeof self !== "undefined") {
  self.onmessage = async (event) => {
    const msg = event.data;
    if (!msg || typeof msg !== "object") return;
    const { type, runId } = msg;

    try {
      if (type === "PING") {
        self.postMessage({
          type: "PONG",
          runId,
          initialized: runtime.isInitialized(),
          memoryBytes:
            runtime.instance && runtime.instance.exports.memory
              ? runtime.instance.exports.memory.buffer.byteLength
              : 0,
        });
        return;
      }

      if (type === "INIT") {
        const compiler = await runtime.init({
          wasmBytes: msg.wasmBytes || null,
          wasmUrl: msg.wasmUrl || null,
          expectedWasmSha256:
            msg.expectedWasmSha256 !== undefined
              ? msg.expectedWasmSha256
              : ARTIFACT_PINS.compilerWasm.acceptedSha256s,
          vfsBytes: msg.vfsBytes || null,
          vfsUrl: msg.vfsUrl || null,
          expectedVfsSha256:
            msg.expectedVfsSha256 !== undefined
              ? msg.expectedVfsSha256
              : ARTIFACT_PINS.vfsPack.sha256,
          cacheName: msg.cacheName || ARTIFACT_PINS.cacheName,
        });
        self.postMessage({ type: "INIT_OK", runId, compiler });
        return;
      }

      if (type === "RUN" || type === "REPLAY") {
        const wasInitialized = runtime.isInitialized();
        self.postMessage({
          type: "PROGRESS",
          runId,
          phase: wasInitialized ? "STARTING" : "INITIALIZING_COMPILER",
          discovered: 0,
          examinedEdges: 0,
          depth: 0,
        });

        await ensureInitialized(msg);

        if (!wasInitialized) {
          self.postMessage({
            type: "PROGRESS",
            runId,
            phase: "COMPILER_READY",
            compiler: runtime.meta,
            discovered: 0,
            examinedEdges: 0,
            depth: 0,
          });
        }

        const result = await runtime.compileAndVerify({
          source: typeof msg.source === "string" ? msg.source : "",
          entry: msg.entry || null,
          limits: msg.limits || {},
          onProgress: (p) => {
            self.postMessage({
              type: "PROGRESS",
              runId,
              phase: p.phase,
              discovered: p.discovered,
              examinedEdges: p.examinedEdges,
              depth: p.depth,
            });
          },
        });

        const replayReport =
          type === "REPLAY" ? compareReplayExpectations(result, msg.expected) : null;

        self.postMessage({
          type: "RESULT",
          runId,
          mode: type,
          result,
          replayReport,
        });
        return;
      }

      throw new Error(`Unknown authoring worker message type: ${String(type)}`);
    } catch (err) {
      const code = (err && err.code) || "WORKER_EXCEPTION";
      const message = String(err && err.message ? err.message : err);
      if (type === "INIT") {
        self.postMessage({ type: "INIT_ERROR", runId, code, error: message });
        return;
      }
      self.postMessage({
        type: "RESULT",
        runId,
        mode: type === "REPLAY" ? "REPLAY" : "RUN",
        result: {
          verdict: "ERROR",
          terminationReason: code,
          counts: { discovered: 0, examinedEdges: 0, maxDepth: 0, vmSteps: 0 },
          witness: null,
          diagnostics: {
            stage: "worker",
            code,
            item: "authoring-worker",
            diagCount: 1,
            line: 0,
            col: 0,
            span: null,
            message,
          },
          workerMustRecycle: true,
          compiler: runtime.meta,
        },
        replayReport:
          type === "REPLAY"
            ? { ok: false, code, mismatches: [message] }
            : null,
      });
    }
  };
}
