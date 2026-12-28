// Dedicated ES Module Web Worker implementing Airlock Nine Worker Protocol v1 (`al9-worker-v1`).
// Supports: RUN, REPLAY, METADATA, STEP (emits PROGRESS, RESULT).
// Never returns PASS on incomplete, bounded, cancelled, tampered, or trapping runs.
//
// WebKit JSC FastMemory protection:
// Caps live WebAssembly.Instance entries in `instanceCache` to MAX_CACHED_INSTANCES = 2 (LRU)
// so Mode A never exhausts JSC's ~8-slot per-WebProcess FastMemory linear-memory limit when
// switching to Mode B. Compiled WebAssembly.Module objects (which hold zero linear memory)
// may be cached in `moduleCache` for sub-millisecond re-instantiation on LRU eviction.

import {
  DEFAULT_MAX_DEPTH,
  DEFAULT_MAX_EDGES,
  DEFAULT_MAX_STATES,
  MAX_CACHED_INSTANCES,
  OUT_BUFFER_CAPACITY_BYTES,
  VERDICTS,
  WORKER_PROTOCOL_VERSION,
} from "./constants.js";
import { sha256HexFromBytes } from "./jcs.js";
import {
  checkModelState,
  compileAndValidateWasm,
  getModelActionsMask,
  instantiateCompiledModel,
  replayActionsInWasm,
  runModelVerification,
  stepModel,
} from "./wasm-runtime.js";

export { MAX_CACHED_INSTANCES };

function normalizeBytes(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  return null;
}

async function resolveWasmBytes(payload) {
  if (payload.wasmBytes) {
    const b = normalizeBytes(payload.wasmBytes);
    if (b) return b;
  }
  if (payload.wasmUrl) {
    const res = await fetch(payload.wasmUrl, { cache: "no-store" });
    if (!res.ok) {
      const err = new Error(`Failed to fetch WASM module (${payload.wasmUrl}): HTTP ${res.status}`);
      err.code = "WASM_FETCH_FAILED";
      throw err;
    }
    return new Uint8Array(await res.arrayBuffer());
  }
  const err = new Error("Worker request requires payload.wasmBytes or payload.wasmUrl");
  err.code = "MISSING_WASM_SOURCE";
  throw err;
}

export function createWorkerMessageHandler(
  postMessageFn,
  { maxCachedInstances = MAX_CACHED_INSTANCES } = {}
) {
  // Compiled WebAssembly.Module cache (holds zero Wasm linear memory / FastMemory slots)
  const moduleCache = new Map();
  // Bounded LRU WebAssembly.Instance cache (caps live Wasm linear memories <= maxCachedInstances)
  const instanceCache = new Map();

  function touchLruInstance(key, handle) {
    if (instanceCache.has(key)) {
      instanceCache.delete(key);
    } else {
      while (instanceCache.size >= maxCachedInstances) {
        const oldestKey = instanceCache.keys().next().value;
        if (oldestKey === undefined) break;
        instanceCache.delete(oldestKey);
      }
    }
    if (maxCachedInstances > 0) {
      instanceCache.set(key, handle);
    }
  }

  async function getCompiledModule(cacheKey, explicitBytes, incomingSha, payload) {
    if (cacheKey && moduleCache.has(cacheKey)) {
      const cachedMod = moduleCache.get(cacheKey);
      const shaMatches =
        (incomingSha ? cachedMod.wasmSha256 === incomingSha : true) &&
        (!payload.expectedWasmSha256 || cachedMod.wasmSha256 === payload.expectedWasmSha256);
      if (shaMatches) {
        return cachedMod;
      }
      moduleCache.delete(cacheKey);
    }
    const bytes = explicitBytes || (await resolveWasmBytes(payload));
    const compiled = await compileAndValidateWasm(bytes, {
      expectedSha256: payload.expectedWasmSha256 || null,
    });
    if (cacheKey) {
      moduleCache.set(cacheKey, compiled);
    }
    return compiled;
  }

  async function getModelHandle(payload) {
    const cacheKey = payload.modelKey || payload.wasmUrl || null;
    const explicitBytes = payload.wasmBytes ? normalizeBytes(payload.wasmBytes) : null;

    if (explicitBytes) {
      const incomingSha = await sha256HexFromBytes(explicitBytes);
      if (payload.expectedWasmSha256 && incomingSha !== payload.expectedWasmSha256) {
        const err = new Error(
          `WASM SHA-256 mismatch: expected ${payload.expectedWasmSha256}, got ${incomingSha}`
        );
        err.code = "WASM_DIGEST_MISMATCH";
        throw err;
      }
      if (!payload.freshInstance && cacheKey && instanceCache.has(cacheKey)) {
        const cached = instanceCache.get(cacheKey);
        if (cached.wasmSha256 === incomingSha) {
          touchLruInstance(cacheKey, cached);
          return { handle: cached, cacheHit: true, loadMs: 0 };
        }
        instanceCache.delete(cacheKey);
      }
      const t0 = performance.now();
      const compiled = await getCompiledModule(cacheKey, explicitBytes, incomingSha, payload);
      const handle = await instantiateCompiledModel(compiled);
      const loadMs = Number((performance.now() - t0).toFixed(3));
      if (!payload.freshInstance && cacheKey) {
        touchLruInstance(cacheKey, handle);
      }
      return { handle, cacheHit: false, loadMs };
    }

    if (!payload.freshInstance && cacheKey && instanceCache.has(cacheKey)) {
      const cached = instanceCache.get(cacheKey);
      if (
        !payload.expectedWasmSha256 ||
        cached.wasmSha256 === payload.expectedWasmSha256
      ) {
        touchLruInstance(cacheKey, cached);
        return { handle: cached, cacheHit: true, loadMs: 0 };
      }
      instanceCache.delete(cacheKey);
    }

    const t0 = performance.now();
    const compiled = await getCompiledModule(cacheKey, null, null, payload);
    const handle = await instantiateCompiledModel(compiled);
    const loadMs = Number((performance.now() - t0).toFixed(3));

    if (!payload.freshInstance && cacheKey) {
      touchLruInstance(cacheKey, handle);
    }
    return { handle, cacheHit: false, loadMs };
  }

  return async function handleMessage(msg) {
    const { runId, type, payload = {} } = msg || {};
    const startedAt = performance.now();

    try {
      if (type === "RUN") {
        postMessageFn({
          protocol: WORKER_PROTOCOL_VERSION,
          runId,
          type: "PROGRESS",
          phase: "loading",
          modelKey: payload.modelKey ?? null,
        });

        const { handle, cacheHit, loadMs } = await getModelHandle(payload);

        postMessageFn({
          protocol: WORKER_PROTOCOL_VERSION,
          runId,
          type: "PROGRESS",
          phase: "verifying",
          modelKey: handle.metadata.modelKey,
          cacheHit,
          memoryBeforeBytes: handle.inst.exports.memory.buffer.byteLength,
        });

        const result = await runModelVerification(handle, {
          maxStates: payload.maxStates ?? DEFAULT_MAX_STATES,
          maxEdges: payload.maxEdges ?? DEFAULT_MAX_EDGES,
          maxDepth: payload.maxDepth ?? DEFAULT_MAX_DEPTH,
          outCap: payload.outCap ?? OUT_BUFFER_CAPACITY_BYTES,
        });

        result.volatile.loadMs = loadMs;
        result.volatile.cacheHit = cacheHit;
        result.volatile.cachedInstancesCount = instanceCache.size;
        result.volatile.workerTotalMs = Number((performance.now() - startedAt).toFixed(3));

        postMessageFn({
          protocol: WORKER_PROTOCOL_VERSION,
          runId,
          type: "PROGRESS",
          phase: "finalizing",
          modelKey: handle.metadata.modelKey,
          discoveredStates: result.discoveredStates,
          examinedEdges: result.examinedEdges,
        });

        postMessageFn({
          protocol: WORKER_PROTOCOL_VERSION,
          runId,
          type: "RESULT",
          result,
        });
        return;
      }

      if (type === "REPLAY") {
        postMessageFn({
          protocol: WORKER_PROTOCOL_VERSION,
          runId,
          type: "PROGRESS",
          phase: "replaying",
          modelKey: payload.modelKey ?? null,
        });

        const { handle, cacheHit, loadMs } = await getModelHandle(payload);
        const replay = replayActionsInWasm(handle, {
          initialStateId: payload.initialStateId ?? handle.metadata.initialStateId ?? 0,
          actions: payload.actions ?? [],
        });

        postMessageFn({
          protocol: WORKER_PROTOCOL_VERSION,
          runId,
          type: "RESULT",
          result: {
            ...replay,
            volatile: {
              loadMs,
              cacheHit,
              cachedInstancesCount: instanceCache.size,
              workerTotalMs: Number((performance.now() - startedAt).toFixed(3)),
              memoryAfterBytes: handle.inst.exports.memory.buffer.byteLength,
            },
          },
        });
        return;
      }

      if (type === "METADATA") {
        const { handle, cacheHit, loadMs } = await getModelHandle(payload);
        postMessageFn({
          protocol: WORKER_PROTOCOL_VERSION,
          runId,
          type: "RESULT",
          result: {
            metadata: handle.metadata,
            wasmSha256: handle.wasmSha256,
            wasmBytesLength: handle.wasmBytesLength,
            importsCount: handle.importsCount,
            exportsList: handle.exportsList,
            volatile: {
              loadMs,
              cacheHit,
              cachedInstancesCount: instanceCache.size,
              workerTotalMs: Number((performance.now() - startedAt).toFixed(3)),
              memoryAfterBytes: handle.inst.exports.memory.buffer.byteLength,
            },
          },
        });
        return;
      }

      if (type === "STEP") {
        const { handle } = await getModelHandle(payload);
        const stateId = payload.stateId ?? 0;
        const actionId = payload.actionId;
        const step =
          actionId !== undefined && actionId !== null
            ? stepModel(handle, stateId, actionId)
            : { enabled: true, nextStateId: stateId };
        const targetStateId = step.enabled ? step.nextStateId : stateId;
        const check = checkModelState(handle, targetStateId);
        const mask = getModelActionsMask(handle, targetStateId, handle.metadata.actionOrder);

        postMessageFn({
          protocol: WORKER_PROTOCOL_VERSION,
          runId,
          type: "RESULT",
          result: {
            step,
            stateId: targetStateId,
            check,
            actions: mask,
            volatile: {
              cachedInstancesCount: instanceCache.size,
              workerTotalMs: Number((performance.now() - startedAt).toFixed(3)),
              memoryAfterBytes: handle.inst.exports.memory.buffer.byteLength,
            },
          },
        });
        return;
      }

      const err = new Error(`Unsupported worker command type: ${String(type)}`);
      err.code = "UNKNOWN_WORKER_COMMAND";
      throw err;
    } catch (err) {
      const isWasmTrap = err instanceof WebAssembly.RuntimeError;
      const code =
        err && err.code
          ? err.code
          : isWasmTrap
            ? "WASM_OOM_OR_TRAP"
            : "WORKER_RUNTIME_ERROR";
      postMessageFn({
        protocol: WORKER_PROTOCOL_VERSION,
        runId,
        type: "RESULT",
        result: {
          verdict: VERDICTS.ERROR,
          verifyProofKind: "Unknown",
          terminationReason: code,
          spaceExhausted: false,
          isWasmTrap,
          errorName: err && err.name ? err.name : "Error",
          errorMessage: err && err.message ? err.message : String(err),
          volatile: {
            cachedInstancesCount: instanceCache.size,
            workerTotalMs: Number((performance.now() - startedAt).toFixed(3)),
          },
        },
      });
    }
  };
}

// Auto-bind when executed directly inside a Web Worker global scope
if (typeof self !== "undefined" && typeof self.postMessage === "function") {
  const handler = createWorkerMessageHandler((msg) => self.postMessage(msg));
  self.onmessage = (ev) => {
    handler(ev.data);
  };
}
