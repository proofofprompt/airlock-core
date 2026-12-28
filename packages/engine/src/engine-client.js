// Main-Thread Verification Engine Controller (`EngineClient`).
// Manages dedicated Web Worker lifecycle, main-thread CANCEL via worker.terminate(),
// monotonic runId late-message discard, 5,000 ms wall-time deadline, worker recycling
// above 16 MiB or on any fault/cancel/timeout, and zero-network offline execution.

import {
  DEFAULT_MAX_DEPTH,
  DEFAULT_MAX_EDGES,
  DEFAULT_MAX_STATES,
  DEFAULT_WALL_TIME_MS,
  OUT_BUFFER_CAPACITY_BYTES,
  VERDICTS,
  WORKER_PROTOCOL_VERSION,
  WORKER_RECYCLE_MEMORY_BYTES,
} from "./constants.js";

export class EngineClient {
  constructor(options = {}) {
    this._workerUrl = options.workerUrl || new URL("./worker.js", import.meta.url);
    this._workerFactory =
      options.workerFactory ||
      ((url) => new Worker(url, { type: "module" }));
    this._modelsBaseUrl = options.modelsBaseUrl || null;
    this._manifest = options.manifest || null;
    this._defaultWallTimeMs = options.defaultWallTimeMs ?? DEFAULT_WALL_TIME_MS;
    this._defaultMaxStates = options.defaultMaxStates ?? DEFAULT_MAX_STATES;
    this._defaultMaxEdges = options.defaultMaxEdges ?? DEFAULT_MAX_EDGES;
    this._defaultMaxDepth = options.defaultMaxDepth ?? DEFAULT_MAX_DEPTH;
    this._recycleMemoryBytes = options.recycleMemoryBytes ?? WORKER_RECYCLE_MEMORY_BYTES;

    this._preloadedBytes = new Map();
    if (options.preloadedModels) {
      for (const [k, v] of Object.entries(options.preloadedModels)) {
        this.preloadModelBytes(k, v);
      }
    }

    this._worker = null;
    this._nextRunId = 0;
    this._active = null; // { runId, type, resolve, timer, onProgress, startedAt }
    this._stats = {
      spawned: 0,
      terminated: 0,
      recycled: 0,
      runsCompleted: 0,
      lateMessagesDiscarded: 0,
    };
  }

  setManifest(manifest) {
    this._manifest = manifest;
  }

  preloadModelBytes(modelKey, wasmBytes) {
    const view =
      wasmBytes instanceof ArrayBuffer
        ? new Uint8Array(wasmBytes)
        : ArrayBuffer.isView(wasmBytes)
          ? new Uint8Array(wasmBytes.buffer, wasmBytes.byteOffset, wasmBytes.byteLength)
          : new Uint8Array(wasmBytes);
    const copy = new Uint8Array(view.byteLength);
    copy.set(view);
    this._preloadedBytes.set(modelKey, copy);
  }

  hasPreloadedModel(modelKey) {
    return this._preloadedBytes.has(modelKey);
  }

  getStats() {
    return {
      ...this._stats,
      activeWorkers: this._worker ? 1 : 0,
      hasActiveRun: this._active !== null,
      activeRunId: this._active ? this._active.runId : null,
    };
  }

  _resolveModelPayload(options) {
    const modelKey = options.modelKey || null;
    let wasmBytes = options.wasmBytes || null;
    let wasmUrl = options.wasmUrl || null;
    let expectedWasmSha256 = options.expectedWasmSha256 || null;

    if (!wasmBytes && modelKey && this._preloadedBytes.has(modelKey)) {
      // Clone slice so preloaded cache remains reusable even if transferred/cloned
      wasmBytes = this._preloadedBytes.get(modelKey).slice();
    }

    if (this._manifest && Array.isArray(this._manifest.models) && modelKey) {
      const entry = this._manifest.models.find((m) => m.modelKey === modelKey);
      if (entry) {
        if (!expectedWasmSha256 && !options.skipDigestCheck) {
          expectedWasmSha256 = entry.wasmSha256;
        }
        if (!wasmBytes && !wasmUrl) {
          wasmUrl = this._modelsBaseUrl
            ? new URL(entry.wasmPath, this._modelsBaseUrl).href
            : entry.wasmPath;
        }
      }
    }

    if (!wasmBytes && !wasmUrl) {
      throw new Error(
        `Cannot resolve WASM source for modelKey="${modelKey}". Provide wasmBytes, wasmUrl, preloadModelBytes(), or a manifest.`
      );
    }

    return { modelKey, wasmBytes, wasmUrl, expectedWasmSha256 };
  }

  _ensureWorker() {
    if (this._worker) return this._worker;
    const worker = this._workerFactory(this._workerUrl);
    this._stats.spawned += 1;

    worker.onmessage = (ev) => {
      this._handleWorkerMessage(worker, ev.data);
    };
    worker.onerror = (ev) => {
      this._handleWorkerError(worker, ev);
    };

    this._worker = worker;
    return worker;
  }

  _terminateWorker(countAsRecycle = false) {
    if (!this._worker) return;
    const w = this._worker;
    this._worker = null;
    w.onmessage = null;
    w.onerror = null;
    try {
      w.terminate();
    } catch {
      // ignore termination errors on already-dead workers
    }
    this._stats.terminated += 1;
    if (countAsRecycle) {
      this._stats.recycled += 1;
    }
  }

  _handleWorkerMessage(sourceWorker, msg) {
    if (!msg || typeof msg !== "object") return;
    // Monotonic runId late-message discard: ignore any message from a stale worker or stale runId
    if (
      sourceWorker !== this._worker ||
      !this._active ||
      msg.runId !== this._active.runId
    ) {
      this._stats.lateMessagesDiscarded += 1;
      return;
    }

    if (msg.type === "PROGRESS") {
      if (typeof this._active.onProgress === "function") {
        try {
          this._active.onProgress(msg);
        } catch {
          // progress listener errors must never break verification lifecycle
        }
      }
      return;
    }

    if (msg.type === "RESULT") {
      const active = this._active;
      this._active = null;
      if (active.timer !== null) {
        clearTimeout(active.timer);
      }
      this._stats.runsCompleted += 1;

      const result = msg.result || {
        verdict: VERDICTS.ERROR,
        terminationReason: "EMPTY_WORKER_RESULT",
        spaceExhausted: false,
      };
      const wallMs = Number((performance.now() - active.startedAt).toFixed(3));
      const memAfter = result.volatile?.memoryAfterBytes ?? 0;
      const shouldRecycle =
        result.verdict === VERDICTS.ERROR ||
        result.isWasmTrap === true ||
        memAfter > this._recycleMemoryBytes;

      if (shouldRecycle) {
        this._terminateWorker(true);
      }

      active.resolve({
        ...result,
        runId: active.runId,
        volatile: {
          ...(result.volatile || {}),
          mainThreadWallMs: wallMs,
          workerRecycledAfterRun: shouldRecycle,
        },
      });
    }
  }

  _handleWorkerError(sourceWorker, ev) {
    const errMsg = ev && ev.message ? ev.message : "Unhandled Web Worker error";
    const isCurrent = sourceWorker === this._worker;
    if (isCurrent) {
      this._terminateWorker(true);
    }
    if (!this._active || !isCurrent) return;

    const active = this._active;
    this._active = null;
    if (active.timer !== null) {
      clearTimeout(active.timer);
    }
    const wallMs = Number((performance.now() - active.startedAt).toFixed(3));
    active.resolve({
      runId: active.runId,
      verdict: VERDICTS.ERROR,
      verifyProofKind: "Unknown",
      terminationReason: "WORKER_CRASH",
      spaceExhausted: false,
      errorMessage: errMsg,
      volatile: {
        mainThreadWallMs: wallMs,
        workerRecycledAfterRun: true,
      },
    });
  }

  _dispatch(type, payload, { timeoutMs = this._defaultWallTimeMs, onProgress = null } = {}) {
    // If another run is already active, cancel it first so there is never an ambiguous concurrent run.
    if (this._active) {
      this.cancel("SUPERSEDED_BY_NEW_RUN");
    }

    const runId = ++this._nextRunId;
    const worker = this._ensureWorker();
    const startedAt = performance.now();

    return new Promise((resolve) => {
      let timer = null;
      if (typeof timeoutMs === "number" && Number.isFinite(timeoutMs) && timeoutMs > 0) {
        timer = setTimeout(() => {
          if (!this._active || this._active.runId !== runId) return;
          this._active = null;
          this._terminateWorker(true);
          const wallMs = Number((performance.now() - startedAt).toFixed(3));
          resolve({
            runId,
            verdict: VERDICTS.INCONCLUSIVE,
            verifyProofKind: "Bounded",
            terminationReason: "WALL_TIME_TIMEOUT",
            spaceExhausted: false,
            timeoutMs,
            volatile: {
              mainThreadWallMs: wallMs,
              workerRecycledAfterRun: true,
            },
          });
        }, timeoutMs);
      }

      this._active = { runId, type, resolve, timer, onProgress, startedAt };
      worker.postMessage({
        protocol: WORKER_PROTOCOL_VERSION,
        runId,
        type,
        payload,
      });
    });
  }

  cancel(reason = "USER_CANCELLED") {
    if (!this._active) return false;
    const active = this._active;
    this._active = null;
    if (active.timer !== null) {
      clearTimeout(active.timer);
    }
    this._terminateWorker(true);
    const wallMs = Number((performance.now() - active.startedAt).toFixed(3));
    active.resolve({
      runId: active.runId,
      verdict: VERDICTS.CANCELLED,
      verifyProofKind: "Unknown",
      terminationReason: reason,
      spaceExhausted: false,
      volatile: {
        mainThreadWallMs: wallMs,
        workerRecycledAfterRun: true,
      },
    });
    return true;
  }

  runVerification(options = {}) {
    const resolved = this._resolveModelPayload(options);
    return this._dispatch(
      "RUN",
      {
        ...resolved,
        maxStates: options.maxStates ?? this._defaultMaxStates,
        maxEdges: options.maxEdges ?? this._defaultMaxEdges,
        maxDepth: options.maxDepth ?? this._defaultMaxDepth,
        outCap: options.outCap ?? OUT_BUFFER_CAPACITY_BYTES,
        freshInstance: Boolean(options.freshInstance),
      },
      {
        timeoutMs: options.timeoutMs ?? this._defaultWallTimeMs,
        onProgress: options.onProgress ?? null,
      }
    );
  }

  replayWitness(options = {}) {
    const resolved = this._resolveModelPayload(options);
    return this._dispatch(
      "REPLAY",
      {
        ...resolved,
        initialStateId: options.initialStateId,
        actions: options.actions || [],
      },
      {
        timeoutMs: options.timeoutMs ?? this._defaultWallTimeMs,
        onProgress: options.onProgress ?? null,
      }
    );
  }

  getModelMetadata(options = {}) {
    const resolved = this._resolveModelPayload(options);
    return this._dispatch("METADATA", resolved, {
      timeoutMs: options.timeoutMs ?? this._defaultWallTimeMs,
    });
  }

  stepInteractive(options = {}) {
    const resolved = this._resolveModelPayload(options);
    return this._dispatch(
      "STEP",
      {
        ...resolved,
        stateId: options.stateId ?? 0,
        actionId: options.actionId ?? null,
      },
      {
        timeoutMs: options.timeoutMs ?? this._defaultWallTimeMs,
      }
    );
  }

  dispose() {
    this.cancel("CLIENT_DISPOSED");
    this._terminateWorker(false);
  }
}
