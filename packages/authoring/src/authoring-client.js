/**
 * Airlock Nine Mode B Main-Thread Authoring Client & Tier-2 Cache Manager (`authoring-client.js`).
 *
 * Responsibilities:
 * 1. On-demand Tier-2 installer & Cache Storage state machine:
 *    `NOT_INSTALLED` | `DOWNLOADING` | `VERIFYING` | `OFFLINE_READY` | `UNSUPPORTED_DEVICE` | `ERROR`
 *    - Never preloads on mobile or unsupported devices (`UNSUPPORTED_DEVICE`, 0 bytes downloaded).
 *    - Downloads `browser-compiler.wasm` + `stdlib-verify-v0.0.24.vfs` with byte progress,
 *      verifies pinned SHA-256 digests via WebCrypto, and commits atomically to Cache Storage.
 * 2. Dedicated Web Worker lifecycle:
 *    - Lazy spawn & SHA-256 verified init.
 *    - Active `cancel()` via immediate `worker.terminate()`.
 *    - Monotonic `runId` late-message strict discard.
 *    - Bounded one-time cold-init timeout (`60,000 ms` default) separated from the per-run
 *      compile+verify wall-time deadline (`25,000 ms` VFS / `5,000 ms` standalone) via `worker.terminate()`.
 *    - Automatic worker disposal & clean respawn after any fault, trap, timeout, cancel,
 *      or linear memory watermark breach (`> 400 MiB` VFS / `> 64 MiB` standalone).
 */

import { ARTIFACT_PINS, MODE_B_LIMITS, resolveModeBLimits } from "./limits.js";
import { detectAuthoringCapabilities } from "./capabilities.js";
import { inspectBloodSource } from "./model-inspector.js";
import { sha256Hex } from "./compiler-core.js";

export const INSTALL_STATES = Object.freeze({
  NOT_INSTALLED: "NOT_INSTALLED",
  DOWNLOADING: "DOWNLOADING",
  VERIFYING: "VERIFYING",
  OFFLINE_READY: "OFFLINE_READY",
  UNSUPPORTED_DEVICE: "UNSUPPORTED_DEVICE",
  ERROR: "ERROR",
});

const EXECUTION_START_PHASES = new Set([
  "COMPILER_READY",
  "COMPILING_WITH_PKG_VERIFY",
  "COMPILING_STANDALONE",
  "EXPLORED",
]);

async function readResponseWithProgress(resp, onChunk) {
  if (!resp.body || typeof resp.body.getReader !== "function") {
    const buf = new Uint8Array(await resp.arrayBuffer());
    if (onChunk) onChunk(buf.byteLength, buf.byteLength);
    return buf;
  }
  const contentLength = Number(resp.headers && resp.headers.get("content-length")) || 0;
  const reader = resp.body.getReader();
  const chunks = [];
  let loaded = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      chunks.push(value);
      loaded += value.byteLength;
      if (onChunk) onChunk(loaded, contentLength);
    }
  }
  const merged = new Uint8Array(loaded);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return merged;
}

export class AuthoringClient {
  constructor(options = {}) {
    const o = options && typeof options === "object" ? options : {};
    this.wasmUrl = o.wasmUrl || "./assets/authoring/browser-compiler.wasm";
    this.vfsUrl = o.vfsUrl || "./assets/authoring/stdlib-verify-v0.0.24.vfs";
    this.expectedWasmSha256 =
      o.expectedWasmSha256 !== undefined
        ? o.expectedWasmSha256
        : ARTIFACT_PINS.compilerWasm.acceptedSha256s;
    this.expectedVfsSha256 =
      o.expectedVfsSha256 !== undefined ? o.expectedVfsSha256 : ARTIFACT_PINS.vfsPack.sha256;
    this.cacheName = o.cacheName || ARTIFACT_PINS.cacheName;
    this.workerUrl = o.workerUrl || new URL("./authoring-worker.js", import.meta.url);
    this.workerFactory =
      typeof o.workerFactory === "function"
        ? o.workerFactory
        : () => new Worker(this.workerUrl, { type: "module" });
    this.fetchImpl = typeof o.fetchImpl === "function" ? o.fetchImpl : (...a) => globalThis.fetch(...a);
    this.cachesImpl = o.cachesImpl !== undefined ? o.cachesImpl : globalThis.caches || null;
    this.capabilityOptions = o.capabilityOptions || {};
    this.onStateChange = typeof o.onStateChange === "function" ? o.onStateChange : null;

    this.capabilities = detectAuthoringCapabilities(this.capabilityOptions);
    this.installState = this.capabilities.supported
      ? INSTALL_STATES.NOT_INSTALLED
      : INSTALL_STATES.UNSUPPORTED_DEVICE;
    this.installError = this.capabilities.supported ? null : this.capabilities.explanation;
    this.installProgress = { loadedBytes: 0, totalBytes: 0, percent: 0, file: null };

    this._worker = null;
    this._workerInitialized = false;
    this._workerHasUsedVfs = false;
    this._compilerMeta = null;
    this._runCounter = 0;
    this._activeRun = null;

    this.stats = {
      workersSpawned: 0,
      workersTerminated: 0,
      runsStarted: 0,
      runsCompleted: 0,
      runsCancelled: 0,
      runsTimedOut: 0,
      discardedLateMessages: 0,
      recyclesForFault: 0,
      recyclesForMemory: 0,
    };
  }

  getCapabilities() {
    return this.capabilities;
  }

  getInstallState() {
    return {
      state: this.installState,
      error: this.installError,
      progress: { ...this.installProgress },
      capabilities: this.capabilities,
      compilerMeta: this._compilerMeta,
      cacheName: this.cacheName,
    };
  }

  _setInstallState(state, error = null) {
    this.installState = state;
    this.installError = error;
    if (this.onStateChange) {
      this.onStateChange(this.getInstallState());
    }
  }

  /**
   * Check whether verified Tier-2 compiler & VFS blobs are already cached offline.
   */
  async checkInstalled() {
    this.capabilities = detectAuthoringCapabilities(this.capabilityOptions);
    if (!this.capabilities.supported) {
      this._setInstallState(INSTALL_STATES.UNSUPPORTED_DEVICE, this.capabilities.explanation);
      return false;
    }
    if (!this.cachesImpl) {
      this._setInstallState(INSTALL_STATES.NOT_INSTALLED, null);
      return false;
    }

    try {
      await this._pruneStaleTier2Caches();
      const cache = await this.cachesImpl.open(this.cacheName);
      const [wResp, vResp] = await Promise.all([
        cache.match(this.wasmUrl, { ignoreSearch: true }),
        cache.match(this.vfsUrl, { ignoreSearch: true }),
      ]);
      if (!wResp || !vResp) {
        if (wResp || vResp) {
          await this.cachesImpl.delete(this.cacheName);
        }
        this._setInstallState(INSTALL_STATES.NOT_INSTALLED, null);
        return false;
      }

      this._setInstallState(INSTALL_STATES.VERIFYING, null);
      const [wBytes, vBytes] = await Promise.all([
        wResp.arrayBuffer().then((b) => new Uint8Array(b)),
        vResp.arrayBuffer().then((b) => new Uint8Array(b)),
      ]);
      const [wSha, vSha] = await Promise.all([sha256Hex(wBytes), sha256Hex(vBytes)]);
      const wasmMatches = !this.expectedWasmSha256
        ? true
        : Array.isArray(this.expectedWasmSha256)
          ? this.expectedWasmSha256.includes(wSha)
          : wSha === this.expectedWasmSha256;
      if (!wasmMatches || (this.expectedVfsSha256 && vSha !== this.expectedVfsSha256)) {
        await this.cachesImpl.delete(this.cacheName);
        this._setInstallState(
          INSTALL_STATES.ERROR,
          "Cached Tier-2 compiler artifacts failed SHA-256 verification and were purged."
        );
        return false;
      }

      this._setInstallState(INSTALL_STATES.OFFLINE_READY, null);
      return true;
    } catch (err) {
      this._setInstallState(
        INSTALL_STATES.ERROR,
        String(err && err.message ? err.message : err)
      );
      return false;
    }
  }

  /**
   * On-demand Tier-2 desktop opt-in installer.
   * Downloads `browser-compiler.wasm` + `stdlib-verify-v0.0.24.vfs`, verifies SHA-256 digests,
   * and writes atomically to Cache Storage.
   */
  async install({ onProgress = null } = {}) {
    this.capabilities = detectAuthoringCapabilities(this.capabilityOptions);
    if (!this.capabilities.supported) {
      this._setInstallState(INSTALL_STATES.UNSUPPORTED_DEVICE, this.capabilities.explanation);
      return this.getInstallState();
    }

    const totalExpected =
      ARTIFACT_PINS.compilerWasm.rawBytes + ARTIFACT_PINS.vfsPack.rawBytes;
    this.installProgress = {
      loadedBytes: 0,
      totalBytes: totalExpected,
      percent: 0,
      file: ARTIFACT_PINS.compilerWasm.file,
    };
    this._setInstallState(INSTALL_STATES.DOWNLOADING, null);

    try {
      const report = (loadedBytes, file) => {
        const pct = Math.min(100, Math.round((loadedBytes / totalExpected) * 100));
        this.installProgress = { loadedBytes, totalBytes: totalExpected, percent: pct, file };
        if (onProgress) onProgress({ ...this.installProgress });
      };

      const wasmResp = await this.fetchImpl(this.wasmUrl, { cache: "no-store" });
      if (!wasmResp || !wasmResp.ok) {
        throw new Error(
          `Failed to download compiler WASM (${wasmResp ? wasmResp.status : "NETWORK_ERROR"})`
        );
      }
      const wasmBytes = await readResponseWithProgress(wasmResp, (loaded) => {
        report(loaded, ARTIFACT_PINS.compilerWasm.file);
      });

      const vfsResp = await this.fetchImpl(this.vfsUrl, { cache: "no-store" });
      if (!vfsResp || !vfsResp.ok) {
        throw new Error(
          `Failed to download std/verify VFS pack (${vfsResp ? vfsResp.status : "NETWORK_ERROR"})`
        );
      }
      const vfsBytes = await readResponseWithProgress(vfsResp, (loaded) => {
        report(wasmBytes.byteLength + loaded, ARTIFACT_PINS.vfsPack.file);
      });

      this._setInstallState(INSTALL_STATES.VERIFYING, null);

      const [wasmSha, vfsSha] = await Promise.all([sha256Hex(wasmBytes), sha256Hex(vfsBytes)]);
      const wasmMatches = !this.expectedWasmSha256
        ? true
        : Array.isArray(this.expectedWasmSha256)
          ? this.expectedWasmSha256.includes(wasmSha)
          : wasmSha === this.expectedWasmSha256;
      if (!wasmMatches) {
        throw new Error(
          `Compiler WASM SHA-256 verification failed: expected=${Array.isArray(this.expectedWasmSha256) ? this.expectedWasmSha256.join("|") : this.expectedWasmSha256}, actual=${wasmSha}`
        );
      }
      if (this.expectedVfsSha256 && vfsSha !== this.expectedVfsSha256) {
        throw new Error(
          `VFS pack SHA-256 verification failed: expected=${this.expectedVfsSha256}, actual=${vfsSha}`
        );
      }

      if (this.cachesImpl) {
        try {
          const cache = await this.cachesImpl.open(this.cacheName);
          await cache.put(
            this.wasmUrl,
            new Response(wasmBytes, {
              status: 200,
              headers: { "Content-Type": "application/wasm" },
            })
          );
          await cache.put(
            this.vfsUrl,
            new Response(vfsBytes, {
              status: 200,
              headers: { "Content-Type": "application/octet-stream" },
            })
          );
          await this._pruneStaleTier2Caches();
        } catch (cacheErr) {
          try {
            await this.cachesImpl.delete(this.cacheName);
          } catch {
            // Best-effort cleanup of partial write
          }
          throw cacheErr;
        }
      }

      this.installProgress = {
        loadedBytes: wasmBytes.byteLength + vfsBytes.byteLength,
        totalBytes: wasmBytes.byteLength + vfsBytes.byteLength,
        percent: 100,
        file: null,
      };
      this._setInstallState(INSTALL_STATES.OFFLINE_READY, null);
      return this.getInstallState();
    } catch (err) {
      const msg = String(err && err.message ? err.message : err);
      this._setInstallState(INSTALL_STATES.ERROR, msg);
      return this.getInstallState();
    }
  }

  /**
   * Remove superseded al9-authoring-tier2-* caches so application updates never
   * leave incompatible compiler/VFS binaries in Cache Storage.
   */
  async _pruneStaleTier2Caches() {
    if (!this.cachesImpl || typeof this.cachesImpl.keys !== "function") return;
    try {
      const names = await this.cachesImpl.keys();
      await Promise.all(
        names
          .filter((n) => n.startsWith("al9-authoring-tier2-") && n !== this.cacheName)
          .map((n) => this.cachesImpl.delete(n))
      );
    } catch {
      // Non-fatal in constrained storage environments
    }
  }

  /**
   * Remove Tier-2 Cache Storage artifacts and terminate any active worker.
   */
  async uninstall() {
    this._terminateWorker("uninstall");
    if (this.cachesImpl) {
      try {
        await this.cachesImpl.delete(this.cacheName);
      } catch {
        // Ignore storage errors on uninstall
      }
    }
    this._compilerMeta = null;
    this.installProgress = { loadedBytes: 0, totalBytes: 0, percent: 0, file: null };
    this._setInstallState(
      this.capabilities.supported ? INSTALL_STATES.NOT_INSTALLED : INSTALL_STATES.UNSUPPORTED_DEVICE,
      this.capabilities.supported ? null : this.capabilities.explanation
    );
  }

  _spawnWorker() {
    if (this._worker) return this._worker;
    const w = this.workerFactory();
    this._worker = w;
    this._workerInitialized = false;
    this._workerHasUsedVfs = false;
    this.stats.workersSpawned += 1;

    w.onmessage = (event) => this._handleWorkerMessage(w, event.data);
    w.onerror = (errEvent) => this._handleWorkerCrash(w, errEvent);
    return w;
  }

  _terminateWorker(reason = "dispose") {
    if (!this._worker) return;
    const w = this._worker;
    this._worker = null;
    this._workerInitialized = false;
    this._workerHasUsedVfs = false;
    try {
      w.onmessage = null;
      w.onerror = null;
      w.terminate();
    } catch {
      // Ignore already-terminated worker
    }
    this.stats.workersTerminated += 1;
    if (reason === "fault") this.stats.recyclesForFault += 1;
    if (reason === "memory") this.stats.recyclesForMemory += 1;
  }

  _handleWorkerCrash(worker, errEvent) {
    if (worker !== this._worker) {
      this.stats.discardedLateMessages += 1;
      return;
    }
    const message =
      (errEvent && errEvent.message) ||
      (errEvent && errEvent.error && errEvent.error.message) ||
      "Dedicated authoring worker crashed unexpectedly.";
    this._terminateWorker("fault");

    if (this._activeRun) {
      const pending = this._activeRun;
      this._clearActiveRun();
      pending.resolve({
        runId: pending.runId,
        verdict: "ERROR",
        terminationReason: "WORKER_CRASH",
        counts: { discovered: 0, examinedEdges: 0, maxDepth: 0, vmSteps: 0 },
        witness: null,
        diagnostics: {
          stage: "worker",
          code: "WORKER_CRASH",
          item: "authoring-worker",
          diagCount: 1,
          line: 0,
          col: 0,
          span: null,
          message,
        },
        workerRecycled: true,
        compiler: this._compilerMeta,
      });
    }
  }

  _handleWorkerMessage(worker, msg) {
    if (!msg || typeof msg !== "object") return;
    // Strict monotonic runId & active worker check — discard any late messages!
    if (
      worker !== this._worker ||
      !this._activeRun ||
      msg.runId !== this._activeRun.runId
    ) {
      this.stats.discardedLateMessages += 1;
      return;
    }

    const pending = this._activeRun;

    if (msg.type === "PROGRESS") {
      if (
        pending.phase === "COLD_INIT" &&
        EXECUTION_START_PHASES.has(msg.phase)
      ) {
        this._workerInitialized = true;
        if (msg.compiler) {
          this._compilerMeta = msg.compiler;
        }
        this._transitionToExecutionTimer(pending);
      }
      if (pending.onProgress) {
        pending.onProgress({
          runId: msg.runId,
          phase: msg.phase,
          discovered: msg.discovered || 0,
          examinedEdges: msg.examinedEdges || 0,
          depth: msg.depth || 0,
        });
      }
      return;
    }

    if (msg.type === "INIT_OK") {
      this._workerInitialized = true;
      this._compilerMeta = msg.compiler;
      this._clearActiveRun();
      pending.resolve({ ok: true, compiler: msg.compiler });
      return;
    }

    if (msg.type === "INIT_ERROR") {
      this._clearActiveRun();
      this._terminateWorker("fault");
      pending.resolve({ ok: false, code: msg.code, error: msg.error });
      return;
    }

    if (msg.type === "RESULT") {
      this._clearActiveRun();
      const result = msg.result || {
        verdict: "ERROR",
        terminationReason: "EMPTY_WORKER_RESULT",
        counts: { discovered: 0, examinedEdges: 0, maxDepth: 0, vmSteps: 0 },
        witness: null,
      };
      if (result.compiler) {
        this._workerInitialized = true;
        this._compilerMeta = result.compiler;
      }

      // Automatic worker disposal after any fault/trap or memory threshold breach
      let workerRecycled = false;
      if (pending.useVfs) {
        this._workerHasUsedVfs = true;
      }
      const vfsProfile = pending.useVfs || this._workerHasUsedVfs;
      const afterMem = (result.memory && result.memory.afterBytes) || 0;
      const recycleMemThreshold = vfsProfile
        ? pending.limits.recycleVfsAboveBytes
        : pending.limits.recycleStandaloneAboveBytes;

      if (result.verdict === "ERROR" || result.workerMustRecycle) {
        this._terminateWorker("fault");
        workerRecycled = true;
      } else if (afterMem > recycleMemThreshold) {
        this._terminateWorker("memory");
        workerRecycled = true;
      }

      this.stats.runsCompleted += 1;
      pending.resolve({
        ...result,
        runId: pending.runId,
        replayReport: msg.replayReport || null,
        workerRecycled,
      });
    }
  }

  _clearActiveRun() {
    if (!this._activeRun) return;
    if (this._activeRun.timer) {
      clearTimeout(this._activeRun.timer);
      this._activeRun.timer = null;
    }
    this._activeRun = null;
  }

  _startColdInitTimer(pending) {
    if (pending.timer) {
      clearTimeout(pending.timer);
    }
    pending.phase = "COLD_INIT";
    pending.timer = setTimeout(() => {
      if (!this._activeRun || this._activeRun.runId !== pending.runId) return;
      this._clearActiveRun();
      this._terminateWorker("fault");
      this.stats.runsTimedOut += 1;
      pending.resolve({
        runId: pending.runId,
        verdict: "INCONCLUSIVE",
        terminationReason: "COLD_INIT_TIMEOUT",
        counts: { discovered: 0, examinedEdges: 0, maxDepth: 0, vmSteps: 0 },
        witness: null,
        diagnostics: {
          stage: "timeout",
          code: "COLD_INIT_TIMEOUT",
          item: pending.entry,
          diagCount: 1,
          line: 0,
          col: 0,
          span: null,
          message: `Mode B worker cold-initialization timeout (${pending.coldInitTimeoutMs} ms) expired; dedicated Web Worker terminated cleanly.`,
        },
        workerRecycled: true,
        modelInfo: pending.modelInfo,
        compiler: this._compilerMeta,
      });
    }, pending.coldInitTimeoutMs);
  }

  _transitionToExecutionTimer(pending) {
    if (pending.timer) {
      clearTimeout(pending.timer);
    }
    pending.phase = "EXECUTING";
    pending.executionStartedAt = performance.now();
    pending.timer = setTimeout(() => {
      if (!this._activeRun || this._activeRun.runId !== pending.runId) return;
      this._clearActiveRun();
      this._terminateWorker("fault");
      this.stats.runsTimedOut += 1;
      pending.resolve({
        runId: pending.runId,
        verdict: "INCONCLUSIVE",
        terminationReason: "WALL_TIME_TIMEOUT",
        counts: { discovered: 0, examinedEdges: 0, maxDepth: 0, vmSteps: 0 },
        witness: null,
        diagnostics: {
          stage: "timeout",
          code: "WALL_TIME_TIMEOUT",
          item: pending.entry,
          diagCount: 1,
          line: 0,
          col: 0,
          span: null,
          message: `Mode B wall-time deadline (${pending.deadlineMs} ms) expired; dedicated Web Worker terminated cleanly.`,
        },
        workerRecycled: true,
        modelInfo: pending.modelInfo,
        compiler: this._compilerMeta,
      });
    }, pending.deadlineMs);
  }

  /**
   * Immediately terminate the active authoring worker (`CANCEL` protocol).
   * Resolves the in-flight run promise with `CANCELLED` (never `PASS`).
   */
  cancel() {
    if (!this._activeRun) {
      return false;
    }
    const pending = this._activeRun;
    this._clearActiveRun();
    this._terminateWorker("cancel");
    this.stats.runsCancelled += 1;

    pending.resolve({
      runId: pending.runId,
      verdict: "CANCELLED",
      terminationReason: "USER_CANCELLED",
      counts: { discovered: 0, examinedEdges: 0, maxDepth: 0, vmSteps: 0 },
      witness: null,
      diagnostics: {
        stage: "cancel",
        code: "USER_CANCELLED",
        item: pending.entry || "authoring-worker",
        diagCount: 0,
        line: 0,
        col: 0,
        span: null,
        message: "Verification cancelled by user; dedicated Web Worker terminated immediately.",
      },
      workerRecycled: true,
      compiler: this._compilerMeta,
    });
    return true;
  }

  /**
   * Execute a Blood source verification run in the isolated Mode B Web Worker.
   */
  async run(source, options = {}) {
    if (!this.capabilities.supported) {
      return {
        runId: ++this._runCounter,
        verdict: "ERROR",
        terminationReason: "UNSUPPORTED_DEVICE",
        counts: { discovered: 0, examinedEdges: 0, maxDepth: 0, vmSteps: 0 },
        witness: null,
        diagnostics: {
          stage: "capability_gate",
          code: this.capabilities.reasonCode,
          item: "authoring-client",
          diagCount: 1,
          line: 0,
          col: 0,
          span: null,
          message: this.capabilities.explanation,
        },
        workerRecycled: false,
      };
    }

    // Cancel any existing overlapping run before starting the new monotonic runId
    if (this._activeRun) {
      this.cancel();
    }

    const o = options && typeof options === "object" ? options : {};
    const limits = resolveModeBLimits(o.limits || {});
    const modelInfo = inspectBloodSource(source);
    const useVfs =
      limits.forceVfs === true || (limits.forceVfs !== false && modelInfo.needsStdVfs);

    const coldInitTimeoutMs =
      typeof o.coldInitTimeoutMs === "number" && o.coldInitTimeoutMs > 0
        ? o.coldInitTimeoutMs
        : limits.coldInitTimeoutMs;

    const deadlineMs =
      typeof o.wallTimeDeadlineMs === "number" && o.wallTimeDeadlineMs > 0
        ? o.wallTimeDeadlineMs
        : useVfs
          ? limits.vfsDeadlineMs
          : limits.standaloneDeadlineMs;

    const runId = ++this._runCounter;
    this.stats.runsStarted += 1;
    const worker = this._spawnWorker();
    const isWarmWorker = this._workerInitialized;

    return new Promise((resolve) => {
      const pending = {
        runId,
        resolve,
        timer: null,
        phase: isWarmWorker ? "EXECUTING" : "COLD_INIT",
        coldInitTimeoutMs,
        deadlineMs,
        executionStartedAt: null,
        onProgress: typeof o.onProgress === "function" ? o.onProgress : null,
        limits,
        useVfs,
        modelInfo,
        entry: o.entry || modelInfo.entry,
      };

      this._activeRun = pending;
      if (isWarmWorker) {
        this._transitionToExecutionTimer(pending);
      } else {
        this._startColdInitTimer(pending);
      }

      worker.postMessage({
        type: o.mode === "REPLAY" ? "REPLAY" : "RUN",
        runId,
        source,
        entry: o.entry || null,
        limits,
        expected: o.expected || null,
        wasmUrl: this.wasmUrl,
        expectedWasmSha256: this.expectedWasmSha256,
        vfsUrl: this.vfsUrl,
        expectedVfsSha256: this.expectedVfsSha256,
        cacheName: this.cacheName,
      });
    });
  }

  /**
   * Independent local recompilation replay for Mode B evidence verification.
   */
  async replay({
    source,
    expected = null,
    limits = {},
    onProgress = null,
    wallTimeDeadlineMs = null,
    coldInitTimeoutMs = null,
  }) {
    return this.run(source, {
      mode: "REPLAY",
      expected,
      limits,
      onProgress,
      wallTimeDeadlineMs,
      coldInitTimeoutMs,
    });
  }

  dispose() {
    if (this._activeRun) {
      this.cancel();
    }
    this._terminateWorker("dispose");
  }
}

export { MODE_B_LIMITS, ARTIFACT_PINS };
