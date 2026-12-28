/**
 * Evidence-backed Mode B operational limits and pinned artifact metadata
 * for Airlock's Browser-Native Blood Authoring Runtime (@al9/authoring).
 *
 * Every limit below is grounded in empirical browser and BIR VM measurements.
 */

export const ARTIFACT_PINS = Object.freeze({
  schema: "al9.authoring-manifest.v1",
  abi: "an-r02-compiler-v1",
  bloodVersion: "0.0.24",
  bloodCommit: "41b020de0f8213cccfbd1d538d937ca0eb4b9c1a",
  verifyVersion: "0.1.0",
  optimization: "--opt 3",
  cacheName: "al9-authoring-tier2-v0.0.24-07ccfe85",
  compilerWasm: Object.freeze({
    file: "browser-compiler.wasm",
    rawBytes: 24701681,
    gzip9Bytes: 8256236,
    sha256: "07ccfe85b996051dd418d94426f9c3518293e40fc48eb09aee9a7a3e382d61ee",
    sha256ByHost: Object.freeze({
      "macos-arm64": "07ccfe85b996051dd418d94426f9c3518293e40fc48eb09aee9a7a3e382d61ee",
      "linux-x86_64": "2472645e6ce902212c82c8807036b0593f6b4a72a34cb3fca8732bfdb13b3fc0",
    }),
    acceptedSha256s: Object.freeze([
      "07ccfe85b996051dd418d94426f9c3518293e40fc48eb09aee9a7a3e382d61ee",
      "2472645e6ce902212c82c8807036b0593f6b4a72a34cb3fca8732bfdb13b3fc0",
    ]),
    hostImportsCount: 0,
    cStubsCount: 0,
  }),
  vfsPack: Object.freeze({
    file: "stdlib-verify-v0.0.24.vfs",
    format: "AL9VFS1",
    rawBytes: 12128181,
    gzip9Bytes: 2793168,
    sha256: "8cdaba3c28836fafe4186f1ca9e7dce1fffc8a480545c66f5b21f8694967e5df",
    totalFiles: 404,
    stdFiles: 387,
    verifyFiles: 17,
  }),
});

export const MODE_B_LIMITS = Object.freeze({
  /** Maximum UTF-8 source length accepted pre-flight before WASM allocation (256 KiB). */
  maxSourceBytes: 262144,

  /** Default reachable-state exploration cap in BIR Bytecode VM mode. */
  maxStates: 2000,
  /** Fast interactive preset state cap. */
  fastMaxStates: 1000,
  /** Hard maximum state cap permitted in Mode B (larger spaces belong in Mode A AOT). */
  hardMaxStates: 5000,

  /** Default transition/edge exploration cap (enforced natively by bounded-edge templates + host defense-in-depth). */
  maxEdges: 10000,

  /** Default maximum BFS exploration depth. */
  maxDepth: 256,
  /** Hard maximum BFS exploration depth permitted in Mode B. */
  hardMaxDepth: 1024,

  /** Default BIR Bytecode VM instruction step budget (`blood.eval.Budget.max_steps`). */
  maxSteps: 5000000,
  /** Hard ceiling for step budget overrides. */
  hardMaxSteps: 50000000,

  /**
   * Default logical BIR VM heap cap (16 MiB).
   * Empirically measured ~6.0x logical-to-physical amplification:
   * 16 MiB logical -> ~97.3 MiB physical standalone / ~367.1 MiB full VFS.
   */
  maxBytes: 16777216,
  /** Hard ceiling enforced inside browser-compiler.wasm (`blood.eval.VM_MAX_BYTES` = 64 MiB). */
  hardMaxBytes: 67108864,

  /** Default BIR VM allocation count budget (`blood.eval.Budget.max_allocs`). */
  maxAllocs: 250000,
  /** Hard ceiling for allocation count overrides. */
  hardMaxAllocs: 1000000,

  /** Bounded one-time timeout for cold worker init (fetch + SHA-256 + WebAssembly.compile). */
  coldInitTimeoutMs: 60000,
  /** Main-thread wall-time deadline for full std + pkg/verify VFS runs (25 s). */
  vfsDeadlineMs: 25000,
  /** Main-thread wall-time deadline for standalone runs with 0 VFS files (5 s). */
  standaloneDeadlineMs: 5000,

  /** Recycle persistent VFS worker whenever WASM linear memory exceeds 400 MiB. */
  recycleVfsAboveBytes: 419430400,
  /** Recycle standalone worker whenever WASM linear memory exceeds 64 MiB. */
  recycleStandaloneAboveBytes: 67108864,

  /** Host safety ceiling on WASM linear memory after a run (512 MiB full VFS / 128 MiB standalone). */
  hostLinearMemoryCeilingBytes: 536870912,
  standaloneHostLinearMemoryCeilingBytes: 134217728,

  /** Compiler-enforced 1 MiB `--stack-first` WASM shadow stack and nesting cliff bounds. */
  stackSizeBytes: 1048576,
  stackCliff: Object.freeze({
    maxSafeDepth: 72,
    trapStartDepth: 80,
    trapEndDepth: 96,
    parserGuardDepth: 128,
  }),
});

/**
 * Clamp user- or caller-supplied limits into safe Mode B bounds.
 * Returns a concrete limit configuration object without mutating defaults.
 */
export function resolveModeBLimits(overrides = {}) {
  const o = overrides && typeof overrides === "object" ? overrides : {};

  const clampInt = (val, fallback, min, max) => {
    const n = Number(val);
    if (!Number.isFinite(n) || n <= 0) return fallback;
    return Math.min(Math.max(Math.floor(n), min), max);
  };

  return {
    maxSourceBytes: clampInt(o.maxSourceBytes, MODE_B_LIMITS.maxSourceBytes, 1024, MODE_B_LIMITS.maxSourceBytes),
    maxStates: clampInt(o.maxStates, MODE_B_LIMITS.maxStates, 1, MODE_B_LIMITS.hardMaxStates),
    maxEdges: clampInt(o.maxEdges, MODE_B_LIMITS.maxEdges, 1, 100000),
    maxDepth: clampInt(o.maxDepth, MODE_B_LIMITS.maxDepth, 1, MODE_B_LIMITS.hardMaxDepth),
    maxSteps: clampInt(o.maxSteps, MODE_B_LIMITS.maxSteps, 1, MODE_B_LIMITS.hardMaxSteps),
    maxBytes: clampInt(o.maxBytes, MODE_B_LIMITS.maxBytes, 1024, MODE_B_LIMITS.hardMaxBytes),
    maxAllocs: clampInt(o.maxAllocs, MODE_B_LIMITS.maxAllocs, 1, MODE_B_LIMITS.hardMaxAllocs),
    coldInitTimeoutMs: clampInt(o.coldInitTimeoutMs, MODE_B_LIMITS.coldInitTimeoutMs, 1000, 180000),
    vfsDeadlineMs: clampInt(o.vfsDeadlineMs, MODE_B_LIMITS.vfsDeadlineMs, 250, 120000),
    standaloneDeadlineMs: clampInt(o.standaloneDeadlineMs, MODE_B_LIMITS.standaloneDeadlineMs, 250, 60000),
    recycleVfsAboveBytes: clampInt(
      o.recycleVfsAboveBytes,
      MODE_B_LIMITS.recycleVfsAboveBytes,
      67108864,
      MODE_B_LIMITS.hostLinearMemoryCeilingBytes
    ),
    recycleStandaloneAboveBytes: clampInt(
      o.recycleStandaloneAboveBytes,
      MODE_B_LIMITS.recycleStandaloneAboveBytes,
      16777216,
      MODE_B_LIMITS.standaloneHostLinearMemoryCeilingBytes
    ),
    hostLinearMemoryCeilingBytes: clampInt(
      o.hostLinearMemoryCeilingBytes,
      MODE_B_LIMITS.hostLinearMemoryCeilingBytes,
      67108864,
      1073741824
    ),
    forceVfs: typeof o.forceVfs === "boolean" ? o.forceVfs : null,
  };
}
