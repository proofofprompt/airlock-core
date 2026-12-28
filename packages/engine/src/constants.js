// Airlock Nine Mode A Verification Engine — Constants & Operational Limits (`al9-engine-v1`)

export const ABI_VERSION = "al9-engine-v1";
export const WORKER_PROTOCOL_VERSION = "al9-worker-v1";
export const ENGINE_VERSION = "1.0.0";

export const UNLIMITED = 0xffffffff;

export const DEFAULT_MAX_STATES = 100_000;
export const DEFAULT_MAX_EDGES = 1_000_000;
export const DEFAULT_MAX_DEPTH = UNLIMITED;
export const DEFAULT_WALL_TIME_MS = 5_000;

export const WORKER_RECYCLE_MEMORY_BYTES = 16 * 1024 * 1024; // 16 MiB
export const HARD_WASM_MEMORY_BYTES = 64 * 1024 * 1024;      // 64 MiB (--max-memory=67108864)
export const MAX_CACHED_INSTANCES = 2;                       // WebKit JSC FastMemory slot protection (<=2 live linear memories)
export const OUT_BUFFER_CAPACITY_BYTES = 262_144;            // 256 KiB UTF-8 JSON buffer

export const MODEL_ROOT_MAGIC = 0x414c3931; // "AL91"

export const VERDICTS = Object.freeze({
  PASS: "PASS",
  FAIL: "FAIL",
  INCONCLUSIVE: "INCONCLUSIVE",
  ERROR: "ERROR",
  CANCELLED: "CANCELLED",
});

export const MODEL_KEYS = Object.freeze([
  "m0-guarded",
  "m0-teaching",
  "m1-guarded",
  "m1-teaching",
  "m2-guarded",
  "m2-teaching",
  "m3-guarded",
  "m3-teaching",
]);

export const REQUIRED_WASM_EXPORTS = Object.freeze([
  "memory",
  "blood_alloc",
  "blood_free",
  "model_root",
  "model_metadata",
  "model_verify_run",
  "model_step",
  "model_check_state",
  "model_actions_mask",
]);
