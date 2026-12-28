/**
 * Desktop vs. Mobile Environment Detector & WebAssembly / Browser Feature Probe
 * for Airlock Nine Mode B (@al9/authoring).
 *
 * Cleanly gates off mobile / touch-constrained viewports (< 768px) or low-memory
 * devices (< 4 GiB deviceMemory) with a clear human-readable explanation while
 * keeping Mode A (Curated Precompiled WASM Studio) 100% accessible.
 */

// Minimal valid WebAssembly binary modules for deterministic synchronous feature probing:
// 1. Core WASM: magic + version 1
export const WASM_CORE_PROBE = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);

// 2. SIMD128: (module (func (result v128) (v128.const i32x4 0 0 0 0)))
export const WASM_SIMD128_PROBE = new Uint8Array([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7b,
  0x03, 0x02, 0x01, 0x00,
  0x0a, 0x16, 0x01, 0x14, 0x00, 0xfd, 0x0c,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x0b,
]);

// 3. Bulk Memory: (module (memory 1) (func (memory.fill (i32.const 0) (i32.const 0) (i32.const 0))))
export const WASM_BULK_MEMORY_PROBE = new Uint8Array([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
  0x03, 0x02, 0x01, 0x00,
  0x05, 0x03, 0x01, 0x00, 0x01,
  0x0a, 0x0d, 0x01, 0x0b, 0x00,
  0x41, 0x00, 0x41, 0x00, 0x41, 0x00,
  0xfc, 0x0b, 0x00,
  0x0b,
]);

// 4. BigInt64 / i64 JS-WASM boundary: (module (func (export "f") (param i64) (result i64) local.get 0))
export const WASM_BIGINT64_PROBE = new Uint8Array([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x06, 0x01, 0x60, 0x01, 0x7e, 0x01, 0x7e,
  0x03, 0x02, 0x01, 0x00,
  0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x00,
  0x0a, 0x06, 0x01, 0x04, 0x00, 0x20, 0x00, 0x0b,
]);

export const MIN_DESKTOP_VIEWPORT_WIDTH = 768;
export const MIN_DEVICE_MEMORY_GIB = 4;

const MOBILE_UA_REGEX = /\b(Android|webOS|iPhone|iPad|iPod|BlackBerry|IEMobile|Opera Mini|Mobile)\b/i;

function safeWasmValidate(bytes) {
  try {
    return typeof WebAssembly === "object" && typeof WebAssembly.validate === "function"
      ? WebAssembly.validate(bytes)
      : false;
  } catch {
    return false;
  }
}

/**
 * Probe WebAssembly and browser platform primitives.
 * Accepts an optional `overrides` map for deterministic testing.
 */
export function probeBrowserFeatures(overrides = {}) {
  const o = overrides && typeof overrides === "object" ? overrides : {};

  const wasmCore = typeof o.wasmCore === "boolean" ? o.wasmCore : safeWasmValidate(WASM_CORE_PROBE);
  const wasmSimd128 =
    typeof o.wasmSimd128 === "boolean" ? o.wasmSimd128 : safeWasmValidate(WASM_SIMD128_PROBE);
  const wasmBulkMemory =
    typeof o.wasmBulkMemory === "boolean"
      ? o.wasmBulkMemory
      : safeWasmValidate(WASM_BULK_MEMORY_PROBE);
  const wasmBigInt64 =
    typeof o.wasmBigInt64 === "boolean"
      ? o.wasmBigInt64
      : typeof BigInt === "function" &&
        typeof BigInt64Array === "function" &&
        safeWasmValidate(WASM_BIGINT64_PROBE);

  const webWorkers =
    typeof o.webWorkers === "boolean" ? o.webWorkers : typeof globalThis.Worker === "function";

  const serviceWorker =
    typeof o.serviceWorker === "boolean"
      ? o.serviceWorker
      : typeof globalThis.navigator === "object" &&
        globalThis.navigator !== null &&
        "serviceWorker" in globalThis.navigator;

  const cacheApi =
    typeof o.cacheApi === "boolean"
      ? o.cacheApi
      : typeof globalThis.caches === "object" && globalThis.caches !== null;

  const webCrypto =
    typeof o.webCrypto === "boolean"
      ? o.webCrypto
      : typeof globalThis.crypto === "object" &&
        globalThis.crypto !== null &&
        typeof globalThis.crypto.subtle === "object" &&
        globalThis.crypto.subtle !== null &&
        typeof globalThis.crypto.subtle.digest === "function";

  return {
    wasmCore,
    wasmSimd128,
    wasmBulkMemory,
    wasmBigInt64,
    webWorkers,
    serviceWorker,
    cacheApi,
    webCrypto,
  };
}

/**
 * Read host viewport & device profile from `window`/`navigator` or explicit test overrides.
 */
export function inspectDeviceProfile(overrides = {}) {
  const o = overrides && typeof overrides === "object" ? overrides : {};
  const win = typeof globalThis.window === "object" ? globalThis.window : null;
  const nav = typeof globalThis.navigator === "object" ? globalThis.navigator : null;

  const viewportWidth =
    typeof o.viewportWidth === "number"
      ? o.viewportWidth
      : win && typeof win.innerWidth === "number"
        ? win.innerWidth
        : 1280;

  const viewportHeight =
    typeof o.viewportHeight === "number"
      ? o.viewportHeight
      : win && typeof win.innerHeight === "number"
        ? win.innerHeight
        : 800;

  const userAgent =
    typeof o.userAgent === "string"
      ? o.userAgent
      : nav && typeof nav.userAgent === "string"
        ? nav.userAgent
        : "";

  const maxTouchPoints =
    typeof o.maxTouchPoints === "number"
      ? o.maxTouchPoints
      : nav && typeof nav.maxTouchPoints === "number"
        ? nav.maxTouchPoints
        : 0;

  let coarsePointer = false;
  if (typeof o.coarsePointer === "boolean") {
    coarsePointer = o.coarsePointer;
  } else if (win && typeof win.matchMedia === "function") {
    try {
      coarsePointer = win.matchMedia("(pointer: coarse)").matches;
    } catch {
      coarsePointer = false;
    }
  }

  const deviceMemoryGiB =
    typeof o.deviceMemoryGiB === "number"
      ? o.deviceMemoryGiB
      : nav && typeof nav.deviceMemory === "number"
        ? nav.deviceMemory
        : null;

  const hardwareConcurrency =
    typeof o.hardwareConcurrency === "number"
      ? o.hardwareConcurrency
      : nav && typeof nav.hardwareConcurrency === "number"
        ? nav.hardwareConcurrency
        : null;

  const isMobileUserAgent = MOBILE_UA_REGEX.test(userAgent);
  const isTouchConstrained = coarsePointer && maxTouchPoints > 0 && viewportWidth < 1024;

  return {
    viewportWidth,
    viewportHeight,
    userAgent,
    maxTouchPoints,
    coarsePointer,
    deviceMemoryGiB,
    hardwareConcurrency,
    isMobileUserAgent,
    isTouchConstrained,
  };
}

/**
 * Evaluate full Mode B (Desktop Browser-Native Blood Authoring) eligibility.
 *
 * Returns a structured decision with clear user-facing copy and guarantees
 * `modeAAvailable: features.wasmCore && features.webWorkers` so mobile users
 * can always fall back cleanly to Mode A Curated Studio.
 */
export function detectAuthoringCapabilities(options = {}) {
  const o = options && typeof options === "object" ? options : {};
  const minViewportWidth =
    typeof o.minViewportWidth === "number" ? o.minViewportWidth : MIN_DESKTOP_VIEWPORT_WIDTH;
  const minDeviceMemoryGiB =
    typeof o.minDeviceMemoryGiB === "number" ? o.minDeviceMemoryGiB : MIN_DEVICE_MEMORY_GIB;

  const features = probeBrowserFeatures(o.features);
  const device = inspectDeviceProfile(o.device);

  const missingRequiredFeatures = [];
  if (!features.wasmCore) missingRequiredFeatures.push("WebAssembly Core");
  if (!features.wasmSimd128) missingRequiredFeatures.push("WebAssembly SIMD128");
  if (!features.wasmBulkMemory) missingRequiredFeatures.push("WebAssembly Bulk Memory");
  if (!features.wasmBigInt64) missingRequiredFeatures.push("WebAssembly BigInt64");
  if (!features.webWorkers) missingRequiredFeatures.push("Web Workers");
  if (!features.webCrypto) missingRequiredFeatures.push("WebCrypto SHA-256");

  const modeAAvailable = Boolean(features.wasmCore && features.webWorkers);
  const offlineCacheSupported = Boolean(features.serviceWorker && features.cacheApi);

  // 1. Check required WebAssembly / Worker / Crypto features first
  if (missingRequiredFeatures.length > 0) {
    return {
      supported: false,
      tier2Eligible: false,
      desktopQualified: false,
      modeAAvailable,
      offlineCacheSupported,
      reasonCode: "MISSING_REQUIRED_FEATURES",
      missingFeatures: missingRequiredFeatures,
      headline: "Browser lacks required Mode B compiler features",
      explanation: `In-browser Blood compilation requires ${missingRequiredFeatures.join(", ")}. ${
        modeAAvailable
          ? "You can still run all curated verification models in Mode A."
          : "Please switch to a modern desktop browser (Chromium, Firefox, or WebKit)."
      }`,
      features,
      device,
    };
  }

  // 2. Gate off mobile / narrow viewports (< 768px) or touch-constrained mobile devices
  if (device.viewportWidth < minViewportWidth || device.isMobileUserAgent || device.isTouchConstrained) {
    return {
      supported: false,
      tier2Eligible: false,
      desktopQualified: false,
      modeAAvailable,
      offlineCacheSupported,
      reasonCode: device.viewportWidth < minViewportWidth ? "MOBILE_VIEWPORT" : "MOBILE_DEVICE",
      missingFeatures: [],
      headline: "Desktop browser required for Mode B Blood authoring",
      explanation:
        `The in-browser Blood v0.0.24 compiler + stdlib/pkg-verify runtime downloads ~11.05 MB (gzip) and uses 328–581 MiB of linear memory, which exceeds safe mobile browser budgets (viewport ${device.viewportWidth}px < ${minViewportWidth}px or mobile touch device detected). Mode A Curated Verification remains 100% available on this device with zero compiler download.`,
      features,
      device,
    };
  }

  // 3. Gate off explicitly memory-constrained devices (< 4 GiB deviceMemory)
  if (device.deviceMemoryGiB !== null && device.deviceMemoryGiB < minDeviceMemoryGiB) {
    return {
      supported: false,
      tier2Eligible: false,
      desktopQualified: false,
      modeAAvailable,
      offlineCacheSupported,
      reasonCode: "LOW_DEVICE_MEMORY",
      missingFeatures: [],
      headline: "Insufficient device memory for Mode B compiler",
      explanation:
        `Reported device memory (${device.deviceMemoryGiB} GiB) is below the ${minDeviceMemoryGiB} GiB minimum required for the 328–581 MiB in-browser Blood compiler runtime. Mode A Curated Verification remains fully available and runs under 64 MiB.`,
      features,
      device,
    };
  }

  return {
    supported: true,
    tier2Eligible: true,
    desktopQualified: true,
    modeAAvailable,
    offlineCacheSupported,
    reasonCode: "OK",
    missingFeatures: [],
    headline: "Desktop browser ready for Mode B Blood authoring",
    explanation: offlineCacheSupported
      ? "All required WebAssembly (Core, SIMD128, Bulk Memory, BigInt64), Web Worker, WebCrypto, Service Worker, and Cache API capabilities are available for offline Tier-2 authoring."
      : "WebAssembly and Web Worker capabilities are available for Mode B authoring; persistent offline Cache Storage is unavailable in this context.",
    features,
    device,
  };
}
