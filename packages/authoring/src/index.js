/**
 * @al9/authoring — Public ES Module Entrypoint for Airlock Browser Authoring Runtime.
 */

export { ARTIFACT_PINS, MODE_B_LIMITS, resolveModeBLimits } from "./limits.js";
export {
  MIN_DESKTOP_VIEWPORT_WIDTH,
  MIN_DEVICE_MEMORY_GIB,
  WASM_CORE_PROBE,
  WASM_SIMD128_PROBE,
  WASM_BULK_MEMORY_PROBE,
  WASM_BIGINT64_PROBE,
  probeBrowserFeatures,
  inspectDeviceProfile,
  detectAuthoringCapabilities,
} from "./capabilities.js";
export {
  inspectBloodSource,
  computeChangedFields,
  parseStateFieldSpec,
  unpackStateFields,
} from "./model-inspector.js";
export {
  BloodAuthoringRuntime,
  sha256Hex,
  normalizeVerdict,
  normalizeCompilerDiagnostic,
  normalizeStructuredWitness,
} from "./compiler-core.js";
export { AuthoringClient, INSTALL_STATES } from "./authoring-client.js";
