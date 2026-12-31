/**
 * Airlock Nine Shared Deterministic Evidence, Serialization & Replay Library (`@al9/evidence`).
 *
 * Zero-dependency ES module entrypoint compatible with Node.js v22+ and modern browsers.
 */

export {
  DEFAULT_MAX_IMPORT_BYTES,
  DEFAULT_MAX_JSON_DEPTH,
  StrictJsonError,
  parseStrictJson,
} from './strict-json.js';

export {
  serializeJcsString,
  compareUtf16CodeUnits,
  canonicalizeJcs,
  sha256Bytes,
  sha256Hex,
  canonicalHash,
} from './jcs.js';

export {
  EVIDENCE_BUNDLE_SCHEMA,
  LEGACY_SCHEMAS,
  MODES,
  VALID_MODES,
  VERDICTS,
  VALID_VERDICTS,
  TERMINATION_REASONS,
  VALID_TERMINATION_REASONS,
  COMPATIBILITY_MESSAGES,
  REPLAY_STATUS,
  SHORTEST_PATH_STATUS,
  ON_CHAIN_STATUS,
  MODEL_VS_CONTRACT_DISCLOSURE,
  ON_CHAIN_TRUTH_DISCLOSURE,
  cloneJsonValue,
  extractDeterministicCore,
  computeBundleDigests,
  canonicalValuesEqual,
  computeStateDiff,
} from './constants.js';

export {
  EVIDENCE_SCHEMA_FAMILY,
  SUPPORTED_SCHEMA_MAJOR,
  SUPPORTED_SCHEMA_MINOR,
  SUPPORTED_SCHEMA_VERSION,
  SCHEMA_NEGOTIATION_STATUS,
  SCHEMA_NEGOTIATION_CODES,
  parseSchemaVersion,
  negotiateSchemaVersion,
} from './version.js';

export {
  MAX_U64_BIGINT,
  validateU64String,
  isValidU64String,
  assertValidU64String,
  isSha256Hex,
  validateStateAgainstFiniteDomains,
  validateBundleStructure,
  parseAndValidateBundle,
} from './validator.js';

export { createEvidenceBundle } from './bundle.js';

export { isLegacySchema, adaptLegacyBundle } from './adapters.js';

export { formatHumanSummary } from './summary.js';

export {
  TrustedBuildRegistry,
  createWasmStepAdapter,
  evaluateOnChainCommitment,
  verifyModeABundle,
  verifyModeBBundle,
} from './replay.js';
