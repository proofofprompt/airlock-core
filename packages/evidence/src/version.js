/**
 * Schema version parsing and deterministic negotiation for Airlock Core evidence bundles.
 *
 * Canonical v1 schema identifier: `al9.evidence-bundle.v1` (major = 1, minor = 0).
 *
 * Negotiation rules (fail-closed):
 * - Exact `al9.evidence-bundle.v1` -> SUPPORTED (`NATIVE_V1`).
 * - `al9.evidence-bundle.v1.0` -> REJECTED (`NON_CANONICAL_SCHEMA_VERSION`; minor 0 MUST omit `.0`).
 * - `al9.evidence-bundle.v1.<minor>` (minor >= 1) -> REJECTED (`UNSUPPORTED_MINOR_VERSION`) by v1.0 verifiers.
 * - `al9.evidence-bundle.v<major>` where major !== 1 (e.g. `v0`, `v2`, `v99`) -> REJECTED (`UNSUPPORTED_MAJOR_VERSION`).
 * - Recognized legacy schemas -> `LEGACY_ADAPTATION_REQUIRED` (`LEGACY_SCHEMA_SUPPORTED`) when
 *   `allowLegacyAdapters: true`, or REJECTED (`LEGACY_ADAPTERS_DISABLED`) when `allowLegacyAdapters: false`.
 * - Missing / non-string -> REJECTED (`MISSING_SCHEMA_VERSION`).
 * - Any other unrecognized string -> REJECTED (`UNKNOWN_SCHEMA_VERSION`).
 */

import { EVIDENCE_BUNDLE_SCHEMA, LEGACY_SCHEMAS } from './constants.js';

export const EVIDENCE_SCHEMA_FAMILY = 'al9.evidence-bundle';
export const SUPPORTED_SCHEMA_MAJOR = 1;
export const SUPPORTED_SCHEMA_MINOR = 0;

export const SUPPORTED_SCHEMA_VERSION = Object.freeze({
  schema: EVIDENCE_BUNDLE_SCHEMA,
  family: EVIDENCE_SCHEMA_FAMILY,
  major: SUPPORTED_SCHEMA_MAJOR,
  minor: SUPPORTED_SCHEMA_MINOR,
});

export const SCHEMA_NEGOTIATION_STATUS = Object.freeze({
  SUPPORTED: 'SUPPORTED',
  LEGACY_ADAPTATION_REQUIRED: 'LEGACY_ADAPTATION_REQUIRED',
  REJECTED: 'REJECTED',
});

export const SCHEMA_NEGOTIATION_CODES = Object.freeze({
  NATIVE_V1: 'NATIVE_V1',
  LEGACY_SCHEMA_SUPPORTED: 'LEGACY_SCHEMA_SUPPORTED',
  LEGACY_ADAPTERS_DISABLED: 'LEGACY_ADAPTERS_DISABLED',
  MISSING_SCHEMA_VERSION: 'MISSING_SCHEMA_VERSION',
  NON_CANONICAL_SCHEMA_VERSION: 'NON_CANONICAL_SCHEMA_VERSION',
  UNSUPPORTED_MAJOR_VERSION: 'UNSUPPORTED_MAJOR_VERSION',
  UNSUPPORTED_MINOR_VERSION: 'UNSUPPORTED_MINOR_VERSION',
  UNKNOWN_SCHEMA_VERSION: 'UNKNOWN_SCHEMA_VERSION',
});

const AL9_SCHEMA_RE = /^al9\.evidence-bundle\.v(0|[1-9][0-9]*)(?:\.(0|[1-9][0-9]*))?$/;
const LEGACY_SCHEMA_SET = new Set(Object.values(LEGACY_SCHEMAS));

/**
 * Parse an `al9.evidence-bundle.v<major>[.<minor>]` schema identifier.
 * Returns `null` if the string does not match the Airlock Core evidence bundle family.
 *
 * @param {unknown} schema
 * @returns {{
 *   family: string,
 *   major: number,
 *   minor: number,
 *   explicitMinor: boolean,
 *   canonical: boolean,
 *   raw: string
 * } | null}
 */
export function parseSchemaVersion(schema) {
  if (typeof schema !== 'string') return null;
  const match = AL9_SCHEMA_RE.exec(schema);
  if (!match) return null;
  const major = Number(match[1]);
  const explicitMinor = match[2] !== undefined;
  const minor = explicitMinor ? Number(match[2]) : 0;
  const canonical = !(explicitMinor && minor === 0);
  return {
    family: EVIDENCE_SCHEMA_FAMILY,
    major,
    minor,
    explicitMinor,
    canonical,
    raw: schema,
  };
}

/**
 * Deterministically negotiate compatibility for a candidate bundle `schema` string.
 *
 * @param {unknown} schema
 * @param {{ allowLegacyAdapters?: boolean }} [options]
 * @returns {{
 *   ok: boolean,
 *   status: string,
 *   code: string,
 *   requiresAdapter: boolean,
 *   receivedSchema: unknown,
 *   parsed: { family: string, major: number, minor: number, explicitMinor: boolean, canonical: boolean, raw: string } | null,
 *   supportedSchema: string,
 *   supportedMajor: number,
 *   supportedMinor: number,
 *   message: string
 * }}
 */
export function negotiateSchemaVersion(schema, options = {}) {
  const { allowLegacyAdapters = true } = options;

  const base = {
    receivedSchema: schema,
    parsed: null,
    supportedSchema: EVIDENCE_BUNDLE_SCHEMA,
    supportedMajor: SUPPORTED_SCHEMA_MAJOR,
    supportedMinor: SUPPORTED_SCHEMA_MINOR,
  };

  if (typeof schema !== 'string' || schema.length === 0) {
    return {
      ...base,
      ok: false,
      status: SCHEMA_NEGOTIATION_STATUS.REJECTED,
      code: SCHEMA_NEGOTIATION_CODES.MISSING_SCHEMA_VERSION,
      requiresAdapter: false,
      message: `Missing or non-string schema version (got ${JSON.stringify(schema)}); expected '${EVIDENCE_BUNDLE_SCHEMA}'.`,
    };
  }

  if (schema === EVIDENCE_BUNDLE_SCHEMA) {
    return {
      ...base,
      ok: true,
      status: SCHEMA_NEGOTIATION_STATUS.SUPPORTED,
      code: SCHEMA_NEGOTIATION_CODES.NATIVE_V1,
      requiresAdapter: false,
      parsed: parseSchemaVersion(schema),
      message: `Native schema '${EVIDENCE_BUNDLE_SCHEMA}' supported.`,
    };
  }

  if (LEGACY_SCHEMA_SET.has(schema)) {
    if (allowLegacyAdapters) {
      return {
        ...base,
        ok: true,
        status: SCHEMA_NEGOTIATION_STATUS.LEGACY_ADAPTATION_REQUIRED,
        code: SCHEMA_NEGOTIATION_CODES.LEGACY_SCHEMA_SUPPORTED,
        requiresAdapter: true,
        message: `Recognized legacy schema '${schema}'; explicit adaptation to '${EVIDENCE_BUNDLE_SCHEMA}' is required.`,
      };
    }
    return {
      ...base,
      ok: false,
      status: SCHEMA_NEGOTIATION_STATUS.REJECTED,
      code: SCHEMA_NEGOTIATION_CODES.LEGACY_ADAPTERS_DISABLED,
      requiresAdapter: false,
      message: `Legacy schema '${schema}' rejected because allowLegacyAdapters is disabled; expected '${EVIDENCE_BUNDLE_SCHEMA}'.`,
    };
  }

  const parsed = parseSchemaVersion(schema);
  if (parsed) {
    if (parsed.major !== SUPPORTED_SCHEMA_MAJOR) {
      const direction = parsed.major > SUPPORTED_SCHEMA_MAJOR ? 'newer' : 'older';
      return {
        ...base,
        ok: false,
        status: SCHEMA_NEGOTIATION_STATUS.REJECTED,
        code: SCHEMA_NEGOTIATION_CODES.UNSUPPORTED_MAJOR_VERSION,
        requiresAdapter: false,
        parsed,
        message: `Unsupported ${direction} major schema version '${schema}' (major=${parsed.major}); this verifier supports major=${SUPPORTED_SCHEMA_MAJOR} ('${EVIDENCE_BUNDLE_SCHEMA}').`,
      };
    }

    if (!parsed.canonical) {
      return {
        ...base,
        ok: false,
        status: SCHEMA_NEGOTIATION_STATUS.REJECTED,
        code: SCHEMA_NEGOTIATION_CODES.NON_CANONICAL_SCHEMA_VERSION,
        requiresAdapter: false,
        parsed,
        message: `Non-canonical schema identifier '${schema}'; minor 0 MUST be written as '${EVIDENCE_BUNDLE_SCHEMA}'.`,
      };
    }

    if (parsed.minor > SUPPORTED_SCHEMA_MINOR) {
      return {
        ...base,
        ok: false,
        status: SCHEMA_NEGOTIATION_STATUS.REJECTED,
        code: SCHEMA_NEGOTIATION_CODES.UNSUPPORTED_MINOR_VERSION,
        requiresAdapter: false,
        parsed,
        message: `Unsupported minor schema version '${schema}' (v${parsed.major}.${parsed.minor}); this verifier implements up to v${SUPPORTED_SCHEMA_MAJOR}.${SUPPORTED_SCHEMA_MINOR} ('${EVIDENCE_BUNDLE_SCHEMA}') and fails closed on unknown minor extensions.`,
      };
    }
  }

  return {
    ...base,
    ok: false,
    status: SCHEMA_NEGOTIATION_STATUS.REJECTED,
    code: SCHEMA_NEGOTIATION_CODES.UNKNOWN_SCHEMA_VERSION,
    requiresAdapter: false,
    message: `Unrecognized schema ${JSON.stringify(schema)}; expected '${EVIDENCE_BUNDLE_SCHEMA}'.`,
  };
}
