/**
 * Complete RFC 8785 JSON Canonicalization Scheme (JCS) + SHA-256 digests.
 *
 * Works identically in Node.js (v22+) and modern browsers (Chromium, Firefox, WebKit)
 * using standard WebCrypto (`crypto.subtle`) with lazy `node:crypto` fallback.
 * Zero custom cryptographic primitives and zero external dependencies.
 *
 * Reference: https://www.rfc-editor.org/rfc/rfc8785
 */

const utf8Encoder = new TextEncoder();

let cachedNodeCrypto = null;

async function getNodeCrypto() {
  if (cachedNodeCrypto) return cachedNodeCrypto;
  if (typeof process !== 'undefined' && process.versions?.node) {
    // Computed specifier prevents static browser bundlers from choking on `node:crypto`.
    const modName = 'node:' + 'crypto';
    cachedNodeCrypto = await import(modName);
    return cachedNodeCrypto;
  }
  return null;
}

/**
 * Serialize a string strictly per RFC 8785 Section 3.2.2.2.
 * Rejects lone UTF-16 surrogates (invalid I-JSON / UTF-8).
 *
 * @param {string} str
 * @returns {string}
 */
export function serializeJcsString(str) {
  let out = '"';
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c === 0x22) {
      out += '\\"';
    } else if (c === 0x5c) {
      out += '\\\\';
    } else if (c < 0x20) {
      switch (c) {
        case 0x08: out += '\\b'; break;
        case 0x09: out += '\\t'; break;
        case 0x0a: out += '\\n'; break;
        case 0x0c: out += '\\f'; break;
        case 0x0d: out += '\\r'; break;
        default:
          out += '\\u' + c.toString(16).padStart(4, '0');
          break;
      }
    } else if (c >= 0xd800 && c <= 0xdbff) {
      if (i + 1 >= str.length) {
        throw new TypeError(`Cannot JCS-serialize lone high surrogate at index ${i}.`);
      }
      const next = str.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) {
        throw new TypeError(`Cannot JCS-serialize lone high surrogate at index ${i}.`);
      }
      out += str[i] + str[i + 1];
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      throw new TypeError(`Cannot JCS-serialize lone low surrogate at index ${i}.`);
    } else {
      out += str[i];
    }
  }
  out += '"';
  return out;
}

/**
 * Compare two strings by UTF-16 code units (RFC 8785 Section 3.2.3).
 *
 * @param {string} a
 * @param {string} b
 * @returns {number}
 */
export function compareUtf16CodeUnits(a, b) {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

/**
 * Internal recursive JCS serializer with cycle detection.
 *
 * @param {any} value
 * @param {Set<object>} seen
 * @returns {string}
 */
function serializeValue(value, seen) {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'number') {
    if (!Number.isFinite(value)) {
      throw new TypeError(`RFC 8785 prohibits non-finite numbers (got ${value}).`);
    }
    if (Object.is(value, -0)) return '0';
    // ECMAScript ES2015+ Number::toString matches RFC 8785 §3.2.2.3 IEEE-754 serialization.
    return JSON.stringify(value);
  }
  if (t === 'string') {
    return serializeJcsString(value);
  }
  if (t === 'bigint') {
    throw new TypeError(
      'RFC 8785 prohibits BigInt values; encode u64 integers as canonical decimal strings.'
    );
  }
  if (t === 'object') {
    if (seen.has(value)) {
      throw new TypeError('Cannot JCS-serialize circular object structure.');
    }
    if (typeof value.toJSON === 'function') {
      seen.add(value);
      try {
        return serializeValue(value.toJSON(), seen);
      } finally {
        seen.delete(value);
      }
    }
    seen.add(value);
    try {
      if (Array.isArray(value)) {
        const parts = new Array(value.length);
        for (let i = 0; i < value.length; i++) {
          const elem = value[i];
          if (elem === undefined || typeof elem === 'function' || typeof elem === 'symbol') {
            throw new TypeError(`Unsupported JSON array element at index ${i}: ${typeof elem}`);
          }
          parts[i] = serializeValue(elem, seen);
        }
        return '[' + parts.join(',') + ']';
      }
      const keys = Object.keys(value).filter((k) => value[k] !== undefined);
      keys.sort(compareUtf16CodeUnits);
      const parts = new Array(keys.length);
      for (let i = 0; i < keys.length; i++) {
        const k = keys[i];
        const v = value[k];
        if (typeof v === 'function' || typeof v === 'symbol') {
          throw new TypeError(
            `Unsupported JSON property value for key ${JSON.stringify(k)}: ${typeof v}`
          );
        }
        parts[i] = serializeJcsString(k) + ':' + serializeValue(v, seen);
      }
      return '{' + parts.join(',') + '}';
    } finally {
      seen.delete(value);
    }
  }
  throw new TypeError(`Unsupported value type for RFC 8785 canonicalization: ${t}`);
}

/**
 * Canonicalize any JSON-compatible value according to RFC 8785 (JCS).
 *
 * @param {any} value
 * @returns {string}
 */
export function canonicalizeJcs(value) {
  return serializeValue(value, new Set());
}

/**
 * Normalize string / Uint8Array / ArrayBuffer into a Uint8Array.
 *
 * @param {string | Uint8Array | ArrayBuffer} input
 * @returns {Uint8Array}
 */
function toBytes(input) {
  if (typeof input === 'string') return utf8Encoder.encode(input);
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  throw new TypeError('SHA-256 input must be a string, Uint8Array, or ArrayBuffer.');
}

/**
 * Compute raw 32-byte SHA-256 digest using WebCrypto (`crypto.subtle`) or `node:crypto`.
 *
 * @param {string | Uint8Array | ArrayBuffer} input
 * @returns {Promise<Uint8Array>}
 */
export async function sha256Bytes(input) {
  const bytes = toBytes(input);
  const subtle = globalThis.crypto?.subtle;
  if (subtle && typeof subtle.digest === 'function') {
    const digestBuffer = await subtle.digest('SHA-256', bytes);
    return new Uint8Array(digestBuffer);
  }
  const nodeCrypto = await getNodeCrypto();
  if (nodeCrypto) {
    const buf = nodeCrypto.createHash('sha256').update(bytes).digest();
    return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  }
  throw new Error('Neither WebCrypto (crypto.subtle) nor node:crypto is available for SHA-256.');
}

/**
 * Compute lower-case 64-char hex SHA-256 digest using WebCrypto (`crypto.subtle`) or `node:crypto`.
 *
 * @param {string | Uint8Array | ArrayBuffer} input
 * @returns {Promise<string>}
 */
export async function sha256Hex(input) {
  const view = await sha256Bytes(input);
  let hex = '';
  for (let i = 0; i < view.length; i++) {
    hex += view[i].toString(16).padStart(2, '0');
  }
  return hex;
}

/**
 * Canonicalize a JSON value with RFC 8785 and return both canonical UTF-8 text and SHA-256 hex digest.
 *
 * @param {any} value
 * @returns {Promise<{ canonical: string, digest: string }>}
 */
export async function canonicalHash(value) {
  const canonical = canonicalizeJcs(value);
  const digest = await sha256Hex(canonical);
  return { canonical, digest };
}
