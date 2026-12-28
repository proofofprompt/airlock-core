/**
 * Strict RFC 8259 JSON parser for Airlock Nine evidence interchange.
 *
 * Security & correctness invariants:
 * - Rejects duplicate object keys at ANY nesting depth, including `__proto__`.
 * - Rejects lone UTF-16 surrogates (both raw and `\uXXXX`-escaped).
 * - Rejects unescaped control characters, invalid escapes, non-finite numbers,
 *   trailing tokens, and deeply nested payloads (> maxDepth).
 * - Enforces a strict UTF-8 byte ceiling (default 1 MiB = 1,048,576 bytes).
 * - Defines properties via `Object.defineProperty` so `__proto__` never mutates prototypes.
 *
 * Runs identically in Node.js (v22+) and modern browsers with zero dependencies.
 */

export const DEFAULT_MAX_IMPORT_BYTES = 1024 * 1024; // 1 MiB = 1,048,576 bytes
export const DEFAULT_MAX_JSON_DEPTH = 64;

const utf8Encoder = new TextEncoder();

export class StrictJsonError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   * @param {number} [offset]
   */
  constructor(code, message, offset = -1) {
    super(message);
    this.name = 'StrictJsonError';
    this.code = code;
    this.offset = offset;
  }
}

/**
 * Parse a UTF-8 JSON string strictly per RFC 8259 while rejecting duplicate keys,
 * lone surrogates, trailing tokens, and oversized payloads.
 *
 * @param {string} text
 * @param {{ maxBytes?: number, maxDepth?: number }} [options]
 * @returns {any}
 */
export function parseStrictJson(text, options = {}) {
  if (typeof text !== 'string') {
    throw new StrictJsonError('INVALID_INPUT', 'JSON input must be a string.');
  }

  const maxBytes = options.maxBytes ?? DEFAULT_MAX_IMPORT_BYTES;
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_JSON_DEPTH;

  if (!Number.isInteger(maxBytes) || maxBytes < 1) {
    throw new StrictJsonError('INVALID_OPTION', 'maxBytes must be a positive integer.');
  }
  if (!Number.isInteger(maxDepth) || maxDepth < 1) {
    throw new StrictJsonError('INVALID_OPTION', 'maxDepth must be a positive integer.');
  }

  // Fast pre-check: UTF-8 byte length is always >= UTF-16 code-unit length for valid strings.
  if (text.length > maxBytes) {
    throw new StrictJsonError(
      'PAYLOAD_TOO_LARGE',
      `JSON payload length (${text.length} code units) exceeds byte limit (${maxBytes} bytes).`,
      0
    );
  }

  const byteLen = utf8Encoder.encode(text).byteLength;
  if (byteLen > maxBytes) {
    throw new StrictJsonError(
      'PAYLOAD_TOO_LARGE',
      `JSON payload (${byteLen} bytes) exceeds limit (${maxBytes} bytes).`,
      0
    );
  }

  let pos = 0;
  const len = text.length;

  function skipWs() {
    while (pos < len) {
      const c = text.charCodeAt(pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) {
        pos++;
      } else {
        break;
      }
    }
  }

  function parseValue(depth) {
    if (depth > maxDepth) {
      throw new StrictJsonError(
        'MAX_DEPTH_EXCEEDED',
        `Maximum JSON nesting depth (${maxDepth}) exceeded.`,
        pos
      );
    }
    skipWs();
    if (pos >= len) {
      throw new StrictJsonError('UNEXPECTED_EOF', 'Unexpected end of JSON input.', pos);
    }
    const ch = text.charCodeAt(pos);
    if (ch === 0x7b) return parseObject(depth + 1); // '{'
    if (ch === 0x5b) return parseArray(depth + 1); // '['
    if (ch === 0x22) return parseString(); // '"'
    if (ch === 0x74) return parseLiteral('true', true);
    if (ch === 0x66) return parseLiteral('false', false);
    if (ch === 0x6e) return parseLiteral('null', null);
    if (ch === 0x2d || (ch >= 0x30 && ch <= 0x39)) return parseNumber();
    throw new StrictJsonError(
      'UNEXPECTED_TOKEN',
      `Unexpected character '${text[pos]}' at offset ${pos}.`,
      pos
    );
  }

  function parseLiteral(literal, value) {
    if (text.startsWith(literal, pos)) {
      pos += literal.length;
      return value;
    }
    throw new StrictJsonError('INVALID_LITERAL', `Invalid literal at offset ${pos}.`, pos);
  }

  function parseObject(depth) {
    pos++; // skip '{'
    skipWs();
    const obj = {};
    const seenKeys = new Set();

    if (pos < len && text.charCodeAt(pos) === 0x7d) {
      pos++;
      return obj;
    }

    while (true) {
      skipWs();
      if (pos >= len || text.charCodeAt(pos) !== 0x22) {
        throw new StrictJsonError('EXPECTED_KEY', `Expected string key at offset ${pos}.`, pos);
      }
      const keyOffset = pos;
      const key = parseString();
      if (seenKeys.has(key)) {
        throw new StrictJsonError(
          'DUPLICATE_KEY',
          `Duplicate JSON object key ${JSON.stringify(key)} at offset ${keyOffset}.`,
          keyOffset
        );
      }
      seenKeys.add(key);

      skipWs();
      if (pos >= len || text.charCodeAt(pos) !== 0x3a) {
        throw new StrictJsonError('EXPECTED_COLON', `Expected ':' after key at offset ${pos}.`, pos);
      }
      pos++; // skip ':'

      const val = parseValue(depth);
      Object.defineProperty(obj, key, {
        value: val,
        enumerable: true,
        writable: true,
        configurable: true,
      });

      skipWs();
      if (pos >= len) {
        throw new StrictJsonError('UNTERMINATED_OBJECT', 'Unterminated JSON object.', pos);
      }
      const sep = text.charCodeAt(pos);
      if (sep === 0x2c) {
        pos++; // ','
        continue;
      }
      if (sep === 0x7d) {
        pos++; // '}'
        return obj;
      }
      throw new StrictJsonError(
        'EXPECTED_COMMA_OR_BRACE',
        `Expected ',' or '}' at offset ${pos}.`,
        pos
      );
    }
  }

  function parseArray(depth) {
    pos++; // skip '['
    skipWs();
    const arr = [];
    if (pos < len && text.charCodeAt(pos) === 0x5d) {
      pos++;
      return arr;
    }
    while (true) {
      arr.push(parseValue(depth));
      skipWs();
      if (pos >= len) {
        throw new StrictJsonError('UNTERMINATED_ARRAY', 'Unterminated JSON array.', pos);
      }
      const sep = text.charCodeAt(pos);
      if (sep === 0x2c) {
        pos++;
        continue;
      }
      if (sep === 0x5d) {
        pos++;
        return arr;
      }
      throw new StrictJsonError(
        'EXPECTED_COMMA_OR_BRACKET',
        `Expected ',' or ']' at offset ${pos}.`,
        pos
      );
    }
  }

  function parseHex4() {
    if (pos + 4 > len) {
      throw new StrictJsonError(
        'INVALID_UNICODE_ESCAPE',
        `Incomplete \\uXXXX escape at offset ${pos}.`,
        pos
      );
    }
    let val = 0;
    for (let i = 0; i < 4; i++) {
      const c = text.charCodeAt(pos + i);
      val <<= 4;
      if (c >= 0x30 && c <= 0x39) val |= c - 0x30;
      else if (c >= 0x41 && c <= 0x46) val |= c - 0x41 + 10;
      else if (c >= 0x61 && c <= 0x66) val |= c - 0x61 + 10;
      else {
        throw new StrictJsonError(
          'INVALID_UNICODE_ESCAPE',
          `Invalid hex digit in \\u escape at offset ${pos + i}.`,
          pos + i
        );
      }
    }
    pos += 4;
    return val;
  }

  function parseString() {
    pos++; // skip opening '"'
    let out = '';
    while (pos < len) {
      const c = text.charCodeAt(pos);
      if (c === 0x22) {
        pos++;
        return out;
      }
      if (c < 0x20) {
        throw new StrictJsonError(
          'UNESCAPED_CONTROL_CHAR',
          `Unescaped control character 0x${c.toString(16)} at offset ${pos}.`,
          pos
        );
      }
      if (c === 0x5c) {
        pos++;
        if (pos >= len) {
          throw new StrictJsonError('UNTERMINATED_ESCAPE', 'Unterminated escape sequence.', pos);
        }
        const esc = text.charCodeAt(pos++);
        switch (esc) {
          case 0x22: out += '"'; break;
          case 0x5c: out += '\\'; break;
          case 0x2f: out += '/'; break;
          case 0x62: out += '\b'; break;
          case 0x66: out += '\f'; break;
          case 0x6e: out += '\n'; break;
          case 0x72: out += '\r'; break;
          case 0x74: out += '\t'; break;
          case 0x75: {
            const code = parseHex4();
            if (code >= 0xd800 && code <= 0xdbff) {
              if (
                pos + 2 > len ||
                text.charCodeAt(pos) !== 0x5c ||
                text.charCodeAt(pos + 1) !== 0x75
              ) {
                throw new StrictJsonError(
                  'LONE_SURROGATE',
                  `Lone high surrogate \\u${code.toString(16)} at offset ${pos}.`,
                  pos
                );
              }
              pos += 2;
              const low = parseHex4();
              if (low < 0xdc00 || low > 0xdfff) {
                throw new StrictJsonError(
                  'LONE_SURROGATE',
                  `Invalid low surrogate \\u${low.toString(16)} at offset ${pos}.`,
                  pos
                );
              }
              out += String.fromCharCode(code, low);
            } else if (code >= 0xdc00 && code <= 0xdfff) {
              throw new StrictJsonError(
                'LONE_SURROGATE',
                `Lone low surrogate \\u${code.toString(16)} at offset ${pos}.`,
                pos
              );
            } else {
              out += String.fromCharCode(code);
            }
            break;
          }
          default:
            throw new StrictJsonError(
              'INVALID_ESCAPE',
              `Invalid escape '\\${String.fromCharCode(esc)}' at offset ${pos - 1}.`,
              pos - 1
            );
        }
      } else if (c >= 0xd800 && c <= 0xdbff) {
        if (pos + 1 >= len) {
          throw new StrictJsonError('LONE_SURROGATE', `Lone high surrogate at offset ${pos}.`, pos);
        }
        const next = text.charCodeAt(pos + 1);
        if (next < 0xdc00 || next > 0xdfff) {
          throw new StrictJsonError('LONE_SURROGATE', `Lone high surrogate at offset ${pos}.`, pos);
        }
        out += text[pos] + text[pos + 1];
        pos += 2;
      } else if (c >= 0xdc00 && c <= 0xdfff) {
        throw new StrictJsonError('LONE_SURROGATE', `Lone low surrogate at offset ${pos}.`, pos);
      } else {
        out += text[pos];
        pos++;
      }
    }
    throw new StrictJsonError('UNTERMINATED_STRING', 'Unterminated JSON string.', pos);
  }

  function parseNumber() {
    const start = pos;
    if (text.charCodeAt(pos) === 0x2d) pos++;
    if (pos >= len) {
      throw new StrictJsonError('INVALID_NUMBER', `Invalid number at offset ${start}.`, start);
    }
    if (text.charCodeAt(pos) === 0x30) {
      pos++;
    } else if (text.charCodeAt(pos) >= 0x31 && text.charCodeAt(pos) <= 0x39) {
      pos++;
      while (pos < len && text.charCodeAt(pos) >= 0x30 && text.charCodeAt(pos) <= 0x39) pos++;
    } else {
      throw new StrictJsonError('INVALID_NUMBER', `Invalid number at offset ${start}.`, start);
    }

    if (pos < len && text.charCodeAt(pos) === 0x2e) {
      pos++;
      if (pos >= len || text.charCodeAt(pos) < 0x30 || text.charCodeAt(pos) > 0x39) {
        throw new StrictJsonError(
          'INVALID_NUMBER',
          `Invalid fractional number at offset ${start}.`,
          start
        );
      }
      while (pos < len && text.charCodeAt(pos) >= 0x30 && text.charCodeAt(pos) <= 0x39) pos++;
    }

    if (pos < len && (text.charCodeAt(pos) === 0x65 || text.charCodeAt(pos) === 0x45)) {
      pos++;
      if (pos < len && (text.charCodeAt(pos) === 0x2b || text.charCodeAt(pos) === 0x2d)) pos++;
      if (pos >= len || text.charCodeAt(pos) < 0x30 || text.charCodeAt(pos) > 0x39) {
        throw new StrictJsonError(
          'INVALID_NUMBER',
          `Invalid exponent in number at offset ${start}.`,
          start
        );
      }
      while (pos < len && text.charCodeAt(pos) >= 0x30 && text.charCodeAt(pos) <= 0x39) pos++;
    }

    const raw = text.slice(start, pos);
    const num = Number(raw);
    if (!Number.isFinite(num)) {
      throw new StrictJsonError(
        'NON_FINITE_NUMBER',
        `Non-finite number '${raw}' at offset ${start}.`,
        start
      );
    }
    return num;
  }

  const result = parseValue(0);
  skipWs();
  if (pos !== len) {
    throw new StrictJsonError('TRAILING_DATA', `Unexpected trailing token at offset ${pos}.`, pos);
  }
  return result;
}
