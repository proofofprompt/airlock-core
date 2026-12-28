/**
 * Pure-ESM RFC 8785 (JCS) JSON Canonicalization Scheme serializer
 * plus strict JSON parser that rejects duplicate object keys (RFC 8785 strict JSON).
 */

/**
 * Serialize a JS value according to RFC 8785 (UTF-16 code-unit key ordering,
 * ES2015 number formatting, no whitespace). Rejects NaN, Infinity, undefined,
 * BigInt, and symbols.
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalizeJson(value) {
  if (value === null) {
    return "null";
  }
  const type = typeof value;
  if (type === "boolean") {
    return value ? "true" : "false";
  }
  if (type === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("RFC 8785 forbids NaN and Infinity");
    }
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (type === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalizeJson(item)).join(",") + "]";
  }
  if (type === "object") {
    const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const parts = [];
    for (const k of keys) {
      const v = value[k];
      if (v === undefined) {
        throw new Error(`Undefined value not permitted in canonical JSON at key "${k}"`);
      }
      parts.push(JSON.stringify(k) + ":" + canonicalizeJson(v));
    }
    return "{" + parts.join(",") + "}";
  }
  throw new TypeError(`Unsupported type in canonical JSON: ${type}`);
}

/**
 * Strict JSON parser that rejects duplicate object keys at any nesting level
 * (RFC 8259 / RFC 8785 strict JSON) before returning parsed JS value.
 * @param {string} text
 * @returns {unknown}
 */
export function parseStrictJson(text) {
  if (typeof text !== "string") {
    throw new TypeError("parseStrictJson expects a UTF-8 string");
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

  function parseString() {
    const start = pos;
    if (text[pos] !== '"') {
      throw new SyntaxError(`Expected '"' at position ${pos}`);
    }
    pos++;
    while (pos < len) {
      const c = text[pos];
      if (c === '"') {
        pos++;
        return JSON.parse(text.slice(start, pos));
      }
      if (c === "\\") {
        pos += 2;
        if (pos > len) {
          throw new SyntaxError("Unterminated escape in string");
        }
        continue;
      }
      if (text.charCodeAt(pos) < 0x20) {
        throw new SyntaxError(`Unescaped control char at position ${pos}`);
      }
      pos++;
    }
    throw new SyntaxError("Unterminated string literal");
  }

  function parseNumber() {
    const start = pos;
    if (text[pos] === "-") pos++;
    if (pos >= len) throw new SyntaxError("Unexpected end of number");
    if (text[pos] === "0") {
      pos++;
    } else if (text[pos] >= "1" && text[pos] <= "9") {
      while (pos < len && text[pos] >= "0" && text[pos] <= "9") pos++;
    } else {
      throw new SyntaxError(`Invalid number at position ${pos}`);
    }
    if (text[pos] === ".") {
      pos++;
      if (pos >= len || text[pos] < "0" || text[pos] > "9") {
        throw new SyntaxError(`Invalid fraction at position ${pos}`);
      }
      while (pos < len && text[pos] >= "0" && text[pos] <= "9") pos++;
    }
    if (text[pos] === "e" || text[pos] === "E") {
      pos++;
      if (text[pos] === "+" || text[pos] === "-") pos++;
      if (pos >= len || text[pos] < "0" || text[pos] > "9") {
        throw new SyntaxError(`Invalid exponent at position ${pos}`);
      }
      while (pos < len && text[pos] >= "0" && text[pos] <= "9") pos++;
    }
    return JSON.parse(text.slice(start, pos));
  }

  function parseObject() {
    pos++; // '{'
    skipWs();
    const obj = {};
    const seen = new Set();
    if (text[pos] === "}") {
      pos++;
      return obj;
    }
    while (true) {
      skipWs();
      const key = parseString();
      if (seen.has(key)) {
        throw new SyntaxError(`Duplicate JSON object key "${key}"`);
      }
      seen.add(key);
      skipWs();
      if (text[pos] !== ":") {
        throw new SyntaxError(`Expected ':' after key "${key}" at position ${pos}`);
      }
      pos++;
      const val = parseValue();
      obj[key] = val;
      skipWs();
      if (text[pos] === "}") {
        pos++;
        return obj;
      }
      if (text[pos] !== ",") {
        throw new SyntaxError(`Expected ',' or '}' at position ${pos}`);
      }
      pos++;
    }
  }

  function parseArray() {
    pos++; // '['
    skipWs();
    const arr = [];
    if (text[pos] === "]") {
      pos++;
      return arr;
    }
    while (true) {
      arr.push(parseValue());
      skipWs();
      if (text[pos] === "]") {
        pos++;
        return arr;
      }
      if (text[pos] !== ",") {
        throw new SyntaxError(`Expected ',' or ']' at position ${pos}`);
      }
      pos++;
    }
  }

  function parseValue() {
    skipWs();
    if (pos >= len) {
      throw new SyntaxError("Unexpected end of JSON input");
    }
    const c = text[pos];
    if (c === "{") return parseObject();
    if (c === "[") return parseArray();
    if (c === '"') return parseString();
    if (c === "-" || (c >= "0" && c <= "9")) return parseNumber();
    if (text.startsWith("true", pos)) {
      pos += 4;
      return true;
    }
    if (text.startsWith("false", pos)) {
      pos += 5;
      return false;
    }
    if (text.startsWith("null", pos)) {
      pos += 4;
      return null;
    }
    throw new SyntaxError(`Unexpected token '${c}' at position ${pos}`);
  }

  const result = parseValue();
  skipWs();
  if (pos !== len) {
    throw new SyntaxError(`Trailing characters in JSON at position ${pos}`);
  }
  return result;
}
