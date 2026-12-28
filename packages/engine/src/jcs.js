// RFC 8785 (JCS) Canonical JSON Serializer & SHA-256 Digest Helper.
// Works identically in Browser (Main Thread & Web Workers) and Node.js >= 20.

export function canonicalizeJson(value) {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError("Non-finite number not allowed in RFC 8785 JSON");
    }
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (t === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalizeJson(item)).join(",") + "]";
  }
  if (t === "object") {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort(); // JS string sort compares UTF-16 code units, matching RFC 8785 Section 3.2.3
    return (
      "{" +
      keys.map((k) => JSON.stringify(k) + ":" + canonicalizeJson(value[k])).join(",") +
      "}"
    );
  }
  throw new TypeError(`Unsupported value type in RFC 8785 JSON: ${t}`);
}

export async function sha256HexFromBytes(bytes) {
  const buf = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", buf);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function sha256HexFromText(text) {
  return sha256HexFromBytes(new TextEncoder().encode(text));
}

export async function canonicalDigest(obj) {
  const canonical = canonicalizeJson(obj);
  const sha256 = await sha256HexFromText(canonical);
  return { canonical, sha256 };
}
