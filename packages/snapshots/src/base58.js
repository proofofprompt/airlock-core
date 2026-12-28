/**
 * Pure-ESM zero-dependency Solana Base58 encoder/decoder and 32-byte pubkey validator.
 * Uses the standard Bitcoin/Solana Base58 alphabet.
 */

const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const ALPHABET_MAP = new Int16Array(128).fill(-1);
for (let i = 0; i < ALPHABET.length; i++) {
  ALPHABET_MAP[ALPHABET.charCodeAt(i)] = i;
}

/**
 * Decode a strict Base58 string to raw bytes.
 * Rejects whitespace, empty string, or any non-Base58 character.
 * @param {string} str
 * @returns {Uint8Array}
 */
export function decodeBase58(str) {
  if (typeof str !== "string" || str.length === 0) {
    throw new Error("Base58 input must be a non-empty string");
  }

  let leadingOnes = 0;
  while (leadingOnes < str.length && str[leadingOnes] === "1") {
    leadingOnes++;
  }

  // Big-endian base-256 buffer (sufficient upper bound: ceil(len * log(58)/log(256)) + 1)
  const size = Math.ceil((str.length * 733) / 1000) + 1;
  const b256 = new Uint8Array(size);
  let length = 0;

  for (let i = leadingOnes; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code >= 128) {
      throw new Error(`Invalid Base58 character at index ${i}`);
    }
    let carry = ALPHABET_MAP[code];
    if (carry === -1) {
      throw new Error(`Invalid Base58 character '${str[i]}' at index ${i}`);
    }

    let j = 0;
    for (let k = size - 1; (carry !== 0 || j < length) && k >= 0; k--, j++) {
      carry += 58 * b256[k];
      b256[k] = carry % 256;
      carry = Math.floor(carry / 256);
    }
    length = j;
  }

  let start = size - length;
  while (start < size && b256[start] === 0) {
    start++;
  }

  const out = new Uint8Array(leadingOnes + (size - start));
  out.fill(0, 0, leadingOnes);
  for (let i = start, dst = leadingOnes; i < size; i++, dst++) {
    out[dst] = b256[i];
  }
  return out;
}

/**
 * Encode raw bytes to canonical Base58 string.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function encodeBase58(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError("encodeBase58 expects Uint8Array");
  }
  if (bytes.length === 0) {
    return "";
  }

  let leadingZeros = 0;
  while (leadingZeros < bytes.length && bytes[leadingZeros] === 0) {
    leadingZeros++;
  }

  const size = Math.ceil(((bytes.length - leadingZeros) * 138) / 100) + 1;
  const b58 = new Uint8Array(size);
  let length = 0;

  for (let i = leadingZeros; i < bytes.length; i++) {
    let carry = bytes[i];
    let j = 0;
    for (let k = size - 1; (carry !== 0 || j < length) && k >= 0; k--, j++) {
      carry += 256 * b58[k];
      b58[k] = carry % 58;
      carry = Math.floor(carry / 58);
    }
    length = j;
  }

  let start = size - length;
  while (start < size && b58[start] === 0) {
    start++;
  }

  let out = "1".repeat(leadingZeros);
  for (let i = start; i < size; i++) {
    out += ALPHABET[b58[i]];
  }
  return out;
}

/**
 * Strictly decode and validate a 32-byte Solana public key.
 * Also accepts an already-decoded 32-byte Uint8Array.
 * @param {string | Uint8Array} pubkey
 * @returns {Uint8Array} 32-byte raw public key
 */
export function decodeSolanaPubkey32(pubkey) {
  if (pubkey instanceof Uint8Array) {
    if (pubkey.length !== 32) {
      throw new Error(`Solana public key must be 32 bytes, got ${pubkey.length}`);
    }
    return new Uint8Array(pubkey);
  }
  if (typeof pubkey !== "string") {
    throw new Error("Solana public key must be a Base58 string or 32-byte Uint8Array");
  }
  // Solana Base58 pubkeys are 32..44 chars with no surrounding whitespace
  if (pubkey.length < 32 || pubkey.length > 44) {
    throw new Error(`Solana public key Base58 length out of range: ${pubkey.length}`);
  }
  const bytes = decodeBase58(pubkey);
  if (bytes.length !== 32) {
    throw new Error(`Decoded Solana public key must be exactly 32 bytes, got ${bytes.length}`);
  }
  // Ensure canonical encoding round-trips identically
  if (encodeBase58(bytes) !== pubkey) {
    throw new Error("Non-canonical Base58 encoding for Solana public key");
  }
  return bytes;
}

/**
 * Return true iff input is a valid canonical 32-byte Base58 Solana public key.
 * @param {unknown} pubkey
 * @returns {boolean}
 */
export function isValidSolanaPubkey(pubkey) {
  if (typeof pubkey !== "string") {
    return false;
  }
  try {
    decodeSolanaPubkey32(pubkey);
    return true;
  } catch {
    return false;
  }
}

/**
 * Lexicographical unsigned byte comparison of two Uint8Arrays.
 * Used for Airlock Merkle v1 raw 32-byte public key sorting AND Merkle parent child ordering.
 * @param {Uint8Array} a
 * @param {Uint8Array} b
 * @returns {-1 | 0 | 1}
 */
export function compareBytesLex(a, b) {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    if (a[i] < b[i]) return -1;
    if (a[i] > b[i]) return 1;
  }
  if (a.length < b.length) return -1;
  if (a.length > b.length) return 1;
  return 0;
}
