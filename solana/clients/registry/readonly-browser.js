/**
 * Airlock Nine — Wallet-Free, Zero-Dependency Read-Only Solana Registry Inspector
 * (Browser-Compatible & Node 22+ Pure ES Module)
 *
 * Designed for direct browser embedding AND CLI use via readonly-inspector.mjs.
 * - ZERO external dependencies (no @solana/web3.js, no @coral-xyz/anchor, no Buffer polyfills).
 * - ZERO wallet requirement, ZERO private keys, ZERO write paths.
 * - Uses only standard Web APIs (fetch, crypto.subtle, TextEncoder, TextDecoder, DataView, BigInt).
 * - Refuses mainnet RPC URLs and mainnet genesis hash unconditionally.
 *
 * SCOPE DISCLAIMER (Airlock specification Section 6):
 * On-chain ModelSpec and CounterexampleProof records commit to canonical off-chain digests only.
 * Even `status === 1 (REPLAY_ATTESTED)` certifies deterministic replay of the abstract finite
 * model ONLY — NOT deployed Solana vault code.
 */

export const DEVNET_GENESIS_HASH = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";
export const MAINNET_GENESIS_HASH = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";

export const PROOF_STATUS = Object.freeze({
  SUBMITTED: 0,
  REPLAY_ATTESTED: 1,
});

export const PROOF_STATUS_LABELS = Object.freeze({
  0: "SUBMITTED",
  1: "REPLAY_ATTESTED",
});

export const REPLAY_ATTESTATION_SCOPE_DISCLAIMER =
  "Even REPLAY_ATTESTED certifies deterministic replay of the abstract finite model ONLY — NOT deployed Solana vault code.";

export const SEEDS = Object.freeze({
  CONFIG: "config",
  MODEL: "model",
  PROOF: "proof",
  BADGE: "badge",
});

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

// ---------------------------------------------------------------------------
// Cluster Safety Guards (Mainnet Refusal)
// ---------------------------------------------------------------------------

export function assertSafeRpcUrl(rpcUrl) {
  if (typeof rpcUrl !== "string" || !rpcUrl.trim()) {
    throw new Error("RPC URL must be a non-empty string");
  }
  const lower = rpcUrl.toLowerCase();
  if (
    lower.includes("mainnet") ||
    lower.includes("api.solana.com") && !lower.includes("devnet") && !lower.includes("testnet")
  ) {
    throw new Error(`REFUSED: Mainnet RPC URL is strictly prohibited: ${rpcUrl}`);
  }
}

export function assertSafeGenesisHash(genesisHash, expectedGenesis = null) {
  if (!genesisHash || typeof genesisHash !== "string") {
    throw new Error("Missing cluster genesis hash");
  }
  if (genesisHash === MAINNET_GENESIS_HASH) {
    throw new Error(`REFUSED: Connected cluster is Solana Mainnet (${MAINNET_GENESIS_HASH})`);
  }
  if (expectedGenesis && genesisHash !== expectedGenesis) {
    throw new Error(
      `Cluster genesis hash mismatch: observed ${genesisHash}, expected ${expectedGenesis}`
    );
  }
}

// ---------------------------------------------------------------------------
// Base58 & Hex & Base64 Pure-JS Helpers
// ---------------------------------------------------------------------------

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_MAP = new Int16Array(128).fill(-1);
for (let i = 0; i < BASE58_ALPHABET.length; i++) {
  BASE58_MAP[BASE58_ALPHABET.charCodeAt(i)] = i;
}

export function base58Encode(bytes) {
  const input = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (input.length === 0) return "";
  let zeros = 0;
  while (zeros < input.length && input[zeros] === 0) zeros++;

  const size = ((input.length - zeros) * 138) / 100 + 1;
  const b58 = new Uint8Array(Math.ceil(size));
  let length = 0;

  for (let i = zeros; i < input.length; i++) {
    let carry = input[i];
    let j = 0;
    for (let k = b58.length - 1; (carry !== 0 || j < length) && k >= 0; k--, j++) {
      carry += 256 * b58[k];
      b58[k] = carry % 58;
      carry = Math.floor(carry / 58);
    }
    length = j;
  }

  let it = b58.length - length;
  while (it < b58.length && b58[it] === 0) it++;

  let out = "1".repeat(zeros);
  for (; it < b58.length; it++) {
    out += BASE58_ALPHABET[b58[it]];
  }
  return out;
}

export function base58Decode(str) {
  if (typeof str !== "string" || str.length === 0) {
    throw new Error("Invalid Base58 string");
  }
  let zeros = 0;
  while (zeros < str.length && str[zeros] === "1") zeros++;

  const size = Math.ceil(((str.length - zeros) * 733) / 1000) + 1;
  const b256 = new Uint8Array(size);
  let length = 0;

  for (let i = zeros; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code >= 128 || BASE58_MAP[code] === -1) {
      throw new Error(`Invalid Base58 character at index ${i}`);
    }
    let carry = BASE58_MAP[code];
    let j = 0;
    for (let k = b256.length - 1; (carry !== 0 || j < length) && k >= 0; k--, j++) {
      carry += 58 * b256[k];
      b256[k] = carry % 256;
      carry = Math.floor(carry / 256);
    }
    length = j;
  }

  let it = b256.length - length;
  while (it < b256.length && b256[it] === 0) it++;

  const out = new Uint8Array(zeros + (b256.length - it));
  let idx = zeros;
  while (it < b256.length) {
    out[idx++] = b256[it++];
  }
  return out;
}

export function pubkeyToBytes(pubkeyOrBytes) {
  if (pubkeyOrBytes instanceof Uint8Array) {
    if (pubkeyOrBytes.length !== 32) {
      throw new Error(`Expected 32-byte Pubkey, got ${pubkeyOrBytes.length}`);
    }
    return pubkeyOrBytes;
  }
  if (typeof pubkeyOrBytes === "string") {
    const decoded = base58Decode(pubkeyOrBytes.trim());
    if (decoded.length !== 32) {
      throw new Error(`Invalid Solana Pubkey length (${decoded.length}): ${pubkeyOrBytes}`);
    }
    return decoded;
  }
  throw new Error("Pubkey must be a Base58 string or 32-byte Uint8Array");
}

export function bytesToHex(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let hex = "";
  for (let i = 0; i < arr.length; i++) {
    hex += arr[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export function hexToBytes(hex, expectedLen = null) {
  if (typeof hex !== "string" || !/^[0-9a-fA-F]*$/.test(hex) || hex.length % 2 !== 0) {
    throw new Error(`Invalid hex string: ${hex}`);
  }
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  if (expectedLen !== null && bytes.length !== expectedLen) {
    throw new Error(`Expected ${expectedLen} bytes from hex, got ${bytes.length}`);
  }
  return bytes;
}

export function base64ToBytes(b64) {
  if (typeof atob === "function") {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }
  // Fallback for older Node environments without global atob
  return Uint8Array.from(globalThis.Buffer.from(b64, "base64"));
}

function concatBytes(parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function u16ToLeBytes(val) {
  const n = Number(val);
  if (!Number.isInteger(n) || n < 0 || n > 0xffff) {
    throw new Error(`Invalid u16 value: ${val}`);
  }
  const buf = new Uint8Array(2);
  new DataView(buf.buffer).setUint16(0, n, true);
  return buf;
}

function u64ToLeBytes(val) {
  const bn = typeof val === "bigint" ? val : BigInt(val);
  if (bn < 0n || bn > 0xffffffffffffffffn) {
    throw new Error(`Invalid u64 value: ${val}`);
  }
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigUint64(0, bn, true);
  return buf;
}

// ---------------------------------------------------------------------------
// SHA-256 (WebCrypto) & Pure-JS Ed25519 On-Curve Check for Solana PDAs
// ---------------------------------------------------------------------------

export async function sha256Bytes(data) {
  const bytes =
    typeof data === "string"
      ? textEncoder.encode(data)
      : data instanceof Uint8Array
        ? data
        : new Uint8Array(data);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return new Uint8Array(digest);
}

export async function sha256Hex(data) {
  return bytesToHex(await sha256Bytes(data));
}

// Ed25519 field prime P = 2^255 - 19
const ED25519_P = (1n << 255n) - 19n;
const ED25519_EXP = (ED25519_P - 1n) >> 1n;

function mod(a, p) {
  const r = a % p;
  return r >= 0n ? r : r + p;
}

function modPow(base, exp, modulus) {
  let result = 1n;
  let b = mod(base, modulus);
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) {
      result = (result * b) % modulus;
    }
    e >>= 1n;
    b = (b * b) % modulus;
  }
  return result;
}

// d = -121665 * 121666^(-1) mod P
const ED25519_D = mod(-121665n * modPow(121666n, ED25519_P - 2n, ED25519_P), ED25519_P);

/**
 * Matches Solana / curve25519-dalek `CompressedEdwardsY::decompress().is_some()`.
 * A 32-byte candidate is a valid PDA iff it is NOT on the Ed25519 curve.
 */
export function isOnEd25519Curve(bytes32) {
  if (!(bytes32 instanceof Uint8Array) || bytes32.length !== 32) {
    throw new Error("isOnEd25519Curve expects 32-byte Uint8Array");
  }
  let y = 0n;
  for (let i = 0; i < 32; i++) {
    const byte = i === 31 ? bytes32[i] & 0x7f : bytes32[i];
    y |= BigInt(byte) << BigInt(i * 8);
  }
  y %= ED25519_P;

  const y2 = (y * y) % ED25519_P;
  const u = mod(y2 - 1n, ED25519_P);
  if (u === 0n) {
    return true;
  }
  const v = mod(ED25519_D * y2 + 1n, ED25519_P);
  const vInv = modPow(v, ED25519_P - 2n, ED25519_P);
  const ratio = (u * vInv) % ED25519_P;
  // Euler's criterion: ratio is a quadratic residue mod P iff ratio^((P-1)/2) == 1 mod P
  return modPow(ratio, ED25519_EXP, ED25519_P) === 1n;
}

const PDA_MARKER = textEncoder.encode("ProgramDerivedAddress");

export async function findProgramAddress(seeds, programId) {
  const progBytes = pubkeyToBytes(programId);
  const seedBytes = seeds.map((s) => {
    const arr = typeof s === "string" ? textEncoder.encode(s) : new Uint8Array(s);
    if (arr.length > 32) {
      throw new Error(`Max seed length exceeded (${arr.length} > 32)`);
    }
    return arr;
  });

  for (let bump = 255; bump >= 0; bump--) {
    const candidate = await sha256Bytes(
      concatBytes([...seedBytes, new Uint8Array([bump]), progBytes, PDA_MARKER])
    );
    if (!isOnEd25519Curve(candidate)) {
      return { address: base58Encode(candidate), bytes: candidate, bump };
    }
  }
  throw new Error("Unable to find a viable program address nonce");
}

// ---------------------------------------------------------------------------
// Airlock Registry PDA Derivations (Airlock specification Section 6)
// ---------------------------------------------------------------------------

export async function deriveConfigPda(programId) {
  return findProgramAddress([textEncoder.encode(SEEDS.CONFIG)], programId);
}

export async function deriveModelSpecPda(programId, authorPubkey, specHashHex) {
  return findProgramAddress(
    [
      textEncoder.encode(SEEDS.MODEL),
      pubkeyToBytes(authorPubkey),
      hexToBytes(specHashHex, 32),
    ],
    programId
  );
}

export async function deriveCounterexampleProofPda(
  programId,
  modelSpecPda,
  finderPubkey,
  traceHashHex
) {
  return findProgramAddress(
    [
      textEncoder.encode(SEEDS.PROOF),
      pubkeyToBytes(modelSpecPda),
      pubkeyToBytes(finderPubkey),
      hexToBytes(traceHashHex, 32),
    ],
    programId
  );
}

export async function deriveBadgeRecordPda(programId, seasonId, recipientPubkey, badgeCode) {
  return findProgramAddress(
    [
      textEncoder.encode(SEEDS.BADGE),
      u64ToLeBytes(seasonId),
      pubkeyToBytes(recipientPubkey),
      u16ToLeBytes(badgeCode),
    ],
    programId
  );
}

// ---------------------------------------------------------------------------
// Anchor Account Discriminators & Raw Borsh Account Decoders
// ---------------------------------------------------------------------------

const discriminatorCache = new Map();

export async function accountDiscriminator(accountName) {
  if (!discriminatorCache.has(accountName)) {
    const hash = await sha256Bytes(`account:${accountName}`);
    discriminatorCache.set(accountName, hash.slice(0, 8));
  }
  return discriminatorCache.get(accountName);
}

async function assertDiscriminator(bytes, accountName) {
  if (bytes.length < 8) {
    throw new Error(`${accountName} account data too short (${bytes.length} bytes)`);
  }
  const expected = await accountDiscriminator(accountName);
  const actual = bytes.slice(0, 8);
  if (!bytesEqual(expected, actual)) {
    throw new Error(
      `${accountName} discriminator mismatch: got ${bytesToHex(actual)}, expected ${bytesToHex(expected)}`
    );
  }
}

export async function decodeRegistryConfig(rawBytes) {
  const bytes = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
  await assertDiscriminator(bytes, "RegistryConfig");
  if (bytes.length < 105) {
    throw new Error(`RegistryConfig too short: ${bytes.length} < 105`);
  }
  const authority = base58Encode(bytes.slice(8, 40));
  const badgeIssuer = base58Encode(bytes.slice(40, 72));
  const verifierAuthority = base58Encode(bytes.slice(72, 104));
  const bump = bytes[104];
  return {
    accountType: "RegistryConfig",
    authority,
    badgeIssuer,
    verifierAuthority,
    bump,
  };
}

export async function decodeModelSpec(rawBytes) {
  const bytes = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
  await assertDiscriminator(bytes, "ModelSpec");
  if (bytes.length < 79) {
    throw new Error(`ModelSpec too short: ${bytes.length} < 79`);
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const author = base58Encode(bytes.slice(8, 40));
  const specHash = bytesToHex(bytes.slice(40, 72));
  const invariantCount = view.getUint16(72, true);
  const bump = bytes[74];
  const uriLen = view.getUint32(75, true);
  if (uriLen > 200 || 79 + uriLen > bytes.length) {
    throw new Error(`ModelSpec invalid metadata_uri length: ${uriLen}`);
  }
  const metadataUri = textDecoder.decode(bytes.slice(79, 79 + uriLen));
  return {
    accountType: "ModelSpec",
    author,
    specHash,
    invariantCount,
    bump,
    metadataUri,
  };
}

export async function decodeCounterexampleProof(rawBytes) {
  const bytes = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
  await assertDiscriminator(bytes, "CounterexampleProof");
  if (bytes.length < 182) {
    throw new Error(`CounterexampleProof too short: ${bytes.length} < 182`);
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const modelSpec = base58Encode(bytes.slice(8, 40));
  const finder = base58Encode(bytes.slice(40, 72));
  const traceHash = bytesToHex(bytes.slice(72, 104));
  const steps = view.getUint32(104, true);
  const status = bytes[108];
  const attestedByBytes = bytes.slice(109, 141);
  const attestedBy = base58Encode(attestedByBytes);
  const attestedAtSlot = view.getBigUint64(141, true).toString();
  const replayDigest = bytesToHex(bytes.slice(149, 181));
  const bump = bytes[181];

  const isAttested = status === PROOF_STATUS.REPLAY_ATTESTED;
  return {
    accountType: "CounterexampleProof",
    modelSpec,
    finder,
    traceHash,
    steps,
    status,
    statusLabel: PROOF_STATUS_LABELS[status] ?? `UNKNOWN(${status})`,
    isReplayAttested: isAttested,
    attestedBy: isAttested ? attestedBy : null,
    attestedByRaw: attestedBy,
    attestedAtSlot: isAttested ? attestedAtSlot : null,
    replayDigest: isAttested ? replayDigest : null,
    replayDigestRaw: replayDigest,
    bump,
    scopeDisclaimer: REPLAY_ATTESTATION_SCOPE_DISCLAIMER,
  };
}

export async function decodeBadgeRecord(rawBytes) {
  const bytes = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
  await assertDiscriminator(bytes, "BadgeRecord");
  if (bytes.length < 123) {
    throw new Error(`BadgeRecord too short: ${bytes.length} < 123`);
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const seasonId = view.getBigUint64(8, true).toString();
  const recipient = base58Encode(bytes.slice(16, 48));
  const badgeCode = view.getUint16(48, true);
  const evidenceDigest = bytesToHex(bytes.slice(50, 82));
  const issuer = base58Encode(bytes.slice(82, 114));
  const issuedAtSlot = view.getBigUint64(114, true).toString();
  const bump = bytes[122];
  return {
    accountType: "BadgeRecord",
    seasonId,
    recipient,
    badgeCode,
    evidenceDigest,
    issuer,
    issuedAtSlot,
    bump,
  };
}

// ---------------------------------------------------------------------------
// Strict JSON Parsing (Duplicate-Key Rejection) & RFC 8785 (JCS)
// ---------------------------------------------------------------------------

/**
 * Lightweight strict JSON parser that rejects duplicate object keys and
 * non-finite numbers before delegating values to standard JS primitives.
 */
export function parseStrictJson(text) {
  if (typeof text !== "string") {
    throw new Error("Expected UTF-8 JSON string");
  }
  let i = 0;
  const n = text.length;

  function skipWs() {
    while (i < n) {
      const c = text.charCodeAt(i);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i++;
      else break;
    }
  }

  function parseString() {
    const start = i;
    if (text[i] !== '"') throw new Error(`Expected '"' at ${i}`);
    i++;
    while (i < n) {
      const ch = text[i];
      if (ch === "\\") {
        i += 2;
      } else if (ch === '"') {
        i++;
        return JSON.parse(text.slice(start, i));
      } else {
        i++;
      }
    }
    throw new Error("Unterminated JSON string");
  }

  function parseValue() {
    skipWs();
    if (i >= n) throw new Error("Unexpected end of JSON input");
    const ch = text[i];
    if (ch === "{") return parseObject();
    if (ch === "[") return parseArray();
    if (ch === '"') return parseString();
    if (ch === "t") {
      if (text.slice(i, i + 4) !== "true") throw new Error(`Invalid token at ${i}`);
      i += 4;
      return true;
    }
    if (ch === "f") {
      if (text.slice(i, i + 5) !== "false") throw new Error(`Invalid token at ${i}`);
      i += 5;
      return false;
    }
    if (ch === "n") {
      if (text.slice(i, i + 4) !== "null") throw new Error(`Invalid token at ${i}`);
      i += 4;
      return null;
    }
    return parseNumber();
  }

  function parseNumber() {
    const start = i;
    if (text[i] === "-") i++;
    if (i >= n) throw new Error(`Invalid number at ${start}`);
    if (text[i] === "0") {
      i++;
    } else if (text[i] >= "1" && text[i] <= "9") {
      while (i < n && text[i] >= "0" && text[i] <= "9") i++;
    } else {
      throw new Error(`Invalid number at ${start}`);
    }
    if (i < n && text[i] === ".") {
      i++;
      if (i >= n || text[i] < "0" || text[i] > "9") {
        throw new Error(`Invalid fractional number at ${start}`);
      }
      while (i < n && text[i] >= "0" && text[i] <= "9") i++;
    }
    if (i < n && (text[i] === "e" || text[i] === "E")) {
      i++;
      if (i < n && (text[i] === "+" || text[i] === "-")) i++;
      if (i >= n || text[i] < "0" || text[i] > "9") {
        throw new Error(`Invalid exponent at ${start}`);
      }
      while (i < n && text[i] >= "0" && text[i] <= "9") i++;
    }
    const raw = text.slice(start, i);
    const num = Number(raw);
    if (!Number.isFinite(num)) {
      throw new Error(`Non-finite JSON number rejected: ${raw}`);
    }
    return num;
  }

  function parseArray() {
    i++; // '['
    const arr = [];
    skipWs();
    if (text[i] === "]") {
      i++;
      return arr;
    }
    while (true) {
      arr.push(parseValue());
      skipWs();
      if (text[i] === ",") {
        i++;
      } else if (text[i] === "]") {
        i++;
        return arr;
      } else {
        throw new Error(`Expected ',' or ']' at ${i}`);
      }
    }
  }

  function parseObject() {
    i++; // '{'
    const obj = {};
    const seen = new Set();
    skipWs();
    if (text[i] === "}") {
      i++;
      return obj;
    }
    while (true) {
      skipWs();
      const key = parseString();
      if (seen.has(key)) {
        throw new Error(`Duplicate JSON key rejected: ${JSON.stringify(key)}`);
      }
      seen.add(key);
      skipWs();
      if (text[i] !== ":") throw new Error(`Expected ':' at ${i}`);
      i++;
      obj[key] = parseValue();
      skipWs();
      if (text[i] === ",") {
        i++;
      } else if (text[i] === "}") {
        i++;
        return obj;
      } else {
        throw new Error(`Expected ',' or '}' at ${i}`);
      }
    }
  }

  const val = parseValue();
  skipWs();
  if (i !== n) throw new Error(`Trailing garbage in JSON at position ${i}`);
  return val;
}

/**
 * RFC 8785 (JCS) Canonicalization.
 * - UTF-16 code unit lexicographical key sorting (standard JS `.sort()`).
 * - ES6 number serialization via `JSON.stringify` (exact RFC 8785 §3.2.2.3).
 */
export function canonicalizeJcs(value) {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    if (!Number.isFinite(value)) {
      throw new Error(`Non-finite number not permitted in RFC 8785: ${value}`);
    }
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (t === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalizeJcs(item)).join(",") + "]";
  }
  if (t === "object") {
    const keys = Object.keys(value).sort();
    const parts = [];
    for (const k of keys) {
      const v = value[k];
      if (v === undefined) continue;
      parts.push(`${JSON.stringify(k)}:${canonicalizeJcs(v)}`);
    }
    return "{" + parts.join(",") + "}";
  }
  throw new Error(`Unsupported value type in RFC 8785 JCS: ${t}`);
}

const DESCRIPTOR_SELF_KEYS = new Set(["descriptorDigest", "specDigest", "selfDigest", "digest"]);
const MANIFEST_SELF_KEYS = new Set(["buildDigest", "manifestDigest", "selfDigest", "digest"]);
const REPORT_SELF_KEYS = new Set(["reportDigest", "selfDigest", "digest"]);
const WITNESS_SELF_KEYS = new Set(["witnessDigest", "traceDigest", "selfDigest", "digest"]);
const NONDETERMINISTIC_KEYS = new Set([
  "elapsedMs",
  "elapsedTimeMs",
  "timestamp",
  "localTimestamp",
  "createdAt",
]);

function stripKeys(obj, keysToStrip) {
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (!keysToStrip.has(k)) out[k] = v;
  }
  return out;
}

export async function canonicalSha256Hex(obj, keysToStrip = null) {
  const target = keysToStrip && obj && typeof obj === "object" ? stripKeys(obj, keysToStrip) : obj;
  return sha256Hex(canonicalizeJcs(target));
}

/**
 * Recomputes canonical RFC 8785 SHA-256 digests of an Airlock Nine portable export artifact
 * and validates internal digest cross-references.
 */
export async function computeArtifactDigests(artifactInput) {
  const doc = typeof artifactInput === "string" ? parseStrictJson(artifactInput) : artifactInput;
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
    throw new Error("Artifact must be a JSON object");
  }
  for (const sec of ["descriptor", "manifest", "report"]) {
    if (!doc[sec] || typeof doc[sec] !== "object") {
      throw new Error(`Missing required artifact section: ${sec}`);
    }
  }

  for (const sec of ["descriptor", "manifest", "report", "witness"]) {
    const obj = doc[sec];
    if (obj && typeof obj === "object") {
      for (const badKey of NONDETERMINISTIC_KEYS) {
        if (badKey in obj) {
          throw new Error(`Non-deterministic field '${badKey}' prohibited inside '${sec}'`);
        }
      }
    }
  }

  const descriptorDigest = await canonicalSha256Hex(doc.descriptor, DESCRIPTOR_SELF_KEYS);
  const buildDigest = await canonicalSha256Hex(doc.manifest, MANIFEST_SELF_KEYS);
  const reportDigest = await canonicalSha256Hex(doc.report, REPORT_SELF_KEYS);
  const witnessDigest =
    doc.witness && typeof doc.witness === "object"
      ? await canonicalSha256Hex(doc.witness, WITNESS_SELF_KEYS)
      : null;

  const internalMismatches = [];
  const checkRef = (field, declared, computed) => {
    if (declared !== undefined && declared !== null && declared !== computed) {
      internalMismatches.push({ field, declared, computed });
    }
  };

  if (doc.digests && typeof doc.digests === "object") {
    checkRef("digests.descriptorDigest", doc.digests.descriptorDigest, descriptorDigest);
    checkRef("digests.buildDigest", doc.digests.buildDigest, buildDigest);
    checkRef("digests.reportDigest", doc.digests.reportDigest, reportDigest);
    if (witnessDigest !== null) {
      checkRef("digests.witnessDigest", doc.digests.witnessDigest, witnessDigest);
    }
  }
  checkRef("manifest.descriptorDigest", doc.manifest.descriptorDigest, descriptorDigest);
  checkRef("report.descriptorDigest", doc.report.descriptorDigest, descriptorDigest);
  checkRef("report.buildDigest", doc.report.buildDigest, buildDigest);
  if (witnessDigest !== null) {
    checkRef("report.witnessDigest", doc.report.witnessDigest, witnessDigest);
    checkRef("witness.descriptorDigest", doc.witness.descriptorDigest, descriptorDigest);
    checkRef("witness.buildDigest", doc.witness.buildDigest, buildDigest);
  }

  const invariantCount = Array.isArray(doc.descriptor.invariantIds)
    ? doc.descriptor.invariantIds.length
    : null;
  const steps =
    doc.witness && typeof doc.witness === "object"
      ? Number(
          doc.witness.stepCount ??
            (Array.isArray(doc.witness.steps) ? doc.witness.steps.length : 0)
        )
      : null;

  return {
    descriptorDigest,
    buildDigest,
    reportDigest,
    witnessDigest,
    invariantCount,
    steps,
    internalDigestConsistent: internalMismatches.length === 0,
    internalMismatches,
  };
}

// ---------------------------------------------------------------------------
// Direct Read-Only Solana JSON-RPC 2.0 Fetchers (Zero Wallet!)
// ---------------------------------------------------------------------------

export async function rpcCall(rpcUrl, method, params = []) {
  assertSafeRpcUrl(rpcUrl);
  const res = await globalThis.fetch(rpcUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  if (!res.ok) {
    throw new Error(`Solana RPC HTTP ${res.status} on ${method}`);
  }
  const payload = await res.json();
  if (payload.error) {
    throw new Error(`Solana RPC error on ${method}: ${JSON.stringify(payload.error)}`);
  }
  return payload.result;
}

export async function getClusterInfo(rpcUrl, commitment = "finalized", expectedGenesis = null) {
  const [genesisHash, version, slot] = await Promise.all([
    rpcCall(rpcUrl, "getGenesisHash", []),
    rpcCall(rpcUrl, "getVersion", []),
    rpcCall(rpcUrl, "getSlot", [{ commitment }]),
  ]);
  assertSafeGenesisHash(genesisHash, expectedGenesis);
  return { rpcUrl, commitment, genesisHash, version, slot };
}

export async function fetchRawAccount(rpcUrl, address, commitment = "finalized") {
  const res = await rpcCall(rpcUrl, "getAccountInfo", [
    address,
    { encoding: "base64", commitment },
  ]);
  if (!res || !res.value) {
    return null;
  }
  const { data, owner, lamports, executable, rentEpoch } = res.value;
  const rawBytes = base64ToBytes(Array.isArray(data) ? data[0] : data);
  return {
    address,
    owner,
    lamports,
    executable,
    rentEpoch,
    dataLen: rawBytes.length,
    rawBytes,
    contextSlot: res.context?.slot ?? null,
  };
}

export async function fetchRegistryConfig(rpcUrl, programId, commitment = "finalized") {
  const derived = await deriveConfigPda(programId);
  const acct = await fetchRawAccount(rpcUrl, derived.address, commitment);
  if (!acct) return null;
  if (acct.owner !== programId) {
    throw new Error(`RegistryConfig owner mismatch: ${acct.owner} != ${programId}`);
  }
  const decoded = await decodeRegistryConfig(acct.rawBytes);
  return {
    address: derived.address,
    owner: acct.owner,
    lamports: acct.lamports,
    dataLen: acct.dataLen,
    contextSlot: acct.contextSlot,
    pdaValid: decoded.bump === derived.bump,
    ...decoded,
  };
}

export async function fetchModelSpec(rpcUrl, programId, modelPda, commitment = "finalized") {
  const acct = await fetchRawAccount(rpcUrl, modelPda, commitment);
  if (!acct) return null;
  if (acct.owner !== programId) {
    throw new Error(`ModelSpec owner mismatch: ${acct.owner} != ${programId}`);
  }
  const decoded = await decodeModelSpec(acct.rawBytes);
  const derived = await deriveModelSpecPda(programId, decoded.author, decoded.specHash);
  return {
    address: modelPda,
    owner: acct.owner,
    lamports: acct.lamports,
    dataLen: acct.dataLen,
    contextSlot: acct.contextSlot,
    pdaValid: derived.address === modelPda && derived.bump === decoded.bump,
    ...decoded,
  };
}

export async function fetchCounterexampleProof(
  rpcUrl,
  programId,
  proofPda,
  commitment = "finalized"
) {
  const acct = await fetchRawAccount(rpcUrl, proofPda, commitment);
  if (!acct) return null;
  if (acct.owner !== programId) {
    throw new Error(`CounterexampleProof owner mismatch: ${acct.owner} != ${programId}`);
  }
  const decoded = await decodeCounterexampleProof(acct.rawBytes);
  const derived = await deriveCounterexampleProofPda(
    programId,
    decoded.modelSpec,
    decoded.finder,
    decoded.traceHash
  );
  return {
    address: proofPda,
    owner: acct.owner,
    lamports: acct.lamports,
    dataLen: acct.dataLen,
    contextSlot: acct.contextSlot,
    pdaValid: derived.address === proofPda && derived.bump === decoded.bump,
    ...decoded,
  };
}

export async function fetchBadgeRecord(rpcUrl, programId, badgePda, commitment = "finalized") {
  const acct = await fetchRawAccount(rpcUrl, badgePda, commitment);
  if (!acct) return null;
  if (acct.owner !== programId) {
    throw new Error(`BadgeRecord owner mismatch: ${acct.owner} != ${programId}`);
  }
  const decoded = await decodeBadgeRecord(acct.rawBytes);
  const derived = await deriveBadgeRecordPda(
    programId,
    decoded.seasonId,
    decoded.recipient,
    decoded.badgeCode
  );
  return {
    address: badgePda,
    owner: acct.owner,
    lamports: acct.lamports,
    dataLen: acct.dataLen,
    contextSlot: acct.contextSlot,
    pdaValid: derived.address === badgePda && derived.bump === decoded.bump,
    ...decoded,
  };
}

/**
 * Compares a decoded off-chain RFC 8785 portable artifact against on-chain ModelSpec and
 * CounterexampleProof records, catching any digest, step-count, or invariant-count tampering.
 */
export async function compareArtifactWithOnChain(artifactInput, onChainModel, onChainProof = null) {
  const computed = await computeArtifactDigests(artifactInput);
  const checks = {
    internalDigestConsistent: computed.internalDigestConsistent,
    specHashMatches: onChainModel ? computed.descriptorDigest === onChainModel.specHash : true,
    invariantCountMatches:
      onChainModel && computed.invariantCount !== null
        ? computed.invariantCount === onChainModel.invariantCount
        : true,
    traceHashMatches: onChainProof ? computed.witnessDigest === onChainProof.traceHash : true,
    stepsMatch:
      onChainProof && computed.steps !== null ? computed.steps === onChainProof.steps : true,
  };

  const mismatches = [];
  if (!checks.internalDigestConsistent) {
    mismatches.push({
      reason: "artifact_internal_digest_mismatch",
      details: computed.internalMismatches,
    });
  }
  if (!checks.specHashMatches) {
    mismatches.push({
      reason: "spec_hash_mismatch",
      computed: computed.descriptorDigest,
      onChain: onChainModel.specHash,
    });
  }
  if (!checks.invariantCountMatches) {
    mismatches.push({
      reason: "invariant_count_mismatch",
      computed: computed.invariantCount,
      onChain: onChainModel.invariantCount,
    });
  }
  if (!checks.traceHashMatches) {
    mismatches.push({
      reason: "trace_hash_mismatch",
      computed: computed.witnessDigest,
      onChain: onChainProof.traceHash,
    });
  }
  if (!checks.stepsMatch) {
    mismatches.push({
      reason: "steps_mismatch",
      computed: computed.steps,
      onChain: onChainProof.steps,
    });
  }

  return {
    match: Object.values(checks).every(Boolean),
    checks,
    mismatches,
    computed,
  };
}

/**
 * High-level browser/studio helper: inspects finalized on-chain Registry records with ZERO wallet.
 */
export async function inspectRegistryRecords({
  rpcUrl,
  programId,
  commitment = "finalized",
  expectedGenesis = null,
  includeConfig = true,
  modelPda = null,
  proofPda = null,
  altProofPda = null,
  badgePda = null,
  artifact = null,
  tamperedArtifact = null,
}) {
  const cluster = await getClusterInfo(rpcUrl, commitment, expectedGenesis);

  const [config, modelSpec, proof, altProof, badge] = await Promise.all([
    includeConfig ? fetchRegistryConfig(rpcUrl, programId, commitment) : Promise.resolve(null),
    modelPda ? fetchModelSpec(rpcUrl, programId, modelPda, commitment) : Promise.resolve(null),
    proofPda
      ? fetchCounterexampleProof(rpcUrl, programId, proofPda, commitment)
      : Promise.resolve(null),
    altProofPda
      ? fetchCounterexampleProof(rpcUrl, programId, altProofPda, commitment)
      : Promise.resolve(null),
    badgePda ? fetchBadgeRecord(rpcUrl, programId, badgePda, commitment) : Promise.resolve(null),
  ]);

  if (includeConfig && !config) throw new Error("RegistryConfig PDA not found on chain");
  if (modelPda && !modelSpec) throw new Error(`ModelSpec PDA not found: ${modelPda}`);
  if (proofPda && !proof) throw new Error(`CounterexampleProof PDA not found: ${proofPda}`);
  if (altProofPda && !altProof) {
    throw new Error(`Alternate CounterexampleProof PDA not found: ${altProofPda}`);
  }
  if (badgePda && !badge) throw new Error(`BadgeRecord PDA not found: ${badgePda}`);

  const pdaChecks = {
    configPdaValid: config ? config.pdaValid : true,
    modelPdaValid: modelSpec ? modelSpec.pdaValid : true,
    proofPdaValid: proof ? proof.pdaValid : true,
    proofReferencesModel:
      proof && modelSpec ? proof.modelSpec === modelSpec.address : true,
    proofAttesterMatchesConfig:
      proof && proof.isReplayAttested && config
        ? proof.attestedBy === config.verifierAuthority
        : true,
    altProofPdaValid: altProof ? altProof.pdaValid : true,
    altProofReferencesModel:
      altProof && modelSpec ? altProof.modelSpec === modelSpec.address : true,
    altProofDistinctFromPrimary:
      altProof && proof ? altProof.address !== proof.address : true,
    badgePdaValid: badge ? badge.pdaValid : true,
    badgeIssuerMatchesConfig:
      badge && config ? badge.issuer === config.badgeIssuer : true,
  };

  const authenticArtifactCheck =
    artifact !== null ? await compareArtifactWithOnChain(artifact, modelSpec, proof) : null;
  const tamperedArtifactCheck =
    tamperedArtifact !== null
      ? await compareArtifactWithOnChain(tamperedArtifact, modelSpec, proof)
      : null;

  const allPdaChecksPass = Object.values(pdaChecks).every(Boolean);
  const authenticMatchConfirmed = authenticArtifactCheck ? authenticArtifactCheck.match : null;
  const tamperedMismatchDetected = tamperedArtifactCheck
    ? tamperedArtifactCheck.match === false
    : null;

  return {
    timestampUtc: new Date().toISOString(),
    walletFreeReadOnlyClient: true,
    zeroExternalDependencies: true,
    audited: false,
    mainnetAuthorized: false,
    scopeDisclaimer: REPLAY_ATTESTATION_SCOPE_DISCLAIMER,
    cluster,
    programId,
    accounts: {
      registryConfig: config,
      modelSpec,
      counterexampleProof: proof,
      altCounterexampleProof: altProof,
      badgeRecord: badge,
    },
    pdaChecks,
    authenticArtifactCheck,
    tamperedArtifactCheck,
    verdict: {
      allPdaChecksPass,
      authenticMatchConfirmed,
      tamperedMismatchDetected,
      overallPass:
        allPdaChecksPass &&
        authenticMatchConfirmed !== false &&
        tamperedMismatchDetected !== false,
    },
  };
}
