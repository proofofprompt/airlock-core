/**
 * Airlock Nine Airlock Merkle v1 Zero-Dependency Read-Only Eligibility Client (Browser + Node Pure ESM)
 *
 * Guarantees:
 *   1. Downloads/loads the SAME complete public snapshot for every visitor.
 *   2. Verifies snapshot SHA-256 content digest, canonical integrity, raw 32-byte pubkey sort,
 *      recomputed Merkle v1 root, and optional finalized on-chain DropEpoch account via read-only RPC.
 *   3. Performs 100% local in-memory Base58 lookup with ZERO address transmission, ZERO URL changes,
 *      ZERO storage writes (no localStorage/sessionStorage/IndexedDB/cookies), and ZERO wallet prompts.
 *   4. Exposes all 7 distinct Airlock Merkle v1 UI states:
 *      pending | invalid | verifying | eligible | absent | expired | unavailable
 *      Missing, corrupt, malformed, or inconsistent snapshot data ALWAYS returns `unavailable` — NEVER `absent`.
 */

import { compareBytesLex, decodeSolanaPubkey32, encodeBase58, isValidSolanaPubkey } from "./base58.js";
import { parseStrictJson } from "./jcs.js";
import {
  MAX_U64,
  MERKLE_VERSION,
  buildMerkleTree,
  bytesToHex,
  computeLeafHash,
  hexToBytes,
  parseU64,
  verifyClaimProof,
} from "./merkle.js";
import { bytesEqual, sha256, sha256Hex, toBytes } from "./sha256.js";

export const ELIGIBILITY_STATES = Object.freeze({
  PENDING: "pending",
  INVALID: "invalid",
  VERIFYING: "verifying",
  ELIGIBLE: "eligible",
  ABSENT: "absent",
  EXPIRED: "expired",
  UNAVAILABLE: "unavailable",
});

// Anchor discriminator for `account:DropEpoch` = SHA-256("account:DropEpoch")[0..8]
export const DROP_EPOCH_DISCRIMINATOR = sha256("account:DropEpoch").slice(0, 8);
export const DROP_EPOCH_ACCOUNT_LEN = 218;

const BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64_LOOKUP = new Int16Array(128).fill(-1);
for (let i = 0; i < BASE64_ALPHABET.length; i++) {
  BASE64_LOOKUP[BASE64_ALPHABET.charCodeAt(i)] = i;
}

/**
 * Pure-ESM Base64 decoder (works identically in browsers, Workers, and Node without Buffer/atob).
 * @param {string} b64
 * @returns {Uint8Array}
 */
export function decodeBase64(b64) {
  if (typeof b64 !== "string") {
    throw new TypeError("decodeBase64 expects a string");
  }
  const clean = b64.replace(/\s+/g, "");
  if (clean.length % 4 !== 0) {
    throw new Error("Invalid Base64 length");
  }
  let pad = 0;
  if (clean.endsWith("==")) pad = 2;
  else if (clean.endsWith("=")) pad = 1;

  const outLen = (clean.length / 4) * 3 - pad;
  const out = new Uint8Array(outLen);
  let dst = 0;

  for (let i = 0; i < clean.length; i += 4) {
    const c0 = clean.charCodeAt(i);
    const c1 = clean.charCodeAt(i + 1);
    const c2 = clean.charCodeAt(i + 2);
    const c3 = clean.charCodeAt(i + 3);
    const v0 = c0 < 128 ? BASE64_LOOKUP[c0] : -1;
    const v1 = c1 < 128 ? BASE64_LOOKUP[c1] : -1;
    const v2 = clean[i + 2] === "=" ? 0 : c2 < 128 ? BASE64_LOOKUP[c2] : -1;
    const v3 = clean[i + 3] === "=" ? 0 : c3 < 128 ? BASE64_LOOKUP[c3] : -1;
    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
      throw new Error("Invalid Base64 character");
    }
    const triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    if (dst < outLen) out[dst++] = (triple >>> 16) & 0xff;
    if (dst < outLen) out[dst++] = (triple >>> 8) & 0xff;
    if (dst < outLen) out[dst++] = triple & 0xff;
  }
  return out;
}

/**
 * Pure-ESM Anchor Borsh decoder for `airlock_merkle_drop::DropEpoch` account bytes.
 * Layout (218 bytes):
 *   0..8:     discriminator [u8; 8]
 *   8..16:    epoch_id u64 LE
 *   16..48:   publisher Pubkey
 *   48..80:   mint Pubkey
 *   80..112:  vault Pubkey
 *   112..144: merkle_root [u8; 32]
 *   144..176: snapshot_digest [u8; 32]
 *   176..184: total_allocation u64 LE
 *   184..192: claimed_total u64 LE
 *   192..200: claim_count u64 LE
 *   200..208: expiry_slot u64 LE
 *   208..216: published_slot u64 LE
 *   216:      bump u8
 *   217:      vault_bump u8
 *
 * @param {Uint8Array} rawBytes
 */
export function decodeDropEpochAccount(rawBytes) {
  if (!(rawBytes instanceof Uint8Array)) {
    throw new TypeError("decodeDropEpochAccount expects Uint8Array");
  }
  if (rawBytes.length < DROP_EPOCH_ACCOUNT_LEN) {
    throw new Error(`DropEpoch account too short: ${rawBytes.length} < ${DROP_EPOCH_ACCOUNT_LEN}`);
  }
  const disc = rawBytes.slice(0, 8);
  if (!bytesEqual(disc, DROP_EPOCH_DISCRIMINATOR)) {
    throw new Error("Invalid DropEpoch Anchor discriminator");
  }

  const view = new DataView(rawBytes.buffer, rawBytes.byteOffset, rawBytes.byteLength);
  return {
    epochId: view.getBigUint64(8, true).toString(),
    publisher: encodeBase58(rawBytes.slice(16, 48)),
    mint: encodeBase58(rawBytes.slice(48, 80)),
    vault: encodeBase58(rawBytes.slice(80, 112)),
    merkleRoot: bytesToHex(rawBytes.slice(112, 144)),
    snapshotDigest: bytesToHex(rawBytes.slice(144, 176)),
    totalAllocation: view.getBigUint64(176, true).toString(),
    claimedTotal: view.getBigUint64(184, true).toString(),
    claimCount: view.getBigUint64(192, true).toString(),
    expirySlot: view.getBigUint64(200, true).toString(),
    publishedSlot: view.getBigUint64(208, true).toString(),
    bump: rawBytes[216],
    vaultBump: rawBytes[217],
  };
}

/**
 * Fetch and decode a finalized on-chain DropEpoch PDA via read-only Solana JSON-RPC.
 * NEVER transmits any user address — queries ONLY the public DropEpoch PDA and cluster slot.
 *
 * @param {{
 *   rpcUrl: string,
 *   dropEpochPda: string,
 *   expectedProgramId?: string,
 *   commitment?: "finalized" | "confirmed",
 *   fetchImpl?: typeof fetch
 * }} params
 */
export async function fetchFinalizedDropEpoch({
  rpcUrl,
  dropEpochPda,
  expectedProgramId,
  commitment = "finalized",
  fetchImpl = globalThis.fetch,
}) {
  if (typeof rpcUrl !== "string" || rpcUrl.trim().length === 0) {
    throw new Error("rpcUrl must be a non-empty string");
  }
  if (/mainnet/i.test(rpcUrl)) {
    throw new Error("REFUSED: Mainnet RPC URL is prohibited");
  }
  if (typeof fetchImpl !== "function") {
    throw new Error("No fetch implementation available for read-only RPC verification");
  }
  decodeSolanaPubkey32(dropEpochPda);
  if (expectedProgramId) {
    decodeSolanaPubkey32(expectedProgramId);
  }

  async function rpcCall(method, params) {
    let lastErr;
    for (let attempt = 0; attempt < 5; attempt++) {
      const resp = await fetchImpl(rpcUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      });
      if (resp.status === 429 && attempt < 4) {
        await new Promise((r) => setTimeout(r, 1000 * (attempt + 1)));
        continue;
      }
      if (!resp.ok) {
        throw new Error(`RPC HTTP ${resp.status} for ${method}`);
      }
      const payload = await resp.json();
      if (payload.error) {
        if (payload.error.code === 429 && attempt < 4) {
          await new Promise((r) => setTimeout(r, 1000 * (attempt + 1)));
          continue;
        }
        throw new Error(`RPC error for ${method}: ${payload.error.message ?? JSON.stringify(payload.error)}`);
      }
      return payload.result;
    }
    throw lastErr ?? new Error(`RPC rate limited for ${method}`);
  }

  const [acctResult, currentSlot] = await Promise.all([
    rpcCall("getAccountInfo", [dropEpochPda, { encoding: "base64", commitment }]),
    rpcCall("getSlot", [{ commitment }]),
  ]);

  if (!acctResult || !acctResult.value) {
    throw new Error(`DropEpoch account not found on-chain at ${dropEpochPda}`);
  }
  const { owner, data } = acctResult.value;
  if (expectedProgramId && owner !== expectedProgramId) {
    throw new Error(`DropEpoch owner mismatch: ${owner} != ${expectedProgramId}`);
  }
  if (!Array.isArray(data) || typeof data[0] !== "string") {
    throw new Error("Unexpected RPC account data encoding");
  }

  const rawBytes = decodeBase64(data[0]);
  const decoded = decodeDropEpochAccount(rawBytes);

  return {
    pda: dropEpochPda,
    owner,
    commitment,
    currentSlot: BigInt(currentSlot).toString(),
    account: decoded,
  };
}

/**
 * Strictly parse and cryptographically verify a complete public snapshot buffer/string.
 * Returns { ok: true, ... } or { ok: false, reason: string }.
 *
 * @param {{
 *   snapshotBytes: Uint8Array | string,
 *   expectedSnapshotSha256?: string | null,
 *   expectedMerkleRoot?: string | null,
 * }} params
 */
export function verifySnapshotPayload({ snapshotBytes, expectedSnapshotSha256, expectedMerkleRoot }) {
  try {
    if (snapshotBytes === null || snapshotBytes === undefined) {
      return { ok: false, reason: "Snapshot payload is missing" };
    }
    const rawBytes = toBytes(snapshotBytes);
    if (rawBytes.length === 0) {
      return { ok: false, reason: "Snapshot payload is empty" };
    }

    const actualSnapshotSha256 = sha256Hex(rawBytes);
    if (expectedSnapshotSha256) {
      const expectedNorm = expectedSnapshotSha256.toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(expectedNorm) || actualSnapshotSha256 !== expectedNorm) {
        return {
          ok: false,
          reason: `Snapshot SHA-256 mismatch: computed ${actualSnapshotSha256}, expected ${expectedSnapshotSha256}`,
        };
      }
    }

    const text = new TextDecoder("utf-8", { fatal: true }).decode(rawBytes);
    const snapshot = parseStrictJson(text);
    if (!snapshot || typeof snapshot !== "object" || Array.isArray(snapshot)) {
      return { ok: false, reason: "Snapshot JSON root must be an object" };
    }
    if (snapshot.schema !== "al9.merkle-snapshot.v1") {
      return { ok: false, reason: `Unsupported snapshot schema: ${snapshot.schema}` };
    }
    if (snapshot.merkleVersion !== MERKLE_VERSION) {
      return { ok: false, reason: `Unsupported merkleVersion: ${snapshot.merkleVersion}` };
    }

    decodeSolanaPubkey32(snapshot.programId);
    decodeSolanaPubkey32(snapshot.mint);
    const epochIdBig = parseU64(snapshot.epochId, "epochId");
    const expirySlotBig = parseU64(snapshot.expirySlot, "expirySlot");
    const declaredTotalBig = parseU64(snapshot.totalAllocation, "totalAllocation");
    const declaredRootBytes = hexToBytes(snapshot.merkleRoot, 32);
    const declaredRootHex = bytesToHex(declaredRootBytes);

    if (expectedMerkleRoot) {
      const expectedRootHex = bytesToHex(hexToBytes(expectedMerkleRoot, 32));
      if (declaredRootHex !== expectedRootHex) {
        return {
          ok: false,
          reason: `Snapshot merkleRoot (${declaredRootHex}) != expected (${expectedRootHex})`,
        };
      }
    }

    if (!Array.isArray(snapshot.entries) || snapshot.entries.length === 0) {
      return { ok: false, reason: "Snapshot entries array is missing or empty" };
    }
    if (snapshot.claimantCount !== snapshot.entries.length) {
      return { ok: false, reason: "Snapshot claimantCount does not match entries length" };
    }

    // Recompute every leaf, verify strict raw 32-byte pubkey sort, uniqueness, total sum, and Merkle v1 root
    const entryMap = new Map();
    const leafHashes = [];
    let computedTotalBig = 0n;
    let prevKeyBytes = null;

    for (let i = 0; i < snapshot.entries.length; i++) {
      const entry = snapshot.entries[i];
      if (!entry || typeof entry !== "object") {
        return { ok: false, reason: `Snapshot entry ${i} is malformed` };
      }
      const keyBytes = decodeSolanaPubkey32(entry.address);
      if (prevKeyBytes !== null && compareBytesLex(prevKeyBytes, keyBytes) >= 0) {
        return {
          ok: false,
          reason: `Snapshot entries are not strictly sorted by raw 32-byte pubkey at index ${i}`,
        };
      }
      prevKeyBytes = keyBytes;

      const amountBig = parseU64(entry.amount, `entries[${i}].amount`);
      if (amountBig === 0n) {
        return { ok: false, reason: `Snapshot entry ${i} has zero amount` };
      }
      computedTotalBig += amountBig;
      if (computedTotalBig > MAX_U64) {
        return { ok: false, reason: "Total allocation u64 overflow" };
      }

      const computedLeaf = computeLeafHash({
        programId: snapshot.programId,
        epochId: epochIdBig,
        mint: snapshot.mint,
        claimant: entry.address,
        amount: amountBig,
      });
      const computedLeafHex = bytesToHex(computedLeaf);
      if (typeof entry.leafHash !== "string" || entry.leafHash.toLowerCase() !== computedLeafHex) {
        return { ok: false, reason: `Entry ${i} leafHash does not match recomputed Merkle v1 leaf` };
      }
      leafHashes.push(computedLeaf);
      entryMap.set(entry.address, {
        ...entry,
        amount: amountBig.toString(),
        leafHash: computedLeafHex,
      });
    }

    if (computedTotalBig !== declaredTotalBig) {
      return {
        ok: false,
        reason: `Total allocation mismatch: computed ${computedTotalBig}, declared ${declaredTotalBig}`,
      };
    }

    const tree = buildMerkleTree(leafHashes);
    if (tree.rootHex !== declaredRootHex) {
      return {
        ok: false,
        reason: `Recomputed Merkle v1 root (${tree.rootHex}) != declared (${declaredRootHex})`,
      };
    }

    // Verify every entry's embedded proof against recomputed root
    for (let i = 0; i < snapshot.entries.length; i++) {
      const entry = snapshot.entries[i];
      const ok = verifyClaimProof({
        programId: snapshot.programId,
        epochId: epochIdBig,
        mint: snapshot.mint,
        claimant: entry.address,
        amount: entry.amount,
        proof: entry.proof,
        root: tree.rootHex,
      });
      if (!ok) {
        return { ok: false, reason: `Entry ${i} (${entry.address}) failed Merkle v1 proof verification` };
      }
    }

    return {
      ok: true,
      snapshotSha256: actualSnapshotSha256,
      merkleRoot: tree.rootHex,
      epochId: epochIdBig.toString(),
      expirySlot: expirySlotBig.toString(),
      totalAllocation: computedTotalBig.toString(),
      snapshot,
      entryMap,
    };
  } catch (err) {
    return {
      ok: false,
      reason: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * Load & verify a complete public snapshot (either from pre-loaded bytes/string or via snapshotUrl),
 * optionally cross-checking the finalized on-chain DropEpoch PDA via read-only RPC.
 *
 * Returns a session object with:
 *   - status: "ready" | "pending" | "unavailable"
 *   - state: ELIGIBILITY_STATES value
 *   - lookupAddress(address, { currentSlot }?): pure synchronous in-memory lookup returning one of:
 *       pending | invalid | eligible | absent | expired | unavailable
 *
 * @param {{
 *   manifest?: object | null,
 *   snapshotBytes?: Uint8Array | string | null,
 *   snapshotUrl?: string | null,
 *   expectedSnapshotSha256?: string | null,
 *   expectedMerkleRoot?: string | null,
 *   rpcUrl?: string | null,
 *   dropEpochPda?: string | null,
 *   commitment?: "finalized" | "confirmed",
 *   currentSlot?: string | number | bigint | null,
 *   fetchImpl?: typeof fetch,
 *   onStateChange?: (state: string, detail?: object) => void,
 * }} options
 */
export async function loadEligibilitySession(options = {}) {
  const {
    manifest = null,
    snapshotUrl = null,
    rpcUrl = null,
    commitment = "finalized",
    fetchImpl = globalThis.fetch,
    onStateChange,
  } = options;

  const notify = (state, detail = {}) => {
    if (typeof onStateChange === "function") {
      onStateChange(state, detail);
    }
  };

  notify(ELIGIBILITY_STATES.VERIFYING, { phase: "initializing" });

  // Pending season check (rules/snapshot not yet published)
  if (manifest && (manifest.status === "pending" || manifest.snapshotPath === null)) {
    notify(ELIGIBILITY_STATES.PENDING, { reason: "Season snapshot is pending publication" });
    return makeSession({
      ready: false,
      sessionState: ELIGIBILITY_STATES.PENDING,
      reason: "Season snapshot is pending publication",
      manifest,
    });
  }

  let rawSnapshotBytes = options.snapshotBytes ?? null;

  // Optional static snapshot download (identical public file for every visitor — never sends user address)
  if (rawSnapshotBytes === null && snapshotUrl) {
    try {
      if (typeof fetchImpl !== "function") {
        throw new Error("No fetch implementation available");
      }
      const resp = await fetchImpl(snapshotUrl, { method: "GET" });
      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status} fetching snapshot`);
      }
      rawSnapshotBytes = new Uint8Array(await resp.arrayBuffer());
    } catch (err) {
      const reason = `Unable to download snapshot: ${err instanceof Error ? err.message : String(err)}`;
      notify(ELIGIBILITY_STATES.UNAVAILABLE, { reason });
      return makeSession({
        ready: false,
        sessionState: ELIGIBILITY_STATES.UNAVAILABLE,
        reason,
        manifest,
      });
    }
  }

  const expectedSnapshotSha256 = options.expectedSnapshotSha256 ?? manifest?.snapshotSha256 ?? null;
  const expectedMerkleRoot = options.expectedMerkleRoot ?? manifest?.merkleRoot ?? null;

  const verified = verifySnapshotPayload({
    snapshotBytes: rawSnapshotBytes,
    expectedSnapshotSha256,
    expectedMerkleRoot,
  });

  if (!verified.ok) {
    notify(ELIGIBILITY_STATES.UNAVAILABLE, { reason: verified.reason });
    return makeSession({
      ready: false,
      sessionState: ELIGIBILITY_STATES.UNAVAILABLE,
      reason: verified.reason,
      manifest,
    });
  }

  let effectiveCurrentSlot =
    options.currentSlot !== undefined && options.currentSlot !== null
      ? parseU64(options.currentSlot, "currentSlot").toString()
      : null;

  let onChainEpoch = null;
  const dropEpochPda = options.dropEpochPda ?? manifest?.dropEpochPda ?? null;

  // Optional read-only finalized Devnet/localnet DropEpoch cross-verification
  if (rpcUrl && dropEpochPda) {
    try {
      notify(ELIGIBILITY_STATES.VERIFYING, { phase: "rpc_drop_epoch", dropEpochPda, commitment });
      onChainEpoch = await fetchFinalizedDropEpoch({
        rpcUrl,
        dropEpochPda,
        expectedProgramId: verified.snapshot.programId,
        commitment,
        fetchImpl,
      });

      const acct = onChainEpoch.account;
      if (acct.epochId !== verified.epochId) {
        throw new Error(`On-chain epochId (${acct.epochId}) != snapshot (${verified.epochId})`);
      }
      if (acct.mint !== verified.snapshot.mint) {
        throw new Error(`On-chain mint (${acct.mint}) != snapshot (${verified.snapshot.mint})`);
      }
      if (acct.merkleRoot !== verified.merkleRoot) {
        throw new Error(`On-chain merkleRoot (${acct.merkleRoot}) != snapshot (${verified.merkleRoot})`);
      }
      if (acct.snapshotDigest !== verified.snapshotSha256) {
        throw new Error(
          `On-chain snapshotDigest (${acct.snapshotDigest}) != snapshot SHA-256 (${verified.snapshotSha256})`
        );
      }
      if (acct.totalAllocation !== verified.totalAllocation) {
        throw new Error(
          `On-chain totalAllocation (${acct.totalAllocation}) != snapshot (${verified.totalAllocation})`
        );
      }
      if (acct.expirySlot !== verified.expirySlot) {
        throw new Error(`On-chain expirySlot (${acct.expirySlot}) != snapshot (${verified.expirySlot})`);
      }

      if (effectiveCurrentSlot === null) {
        effectiveCurrentSlot = onChainEpoch.currentSlot;
      }
    } catch (err) {
      const reason = `On-chain DropEpoch verification failed: ${err instanceof Error ? err.message : String(err)}`;
      notify(ELIGIBILITY_STATES.UNAVAILABLE, { reason });
      return makeSession({
        ready: false,
        sessionState: ELIGIBILITY_STATES.UNAVAILABLE,
        reason,
        manifest,
      });
    }
  }

  return makeSession({
    ready: true,
    sessionState: ELIGIBILITY_STATES.PENDING,
    verified,
    manifest,
    onChainEpoch,
    defaultCurrentSlot: effectiveCurrentSlot,
  });
}

function makeSession({ ready, sessionState, reason = null, verified = null, manifest = null, onChainEpoch = null, defaultCurrentSlot = null }) {
  /**
   * 100% local, synchronous, in-memory Base58 lookup.
   * Zero network traffic, zero URL mutation, zero storage writes, zero wallet prompts.
   *
   * @param {string} rawInput
   * @param {{ currentSlot?: string | number | bigint | null }} [lookupOpts]
   */
  function lookupAddress(rawInput, lookupOpts = {}) {
    // 1. If snapshot itself is unavailable (corrupt/missing/mismatched), NEVER report absent!
    if (!ready) {
      if (sessionState === ELIGIBILITY_STATES.PENDING) {
        return {
          state: ELIGIBILITY_STATES.PENDING,
          reason: reason ?? "Season snapshot is pending publication",
        };
      }
      return {
        state: ELIGIBILITY_STATES.UNAVAILABLE,
        reason: reason ?? "Verified snapshot unavailable",
      };
    }

    // 2. Empty input -> pending user address entry
    if (rawInput === null || rawInput === undefined || (typeof rawInput === "string" && rawInput.trim() === "")) {
      return {
        state: ELIGIBILITY_STATES.PENDING,
        reason: "Enter a Solana Base58 public address to check local snapshot eligibility",
      };
    }

    // 3. Validate 32-byte canonical Base58 Solana public key
    const trimmed = typeof rawInput === "string" ? rawInput.trim() : "";
    if (!isValidSolanaPubkey(trimmed)) {
      return {
        state: ELIGIBILITY_STATES.INVALID,
        input: String(rawInput),
        reason: "Invalid Solana public address (expected canonical 32-byte Base58 encoding)",
      };
    }

    // 4. Pure local in-memory lookup
    const entry = verified.entryMap.get(trimmed);
    if (!entry) {
      return {
        state: ELIGIBILITY_STATES.ABSENT,
        address: trimmed,
        epochId: verified.epochId,
        merkleRoot: verified.merkleRoot,
        snapshotSha256: verified.snapshotSha256,
        syntheticTestTokenOnly: true,
        productionSeasonLive: false,
      };
    }

    // 5. Re-verify claimant's Merkle v1 proof locally before reporting eligible/expired
    const proofValid = verifyClaimProof({
      programId: verified.snapshot.programId,
      epochId: verified.epochId,
      mint: verified.snapshot.mint,
      claimant: entry.address,
      amount: entry.amount,
      proof: entry.proof,
      root: verified.merkleRoot,
    });
    if (!proofValid) {
      return {
        state: ELIGIBILITY_STATES.UNAVAILABLE,
        reason: "Local Merkle v1 proof verification failed for matched entry",
      };
    }

    // 6. Expiry boundary check (Airlock Snapshot Format v1: claim requires current_slot < expiry_slot; slot >= expiry_slot is expired)
    const slotInput = lookupOpts.currentSlot !== undefined ? lookupOpts.currentSlot : defaultCurrentSlot;
    const effectiveSlot = slotInput !== null && slotInput !== undefined ? parseU64(slotInput, "currentSlot") : null;
    const expirySlotBig = BigInt(verified.expirySlot);
    const isExpired = effectiveSlot !== null && effectiveSlot >= expirySlotBig;

    const basePayload = {
      address: entry.address,
      amount: entry.amount,
      decimals: verified.snapshot.decimals,
      tokenLabel: verified.snapshot.tokenLabel,
      epochId: verified.epochId,
      seasonId: verified.snapshot.seasonId,
      programId: verified.snapshot.programId,
      mint: verified.snapshot.mint,
      expirySlot: verified.expirySlot,
      currentSlot: effectiveSlot !== null ? effectiveSlot.toString() : null,
      leafHash: entry.leafHash,
      proof: entry.proof.slice(),
      merkleRoot: verified.merkleRoot,
      snapshotSha256: verified.snapshotSha256,
      categories: entry.categories ? entry.categories.slice() : [],
      badgeCodes: entry.badgeCodes ? entry.badgeCodes.slice() : [],
      submissionIds: entry.submissionIds ? entry.submissionIds.slice() : [],
      onChainVerified: Boolean(onChainEpoch),
      syntheticTestTokenOnly: true,
      productionSeasonLive: false,
    };

    if (isExpired) {
      return {
        state: ELIGIBILITY_STATES.EXPIRED,
        ...basePayload,
        reason: `Epoch ${verified.epochId} expired at slot ${verified.expirySlot} (current slot ${effectiveSlot})`,
      };
    }

    return {
      state: ELIGIBILITY_STATES.ELIGIBLE,
      ...basePayload,
    };
  }

  return Object.freeze({
    ready,
    sessionState,
    reason,
    manifest,
    snapshotSha256: verified?.snapshotSha256 ?? null,
    merkleRoot: verified?.merkleRoot ?? null,
    epochId: verified?.epochId ?? null,
    expirySlot: verified?.expirySlot ?? null,
    totalAllocation: verified?.totalAllocation ?? null,
    claimantCount: verified?.snapshot?.claimantCount ?? 0,
    onChainEpoch,
    defaultCurrentSlot,
    lookupAddress,
  });
}
