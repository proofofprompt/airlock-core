/**
 * Airlock Nine Airlock Merkle v1 Merkle Format v1 (al9.merkle.v1)
 *
 * Pure-ESM zero-dependency implementation shared across:
 *   - Node snapshot generator (`generate-snapshot.mjs`)
 *   - Browser & Node read-only eligibility verifier (`eligibility-client.js`)
 *   - Cross-checked byte-for-byte against Anchor Rust (`airlock_merkle_drop`)
 *
 * Specification:
 *   Leaf   = SHA-256(0x00 || programId[32] || epochId_u64_le[8] || mint[32] || claimant[32] || amount_u64_le[8])
 *   Parent = SHA-256(0x01 || min(left, right) || max(left, right))
 *   Odd final node promoted unchanged to the next level.
 */

import { compareBytesLex, decodeSolanaPubkey32 } from "./base58.js";
import { bytesEqual, bytesToHex, concatBytes, hexToBytes, sha256 } from "./sha256.js";

export const MERKLE_VERSION = "al9.merkle.v1";
export const MERKLE_LEAF_PREFIX = new Uint8Array([0x00]);
export const MERKLE_NODE_PREFIX = new Uint8Array([0x01]);
export const MAX_U64 = (1n << 64n) - 1n;

/**
 * Parse and validate an unsigned 64-bit integer from bigint, canonical decimal string,
 * or safe non-negative integer.
 * @param {bigint | string | number} value
 * @param {string} [label]
 * @returns {bigint}
 */
export function parseU64(value, label = "u64") {
  let big;
  if (typeof value === "bigint") {
    big = value;
  } else if (typeof value === "string") {
    // Canonical unsigned decimal string: "0" or /^[1-9][0-9]*$/
    if (!/^(0|[1-9][0-9]*)$/.test(value)) {
      throw new Error(`Invalid canonical decimal ${label}: "${value}"`);
    }
    big = BigInt(value);
  } else if (typeof value === "number") {
    if (!Number.isInteger(value) || value < 0 || !Number.isSafeInteger(value)) {
      throw new Error(`Invalid safe integer ${label}: ${value}`);
    }
    big = BigInt(value);
  } else {
    throw new TypeError(`Unsupported type for ${label}: ${typeof value}`);
  }
  if (big < 0n || big > MAX_U64) {
    throw new RangeError(`${label} out of u64 range: ${big.toString()}`);
  }
  return big;
}

/**
 * Encode an unsigned 64-bit integer into 8 little-endian bytes.
 * @param {bigint | string | number} value
 * @param {string} [label]
 * @returns {Uint8Array} 8 bytes LE
 */
export function u64ToLeBytes(value, label = "u64") {
  const big = parseU64(value, label);
  const out = new Uint8Array(8);
  const view = new DataView(out.buffer);
  view.setBigUint64(0, big, true);
  return out;
}

/**
 * Build the exact 113-byte Merkle v1 leaf preimage:
 *   0x00 || programId[32] || epochId_u64_le[8] || mint[32] || claimant[32] || amount_u64_le[8]
 * @param {{ programId: string|Uint8Array, epochId: bigint|string|number, mint: string|Uint8Array, claimant: string|Uint8Array, amount: bigint|string|number }} params
 * @returns {Uint8Array} 113-byte preimage
 */
export function buildLeafPreimage({ programId, epochId, mint, claimant, amount }) {
  const programBytes = decodeSolanaPubkey32(programId);
  const epochBytes = u64ToLeBytes(epochId, "epochId");
  const mintBytes = decodeSolanaPubkey32(mint);
  const claimantBytes = decodeSolanaPubkey32(claimant);
  const amountBytes = u64ToLeBytes(amount, "amount");
  return concatBytes([
    MERKLE_LEAF_PREFIX,
    programBytes,
    epochBytes,
    mintBytes,
    claimantBytes,
    amountBytes,
  ]);
}

/**
 * Compute Merkle v1 leaf digest (32 bytes).
 * @param {{ programId: string|Uint8Array, epochId: bigint|string|number, mint: string|Uint8Array, claimant: string|Uint8Array, amount: bigint|string|number }} params
 * @returns {Uint8Array} 32-byte SHA-256 digest
 */
export function computeLeafHash(params) {
  return sha256(buildLeafPreimage(params));
}

/**
 * Compute Merkle v1 parent digest:
 *   SHA-256(0x01 || min(left, right) || max(left, right))
 * @param {Uint8Array} left 32-byte digest
 * @param {Uint8Array} right 32-byte digest
 * @returns {Uint8Array} 32-byte SHA-256 digest
 */
export function computeParentHash(left, right) {
  if (!(left instanceof Uint8Array) || left.length !== 32) {
    throw new Error("computeParentHash: left must be a 32-byte Uint8Array");
  }
  if (!(right instanceof Uint8Array) || right.length !== 32) {
    throw new Error("computeParentHash: right must be a 32-byte Uint8Array");
  }
  const [first, second] = compareBytesLex(left, right) <= 0 ? [left, right] : [right, left];
  return sha256(concatBytes([MERKLE_NODE_PREFIX, first, second]));
}

/**
 * Build a Merkle v1 tree from an ordered list of 32-byte leaf hashes.
 * Odd final node at any level is promoted unchanged to the next level.
 * Rejects empty leaf lists.
 * @param {Uint8Array[]} leafHashes
 * @returns {{ root: Uint8Array, rootHex: string, layers: Uint8Array[][], getProof: (index: number) => Uint8Array[], getProofHex: (index: number) => string[] }}
 */
export function buildMerkleTree(leafHashes) {
  if (!Array.isArray(leafHashes) || leafHashes.length === 0) {
    throw new Error("Cannot build Merkle v1 tree from empty leaf list");
  }

  const level0 = leafHashes.map((h, idx) => {
    if (!(h instanceof Uint8Array) || h.length !== 32) {
      throw new Error(`Leaf ${idx} must be a 32-byte Uint8Array`);
    }
    return new Uint8Array(h);
  });

  const layers = [level0];
  let current = level0;

  while (current.length > 1) {
    const next = [];
    for (let i = 0; i < current.length; i += 2) {
      if (i + 1 < current.length) {
        next.push(computeParentHash(current[i], current[i + 1]));
      } else {
        // Airlock Merkle v1: Promote an odd final node unchanged.
        next.push(new Uint8Array(current[i]));
      }
    }
    layers.push(next);
    current = next;
  }

  const root = new Uint8Array(layers[layers.length - 1][0]);

  function getProof(index) {
    if (!Number.isInteger(index) || index < 0 || index >= level0.length) {
      throw new RangeError(`Leaf index out of bounds: ${index}`);
    }
    const proof = [];
    let idx = index;
    for (let lvl = 0; lvl < layers.length - 1; lvl++) {
      const layer = layers[lvl];
      const isRight = idx % 2 === 1;
      const siblingIdx = isRight ? idx - 1 : idx + 1;
      if (siblingIdx < layer.length) {
        proof.push(new Uint8Array(layer[siblingIdx]));
      }
      // If siblingIdx === layer.length, this node was an odd final node promoted unchanged;
      // no sibling is emitted at this level.
      idx = Math.floor(idx / 2);
    }
    return proof;
  }

  function getProofHex(index) {
    return getProof(index).map(bytesToHex);
  }

  return {
    root,
    rootHex: bytesToHex(root),
    layers,
    getProof,
    getProofHex,
  };
}

/**
 * Verify a Merkle v1 proof against a 32-byte root.
 * @param {{ leaf: Uint8Array|string, proof: Array<Uint8Array|string>, root: Uint8Array|string }} params
 * @returns {boolean}
 */
export function verifyMerkleProof({ leaf, proof, root }) {
  if (!Array.isArray(proof)) {
    return false;
  }
  let acc;
  let expectedRoot;
  try {
    acc = typeof leaf === "string" ? hexToBytes(leaf, 32) : new Uint8Array(leaf);
    expectedRoot = typeof root === "string" ? hexToBytes(root, 32) : new Uint8Array(root);
    if (acc.length !== 32 || expectedRoot.length !== 32) {
      return false;
    }
    for (const step of proof) {
      const sibling = typeof step === "string" ? hexToBytes(step, 32) : step;
      if (!(sibling instanceof Uint8Array) || sibling.length !== 32) {
        return false;
      }
      acc = computeParentHash(acc, sibling);
    }
  } catch {
    return false;
  }
  return bytesEqual(acc, expectedRoot);
}

/**
 * Compute leaf hash from claim parameters and verify its Merkle v1 proof against root.
 * @param {{ programId: string|Uint8Array, epochId: bigint|string|number, mint: string|Uint8Array, claimant: string|Uint8Array, amount: bigint|string|number, proof: Array<Uint8Array|string>, root: Uint8Array|string }} params
 * @returns {boolean}
 */
export function verifyClaimProof({ programId, epochId, mint, claimant, amount, proof, root }) {
  try {
    const leaf = computeLeafHash({ programId, epochId, mint, claimant, amount });
    return verifyMerkleProof({ leaf, proof, root });
  } catch {
    return false;
  }
}

export { bytesToHex, hexToBytes };
