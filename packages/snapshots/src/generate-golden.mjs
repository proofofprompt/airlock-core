#!/usr/bin/env node
/**
 * Generates and cross-verifies Airlock Merkle v1 1-leaf, 2-leaf, and 3-leaf Merkle v1 golden fixtures
 * against both pure-ESM `merkle.js` and Node.js `node:crypto` SHA-256.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { compareBytesLex, decodeSolanaPubkey32, encodeBase58 } from "./base58.js";
import {
  MERKLE_VERSION,
  buildLeafPreimage,
  buildMerkleTree,
  bytesToHex,
  computeLeafHash,
  computeParentHash,
  verifyClaimProof,
} from "./merkle.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OUT_PATH = path.resolve(__dirname, "../fixtures/golden-merkle-v1.json");

function nodeSha256(bytes) {
  return new Uint8Array(crypto.createHash("sha256").update(bytes).digest());
}

function makeDeterministicPubkey(fillByte, tagByte) {
  const buf = new Uint8Array(32).fill(fillByte);
  buf[0] = tagByte;
  buf[31] = fillByte ^ 0x5a;
  return { bytes: buf, base58: encodeBase58(buf) };
}

function buildCase(name, programId, epochId, mint, rawEntries) {
  // Sort entries strictly by raw 32-byte claimant pubkey per Airlock Merkle v1
  const entries = rawEntries
    .map((e) => ({
      claimant: e.claimant,
      claimantBytes: decodeSolanaPubkey32(e.claimant),
      amount: e.amount,
    }))
    .sort((a, b) => compareBytesLex(a.claimantBytes, b.claimantBytes));

  const leafHashes = [];
  const leafRecords = [];

  for (const e of entries) {
    const preimage = buildLeafPreimage({
      programId,
      epochId,
      mint,
      claimant: e.claimant,
      amount: e.amount,
    });
    if (preimage.length !== 113) {
      throw new Error(`Expected 113-byte leaf preimage, got ${preimage.length}`);
    }
    const pureHash = computeLeafHash({
      programId,
      epochId,
      mint,
      claimant: e.claimant,
      amount: e.amount,
    });
    const nodeHash = nodeSha256(preimage);
    if (bytesToHex(pureHash) !== bytesToHex(nodeHash)) {
      throw new Error("SHA-256 mismatch between pure-ESM and node:crypto");
    }
    leafHashes.push(pureHash);
    leafRecords.push({
      claimant: e.claimant,
      claimantHex: bytesToHex(e.claimantBytes),
      amount: e.amount,
      leafPreimageHex: bytesToHex(preimage),
      leafHash: bytesToHex(pureHash),
    });
  }

  const tree = buildMerkleTree(leafHashes);

  const leavesWithProofs = leafRecords.map((rec, idx) => {
    const proofHex = tree.getProofHex(idx);
    const verified = verifyClaimProof({
      programId,
      epochId,
      mint,
      claimant: rec.claimant,
      amount: rec.amount,
      proof: proofHex,
      root: tree.rootHex,
    });
    if (!verified) {
      throw new Error(`Golden proof self-check failed for ${name} leaf ${idx}`);
    }
    return {
      index: idx,
      ...rec,
      proof: proofHex,
    };
  });

  // Independent check for 3-leaf odd promotion:
  // Level 0: [L0, L1, L2]
  // Level 1: [H(0x01 || min(L0,L1) || max(L0,L1)), L2]
  // Level 2: [H(0x01 || min(P01,L2) || max(P01,L2))]
  let oddPromotionCheck = null;
  if (leafHashes.length === 3) {
    const p01 = computeParentHash(leafHashes[0], leafHashes[1]);
    const expectedRoot = computeParentHash(p01, leafHashes[2]);
    if (bytesToHex(expectedRoot) !== tree.rootHex) {
      throw new Error("3-leaf odd-promotion check failed!");
    }
    oddPromotionCheck = {
      level1Node0: bytesToHex(p01),
      level1Node1PromotedUnchanged: bytesToHex(leafHashes[2]),
      root: bytesToHex(expectedRoot),
    };
  }

  return {
    name,
    leafCount: leavesWithProofs.length,
    programId,
    programIdHex: bytesToHex(decodeSolanaPubkey32(programId)),
    epochId,
    mint,
    mintHex: bytesToHex(decodeSolanaPubkey32(mint)),
    root: tree.rootHex,
    layers: tree.layers.map((layer) => layer.map(bytesToHex)),
    oddPromotionCheck,
    leaves: leavesWithProofs,
  };
}

export function generateGoldenFixtureObject() {
  const program = makeDeterministicPubkey(0x11, 0x0a);
  const mint = makeDeterministicPubkey(0x22, 0x0b);
  const c1 = makeDeterministicPubkey(0x31, 0x10);
  const c2 = makeDeterministicPubkey(0x32, 0x20);
  const c3 = makeDeterministicPubkey(0x33, 0x30);
  const epochId = "1";

  return {
    schema: "al9.golden-merkle-v1",
    merkleVersion: MERKLE_VERSION,
    specification: "Airlock Merkle v1 — Leaf=SHA256(0x00||programId[32]||epochId_u64_le[8]||mint[32]||claimant[32]||amount_u64_le[8]); Parent=SHA256(0x01||min(L,R)||max(L,R)); promote odd final node unchanged.",
    cases: [
      buildCase("one_leaf", program.base58, epochId, mint.base58, [
        { claimant: c1.base58, amount: "1000000" },
      ]),
      buildCase("two_leaf", program.base58, epochId, mint.base58, [
        { claimant: c2.base58, amount: "2500000" },
        { claimant: c1.base58, amount: "1000000" },
      ]),
      buildCase("three_leaf", program.base58, epochId, mint.base58, [
        { claimant: c3.base58, amount: "5000000" },
        { claimant: c1.base58, amount: "1000000" },
        { claimant: c2.base58, amount: "2500000" },
      ]),
    ],
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const golden = generateGoldenFixtureObject();
  const formatted = JSON.stringify(golden, null, 2) + "\n";
  fs.mkdirSync(path.dirname(OUT_PATH), { recursive: true });
  fs.writeFileSync(OUT_PATH, formatted, "utf-8");
  console.log(`Wrote ${OUT_PATH}`);
  for (const c of golden.cases) {
    console.log(`  ${c.name} (${c.leafCount} leaves): root=${c.root}`);
  }
}
