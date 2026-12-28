import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  compareBytesLex,
  decodeSolanaPubkey32,
  encodeBase58,
  isValidSolanaPubkey,
} from "../src/base58.js";
import {
  DROP_EPOCH_DISCRIMINATOR,
  ELIGIBILITY_STATES,
  decodeDropEpochAccount,
  fetchFinalizedDropEpoch,
  loadEligibilitySession,
} from "../src/eligibility-client.js";
import { generateGoldenFixtureObject } from "../src/generate-golden.mjs";
import {
  assertCanWritePublishedManifest,
  generateSnapshot,
  verifyShuffledReproducibility,
} from "../src/generate-snapshot.mjs";
import { parseStrictJson } from "../src/jcs.js";
import {
  buildMerkleTree,
  bytesToHex,
  computeLeafHash,
  computeParentHash,
  hexToBytes,
  verifyClaimProof,
  verifyMerkleProof,
} from "../src/merkle.js";
import { sha256, sha256Hex } from "../src/sha256.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(__dirname, "..");

function loadJson(relPath) {
  return parseStrictJson(fs.readFileSync(path.join(PKG_ROOT, relPath), "utf-8"));
}

test("Pure-ESM SHA-256 matches node:crypto across test vectors", () => {
  const vectors = [
    new Uint8Array(0),
    new TextEncoder().encode("abc"),
    new TextEncoder().encode("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
    new Uint8Array(113).map((_, i) => (i * 37) & 0xff),
    new Uint8Array(1024).map((_, i) => (i * 131 + 7) & 0xff),
  ];
  for (const vec of vectors) {
    const expected = crypto.createHash("sha256").update(vec).digest("hex");
    assert.equal(sha256Hex(vec), expected);
  }
});

test("Base58 32-byte Solana pubkey validation and raw 32-byte sort order", () => {
  const systemProgram = "11111111111111111111111111111111";
  assert.equal(isValidSolanaPubkey(systemProgram), true);
  assert.deepEqual(decodeSolanaPubkey32(systemProgram), new Uint8Array(32));
  assert.equal(encodeBase58(new Uint8Array(32)), systemProgram);

  // Invalid pubkeys
  assert.equal(isValidSolanaPubkey(""), false);
  assert.equal(isValidSolanaPubkey("not-a-valid-key-0OIl"), false);
  assert.equal(isValidSolanaPubkey("1111"), false);
  assert.equal(isValidSolanaPubkey(" 11111111111111111111111111111111 "), false);

  // Raw 32-byte sort puts 43-char 'mBYmkLp7...' (smaller first byte) BEFORE 44-char '69H2CqEY...'
  const kLow = "mBYmkLp7YUYVUzWE14D6sUdP6o6kvhZTN5q3FCLQkzE";
  const kHigh = "69H2CqEYHTeinaY3bGDUN6MvJSc3pw7hWxGBvoY5LTPg";
  assert.ok(kLow > kHigh, "ASCII string order has m > 6");
  assert.equal(
    compareBytesLex(decodeSolanaPubkey32(kLow), decodeSolanaPubkey32(kHigh)),
    -1,
    "Raw 32-byte order must sort mBYmkLp7... before 69H2CqEY..."
  );
});

test("Golden Merkle v1 1-leaf, 2-leaf, and 3-leaf fixtures verify byte-for-byte", () => {
  const diskGolden = loadJson("fixtures/golden-merkle-v1.json");
  const regenGolden = generateGoldenFixtureObject();
  assert.deepEqual(diskGolden, regenGolden);
  assert.equal(diskGolden.cases.length, 3);

  for (const c of diskGolden.cases) {
    const leaves = c.leaves.map((l) => {
      const h = computeLeafHash({
        programId: c.programId,
        epochId: c.epochId,
        mint: c.mint,
        claimant: l.claimant,
        amount: l.amount,
      });
      assert.equal(bytesToHex(h), l.leafHash);
      return h;
    });
    const tree = buildMerkleTree(leaves);
    assert.equal(tree.rootHex, c.root);

    for (const l of c.leaves) {
      assert.deepEqual(tree.getProofHex(l.index), l.proof);
      assert.equal(
        verifyClaimProof({
          programId: c.programId,
          epochId: c.epochId,
          mint: c.mint,
          claimant: l.claimant,
          amount: l.amount,
          proof: l.proof,
          root: c.root,
        }),
        true
      );
      // Tampered amount must fail proof verification
      assert.equal(
        verifyClaimProof({
          programId: c.programId,
          epochId: c.epochId,
          mint: c.mint,
          claimant: l.claimant,
          amount: (BigInt(l.amount) + 1n).toString(),
          proof: l.proof,
          root: c.root,
        }),
        false
      );
    }

    // Explicit odd-node promotion check on 3-leaf case
    if (c.leafCount === 3) {
      const p01 = computeParentHash(leaves[0], leaves[1]);
      assert.equal(bytesToHex(p01), c.oddPromotionCheck.level1Node0);
      assert.equal(bytesToHex(leaves[2]), c.oddPromotionCheck.level1Node1PromotedUnchanged);
      const root3 = computeParentHash(p01, leaves[2]);
      assert.equal(bytesToHex(root3), c.root);
      // Leaf 2 (promoted at level 0) has a 1-element proof: [p01]
      assert.deepEqual(c.leaves[2].proof, [bytesToHex(p01)]);
      assert.equal(verifyMerkleProof({ leaf: leaves[2], proof: c.leaves[2].proof, root: c.root }), true);
    }
  }
});

test("Season 1 synthetic snapshot pipeline: aggregation, raw 32-byte sort, and shuffled reproducibility", () => {
  const rules = loadJson("config/season-1-synthetic.rules.json");
  const submissionsDoc = loadJson("fixtures/submissions-synthetic.json");
  const reviewLedgerDoc = loadJson("fixtures/review-ledger-synthetic.json");

  const repro = verifyShuffledReproducibility(
    { rules, submissionsDoc, reviewLedgerDoc },
    [1, 42, 1337, 99999, 31415926]
  );
  assert.equal(repro.reproducible, true);
  assert.equal(repro.runs.length, 5);

  const snap = repro.baseline.snapshotObject;
  assert.equal(snap.productionSeasonLive, false);
  assert.equal(snap.syntheticTestTokenOnly, true);
  assert.equal(snap.claimantCount, 5);
  assert.equal(snap.totalAllocation, "7500000");

  // Verify raw 32-byte ascending sort
  for (let i = 1; i < snap.entries.length; i++) {
    const prev = decodeSolanaPubkey32(snap.entries[i - 1].address);
    const curr = decodeSolanaPubkey32(snap.entries[i].address);
    assert.equal(compareBytesLex(prev, curr), -1);
  }

  // Verify aggregation: claimant-1 had 1500000 + 1000000 = 2500000
  const c1 = snap.entries.find((e) => e.address === "HUEDFfy8LmaZnSLDusT1NBmEGzf2qnhohk92hcpFYg1V");
  assert.ok(c1);
  assert.equal(c1.amount, "2500000");
  assert.deepEqual(c1.submissionIds, ["S1-SUB-001", "S1-SUB-002"]);

  // Verify claimant-2 aggregated 750000 + 1250000 = 2000000 (rejected S1-SUB-005 excluded)
  const c2 = snap.entries.find((e) => e.address === "mBYmkLp7YUYVUzWE14D6sUdP6o6kvhZTN5q3FCLQkzE");
  assert.ok(c2);
  assert.equal(c2.amount, "2000000");
  assert.deepEqual(c2.submissionIds, ["S1-SUB-003", "S1-SUB-004"]);

  // Verify rejected-only non-claimant is excluded
  assert.equal(
    snap.entries.find((e) => e.address === "he44kmeWdKsZnePgLAVf7vg88zV6g1i7moetW5Zfmcp"),
    undefined
  );
});

test("Snapshot generator negative validation checks", () => {
  const rules = loadJson("config/season-1-synthetic.rules.json");
  const submissionsDoc = loadJson("fixtures/submissions-synthetic.json");
  const reviewLedgerDoc = loadJson("fixtures/review-ledger-synthetic.json");

  // 1. Total exceeds funded vault amount
  assert.throws(
    () =>
      generateSnapshot({
        rules,
        submissionsDoc,
        reviewLedgerDoc,
        fundedVaultAmount: "7499999",
      }),
    /exceeds funded vault amount/
  );

  // 2. Empty snapshot (all rejected)
  const allRejected = {
    ...reviewLedgerDoc,
    reviews: reviewLedgerDoc.reviews.map((r) => ({ ...r, disposition: "rejected", syntheticAmount: "0" })),
  };
  assert.throws(
    () => generateSnapshot({ rules, submissionsDoc, reviewLedgerDoc: allRejected }),
    /Empty snapshot rejected/
  );

  // 3. Ambiguous duplicate review
  const dupReview = {
    ...reviewLedgerDoc,
    reviews: [...reviewLedgerDoc.reviews, { ...reviewLedgerDoc.reviews[0] }],
  };
  assert.throws(
    () => generateSnapshot({ rules, submissionsDoc, reviewLedgerDoc: dupReview }),
    /Ambiguous duplicate review/
  );

  // 4. u64 overflow on aggregation
  const overflowRules = {
    ...rules,
    allocationPolicy: {
      ...rules.allocationPolicy,
      maxPerAddressBaseUnits: "18446744073709551615",
      fundedVaultCapBaseUnits: "18446744073709551615",
    },
  };
  const overflowReviews = {
    ...reviewLedgerDoc,
    reviews: reviewLedgerDoc.reviews.map((r) =>
      r.submissionId === "S1-SUB-001"
        ? { ...r, syntheticAmount: "18446744073709551615" }
        : r.submissionId === "S1-SUB-002"
          ? { ...r, syntheticAmount: "1" }
          : r
    ),
  };
  assert.throws(
    () => generateSnapshot({ rules: overflowRules, submissionsDoc, reviewLedgerDoc: overflowReviews }),
    /u64 overflow/
  );

  // 5. Invalid Base58 public key rejected
  const badKeySubs = {
    ...submissionsDoc,
    submissions: submissionsDoc.submissions.map((s, idx) =>
      idx === 0 ? { ...s, publicAddress: "INVALID_KEY_0OIl" } : s
    ),
  };
  assert.throws(
    () => generateSnapshot({ rules, submissionsDoc: badKeySubs, reviewLedgerDoc }),
    /Solana public key/
  );

  // 6. Duplicate JSON key rejected by parseStrictJson
  assert.throws(() => parseStrictJson('{"a":1,"a":2}'), /Duplicate JSON object key/);
});

test("eligibility-client.js: all 7 Airlock Merkle v1 UI states, zero network during lookup, and corrupt!=absent", async () => {
  const rules = loadJson("config/season-1-synthetic.rules.json");
  const submissionsDoc = loadJson("fixtures/submissions-synthetic.json");
  const reviewLedgerDoc = loadJson("fixtures/review-ledger-synthetic.json");
  const gen = generateSnapshot({ rules, submissionsDoc, reviewLedgerDoc, expirySlot: "500000" });

  // Track verifying state transition
  const observedStates = [];
  let fetchCalls = 0;
  const forbiddenFetch = async () => {
    fetchCalls++;
    throw new Error("Network must NEVER be called during local lookup!");
  };

  const session = await loadEligibilitySession({
    manifest: gen.manifestObject,
    snapshotBytes: gen.snapshotCanonicalJson,
    currentSlot: "499999",
    fetchImpl: forbiddenFetch,
    onStateChange: (st) => observedStates.push(st),
  });

  // 1. VERIFYING observed during load
  assert.ok(observedStates.includes(ELIGIBILITY_STATES.VERIFYING));
  assert.equal(session.ready, true);

  // 2. PENDING on empty input
  assert.equal(session.lookupAddress("").state, ELIGIBILITY_STATES.PENDING);
  assert.equal(session.lookupAddress("   ").state, ELIGIBILITY_STATES.PENDING);

  // 3. INVALID on malformed Base58 input
  assert.equal(session.lookupAddress("not-a-pubkey").state, ELIGIBILITY_STATES.INVALID);

  // 4. ELIGIBLE strictly before expirySlot (499999 < 500000)
  const elig = session.lookupAddress("HUEDFfy8LmaZnSLDusT1NBmEGzf2qnhohk92hcpFYg1V");
  assert.equal(elig.state, ELIGIBILITY_STATES.ELIGIBLE);
  assert.equal(elig.amount, "2500000");
  assert.equal(elig.merkleRoot, gen.snapshotObject.merkleRoot);

  // 5. ABSENT for valid non-included pubkey
  const abs = session.lookupAddress("he44kmeWdKsZnePgLAVf7vg88zV6g1i7moetW5Zfmcp");
  assert.equal(abs.state, ELIGIBILITY_STATES.ABSENT);

  // 6. EXPIRED at exact boundary (slot === expirySlot) and after (slot > expirySlot)
  const expExact = session.lookupAddress("HUEDFfy8LmaZnSLDusT1NBmEGzf2qnhohk92hcpFYg1V", {
    currentSlot: "500000",
  });
  assert.equal(expExact.state, ELIGIBILITY_STATES.EXPIRED);
  const expAfter = session.lookupAddress("HUEDFfy8LmaZnSLDusT1NBmEGzf2qnhohk92hcpFYg1V", {
    currentSlot: "500001",
  });
  assert.equal(expAfter.state, ELIGIBILITY_STATES.EXPIRED);

  // Zero network calls happened across all lookups!
  assert.equal(fetchCalls, 0);

  // 7a. PENDING manifest (unpublished season)
  const pendingSession = await loadEligibilitySession({
    manifest: { status: "pending", snapshotPath: null },
  });
  assert.equal(
    pendingSession.lookupAddress("HUEDFfy8LmaZnSLDusT1NBmEGzf2qnhohk92hcpFYg1V").state,
    ELIGIBILITY_STATES.PENDING
  );

  // 7b. UNAVAILABLE on corrupt/tampered/missing snapshot — MUST NEVER return ABSENT!
  const missingSession = await loadEligibilitySession({
    manifest: gen.manifestObject,
    snapshotBytes: null,
  });
  assert.equal(
    missingSession.lookupAddress("he44kmeWdKsZnePgLAVf7vg88zV6g1i7moetW5Zfmcp").state,
    ELIGIBILITY_STATES.UNAVAILABLE
  );

  const tamperedBytes = gen.snapshotCanonicalJson.replace('"2500000"', '"2500001"');
  const tamperedSession = await loadEligibilitySession({
    manifest: gen.manifestObject,
    snapshotBytes: tamperedBytes,
  });
  assert.equal(
    tamperedSession.lookupAddress("HUEDFfy8LmaZnSLDusT1NBmEGzf2qnhohk92hcpFYg1V").state,
    ELIGIBILITY_STATES.UNAVAILABLE
  );
  assert.equal(
    tamperedSession.lookupAddress("he44kmeWdKsZnePgLAVf7vg88zV6g1i7moetW5Zfmcp").state,
    ELIGIBILITY_STATES.UNAVAILABLE
  );
});

test("Pure-ESM DropEpoch Borsh decoder decodes exact 218-byte Anchor layout", () => {
  const buf = new Uint8Array(218);
  buf.set(DROP_EPOCH_DISCRIMINATOR, 0);
  const view = new DataView(buf.buffer);
  view.setBigUint64(8, 1n, true);
  buf.set(decodeSolanaPubkey32("CaZXTRAqPGXaw5efDVM61aeJHXBPrae4A6tanYFbs8yd"), 16);
  buf.set(decodeSolanaPubkey32("HX2GWvzQryx89kw1hNxjbqxReTtbgEBgxKKx82EEqEGR"), 48);
  buf.set(decodeSolanaPubkey32("3xVSytzx13unaGKMWfHd9D821WZW4njSJ1n5yo9n6uxW"), 80);
  buf.set(hexToBytes("aa".repeat(32), 32), 112);
  buf.set(hexToBytes("bb".repeat(32), 32), 144);
  view.setBigUint64(176, 7500000n, true);
  view.setBigUint64(184, 2500000n, true);
  view.setBigUint64(192, 1n, true);
  view.setBigUint64(200, 999999n, true);
  view.setBigUint64(208, 400000n, true);
  buf[216] = 254;
  buf[217] = 253;

  const decoded = decodeDropEpochAccount(buf);
  assert.equal(decoded.epochId, "1");
  assert.equal(decoded.publisher, "CaZXTRAqPGXaw5efDVM61aeJHXBPrae4A6tanYFbs8yd");
  assert.equal(decoded.mint, "HX2GWvzQryx89kw1hNxjbqxReTtbgEBgxKKx82EEqEGR");
  assert.equal(decoded.vault, "3xVSytzx13unaGKMWfHd9D821WZW4njSJ1n5yo9n6uxW");
  assert.equal(decoded.merkleRoot, "aa".repeat(32));
  assert.equal(decoded.snapshotDigest, "bb".repeat(32));
  assert.equal(decoded.totalAllocation, "7500000");
  assert.equal(decoded.claimedTotal, "2500000");
  assert.equal(decoded.claimCount, "1");
  assert.equal(decoded.expirySlot, "999999");
  assert.equal(decoded.publishedSlot, "400000");
  assert.equal(decoded.bump, 254);
  assert.equal(decoded.vaultBump, 253);

  // Check discriminator matches SHA-256("account:DropEpoch")[0..8]
  assert.deepEqual(DROP_EPOCH_DISCRIMINATOR, sha256("account:DropEpoch").slice(0, 8));
});

test("eligibility-client refuses mainnet RPC URLs upfront with zero network calls", async () => {
  let fetchCalled = false;
  const spyFetch = async () => {
    fetchCalled = true;
    throw new Error("Must never invoke fetch for mainnet RPC URL");
  };

  await assert.rejects(
    () =>
      fetchFinalizedDropEpoch({
        rpcUrl: "https://api.mainnet-beta.solana.com",
        dropEpochPda: "7FdYp57CP4amfPDdsBmmyFaZvrhSSrw5GgFSFrjA2gs1",
        fetchImpl: spyFetch,
      }),
    /REFUSED: Mainnet RPC URL is prohibited/
  );
  assert.equal(fetchCalled, false);

  const rules = loadJson("config/season-1-synthetic.rules.json");
  const submissionsDoc = loadJson("fixtures/submissions-synthetic.json");
  const reviewLedgerDoc = loadJson("fixtures/review-ledger-synthetic.json");
  const gen = generateSnapshot({ rules, submissionsDoc, reviewLedgerDoc, expirySlot: "500000" });

  const session = await loadEligibilitySession({
    manifest: gen.manifestObject,
    snapshotBytes: gen.snapshotCanonicalJson,
    rpcUrl: "https://api.MAINNET-beta.solana.com",
    dropEpochPda: "7FdYp57CP4amfPDdsBmmyFaZvrhSSrw5GgFSFrjA2gs1",
    fetchImpl: spyFetch,
  });
  assert.equal(session.ready, false);
  assert.equal(session.sessionState, ELIGIBILITY_STATES.UNAVAILABLE);
  assert.match(session.reason, /Mainnet RPC URL is prohibited/);
  assert.equal(fetchCalled, false);
});

test("generate-snapshot refuses to overwrite published manifest without --force", () => {
  const tmpDir = fs.mkdtempSync(path.join(PKG_ROOT, ".tmp-overwrite-test-"));
  try {
    const manifestPath = path.join(tmpDir, "season-1-synthetic.manifest.json");
    fs.writeFileSync(
      manifestPath,
      JSON.stringify({
        dropEpochPda: "7FdYp57CP4amfPDdsBmmyFaZvrhSSrw5GgFSFrjA2gs1",
        publishedTxSignature: "2gPvyeYTxJ5tW1F7vuTTBtBLwxDbDFiMmA6x3uWAZJEtNHgwYq3SyFbcMPAyeJf53pr1XoodLrQeJ4XwhuBr8b4c",
      }),
      "utf-8"
    );
    assert.throws(
      () => assertCanWritePublishedManifest(manifestPath, false),
      /REFUSED: Existing manifest/
    );
    // Explicit force=true succeeds
    assert.doesNotThrow(() => assertCanWritePublishedManifest(manifestPath, true));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
