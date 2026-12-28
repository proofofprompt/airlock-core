#!/usr/bin/env node
/**
 * Airlock Nine Airlock Merkle v1 Deterministic Season Snapshot Pipeline
 *
 * Validates versioned season rules, submissions, and review ledger; validates 32-byte Base58
 * Solana public keys; aggregates accepted synthetic test amounts into one positive u64 per
 * address; sorts strictly by raw 32-byte public key; rejects overflow, ambiguous duplicates,
 * empty snapshots, and totals exceeding funded vault cap; generates Merkle v1 root, proofs,
 * canonical snapshot JSON, decision log, and public manifest; proves shuffled-input
 * byte-for-byte reproducibility.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { compareBytesLex, decodeSolanaPubkey32 } from "./base58.js";
import { canonicalizeJson, parseStrictJson } from "./jcs.js";
import {
  MAX_U64,
  MERKLE_VERSION,
  buildMerkleTree,
  bytesToHex,
  computeLeafHash,
  parseU64,
  verifyClaimProof,
} from "./merkle.js";
import { sha256Hex } from "./sha256.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const SCRIPT_REVISION = "al9-snapshot-generator-v1.0.0";

const ALLOWED_DISPOSITIONS = new Set(["accepted", "rejected", "ineligible"]);

/**
 * Deterministic Fisher-Yates shuffle using a Mulberry32 PRNG (for shuffle-reproducibility proof).
 * @template T
 * @param {T[]} items
 * @param {number} seed
 * @returns {T[]}
 */
export function deterministicShuffle(items, seed) {
  const arr = items.slice();
  let state = seed >>> 0;
  function nextRand() {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }
  for (let i = arr.length - 1; i > 0; i--) {
    const j = Math.floor(nextRand() * (i + 1));
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}

function assertNonEmptyString(val, label) {
  if (typeof val !== "string" || val.trim().length === 0) {
    throw new Error(`${label} must be a non-empty string`);
  }
}

/**
 * Validate rules, submissions, and review ledger and generate deterministic Merkle v1 snapshot.
 * Output bytes are strictly invariant to the ordering of submissions and review entries.
 *
 * @param {{
 *   rules: object,
 *   submissionsDoc: object,
 *   reviewLedgerDoc: object,
 *   programId?: string,
 *   mint?: string,
 *   epochId?: string|number|bigint,
 *   expirySlot?: string|number|bigint,
 *   fundedVaultAmount?: string|number|bigint,
 *   cluster?: string,
 *   dropEpochPda?: string|null,
 *   vaultPda?: string|null,
 *   publishedTxSignature?: string|null,
 *   snapshotFilename?: string,
 * }} options
 */
export function generateSnapshot(options) {
  const { rules, submissionsDoc, reviewLedgerDoc } = options;

  if (!rules || typeof rules !== "object") {
    throw new Error("Missing or invalid season rules object");
  }
  if (rules.schema !== "al9.season-rules.v1") {
    throw new Error(`Unsupported rules schema: ${rules.schema}`);
  }
  if (rules.productionSeasonLive === true) {
    throw new Error("REFUSED: productionSeasonLive=true is prohibited in synthetic snapshot pipeline");
  }
  if (rules.syntheticTestTokenOnly !== true) {
    throw new Error("REFUSED: rules.syntheticTestTokenOnly must be true");
  }
  if (!Array.isArray(rules.acceptedEvidenceCategories) || rules.acceptedEvidenceCategories.length === 0) {
    throw new Error("rules.acceptedEvidenceCategories must be a non-empty array");
  }
  const acceptedCategories = new Set(rules.acceptedEvidenceCategories);

  const seasonId = rules.seasonId;
  if (!Number.isInteger(seasonId) || seasonId <= 0) {
    throw new Error(`Invalid rules.seasonId: ${seasonId}`);
  }

  const programId = options.programId ?? rules.solanaTarget?.programId;
  const mint = options.mint ?? rules.solanaTarget?.mint;
  const epochIdBig = parseU64(options.epochId ?? rules.epochId, "epochId");
  const expirySlotBig = parseU64(
    options.expirySlot ??
      (BigInt(rules.finalizedCutoffSlot) + BigInt(rules.solanaTarget?.expirySlotOffsetFromPublish ?? "500000")),
    "expirySlot"
  );
  const fundedVaultCapBig = parseU64(
    options.fundedVaultAmount ?? rules.allocationPolicy?.fundedVaultCapBaseUnits ?? MAX_U64,
    "fundedVaultAmount"
  );
  const maxPerAddressBig = rules.allocationPolicy?.maxPerAddressBaseUnits
    ? parseU64(rules.allocationPolicy.maxPerAddressBaseUnits, "maxPerAddressBaseUnits")
    : MAX_U64;

  // Validate 32-byte Base58 programId and mint
  decodeSolanaPubkey32(programId);
  decodeSolanaPubkey32(mint);

  if (!submissionsDoc || submissionsDoc.schema !== "al9.season-submissions.v1" || !Array.isArray(submissionsDoc.submissions)) {
    throw new Error("Invalid submissions document");
  }
  if (!reviewLedgerDoc || reviewLedgerDoc.schema !== "al9.season-review-ledger.v1" || !Array.isArray(reviewLedgerDoc.reviews)) {
    throw new Error("Invalid review ledger document");
  }
  if (submissionsDoc.seasonId !== seasonId || reviewLedgerDoc.seasonId !== seasonId) {
    throw new Error("Season ID mismatch across rules, submissions, and review ledger");
  }

  // 1. Index submissions by submissionId, rejecting duplicate submission IDs and invalid pubkeys
  const submissionsById = new Map();
  for (const sub of submissionsDoc.submissions) {
    if (!sub || typeof sub !== "object") {
      throw new Error("Submission entry must be an object");
    }
    assertNonEmptyString(sub.submissionId, "submission.submissionId");
    assertNonEmptyString(sub.publicAddress, `submission(${sub.submissionId}).publicAddress`);
    assertNonEmptyString(sub.category, `submission(${sub.submissionId}).category`);
    assertNonEmptyString(sub.evidenceRef, `submission(${sub.submissionId}).evidenceRef`);
    decodeSolanaPubkey32(sub.publicAddress);

    if (submissionsById.has(sub.submissionId)) {
      throw new Error(`Duplicate submissionId detected: ${sub.submissionId}`);
    }
    if (!acceptedCategories.has(sub.category)) {
      throw new Error(`Unrecognized evidence category "${sub.category}" on ${sub.submissionId}`);
    }
    if (sub.badgeCode !== undefined && (!Number.isInteger(sub.badgeCode) || sub.badgeCode < 0 || sub.badgeCode > 65535)) {
      throw new Error(`Invalid u16 badgeCode on ${sub.submissionId}: ${sub.badgeCode}`);
    }
    submissionsById.set(sub.submissionId, sub);
  }

  // 2. Validate review ledger, rejecting ambiguous/duplicate dispositions or mismatches
  const reviewsById = new Map();
  for (const rev of reviewLedgerDoc.reviews) {
    if (!rev || typeof rev !== "object") {
      throw new Error("Review ledger entry must be an object");
    }
    assertNonEmptyString(rev.submissionId, "review.submissionId");
    assertNonEmptyString(rev.publicAddress, `review(${rev.submissionId}).publicAddress`);
    assertNonEmptyString(rev.category, `review(${rev.submissionId}).category`);
    assertNonEmptyString(rev.evidenceRef, `review(${rev.submissionId}).evidenceRef`);
    assertNonEmptyString(rev.disposition, `review(${rev.submissionId}).disposition`);
    assertNonEmptyString(rev.reason, `review(${rev.submissionId}).reason`);
    assertNonEmptyString(rev.reviewer, `review(${rev.submissionId}).reviewer`);

    decodeSolanaPubkey32(rev.publicAddress);

    if (!ALLOWED_DISPOSITIONS.has(rev.disposition)) {
      throw new Error(`Invalid review disposition "${rev.disposition}" on ${rev.submissionId}`);
    }
    if (reviewsById.has(rev.submissionId)) {
      throw new Error(`Ambiguous duplicate review entry for submissionId: ${rev.submissionId}`);
    }
    const sub = submissionsById.get(rev.submissionId);
    if (!sub) {
      throw new Error(`Review references unknown submissionId: ${rev.submissionId}`);
    }
    if (sub.publicAddress !== rev.publicAddress) {
      throw new Error(`Address mismatch between submission and review for ${rev.submissionId}`);
    }
    if (sub.category !== rev.category) {
      throw new Error(`Category mismatch between submission and review for ${rev.submissionId}`);
    }
    if (sub.evidenceRef !== rev.evidenceRef) {
      throw new Error(`evidenceRef mismatch between submission and review for ${rev.submissionId}`);
    }
    if (sub.badgeCode !== rev.badgeCode) {
      throw new Error(`badgeCode mismatch between submission and review for ${rev.submissionId}`);
    }
    reviewsById.set(rev.submissionId, rev);
  }

  // Ensure every submission has an explicit disposition (no unreviewed ambiguity)
  for (const submissionId of submissionsById.keys()) {
    if (!reviewsById.has(submissionId)) {
      throw new Error(`Submission ${submissionId} has no review disposition in review ledger`);
    }
  }

  // 3. Sort submissions & reviews canonically by submissionId so input digests & decision log
  //    are 100% invariant to input file ordering (Airlock Snapshot Format v1)
  const sortedSubmissionIds = Array.from(submissionsById.keys()).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const canonicalSubmissions = sortedSubmissionIds.map((id) => submissionsById.get(id));
  const canonicalReviews = sortedSubmissionIds.map((id) => reviewsById.get(id));

  const inputDigests = {
    rulesSha256: sha256Hex(canonicalizeJson(rules)),
    submissionsCanonicalSha256: sha256Hex(
      canonicalizeJson({
        schema: submissionsDoc.schema,
        seasonId: submissionsDoc.seasonId,
        syntheticFixtureOnly: submissionsDoc.syntheticFixtureOnly,
        submissions: canonicalSubmissions,
      })
    ),
    reviewLedgerCanonicalSha256: sha256Hex(
      canonicalizeJson({
        schema: reviewLedgerDoc.schema,
        seasonId: reviewLedgerDoc.seasonId,
        syntheticFixtureOnly: reviewLedgerDoc.syntheticFixtureOnly,
        reviews: canonicalReviews,
      })
    ),
  };

  // 4. Aggregate accepted amounts into one positive u64 integer per address
  const aggregatedByAddress = new Map();
  const decisionLogEntries = [];

  for (const rev of canonicalReviews) {
    const amountBig = parseU64(rev.syntheticAmount, `review(${rev.submissionId}).syntheticAmount`);

    decisionLogEntries.push({
      submissionId: rev.submissionId,
      publicAddress: rev.publicAddress,
      category: rev.category,
      badgeCode: rev.badgeCode ?? null,
      evidenceRef: rev.evidenceRef,
      disposition: rev.disposition,
      reason: rev.reason,
      reviewer: rev.reviewer,
      syntheticAmount: amountBig.toString(),
    });

    if (rev.disposition !== "accepted") {
      if (amountBig !== 0n) {
        throw new Error(`Non-accepted review ${rev.submissionId} must have syntheticAmount "0", got ${amountBig}`);
      }
      continue;
    }

    if (amountBig === 0n) {
      throw new Error(`Accepted review ${rev.submissionId} must have positive syntheticAmount > 0`);
    }

    let bucket = aggregatedByAddress.get(rev.publicAddress);
    if (!bucket) {
      bucket = {
        address: rev.publicAddress,
        addressBytes: decodeSolanaPubkey32(rev.publicAddress),
        amount: 0n,
        submissionIds: [],
        categories: new Set(),
        badgeCodes: new Set(),
      };
      aggregatedByAddress.set(rev.publicAddress, bucket);
    }

    const nextAmount = bucket.amount + amountBig;
    if (nextAmount > MAX_U64) {
      throw new Error(`u64 overflow aggregating allocation for ${rev.publicAddress}`);
    }
    if (nextAmount > maxPerAddressBig) {
      throw new Error(
        `Address ${rev.publicAddress} aggregated amount ${nextAmount} exceeds maxPerAddressBaseUnits ${maxPerAddressBig}`
      );
    }
    bucket.amount = nextAmount;
    bucket.submissionIds.push(rev.submissionId);
    bucket.categories.add(rev.category);
    if (rev.badgeCode !== undefined && rev.badgeCode !== null) {
      bucket.badgeCodes.add(rev.badgeCode);
    }
  }

  if (aggregatedByAddress.size === 0) {
    throw new Error("Empty snapshot rejected: zero accepted claimants");
  }

  // 5. Sort claimants strictly by RAW 32-byte public key (Airlock Snapshot Format v1)
  const sortedBuckets = Array.from(aggregatedByAddress.values()).sort((a, b) =>
    compareBytesLex(a.addressBytes, b.addressBytes)
  );

  // 6. Compute total allocation with u64 overflow check + funded vault cap check
  let totalAllocationBig = 0n;
  for (const b of sortedBuckets) {
    if (b.amount <= 0n) {
      throw new Error(`Non-positive aggregated amount for ${b.address}`);
    }
    totalAllocationBig += b.amount;
    if (totalAllocationBig > MAX_U64) {
      throw new Error("u64 overflow computing totalAllocation");
    }
  }
  if (totalAllocationBig > fundedVaultCapBig) {
    throw new Error(
      `Snapshot totalAllocation (${totalAllocationBig}) exceeds funded vault amount (${fundedVaultCapBig})`
    );
  }

  // 7. Compute Merkle v1 leaves, tree, root, and proofs
  const leafHashes = sortedBuckets.map((b) =>
    computeLeafHash({
      programId,
      epochId: epochIdBig,
      mint,
      claimant: b.address,
      amount: b.amount,
    })
  );

  const tree = buildMerkleTree(leafHashes);

  const entries = sortedBuckets.map((b, idx) => {
    const leafHashHex = bytesToHex(leafHashes[idx]);
    const proofHex = tree.getProofHex(idx);
    const ok = verifyClaimProof({
      programId,
      epochId: epochIdBig,
      mint,
      claimant: b.address,
      amount: b.amount,
      proof: proofHex,
      root: tree.rootHex,
    });
    if (!ok) {
      throw new Error(`Internal self-check failed for proof of ${b.address}`);
    }
    return {
      address: b.address,
      amount: b.amount.toString(),
      badgeCodes: Array.from(b.badgeCodes).sort((a, c) => a - c),
      categories: Array.from(b.categories).sort((a, c) => (a < c ? -1 : a > c ? 1 : 0)),
      leafHash: leafHashHex,
      proof: proofHex,
      submissionIds: b.submissionIds.slice().sort((a, c) => (a < c ? -1 : a > c ? 1 : 0)),
    };
  });

  // 8. Construct canonical snapshot object (RFC 8785 serialized => byte-identical across shuffles!)
  const snapshotObject = {
    claimantCount: entries.length,
    decimals: rules.allocationPolicy?.decimals ?? 6,
    entries,
    epochId: epochIdBig.toString(),
    expirySlot: expirySlotBig.toString(),
    inputDigests,
    merkleRoot: tree.rootHex,
    merkleVersion: MERKLE_VERSION,
    mint,
    productionSeasonLive: false,
    programId,
    rulesVersion: rules.rulesVersion,
    schema: "al9.merkle-snapshot.v1",
    scriptRevision: SCRIPT_REVISION,
    seasonId,
    syntheticTestTokenOnly: true,
    tokenLabel: rules.allocationPolicy?.tokenLabel ?? "AL9-SYNTH-TEST (NOT $AIRLOCK)",
    totalAllocation: totalAllocationBig.toString(),
  };

  const snapshotCanonicalJson = canonicalizeJson(snapshotObject);
  const snapshotSha256 = sha256Hex(snapshotCanonicalJson);

  const decisionLogObject = {
    decisions: decisionLogEntries,
    inputDigests,
    merkleRoot: tree.rootHex,
    productionSeasonLive: false,
    rulesVersion: rules.rulesVersion,
    schema: "al9.season-decision-log.v1",
    seasonId,
    snapshotSha256,
    syntheticTestTokenOnly: true,
  };
  const decisionLogCanonicalJson = canonicalizeJson(decisionLogObject);
  const decisionLogSha256 = sha256Hex(decisionLogCanonicalJson);

  const manifestObject = {
    audited: false,
    claimantCount: entries.length,
    cluster: options.cluster ?? rules.solanaTarget?.cluster ?? "devnet",
    decimals: snapshotObject.decimals,
    decisionLogPath: "./season-1-synthetic.decision-log.json",
    decisionLogSha256,
    dropEpochPda: options.dropEpochPda ?? null,
    epochId: epochIdBig.toString(),
    expirySlot: expirySlotBig.toString(),
    genesisHash: rules.solanaTarget?.genesisHash ?? "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG",
    inputDigests,
    mainnetAuthorized: false,
    merkleRoot: tree.rootHex,
    merkleVersion: MERKLE_VERSION,
    mint,
    productionSeasonLive: false,
    programId,
    publishedTxSignature: options.publishedTxSignature ?? null,
    rulesVersion: rules.rulesVersion,
    schema: "al9.snapshot-manifest.v1",
    scriptRevision: SCRIPT_REVISION,
    seasonId,
    snapshotPath: options.snapshotFilename ?? "./season-1-synthetic.snapshot.json",
    snapshotSha256,
    status: "published",
    syntheticTestTokenOnly: true,
    tokenLabel: snapshotObject.tokenLabel,
    totalAllocation: totalAllocationBig.toString(),
    vaultPda: options.vaultPda ?? null,
  };
  const manifestCanonicalJson = canonicalizeJson(manifestObject);

  return {
    snapshotObject,
    snapshotCanonicalJson,
    snapshotSha256,
    decisionLogObject,
    decisionLogCanonicalJson,
    decisionLogSha256,
    manifestObject,
    manifestCanonicalJson,
  };
}

/**
 * Prove Airlock Snapshot Format v1 reproducibility: shuffle submissions & review ledger under multiple
 * seeds and verify byte-for-byte identical snapshot JSON, decision log, totals, and Merkle root.
 * @param {Parameters<typeof generateSnapshot>[0]} options
 * @param {number[]} [seeds]
 */
export function verifyShuffledReproducibility(options, seeds = [1337, 424242, 999991]) {
  const baseline = generateSnapshot(options);
  const runs = [];

  for (const seed of seeds) {
    const shuffledSubmissions = {
      ...options.submissionsDoc,
      submissions: deterministicShuffle(options.submissionsDoc.submissions, seed),
    };
    const shuffledReviews = {
      ...options.reviewLedgerDoc,
      reviews: deterministicShuffle(options.reviewLedgerDoc.reviews, seed ^ 0x9e3779b9),
    };
    const trial = generateSnapshot({
      ...options,
      submissionsDoc: shuffledSubmissions,
      reviewLedgerDoc: shuffledReviews,
    });

    const snapshotBytesMatch = trial.snapshotCanonicalJson === baseline.snapshotCanonicalJson;
    const shaMatch = trial.snapshotSha256 === baseline.snapshotSha256;
    const rootMatch = trial.snapshotObject.merkleRoot === baseline.snapshotObject.merkleRoot;
    const totalMatch = trial.snapshotObject.totalAllocation === baseline.snapshotObject.totalAllocation;
    const decisionLogMatch = trial.decisionLogCanonicalJson === baseline.decisionLogCanonicalJson;

    if (!snapshotBytesMatch || !shaMatch || !rootMatch || !totalMatch || !decisionLogMatch) {
      throw new Error(`Shuffled reproducibility FAILED for seed ${seed}`);
    }

    runs.push({
      seed,
      snapshotBytesIdentical: snapshotBytesMatch,
      snapshotSha256: trial.snapshotSha256,
      merkleRoot: trial.snapshotObject.merkleRoot,
      totalAllocation: trial.snapshotObject.totalAllocation,
      decisionLogIdentical: decisionLogMatch,
    });
  }

  return {
    reproducible: true,
    baselineSnapshotSha256: baseline.snapshotSha256,
    baselineMerkleRoot: baseline.snapshotObject.merkleRoot,
    baselineTotalAllocation: baseline.snapshotObject.totalAllocation,
    baseline,
    runs,
  };
}

/**
 * Guard against accidentally overwriting an already-published epoch manifest (Airlock Snapshot Format v1).
 * Throws unless `force === true` when the target manifest exists and records a published
 * on-chain `publishedTxSignature` or `dropEpochPda`.
 * @param {string} manifestPath
 * @param {boolean} [force]
 */
export function assertCanWritePublishedManifest(manifestPath, force = false) {
  if (force || !fs.existsSync(manifestPath)) {
    return;
  }
  let existing;
  try {
    existing = parseStrictJson(fs.readFileSync(manifestPath, "utf-8"));
  } catch {
    return;
  }
  if (existing && (existing.publishedTxSignature || existing.dropEpochPda)) {
    throw new Error(
      `REFUSED: Existing manifest at ${manifestPath} already references a published epoch ` +
        `(dropEpochPda=${existing.dropEpochPda ?? "null"}, publishedTxSignature=${existing.publishedTxSignature ?? "null"}). ` +
        `Per Airlock Snapshot Format v1, do not overwrite a published epoch (pass --force only if intentionally regenerating).`
    );
  }
}

function parseCliArgs(argv) {
  const out = {};
  for (let i = 2; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--verify-shuffle") {
      out["verify-shuffle"] = true;
    } else if (arg === "--force") {
      out.force = true;
    } else if (arg.startsWith("--")) {
      out[arg.slice(2)] = argv[++i];
    }
  }
  return out;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = parseCliArgs(process.argv);
  const rulesPath = args.rules ?? path.resolve(__dirname, "../config/season-1-synthetic.rules.json");
  const submissionsPath = args.submissions ?? path.resolve(__dirname, "../fixtures/submissions-synthetic.json");
  const reviewsPath = args.reviews ?? path.resolve(__dirname, "../fixtures/review-ledger-synthetic.json");
  const outDir = args["out-dir"] ?? path.resolve(__dirname, "../dist");

  const rules = parseStrictJson(fs.readFileSync(rulesPath, "utf-8"));
  const submissionsDoc = parseStrictJson(fs.readFileSync(submissionsPath, "utf-8"));
  const reviewLedgerDoc = parseStrictJson(fs.readFileSync(reviewsPath, "utf-8"));

  const opts = {
    rules,
    submissionsDoc,
    reviewLedgerDoc,
    programId: args["program-id"],
    mint: args.mint,
    epochId: args["epoch-id"],
    expirySlot: args["expiry-slot"],
    fundedVaultAmount: args["funded-vault-amount"],
    cluster: args.cluster,
    dropEpochPda: args["drop-epoch-pda"] ?? null,
    vaultPda: args["vault-pda"] ?? null,
    publishedTxSignature: args["published-tx"] ?? null,
  };

  let result;
  let shuffleReport = null;
  if (args["verify-shuffle"]) {
    shuffleReport = verifyShuffledReproducibility(opts);
    result = shuffleReport.baseline;
  } else {
    result = generateSnapshot(opts);
  }

  fs.mkdirSync(outDir, { recursive: true });
  const snapshotOut = path.join(outDir, "season-1-synthetic.snapshot.json");
  const manifestOut = path.join(outDir, "season-1-synthetic.manifest.json");
  const decisionLogOut = path.join(outDir, "season-1-synthetic.decision-log.json");

  // Airlock Snapshot Format v1: Do not overwrite an already-published epoch manifest unless --force is explicit
  assertCanWritePublishedManifest(manifestOut, Boolean(args.force));

  // Write exact canonical RFC 8785 bytes so snapshotSha256 matches file bytes 1:1
  fs.writeFileSync(snapshotOut, result.snapshotCanonicalJson, "utf-8");
  fs.writeFileSync(decisionLogOut, result.decisionLogCanonicalJson, "utf-8");
  fs.writeFileSync(manifestOut, JSON.stringify(result.manifestObject, null, 2) + "\n", "utf-8");

  console.log(
    JSON.stringify(
      {
        snapshotOut,
        manifestOut,
        decisionLogOut,
        snapshotSha256: result.snapshotSha256,
        decisionLogSha256: result.decisionLogSha256,
        merkleRoot: result.snapshotObject.merkleRoot,
        totalAllocation: result.snapshotObject.totalAllocation,
        claimantCount: result.snapshotObject.claimantCount,
        epochId: result.snapshotObject.epochId,
        expirySlot: result.snapshotObject.expirySlot,
        programId: result.snapshotObject.programId,
        mint: result.snapshotObject.mint,
        shuffleVerified: shuffleReport ? shuffleReport.runs.length : 0,
      },
      null,
      2
    )
  );
}
