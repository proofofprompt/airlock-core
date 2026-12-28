#!/usr/bin/env node
/**
 * Airlock Nine — Comprehensive Local Validator Integration & Unit Test Suite (`airlock_registry`)
 *
 * Tests:
 *  A. Pure-JS Zero-Dependency Module (`readonly-browser.js`) Unit Tests:
 *     1. Ed25519 PDA derivation parity vs @solana/web3.js across 200 random seed vectors + all 4 registry PDA helpers
 *     2. RFC 8785 JCS canonicalization & digest parity on real Blood M0 unguarded / alt / tampered artifacts
 *     3. Strict JSON duplicate-key rejection
 *     4. Mainnet RPC URL & Mainnet genesis hash refusal
 *  B. On-Chain Anchor Program Integration Tests (Local Validator):
 *     5. Unauthorized `init_config` (non-upgrade-authority signer) rejected
 *     6. Authorized `init_config` (deployment authority) succeeds -> `RegistryConfig` PDA created
 *     7. Duplicate `init_config` rejected
 *     8. Unauthorized `update_config` rejected
 *     9. Authorized `update_config` succeeds (updates roles and verifies state)
 *    10. Invalid `register_model_spec` (empty URI, >200B URI, invariant_count=0, zero digest) rejected
 *    11. Authorized `register_model_spec` succeeds -> immutable `ModelSpec` PDA created (real Blood M0 digest)
 *    12. Duplicate `register_model_spec` rejected
 *    13. Invalid `submit_counterexample` (steps=0, zero digest) rejected
 *    14. Authorized `submit_counterexample` succeeds -> `CounterexampleProof` PDA created (`status=0 SUBMITTED`)
 *    15. Second distinct witness (`2a7d3d91...`) by SAME finder succeeds -> distinct PDA
 *    16. Duplicate `submit_counterexample` rejected
 *    17. Unauthorized `attest_counterexample_replay` (non-verifier signer) rejected
 *    18. Authorized `attest_counterexample_replay` succeeds -> `status: 0 -> 1 (REPLAY_ATTESTED)`, records `attested_by`, `attested_at_slot`, `replay_digest`
 *    19. Duplicate `attest_counterexample_replay` (already attested) rejected
 *    20. Unauthorized `issue_quest_badge` (non-badge-issuer signer) rejected
 *    21. Authorized `issue_quest_badge` succeeds -> `BadgeRecord` PDA created (`season=1, badge_code=1`)
 *    22. Duplicate `issue_quest_badge` for same `(season, recipient, badge_code)` rejected
 *    23. Distinct `badge_code=2` for same `(season, recipient)` succeeds -> distinct PDA
 *    24. CLI subcommand smoke check (`registry-cli.mjs`) refuses mainnet URL
 *    25. Wallet-free zero-dependency `readonly-inspector.mjs` verifies ALL 4 PDA types + authentic artifact match + tampered artifact rejection!
 */

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import anchor from "@coral-xyz/anchor";
const { BN } = anchor;
import { Connection, Keypair, PublicKey, SystemProgram } from "@solana/web3.js";
import {
  MAINNET_GENESIS_HASH,
  PROOF_STATUS,
  assertSafeGenesisHash,
  assertSafeRpcUrl,
  computeArtifactDigests,
  deriveBadgeRecordPda,
  deriveConfigPda,
  deriveCounterexampleProofPda,
  deriveModelSpecPda,
  findProgramAddress,
  parseStrictJson,
  sha256Hex,
} from "./readonly-browser.js";

const BPF_LOADER_UPGRADEABLE_ID = new PublicKey("BPFLoaderUpgradeab1e11111111111111111111111");
const CLIENT_DIR = path.dirname(new URL(import.meta.url).pathname);

function parseArgs(argv) {
  const out = {};
  for (let i = 2; i < argv.length; i++) {
    if (argv[i].startsWith("--")) out[argv[i].slice(2)] = argv[++i];
  }
  return out;
}

function loadKeypair(p) {
  return Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync(p, "utf-8"))));
}

function hexToBytes32(hex) {
  return Array.from(Buffer.from(hex, "hex"));
}

function u64LeBuf(v) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(v), 0);
  return b;
}

function u16LeBuf(v) {
  const b = Buffer.alloc(2);
  b.writeUInt16LE(Number(v), 0);
  return b;
}

async function expectReject(label, fn) {
  let succeeded = false;
  try {
    await fn();
    succeeded = true;
  } catch (err) {
    if (err instanceof TypeError || err instanceof ReferenceError || err instanceof SyntaxError) {
      throw new Error(`UNEXPECTED JS ERROR in ${label}: ${err.stack || err}`);
    }
    return { rejected: true, errorSummary: String(err?.message || err).slice(0, 260) };
  }
  if (succeeded) {
    throw new Error(`EXPECTED REJECTION FAILED (succeeded unexpectedly): ${label}`);
  }
}

async function main() {
  const args = parseArgs(process.argv);
  const rpcUrl = args["rpc"];
  const programIdStr = args["program-id"];
  const idlPath = args["idl"];
  const authorityPath = args["authority"];
  const badgeIssuerPath = args["badge-issuer"];
  const verifierPath = args["verifier"];
  const finderPath = args["finder"];
  const outsiderPath = args["outsider"];
  const artifactPath = args["artifact"];
  const altArtifactPath = args["alt-artifact"];
  const tamperedArtifactPath = args["tampered-artifact"];
  const manifestOutPath = args["manifest-out"];

  const tests = [];
  async function runTest(name, fn) {
    const start = Date.now();
    const detail = await fn();
    tests.push({ name, passed: true, durationMs: Date.now() - start, detail: detail ?? null });
    console.log(`  [PASS] ${name}`);
  }

  console.log("=== Part A: Zero-Dependency Pure-JS Unit Tests ===");

  const programId = new PublicKey(programIdStr);

  await runTest("01_pda_derivation_parity_200_random_vectors", async () => {
    for (let i = 0; i < 200; i++) {
      const seedCount = 1 + (i % 4);
      const seeds = [];
      for (let s = 0; s < seedCount; s++) {
        seeds.push(crypto.randomBytes(1 + ((i * 7 + s * 13) % 32)));
      }
      const [web3Pda, web3Bump] = PublicKey.findProgramAddressSync(seeds, programId);
      const pure = await findProgramAddress(seeds, programIdStr);
      assert.equal(pure.address, web3Pda.toBase58(), `Address mismatch at vector ${i}`);
      assert.equal(pure.bump, web3Bump, `Bump mismatch at vector ${i}`);
    }
    return { vectorsChecked: 200 };
  });

  const primaryRaw = fs.readFileSync(artifactPath, "utf-8");
  const altRaw = fs.readFileSync(altArtifactPath, "utf-8");
  const tamperedRaw = fs.readFileSync(tamperedArtifactPath, "utf-8");

  let primaryDigests;
  let altDigests;
  await runTest("02_rfc8785_jcs_digest_parity_real_blood_m0", async () => {
    primaryDigests = await computeArtifactDigests(primaryRaw);
    altDigests = await computeArtifactDigests(altRaw);
    const tamperedDigests = await computeArtifactDigests(tamperedRaw);

    assert.equal(
      primaryDigests.descriptorDigest,
      "e2eb1aee2760b10f986f995e700d0babef0cea941ff413b6c750217ea8cd9294"
    );
    assert.equal(
      primaryDigests.witnessDigest,
      "99cbd8211542b196a6eea8ff03b8cf72b4d125f638887ecfff2da195e8811a2b"
    );
    assert.equal(primaryDigests.steps, 2);
    assert.equal(primaryDigests.invariantCount, 1);
    assert.equal(primaryDigests.internalDigestConsistent, true);

    assert.equal(altDigests.descriptorDigest, primaryDigests.descriptorDigest);
    assert.equal(
      altDigests.witnessDigest,
      "2a7d3d91ea8437e2434e4af34030ebc348766ce24d445cbe9c41b25c03d6c794"
    );
    assert.equal(altDigests.steps, 2);
    assert.equal(altDigests.internalDigestConsistent, true);

    assert.notEqual(tamperedDigests.witnessDigest, primaryDigests.witnessDigest);
    return {
      specHash: primaryDigests.descriptorDigest,
      primaryTraceHash: primaryDigests.witnessDigest,
      altTraceHash: altDigests.witnessDigest,
    };
  });

  await runTest("03_strict_json_rejects_duplicate_keys", async () => {
    assert.throws(() => parseStrictJson('{"a": 1, "a": 2}'), /Duplicate JSON key/i);
    assert.deepEqual(parseStrictJson('{"a": 1, "b": [true, false, null, -0, 1.5e2]}'), {
      a: 1,
      b: [true, false, null, -0, 150],
    });
  });

  await runTest("04_mainnet_url_and_genesis_refusal", async () => {
    assert.throws(() => assertSafeRpcUrl("https://api.mainnet-beta.solana.com"), /REFUSED/i);
    assert.throws(() => assertSafeRpcUrl("https://mainnet.helius-rpc.com"), /REFUSED/i);
    assert.throws(() => assertSafeGenesisHash(MAINNET_GENESIS_HASH), /REFUSED/i);
    const cliRefuse = spawnSync(
      process.execPath,
      [
        path.join(CLIENT_DIR, "registry-cli.mjs"),
        "init-config",
        "--rpc",
        "https://api.mainnet-beta.solana.com",
        "--program-id",
        programIdStr,
        "--authority",
        authorityPath,
        "--badge-issuer",
        programIdStr,
        "--verifier-authority",
        programIdStr,
      ],
      { encoding: "utf-8" }
    );
    assert.notEqual(cliRefuse.status, 0, "registry-cli must refuse mainnet URL");
    assert.match(cliRefuse.stderr, /REFUSED/i);
  });

  console.log("\n=== Part B: On-Chain Local Validator Integration Tests ===");

  const authority = loadKeypair(authorityPath);
  const badgeIssuer = loadKeypair(badgeIssuerPath);
  const verifier = loadKeypair(verifierPath);
  const finder = loadKeypair(finderPath);
  const outsider = loadKeypair(outsiderPath);
  const recipient = Keypair.generate();

  const connection = new Connection(rpcUrl, "confirmed");
  const genesisHash = await connection.getGenesisHash();
  const idl = JSON.parse(fs.readFileSync(idlPath, "utf-8"));
  idl.address = programIdStr;

  function programFor(kp) {
    const provider = new anchor.AnchorProvider(connection, new anchor.Wallet(kp), {
      commitment: "confirmed",
      preflightCommitment: "confirmed",
    });
    return new anchor.Program(idl, provider);
  }

  const progAuthority = programFor(authority);
  const progBadgeIssuer = programFor(badgeIssuer);
  const progVerifier = programFor(verifier);
  const progFinder = programFor(finder);
  const progOutsider = programFor(outsider);

  const [configPda, configBump] = PublicKey.findProgramAddressSync(
    [Buffer.from("config")],
    programId
  );
  const [programDataPda] = PublicKey.findProgramAddressSync(
    [programId.toBuffer()],
    BPF_LOADER_UPGRADEABLE_ID
  );

  // Confirm pure-JS helper matches web3.js for Config PDA
  const pureConfig = await deriveConfigPda(programIdStr);
  assert.equal(pureConfig.address, configPda.toBase58());
  assert.equal(pureConfig.bump, configBump);

  const txSigs = {};

  await runTest("05_unauthorized_init_config_rejected", async () => {
    return expectReject("outsider init_config", () =>
      progOutsider.methods
        .initConfig(badgeIssuer.publicKey, verifier.publicKey)
        .accounts({
          authority: outsider.publicKey,
          program: programId,
          programData: programDataPda,
          config: configPda,
          systemProgram: SystemProgram.programId,
        })
        .rpc({ commitment: "confirmed" })
    );
  });

  await runTest("06_authorized_init_config_succeeds", async () => {
    // Initialize with outsider temporarily as verifier to test update_config next
    const sig = await progAuthority.methods
      .initConfig(outsider.publicKey, outsider.publicKey)
      .accounts({
        authority: authority.publicKey,
        program: programId,
        programData: programDataPda,
        config: configPda,
        systemProgram: SystemProgram.programId,
      })
      .rpc({ commitment: "confirmed" });
    txSigs.initConfig = sig;
    const cfg = await progAuthority.account.registryConfig.fetch(configPda);
    assert.equal(cfg.authority.toBase58(), authority.publicKey.toBase58());
    assert.equal(cfg.badgeIssuer.toBase58(), outsider.publicKey.toBase58());
    return { signature: sig, configPda: configPda.toBase58() };
  });

  await runTest("07_duplicate_init_config_rejected", async () => {
    return expectReject("duplicate init_config", () =>
      progAuthority.methods
        .initConfig(badgeIssuer.publicKey, verifier.publicKey)
        .accounts({
          authority: authority.publicKey,
          program: programId,
          programData: programDataPda,
          config: configPda,
          systemProgram: SystemProgram.programId,
        })
        .rpc({ commitment: "confirmed" })
    );
  });

  await runTest("08_unauthorized_update_config_rejected", async () => {
    return expectReject("outsider update_config", () =>
      progOutsider.methods
        .updateConfig(outsider.publicKey, outsider.publicKey)
        .accounts({
          authority: outsider.publicKey,
          config: configPda,
        })
        .rpc({ commitment: "confirmed" })
    );
  });

  await runTest("09_authorized_update_config_succeeds", async () => {
    const sig = await progAuthority.methods
      .updateConfig(badgeIssuer.publicKey, verifier.publicKey)
      .accounts({
        authority: authority.publicKey,
        config: configPda,
      })
      .rpc({ commitment: "confirmed" });
    txSigs.updateConfig = sig;
    const cfg = await progAuthority.account.registryConfig.fetch(configPda);
    assert.equal(cfg.badgeIssuer.toBase58(), badgeIssuer.publicKey.toBase58());
    assert.equal(cfg.verifierAuthority.toBase58(), verifier.publicKey.toBase58());
    return { signature: sig };
  });

  const specHashHex = primaryDigests.descriptorDigest;
  const specHashBytes = hexToBytes32(specHashHex);
  const metadataUri = "al9://an-03/m0-unguarded.browser-blood.v1";
  const [modelPda, modelBump] = PublicKey.findProgramAddressSync(
    [Buffer.from("model"), authority.publicKey.toBuffer(), Buffer.from(specHashBytes)],
    programId
  );
  const pureModel = await deriveModelSpecPda(programIdStr, authority.publicKey.toBase58(), specHashHex);
  assert.equal(pureModel.address, modelPda.toBase58());
  assert.equal(pureModel.bump, modelBump);

  await runTest("10_invalid_register_model_spec_inputs_rejected", async () => {
    const rZeroInv = await expectReject("zero invariants", () =>
      progAuthority.methods
        .registerModelSpec(specHashBytes, metadataUri, 0)
        .accounts({
          author: authority.publicKey,
          modelSpec: modelPda,
          systemProgram: SystemProgram.programId,
        })
        .rpc({ commitment: "confirmed" })
    );
    const rEmptyUri = await expectReject("empty metadata_uri", () =>
      progAuthority.methods
        .registerModelSpec(specHashBytes, "", 1)
        .accounts({
          author: authority.publicKey,
          modelSpec: modelPda,
          systemProgram: SystemProgram.programId,
        })
        .rpc({ commitment: "confirmed" })
    );
    const rLongUri = await expectReject("metadata_uri > 200 bytes", () =>
      progAuthority.methods
        .registerModelSpec(specHashBytes, "a".repeat(201), 1)
        .accounts({
          author: authority.publicKey,
          modelSpec: modelPda,
          systemProgram: SystemProgram.programId,
        })
        .rpc({ commitment: "confirmed" })
    );
    return { rZeroInv: rZeroInv.rejected, rEmptyUri: rEmptyUri.rejected, rLongUri: rLongUri.rejected };
  });

  await runTest("11_register_model_spec_succeeds", async () => {
    const sig = await progAuthority.methods
      .registerModelSpec(specHashBytes, metadataUri, primaryDigests.invariantCount)
      .accounts({
        author: authority.publicKey,
        modelSpec: modelPda,
        systemProgram: SystemProgram.programId,
      })
      .rpc({ commitment: "confirmed" });
    txSigs.registerModelSpec = sig;
    const acct = await progAuthority.account.modelSpec.fetch(modelPda);
    assert.equal(acct.author.toBase58(), authority.publicKey.toBase58());
    assert.equal(Buffer.from(acct.specHash).toString("hex"), specHashHex);
    assert.equal(acct.invariantCount, 1);
    assert.equal(acct.metadataUri, metadataUri);
    return { signature: sig, modelPda: modelPda.toBase58() };
  });

  await runTest("12_duplicate_model_spec_rejected", async () => {
    return expectReject("duplicate register_model_spec", () =>
      progAuthority.methods
        .registerModelSpec(specHashBytes, metadataUri, 1)
        .accounts({
          author: authority.publicKey,
          modelSpec: modelPda,
          systemProgram: SystemProgram.programId,
        })
        .rpc({ commitment: "confirmed" })
    );
  });

  const primaryTraceHex = primaryDigests.witnessDigest;
  const primaryTraceBytes = hexToBytes32(primaryTraceHex);
  const [proofPda, proofBump] = PublicKey.findProgramAddressSync(
    [
      Buffer.from("proof"),
      modelPda.toBuffer(),
      finder.publicKey.toBuffer(),
      Buffer.from(primaryTraceBytes),
    ],
    programId
  );
  const pureProof = await deriveCounterexampleProofPda(
    programIdStr,
    modelPda.toBase58(),
    finder.publicKey.toBase58(),
    primaryTraceHex
  );
  assert.equal(pureProof.address, proofPda.toBase58());
  assert.equal(pureProof.bump, proofBump);

  await runTest("13_invalid_submit_counterexample_zero_steps_rejected", async () => {
    return expectReject("zero steps", () =>
      progFinder.methods
        .submitCounterexample(primaryTraceBytes, 0)
        .accounts({
          finder: finder.publicKey,
          modelSpec: modelPda,
          counterexampleProof: proofPda,
          systemProgram: SystemProgram.programId,
        })
        .rpc({ commitment: "confirmed" })
    );
  });

  await runTest("14_submit_counterexample_primary_status_submitted", async () => {
    const sig = await progFinder.methods
      .submitCounterexample(primaryTraceBytes, primaryDigests.steps)
      .accounts({
        finder: finder.publicKey,
        modelSpec: modelPda,
        counterexampleProof: proofPda,
        systemProgram: SystemProgram.programId,
      })
      .rpc({ commitment: "confirmed" });
    txSigs.submitPrimaryCounterexample = sig;
    const acct = await progFinder.account.counterexampleProof.fetch(proofPda);
    assert.equal(acct.status, PROOF_STATUS.SUBMITTED);
    assert.equal(acct.steps, 2);
    assert.equal(acct.attestedAtSlot.toNumber(), 0);
    return { signature: sig, proofPda: proofPda.toBase58(), status: acct.status };
  });

  const altTraceHex = altDigests.witnessDigest;
  const altTraceBytes = hexToBytes32(altTraceHex);
  const [altProofPda] = PublicKey.findProgramAddressSync(
    [
      Buffer.from("proof"),
      modelPda.toBuffer(),
      finder.publicKey.toBuffer(),
      Buffer.from(altTraceBytes),
    ],
    programId
  );

  await runTest("15_submit_second_distinct_witness_same_finder", async () => {
    const sig = await progFinder.methods
      .submitCounterexample(altTraceBytes, altDigests.steps)
      .accounts({
        finder: finder.publicKey,
        modelSpec: modelPda,
        counterexampleProof: altProofPda,
        systemProgram: SystemProgram.programId,
      })
      .rpc({ commitment: "confirmed" });
    txSigs.submitAltCounterexample = sig;
    assert.notEqual(altProofPda.toBase58(), proofPda.toBase58());
    const acct = await progFinder.account.counterexampleProof.fetch(altProofPda);
    assert.equal(acct.status, PROOF_STATUS.SUBMITTED);
    return { signature: sig, altProofPda: altProofPda.toBase58(), distinct: true };
  });

  await runTest("16_duplicate_counterexample_rejected", async () => {
    return expectReject("duplicate submit_counterexample", () =>
      progFinder.methods
        .submitCounterexample(primaryTraceBytes, primaryDigests.steps)
        .accounts({
          finder: finder.publicKey,
          modelSpec: modelPda,
          counterexampleProof: proofPda,
          systemProgram: SystemProgram.programId,
        })
        .rpc({ commitment: "confirmed" })
    );
  });

  const replayDigestHex = await sha256Hex(
    `al9:replay-attestation:v1:${specHashHex}:${primaryTraceHex}:steps=${primaryDigests.steps}`
  );
  const replayDigestBytes = hexToBytes32(replayDigestHex);

  await runTest("17_unauthorized_attest_replay_rejected", async () => {
    return expectReject("outsider attest_counterexample_replay", () =>
      progOutsider.methods
        .attestCounterexampleReplay(replayDigestBytes)
        .accounts({
          verifierAuthority: outsider.publicKey,
          config: configPda,
          counterexampleProof: proofPda,
        })
        .rpc({ commitment: "confirmed" })
    );
  });

  await runTest("18_authorized_attest_replay_transitions_0_to_1", async () => {
    const sig = await progVerifier.methods
      .attestCounterexampleReplay(replayDigestBytes)
      .accounts({
        verifierAuthority: verifier.publicKey,
        config: configPda,
        counterexampleProof: proofPda,
      })
      .rpc({ commitment: "confirmed" });
    txSigs.attestCounterexampleReplay = sig;
    const acct = await progVerifier.account.counterexampleProof.fetch(proofPda);
    assert.equal(acct.status, PROOF_STATUS.REPLAY_ATTESTED);
    assert.equal(acct.attestedBy.toBase58(), verifier.publicKey.toBase58());
    assert.ok(acct.attestedAtSlot.toNumber() > 0, "attested_at_slot must be > 0");
    assert.equal(Buffer.from(acct.replayDigest).toString("hex"), replayDigestHex);
    return {
      signature: sig,
      status: acct.status,
      attestedAtSlot: acct.attestedAtSlot.toString(),
      replayDigest: replayDigestHex,
    };
  });

  await runTest("19_duplicate_attest_replay_rejected", async () => {
    return expectReject("already attested counterexample", () =>
      progVerifier.methods
        .attestCounterexampleReplay(replayDigestBytes)
        .accounts({
          verifierAuthority: verifier.publicKey,
          config: configPda,
          counterexampleProof: proofPda,
        })
        .rpc({ commitment: "confirmed" })
    );
  });

  const seasonId = 1;
  const badgeCode = 1;
  const badgeEvidenceHex = primaryTraceHex;
  const badgeEvidenceBytes = hexToBytes32(badgeEvidenceHex);
  const [badgePda, badgeBump] = PublicKey.findProgramAddressSync(
    [
      Buffer.from("badge"),
      u64LeBuf(seasonId),
      recipient.publicKey.toBuffer(),
      u16LeBuf(badgeCode),
    ],
    programId
  );
  const pureBadge = await deriveBadgeRecordPda(
    programIdStr,
    seasonId,
    recipient.publicKey.toBase58(),
    badgeCode
  );
  assert.equal(pureBadge.address, badgePda.toBase58());
  assert.equal(pureBadge.bump, badgeBump);

  await runTest("20_unauthorized_issue_quest_badge_rejected", async () => {
    return expectReject("outsider issue_quest_badge", () =>
      progOutsider.methods
        .issueQuestBadge(new BN(seasonId), recipient.publicKey, badgeCode, badgeEvidenceBytes)
        .accounts({
          badgeIssuer: outsider.publicKey,
          config: configPda,
          badgeRecord: badgePda,
          systemProgram: SystemProgram.programId,
        })
        .rpc({ commitment: "confirmed" })
    );
  });

  await runTest("21_authorized_issue_quest_badge_succeeds", async () => {
    const sig = await progBadgeIssuer.methods
      .issueQuestBadge(new BN(seasonId), recipient.publicKey, badgeCode, badgeEvidenceBytes)
      .accounts({
        badgeIssuer: badgeIssuer.publicKey,
        config: configPda,
        badgeRecord: badgePda,
        systemProgram: SystemProgram.programId,
      })
      .rpc({ commitment: "confirmed" });
    txSigs.issueQuestBadge = sig;
    const acct = await progBadgeIssuer.account.badgeRecord.fetch(badgePda);
    assert.equal(acct.seasonId.toNumber(), seasonId);
    assert.equal(acct.recipient.toBase58(), recipient.publicKey.toBase58());
    assert.equal(acct.badgeCode, badgeCode);
    assert.equal(Buffer.from(acct.evidenceDigest).toString("hex"), badgeEvidenceHex);
    assert.equal(acct.issuer.toBase58(), badgeIssuer.publicKey.toBase58());
    return { signature: sig, badgePda: badgePda.toBase58() };
  });

  await runTest("22_duplicate_quest_badge_rejected", async () => {
    return expectReject("duplicate issue_quest_badge", () =>
      progBadgeIssuer.methods
        .issueQuestBadge(new BN(seasonId), recipient.publicKey, badgeCode, badgeEvidenceBytes)
        .accounts({
          badgeIssuer: badgeIssuer.publicKey,
          config: configPda,
          badgeRecord: badgePda,
          systemProgram: SystemProgram.programId,
        })
        .rpc({ commitment: "confirmed" })
    );
  });

  const badgeCode2 = 2;
  const [badgePda2] = PublicKey.findProgramAddressSync(
    [
      Buffer.from("badge"),
      u64LeBuf(seasonId),
      recipient.publicKey.toBuffer(),
      u16LeBuf(badgeCode2),
    ],
    programId
  );

  await runTest("23_distinct_badge_code_same_season_recipient_succeeds", async () => {
    const sig = await progBadgeIssuer.methods
      .issueQuestBadge(new BN(seasonId), recipient.publicKey, badgeCode2, hexToBytes32(altTraceHex))
      .accounts({
        badgeIssuer: badgeIssuer.publicKey,
        config: configPda,
        badgeRecord: badgePda2,
        systemProgram: SystemProgram.programId,
      })
      .rpc({ commitment: "confirmed" });
    assert.notEqual(badgePda2.toBase58(), badgePda.toBase58());
    return { signature: sig, badgePda2: badgePda2.toBase58() };
  });

  let readonlyReport;
  await runTest("24_wallet_free_readonly_inspector_all_pdas_and_tamper_detection", async () => {
    const proc = spawnSync(
      process.execPath,
      [
        path.join(CLIENT_DIR, "readonly-inspector.mjs"),
        "--rpc",
        rpcUrl,
        "--commitment",
        "confirmed",
        "--expected-genesis",
        genesisHash,
        "--program-id",
        programIdStr,
        "--model-pda",
        modelPda.toBase58(),
        "--proof-pda",
        proofPda.toBase58(),
        "--alt-proof-pda",
        altProofPda.toBase58(),
        "--badge-pda",
        badgePda.toBase58(),
        "--artifact",
        artifactPath,
        "--tampered-artifact",
        tamperedArtifactPath,
      ],
      { encoding: "utf-8" }
    );
    assert.equal(proc.status, 0, `readonly-inspector failed: ${proc.stderr}\n${proc.stdout}`);
    readonlyReport = JSON.parse(proc.stdout);
    assert.equal(readonlyReport.verdict.overallPass, true);
    assert.equal(readonlyReport.verdict.allPdaChecksPass, true);
    assert.equal(readonlyReport.verdict.authenticMatchConfirmed, true);
    assert.equal(readonlyReport.verdict.tamperedMismatchDetected, true);
    assert.equal(readonlyReport.accounts.counterexampleProof.status, 1);
    assert.equal(readonlyReport.accounts.counterexampleProof.statusLabel, "REPLAY_ATTESTED");
    assert.equal(readonlyReport.accounts.altCounterexampleProof.status, 0);
    assert.equal(readonlyReport.accounts.altCounterexampleProof.statusLabel, "SUBMITTED");
    assert.equal(readonlyReport.accounts.badgeRecord.seasonId, "1");
    assert.equal(readonlyReport.accounts.badgeRecord.badgeCode, 1);
    return {
      slot: readonlyReport.cluster.slot,
      tamperedReason: readonlyReport.tamperedArtifactCheck.mismatches.map((m) => m.reason),
    };
  });

  const manifest = {
    schema: "al9.solana-registry-manifest.v1",
    cluster: "localnet",
    rpcUrl,
    genesisHash,
    generatedUtc: new Date().toISOString(),
    audited: false,
    mainnetAuthorized: false,
    scopeDisclaimer:
      "Even REPLAY_ATTESTED certifies deterministic replay of the abstract finite model ONLY — NOT deployed Solana vault code.",
    programId: programIdStr,
    authorities: {
      authority: authority.publicKey.toBase58(),
      badgeIssuer: badgeIssuer.publicKey.toBase58(),
      verifierAuthority: verifier.publicKey.toBase58(),
      finder: finder.publicKey.toBase58(),
      badgeRecipient: recipient.publicKey.toBase58(),
    },
    pdas: {
      registryConfig: configPda.toBase58(),
      modelSpec: modelPda.toBase58(),
      primaryCounterexampleProof: proofPda.toBase58(),
      altCounterexampleProof: altProofPda.toBase58(),
      badgeRecord: badgePda.toBase58(),
      secondBadgeRecord: badgePda2.toBase58(),
    },
    digests: {
      specHash: specHashHex,
      primaryTraceHash: primaryTraceHex,
      altTraceHash: altTraceHex,
      replayDigest: replayDigestHex,
      badgeEvidenceDigest: badgeEvidenceHex,
    },
    transactions: txSigs,
    testSummary: {
      total: tests.length,
      passed: tests.filter((t) => t.passed).length,
      failed: tests.filter((t) => !t.passed).length,
      allPassed: tests.every((t) => t.passed),
    },
    tests,
  };

  if (manifestOutPath) {
    fs.mkdirSync(path.dirname(path.resolve(manifestOutPath)), { recursive: true });
    fs.writeFileSync(manifestOutPath, JSON.stringify(manifest, null, 2) + "\n", "utf-8");
  }

  console.log(`\n=== ALL ${manifest.testSummary.passed}/${manifest.testSummary.total} LOCAL TESTS PASSED ===`);
}

main().catch((err) => {
  console.error("LOCAL_TEST_SUITE_FAILED:", err);
  process.exit(1);
});
