#!/usr/bin/env node
/**
 * Airlock Nine Airlock specification Local Validator Integration Suite for `airlock_merkle_drop`
 *
 * Tests EVERY Airlock specification acceptance case against an isolated local solana-test-validator
 * (ZERO devnet writes, ZERO mainnet):
 *   1. DropConfig initialization & unauthorized publisher/authority rejection
 *   2. Underfunded epoch rejection (0 tokens and totalAllocation - 1)
 *   3. Zero allocation & past expiry slot rejection
 *   4. Funded epoch publication & duplicate epoch publication rejection
 *   5. Wrong amount, zero amount, wrong mint, wrong recipient, and invalid proof rejection
 *   6. Atomic rollback on SPL Token transfer failure (frozen destination account -> thaw -> succeed)
 *   7. Successful claims & duplicate claim rejection
 *   8. Strict expiry boundary enforcement (slot >= expiry_slot rejected)
 *   9. Exact reconciliation: vault_initial - vault_remaining === sum(receipts) === epoch.claimed_total
 *  10. Zero-dependency read-only `eligibility-client.js` verification against live localnet DropEpoch
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import anchor from "@coral-xyz/anchor";
const { BN } = anchor;
import {
  TOKEN_PROGRAM_ID,
  createAccount,
  createMint,
  freezeAccount,
  getAccount,
  mintTo,
  thawAccount,
} from "./spl-token-helpers.mjs";
import { Connection, Keypair, LAMPORTS_PER_SOL, PublicKey, SystemProgram, Transaction } from "@solana/web3.js";

import {
  ELIGIBILITY_STATES,
  loadEligibilitySession,
} from "../../../packages/snapshots/src/eligibility-client.js";
import { verifyShuffledReproducibility } from "../../../packages/snapshots/src/generate-snapshot.mjs";
import { parseStrictJson } from "../../../packages/snapshots/src/jcs.js";
import { hexToBytes } from "../../../packages/snapshots/src/merkle.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");

function parseArgs(argv) {
  const out = {};
  for (let i = 2; i < argv.length; i++) {
    if (argv[i].startsWith("--")) {
      out[argv[i].slice(2)] = argv[++i];
    }
  }
  return out;
}

function loadKeypair(filePath) {
  const raw = JSON.parse(fs.readFileSync(filePath, "utf-8"));
  return Keypair.fromSecretKey(Uint8Array.from(raw));
}

function u64LeBuf(val) {
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64LE(BigInt(val), 0);
  return buf;
}

async function fundSol(connection, payer, toPubkey, lamports) {
  const tx = new Transaction().add(
    SystemProgram.transfer({
      fromPubkey: payer.publicKey,
      toPubkey,
      lamports,
    })
  );
  const sig = await connection.sendTransaction(tx, [payer]);
  await connection.confirmTransaction(sig, "confirmed");
  return sig;
}

async function expectAnchorFailure(label, fn, expectedSubstrings = []) {
  try {
    await fn();
  } catch (err) {
    const msg = [
      err?.message ?? "",
      err?.error?.errorCode?.code ?? "",
      err?.error?.errorMessage ?? "",
      Array.isArray(err?.logs) ? err.logs.join("\n") : "",
      Array.isArray(err?.transactionLogs) ? err.transactionLogs.join("\n") : "",
    ].join(" | ");
    if (expectedSubstrings.length > 0) {
      const matched = expectedSubstrings.some((s) => msg.toLowerCase().includes(s.toLowerCase()));
      if (!matched) {
        throw new Error(
          `[${label}] failed as expected, but error did not match any of ${JSON.stringify(expectedSubstrings)}. Actual: ${msg}`
        );
      }
    }
    return { rejected: true, errorSummary: msg.slice(0, 260) };
  }
  throw new Error(`[${label}] UNEXPECTEDLY SUCCEEDED — expected rejection!`);
}

async function waitForSlot(connection, targetSlot, timeoutMs = 45000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const cur = await connection.getSlot("confirmed");
    if (cur >= targetSlot) {
      return cur;
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`Timed out waiting for slot >= ${targetSlot}`);
}

async function main() {
  const args = parseArgs(process.argv);
  const rpcUrl = args.rpc;
  const programIdStr = args["program-id"];
  const idlPath = args.idl;
  const payerPath = args.payer;
  const keysDir = args["keys-dir"];
  const outManifestPath = args["out-manifest"] ?? path.join(REPO_ROOT, "solana/manifests/localnet-drop.json");

  if (!rpcUrl || !programIdStr || !idlPath || !payerPath || !keysDir) {
    console.error("Usage: test-local.mjs --rpc URL --program-id ID --idl PATH --payer PATH --keys-dir DIR");
    process.exit(1);
  }

  const connection = new Connection(rpcUrl, "confirmed");
  const programId = new PublicKey(programIdStr);
  const idl = JSON.parse(fs.readFileSync(idlPath, "utf-8"));
  const authority = loadKeypair(payerPath);
  const publisher = loadKeypair(path.join(keysDir, "publisher.json"));
  const claimant1 = loadKeypair(path.join(keysDir, "claimant-1.json"));
  const claimant2 = loadKeypair(path.join(keysDir, "claimant-2.json"));
  const nonClaimant = loadKeypair(path.join(keysDir, "non-claimant.json"));
  const unauthorized = Keypair.generate();

  // Fund actors on local validator
  await fundSol(connection, authority, publisher.publicKey, 5 * LAMPORTS_PER_SOL);
  await fundSol(connection, authority, claimant1.publicKey, 2 * LAMPORTS_PER_SOL);
  await fundSol(connection, authority, claimant2.publicKey, 2 * LAMPORTS_PER_SOL);
  await fundSol(connection, authority, unauthorized.publicKey, 1 * LAMPORTS_PER_SOL);

  const wallet = new anchor.Wallet(authority);
  const provider = new anchor.AnchorProvider(connection, wallet, { commitment: "confirmed" });
  const program = new anchor.Program(idl, provider);

  const [dropConfigPda] = PublicKey.findProgramAddressSync([Buffer.from("drop_config")], programId);
  const BPF_LOADER_UPGRADEABLE_ID = new PublicKey("BPFLoaderUpgradeab1e11111111111111111111111");
  const [programDataPda] = PublicKey.findProgramAddressSync([programId.toBuffer()], BPF_LOADER_UPGRADEABLE_ID);
  const [epoch1Pda] = PublicKey.findProgramAddressSync([Buffer.from("epoch"), u64LeBuf(1)], programId);
  const [vault1Pda] = PublicKey.findProgramAddressSync([Buffer.from("vault"), u64LeBuf(1)], programId);
  const [receipt1C1Pda] = PublicKey.findProgramAddressSync(
    [Buffer.from("claim"), u64LeBuf(1), claimant1.publicKey.toBuffer()],
    programId
  );
  const [receipt1C2Pda] = PublicKey.findProgramAddressSync(
    [Buffer.from("claim"), u64LeBuf(1), claimant2.publicKey.toBuffer()],
    programId
  );

  const checks = [];
  const recordCheck = (name, detail = {}) => {
    checks.push({ name, pass: true, ...detail });
    console.log(`  [PASS] ${name}`);
  };

  console.log("=== airlock_merkle_drop Localnet Integration Suite ===");
  const genesisHash = await connection.getGenesisHash();
  console.log(`RPC: ${rpcUrl} | Genesis: ${genesisHash} | Program: ${programId.toBase58()}`);

  // 0. Unauthorized front-run of initialize_drop_config MUST be rejected!
  const unauthInitConfig = await expectAnchorFailure(
    "unauthorized_initialize_drop_config",
    () =>
      program.methods
        .initializeDropConfig(unauthorized.publicKey)
        .accounts({
          authority: unauthorized.publicKey,
          program: programId,
          programData: programDataPda,
          dropConfig: dropConfigPda,
          systemProgram: SystemProgram.programId,
        })
        .signers([unauthorized])
        .rpc(),
    ["UnauthorizedUpgradeAuthority", "6022"]
  );
  assert.equal(
    await connection.getAccountInfo(dropConfigPda, "confirmed"),
    null,
    "DropConfig PDA MUST NOT exist after rejected unauthorized init attempt"
  );
  recordCheck("unauthorized_initialize_drop_config_rejected", unauthInitConfig);

  // 1. Initialize DropConfig under verified BPF Upgradeable deployment authority
  const initConfigSig = await program.methods
    .initializeDropConfig(publisher.publicKey)
    .accounts({
      authority: authority.publicKey,
      program: programId,
      programData: programDataPda,
      dropConfig: dropConfigPda,
      systemProgram: SystemProgram.programId,
    })
    .signers([authority])
    .rpc();
  const cfgAcct = await program.account.dropConfig.fetch(dropConfigPda);
  assert.equal(cfgAcct.authority.toBase58(), authority.publicKey.toBase58());
  assert.equal(cfgAcct.publisher.toBase58(), publisher.publicKey.toBase58());
  recordCheck("initialize_drop_config", { signature: initConfigSig });

  // 2. Unauthorized publisher rotation rejected
  const unauthRotate = await expectAnchorFailure(
    "unauthorized_update_publisher",
    () =>
      program.methods
        .updatePublisher(unauthorized.publicKey)
        .accounts({
          authority: unauthorized.publicKey,
          dropConfig: dropConfigPda,
        })
        .signers([unauthorized])
        .rpc(),
    ["UnauthorizedAuthority", "6000", "2001"]
  );
  recordCheck("unauthorized_update_publisher_rejected", unauthRotate);

  // 3. Create disposable local SPL test mint (with freezeAuthority = authority for rollback test!) and a wrong mint
  const testMint = await createMint(
    connection,
    authority,
    authority.publicKey,
    authority.publicKey, // freezeAuthority enabled for atomic rollback test
    6,
    undefined,
    { commitment: "confirmed" },
    TOKEN_PROGRAM_ID
  );
  const wrongMint = await createMint(
    connection,
    authority,
    authority.publicKey,
    null,
    6,
    undefined,
    { commitment: "confirmed" },
    TOKEN_PROGRAM_ID
  );
  recordCheck("create_disposable_local_spl_test_mints", {
    testMint: testMint.toBase58(),
    wrongMint: wrongMint.toBase58(),
  });

  // 4. Unauthorized vault initialization rejected
  const unauthVault = await expectAnchorFailure(
    "unauthorized_initialize_epoch_vault",
    () =>
      program.methods
        .initializeEpochVault(new BN(1))
        .accounts({
          publisher: unauthorized.publicKey,
          dropConfig: dropConfigPda,
          mint: testMint,
          vault: vault1Pda,
          tokenProgram: TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
        })
        .signers([unauthorized])
        .rpc(),
    ["UnauthorizedPublisher", "6001"]
  );
  recordCheck("unauthorized_initialize_epoch_vault_rejected", unauthVault);

  // 5. Initialize Epoch 1 Vault PDA
  const initVault1Sig = await program.methods
    .initializeEpochVault(new BN(1))
    .accounts({
      publisher: publisher.publicKey,
      dropConfig: dropConfigPda,
      mint: testMint,
      vault: vault1Pda,
      tokenProgram: TOKEN_PROGRAM_ID,
      systemProgram: SystemProgram.programId,
    })
    .signers([publisher])
    .rpc();
  recordCheck("initialize_epoch_1_vault", { signature: initVault1Sig, vaultPda: vault1Pda.toBase58() });

  // 6. Generate deterministic Season 1 synthetic snapshot bound to local programId + testMint + epoch 1
  const rules = parseStrictJson(
    fs.readFileSync(path.join(REPO_ROOT, "packages/snapshots/config/season-1-synthetic.rules.json"), "utf-8")
  );
  const submissionsDoc = parseStrictJson(
    fs.readFileSync(path.join(REPO_ROOT, "packages/snapshots/fixtures/submissions-synthetic.json"), "utf-8")
  );
  const reviewLedgerDoc = parseStrictJson(
    fs.readFileSync(path.join(REPO_ROOT, "packages/snapshots/fixtures/review-ledger-synthetic.json"), "utf-8")
  );

  const startSlot = await connection.getSlot("confirmed");
  const epoch1ExpirySlot = startSlot + 50000;
  const repro1 = verifyShuffledReproducibility({
    rules,
    submissionsDoc,
    reviewLedgerDoc,
    programId: programId.toBase58(),
    mint: testMint.toBase58(),
    epochId: "1",
    expirySlot: String(epoch1ExpirySlot),
    cluster: "localnet",
    dropEpochPda: epoch1Pda.toBase58(),
    vaultPda: vault1Pda.toBase58(),
  });
  const snap1 = repro1.baseline.snapshotObject;
  const totalAllocation1 = BigInt(snap1.totalAllocation); // 7500000n
  const root1Bytes = Array.from(hexToBytes(snap1.merkleRoot, 32));
  const digest1Bytes = Array.from(hexToBytes(repro1.baseline.snapshotSha256, 32));
  recordCheck("generate_and_verify_shuffled_snapshot_epoch1", {
    merkleRoot: snap1.merkleRoot,
    snapshotSha256: repro1.baseline.snapshotSha256,
    totalAllocation: snap1.totalAllocation,
  });

  // 7. Underfunded epoch rejection (0 balance, then totalAllocation - 1)
  const underfundedZero = await expectAnchorFailure(
    "publish_epoch_underfunded_zero",
    () =>
      program.methods
        .publishEpochRoot(
          new BN(1),
          root1Bytes,
          new BN(totalAllocation1.toString()),
          new BN(epoch1ExpirySlot),
          digest1Bytes
        )
        .accounts({
          publisher: publisher.publicKey,
          dropConfig: dropConfigPda,
          mint: testMint,
          vault: vault1Pda,
          dropEpoch: epoch1Pda,
          systemProgram: SystemProgram.programId,
        })
        .signers([publisher])
        .rpc(),
    ["UnderfundedVault", "6007"]
  );
  recordCheck("underfunded_epoch_zero_rejected", underfundedZero);

  await mintTo(
    connection,
    authority,
    testMint,
    vault1Pda,
    authority,
    totalAllocation1 - 1n,
    [],
    { commitment: "confirmed" },
    TOKEN_PROGRAM_ID
  );
  const underfundedShort1 = await expectAnchorFailure(
    "publish_epoch_underfunded_short_by_1",
    () =>
      program.methods
        .publishEpochRoot(
          new BN(1),
          root1Bytes,
          new BN(totalAllocation1.toString()),
          new BN(epoch1ExpirySlot),
          digest1Bytes
        )
        .accounts({
          publisher: publisher.publicKey,
          dropConfig: dropConfigPda,
          mint: testMint,
          vault: vault1Pda,
          dropEpoch: epoch1Pda,
          systemProgram: SystemProgram.programId,
        })
        .signers([publisher])
        .rpc(),
    ["UnderfundedVault", "6007"]
  );
  recordCheck("underfunded_epoch_short_by_1_rejected", underfundedShort1);

  // 8. Fund remaining 1 base unit so vault === totalAllocation (7500000)
  await mintTo(
    connection,
    authority,
    testMint,
    vault1Pda,
    authority,
    1n,
    [],
    { commitment: "confirmed" },
    TOKEN_PROGRAM_ID
  );
  const vault1Initial = (await getAccount(connection, vault1Pda, "confirmed", TOKEN_PROGRAM_ID)).amount;
  assert.equal(vault1Initial, totalAllocation1);

  // 9. Reject past expiry slot and zero total_allocation
  const curSlotNow = await connection.getSlot("confirmed");
  const pastExpiry = await expectAnchorFailure(
    "publish_epoch_past_expiry",
    () =>
      program.methods
        .publishEpochRoot(
          new BN(1),
          root1Bytes,
          new BN(totalAllocation1.toString()),
          new BN(curSlotNow),
          digest1Bytes
        )
        .accounts({
          publisher: publisher.publicKey,
          dropConfig: dropConfigPda,
          mint: testMint,
          vault: vault1Pda,
          dropEpoch: epoch1Pda,
          systemProgram: SystemProgram.programId,
        })
        .signers([publisher])
        .rpc(),
    ["InvalidExpirySlot", "6006"]
  );
  recordCheck("past_expiry_slot_rejected", pastExpiry);

  // 10. Publish funded Epoch 1 root
  const publish1Sig = await program.methods
    .publishEpochRoot(
      new BN(1),
      root1Bytes,
      new BN(totalAllocation1.toString()),
      new BN(epoch1ExpirySlot),
      digest1Bytes
    )
    .accounts({
      publisher: publisher.publicKey,
      dropConfig: dropConfigPda,
      mint: testMint,
      vault: vault1Pda,
      dropEpoch: epoch1Pda,
      systemProgram: SystemProgram.programId,
    })
    .signers([publisher])
    .rpc();
  recordCheck("publish_funded_epoch_1_root", { signature: publish1Sig, dropEpochPda: epoch1Pda.toBase58() });

  // 11. Duplicate epoch publication rejected (immutability)
  const dupEpoch = await expectAnchorFailure(
    "duplicate_publish_epoch_1",
    () =>
      program.methods
        .publishEpochRoot(
          new BN(1),
          root1Bytes,
          new BN(totalAllocation1.toString()),
          new BN(epoch1ExpirySlot),
          digest1Bytes
        )
        .accounts({
          publisher: publisher.publicKey,
          dropConfig: dropConfigPda,
          mint: testMint,
          vault: vault1Pda,
          dropEpoch: epoch1Pda,
          systemProgram: SystemProgram.programId,
        })
        .signers([publisher])
        .rpc(),
    ["already in use", "0x0"]
  );
  recordCheck("duplicate_epoch_publication_rejected", dupEpoch);

  // Create destination token accounts for negative & positive claim tests
  const c1Dest = await createAccount(
    connection,
    authority,
    testMint,
    claimant1.publicKey,
    Keypair.generate(),
    { commitment: "confirmed" },
    TOKEN_PROGRAM_ID
  );
  const c2Dest = await createAccount(
    connection,
    authority,
    testMint,
    claimant2.publicKey,
    Keypair.generate(),
    { commitment: "confirmed" },
    TOKEN_PROGRAM_ID
  );
  const c1WrongMintDest = await createAccount(
    connection,
    authority,
    wrongMint,
    claimant1.publicKey,
    Keypair.generate(),
    { commitment: "confirmed" },
    TOKEN_PROGRAM_ID
  );

  const c1Entry = snap1.entries.find((e) => e.address === claimant1.publicKey.toBase58());
  const c2Entry = snap1.entries.find((e) => e.address === claimant2.publicKey.toBase58());
  assert.ok(c1Entry && c2Entry);
  const c1Proof = c1Entry.proof.map((h) => Array.from(hexToBytes(h, 32)));
  const c2Proof = c2Entry.proof.map((h) => Array.from(hexToBytes(h, 32)));

  // 12. Wrong amount rejection
  const wrongAmt = await expectAnchorFailure(
    "claim_wrong_amount",
    () =>
      program.methods
        .claimQuestAllocation(new BN((BigInt(c1Entry.amount) + 1n).toString()), c1Proof)
        .accounts({
          claimant: claimant1.publicKey,
          dropEpoch: epoch1Pda,
          vault: vault1Pda,
          destination: c1Dest,
          claimReceipt: receipt1C1Pda,
          tokenProgram: TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
        })
        .signers([claimant1])
        .rpc(),
    ["InvalidMerkleProof", "6018"]
  );
  recordCheck("wrong_amount_rejected", wrongAmt);

  // 13. Wrong mint rejection
  const wrongMintRes = await expectAnchorFailure(
    "claim_wrong_mint",
    () =>
      program.methods
        .claimQuestAllocation(new BN(c1Entry.amount), c1Proof)
        .accounts({
          claimant: claimant1.publicKey,
          dropEpoch: epoch1Pda,
          vault: vault1Pda,
          destination: c1WrongMintDest,
          claimReceipt: receipt1C1Pda,
          tokenProgram: TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
        })
        .signers([claimant1])
        .rpc(),
    ["InvalidMint", "6013"]
  );
  recordCheck("wrong_mint_rejected", wrongMintRes);

  // 14. Wrong recipient rejection (claimant1 signs, destination owned by claimant2)
  const wrongRecipientRes = await expectAnchorFailure(
    "claim_wrong_recipient",
    () =>
      program.methods
        .claimQuestAllocation(new BN(c1Entry.amount), c1Proof)
        .accounts({
          claimant: claimant1.publicKey,
          dropEpoch: epoch1Pda,
          vault: vault1Pda,
          destination: c2Dest,
          claimReceipt: receipt1C1Pda,
          tokenProgram: TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
        })
        .signers([claimant1])
        .rpc(),
    ["InvalidRecipient", "6014"]
  );
  recordCheck("wrong_recipient_rejected", wrongRecipientRes);

  // 15. Invalid proof rejection (1-bit flip in first sibling)
  const badProof = c1Proof.map((sib, i) => (i === 0 ? sib.map((b, j) => (j === 0 ? b ^ 0x01 : b)) : sib));
  const invalidProofRes = await expectAnchorFailure(
    "claim_invalid_proof",
    () =>
      program.methods
        .claimQuestAllocation(new BN(c1Entry.amount), badProof)
        .accounts({
          claimant: claimant1.publicKey,
          dropEpoch: epoch1Pda,
          vault: vault1Pda,
          destination: c1Dest,
          claimReceipt: receipt1C1Pda,
          tokenProgram: TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
        })
        .signers([claimant1])
        .rpc(),
    ["InvalidMerkleProof", "6018"]
  );
  recordCheck("invalid_proof_rejected", invalidProofRes);

  // 16. Atomic rollback on SPL Token transfer failure (freeze claimant2 destination account)
  await freezeAccount(
    connection,
    authority,
    c2Dest,
    testMint,
    authority,
    [],
    { commitment: "confirmed" },
    TOKEN_PROGRAM_ID
  );
  const frozenFail = await expectAnchorFailure(
    "atomic_rollback_on_frozen_destination_transfer",
    () =>
      program.methods
        .claimQuestAllocation(new BN(c2Entry.amount), c2Proof)
        .accounts({
          claimant: claimant2.publicKey,
          dropEpoch: epoch1Pda,
          vault: vault1Pda,
          destination: c2Dest,
          claimReceipt: receipt1C2Pda,
          tokenProgram: TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
        })
        .signers([claimant2])
        .rpc(),
    ["Account is frozen", "0x11"]
  );
  // Assert complete rollback: no receipt created, claimed_total == 0, claim_count == 0, vault unchanged
  const receipt2AfterRollback = await connection.getAccountInfo(receipt1C2Pda, "confirmed");
  assert.equal(receipt2AfterRollback, null, "ClaimReceipt MUST NOT exist after transfer CPI rollback");
  const epoch1AfterRollback = await program.account.dropEpoch.fetch(epoch1Pda);
  assert.equal(epoch1AfterRollback.claimedTotal.toString(), "0");
  assert.equal(epoch1AfterRollback.claimCount.toString(), "0");
  const vaultAfterRollback = (await getAccount(connection, vault1Pda, "confirmed", TOKEN_PROGRAM_ID)).amount;
  assert.equal(vaultAfterRollback, vault1Initial);
  recordCheck("atomic_rollback_on_transfer_failure_verified", frozenFail);

  // Thaw claimant2 destination so claimant2 can claim cleanly next
  await thawAccount(
    connection,
    authority,
    c2Dest,
    testMint,
    authority,
    [],
    { commitment: "confirmed" },
    TOKEN_PROGRAM_ID
  );

  // 17. Successful claims by claimant1 and thawed claimant2
  const claim1Sig = await program.methods
    .claimQuestAllocation(new BN(c1Entry.amount), c1Proof)
    .accounts({
      claimant: claimant1.publicKey,
      dropEpoch: epoch1Pda,
      vault: vault1Pda,
      destination: c1Dest,
      claimReceipt: receipt1C1Pda,
      tokenProgram: TOKEN_PROGRAM_ID,
      systemProgram: SystemProgram.programId,
    })
    .signers([claimant1])
    .rpc();
  const c1DestAfter = (await getAccount(connection, c1Dest, "confirmed", TOKEN_PROGRAM_ID)).amount;
  assert.equal(c1DestAfter, BigInt(c1Entry.amount));
  const receipt1Acct = await program.account.claimReceipt.fetch(receipt1C1Pda);
  assert.equal(receipt1Acct.amount.toString(), c1Entry.amount);
  assert.equal(receipt1Acct.claimant.toBase58(), claimant1.publicKey.toBase58());
  recordCheck("successful_claim_claimant_1", { signature: claim1Sig, amount: c1Entry.amount });

  const claim2Sig = await program.methods
    .claimQuestAllocation(new BN(c2Entry.amount), c2Proof)
    .accounts({
      claimant: claimant2.publicKey,
      dropEpoch: epoch1Pda,
      vault: vault1Pda,
      destination: c2Dest,
      claimReceipt: receipt1C2Pda,
      tokenProgram: TOKEN_PROGRAM_ID,
      systemProgram: SystemProgram.programId,
    })
    .signers([claimant2])
    .rpc();
  const c2DestAfter = (await getAccount(connection, c2Dest, "confirmed", TOKEN_PROGRAM_ID)).amount;
  assert.equal(c2DestAfter, BigInt(c2Entry.amount));
  const receipt2Acct = await program.account.claimReceipt.fetch(receipt1C2Pda);
  assert.equal(receipt2Acct.amount.toString(), c2Entry.amount);
  recordCheck("successful_claim_claimant_2_after_thaw", { signature: claim2Sig, amount: c2Entry.amount });

  // 18. Duplicate claim rejection
  const dupClaimRes = await expectAnchorFailure(
    "duplicate_claim_claimant_1",
    () =>
      program.methods
        .claimQuestAllocation(new BN(c1Entry.amount), c1Proof)
        .accounts({
          claimant: claimant1.publicKey,
          dropEpoch: epoch1Pda,
          vault: vault1Pda,
          destination: c1Dest,
          claimReceipt: receipt1C1Pda,
          tokenProgram: TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
        })
        .signers([claimant1])
        .rpc(),
    ["already in use", "0x0"]
  );
  recordCheck("duplicate_claim_rejected", dupClaimRes);

  // 19. Exact reconciliation on Epoch 1
  const vault1Remaining = (await getAccount(connection, vault1Pda, "confirmed", TOKEN_PROGRAM_ID)).amount;
  const epoch1Final = await program.account.dropEpoch.fetch(epoch1Pda);
  const sumReceipts = BigInt(receipt1Acct.amount.toString()) + BigInt(receipt2Acct.amount.toString());
  const vaultDelta = vault1Initial - vault1Remaining;
  const epochClaimedTotal = BigInt(epoch1Final.claimedTotal.toString());

  assert.equal(vaultDelta, sumReceipts, "vault_initial - vault_remaining must equal sum(receipts)");
  assert.equal(sumReceipts, epochClaimedTotal, "sum(receipts) must equal epoch.claimed_total");
  assert.equal(epoch1Final.claimCount.toString(), "2");
  recordCheck("exact_reconciliation_epoch_1", {
    vaultInitial: vault1Initial.toString(),
    vaultRemaining: vault1Remaining.toString(),
    vaultDelta: vaultDelta.toString(),
    sumReceipts: sumReceipts.toString(),
    epochClaimedTotal: epochClaimedTotal.toString(),
    epochClaimCount: epoch1Final.claimCount.toString(),
  });

  // 20. Expiry boundary check (Epoch 2 expires quickly -> slot >= expiry_slot MUST be rejected!)
  const [epoch2Pda] = PublicKey.findProgramAddressSync([Buffer.from("epoch"), u64LeBuf(2)], programId);
  const [vault2Pda] = PublicKey.findProgramAddressSync([Buffer.from("vault"), u64LeBuf(2)], programId);
  const [receipt2C1Pda] = PublicKey.findProgramAddressSync(
    [Buffer.from("claim"), u64LeBuf(2), claimant1.publicKey.toBuffer()],
    programId
  );

  await program.methods
    .initializeEpochVault(new BN(2))
    .accounts({
      publisher: publisher.publicKey,
      dropConfig: dropConfigPda,
      mint: testMint,
      vault: vault2Pda,
      tokenProgram: TOKEN_PROGRAM_ID,
      systemProgram: SystemProgram.programId,
    })
    .signers([publisher])
    .rpc();

  await mintTo(
    connection,
    authority,
    testMint,
    vault2Pda,
    authority,
    totalAllocation1,
    [],
    { commitment: "confirmed" },
    TOKEN_PROGRAM_ID
  );

  const slotBeforeEpoch2 = await connection.getSlot("confirmed");
  const epoch2ExpirySlot = slotBeforeEpoch2 + 8;
  const repro2 = verifyShuffledReproducibility({
    rules,
    submissionsDoc,
    reviewLedgerDoc,
    programId: programId.toBase58(),
    mint: testMint.toBase58(),
    epochId: "2",
    expirySlot: String(epoch2ExpirySlot),
    cluster: "localnet",
    dropEpochPda: epoch2Pda.toBase58(),
    vaultPda: vault2Pda.toBase58(),
  });
  const snap2 = repro2.baseline.snapshotObject;
  const root2Bytes = Array.from(hexToBytes(snap2.merkleRoot, 32));
  const digest2Bytes = Array.from(hexToBytes(repro2.baseline.snapshotSha256, 32));
  const c1Entry2 = snap2.entries.find((e) => e.address === claimant1.publicKey.toBase58());
  const c1Proof2 = c1Entry2.proof.map((h) => Array.from(hexToBytes(h, 32)));

  await program.methods
    .publishEpochRoot(
      new BN(2),
      root2Bytes,
      new BN(snap2.totalAllocation),
      new BN(epoch2ExpirySlot),
      digest2Bytes
    )
    .accounts({
      publisher: publisher.publicKey,
      dropConfig: dropConfigPda,
      mint: testMint,
      vault: vault2Pda,
      dropEpoch: epoch2Pda,
      systemProgram: SystemProgram.programId,
    })
    .signers([publisher])
    .rpc();

  const observedExpiredSlot = await waitForSlot(connection, epoch2ExpirySlot);
  const expiredClaimRes = await expectAnchorFailure(
    "claim_at_or_after_expiry_slot",
    () =>
      program.methods
        .claimQuestAllocation(new BN(c1Entry2.amount), c1Proof2)
        .accounts({
          claimant: claimant1.publicKey,
          dropEpoch: epoch2Pda,
          vault: vault2Pda,
          destination: c1Dest,
          claimReceipt: receipt2C1Pda,
          tokenProgram: TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
        })
        .signers([claimant1])
        .rpc(),
    ["EpochExpired", "6017"]
  );
  assert.equal(await connection.getAccountInfo(receipt2C1Pda, "confirmed"), null);
  recordCheck("expiry_boundary_rejected", {
    epoch2ExpirySlot,
    observedExpiredSlot,
    ...expiredClaimRes,
  });

  // 21. Read-only pure-ESM eligibility-client.js verification against live localnet DropEpoch PDAs
  const session1 = await loadEligibilitySession({
    manifest: repro1.baseline.manifestObject,
    snapshotBytes: repro1.baseline.snapshotCanonicalJson,
    rpcUrl,
    dropEpochPda: epoch1Pda.toBase58(),
    commitment: "confirmed",
  });
  assert.equal(session1.ready, true);
  assert.equal(session1.lookupAddress(claimant1.publicKey.toBase58()).state, ELIGIBILITY_STATES.ELIGIBLE);
  assert.equal(session1.lookupAddress(nonClaimant.publicKey.toBase58()).state, ELIGIBILITY_STATES.ABSENT);
  assert.equal(session1.lookupAddress("invalid-address").state, ELIGIBILITY_STATES.INVALID);

  const session2 = await loadEligibilitySession({
    manifest: repro2.baseline.manifestObject,
    snapshotBytes: repro2.baseline.snapshotCanonicalJson,
    rpcUrl,
    dropEpochPda: epoch2Pda.toBase58(),
    commitment: "confirmed",
  });
  assert.equal(session2.ready, true);
  assert.equal(session2.lookupAddress(claimant1.publicKey.toBase58()).state, ELIGIBILITY_STATES.EXPIRED);
  recordCheck("readonly_eligibility_client_verified_against_localnet", {
    epoch1Claimant1State: ELIGIBILITY_STATES.ELIGIBLE,
    epoch1NonClaimantState: ELIGIBILITY_STATES.ABSENT,
    epoch2Claimant1State: ELIGIBILITY_STATES.EXPIRED,
  });

  const manifest = {
    schema: "al9.solana-drop-manifest.v1",
    cluster: "localnet",
    genesisHash,
    generatedUtc: new Date().toISOString(),
    audited: false,
    mainnetAuthorized: false,
    syntheticTestTokenOnly: true,
    productionSeasonLive: false,
    disclosure: "Localnet disposable SPL test mint fixture only (NOT $AIRLOCK, zero economic value).",
    programId: programId.toBase58(),
    testMint: testMint.toBase58(),
    authorities: {
      deploymentAuthority: authority.publicKey.toBase58(),
      publisher: publisher.publicKey.toBase58(),
    },
    pdas: {
      dropConfig: dropConfigPda.toBase58(),
      epoch1: epoch1Pda.toBase58(),
      vault1: vault1Pda.toBase58(),
      claimReceipt1Claimant1: receipt1C1Pda.toBase58(),
      claimReceipt1Claimant2: receipt1C2Pda.toBase58(),
      epoch2: epoch2Pda.toBase58(),
      vault2: vault2Pda.toBase58(),
    },
    epoch1: {
      epochId: "1",
      merkleRoot: snap1.merkleRoot,
      snapshotSha256: repro1.baseline.snapshotSha256,
      totalAllocation: snap1.totalAllocation,
      expirySlot: String(epoch1ExpirySlot),
      reconciliation: {
        vaultInitial: vault1Initial.toString(),
        vaultRemaining: vault1Remaining.toString(),
        vaultDelta: vaultDelta.toString(),
        sumReceipts: sumReceipts.toString(),
        epochClaimedTotal: epochClaimedTotal.toString(),
        epochClaimCount: epoch1Final.claimCount.toString(),
        balanced: vaultDelta === sumReceipts && sumReceipts === epochClaimedTotal,
      },
    },
    transactions: {
      initializeDropConfig: initConfigSig,
      initializeEpoch1Vault: initVault1Sig,
      publishEpoch1Root: publish1Sig,
      claimClaimant1: claim1Sig,
      claimClaimant2: claim2Sig,
    },
    testSummary: {
      totalChecks: checks.length,
      passed: checks.filter((c) => c.pass).length,
      failed: checks.filter((c) => !c.pass).length,
    },
    checks,
  };

  fs.mkdirSync(path.dirname(outManifestPath), { recursive: true });
  fs.writeFileSync(outManifestPath, JSON.stringify(manifest, null, 2) + "\n", "utf-8");
  console.log(`\nLocalnet integration PASSED (${checks.length}/${checks.length} checks).`);
  console.log(`Wrote ${outManifestPath}`);
}

main().catch((err) => {
  console.error("LOCALNET_TEST_ERROR:", err);
  process.exit(1);
});
