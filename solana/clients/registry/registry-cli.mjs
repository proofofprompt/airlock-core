#!/usr/bin/env node
/**
 * Airlock Nine — Solana Registry Operator CLI (`airlock_registry`)
 *
 * Subcommands:
 *   init-config      Initialize singleton RegistryConfig PDA (BPF upgrade authority only)
 *   update-config    Update badge_issuer & verifier_authority (configured authority only)
 *   register-model   Register immutable ModelSpec PDA
 *   submit-proof     Submit CounterexampleProof PDA (status = 0 SUBMITTED)
 *   attest-replay    Attest deterministic abstract-model replay (status = 0 -> 1 REPLAY_ATTESTED)
 *   issue-badge      Issue unique BadgeRecord PDA (configured badge_issuer only)
 *
 * Safety invariants:
 *   - Unconditionally refuses mainnet URLs and mainnet genesis hash.
 *   - Verifies optional --expected-genesis BEFORE signing or submitting any transaction.
 *   - NEVER prints, logs, or writes private key material.
 */

import fs from "node:fs";
import path from "node:path";
import anchor from "@coral-xyz/anchor";
const { BN } = anchor;
import { Connection, Keypair, PublicKey, SystemProgram } from "@solana/web3.js";
import {
  assertSafeRpcUrl,
  assertSafeGenesisHash,
  computeArtifactDigests,
} from "./readonly-browser.js";

const BPF_LOADER_UPGRADEABLE_ID = new PublicKey("BPFLoaderUpgradeab1e11111111111111111111111");

const DEFAULT_IDL_PATH = path.resolve(
  path.dirname(new URL(import.meta.url).pathname),
  "../../programs/airlock_registry/idl/airlock_registry.json"
);

function parseCli(argv) {
  const cmd = argv[2];
  const args = {};
  for (let i = 3; i < argv.length; i++) {
    const token = argv[i];
    if (token === "--wait-finalized") {
      args["wait-finalized"] = true;
    } else if (token.startsWith("--")) {
      args[token.slice(2)] = argv[++i];
    }
  }
  return { cmd, args };
}

function loadKeypair(kpPath) {
  if (!kpPath) throw new Error("Missing required keypair path");
  const raw = JSON.parse(fs.readFileSync(kpPath, "utf-8"));
  return Keypair.fromSecretKey(Uint8Array.from(raw));
}

function hexToBytes32(hex) {
  if (typeof hex !== "string" || !/^[0-9a-f]{64}$/i.test(hex)) {
    throw new Error(`Invalid 32-byte hex digest: ${hex}`);
  }
  return Array.from(Buffer.from(hex, "hex"));
}

function u64LeBuffer(val) {
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64LE(BigInt(val), 0);
  return buf;
}

function u16LeBuffer(val) {
  const buf = Buffer.alloc(2);
  buf.writeUInt16LE(Number(val), 0);
  return buf;
}

async function waitForFinalized(connection, signature, timeoutMs = 90000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const statuses = await connection.getSignatureStatuses([signature], {
      searchTransactionHistory: true,
    });
    const st = statuses?.value?.[0];
    if (st?.err) {
      throw new Error(`Transaction failed: ${JSON.stringify(st.err)}`);
    }
    if (st?.confirmationStatus === "finalized") {
      return st.slot;
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
  throw new Error(`Timed out waiting for finalized confirmation of ${signature}`);
}

async function createProgramContext({ rpcUrl, programIdStr, idlPath, signerPath, expectedGenesis }) {
  assertSafeRpcUrl(rpcUrl);
  const signer = loadKeypair(signerPath);
  const connection = new Connection(rpcUrl, "confirmed");
  const genesisHash = await connection.getGenesisHash();
  assertSafeGenesisHash(genesisHash, expectedGenesis || null);

  const wallet = new anchor.Wallet(signer);
  const provider = new anchor.AnchorProvider(connection, wallet, {
    commitment: "confirmed",
    preflightCommitment: "confirmed",
  });

  const resolvedIdl = idlPath || DEFAULT_IDL_PATH;
  const idl = JSON.parse(fs.readFileSync(resolvedIdl, "utf-8"));
  idl.address = programIdStr;
  const programId = new PublicKey(programIdStr);
  const program = new anchor.Program(idl, provider);

  return { connection, signer, programId, program, genesisHash };
}

function deriveConfig(programId) {
  return PublicKey.findProgramAddressSync([Buffer.from("config")], programId);
}

function deriveModel(programId, author, specHashHex) {
  return PublicKey.findProgramAddressSync(
    [Buffer.from("model"), author.toBuffer(), Buffer.from(specHashHex, "hex")],
    programId
  );
}

function deriveProof(programId, modelPda, finder, traceHashHex) {
  return PublicKey.findProgramAddressSync(
    [
      Buffer.from("proof"),
      modelPda.toBuffer(),
      finder.toBuffer(),
      Buffer.from(traceHashHex, "hex"),
    ],
    programId
  );
}

function deriveBadge(programId, seasonId, recipient, badgeCode) {
  return PublicKey.findProgramAddressSync(
    [
      Buffer.from("badge"),
      u64LeBuffer(seasonId),
      recipient.toBuffer(),
      u16LeBuffer(badgeCode),
    ],
    programId
  );
}

async function main() {
  const { cmd, args } = parseCli(process.argv);
  if (!cmd || cmd === "--help" || cmd === "-h") {
    console.error(
      "Usage: registry-cli.mjs <init-config|update-config|register-model|submit-proof|attest-replay|issue-badge> --rpc URL --program-id ID [options]"
    );
    process.exit(1);
  }

  const rpcUrl = args["rpc"];
  const programIdStr = args["program-id"];
  const idlPath = args["idl"] || DEFAULT_IDL_PATH;
  const expectedGenesis = args["expected-genesis"] || null;
  const waitFinalized = Boolean(args["wait-finalized"]);

  if (!rpcUrl || !programIdStr) {
    throw new Error("--rpc and --program-id are required");
  }

  let output;

  if (cmd === "init-config") {
    const ctx = await createProgramContext({
      rpcUrl,
      programIdStr,
      idlPath,
      signerPath: args["authority"],
      expectedGenesis,
    });
    const badgeIssuer = new PublicKey(args["badge-issuer"]);
    const verifierAuthority = new PublicKey(args["verifier-authority"]);
    const [configPda, configBump] = deriveConfig(ctx.programId);
    const [programDataPda] = PublicKey.findProgramAddressSync(
      [ctx.programId.toBuffer()],
      BPF_LOADER_UPGRADEABLE_ID
    );

    const signature = await ctx.program.methods
      .initConfig(badgeIssuer, verifierAuthority)
      .accounts({
        authority: ctx.signer.publicKey,
        program: ctx.programId,
        programData: programDataPda,
        config: configPda,
        systemProgram: SystemProgram.programId,
      })
      .rpc({ commitment: "confirmed" });

    const finalizedSlot = waitFinalized ? await waitForFinalized(ctx.connection, signature) : null;
    output = {
      command: cmd,
      genesisHash: ctx.genesisHash,
      programId: ctx.programId.toBase58(),
      configPda: configPda.toBase58(),
      configBump,
      authority: ctx.signer.publicKey.toBase58(),
      badgeIssuer: badgeIssuer.toBase58(),
      verifierAuthority: verifierAuthority.toBase58(),
      signature,
      finalizedSlot,
    };
  } else if (cmd === "update-config") {
    const ctx = await createProgramContext({
      rpcUrl,
      programIdStr,
      idlPath,
      signerPath: args["authority"],
      expectedGenesis,
    });
    const badgeIssuer = new PublicKey(args["badge-issuer"]);
    const verifierAuthority = new PublicKey(args["verifier-authority"]);
    const [configPda] = deriveConfig(ctx.programId);

    const signature = await ctx.program.methods
      .updateConfig(badgeIssuer, verifierAuthority)
      .accounts({
        authority: ctx.signer.publicKey,
        config: configPda,
      })
      .rpc({ commitment: "confirmed" });

    const finalizedSlot = waitFinalized ? await waitForFinalized(ctx.connection, signature) : null;
    output = {
      command: cmd,
      genesisHash: ctx.genesisHash,
      programId: ctx.programId.toBase58(),
      configPda: configPda.toBase58(),
      authority: ctx.signer.publicKey.toBase58(),
      badgeIssuer: badgeIssuer.toBase58(),
      verifierAuthority: verifierAuthority.toBase58(),
      signature,
      finalizedSlot,
    };
  } else if (cmd === "register-model") {
    const ctx = await createProgramContext({
      rpcUrl,
      programIdStr,
      idlPath,
      signerPath: args["author"],
      expectedGenesis,
    });
    let specHash = args["spec-hash"];
    let invariantCount = args["invariant-count"] ? Number(args["invariant-count"]) : null;
    if (args["artifact"]) {
      const computed = await computeArtifactDigests(fs.readFileSync(args["artifact"], "utf-8"));
      if (!computed.internalDigestConsistent) {
        throw new Error(`Artifact internal digests inconsistent: ${JSON.stringify(computed.internalMismatches)}`);
      }
      specHash = specHash || computed.descriptorDigest;
      invariantCount = invariantCount ?? computed.invariantCount;
    }
    const metadataUri = args["metadata-uri"];
    if (!specHash || !metadataUri || !invariantCount) {
      throw new Error("--spec-hash (or --artifact), --metadata-uri, and --invariant-count are required");
    }
    const [modelPda, modelBump] = deriveModel(ctx.programId, ctx.signer.publicKey, specHash);

    const signature = await ctx.program.methods
      .registerModelSpec(hexToBytes32(specHash), metadataUri, invariantCount)
      .accounts({
        author: ctx.signer.publicKey,
        modelSpec: modelPda,
        systemProgram: SystemProgram.programId,
      })
      .rpc({ commitment: "confirmed" });

    const finalizedSlot = waitFinalized ? await waitForFinalized(ctx.connection, signature) : null;
    output = {
      command: cmd,
      genesisHash: ctx.genesisHash,
      programId: ctx.programId.toBase58(),
      modelPda: modelPda.toBase58(),
      modelBump,
      author: ctx.signer.publicKey.toBase58(),
      specHash,
      metadataUri,
      invariantCount,
      signature,
      finalizedSlot,
    };
  } else if (cmd === "submit-proof") {
    const ctx = await createProgramContext({
      rpcUrl,
      programIdStr,
      idlPath,
      signerPath: args["finder"],
      expectedGenesis,
    });
    const modelPda = new PublicKey(args["model-pda"]);
    let traceHash = args["trace-hash"];
    let steps = args["steps"] ? Number(args["steps"]) : null;
    if (args["artifact"]) {
      const computed = await computeArtifactDigests(fs.readFileSync(args["artifact"], "utf-8"));
      if (!computed.internalDigestConsistent || !computed.witnessDigest) {
        throw new Error("Artifact must be internally consistent and include a witness");
      }
      traceHash = traceHash || computed.witnessDigest;
      steps = steps ?? computed.steps;
    }
    if (!traceHash || !steps) {
      throw new Error("--trace-hash (or --artifact) and --steps are required");
    }
    const [proofPda, proofBump] = deriveProof(ctx.programId, modelPda, ctx.signer.publicKey, traceHash);

    const signature = await ctx.program.methods
      .submitCounterexample(hexToBytes32(traceHash), steps)
      .accounts({
        finder: ctx.signer.publicKey,
        modelSpec: modelPda,
        counterexampleProof: proofPda,
        systemProgram: SystemProgram.programId,
      })
      .rpc({ commitment: "confirmed" });

    const finalizedSlot = waitFinalized ? await waitForFinalized(ctx.connection, signature) : null;
    output = {
      command: cmd,
      genesisHash: ctx.genesisHash,
      programId: ctx.programId.toBase58(),
      modelPda: modelPda.toBase58(),
      proofPda: proofPda.toBase58(),
      proofBump,
      finder: ctx.signer.publicKey.toBase58(),
      traceHash,
      steps,
      status: 0,
      statusLabel: "SUBMITTED",
      signature,
      finalizedSlot,
    };
  } else if (cmd === "attest-replay") {
    const ctx = await createProgramContext({
      rpcUrl,
      programIdStr,
      idlPath,
      signerPath: args["verifier"],
      expectedGenesis,
    });
    const proofPda = new PublicKey(args["proof-pda"]);
    const replayDigest = args["replay-digest"];
    if (!replayDigest) {
      throw new Error("--replay-digest is required");
    }
    const [configPda] = deriveConfig(ctx.programId);

    const signature = await ctx.program.methods
      .attestCounterexampleReplay(hexToBytes32(replayDigest))
      .accounts({
        verifierAuthority: ctx.signer.publicKey,
        config: configPda,
        counterexampleProof: proofPda,
      })
      .rpc({ commitment: "confirmed" });

    const finalizedSlot = waitFinalized ? await waitForFinalized(ctx.connection, signature) : null;
    output = {
      command: cmd,
      genesisHash: ctx.genesisHash,
      programId: ctx.programId.toBase58(),
      configPda: configPda.toBase58(),
      proofPda: proofPda.toBase58(),
      attestedBy: ctx.signer.publicKey.toBase58(),
      replayDigest,
      status: 1,
      statusLabel: "REPLAY_ATTESTED",
      scopeDisclaimer:
        "Even REPLAY_ATTESTED certifies deterministic replay of the abstract finite model ONLY — NOT deployed Solana vault code.",
      signature,
      finalizedSlot,
    };
  } else if (cmd === "issue-badge") {
    const ctx = await createProgramContext({
      rpcUrl,
      programIdStr,
      idlPath,
      signerPath: args["issuer"],
      expectedGenesis,
    });
    const seasonId = new BN(args["season-id"]);
    const recipient = new PublicKey(args["recipient"]);
    const badgeCode = Number(args["badge-code"]);
    const evidenceDigest = args["evidence-digest"];
    if (!args["season-id"] || !args["recipient"] || !badgeCode || !evidenceDigest) {
      throw new Error("--season-id, --recipient, --badge-code, and --evidence-digest are required");
    }
    const [configPda] = deriveConfig(ctx.programId);
    const [badgePda, badgeBump] = deriveBadge(ctx.programId, args["season-id"], recipient, badgeCode);

    const signature = await ctx.program.methods
      .issueQuestBadge(seasonId, recipient, badgeCode, hexToBytes32(evidenceDigest))
      .accounts({
        badgeIssuer: ctx.signer.publicKey,
        config: configPda,
        badgeRecord: badgePda,
        systemProgram: SystemProgram.programId,
      })
      .rpc({ commitment: "confirmed" });

    const finalizedSlot = waitFinalized ? await waitForFinalized(ctx.connection, signature) : null;
    output = {
      command: cmd,
      genesisHash: ctx.genesisHash,
      programId: ctx.programId.toBase58(),
      configPda: configPda.toBase58(),
      badgePda: badgePda.toBase58(),
      badgeBump,
      seasonId: String(args["season-id"]),
      recipient: recipient.toBase58(),
      badgeCode,
      evidenceDigest,
      issuer: ctx.signer.publicKey.toBase58(),
      signature,
      finalizedSlot,
    };
  } else {
    throw new Error(`Unknown subcommand: ${cmd}`);
  }

  console.log(JSON.stringify(output, null, 2));
}

main().catch((err) => {
  console.error("REGISTRY_CLI_ERROR:", err?.message || err);
  process.exit(1);
});
