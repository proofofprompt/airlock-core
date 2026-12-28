#!/usr/bin/env node
/**
 * Airlock Nine — Wallet-Free, Zero-Dependency Read-Only Solana Devnet Verifier (`airlock_registry`)
 *
 * EXPERIMENTAL, UNAUDITED, DEVNET-ORIENTED reference verifier.
 * UNSUITABLE FOR PRODUCTION FUNDS WITHOUT FORMAL EXTERNAL AUDIT.
 * Even status=1 (REPLAY_ATTESTED) certifies deterministic replay of an abstract finite-state
 * Blood model ONLY — verifying a finite-state Blood model does NOT prove deployed Solana
 * bytecode safety.
 *
 * Loads ZERO private keys, performs ZERO write transactions, requires ZERO wallet,
 * uses ZERO external npm dependencies, and unconditionally refuses Solana Mainnet.
 *
 * Usage:
 *   node solana/clients/registry/verify-devnet-readonly.mjs [--rpc URL] [--manifest PATH] [--artifact PATH] [--tampered-artifact PATH]
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { inspectRegistryRecords } from "./readonly-browser.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");

function parseArgs(argv) {
  const out = {};
  for (let i = 2; i < argv.length; i++) {
    const token = argv[i];
    if (token.startsWith("--")) {
      out[token.slice(2)] = argv[++i];
    }
  }
  return out;
}

async function main() {
  const args = parseArgs(process.argv);
  const manifestPath = args["manifest"]
    ? path.resolve(args["manifest"])
    : path.join(REPO_ROOT, "solana/manifests/devnet-registry.json");

  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf-8"));
  const rpcUrl =
    args["rpc"] ||
    process.env.SOLANA_DEVNET_RPC ||
    manifest.rpcUrl ||
    "https://api.devnet.solana.com";

  const artifact = args["artifact"] ? fs.readFileSync(args["artifact"], "utf-8") : null;
  const tamperedArtifact = args["tampered-artifact"]
    ? fs.readFileSync(args["tampered-artifact"], "utf-8")
    : null;

  const report = await inspectRegistryRecords({
    rpcUrl,
    programId: manifest.program.programId,
    commitment: manifest.commitment || "finalized",
    expectedGenesis: manifest.genesisHash,
    includeConfig: true,
    modelPda: manifest.pdas.modelSpec.address,
    proofPda: manifest.pdas.primaryCounterexampleProof.address,
    altProofPda: manifest.pdas.altCounterexampleProof.address,
    badgePda: manifest.pdas.badgeRecord.address,
    artifact,
    tamperedArtifact,
  });

  console.log(JSON.stringify(report, null, 2));

  if (!report.verdict.overallPass) {
    process.exit(2);
  }
}

main().catch((err) => {
  console.error("VERIFY_DEVNET_READONLY_ERROR:", err?.message || err);
  process.exit(1);
});
