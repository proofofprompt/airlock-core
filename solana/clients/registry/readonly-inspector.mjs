#!/usr/bin/env node
/**
 * Airlock Nine — Wallet-Free, Zero-Dependency Read-Only Solana Registry Inspector CLI
 *
 * Imports ONLY Node stdlib (`node:fs`, `node:path`) and `./readonly-browser.js`.
 * Performs ZERO writes, loads ZERO private keys, requires ZERO wallet, and refuses mainnet.
 *
 * Usage:
 *   node readonly-inspector.mjs \
 *     --rpc https://api.devnet.solana.com \
 *     --program-id <PROGRAM_ID> \
 *     [--commitment finalized] \
 *     [--expected-genesis <GENESIS_HASH>] \
 *     [--model-pda <ADDR>] \
 *     [--proof-pda <ADDR>] \
 *     [--alt-proof-pda <ADDR>] \
 *     [--badge-pda <ADDR>] \
 *     [--artifact <PATH>] \
 *     [--tampered-artifact <PATH>] \
 *     [--no-config] \
 *     [--out <JSON_PATH>]
 */

import fs from "node:fs";
import path from "node:path";
import { inspectRegistryRecords } from "./readonly-browser.js";

function parseArgs(argv) {
  const out = {};
  for (let i = 2; i < argv.length; i++) {
    const token = argv[i];
    if (token === "--no-config") {
      out["no-config"] = true;
    } else if (token.startsWith("--")) {
      out[token.slice(2)] = argv[++i];
    }
  }
  return out;
}

async function main() {
  const args = parseArgs(process.argv);
  const rpcUrl = args["rpc"];
  const programId = args["program-id"];
  const commitment = args["commitment"] || "finalized";
  const expectedGenesis = args["expected-genesis"] || null;
  const includeConfig = !args["no-config"];
  const modelPda = args["model-pda"] || null;
  const proofPda = args["proof-pda"] || null;
  const altProofPda = args["alt-proof-pda"] || null;
  const badgePda = args["badge-pda"] || null;
  const artifactPath = args["artifact"] || null;
  const tamperedPath = args["tampered-artifact"] || null;
  const outPath = args["out"] || null;

  if (!rpcUrl || !programId) {
    console.error(
      "Usage: readonly-inspector.mjs --rpc URL --program-id ID [--commitment finalized] [--expected-genesis HASH] [--model-pda ADDR] [--proof-pda ADDR] [--alt-proof-pda ADDR] [--badge-pda ADDR] [--artifact PATH] [--tampered-artifact PATH] [--out PATH]"
    );
    process.exit(1);
  }

  const artifact = artifactPath ? fs.readFileSync(artifactPath, "utf-8") : null;
  const tamperedArtifact = tamperedPath ? fs.readFileSync(tamperedPath, "utf-8") : null;

  const report = await inspectRegistryRecords({
    rpcUrl,
    programId,
    commitment,
    expectedGenesis,
    includeConfig,
    modelPda,
    proofPda,
    altProofPda,
    badgePda,
    artifact,
    tamperedArtifact,
  });

  const formatted = JSON.stringify(report, null, 2);
  if (outPath) {
    fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
    fs.writeFileSync(outPath, formatted + "\n", "utf-8");
  }
  console.log(formatted);

  if (!report.verdict.overallPass) {
    process.exit(2);
  }
}

main().catch((err) => {
  console.error("READONLY_INSPECTOR_ERROR:", err?.message || err);
  process.exit(1);
});
