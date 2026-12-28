#!/usr/bin/env node
/**
 * Airlock Nine — Wallet-Free Read-Only Solana Devnet Verifier (`airlock_merkle_drop`)
 *
 * EXPERIMENTAL, UNAUDITED, DEVNET-ORIENTED reference verifier (synthetic test mints only).
 * Verifying a finite-state Blood model does NOT prove deployed Solana bytecode safety.
 *
 * Loads ZERO private keys, makes ZERO write transactions, and never transmits any
 * user address over the network. Uses ONLY the zero-dependency pure-ESM
 * `packages/snapshots/src/eligibility-client.js` module to verify:
 *   1. Public Season 1 synthetic snapshot SHA-256 & recomputed Merkle v1 root
 *   2. Finalized Solana Devnet DropEpoch PDA match via read-only JSON-RPC
 *   3. Local in-memory lookups across eligible, absent, invalid, and corrupt->unavailable states
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  ELIGIBILITY_STATES,
  loadEligibilitySession,
} from "../../../packages/snapshots/src/eligibility-client.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");

async function main() {
  const manifestPath = path.join(REPO_ROOT, "packages/snapshots/dist/season-1-synthetic.manifest.json");
  const snapshotPath = path.join(REPO_ROOT, "packages/snapshots/dist/season-1-synthetic.snapshot.json");
  const devnetManifestPath = path.join(REPO_ROOT, "solana/manifests/devnet-drop.json");

  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf-8"));
  const snapshotBytes = fs.readFileSync(snapshotPath);
  const devnet = JSON.parse(fs.readFileSync(devnetManifestPath, "utf-8"));

  const rpcUrl = process.env.SOLANA_DEVNET_RPC || devnet.rpcUrl || "https://api.devnet.solana.com";
  const session = await loadEligibilitySession({
    manifest,
    snapshotBytes,
    rpcUrl,
    dropEpochPda: manifest.dropEpochPda,
    commitment: "finalized",
  });

  assert.equal(session.ready, true, `Read-only session not ready: ${session.reason}`);
  assert.equal(session.merkleRoot, devnet.epoch.merkleRoot);
  assert.equal(session.snapshotSha256, devnet.epoch.snapshotSha256);

  const eligible1 = session.lookupAddress("HUEDFfy8LmaZnSLDusT1NBmEGzf2qnhohk92hcpFYg1V");
  const eligible2 = session.lookupAddress("mBYmkLp7YUYVUzWE14D6sUdP6o6kvhZTN5q3FCLQkzE");
  const absent = session.lookupAddress("he44kmeWdKsZnePgLAVf7vg88zV6g1i7moetW5Zfmcp");
  const invalid = session.lookupAddress("invalid-address");
  const pending = session.lookupAddress("");
  const expiredSim = session.lookupAddress("HUEDFfy8LmaZnSLDusT1NBmEGzf2qnhohk92hcpFYg1V", {
    currentSlot: session.expirySlot,
  });

  assert.equal(eligible1.state, ELIGIBILITY_STATES.ELIGIBLE);
  assert.equal(eligible2.state, ELIGIBILITY_STATES.ELIGIBLE);
  assert.equal(absent.state, ELIGIBILITY_STATES.ABSENT);
  assert.equal(invalid.state, ELIGIBILITY_STATES.INVALID);
  assert.equal(pending.state, ELIGIBILITY_STATES.PENDING);
  assert.equal(expiredSim.state, ELIGIBILITY_STATES.EXPIRED);

  // Corrupt snapshot check -> MUST return UNAVAILABLE, NEVER ABSENT
  const corrupt = await loadEligibilitySession({
    manifest,
    snapshotBytes: Buffer.from(snapshotBytes.toString("utf-8").replace("2500000", "2500001")),
  });
  assert.equal(
    corrupt.lookupAddress("he44kmeWdKsZnePgLAVf7vg88zV6g1i7moetW5Zfmcp").state,
    ELIGIBILITY_STATES.UNAVAILABLE
  );

  console.log(
    JSON.stringify(
      {
        verified: true,
        walletFree: true,
        cluster: "devnet",
        commitment: "finalized",
        dropEpochPda: manifest.dropEpochPda,
        merkleRoot: session.merkleRoot,
        snapshotSha256: session.snapshotSha256,
        onChainClaimedTotal: session.onChainEpoch.account.claimedTotal,
        onChainClaimCount: session.onChainEpoch.account.claimCount,
        onChainCurrentSlot: session.onChainEpoch.currentSlot,
        expirySlot: session.expirySlot,
        checkedStates: {
          eligible: eligible1.state,
          absent: absent.state,
          invalid: invalid.state,
          pending: pending.state,
          expired: expiredSim.state,
          unavailableOnCorrupt: ELIGIBILITY_STATES.UNAVAILABLE,
        },
      },
      null,
      2
    )
  );
}

main().catch((err) => {
  console.error("VERIFY_DEVNET_READONLY_ERROR:", err);
  process.exit(1);
});
