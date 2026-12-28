# `@airlock-nine/snapshots` — Deterministic Snapshot Pipeline, Merkle v1 & Read-Only Eligibility Client

> **Synthetic Test Fixture Disclosure:** All Season 1 fixtures, snapshots, and Devnet SPL test mints in this package are **synthetic engineering test assets ONLY** (`syntheticTestTokenOnly: true`, `productionSeasonLive: false`, `NOT $AIRLOCK`). Zero economic value, zero mainnet authorization, and zero production season activation.

Zero-dependency pure-ESM implementation for both **Node.js** and **Browsers** (Chromium, Firefox, WebKit, Web Workers — directly consumable without bundler polyfills). Licensed under **Apache-2.0**.

---

## 1. Merkle Format v1 (`al9.merkle.v1`)

Implemented identically in:
- `src/merkle.js` (Node generator & browser ESM)
- `src/eligibility-client.js` (browser & Node read-only lookup)
- `solana/programs/airlock_merkle_drop/programs/airlock_merkle_drop/src/lib.rs` (Anchor on-chain verifier + Rust unit tests)

Specification:
- **Leaf (113-byte preimage):**
  `SHA-256(0x00 || programId[32] || epochId_u64_le[8] || mint[32] || claimant[32] || amount_u64_le[8])`
- **Parent (65-byte preimage):**
  `SHA-256(0x01 || min(left, right) || max(left, right))` (lexicographically smaller 32-byte digest first)
- **Odd final node:** Promoted unchanged to the next level.
- **Canonical ordering:** Claimants sorted strictly by **raw 32-byte public key** (not ASCII Base58 string order).
- **Golden fixtures:** `fixtures/golden-merkle-v1.json` publishes 1-leaf, 2-leaf, and 3-leaf vectors verified byte-for-byte across Node, browser ESM, and Rust `cargo test`.

---

## 2. Zero-Dependency Browser & Node Eligibility Lookup

Import directly from `packages/snapshots/src/eligibility-client.js` (or `@airlock-nine/snapshots`):

```js
import {
  ELIGIBILITY_STATES,
  loadEligibilitySession,
} from "@airlock-nine/snapshots";

// 1. Download the SAME complete public snapshot for every visitor (never send user addresses!)
//    Optionally pass `rpcUrl` + `dropEpochPda` to cross-verify against finalized Devnet DropEpoch.
const session = await loadEligibilitySession({
  manifest,                       // parsed season-1-synthetic.manifest.json
  snapshotUrl: "./manifests/season-1-synthetic.snapshot.json",
  rpcUrl: "https://api.devnet.solana.com", // optional; omit for offline/cached-only verification
  dropEpochPda: manifest.dropEpochPda,
  commitment: "finalized",
  onStateChange: (state, detail) => {
    // Receives "verifying" while hashing snapshot / checking finalized DropEpoch,
    // or "pending" / "unavailable" on manifest status or verification failure.
  },
});

// 2. Pure synchronous, 100% local in-memory lookup:
//    - ZERO network calls (address NEVER leaves the browser!)
//    - ZERO URL / history mutations
//    - ZERO localStorage / sessionStorage / IndexedDB / cookie writes
//    - ZERO wallet adapter prompts
const result = session.lookupAddress(userEnteredAddress);
```

### All 7 Distinct Eligibility UI States (`ELIGIBILITY_STATES`)

| State | Meaning | Notes for UI Consumers |
|---|---|---|
| `pending` | Season rules/snapshot unpublished (`manifest.status === "pending"`) OR address input is empty | Show waiting / prompt state; never claim eligibility |
| `invalid` | Non-empty input is not a valid canonical 32-byte Base58 Solana public key | Show inline validation error |
| `verifying` | Downloading/hashing public snapshot, recomputing Merkle v1 root, or fetching finalized public `DropEpoch` PDA | Emitted via `onStateChange` during `loadEligibilitySession` |
| `eligible` | Verified snapshot + verified Merkle v1 proof + `currentSlot < expirySlot` | Display synthetic test amount (base units + decimals), proof, and explicit `NOT $AIRLOCK` label |
| `absent` | Verified snapshot + valid 32-byte address not present in snapshot | Shown **only** when snapshot is cryptographically verified |
| `expired` | Verified snapshot + verified Merkle v1 proof, but `currentSlot >= expirySlot` | Display expired notice with `expirySlot` and `currentSlot` |
| `unavailable` | Missing, unreadable, malformed, duplicate-key, SHA-256-mismatched, root-mismatched, or RPC-mismatched snapshot | **Corrupt/missing data ALWAYS returns `unavailable` — NEVER `absent`!** |

---

## 3. Published Season 1 Synthetic Fixtures & Outputs

| File | Description |
|---|---|
| `config/season-1-synthetic.rules.json` | Versioned Season 1 synthetic rules (`productionSeasonLive: false`, `holderThreshold: null`) |
| `fixtures/submissions-synthetic.json` | Synthetic evidence submissions (5 eligible + 1 rejected-only test pubkey) |
| `fixtures/review-ledger-synthetic.json` | Review dispositions, reasons, badge codes, and synthetic test allocations |
| `fixtures/golden-merkle-v1.json` | 1-leaf, 2-leaf, and 3-leaf Merkle v1 golden test vectors |
| `dist/season-1-synthetic.snapshot.json` | Canonical RFC 8785 Season 1 synthetic snapshot bound to Devnet Program ID, Test Mint & Epoch `1` |
| `dist/season-1-synthetic.manifest.json` | Public manifest referencing finalized Devnet `DropEpoch` PDA, `Vault` PDA, and tx signature |
| `dist/season-1-synthetic.decision-log.json` | Order-independent public decision log |

---

## 4. CLI Commands

```bash
# Run all unit tests (SHA-256, Base58, 1/2/3-leaf golden parity, shuffle repro, negative checks, 7 UI states)
npm --prefix packages/snapshots test

# Regenerate golden Merkle v1 fixtures
npm --prefix packages/snapshots run generate:golden

# Regenerate Season 1 synthetic snapshot into a temp directory and prove shuffled-input reproducibility
node packages/snapshots/src/generate-snapshot.mjs --out-dir /tmp/al9-snap-check --verify-shuffle
```
