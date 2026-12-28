# Snapshot Pipeline & Merkle Format v1

> Licensed under [CC-BY-4.0](../LICENSE-DOCS).

`@airlock-nine/snapshots` (`packages/snapshots/`) implements a deterministic synthetic snapshot pipeline, Merkle Format v1 (`al9.merkle.v1`) with byte-for-byte JS/Rust parity, and a zero-dependency local eligibility verification client.

> **Synthetic Test Fixture Disclosure:** All rules, submissions, review ledgers, snapshots, and Devnet SPL test mints in `packages/snapshots/` are **synthetic engineering test fixtures only** (`syntheticTestTokenOnly: true`, `productionSeasonLive: false`). They reference a disposable Devnet SPL test mint (`AL9-SYNTH-TEST-S1`, `HX2GWvzQryx89kw1hNxjbqxReTtbgEBgxKKx82EEqEGR`) with zero monetary value.

---

## 1. Merkle Format v1 (`al9.merkle.v1`)

Implemented identically in `packages/snapshots/src/merkle.js`, `packages/snapshots/src/eligibility-client.js`, and `solana/programs/airlock_merkle_drop/programs/airlock_merkle_drop/src/lib.rs`:

- **Leaf Digest (113-byte preimage, domain tag `0x00`):**
  ```text
  leaf = SHA-256(0x00 || programId[32] || epochId_u64_le[8] || mint[32] || claimant[32] || amount_u64_le[8])
  ```
- **Parent Digest (65-byte preimage, domain tag `0x01`, commutative sorted-pair):**
  ```text
  parent = SHA-256(0x01 || min(left, right) || max(left, right))
  ```
  where `min`/`max` compare raw 32-byte digests lexicographically.
- **Odd Node Promotion:** An unpaired final node at any tree level is promoted unchanged to the next level (no sibling is emitted at that level in inclusion proofs).
- **Canonical Leaf Ordering:** Claimants are sorted strictly by **raw 32-byte public key** (`compareBytesLex`), never by ASCII Base58 string ordering.
- **Golden Parity Vectors (`fixtures/golden-merkle-v1.json`):** 1-leaf, 2-leaf, and 3-leaf test vectors are verified byte-for-byte across Node.js ESM (`npm run test:snapshots`) and Anchor Rust (`cargo test --offline`).

---

## 2. Deterministic Snapshot Pipeline

`packages/snapshots/src/generate-snapshot.mjs` ingests versioned rules (`config/season-1-synthetic.rules.json`), submissions (`fixtures/submissions-synthetic.json`), and review dispositions (`fixtures/review-ledger-synthetic.json`) to emit three canonical RFC 8785 artifacts under `packages/snapshots/dist/`:

1. `season-1-synthetic.snapshot.json` (`SHA-256: 0a7d17089f5e118b4b2aa29102126c167892e6dcdb789f8aa94b4bb75c322cc5`, `claimantCount: 5`, `totalAllocation: "7500000"`, `merkleRoot: c3aecb136f9c5998ac693f7a13c8850f527a26148c52093f6da02af7ef857285`)
2. `season-1-synthetic.manifest.json` (binds `snapshotSha256`, `merkleRoot`, `inputDigests`, and Devnet PDA metadata)
3. `season-1-synthetic.decision-log.json` (`SHA-256: f425df8e249316aefa0a8f4e67938c33f033ab24558690525f9067d5ed7e8dfa`)

### Validation & Determinism Properties
- Rejects duplicate `submissionId`s, ambiguous review dispositions, zero/negative amounts, and `u64` overflows.
- Produces byte-for-byte identical outputs regardless of input record ordering (verified across independent shuffle seeds in `packages/snapshots/test/snapshots.test.mjs`).
- Refuses to overwrite a `status: "published"` manifest unless `--force` is explicitly provided.

---

## 3. Privacy-Preserving 7-State Eligibility Verification

`packages/snapshots/src/eligibility-client.js` guarantees that queried addresses never leave local memory:

1. Loads the **exact same complete public snapshot** for all callers.
2. Verifies `snapshotSha256`, strict JSON integrity (no duplicate keys), raw 32-byte key ordering, every leaf hash, total allocation sum, recomputed Merkle v1 root, every embedded proof, and (optionally) finalized on-chain `DropEpoch` PDA fields via read-only RPC (`218`-byte Anchor Borsh decoder).
3. Executes `session.lookupAddress(address, { currentSlot })` **100% locally and synchronously in memory** (`0` network requests containing the address, `0` storage writes, `0` wallet prompts).

### Seven Distinct Eligibility States (`ELIGIBILITY_STATES`)

| State | Trigger Condition | Safety Invariant |
|---|---|---|
| `pending` | `manifest.status === "pending"` OR empty address input | Never fabricates eligibility |
| `invalid` | Non-empty input fails canonical 32-byte Base58 validation | Format feedback only |
| `verifying` | Hashing snapshot, recomputing Merkle root, or reading public `DropEpoch` PDA | Emitted via `onStateChange` |
| `eligible` | Verified snapshot + verified Merkle v1 proof + `currentSlot < expirySlot` | Explicit `syntheticTestTokenOnly: true` disclosure |
| `absent` | Verified snapshot + valid 32-byte address not in `entries` | Returned **only** after full cryptographic verification |
| `expired` | Verified snapshot + verified Merkle v1 proof + `currentSlot >= expirySlot` | Matches on-chain `Clock::get()?.slot < expiry_slot` |
| `unavailable` | Missing, corrupt, malformed, SHA-256-mismatched, root-mismatched, or RPC-mismatched snapshot | **Corrupt or missing data ALWAYS returns `unavailable` — NEVER `absent`.** |
