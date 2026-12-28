# `airlock_merkle_drop` — Experimental Solana Merkle v1 Test-Mint Distribution Program

> **PROMINENT SECURITY & SCOPE DISCLOSURE**
> - **Status:** **EXPERIMENTAL**, **UNAUDITED**, and **DEVNET-ORIENTED** (`audited: false`, `mainnetAuthorized: false`).
> - **Production Warning:** This program is **UNSUITABLE FOR PRODUCTION FUNDS WITHOUT FORMAL EXTERNAL AUDIT**. Never infer a security audit from Rust or Anchor.
> - **Formal-Model Trust Boundary:** Verifying a finite-state Blood model does **NOT** prove the safety, correctness, or absence of vulnerabilities in deployed Solana bytecode.
> - **Synthetic Test Token Only:** `true` (disposable Devnet/localnet SPL test mints explicitly labeled `NOT $AIRLOCK`, zero economic value).
> - **License:** Apache-2.0.

Anchor `0.32.1` reference implementation of the Merkle v1 distribution program using standard SPL Token (`anchor-spl` `token`).

---

## 1. Accounts & PDA Seeds

| Account | PDA Seeds | Space | Purpose |
|---|---|---|---|
| `DropConfig` | `[b"drop_config"]` | `73` bytes (`8 + 65`) | Deployment authority + authorized `publisher` pubkey |
| `Vault` (SPL Token) | `[b"vault", epoch_id.to_le_bytes()]` | SPL Token (`165` bytes) | Program-controlled SPL token vault (`token::authority = vault` self-PDA) |
| `DropEpoch` | `[b"epoch", epoch_id.to_le_bytes()]` | `218` bytes (`8 + 210`) | Immutable epoch root, mint, vault, snapshot SHA-256, total allocation, claimed totals, expiry slot |
| `ClaimReceipt` | `[b"claim", epoch_id.to_le_bytes(), claimant]` | `65` bytes (`8 + 57`) | One-time receipt PDA preventing duplicate claims per claimant per epoch |

---

## 2. Instructions

1. `initialize_drop_config(publisher: Pubkey)` — Initializes singleton `DropConfig` PDA under verified BPF Upgradeable Loader deployment authority (`program.programdata_address()? == Some(program_data.key())` and `program_data.upgrade_authority_address == Some(authority.key())`), preventing post-deploy init front-running.
2. `update_publisher(new_publisher: Pubkey)` — Rotates authorized `publisher` under `DropConfig.authority`.
3. `initialize_epoch_vault(epoch_id: u64)` — Authorized `publisher` creates program-controlled vault PDA for `mint`.
4. `publish_epoch_root(epoch_id: u64, merkle_root: [u8; 32], total_allocation: u64, expiry_slot: u64, snapshot_digest: [u8; 32])` — Authorized `publisher` publishes immutable `DropEpoch` PDA. Rejects `total_allocation == 0`, zero digests, `expiry_slot <= current_slot`, vault delegate/close-authority/frozen states, **underfunded publication (`vault.amount < total_allocation`)**, and duplicate publication.
5. `claim_quest_allocation(amount: u64, proof: Vec<[u8; 32]>)` — `claimant` signer proves inclusion under Merkle v1 (`SHA-256(0x00 || program_id || epoch_id_le || mint || claimant || amount_le)` + sorted-pair `0x01` parents), enforces `Clock::get()?.slot < drop_epoch.expiry_slot`, verifies `destination.owner == claimant` and `destination.mint == drop_epoch.mint`, updates `claimed_total` & `claim_count`, creates `ClaimReceipt` PDA, and transfers `amount` atomically from `vault` PDA (any SPL Token transfer CPI failure rolls back the entire transaction atomically).

---

## 3. Build, Local Integration Tests & Read-Only Devnet Verification

```bash
# 1. Run Rust unit tests (1-, 2-, 3-leaf golden Merkle v1 parity + DropEpoch 218-byte layout check)
(cd solana/programs/airlock_merkle_drop && cargo test)

# 2. Run full local validator integration suite (ZERO devnet writes!)
#    Tests all 23 acceptance cases including unauthorized init front-run rejection,
#    frozen-account atomic rollback, expiry boundary & exact reconciliation
solana/clients/drop/test-local.sh

# 3. Wallet-free read-only verification against live finalized Solana Devnet DropEpoch
node solana/clients/drop/verify-devnet-readonly.mjs
```

---

## 4. Reference Solana Devnet Deployment Record

See [`solana/manifests/devnet-drop.json`](../../manifests/devnet-drop.json) for full finalized evidence:
- **Cluster:** Solana Devnet (`EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG`)
- **Program ID:** `3xVSytzx13unaGKMWfHd9D821WZW4njSJ1n5yo9n6uxW`
- **ProgramData Address:** `8xz3fG9pyLLE2M9NEVS8XzKdNsup9kzSGSAzCyPJ4MSe`
- **Upgraded ELF Binary SHA-256:** `3aa86ebf2cdf572253fe291731921948eb5c459295efd5ce5952fec97c206d8d` (finalized upgrade tx `2SppFTr8oynG9pq3V1XFHsxJUWksnR7nGy1vV2JeuJ8BqgkmKWRkKPsnNKaiHKZ9qoqqn5adF61LLj4We3uTw2di`)
- **Disposable SPL Test Mint (`NOT $AIRLOCK`):** `HX2GWvzQryx89kw1hNxjbqxReTtbgEBgxKKx82EEqEGR`
- **DropConfig PDA:** `Ec5BwVz3nMu9k2YU3XtdyGNc7enLi3Sm8yxe3DRPSSeh`
- **DropEpoch PDA (Epoch 1):** `7FdYp57CP4amfPDdsBmmyFaZvrhSSrw5GgFSFrjA2gs1`
- **Vault PDA (Epoch 1):** `GKi4eTkkfz7T9upmEHru8Y83hMxqVYc7mstLvR8Sqcu9`
- **ClaimReceipt PDA (Claimant 1):** `4qtQfaMgBZVy7vaD9Z3jBmzc6uRu5sDht9zRryZAaxQQ`
- **Merkle Root (v1):** `c3aecb136f9c5998ac693f7a13c8850f527a26148c52093f6da02af7ef857285`
- **Snapshot SHA-256:** `0a7d17089f5e118b4b2aa29102126c167892e6dcdb789f8aa94b4bb75c322cc5`
- **Reconciliation (Finalized):** `vaultInitial (7500000) - vaultRemaining (5000000) === receipt (2500000) === epoch.claimedTotal (2500000)`, `claimCount = 1`.
