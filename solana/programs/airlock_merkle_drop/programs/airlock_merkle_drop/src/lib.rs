//! # Airlock Merkle Drop (`airlock_merkle_drop`)
//!
//! **DISCLOSURE — EXPERIMENTAL, UNAUDITED, DEVNET-ORIENTED REFERENCE PROGRAM:**
//! - This Solana program is **EXPERIMENTAL** and **UNAUDITED** (`audited = false`, `mainnetAuthorized = false`).
//! - It is **DEVNET-ORIENTED** (disposable synthetic SPL test mints only) and **UNSUITABLE FOR
//!   PRODUCTION FUNDS WITHOUT FORMAL EXTERNAL AUDIT**.
//! - Verifying a finite-state Blood model does **NOT** prove the safety, correctness, or absence
//!   of vulnerabilities in deployed Solana bytecode.
//! - Licensed under the Apache License, Version 2.0.

use anchor_lang::prelude::*;
use anchor_spl::token::{self, Mint, Token, TokenAccount, Transfer};
use solana_sha256_hasher::hashv;

use crate::program::AirlockMerkleDrop;

declare_id!("3xVSytzx13unaGKMWfHd9D821WZW4njSJ1n5yo9n6uxW");

/// Fixed ASCII PDA seed tags per Airlock specification
pub const DROP_CONFIG_SEED: &[u8] = b"drop_config";
pub const EPOCH_SEED: &[u8] = b"epoch";
pub const VAULT_SEED: &[u8] = b"vault";
pub const CLAIM_SEED: &[u8] = b"claim";

/// Airlock specification Merkle v1 domain separation tags.
pub const MERKLE_LEAF_PREFIX: [u8; 1] = [0x00];
pub const MERKLE_NODE_PREFIX: [u8; 1] = [0x01];

/// Maximum supported Merkle proof depth (supports up to 2^32 claimants).
pub const MAX_PROOF_DEPTH: usize = 32;

/// Compute exact Airlock specification Merkle v1 leaf hash:
///   SHA-256(0x00 || program_id[32] || epoch_id_u64_le[8] || mint[32] || claimant[32] || amount_u64_le[8])
pub fn compute_merkle_v1_leaf(
    program_id: &Pubkey,
    epoch_id: u64,
    mint: &Pubkey,
    claimant: &Pubkey,
    amount: u64,
) -> [u8; 32] {
    let epoch_le = epoch_id.to_le_bytes();
    let amount_le = amount.to_le_bytes();
    hashv(&[
        &MERKLE_LEAF_PREFIX[..],
        program_id.as_ref(),
        &epoch_le[..],
        mint.as_ref(),
        claimant.as_ref(),
        &amount_le[..],
    ])
    .to_bytes()
}

/// Compute exact Airlock specification Merkle v1 parent hash:
///   SHA-256(0x01 || min(left, right) || max(left, right))
pub fn compute_merkle_v1_parent(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let (first, second) = if left <= right {
        (left, right)
    } else {
        (right, left)
    };
    hashv(&[&MERKLE_NODE_PREFIX[..], &first[..], &second[..]]).to_bytes()
}

/// Verify a Airlock specification Merkle v1 proof against `expected_root`.
pub fn verify_merkle_v1_proof(
    leaf: [u8; 32],
    proof: &[[u8; 32]],
    expected_root: &[u8; 32],
) -> bool {
    let mut acc = leaf;
    for sibling in proof.iter() {
        acc = compute_merkle_v1_parent(&acc, sibling);
    }
    acc == *expected_root
}

#[program]
pub mod airlock_merkle_drop {
    use super::*;

    /// Initializes the singleton `DropConfig` PDA under the deployment authority,
    /// binding the authorized `publisher` pubkey.
    pub fn initialize_drop_config(
        ctx: Context<InitializeDropConfig>,
        publisher: Pubkey,
    ) -> Result<()> {
        require!(
            publisher != Pubkey::default(),
            DropError::InvalidPublisher
        );

        let config = &mut ctx.accounts.drop_config;
        config.authority = ctx.accounts.authority.key();
        config.publisher = publisher;
        config.bump = ctx.bumps.drop_config;

        emit!(DropConfigInitialized {
            drop_config: config.key(),
            authority: config.authority,
            publisher: config.publisher,
        });

        Ok(())
    }

    /// Rotates the authorized `publisher` key under `DropConfig.authority`.
    pub fn update_publisher(
        ctx: Context<UpdatePublisher>,
        new_publisher: Pubkey,
    ) -> Result<()> {
        require!(
            new_publisher != Pubkey::default(),
            DropError::InvalidPublisher
        );

        let config = &mut ctx.accounts.drop_config;
        let old_publisher = config.publisher;
        config.publisher = new_publisher;

        emit!(PublisherUpdated {
            drop_config: config.key(),
            authority: config.authority,
            old_publisher,
            new_publisher,
        });

        Ok(())
    }

    /// Initializes the program-controlled SPL Token vault PDA (`[b"vault", epoch_id_le]`)
    /// so it can be funded prior to calling `publish_epoch_root`.
    pub fn initialize_epoch_vault(
        ctx: Context<InitializeEpochVault>,
        epoch_id: u64,
    ) -> Result<()> {
        emit!(EpochVaultInitialized {
            epoch_id,
            publisher: ctx.accounts.publisher.key(),
            mint: ctx.accounts.mint.key(),
            vault: ctx.accounts.vault.key(),
            vault_bump: ctx.bumps.vault,
        });
        Ok(())
    }

    /// Publishes an immutable `DropEpoch` PDA (`[b"epoch", epoch_id_le]`) bound to the
    /// authorized `publisher`, SPL test mint, funded program-controlled vault PDA, Merkle v1 root,
    /// total allocation, strict expiry slot, and canonical snapshot SHA-256 digest.
    ///
    /// Rejects underfunded publication (`vault.amount < total_allocation`), zero allocation,
    /// non-future expiry slots, and duplicate publication for the same `epoch_id`.
    pub fn publish_epoch_root(
        ctx: Context<PublishEpochRoot>,
        epoch_id: u64,
        merkle_root: [u8; 32],
        total_allocation: u64,
        expiry_slot: u64,
        snapshot_digest: [u8; 32],
    ) -> Result<()> {
        require!(total_allocation > 0, DropError::ZeroTotalAllocation);
        require!(merkle_root != [0u8; 32], DropError::ZeroMerkleRoot);
        require!(snapshot_digest != [0u8; 32], DropError::ZeroSnapshotDigest);

        let current_slot = Clock::get()?.slot;
        require!(expiry_slot > current_slot, DropError::InvalidExpirySlot);

        require!(
            ctx.accounts.vault.amount >= total_allocation,
            DropError::UnderfundedVault
        );

        let epoch = &mut ctx.accounts.drop_epoch;
        epoch.epoch_id = epoch_id;
        epoch.publisher = ctx.accounts.publisher.key();
        epoch.mint = ctx.accounts.mint.key();
        epoch.vault = ctx.accounts.vault.key();
        epoch.merkle_root = merkle_root;
        epoch.snapshot_digest = snapshot_digest;
        epoch.total_allocation = total_allocation;
        epoch.claimed_total = 0;
        epoch.claim_count = 0;
        epoch.expiry_slot = expiry_slot;
        epoch.published_slot = current_slot;
        epoch.bump = ctx.bumps.drop_epoch;
        epoch.vault_bump = ctx.bumps.vault;

        emit!(EpochRootPublished {
            drop_epoch: epoch.key(),
            epoch_id,
            publisher: epoch.publisher,
            mint: epoch.mint,
            vault: epoch.vault,
            merkle_root,
            snapshot_digest,
            total_allocation,
            expiry_slot,
            published_slot: current_slot,
        });

        Ok(())
    }

    /// Atomically verifies a claimant's Merkle v1 proof, checks `Clock::get()?.slot < expiry_slot`,
    /// creates the one-time `ClaimReceipt` PDA (`[b"claim", epoch_id_le, claimant]`), updates
    /// `claimed_total` & `claim_count`, and transfers `amount` from the program-controlled vault PDA
    /// to the claimant-owned destination token account. Any transfer failure rolls back atomically.
    pub fn claim_quest_allocation(
        ctx: Context<ClaimQuestAllocation>,
        amount: u64,
        proof: Vec<[u8; 32]>,
    ) -> Result<()> {
        require!(amount > 0, DropError::ZeroClaimAmount);
        require!(proof.len() <= MAX_PROOF_DEPTH, DropError::ProofTooLong);

        let current_slot = Clock::get()?.slot;
        let epoch = &mut ctx.accounts.drop_epoch;
        require!(current_slot < epoch.expiry_slot, DropError::EpochExpired);

        let leaf = compute_merkle_v1_leaf(
            &crate::ID,
            epoch.epoch_id,
            &epoch.mint,
            &ctx.accounts.claimant.key(),
            amount,
        );
        require!(
            verify_merkle_v1_proof(leaf, &proof, &epoch.merkle_root),
            DropError::InvalidMerkleProof
        );

        let new_claimed_total = epoch
            .claimed_total
            .checked_add(amount)
            .ok_or(DropError::ArithmeticOverflow)?;
        require!(
            new_claimed_total <= epoch.total_allocation,
            DropError::AllocationExceeded
        );
        let new_claim_count = epoch
            .claim_count
            .checked_add(1)
            .ok_or(DropError::ArithmeticOverflow)?;

        epoch.claimed_total = new_claimed_total;
        epoch.claim_count = new_claim_count;

        let receipt = &mut ctx.accounts.claim_receipt;
        receipt.epoch_id = epoch.epoch_id;
        receipt.claimant = ctx.accounts.claimant.key();
        receipt.amount = amount;
        receipt.claimed_slot = current_slot;
        receipt.bump = ctx.bumps.claim_receipt;

        let epoch_id_le = epoch.epoch_id.to_le_bytes();
        let vault_signer_seeds: &[&[&[u8]]] = &[&[
            VAULT_SEED,
            epoch_id_le.as_ref(),
            &[epoch.vault_bump],
        ]];

        let cpi_accounts = Transfer {
            from: ctx.accounts.vault.to_account_info(),
            to: ctx.accounts.destination.to_account_info(),
            authority: ctx.accounts.vault.to_account_info(),
        };
        let cpi_ctx = CpiContext::new_with_signer(
            ctx.accounts.token_program.to_account_info(),
            cpi_accounts,
            vault_signer_seeds,
        );
        token::transfer(cpi_ctx, amount)?;

        emit!(AllocationClaimed {
            drop_epoch: epoch.key(),
            claim_receipt: receipt.key(),
            epoch_id: epoch.epoch_id,
            claimant: receipt.claimant,
            destination: ctx.accounts.destination.key(),
            amount,
            claimed_slot: current_slot,
            claimed_total: epoch.claimed_total,
            claim_count: epoch.claim_count,
        });

        Ok(())
    }
}

#[derive(Accounts)]
pub struct InitializeDropConfig<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,

    #[account(
        constraint = program.programdata_address()? == Some(program_data.key()) @ DropError::InvalidProgramData
    )]
    pub program: Program<'info, AirlockMerkleDrop>,

    #[account(
        constraint = program_data.upgrade_authority_address == Some(authority.key()) @ DropError::UnauthorizedUpgradeAuthority
    )]
    pub program_data: Account<'info, ProgramData>,

    #[account(
        init,
        payer = authority,
        space = 8 + DropConfig::INIT_SPACE,
        seeds = [DROP_CONFIG_SEED],
        bump
    )]
    pub drop_config: Account<'info, DropConfig>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct UpdatePublisher<'info> {
    pub authority: Signer<'info>,

    #[account(
        mut,
        seeds = [DROP_CONFIG_SEED],
        bump = drop_config.bump,
        has_one = authority @ DropError::UnauthorizedAuthority
    )]
    pub drop_config: Account<'info, DropConfig>,
}

#[derive(Accounts)]
#[instruction(epoch_id: u64)]
pub struct InitializeEpochVault<'info> {
    #[account(mut)]
    pub publisher: Signer<'info>,

    #[account(
        seeds = [DROP_CONFIG_SEED],
        bump = drop_config.bump,
        has_one = publisher @ DropError::UnauthorizedPublisher
    )]
    pub drop_config: Account<'info, DropConfig>,

    pub mint: Account<'info, Mint>,

    #[account(
        init,
        payer = publisher,
        token::mint = mint,
        token::authority = vault,
        seeds = [VAULT_SEED, epoch_id.to_le_bytes().as_ref()],
        bump
    )]
    pub vault: Account<'info, TokenAccount>,

    pub token_program: Program<'info, Token>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(epoch_id: u64)]
pub struct PublishEpochRoot<'info> {
    #[account(mut)]
    pub publisher: Signer<'info>,

    #[account(
        seeds = [DROP_CONFIG_SEED],
        bump = drop_config.bump,
        has_one = publisher @ DropError::UnauthorizedPublisher
    )]
    pub drop_config: Account<'info, DropConfig>,

    pub mint: Account<'info, Mint>,

    #[account(
        seeds = [VAULT_SEED, epoch_id.to_le_bytes().as_ref()],
        bump,
        constraint = vault.mint == mint.key() @ DropError::InvalidMint,
        constraint = vault.owner == vault.key() @ DropError::InvalidVaultAuthority,
        constraint = vault.delegate.is_none() @ DropError::VaultHasDelegate,
        constraint = vault.close_authority.is_none() @ DropError::VaultHasCloseAuthority,
        constraint = !vault.is_frozen() @ DropError::VaultFrozen
    )]
    pub vault: Account<'info, TokenAccount>,

    #[account(
        init,
        payer = publisher,
        space = 8 + DropEpoch::INIT_SPACE,
        seeds = [EPOCH_SEED, epoch_id.to_le_bytes().as_ref()],
        bump
    )]
    pub drop_epoch: Account<'info, DropEpoch>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct ClaimQuestAllocation<'info> {
    #[account(mut)]
    pub claimant: Signer<'info>,

    #[account(
        mut,
        seeds = [EPOCH_SEED, drop_epoch.epoch_id.to_le_bytes().as_ref()],
        bump = drop_epoch.bump
    )]
    pub drop_epoch: Account<'info, DropEpoch>,

    #[account(
        mut,
        seeds = [VAULT_SEED, drop_epoch.epoch_id.to_le_bytes().as_ref()],
        bump = drop_epoch.vault_bump,
        constraint = vault.key() == drop_epoch.vault @ DropError::InvalidVault,
        constraint = vault.mint == drop_epoch.mint @ DropError::InvalidMint,
        constraint = vault.owner == vault.key() @ DropError::InvalidVaultAuthority
    )]
    pub vault: Account<'info, TokenAccount>,

    #[account(
        mut,
        constraint = destination.mint == drop_epoch.mint @ DropError::InvalidMint,
        constraint = destination.owner == claimant.key() @ DropError::InvalidRecipient
    )]
    pub destination: Account<'info, TokenAccount>,

    #[account(
        init,
        payer = claimant,
        space = 8 + ClaimReceipt::INIT_SPACE,
        seeds = [
            CLAIM_SEED,
            drop_epoch.epoch_id.to_le_bytes().as_ref(),
            claimant.key().as_ref()
        ],
        bump
    )]
    pub claim_receipt: Account<'info, ClaimReceipt>,

    pub token_program: Program<'info, Token>,
    pub system_program: Program<'info, System>,
}

#[account]
#[derive(InitSpace)]
pub struct DropConfig {
    pub authority: Pubkey,
    pub publisher: Pubkey,
    pub bump: u8,
}

#[account]
#[derive(InitSpace)]
pub struct DropEpoch {
    pub epoch_id: u64,
    pub publisher: Pubkey,
    pub mint: Pubkey,
    pub vault: Pubkey,
    pub merkle_root: [u8; 32],
    pub snapshot_digest: [u8; 32],
    pub total_allocation: u64,
    pub claimed_total: u64,
    pub claim_count: u64,
    pub expiry_slot: u64,
    pub published_slot: u64,
    pub bump: u8,
    pub vault_bump: u8,
}

#[account]
#[derive(InitSpace)]
pub struct ClaimReceipt {
    pub epoch_id: u64,
    pub claimant: Pubkey,
    pub amount: u64,
    pub claimed_slot: u64,
    pub bump: u8,
}

#[event]
pub struct DropConfigInitialized {
    pub drop_config: Pubkey,
    pub authority: Pubkey,
    pub publisher: Pubkey,
}

#[event]
pub struct PublisherUpdated {
    pub drop_config: Pubkey,
    pub authority: Pubkey,
    pub old_publisher: Pubkey,
    pub new_publisher: Pubkey,
}

#[event]
pub struct EpochVaultInitialized {
    pub epoch_id: u64,
    pub publisher: Pubkey,
    pub mint: Pubkey,
    pub vault: Pubkey,
    pub vault_bump: u8,
}

#[event]
pub struct EpochRootPublished {
    pub drop_epoch: Pubkey,
    pub epoch_id: u64,
    pub publisher: Pubkey,
    pub mint: Pubkey,
    pub vault: Pubkey,
    pub merkle_root: [u8; 32],
    pub snapshot_digest: [u8; 32],
    pub total_allocation: u64,
    pub expiry_slot: u64,
    pub published_slot: u64,
}

#[event]
pub struct AllocationClaimed {
    pub drop_epoch: Pubkey,
    pub claim_receipt: Pubkey,
    pub epoch_id: u64,
    pub claimant: Pubkey,
    pub destination: Pubkey,
    pub amount: u64,
    pub claimed_slot: u64,
    pub claimed_total: u64,
    pub claim_count: u64,
}

#[error_code]
pub enum DropError {
    #[msg("Unauthorized deployment authority")]
    UnauthorizedAuthority,
    #[msg("Unauthorized epoch publisher")]
    UnauthorizedPublisher,
    #[msg("Publisher pubkey must not be default")]
    InvalidPublisher,
    #[msg("Total allocation must be greater than zero")]
    ZeroTotalAllocation,
    #[msg("Merkle root must not be all zeros")]
    ZeroMerkleRoot,
    #[msg("Snapshot digest must not be all zeros")]
    ZeroSnapshotDigest,
    #[msg("Expiry slot must be strictly greater than current slot")]
    InvalidExpirySlot,
    #[msg("Vault token balance is less than total_allocation (underfunded publication rejected)")]
    UnderfundedVault,
    #[msg("Vault account does not match DropEpoch vault")]
    InvalidVault,
    #[msg("Vault token account authority must be the vault PDA itself")]
    InvalidVaultAuthority,
    #[msg("Vault must not have an external delegate")]
    VaultHasDelegate,
    #[msg("Vault must not have an external close authority")]
    VaultHasCloseAuthority,
    #[msg("Vault token account is frozen")]
    VaultFrozen,
    #[msg("Token account mint does not match epoch mint")]
    InvalidMint,
    #[msg("Destination token account owner does not match claimant signer")]
    InvalidRecipient,
    #[msg("Claim amount must be greater than zero")]
    ZeroClaimAmount,
    #[msg("Merkle proof exceeds maximum depth")]
    ProofTooLong,
    #[msg("Epoch has expired (current slot >= expiry_slot)")]
    EpochExpired,
    #[msg("Merkle v1 proof verification failed")]
    InvalidMerkleProof,
    #[msg("Arithmetic overflow updating epoch totals")]
    ArithmeticOverflow,
    #[msg("Claim exceeds epoch total_allocation")]
    AllocationExceeded,
    #[msg("ProgramData account does not match program's BPF Upgradeable Loader ProgramData PDA")]
    InvalidProgramData,
    #[msg("Signer is not the verified BPF Upgradeable Loader upgrade authority for this program")]
    UnauthorizedUpgradeAuthority,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_bytes32(hex: &str) -> [u8; 32] {
        assert_eq!(hex.len(), 64, "expected 64 hex chars");
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("valid hex");
        }
        out
    }

    fn pubkey_from_hex(hex: &str) -> Pubkey {
        Pubkey::new_from_array(hex_to_bytes32(hex))
    }

    #[test]
    fn test_drop_epoch_account_size_matches_js_decoder() {
        // Must match DROP_EPOCH_ACCOUNT_LEN = 218 in packages/snapshots/src/eligibility-client.js
        assert_eq!(8 + DropEpoch::INIT_SPACE, 218);
    }

    #[test]
    fn test_golden_merkle_v1_one_leaf_parity() {
        // Exact fixture values from packages/snapshots/fixtures/golden-merkle-v1.json (one_leaf)
        let program_id = pubkey_from_hex("0a1111111111111111111111111111111111111111111111111111111111114b");
        let mint = pubkey_from_hex("0b22222222222222222222222222222222222222222222222222222222222278");
        let claimant0 = pubkey_from_hex("103131313131313131313131313131313131313131313131313131313131316b");
        let expected_leaf0 = hex_to_bytes32("f4d44bc50b047d9c71a6b1b1dcaa5f870e680e67af39d7983065e5659b5847ae");
        let expected_root = expected_leaf0;

        let leaf0 = compute_merkle_v1_leaf(&program_id, 1, &mint, &claimant0, 1_000_000);
        assert_eq!(leaf0, expected_leaf0);
        assert!(verify_merkle_v1_proof(leaf0, &[], &expected_root));

        // Negative: tampered amount must fail
        let bad_leaf = compute_merkle_v1_leaf(&program_id, 1, &mint, &claimant0, 1_000_001);
        assert!(!verify_merkle_v1_proof(bad_leaf, &[], &expected_root));
    }

    #[test]
    fn test_golden_merkle_v1_two_leaf_parity() {
        // Exact fixture values from packages/snapshots/fixtures/golden-merkle-v1.json (two_leaf)
        let program_id = pubkey_from_hex("0a1111111111111111111111111111111111111111111111111111111111114b");
        let mint = pubkey_from_hex("0b22222222222222222222222222222222222222222222222222222222222278");
        let claimant0 = pubkey_from_hex("103131313131313131313131313131313131313131313131313131313131316b");
        let claimant1 = pubkey_from_hex("2032323232323232323232323232323232323232323232323232323232323268");

        let expected_leaf0 = hex_to_bytes32("f4d44bc50b047d9c71a6b1b1dcaa5f870e680e67af39d7983065e5659b5847ae");
        let expected_leaf1 = hex_to_bytes32("9fb901182bfbb50dfb66bb839bffa8705fd065ca1552a5f1faef2b4888c55a6d");
        let expected_root = hex_to_bytes32("78dd6cc2aa634a07807c3e6f183a8d405a4df41bfa4ba07e803eaf6e793a9ba5");

        let leaf0 = compute_merkle_v1_leaf(&program_id, 1, &mint, &claimant0, 1_000_000);
        let leaf1 = compute_merkle_v1_leaf(&program_id, 1, &mint, &claimant1, 2_500_000);
        assert_eq!(leaf0, expected_leaf0);
        assert_eq!(leaf1, expected_leaf1);

        let root = compute_merkle_v1_parent(&leaf0, &leaf1);
        assert_eq!(root, expected_root);
        // Commutative sorted-pair parent hash check
        assert_eq!(compute_merkle_v1_parent(&leaf1, &leaf0), expected_root);

        assert!(verify_merkle_v1_proof(leaf0, &[expected_leaf1], &expected_root));
        assert!(verify_merkle_v1_proof(leaf1, &[expected_leaf0], &expected_root));

        // Wrong epoch_id must fail
        let wrong_epoch = compute_merkle_v1_leaf(&program_id, 2, &mint, &claimant0, 1_000_000);
        assert!(!verify_merkle_v1_proof(wrong_epoch, &[expected_leaf1], &expected_root));
    }

    #[test]
    fn test_golden_merkle_v1_three_leaf_odd_promotion_parity() {
        // Exact fixture values from packages/snapshots/fixtures/golden-merkle-v1.json (three_leaf)
        let program_id = pubkey_from_hex("0a1111111111111111111111111111111111111111111111111111111111114b");
        let mint = pubkey_from_hex("0b22222222222222222222222222222222222222222222222222222222222278");
        let claimant0 = pubkey_from_hex("103131313131313131313131313131313131313131313131313131313131316b");
        let claimant1 = pubkey_from_hex("2032323232323232323232323232323232323232323232323232323232323268");
        let claimant2 = pubkey_from_hex("3033333333333333333333333333333333333333333333333333333333333369");

        let expected_leaf0 = hex_to_bytes32("f4d44bc50b047d9c71a6b1b1dcaa5f870e680e67af39d7983065e5659b5847ae");
        let expected_leaf1 = hex_to_bytes32("9fb901182bfbb50dfb66bb839bffa8705fd065ca1552a5f1faef2b4888c55a6d");
        let expected_leaf2 = hex_to_bytes32("b3c716a3901f8c6f3cb69e4d65f73d8710dbbceecd5c372b71b4dd1bdbc3bc37");
        let expected_p01 = hex_to_bytes32("78dd6cc2aa634a07807c3e6f183a8d405a4df41bfa4ba07e803eaf6e793a9ba5");
        let expected_root = hex_to_bytes32("dd23c8fbf68902d6e9df4635f64299f5fc6043f438b4cefb26f806518af8ca99");

        let leaf0 = compute_merkle_v1_leaf(&program_id, 1, &mint, &claimant0, 1_000_000);
        let leaf1 = compute_merkle_v1_leaf(&program_id, 1, &mint, &claimant1, 2_500_000);
        let leaf2 = compute_merkle_v1_leaf(&program_id, 1, &mint, &claimant2, 5_000_000);

        assert_eq!(leaf0, expected_leaf0);
        assert_eq!(leaf1, expected_leaf1);
        assert_eq!(leaf2, expected_leaf2);

        let p01 = compute_merkle_v1_parent(&leaf0, &leaf1);
        assert_eq!(p01, expected_p01);

        // Odd final node (leaf2) is promoted unchanged, then paired with p01
        let root = compute_merkle_v1_parent(&p01, &leaf2);
        assert_eq!(root, expected_root);

        // Verify all 3 proofs
        assert!(verify_merkle_v1_proof(
            leaf0,
            &[expected_leaf1, expected_leaf2],
            &expected_root
        ));
        assert!(verify_merkle_v1_proof(
            leaf1,
            &[expected_leaf0, expected_leaf2],
            &expected_root
        ));
        assert!(verify_merkle_v1_proof(leaf2, &[expected_p01], &expected_root));

        // Negative: tampered proof sibling fails
        let mut bad_sibling = expected_p01;
        bad_sibling[0] ^= 0x01;
        assert!(!verify_merkle_v1_proof(leaf2, &[bad_sibling], &expected_root));
    }
}
