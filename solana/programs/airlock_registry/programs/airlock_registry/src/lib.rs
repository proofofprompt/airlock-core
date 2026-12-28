//! # Airlock Registry (`airlock_registry`)
//!
//! **DISCLOSURE — EXPERIMENTAL, UNAUDITED, DEVNET-ORIENTED REFERENCE PROGRAM:**
//! - This Solana program is **EXPERIMENTAL** and **UNAUDITED** (`audited = false`, `mainnetAuthorized = false`).
//! - It is **DEVNET-ORIENTED** and **UNSUITABLE FOR PRODUCTION FUNDS WITHOUT FORMAL EXTERNAL AUDIT**.
//! - Verifying a finite-state Blood model (including `status = 1 / REPLAY_ATTESTED`) certifies
//!   deterministic replay of an abstract finite-state model ONLY — it does **NOT** prove the safety,
//!   correctness, or absence of vulnerabilities in deployed Solana bytecode.
//! - Licensed under the Apache License, Version 2.0.

use anchor_lang::prelude::*;
use crate::program::AirlockRegistry;

declare_id!("A3gi4iwmFgcayKtDJvDG1irmfVbfc43kFghxy5hWdetT");

/// Maximum UTF-8 byte length for bounded metadata URI on ModelSpec.
pub const MAX_METADATA_URI_LEN: usize = 200;

/// Status of a newly submitted counterexample witness prior to independent replay.
pub const PROOF_STATUS_SUBMITTED: u8 = 0;

/// Status after `verifier_authority` attests deterministic replay of the abstract finite model.
/// IMPORTANT: Even `REPLAY_ATTESTED` certifies deterministic replay of the abstract finite model
/// ONLY — it makes ZERO assertion about deployed Solana vault code.
pub const PROOF_STATUS_REPLAY_ATTESTED: u8 = 1;

/// Fixed ASCII PDA seed tags per Airlock specification Section 6.
pub const CONFIG_SEED: &[u8] = b"config";
pub const MODEL_SEED: &[u8] = b"model";
pub const PROOF_SEED: &[u8] = b"proof";
pub const BADGE_SEED: &[u8] = b"badge";

#[program]
pub mod airlock_registry {
    use super::*;

    /// Initializes the singleton `RegistryConfig` PDA (`[b"config"]`).
    /// Callable ONCE by the program's verified BPF upgradeable deployment authority.
    pub fn init_config(
        ctx: Context<InitConfig>,
        badge_issuer: Pubkey,
        verifier_authority: Pubkey,
    ) -> Result<()> {
        require!(
            badge_issuer != Pubkey::default(),
            RegistryError::InvalidPubkey
        );
        require!(
            verifier_authority != Pubkey::default(),
            RegistryError::InvalidPubkey
        );

        let config = &mut ctx.accounts.config;
        config.authority = ctx.accounts.authority.key();
        config.badge_issuer = badge_issuer;
        config.verifier_authority = verifier_authority;
        config.bump = ctx.bumps.config;

        emit!(ConfigInitialized {
            config: config.key(),
            authority: config.authority,
            badge_issuer: config.badge_issuer,
            verifier_authority: config.verifier_authority,
        });

        Ok(())
    }

    /// Updates `badge_issuer` and `verifier_authority` on the singleton `RegistryConfig` PDA.
    /// Callable ONLY by the configured `authority` signer.
    pub fn update_config(
        ctx: Context<UpdateConfig>,
        badge_issuer: Pubkey,
        verifier_authority: Pubkey,
    ) -> Result<()> {
        require!(
            badge_issuer != Pubkey::default(),
            RegistryError::InvalidPubkey
        );
        require!(
            verifier_authority != Pubkey::default(),
            RegistryError::InvalidPubkey
        );

        let config = &mut ctx.accounts.config;
        config.badge_issuer = badge_issuer;
        config.verifier_authority = verifier_authority;

        emit!(ConfigUpdated {
            config: config.key(),
            authority: config.authority,
            badge_issuer: config.badge_issuer,
            verifier_authority: config.verifier_authority,
        });

        Ok(())
    }

    /// Registers an immutable model specification digest under PDA:
    ///   `[b"model", author, spec_hash]`
    /// Re-registration of the same `(author, spec_hash)` is rejected by Anchor `init`.
    pub fn register_model_spec(
        ctx: Context<RegisterModelSpec>,
        spec_hash: [u8; 32],
        metadata_uri: String,
        invariant_count: u16,
    ) -> Result<()> {
        require!(spec_hash != [0u8; 32], RegistryError::ZeroDigest);
        require!(!metadata_uri.is_empty(), RegistryError::EmptyMetadataUri);
        require!(
            metadata_uri.len() <= MAX_METADATA_URI_LEN,
            RegistryError::MetadataUriTooLong
        );
        require!(invariant_count > 0, RegistryError::ZeroInvariants);

        let model = &mut ctx.accounts.model_spec;
        model.author = ctx.accounts.author.key();
        model.spec_hash = spec_hash;
        model.invariant_count = invariant_count;
        model.bump = ctx.bumps.model_spec;
        model.metadata_uri = metadata_uri.clone();

        emit!(ModelSpecRegistered {
            model_spec: model.key(),
            author: model.author,
            spec_hash,
            invariant_count,
            metadata_uri,
        });

        Ok(())
    }

    /// Submits an immutable counterexample witness digest under PDA:
    ///   `[b"proof", model_spec, finder, trace_hash]`
    /// Including `trace_hash` allows multiple distinct witnesses by the same finder while
    /// rejecting exact duplicates via Anchor `init`.
    /// Records `status = 0 (SUBMITTED)`.
    pub fn submit_counterexample(
        ctx: Context<SubmitCounterexample>,
        trace_hash: [u8; 32],
        steps: u32,
    ) -> Result<()> {
        require!(trace_hash != [0u8; 32], RegistryError::ZeroDigest);
        require!(steps > 0, RegistryError::ZeroSteps);

        let proof = &mut ctx.accounts.counterexample_proof;
        proof.model_spec = ctx.accounts.model_spec.key();
        proof.finder = ctx.accounts.finder.key();
        proof.trace_hash = trace_hash;
        proof.steps = steps;
        proof.status = PROOF_STATUS_SUBMITTED;
        proof.attested_by = Pubkey::default();
        proof.attested_at_slot = 0;
        proof.replay_digest = [0u8; 32];
        proof.bump = ctx.bumps.counterexample_proof;

        emit!(CounterexampleSubmitted {
            proof: proof.key(),
            model_spec: proof.model_spec,
            finder: proof.finder,
            trace_hash,
            steps,
            status: proof.status,
        });

        Ok(())
    }

    /// Transitions an existing `CounterexampleProof` from `0 (SUBMITTED)` to
    /// `1 (REPLAY_ATTESTED)` and records `attested_by`, `attested_at_slot`, and `replay_digest`.
    /// Callable ONLY by the configured `verifier_authority` signer.
    ///
    /// SCOPE BOUNDARY: Even `REPLAY_ATTESTED` certifies deterministic replay of the abstract
    /// finite model ONLY, NOT deployed Solana vault code.
    pub fn attest_counterexample_replay(
        ctx: Context<AttestCounterexampleReplay>,
        replay_digest: [u8; 32],
    ) -> Result<()> {
        require!(replay_digest != [0u8; 32], RegistryError::ZeroDigest);

        let proof = &mut ctx.accounts.counterexample_proof;
        require!(
            proof.status == PROOF_STATUS_SUBMITTED,
            RegistryError::AlreadyAttested
        );

        let slot = Clock::get()?.slot;
        proof.status = PROOF_STATUS_REPLAY_ATTESTED;
        proof.attested_by = ctx.accounts.verifier_authority.key();
        proof.attested_at_slot = slot;
        proof.replay_digest = replay_digest;

        emit!(CounterexampleReplayAttested {
            proof: proof.key(),
            model_spec: proof.model_spec,
            attested_by: proof.attested_by,
            attested_at_slot: slot,
            replay_digest,
            status: proof.status,
        });

        Ok(())
    }

    /// Issues an immutable quest badge record under PDA:
    ///   `[b"badge", season_id.to_le_bytes(), recipient, badge_code.to_le_bytes()]`
    /// Callable ONLY by the configured `badge_issuer` signer.
    /// Unique per `(season_id, recipient, badge_code)`.
    pub fn issue_quest_badge(
        ctx: Context<IssueQuestBadge>,
        season_id: u64,
        recipient: Pubkey,
        badge_code: u16,
        evidence_digest: [u8; 32],
    ) -> Result<()> {
        require!(season_id > 0, RegistryError::ZeroSeasonId);
        require!(recipient != Pubkey::default(), RegistryError::InvalidPubkey);
        require!(badge_code > 0, RegistryError::ZeroBadgeCode);
        require!(evidence_digest != [0u8; 32], RegistryError::ZeroDigest);

        let slot = Clock::get()?.slot;
        let badge = &mut ctx.accounts.badge_record;
        badge.season_id = season_id;
        badge.recipient = recipient;
        badge.badge_code = badge_code;
        badge.evidence_digest = evidence_digest;
        badge.issuer = ctx.accounts.badge_issuer.key();
        badge.issued_at_slot = slot;
        badge.bump = ctx.bumps.badge_record;

        emit!(QuestBadgeIssued {
            badge_record: badge.key(),
            season_id,
            recipient,
            badge_code,
            evidence_digest,
            issuer: badge.issuer,
            issued_at_slot: slot,
        });

        Ok(())
    }
}

#[derive(Accounts)]
pub struct InitConfig<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,

    #[account(
        constraint = program.programdata_address()? == Some(program_data.key()) @ RegistryError::InvalidProgramData
    )]
    pub program: Program<'info, AirlockRegistry>,

    #[account(
        constraint = program_data.upgrade_authority_address == Some(authority.key()) @ RegistryError::UnauthorizedDeployAuthority
    )]
    pub program_data: Account<'info, ProgramData>,

    #[account(
        init,
        payer = authority,
        space = 8 + RegistryConfig::INIT_SPACE,
        seeds = [CONFIG_SEED],
        bump
    )]
    pub config: Account<'info, RegistryConfig>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct UpdateConfig<'info> {
    pub authority: Signer<'info>,

    #[account(
        mut,
        seeds = [CONFIG_SEED],
        bump = config.bump,
        has_one = authority @ RegistryError::UnauthorizedAuthority
    )]
    pub config: Account<'info, RegistryConfig>,
}

#[derive(Accounts)]
#[instruction(spec_hash: [u8; 32], metadata_uri: String)]
pub struct RegisterModelSpec<'info> {
    #[account(mut)]
    pub author: Signer<'info>,

    #[account(
        init,
        payer = author,
        space = 8 + ModelSpec::INIT_SPACE,
        seeds = [MODEL_SEED, author.key().as_ref(), spec_hash.as_ref()],
        bump
    )]
    pub model_spec: Account<'info, ModelSpec>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(trace_hash: [u8; 32])]
pub struct SubmitCounterexample<'info> {
    #[account(mut)]
    pub finder: Signer<'info>,

    #[account(
        seeds = [MODEL_SEED, model_spec.author.as_ref(), model_spec.spec_hash.as_ref()],
        bump = model_spec.bump
    )]
    pub model_spec: Account<'info, ModelSpec>,

    #[account(
        init,
        payer = finder,
        space = 8 + CounterexampleProof::INIT_SPACE,
        seeds = [PROOF_SEED, model_spec.key().as_ref(), finder.key().as_ref(), trace_hash.as_ref()],
        bump
    )]
    pub counterexample_proof: Account<'info, CounterexampleProof>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct AttestCounterexampleReplay<'info> {
    pub verifier_authority: Signer<'info>,

    #[account(
        seeds = [CONFIG_SEED],
        bump = config.bump,
        has_one = verifier_authority @ RegistryError::UnauthorizedVerifier
    )]
    pub config: Account<'info, RegistryConfig>,

    #[account(
        mut,
        seeds = [
            PROOF_SEED,
            counterexample_proof.model_spec.as_ref(),
            counterexample_proof.finder.as_ref(),
            counterexample_proof.trace_hash.as_ref()
        ],
        bump = counterexample_proof.bump
    )]
    pub counterexample_proof: Account<'info, CounterexampleProof>,
}

#[derive(Accounts)]
#[instruction(season_id: u64, recipient: Pubkey, badge_code: u16)]
pub struct IssueQuestBadge<'info> {
    #[account(mut)]
    pub badge_issuer: Signer<'info>,

    #[account(
        seeds = [CONFIG_SEED],
        bump = config.bump,
        has_one = badge_issuer @ RegistryError::UnauthorizedBadgeIssuer
    )]
    pub config: Account<'info, RegistryConfig>,

    #[account(
        init,
        payer = badge_issuer,
        space = 8 + BadgeRecord::INIT_SPACE,
        seeds = [
            BADGE_SEED,
            season_id.to_le_bytes().as_ref(),
            recipient.as_ref(),
            badge_code.to_le_bytes().as_ref()
        ],
        bump
    )]
    pub badge_record: Account<'info, BadgeRecord>,

    pub system_program: Program<'info, System>,
}

/// Singleton registry governance configuration PDA (`[b"config"]`).
#[account]
#[derive(InitSpace)]
pub struct RegistryConfig {
    pub authority: Pubkey,
    pub badge_issuer: Pubkey,
    pub verifier_authority: Pubkey,
    pub bump: u8,
}

/// Immutable off-chain model specification digest commitment PDA (`[b"model", author, spec_hash]`).
#[account]
#[derive(InitSpace)]
pub struct ModelSpec {
    pub author: Pubkey,
    pub spec_hash: [u8; 32],
    pub invariant_count: u16,
    pub bump: u8,
    #[max_len(200)]
    pub metadata_uri: String,
}

/// Off-chain counterexample witness commitment PDA (`[b"proof", model_spec, finder, trace_hash]`).
///
/// Explicitly separates unverified submission (`status = 0, SUBMITTED`) from independent replay
/// attestation (`status = 1, REPLAY_ATTESTED`). Even `REPLAY_ATTESTED` certifies deterministic
/// replay of the abstract finite model ONLY — NOT deployed Solana vault code.
#[account]
#[derive(InitSpace)]
pub struct CounterexampleProof {
    pub model_spec: Pubkey,
    pub finder: Pubkey,
    pub trace_hash: [u8; 32],
    pub steps: u32,
    pub status: u8,
    pub attested_by: Pubkey,
    pub attested_at_slot: u64,
    pub replay_digest: [u8; 32],
    pub bump: u8,
}

/// Unique quest badge issuance record PDA (`[b"badge", season_id_le, recipient, badge_code_le]`).
#[account]
#[derive(InitSpace)]
pub struct BadgeRecord {
    pub season_id: u64,
    pub recipient: Pubkey,
    pub badge_code: u16,
    pub evidence_digest: [u8; 32],
    pub issuer: Pubkey,
    pub issued_at_slot: u64,
    pub bump: u8,
}

#[event]
pub struct ConfigInitialized {
    pub config: Pubkey,
    pub authority: Pubkey,
    pub badge_issuer: Pubkey,
    pub verifier_authority: Pubkey,
}

#[event]
pub struct ConfigUpdated {
    pub config: Pubkey,
    pub authority: Pubkey,
    pub badge_issuer: Pubkey,
    pub verifier_authority: Pubkey,
}

#[event]
pub struct ModelSpecRegistered {
    pub model_spec: Pubkey,
    pub author: Pubkey,
    pub spec_hash: [u8; 32],
    pub invariant_count: u16,
    pub metadata_uri: String,
}

#[event]
pub struct CounterexampleSubmitted {
    pub proof: Pubkey,
    pub model_spec: Pubkey,
    pub finder: Pubkey,
    pub trace_hash: [u8; 32],
    pub steps: u32,
    pub status: u8,
}

#[event]
pub struct CounterexampleReplayAttested {
    pub proof: Pubkey,
    pub model_spec: Pubkey,
    pub attested_by: Pubkey,
    pub attested_at_slot: u64,
    pub replay_digest: [u8; 32],
    pub status: u8,
}

#[event]
pub struct QuestBadgeIssued {
    pub badge_record: Pubkey,
    pub season_id: u64,
    pub recipient: Pubkey,
    pub badge_code: u16,
    pub evidence_digest: [u8; 32],
    pub issuer: Pubkey,
    pub issued_at_slot: u64,
}

#[error_code]
pub enum RegistryError {
    #[msg("metadata_uri must not be empty")]
    EmptyMetadataUri,
    #[msg("metadata_uri exceeds 200 UTF-8 bytes")]
    MetadataUriTooLong,
    #[msg("invariant_count must be greater than zero")]
    ZeroInvariants,
    #[msg("steps must be greater than zero")]
    ZeroSteps,
    #[msg("digest must not be all zeroes")]
    ZeroDigest,
    #[msg("public key must not be the default all-zero key")]
    InvalidPubkey,
    #[msg("program_data account does not match program's ProgramData address")]
    InvalidProgramData,
    #[msg("signer is not the program upgrade/deployment authority")]
    UnauthorizedDeployAuthority,
    #[msg("signer is not the configured registry authority")]
    UnauthorizedAuthority,
    #[msg("signer is not the configured verifier_authority")]
    UnauthorizedVerifier,
    #[msg("signer is not the configured badge_issuer")]
    UnauthorizedBadgeIssuer,
    #[msg("counterexample proof has already been replay-attested")]
    AlreadyAttested,
    #[msg("season_id must be greater than zero")]
    ZeroSeasonId,
    #[msg("badge_code must be greater than zero")]
    ZeroBadgeCode,
}
