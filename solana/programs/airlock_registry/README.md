# Airlock Nine — Experimental Solana Model, Witness & Badge Registry (`airlock_registry`)

> **PROMINENT SECURITY & SCOPE DISCLOSURE**
> - **Status:** **EXPERIMENTAL**, **UNAUDITED**, and **DEVNET-ORIENTED** (`audited: false`, `mainnetAuthorized: false`).
> - **Production Warning:** This program is **UNSUITABLE FOR PRODUCTION FUNDS WITHOUT FORMAL EXTERNAL AUDIT**. Mainnet deployment is strictly prohibited.
> - **Formal-Model Trust Boundary:** On-chain `ModelSpec` and `CounterexampleProof` PDAs commit ONLY to canonical RFC 8785 off-chain digests and signer identities. Even `CounterexampleProof.status = 1 (REPLAY_ATTESTED)` certifies deterministic replay of the **abstract finite-state Blood model ONLY** — verifying a finite-state Blood model does **NOT** prove deployed Solana bytecode safety, off-chain artifact availability, or security audit status.
> - **License:** Apache-2.0.

- **Program ID (Devnet & Localnet):** `A3gi4iwmFgcayKtDJvDG1irmfVbfc43kFghxy5hWdetT`
- **Cluster Scope:** Localnet & Solana Devnet ONLY (`EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG`).

---

## 1. Account Schema & PDA Seeds

All PDA seeds use fixed ASCII tags, 32-byte keys/digests, little-endian `u64` season IDs, and little-endian `u16` badge codes:

| Account | PDA Seeds | Space (Bytes) | Access & Mutability Rules |
|---|---|---:|---|
| `RegistryConfig` | `[b"config"]` | `105` | Initialized ONCE by the program's BPF Upgradeable deployment authority (`init_config`). Only `authority` may update `badge_issuer` / `verifier_authority` (`update_config`). |
| `ModelSpec` | `[b"model", author, spec_hash]` | `279` | Created once via `register_model_spec(spec_hash, metadata_uri [1..=200 UTF-8], invariant_count [>0])`. Requires `author` signer. Immutable (`init` rejects duplicates). |
| `CounterexampleProof` | `[b"proof", model_spec, finder, trace_hash]` | `182` | Created once via `submit_counterexample(trace_hash, steps [>0])`. Requires `finder` signer and existing `ModelSpec` PDA. Supports multiple distinct witnesses from the same finder via `trace_hash`; rejects exact duplicates. Starts at `status = 0 (SUBMITTED)`. One-way transition `0 -> 1 (REPLAY_ATTESTED)` via `attest_counterexample_replay(replay_digest)` callable ONLY by configured `verifier_authority`. |
| `BadgeRecord` | `[b"badge", season_id.to_le_bytes(), recipient, badge_code.to_le_bytes()]` | `123` | Created once via `issue_quest_badge(season_id [>0], recipient, badge_code [>0], evidence_digest)`. Requires configured `badge_issuer` signer. Unique per `(season_id, recipient, badge_code)`. |

---

## 2. Pinned Toolchain & Build

- `rustc 1.86.0` (tested reference toolchain for Anchor SBF builds)
- `solana-cli 4.4.2` (Agave)
- `anchor-cli 0.32.1`, `anchor-lang = "=0.32.1"` (`Cargo.lock` committed)
- Generated IDL committed at `solana/programs/airlock_registry/idl/airlock_registry.json`

Build command:
```bash
cd solana/programs/airlock_registry
anchor build
```

---

## 3. Client Tooling (`solana/clients/registry/`)

1. **`readonly-browser.js`** — 100% **zero-dependency, wallet-free** pure ES module compatible with modern browsers and Node 22+. Implements pure-JS Base58, Ed25519 off-curve PDA derivation (`findProgramAddress`), raw Borsh account decoders with Anchor 8-byte discriminator verification, strict duplicate-key-rejecting JSON parser, RFC 8785 (JCS) canonicalizer + SHA-256 digest verification, direct JSON-RPC 2.0 reads, and unconditional mainnet refusal.
2. **`readonly-inspector.mjs`** — Wallet-free, zero-dependency Node CLI wrapping `readonly-browser.js`. Derives and verifies `RegistryConfig`, `ModelSpec`, `CounterexampleProof`, and `BadgeRecord` PDAs from finalized RPC, compares against an optional off-chain RFC 8785 JSON artifact, and catches tampered artifacts (exit code `2` on mismatch).
3. **`verify-devnet-readonly.mjs`** — Zero-argument, wallet-free Devnet verifier reading `solana/manifests/devnet-registry.json`.
4. **`registry-cli.mjs`** — Localnet/Devnet operator CLI (`init-config`, `update-config`, `register-model`, `submit-proof`, `attest-replay`, `issue-badge`). Refuses mainnet URLs and verifies cluster genesis hash prior to signing.

### Example: Wallet-Free Finalized Devnet Verification (Zero Keys Required)
```bash
node solana/clients/registry/verify-devnet-readonly.mjs
```

---

## 4. Local Validator Test Suite (Default — Zero Devnet Writes)

```bash
solana/clients/registry/test-local.sh
```
Runs an ephemeral `solana-test-validator` on a dynamic localhost port with an isolated ledger and disposable keys under `${TMPDIR:-/tmp}`, executes unit + integration + negative + read-only tests, and writes `solana/manifests/localnet-registry.json`.

---

## 5. Reference Solana Devnet Deployment Record

Full finalized deployment details are published in [`solana/manifests/devnet-registry.json`](../../manifests/devnet-registry.json):
- **Cluster:** Solana Devnet (`https://api.devnet.solana.com`, Genesis `EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG`)
- **Program ID:** `A3gi4iwmFgcayKtDJvDG1irmfVbfc43kFghxy5hWdetT` (`ProgramData: EQ9Ni9ZCNLpDeDPxv8CGueccPLgZzTCggbyb4mJEQCWv`, deployed slot `537801599`)
- **Finalized Verification Slot:** `537801873` (`allPdaChecksPass: true`, `authenticMatchConfirmed: true`, `tamperedMismatchDetected: true`, `overallPass: true`)
- **Security Status:** `audited: false`, `mainnetAuthorized: false`. Zero private keys in repository, manifests, or logs.
