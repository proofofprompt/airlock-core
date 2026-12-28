# Airlock Core — Experimental Solana Reference Programs & Read-Only Clients

> **PROMINENT SECURITY & SCOPE DISCLOSURE**
> - **Status:** **EXPERIMENTAL**, **UNAUDITED**, and **DEVNET-ORIENTED** (`audited = false`, `mainnetAuthorized = false`).
> - **Production Warning:** These programs are **UNSUITABLE FOR PRODUCTION FUNDS WITHOUT FORMAL EXTERNAL AUDIT**. Do not deploy to Solana Mainnet or use with assets of real economic value.
> - **Formal-Model Trust Boundary:** Verifying a finite-state Blood model (including on-chain `REPLAY_ATTESTED` records) certifies deterministic replay of an abstract finite-state model **ONLY** — it does **NOT** prove the safety, correctness, or absence of vulnerabilities in deployed Solana bytecode.
> - **Synthetic Test Tokens Only:** All Devnet and localnet Merkle drop fixtures use disposable SPL test mints explicitly labeled `NOT $AIRLOCK` with zero economic value.
> - **License:** Apache License, Version 2.0 (`Apache-2.0`).

---

## Directory Layout

| Path | Description |
|---|---|
| [`programs/airlock_registry/`](programs/airlock_registry/) | Anchor `0.32.1` reference program (`A3gi4iwmFgcayKtDJvDG1irmfVbfc43kFghxy5hWdetT`) committing canonical off-chain RFC 8785 model specification digests, counterexample witness digests, replay attestations, and quest badges. |
| [`programs/airlock_merkle_drop/`](programs/airlock_merkle_drop/) | Anchor `0.32.1` reference program (`3xVSytzx13unaGKMWfHd9D821WZW4njSJ1n5yo9n6uxW`) implementing Merkle v1 SPL test-mint distribution with strict funding, expiry, and one-time receipt PDAs. |
| [`clients/registry/`](clients/registry/) | Zero-dependency, wallet-free browser/Node read-only inspector (`readonly-browser.js`, `readonly-inspector.mjs`, `verify-devnet-readonly.mjs`), operator CLI (`registry-cli.mjs`), and local validator test suite (`test-local.sh`, `test-local.mjs`). |
| [`clients/drop/`](clients/drop/) | Wallet-free read-only Devnet verifier (`verify-devnet-readonly.mjs`) and local validator integration test suite (`test-local.sh`, `test-local.mjs`). |
| [`manifests/`](manifests/) | Sanitized public JSON manifests for finalized Devnet and localnet reference runs (`devnet-registry.json`, `devnet-drop.json`, `localnet-registry.json`, `localnet-drop.json`), all declaring `audited: false` and `mainnetAuthorized: false`. |

Operational deployment scripts, environment wrappers, authority keypairs, and real distribution datasets are **intentionally excluded** from this public repository.

---

## Wallet-Free Read-Only Devnet Verification (Zero Keys, Zero Writes)

Both Devnet reference deployments can be verified read-only using Node.js 22+ with **zero private keys**, **zero wallet connections**, and **zero blockchain write transactions**:

```bash
# 1. Verify finalized Devnet airlock_registry PDAs (zero external npm dependencies)
node solana/clients/registry/verify-devnet-readonly.mjs

# Or invoke the parameterized inspector directly:
node solana/clients/registry/readonly-inspector.mjs \
  --rpc https://api.devnet.solana.com \
  --commitment finalized \
  --expected-genesis EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG \
  --program-id A3gi4iwmFgcayKtDJvDG1irmfVbfc43kFghxy5hWdetT \
  --model-pda CAsqwCZseLLFQ4WZCEfdXY6pCuGjsUqK5Vz8WrHUk9mw \
  --proof-pda GD2t35rqqj51RPzStJHHYNFuPVchxmtyf7nH9t6XT9k1 \
  --alt-proof-pda APTDS5EkpFPi5hmNba8ozS4JSSZFdDw1FvZg9XR71hT4 \
  --badge-pda 3TfL5gn7DQw5gHqvaeqD1CEZvFgypRbNZCY76mzX5rVj

# 2. Verify finalized Devnet airlock_merkle_drop DropEpoch PDA & synthetic snapshot
node solana/clients/drop/verify-devnet-readonly.mjs
```

Both clients unconditionally refuse Solana Mainnet RPC URLs and the Mainnet genesis hash (`5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d`).

---

## Local Development & Testing

### Toolchain Requirements

The programs are pinned to Anchor `0.32.1` via committed `Cargo.lock` files:
- **Rust / Cargo:** `rustc 1.86.0` (for Anchor `0.32.1` / Solana SBF builds; standard `cargo test` / `cargo check` requires crates.io access or a populated Cargo cache)
- **Solana CLI (Agave):** `solana-cli 4.4.2` (including `solana-test-validator` for localnet integration tests)
- **Anchor CLI:** `anchor-cli 0.32.1`
- **Node.js:** `>= 22` (for native `fetch`, `crypto.subtle`, and ES modules)

### Rust Unit Tests

```bash
cd solana/programs/airlock_merkle_drop
cargo test

cd ../airlock_registry
cargo test
```

### Local Validator Integration Suites (Zero Devnet Writes)

```bash
# Install client dependencies first
(cd solana/clients/registry && npm ci)
(cd solana/clients/drop && npm ci)

# Run isolated localnet test suites (ephemeral solana-test-validator & TMPDIR keys)
solana/clients/registry/test-local.sh
solana/clients/drop/test-local.sh
```
