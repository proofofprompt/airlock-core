# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in Airlock Core, please do **not** open a public issue. Report it privately using one of the following channels:

- **Primary channel (active):** Email `hello@airlocknine.com` with subject `[SECURITY] airlock-core`.
- **GitHub Private Vulnerability Reporting (activated upon public release):** Use **"Report a vulnerability"** in the repository's **Security** tab once GitHub Private Vulnerability Reporting is enabled for the public repository.

Please include:
- Affected package or program path (`packages/*` or `solana/*`)
- Minimal reproduction steps or proof-of-concept input
- Expected vs. actual behavior, including whether a non-false-pass, digest integrity, or parser invariant was bypassed

We aim to acknowledge reports within 5 business days and coordinate a fix and disclosure timeline with the reporter.

---

## Security Scope

The following classes of issues are **in scope**:

1. **Non-False-Pass Violations:** Any input, resource exhaustion, timeout, cancellation, trap, or compiler error that causes `@al9/engine` or `@al9/authoring` to report `PASS` when exhaustive verification did not succeed.
2. **Evidence & Replay Integrity Bypasses:** Any bypass of strict JSON parsing (`strict-json.js`), RFC 8785 JCS canonicalization (`jcs.js`), SHA-256 digest verification, tamper detection, or Mode A / Mode B independent replay (`@al9/evidence`).
3. **Snapshot & Merkle Verification Bypasses:** Any mismatch between JS and Rust `al9.merkle.v1` verification, proof forgery, or corrupt-snapshot handling that reports `absent` instead of `unavailable` (`@airlock-nine/snapshots`).
4. **WASM Sandbox / Zero-Import Violations:** Any curated or authoring WASM module introducing unexpected host imports or bypassing memory/worker isolation boundaries.
5. **Experimental Solana Program Bugs:** Account validation, PDA seed collision, arithmetic overflow, replay-status transition, or vault-accounting bugs in `solana/programs/airlock_registry` or `solana/programs/airlock_merkle_drop`.

---

## Explicit Non-Guarantees & Audit Boundary

1. **Passing Finite-State Models Do NOT Guarantee Deployed Bytecode Safety:**
   A `PASS` verdict from Airlock Core proves only that the **abstract finite-state model** satisfies its declared invariants within its bounded state domain and modeling assumptions. It does **not** verify or audit deployed Solana BPF/SBF bytecode, Rust/Anchor serialization, PDA derivation, CPI reentrancy, compute-unit limits, transaction scheduling, or hardware/runtime behavior.

2. **On-Chain Digest Commitments Do NOT Establish Model Truth:**
   `airlock_registry` stores canonical digests and signer identities only (`establishesModelTruth: false`). An on-chain record does not guarantee off-chain artifact availability, shortest-path minimality, or smart-contract safety.

3. **Solana Programs Are Unaudited & Devnet-Only:**
   Both `airlock_registry` and `airlock_merkle_drop` explicitly declare `audited: false` and `mainnetAuthorized: false`. Do **not** deploy these programs to `mainnet-beta` or use them to custody real assets.
