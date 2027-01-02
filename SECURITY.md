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

---

## Dependency Maintenance & Vulnerability Handling

Airlock Core's distributed runtime packages (`packages/*`) maintain zero third-party runtime dependencies. Optional experimental Solana Devnet clients (`solana/clients/*`), Solana programs (`solana/programs/*`), and GitHub Actions workflows are monitored via `.github/dependabot.yml`:

1. **Scheduled & Security Updates:** Dependabot runs weekly checks across GitHub Actions, npm, and Cargo manifests, with compatible minor/patch updates grouped and open PR counts bounded to avoid alert fatigue. Security updates are triaged promptly by actual exposure surface and severity.
2. **Review & Merge Controls (No Auto-Merge):** Dependency updates are never merged automatically. Every update PR must include DCO sign-off, pass required CI checks (`npm run validate:artifacts`, `npm run test:all`, `npm run test:release`, plus affected client/runtime compatibility checks), and receive independent non-author technical and security review prior to merge.
3. **Maintainer Escalation:** Breaking upgrades, architectural changes, updates affecting committed integrity manifests (`SHA256SUMS`), or vulnerabilities with no upstream patched release must be escalated to repository maintainers before merging or refactoring.
4. **Risk Acceptance & Exception Handling:** Security alerts are never dismissed merely to achieve a zero alert count. Any temporary exception (such as an unpatched upstream transitive dependency in an optional Devnet-only test client) must record its exact exposure boundary, rationale, compensating controls, and review trigger, and be re-evaluated when upstream patches become available.
