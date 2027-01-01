# Contributing to Airlock Core

Thank you for your interest in contributing to Airlock Core. We welcome bug reports, documentation improvements, test coverage additions, and code contributions that uphold determinism, zero-dependency hygiene, and scientific accuracy.

---

## Licensing & Inbound = Outbound

Unless you explicitly state otherwise:

- **Code contributions** intentionally submitted for inclusion in Airlock Core are licensed under the **Apache License, Version 2.0** (`LICENSE`), without any additional terms or conditions (Apache-2.0 §5 inbound = outbound).
- **Documentation contributions** under `docs/` are licensed under **Creative Commons Attribution 4.0 International (CC-BY-4.0)** (`LICENSE-DOCS`).

### Developer Certificate of Origin (DCO)

All commits should include a `Signed-off-by` line certifying that you have the right to submit the contribution under the project's license, per the [Developer Certificate of Origin v1.1](https://developercertificate.org/):

```bash
git commit -s -m "fix(evidence): reject trailing bytes in strict JSON parser"
```

---

## Development Workflow

**Prerequisites:** Node.js `>= 22.0.0` and Python `>= 3.9` (stdlib only). No `npm install` or network access is required for offline validation.

1. Fork the repository and create a topic branch from `main`.
2. Make focused, minimal changes. Keep all six workspace packages (`@al9/engine`, `@al9/authoring`, `@al9/evidence`, `@airlock-nine/snapshots`, `@al9/cli`, `@al9/sdk`) strictly **zero third-party runtime dependencies**.
3. Never commit secrets, keypairs, `.env` files, or binary artifacts exceeding `10 MiB` (such as generated Mode B `.wasm` or `.vfs` files).
4. Run the full offline validation, test, and release-rehearsal suites before opening a pull request:

```bash
npm run validate:artifacts   # Hygiene, 4 SHA256SUMS manifests (118 entries), evidence, engine + oracles, snapshots, demo & demo:m3
npm run test:all             # All 10 offline suites (evidence, engine, snapshots, cli, model-template, models, sdk, action, interop, conformance)
npm run test:release         # Offline release & v0.1.0 rollback rehearsal (publishAttempted=false, networkUsed=false)
```

Standalone offline demonstrations can also be run individually (`npm run demo`, `npm run demo:m3`). Note that running `@al9/cli` (`airlock check`) against deliberately faulty `*-teaching` models is **expected** to exit with code `1` (`FAIL` — valid counterexample finding, not a tool crash); see [docs/CLI-REFERENCE.md](docs/CLI-REFERENCE.md#exit-code-contract).

For optional **Path C** source reproduction (pinned Blood `v0.0.24` + `wasi-sdk-35.0`, Mode A byte-exact rebuilds, and Mode B `packages/authoring/dist/` builds):

```bash
bash scripts/fetch-toolchains.sh --with-source
npm run test:engine:rebuild
sh packages/authoring/scripts/build.sh
npm run test:authoring
```

For detailed onboarding timings, issue triage, format-change proposals, independent review roles, and starter tasks, see [docs/CONTRIBUTOR-GUIDE.md](docs/CONTRIBUTOR-GUIDE.md).

---

## Issue Triage, Format Changes & Review Roles

- **Issue Triage:** Bug reports and enhancements are triaged by package (`pkg:engine`, `pkg:evidence`, `pkg:authoring`, `pkg:snapshots`, `area:solana`, `area:docs`), type, and priority (`P0`–`P2`). See [docs/CONTRIBUTOR-GUIDE.md](docs/CONTRIBUTOR-GUIDE.md#2-issue-triage-workflow).
- **Format-Change Proposals:** Any change affecting `al9-engine-v1`, `al9.evidence-bundle.v1`, `al9.merkle.v1`, or `AL9VFS1` requires a `format-change` proposal issue, deterministic golden vectors, cross-implementation parity checks, and dual sign-off before merge. See [docs/CONTRIBUTOR-GUIDE.md](docs/CONTRIBUTOR-GUIDE.md#3-format-change-proposal-process) and [docs/PACKAGE-INVENTORY.md](docs/PACKAGE-INVENTORY.md).
- **Independent Review Roles:** Changes to verification semantics, canonical formats, or public scientific claims require independent review across Domain Maintainer, Determinism & Format Reviewer, and Scientific Integrity Reviewer roles. See [docs/CONTRIBUTOR-GUIDE.md](docs/CONTRIBUTOR-GUIDE.md#4-independent-review-roles).
- **Starter Tasks:** New contributors can pick up well-scoped offline starter tasks listed in [docs/CONTRIBUTOR-GUIDE.md](docs/CONTRIBUTOR-GUIDE.md#6-concrete-starter-tasks-for-new-contributors).

---

## Security & Private Vulnerability Disclosure

Do **not** open public issues or pull requests for security vulnerabilities (including non-false-pass violations, digest/replay integrity bypasses, Merkle verification mismatches, or experimental Solana program bugs). Follow the private disclosure process in [SECURITY.md](SECURITY.md) (`hello@airlocknine.com`).

---

## Scientific Integrity & Documentation Standards

When contributing models, benchmarks, or documentation:

1. **Distinguish abstract models from deployed code:** Never claim that finite-state model verification audits deployed smart-contract bytecode or runtime execution environments.
2. **Preserve non-false-pass invariants:** Interrupted, bounded, timed-out, or trapped runs must never report `PASS`. Compilation failures must produce `COMPILE_ERROR`, never `FAIL`.
3. **Separate measurement contexts:** Keep Mode A and Mode B metrics strictly separate, and clearly label Native, Node.js, and Browser measurements along with hardware, OS, and browser versions.
4. **Never infer untested platforms:** Report compatibility only for directly measured environments.
5. **Keep Solana programs scoped to Localnet / Devnet:** Do not add Mainnet endpoints, disable `audited: false` / `mainnetAuthorized: false` guards, or introduce production token claims.

---

## Testing Expectations

- Every bug fix in `packages/evidence`, `packages/engine`, `packages/authoring`, `packages/snapshots`, `packages/cli`, `packages/sdk`, `models/`, or `tools/` should include a regression test in the corresponding `test/` directory.
- Changes affecting canonical serialization or Merkle hashing must preserve byte-for-byte parity with the existing RFC 8785 JCS and `al9.merkle.v1` golden vectors.
- All changes must pass `npm run validate:artifacts`, `npm run test:all`, `npm run test:release`, and `npm run hygiene` (`scripts/check-hygiene.mjs`).

### Updating `SHA256SUMS` Manifests

Four workspace packages (`packages/engine`, `packages/evidence`, `packages/snapshots`, and `packages/authoring`) ship committed `SHA256SUMS` manifests verified by `npm run validate:artifacts` (`scripts/validate-artifacts.sh`). If your PR modifies any hashed file in one of those packages, regenerate its `SHA256SUMS` manifest deterministically before committing:

```bash
# Linux (GNU coreutils) — run from inside the affected package directory, preserving file order:
awk '{print $2}' SHA256SUMS | xargs sha256sum > SHA256SUMS.tmp && mv SHA256SUMS.tmp SHA256SUMS
sha256sum -c SHA256SUMS

# macOS (shasum) — run from inside the affected package directory, preserving file order:
awk '{print $2}' SHA256SUMS | xargs shasum -a 256 > SHA256SUMS.tmp && mv SHA256SUMS.tmp SHA256SUMS
shasum -a 256 -c SHA256SUMS
```

For Mode B (`packages/authoring/dist/`), never commit gitignored binaries (`browser-compiler.wasm`, `stdlib-verify-v0.0.24.vfs`); update `packages/authoring/dist/authoring-manifest.json` only after a clean Path C build and review.

---

## Code of Conduct

Participation in this project is governed by our [Code of Conduct](CODE_OF_CONDUCT.md).
