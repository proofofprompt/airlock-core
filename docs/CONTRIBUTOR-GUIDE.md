# Contributor Guide & Governance Workflow

> Licensed under [CC-BY-4.0](../LICENSE-DOCS). Code snippets embedded in this document are licensed under [Apache-2.0](../LICENSE).

This guide supplements [CONTRIBUTING.md](../CONTRIBUTING.md) with operational workflows for issue triage, format-change proposals, independent review roles, security reporting, clean-checkout onboarding expectations, and concrete starter tasks.

---

## 1. Security & Private Vulnerability Disclosure

**Never open a public GitHub issue or pull request for a security vulnerability.**

Report vulnerabilities privately per [SECURITY.md](../SECURITY.md):
- **Primary active channel:** Email `hello@airlocknine.com` with subject `[SECURITY] airlock-core`.
- **GitHub Private Vulnerability Reporting:** Use **"Report a vulnerability"** in the repository's **Security** tab once enabled for public releases.

In-scope security classes include non-false-pass violations, RFC 8785 JCS / strict-JSON / replay integrity bypasses, `al9.merkle.v1` verification mismatches, WASM zero-import sandbox violations, and experimental Solana program bugs.

---

## 2. Issue Triage Workflow

New issues are triaged using four dimensions: **type**, **affected package**, **priority**, and **reproducibility**.

1. **Initial Screening (Target: within 5 business days)**
   - **Security check:** Any report describing a false-pass, digest forgery, or parser bypass is immediately redirected to the private channel in [SECURITY.md](../SECURITY.md).
   - **Completeness check:** Bug reports must include OS/arch, `node -v`, `python3 --version` (if applicable), commit SHA, affected package, and minimal reproduction steps (see `.github/ISSUE_TEMPLATE/bug_report.md`).
2. **Labeling & Routing**
   - **Package labels:** `pkg:engine`, `pkg:evidence`, `pkg:authoring`, `pkg:snapshots`, `area:solana`, `area:docs`.
   - **Type labels:** `bug`, `enhancement`, `format-change`, `reproducibility`, `good first issue`.
   - **Severity:**
     - `P0` — Non-false-pass violation, canonical digest/replay integrity bug, or broken `main` validation.
     - `P1` — Deterministic test failure, oracle parity mismatch, or broken Path B/C reproduction.
     - `P2` — Feature enhancement, ergonomic improvement, or documentation clarification.
3. **Acceptance Criteria**
   - Every accepted issue clearly states which validation path (`npm run demo`, `npm run demo:m3`, `npm run validate:artifacts`, `npm run test:all`, `npm run test:release`, or optional Path C source rebuild) proves resolution.

---

## 3. Format-Change Proposal Process

Airlock Core's stability rests on four versioned formats documented in [PACKAGE-INVENTORY.md](PACKAGE-INVENTORY.md):
- `al9-engine-v1` (Mode A WASM ABI and `al9.models-manifest.v1`)
- `al9.evidence-bundle.v1` (RFC 8785 JCS evidence schema and replay contract)
- `al9.merkle.v1` (deterministic snapshot manifest and JS/Rust Merkle proof format)
- `AL9VFS1` (Mode B virtual filesystem pack and `al9.authoring-manifest.v1`)

Any change that modifies a schema, wire ABI, canonical hash input, or binary container format **must** follow this proposal process before implementation PRs are merged:

1. **Open a Format-Change Proposal Issue (`format-change` label):**
   - State the exact format identifier(s) affected and whether the change is **additive/backward-compatible** or **breaking** (requiring a version bump, e.g. `v1` → `v2`).
   - Specify canonicalization rules (RFC 8785 JCS key ordering, `u64` string encoding, domain separation tags) and non-false-pass invariants.
   - Include a migration or legacy-adapter plan (e.g., `packages/evidence/src/adapters.js` for legacy bundles) and rollback impact.
2. **Golden Vectors & Cross-Implementation Parity:**
   - Provide deterministic golden test vectors before or alongside the implementation PR.
   - Changes to `al9-engine-v1` require Python/JS oracle parity (`packages/engine/reference/oracle.{py,mjs}`).
   - Changes to `al9.merkle.v1` require JS/Rust parity (`packages/snapshots/fixtures/golden-merkle-v1.json`).
3. **Dual Sign-Off:**
   - Format changes require approval from both a **Domain Maintainer** and an independent **Determinism & Format Reviewer** (see Section 4).
4. **Checksum & Manifest Updates:**
   - Update all affected `SHA256SUMS` manifests, `CHANGELOG.md`, `docs/PACKAGE-INVENTORY.md`, and the corresponding format spec (`docs/EVIDENCE-FORMAT.md`, `docs/SNAPSHOT-FORMAT.md`, or `docs/ARCHITECTURE.md`).

---

## 4. Independent Review Roles

To preserve verification integrity, the PR author must not self-approve changes affecting verification semantics, canonical formats, or security boundaries. Reviews are organized into three distinct roles:

| Review Role | Required For | Verification Focus |
|---|---|---|
| **Domain Maintainer** | All code and documentation PRs | Architecture fit, zero third-party runtime dependencies, clean ES module APIs, regression test coverage, DCO `Signed-off-by` |
| **Determinism & Format Reviewer** | Any PR touching `packages/*/src/`, `packages/*/schemas/`, `blood/`, `SHA256SUMS`, or build scripts | RFC 8785 JCS parity, strict JSON parser invariants, `al9.merkle.v1` JS/Rust parity, `SHA256SUMS` integrity, Path B (`npm run validate:artifacts`) and Path C rebuild reproducibility |
| **Scientific Integrity Reviewer** | Any PR adding/modifying models, benchmarks, Solana manifests, or public claims in `README.md` / `docs/` | Non-false-pass discipline (`PASS` vs `FAIL` / `INCONCLUSIVE` / `CANCELLED` / `ERROR` / `COMPILE_ERROR`), separation of abstract finite-state models from deployed bytecode, separated Mode A/B and Native/Node/Browser benchmark labels, `audited: false` / `mainnetAuthorized: false` guards |

---

## 5. Clean-Checkout Onboarding Baseline & Observed Notes

A new contributor with Node.js `>= 22.0.0` and Python `>= 3.9` (stdlib only) can clone and validate Airlock Core offline with **zero `npm install`** and **zero network access**.

### Measured Clean-Checkout Timings

Measured on a clean checkout of `v0.1.0` (`8ae902a5b23bf920dee258d37fb1675b8be5d8ed`):
- **Environment:** macOS (`Darwin 27.2.0 arm64`, Apple M1 Pro, 10 CPUs), Node.js `v22.20.0`, Python `3.9.6`.

| Command | Purpose | Measured Wall Time | Exit Status |
|---|---|---:|---:|
| `npm run demo` | Offline M0 airlock + `@al9/evidence` replay + `@airlock-nine/snapshots` demo | `193.09 ms` | `0` |
| `npm run demo:m3` | Offline M3 2-of-3 multisig stale-quorum counterexample + guarded PASS + replay | `170.49 ms` | `0` |
| `npm run validate:artifacts` | Full Path B validation (hygiene, 4 `SHA256SUMS`, evidence, engine + oracles, snapshots, both demos) | `1,129.73 ms` (`1.13 s`) | `0` |

### Full Pre-PR Verification Commands (Current Branch)

Before opening a pull request, run all three offline verification gates (matching `.github/workflows/ci.yml`):

```bash
npm run validate:artifacts   # Hygiene, 4 SHA256SUMS manifests (118 entries), core suites, demo & demo:m3
npm run test:all             # All 10 offline suites (evidence, engine, snapshots, cli, model-template, models, sdk, action, interop, conformance)
npm run test:release         # Offline release & v0.1.0 rollback rehearsal (publishAttempted=false, networkUsed=false)
```

For optional **Path C** source reproduction (pinned Blood `v0.0.24` + `wasi-sdk-35.0`, network required):

```bash
bash scripts/fetch-toolchains.sh --with-source
npm run test:engine:rebuild
sh packages/authoring/scripts/build.sh
npm run test:authoring
```

### Onboarding Notes & Known Friction Points

1. **Expected Teaching-Model Exit Code (`1` in `@al9/cli`):** Deliberately faulty `*-teaching` models yield verdict `FAIL` (exit code `1` in `airlock check`). Exit code `1` indicates a valid counterexample finding — **not** a tool crash (exit `4`) or integrity rejection (exit `3`). See [CLI-REFERENCE.md](CLI-REFERENCE.md#exit-code-contract).
2. **Mode B Tests Skip by Default in Path B:** `npm run validate:artifacts` intentionally skips `@al9/authoring` runtime tests unless you have built the gitignored `> 10 MiB` Mode B binaries (`packages/authoring/dist/browser-compiler.wasm` and `stdlib-verify-v0.0.24.vfs`) via Path C (`sh packages/authoring/scripts/build.sh`). This is expected and explicitly labeled `[SKIP]`.
3. **macOS `shasum` vs GNU `sha256sum`:** `scripts/validate-artifacts.sh` automatically falls back to `shasum -a 256 -c SHA256SUMS` when GNU `sha256sum` is absent. If running manual checksum commands on macOS, use `shasum -a 256 -c SHA256SUMS`.
4. **DCO Sign-Off Required:** Remember to pass `-s` (`git commit -s`) on every commit to append the required `Signed-off-by` trailer.
5. **Hygiene Guardrails:** `npm run hygiene` rejects files exceeding `10 MiB`, secret/keypair patterns, hardcoded local `/Users/` or `/home/` paths, and any Solana/snapshot manifest missing `audited: false` or `mainnetAuthorized: false`.

---

## 6. Concrete Starter Tasks for New Contributors

Looking for a well-scoped first contribution? Each task below is self-contained and verifiable offline with `npm run validate:artifacts`:

1. **Strict JSON & Evidence Edge-Case Tests (`@al9/evidence`)**
   - *Files:* `packages/evidence/test/run-tests.mjs`, `packages/evidence/src/strict-json.js`
   - *Goal:* Add regression tests for boundary conditions in `parseStrictJson` (e.g., nested depth limits, lone UTF-16 surrogates, duplicate keys at nested object depths, and `1 MiB` byte-cap boundaries).
   - *Verify:* `npm run test:evidence && npm run hygiene`
2. **Snapshot Eligibility Client Edge-Case Coverage (`@airlock-nine/snapshots`)**
   - *Files:* `packages/snapshots/test/snapshots.test.mjs`, `packages/snapshots/src/eligibility-client.js`
   - *Goal:* Add unit tests exercising all 7 eligibility states (`eligible`, `expired`, `absent`, `invalid`, `unavailable`, etc.) against malformed or truncated proof inputs without introducing external dependencies.
   - *Verify:* `npm run test:snapshots && npm run hygiene`
3. **Static Model Inspector Diagnostics (`@al9/authoring`)**
   - *Files:* `packages/authoring/src/model-inspector.js`, `packages/authoring/templates/`
   - *Goal:* Expand unit coverage of `inspectBloodSource` and `parseStateFieldSpec` against valid and malformed `.blood` template variations (runs offline in Node.js without needing Mode B `.wasm` binaries).
   - *Verify:* `npm run validate:artifacts`
4. **CLI Demo Output & Documentation Polish (`examples/cli-demo/`, `docs/`)**
   - *Files:* `examples/cli-demo/demo.mjs`, `examples/cli-demo/m3-demo.mjs`, `docs/QUICKSTART.md`
   - *Goal:* Improve inline comments or add a focused walkthrough example illustrating how to export and independently verify an `al9.evidence-bundle.v1` JSON file on disk while keeping `0` runtime dependencies.
   - *Verify:* `npm run validate:artifacts`
5. **Cross-Platform Path B Timing Reports (`docs/BENCHMARK-METHODOLOGY.md`)**
   - *Files:* `docs/BENCHMARK-METHODOLOGY.md`
   - *Goal:* Contribute reproducible Path B timing measurements from additional Node.js 22+ platforms (`linux-x86_64`, `linux-arm64`, Windows WSL2) with exact OS, CPU, Node.js, and Python versions clearly labeled.
   - *Verify:* `npm run hygiene`
