---
name: Model proposal
about: Propose a new finite-state reference model or variant aligned with ROADMAP.md
title: "[MODEL] "
labels: enhancement
---

> **Scope & non-audit reminder:** Airlock Core verifies **abstract finite-state models** within explicit bounds and assumptions. A `PASS` verdict does **not** audit deployed smart-contract bytecode, Rust/Anchor account layouts, CPI behavior, or production infrastructure.
>
> **Security notice:** Never report security vulnerabilities in public issues. Use GitHub Private Vulnerability Reporting or email `hello@airlocknine.com` (see `SECURITY.md`).

## 1. Model Identity & Plain-Language Rule
- **Proposed ID / Name** (e.g., `M8 · Treasury Authorization`, or backlog domain):
- **Plain-language safety rule** (one clear paragraph stating what must always or never hold):

## 2. Formal State Domain & Actions
- **State variables and finite value domains** (keep state space bounded for exhaustive BFS):
- **Initial state:**
- **Actions / Transitions** (preconditions and state updates):
- **Target invariant(s)** (`id`, plain-language description, and formal predicate):

## 3. Explicit Assumptions, Bounds, and Exclusions
- **Modeling assumptions** (what is assumed true about actors, ordering, or environment):
- **Exploration bounds** (target `maxStates`, `maxEdges`, `maxDepth` — note Mode A supports up to `100,000` states / `1,000,000` edges; Mode B targets `1,000–5,000` states):
- **Explicit exclusions** (what this model deliberately does **not** verify, e.g., cryptography, bytecode, gas/compute units, off-chain liveness):

## 4. Failing Teaching Case (`FAIL`) & Guarded Case (`PASS`)
- **Teaching bug (`FAIL`):** What realistic mistake is left unguarded?
- **Expected shortest counterexample trace** (ordered action sequence and violated invariant ID):
- **Guarded fix (`PASS`):** What minimal guard or state transition fix eliminates the counterexample?

## 5. Implementation Target & Verification Plan
- [ ] Mode A precompiled WASM (`@al9/engine`, freestanding `wasm32-unknown-unknown`, `0` host imports)
- [ ] Mode B Blood `v0.0.24` starter template (`@al9/authoring/templates/`)
- [ ] Portable evidence bundles (`guarded`/`teaching` `al9.evidence-bundle.v1`) + regression tests
- **Independent oracle / parity plan** (e.g., Python/JS reference oracle or cross-check):

## 6. Licensing & Contributor Checklist
- [ ] I have checked existing issues, PRs, and documentation to avoid duplicates.
- [ ] I understand code contributions are licensed under **Apache-2.0** (`LICENSE`), documentation under **CC-BY-4.0** (`LICENSE-DOCS`), and commits require DCO sign-off (`git commit -s`).
- [ ] This proposal requires no wallets, tokens, mainnet endpoints, or third-party runtime dependencies.
