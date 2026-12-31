# Airlock Core · Open protocol development

**Day 1 · December 31, 2026 — Day 90 · March 30, 2027** (Pacific, inclusive)

Build an open verification platform that developers can run offline, embed in their tools and check independently. Airlock Nine is the flagship downstream application. Any developer can implement the formats or build another client. Installation, models, evidence, replay, SDKs, contributions and technical governance remain independent of wallets and tokens.

## Start here

With Node 22+ run `npm run demo:m3` from a checkout. Two approvals precede a signer replacement. Should those approvals still authorize execution? Inspect the four-step failure and the guarded result. See [models](docs/REFERENCE-MODELS.md), [contributing](CONTRIBUTING.md) and [private security reporting](SECURITY.md).

First contributions welcome: time the demo on a clean machine and report friction, propose a vesting boundary case for M4, or describe an evidence fixture another implementation should reject. Check existing work first. Describe expected behavior and include reproducible steps. Follow the DCO and license rules. Never post sensitive reports publicly.

## Revised plan · December 31

The priority is to test whether reviewers can independently reproduce discrepancies between approved requirements and software behavior, especially in agent-written code.

- **Dec 31–Jan 14** Establish baseline comparisons, CLI foundation, evidence semantics and independent evaluation design.
- **Jan 15–29 · Day 30** Demonstrate a synthetic implementation mismatch and correct control through the TypeScript adapter. Independently reproduce both before scaling the pilot.
- **Jan 30–Feb 28 · Day 60** Assess incremental detection, effort, usability and competitive value. Decide whether to expand, integrate existing tooling or narrow scope.
- **Mar 1–30 · Day 90** Harden validated workflows, prepare a technical evaluation and six-month options. Decide whether further investment is warranted.

## Delivery register

Dates are targets. The first two items are in discovery. Remaining items are planned. Link the implementation revision, test results, independent review and outstanding limitations here before marking an item accepted.

| ID | Pacific window | Deliverable and completion test |
|---|---|---|
| CORE-001 | Dec 31–Jan 14 | Map package ownership, build inputs, consumers and format versions. Identify drift with a downstream checkout and document rollback. |
| CORE-002 | Dec 31–Jan 14 | Test the contributor journey from a clean checkout. Document triage, proposals, review roles, private disclosure and starter tasks. |
| CORE-003 | Jan 7–Mar 30 | Versioning and release automation. Rehearse a clean build, compatibility matrix, release notes, migration and rollback without publishing. |
| CORE-004 | Dec 31–Feb 28 | Standalone CLI. Exercise init, check, replay, report and CI mode offline. Distinguish violations, incomplete runs and tool errors in machine-readable output and exit codes. |
| CORE-005 | Jan 7–29 | Model template and automated checks. Accept a complete example and reject a missing invariant, witness or expected result. |
| CORE-006 | Jan 15–29 | Deliver M4–M7 through the template. Reproduce each failure and recheck each guarded model. |
| CORE-007 | Dec 31–Jan 29 | Specify evidence v1, schema, canonical bytes, version negotiation and replay semantics. Publishable positive and negative fixtures must distinguish integrity, replay and exhaustive recheck. |
| CORE-008 | Jan 15–29 | TypeScript SDK. Run a typed consumer outside the source tree and compare results with CLI fixtures. |
| CORE-009 | Jan 30–Feb 28 | GitHub Action. Test model changes in sample pull requests with minimal permissions, pinned inputs and downloadable evidence. |
| CORE-010 | Conditional after validation | Only if the CLI workflow adds value and an MCP trial improves it, deliver an MCP server. Exercise scoped local check and replay from an agent client. Reject out-of-scope paths and enforce resource limits. |
| CORE-011 | Mar 1–30 feasibility only | Declarative authoring prototype. Define states, actions, guards and invariants. Compare reachable states and verdicts against hand-written Blood models. Reject ambiguous syntax. |
| CORE-012 | Mar 1–30 if warranted | Select additional models based on demonstrated demand and deliver in reviewable batches using CORE-005. |
| CORE-013 | Jan 7–Mar 30 | Evaluate Informal Trace Format (ITF) trace exchange early. Treat imports as unverified until replay. Independent interoperability review. A separate implementation consumes the fixture corpus, checks canonical bytes and reports replay coverage and discrepancies. Rerun on final additions. |
| CORE-014 | Mar 1–30 | Prepare a pinned Airlock Nine upgrade candidate. Require compatibility evidence, independent review and a tested rollback before adoption. |
| CORE-015 | Dec 31–Feb 28 | Freeze a reproducible four-way benchmark by Jan 14. Record pinned versions, budgets, setup, authoring and review effort. |
| CORE-016 | Jan 15–29 | Map model actions to synthetic TypeScript operations. Compare expected and observed state at each step, export replayable mismatches and report uncovered behavior. |
| CORE-017 | Jan 15–Feb 28 | Run a blinded 50-task pilot under CORE-015. Compare agent tests, property-based testing, Quint and Core against independent requirements. Report uncertainty and all failures. |
| CORE-018 | Jan 30–Mar 30 | Observe independent developers onboarding and replaying a failure. Record friction, comprehension and repeat use. Flag missing external evidence. |

## Model library

| Cohort | Models |
|---|---|
| Existing | M0 two-door airlock, M1 escrow release, M2 timelock expiry, M3 multisig authorization |
| First additions | M4 token vesting, M5 governance proposal lifecycle, M6 revision-bound deployment approval, M7 autonomous agent permissions |
| Demand-led | M8 treasury authorization, M9 emergency pause and recovery, M10 multi-agent approval workflows |
| Unnumbered backlog | Staking rewards, auctions, liquidity accounting, cross-chain messages, NFT allocation, collateral, airdrops and delegation |

Each entry needs a plain-language rule, formal model, assumptions, bounds, exclusions, failing teaching case, corrected guarded case, reproducible evidence for both and regression tests. A PASS concerns only the modeled rules within the explored domain. Incomplete exploration cannot establish PASS. A model generated by an agent needs separate comparison with the intended implementation. Core does not automatically verify deployed contracts.

## Stewardship

Core owns verification, Blood authoring, evidence, offline replay, the reference collection and developer interfaces. Preserve zero-dependency offline demos, pinned builds and existing golden vectors. Keep experimental chain work within the existing local and development network restrictions.

Propose format changes publicly with motivation, alternatives, compatibility impact, fixtures and migration steps. Maintainers record the decision and rationale after independent review. Keep old evidence readable or document a versioned migration and its limitations. Hold incompatible changes without guidance.

Weekly, triage issues and reviews, summarize work and aim to ship a substantive improvement. Every two weeks prepare a **What Could Possibly Go Wrong?** walkthrough covering a rule, failing trace, correction and replay instructions. Monthly, update this roadmap and release when justified. Quarterly, reassess research and direction. Report quiet periods honestly.

## Day 90 scorecard

Review on Jan 29, Feb 28 and Mar 30. Count only linked evidence. Unknown counts stay unknown.

| Measure | Target |
|---|---|
| Models and independently reproduced variants | M0–M7 with both variants independently reproduced. Expand on demand |
| Meaningful releases | Release when justified with release notes and verification evidence |
| Integrations | SDK and Action, MCP conditional on observed benefit |
| Outside participation | 5 distinct external contributors and 3 independent downstream projects, aspirational |
| Responsiveness | Median first substantive acknowledgement under 48 hours for public issues and PRs (see SECURITY.md for private reports), report sample size |
| Onboarding | Under 5 minutes from clean checkout with prerequisites to first replay |
| Reproducibility | 100% of required regressions passing, disclose skips |
| Breaking changes without migration guidance | Zero |

Longer-term candidates include editor integration, Rust and Python interfaces, Anchor-assisted modeling and cross-language evidence implementations. Explore AI permissions, billing, enterprise access, infrastructure rollbacks, robotics interlocks and distributed coordination as demand emerges.
