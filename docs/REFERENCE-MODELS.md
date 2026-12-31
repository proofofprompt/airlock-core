# Reference Models (`M0`–`M7`)

> Licensed under [CC-BY-4.0](../LICENSE-DOCS).

Mode A (`@al9/engine`) ships 16 freestanding, zero-import WebAssembly modules (`wasm32-unknown-unknown`, `--opt z`, `--max-memory=67108864`) compiled via pinned Blood `v0.0.24` + `wasi-sdk-35.0` implementing `M0`–`M7`. Reference models `M4`–`M7` are additionally packaged under `models/` following the `al9.model-package.v1` template with canonical WASM-generated `al9.evidence-bundle.v1` evidence bundles and 100% parity cross-checks against `models/reference-explorer.mjs`. Each model is provided in two variants:
- **`guarded`**: Enforces the required safety guards and exhaustively passes (`PASS`).
- **`teaching`**: Omits a specific safety guard to demonstrate deterministic shortest counterexample discovery (`FAIL`) and independent step replay.

> **Mandatory Scope Disclosure:** Every reference model (`M0`–`M7`) is a **synthetic finite-state abstraction**. Passing finite-model verification does **not** audit deployed Solana bytecode, account loading, CPIs, transaction scheduling, or integer overflow widths.

---

## 1. Summary Table

All 16 compiled modules are pinned in `packages/engine/dist/models-manifest.json` (`manifestDigest`: `421b48410198e0b473bdad0bd2e6a4080614472eabde7c61fdefb39aa781f385`) and total `416.6 KiB` (`426.6 KB`) gzipped:

| Model Key | Model | Variant | Expected Verdict | States / Edges / `maxStateDepth` (`rawVerifyDepth`) | Witness / Reachability Summary | Raw | Gzip-9 |
|---|---|---|---|---|---|---:|---:|
| `m0-guarded` | M0 · Two-Door Airlock | `guarded` | `PASS` | `3` / `4` / `1` (`2`) | Exhaustive safe over `{00, 10, 01}`; interlock prevents `11`. | `66,006 B` | `24.8 KiB` |
| `m0-teaching` | M0 · Two-Door Airlock | `teaching` | `FAIL` | `4` / `6` / `2` (`2`) | `M0_MUTUAL_EXCLUSION`, depth `2`: `open_inner → open_outer` (`00 → 10 → 11`). | `66,004 B` | `24.8 KiB` |
| `m1-guarded` | M1 · Escrow Release | `guarded` | `PASS` | `4` / `3` / `2` (`2`) | Exhaustive safe; both full release `(0,2,0,T,F)` and full refund `(0,0,2,F,T)` reachable. | `68,345 B` | `25.7 KiB` |
| `m1-teaching` | M1 · Escrow Release | `teaching` | `FAIL` | `5` / `4` / `2` (`2`) | `M1_MUTUAL_EXCLUSION`, depth `2`: `release_one → refund_remaining`. | `68,345 B` | `25.7 KiB` |
| `m2-guarded` | M2 · Timelock Expiry | `guarded` | `PASS` | `50` / `94` / `8` (`8`) | Exhaustive safe; exact unlock, extended unlock, and rotated authority `B` reachable. | `72,838 B` | `27.0 KiB` |
| `m2-teaching` | M2 · Timelock Expiry | `teaching` | `FAIL` | `13` / `16` / `2` (`1`) | `M2_UNLOCK_TIME`, depth `1`: `withdraw_by_A` at `slot 0 < unlockSlot 2`; subsequent ticks never erase violation. | `72,836 B` | `27.0 KiB` |
| `m3-guarded` | M3 · 2-of-3 Multisig | `guarded` | `PASS` | `80` / `120` / `5` (`5`) | Exhaustive safe; epoch-0 execution, post-rotation execution with `D`, and cancellation reachable. | `75,677 B` | `28.0 KiB` |
| `m3-teaching` | M3 · 2-of-3 Multisig | `teaching` | `FAIL` | `229` / `302` / `5` (`4`) | `M3_QUALIFYING_QUORUM`, depth `4`: `approve_A → approve_B → rotate_replace_A → execute` (`0` epoch-1 qualifying approvals). | `75,677 B` | `28.0 KiB` |
| `m4-guarded` | M4 · Token Vesting | `guarded` | `PASS` | `30` / `42` / `7` (`7`) | Exhaustive safe; enforces cliff (`slot >= 1`) and freezes vested cap at revocation. | `67,420 B` | `25.5 KiB` |
| `m4-teaching` | M4 · Token Vesting | `teaching` | `FAIL` | `16` / `17` / `4` (`3`) | `M4_VESTING_CAP`, depth `3`: `revoke → tick → claim_one` (post-revocation claim exceeds frozen cap `0`). | `67,420 B` | `25.5 KiB` |
| `m5-guarded` | M5 · Governance Proposal Lifecycle | `guarded` | `PASS` | `12` / `13` / `5` (`5`) | Exhaustive safe; cancellation clears `queuedFlag` and blocks execution. | `70,508 B` | `26.3 KiB` |
| `m5-teaching` | M5 · Governance Proposal Lifecycle | `teaching` | `FAIL` | `14` / `14` / `6` (`6`) | `M5_NO_EXECUTE_CANCELLED`, depth `6`: `open_voting → cast_vote → cast_vote → close_and_queue → cancel → execute`. | `70,291 B` | `26.1 KiB` |
| `m6-guarded` | M6 · Revision-Bound Deployment Approval | `guarded` | `PASS` | `6` / `6` / `3` (`3`) | Exhaustive safe; `edit_to_rev2` invalidates prior `rev1` approval before deployment. | `68,456 B` | `25.5 KiB` |
| `m6-teaching` | M6 · Revision-Bound Deployment Approval | `teaching` | `FAIL` | `8` / `8` / `3` (`3`) | `M6_REVISION_BOUND_APPROVAL`, depth `3`: `approve_rev1 → edit_to_rev2 → deploy` (deploys `rev2` under stale `rev1` approval). | `68,456 B` | `25.5 KiB` |
| `m7-guarded` | M7 · Autonomous Agent Permissions | `guarded` | `PASS` | `10` / `15` / `3` (`3`) | Exhaustive safe; `narrow_revoke_privileged` invalidates cached grants immediately. | `67,931 B` | `25.5 KiB` |
| `m7-teaching` | M7 · Autonomous Agent Permissions | `teaching` | `FAIL` | `14` / `18` / `4` (`3`) | `M7_ACTIVE_SCOPE_ONLY`, depth `3`: `cache_privileged_grant → narrow_revoke_privileged → exec_privileged_tool`. | `68,937 B` | `25.5 KiB` |

---

## 2. Detailed Model Specifications

### M0 · Two-Door Airlock (`m0-guarded`, `m0-teaching`)
- **State Domain:** Two booleans `inner ∈ {false, true}`, `outer ∈ {false, true}` (initial `inner = false, outer = false`, code `"00"`).
- **Actions (deterministic order):** `open_inner`, `open_outer`, `close_inner`, `close_outer`.
- **Invariant (`M0_MUTUAL_EXCLUSION`):** `!(inner && outer)` — both doors must never be simultaneously open.
- **Guarded vs. Teaching:** `m0-guarded` requires `!outer` before `open_inner` and `!inner` before `open_outer`. `m0-teaching` omits the interlock guard, yielding shortest counterexample `open_inner → open_outer` (`00 → 10 → 11`).
- **Assumptions & Exclusions:** Calibration model with atomic single-door actuation; omits physical pressure sensors, mechanical latch timing, and actuator faults.

### M1 · Escrow Release (`m1-guarded`, `m1-teaching`)
- **State Domain:** Bounded 2-unit funded escrow tracking `remainingUnits ∈ {0..2}`, `releasedUnits ∈ {0..2}`, `refundedUnits ∈ {0..2}`, `releaseStarted ∈ {false, true}`, `refundStarted ∈ {false, true}`.
- **Transitions:** `release_one`, `release_remaining`, `refund_remaining` (terminal once `remainingUnits == 0`).
- **Invariant (`M1_MUTUAL_EXCLUSION`):** Release and refund are mutually exclusive — a funded escrow cannot both release units to the beneficiary and refund units to the depositor.
- **Guarded vs. Teaching:** `m1-guarded` blocks `refund_remaining` once `releaseStarted` is true (and vice versa), while keeping both full release and full refund reachable. `m1-teaching` omits the cross-branch guard, allowing `release_one → refund_remaining`.
- **Assumptions & Exclusions:** Models a strictly mutually exclusive release/refund specification; explicitly excludes protocols that intentionally refund an unfilled remainder after partial release, as well as SPL token accounts, CPIs, and integer widths.

### M2 · Timelock Expiry (`m2-guarded`, `m2-teaching`)
- **State Domain:** Discrete monotonic `slot ∈ {0..4}` (initial `0`), `unlockSlot ∈ {2..4}` (initial `2`), active authority `∈ {A, B}`, plus an immutable withdrawal event snapshot (`withdrawnSlot`, `withdrawnUnlockSlot`, `withdrawnActor`, `withdrawnAuthority`) recorded on withdrawal.
- **Transitions:** `tick` (advances `slot`), `extend_unlock`, `rotate_authority`, `withdraw_by_A`, `withdraw_by_B`.
- **Invariant (`M2_UNLOCK_TIME`):** Any recorded withdrawal must satisfy `withdrawnSlot >= withdrawnUnlockSlot` and `withdrawnActor == withdrawnAuthority`. Because the withdrawal snapshot is frozen, subsequent `tick` actions can never erase an early-withdrawal violation.
- **Guarded vs. Teaching:** `m2-guarded` enforces `slot >= unlockSlot` and authority match before withdrawal. `m2-teaching` omits the `slot >= unlockSlot` check, allowing `withdraw_by_A` immediately at `slot 0 < unlockSlot 2` (depth `1`).
- **Assumptions & Exclusions:** Finite 5-slot horizon; abstracts away Solana `Clock` sysvar drift, rent exemption, and CPI side effects.

### M3 · 2-of-3 Multisig (`m3-guarded`, `m3-teaching`)
- **State Domain:** Single live proposal with `status ∈ {Live, Cancelled, Executed}`, initial active signer set `{A, B, C}` in membership epoch `0`, at most one signer rotation replacing any one of `A`, `B`, or `C` with `D` in epoch `1` (`{B, C, D}`, `{A, C, D}`, or `{A, B, D}`), per-signer approval epoch tracking (`voteEpochA..D ∈ {null, 0, 1}`), and a frozen execution-time snapshot (`execEpoch`, `execMembersMask`, `execVoteA..D`) for independent quorum recomputation.
- **Transitions:** Signer approvals (`approve_A`, `approve_B`, `approve_C`, `approve_D`), signer rotations (`rotate_replace_A`, `rotate_replace_B`, `rotate_replace_C`), `cancel`, and `execute`.
- **Invariant (`M3_QUALIFYING_QUORUM`):** Execution requires at least `2` **qualifying approvals**, where an approval qualifies if and only if **both** conditions hold at execution time:
  1. The signer belongs to the **current active signer set** (`execMembersMask`), **and**
  2. The approval was recorded in the **current membership epoch** (`voteEpoch == execEpoch`).
- **Guarded vs. Teaching:**
  - `m3-guarded` clears **all** prior-epoch approvals upon rotation (including approvals from retained active members) and requires `qualifyingVotes >= 2` to execute (`PASS`, `80` states, `120` transitions; epoch-0 execution, post-rotation execution with fresh epoch-1 approvals, and cancellation all remain reachable).
  - `m3-teaching` retains epoch-0 approvals across rotation and checks only the raw stored approval count (`rawStoredVotes >= 2`). This yields the shortest depth-4 counterexample `approve_A → approve_B → rotate_replace_A → execute` (`FAIL`, `229` states, `302` transitions): after `rotate_replace_A`, the active signer set is `{B, C, D}` in epoch `1` with **2 stored approvals** (`A@0`, `B@0`), **1 historical approver who retains active membership** (`B`), and **0 current-epoch qualifying approvals** (`0 < 2`), violating `M3_QUALIFYING_QUORUM`.
- **Assumptions & Exclusions:** Single proposal without concurrent proposal queues, dynamic threshold changes, PDA derivation, or CPI side effects.

---

## 3. Dual Depth Reporting & Independent Replay

- **Dual Depth (`maxStateDepth` vs. `rawVerifyDepth`):** Official `pkg/verify 0.1.0` (`space.blood:699`) updates `Graph.depth` on revisit edges, reporting `2` on `m0-guarded` even though every reachable state has shortest-path depth `<= 1`. Mode A reports both `maxStateDepth` and `rawVerifyDepth` explicitly.
- **Independent Witness Replay:** Any `FAIL` witness is replayed independently of the exploration driver by instantiating the pinned WASM module and stepping through `model_step(stateId, actionId)` and `model_check_state(stateId)` from `Step 0` to the violating state.
- **Parity Verification:** All 8 WASM modules (both the native bounded-edge BFS driver and direct `pkg/verify 0.1.0` `try_explore`) are regression-tested for 100% state-count, edge-count, depth, and witness parity against independent Python and JavaScript BFS reference oracles (`npm run test:engine`).

---

## 4. Reference Model Packages (`M4`–`M7`, `al9.model-package.v1`)

> **Compiled WASM Status (`M4`–`M7`):** All 8 `M4`–`M7` modules are compiled through the pinned Blood `v0.0.24` + `wasi-sdk-35.0` pipeline into freestanding zero-import WebAssembly binaries (`packages/engine/dist/models/m{4..7}-{guarded,teaching}.wasm`, `--opt z`, `--max-memory=67108864`, 9 `al9-engine-v1` exports). Each package's `evidence/{guarded,teaching}.evidence.json` bundle is generated directly from the compiled `.wasm` module and passes `tools/model-template/validate-model.mjs --require-replay` (`PASS_RECHECKED` for guarded; `REPLAY_VERIFIED` + `SHORTEST_PATH_CONFIRMED` for teaching), with 100% behavioral parity against `models/reference-explorer.mjs` (`npm run test:models`).

### Compiled WASM Digests (`M4`–`M7`)

| Model Key | Package Dir | Verdict | Raw Bytes | Gzip-9 Bytes | SHA-256 |
|---|---|---|---:|---:|---|
| `m4-guarded` | `models/m4-token-vesting` | `PASS` | `67,420` | `26,103` | `42d192f2a845f8fa0f6fb98178d17c5f092980d4be86e3f4be72f6208bb9ccb3` |
| `m4-teaching` | `models/m4-token-vesting` | `FAIL` | `67,420` | `26,102` | `b800acfc7e824611def0ec0d56e7c7d5ff81d6f2b7e104c6bd7e8590d24a5214` |
| `m5-guarded` | `models/m5-governance-lifecycle` | `PASS` | `70,508` | `26,886` | `d9a2d61b429b2e2f9608d66d2d186780a6d02118e06e6c9360ff397e0fe02afe` |
| `m5-teaching` | `models/m5-governance-lifecycle` | `FAIL` | `70,291` | `26,744` | `10337fe8eb88dcbc6aa0097562ed58ec20adb10c998e355711dd6046a9601450` |
| `m6-guarded` | `models/m6-revision-deployment-approval` | `PASS` | `68,456` | `26,151` | `ef638e036234870727d72dfb90f613aff5c1aa4d28d67a8c412efc0e968d503f` |
| `m6-teaching` | `models/m6-revision-deployment-approval` | `FAIL` | `68,456` | `26,153` | `4c91263222e18457b7029feabbd710f5eb498237556d04cb65ffc9e07c31b8d0` |
| `m7-guarded` | `models/m7-agent-permissions` | `PASS` | `67,931` | `26,113` | `15e8dcbb72ff3b53beafb98b11dc15c90f90ed0b2fc5620e516afe1d46c15069` |
| `m7-teaching` | `models/m7-agent-permissions` | `FAIL` | `68,937` | `26,162` | `f781000afb3c6d62564bcb93624c4a81aad4253d76afa5d3779ff148d829821f` |

### Detailed Model Specifications (`M4`–`M7`)

#### M4 · Token Vesting (`models/m4-token-vesting`)
- **Plain-Language Rule:** Beneficiary cannot claim tokens before cliff slot and cumulative claimed tokens must never exceed vested entitlement after revocation.
- **State Domain:** `slot ∈ {0..3}` (initial `0`, cliff at `slot = 1`), `claimed ∈ {0..3}`, `revoked ∈ {false, true}`, `vestedAtRevocation ∈ {null, 0..3}`, `claimedBeforeCliff ∈ {false, true}`.
- **Actions (deterministic order):** `revoke`, `tick`, `claim_one`.
- **Invariant (`M4_VESTING_CAP`):** `!claimedBeforeCliff && claimed <= (revoked ? vestedAtRevocation : vestedAt(slot))`.
- **Guarded vs. Teaching:** `guarded` freezes claimable entitlement at `vestedAtRevocation` upon `revoke` (`PASS`, `30` states / `42` edges / depth `7`). `teaching` ignores `revoked` when checking claim eligibility, yielding shortest counterexample `revoke → tick → claim_one` (depth `3`).

#### M5 · Governance Proposal Lifecycle (`models/m5-governance-lifecycle`)
- **Plain-Language Rule:** A governance proposal may execute only once, after voting closes with quorum met, and never after cancellation or expiration.
- **State Domain:** `phase ∈ {Pending, Voting, Queued, Executed, Cancelled, Expired}` (initial `Pending`), `votes ∈ {0..2}` (quorum `2`), `queuedFlag`, `cancelled`, `expired`, `executed`, `execCount ∈ {0..2}`.
- **Actions (deterministic order):** `open_voting`, `cast_vote`, `close_and_queue`, `cancel`, `expire_queued`, `execute`.
- **Invariant (`M5_NO_EXECUTE_CANCELLED`):** `(!executed || (!cancelled && !expired && votes >= 2)) && execCount <= 1`.
- **Guarded vs. Teaching:** `guarded` clears `queuedFlag` on `cancel` and requires `phase == Queued && !cancelled && !expired && execCount == 0` to execute (`PASS`, `12` states / `13` edges / depth `5`). `teaching` leaves `queuedFlag = true` after `cancel`, yielding shortest counterexample `open_voting → cast_vote → cast_vote → close_and_queue → cancel → execute` (depth `6`).

#### M6 · Revision-Bound Deployment Approval (`models/m6-revision-deployment-approval`)
- **Plain-Language Rule:** Production deployment of revision `R` requires an active approval bound specifically to revision `R`; editing/staging a new revision invalidates prior approvals.
- **State Domain:** `stagedRevision ∈ {1, 2}` (initial `1`), `approved ∈ {false, true}`, `approvedRevision ∈ {null, 1, 2}`, `deployed ∈ {false, true}`, `deployedRevision ∈ {null, 1, 2}`.
- **Actions (deterministic order):** `approve_rev1`, `approve_rev2`, `edit_to_rev2`, `deploy`.
- **Invariant (`M6_REVISION_BOUND_APPROVAL`):** `!deployed || (approved && deployedRevision == approvedRevision)`.
- **Guarded vs. Teaching:** `guarded` clears `approved` and `approvedRevision` on `edit_to_rev2` and enforces `approvedRevision == stagedRevision` on `deploy` (`PASS`, `6` states / `6` edges / depth `3`). `teaching` retains stale `rev1` approval across `edit_to_rev2`, yielding shortest counterexample `approve_rev1 → edit_to_rev2 → deploy` (depth `3`).

#### M7 · Autonomous Agent Permissions (`models/m7-agent-permissions`)
- **Plain-Language Rule:** An autonomous agent may execute a privileged tool action only if the tool is in its active session allowlist and has not been revoked/narrowed.
- **State Domain:** `allowRead`, `allowPrivileged`, `cachedPrivilegedGrant`, `scopeRevoked`, `readActionExecuted`, `privilegedActionExecuted` (all booleans; initial `allowRead = true`, `allowPrivileged = true`, others `false`).
- **Actions (deterministic order):** `cache_privileged_grant`, `narrow_revoke_privileged`, `exec_read_tool`, `exec_privileged_tool`.
- **Invariant (`M7_ACTIVE_SCOPE_ONLY`):** `!privilegedActionExecuted || (allowPrivileged && !scopeRevoked)`.
- **Guarded vs. Teaching:** `guarded` clears `cachedPrivilegedGrant` on `narrow_revoke_privileged` and requires `allowPrivileged && !scopeRevoked` on `exec_privileged_tool` (`PASS`, `10` states / `15` edges / depth `3`). `teaching` leaves `cachedPrivilegedGrant = true` active after narrowing and honors it on `exec_privileged_tool`, yielding shortest counterexample `cache_privileged_grant → narrow_revoke_privileged → exec_privileged_tool` (depth `3`).
