# Reference Models (`M0`–`M3`)

> Licensed under [CC-BY-4.0](../LICENSE-DOCS).

Mode A (`@al9/engine`) ships 8 freestanding, zero-import WebAssembly modules (`wasm32-unknown-unknown`, `--opt z`, `--max-memory=67108864`) implementing 4 finite-state protocol models. Each model is provided in two variants:
- **`guarded`**: Enforces the required safety guards and exhaustively passes (`PASS`).
- **`teaching`**: Omits a specific safety guard to demonstrate deterministic shortest counterexample discovery (`FAIL`) and independent WASM step replay.

> **Mandatory Scope Disclosure:** Every reference model (`M0`–`M3`) is a **synthetic finite-state abstraction**. Passing finite-model verification does **not** audit deployed Solana bytecode, account loading, CPIs, transaction scheduling, or integer overflow widths.

---

## 1. Summary Table

All 8 compiled modules are pinned in `packages/engine/dist/models-manifest.json` (`manifestDigest`: `25486c8d37767e41c6423c9e4c3bf3b2d9d2c96fc5cbb8ea460172fd3c267c40`) and total `210.2 KiB` (`215.2 KB`) gzipped:

| Model Key | Model | Variant | Expected Verdict | States / Edges / `maxStateDepth` (`rawVerifyDepth`) | Witness / Reachability Summary | Gzip-9 |
|---|---|---|---|---|---|---:|
| `m0-guarded` | M0 · Two-Door Airlock | `guarded` | `PASS` | `3` / `4` / `1` (`2`) | Exhaustive safe over `{00, 10, 01}`; interlock prevents `11`. | `24.9 KiB` |
| `m0-teaching` | M0 · Two-Door Airlock | `teaching` | `FAIL` | `4` / `6` / `2` (`2`) | `M0_MUTUAL_EXCLUSION`, depth `2`: `open_inner → open_outer` (`00 → 10 → 11`). | `24.9 KiB` |
| `m1-guarded` | M1 · Escrow Release | `guarded` | `PASS` | `4` / `3` / `2` (`2`) | Exhaustive safe; both full release `(0,2,0,T,F)` and full refund `(0,0,2,F,T)` reachable. | `25.7 KiB` |
| `m1-teaching` | M1 · Escrow Release | `teaching` | `FAIL` | `5` / `4` / `2` (`2`) | `M1_MUTUAL_EXCLUSION`, depth `2`: `release_one → refund_remaining`. | `25.7 KiB` |
| `m2-guarded` | M2 · Timelock Expiry | `guarded` | `PASS` | `50` / `94` / `8` (`8`) | Exhaustive safe; exact unlock, extended unlock, and rotated authority `B` reachable. | `26.8 KiB` |
| `m2-teaching` | M2 · Timelock Expiry | `teaching` | `FAIL` | `13` / `16` / `2` (`1`) | `M2_UNLOCK_TIME`, depth `1`: `withdraw_by_A` at `slot 0 < unlockSlot 2`; subsequent ticks never erase violation. | `26.8 KiB` |
| `m3-guarded` | M3 · 2-of-3 Multisig | `guarded` | `PASS` | `80` / `120` / `5` (`5`) | Exhaustive safe; epoch-0 execution, post-rotation execution with `D`, and cancellation reachable. | `27.7 KiB` |
| `m3-teaching` | M3 · 2-of-3 Multisig | `teaching` | `FAIL` | `229` / `302` / `5` (`4`) | `M3_QUALIFYING_QUORUM`, depth `4`: `approve_A → approve_B → rotate_replace_A → execute` (`0` epoch-1 qualifying approvals). | `27.7 KiB` |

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
