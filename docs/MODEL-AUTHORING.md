# Model Authoring Guide (Blood `v0.0.24` + `pkg/verify 0.1.0`)

> Licensed under [CC-BY-4.0](../LICENSE-DOCS).

This guide documents the authoring contract for finite-state models executed in Mode B (`@al9/authoring`) on pinned **Blood `v0.0.24`** (`41b020de0f8213cccfbd1d538d937ca0eb4b9c1a`) with unmodified **`std`** (`387` files) and **`pkg/verify 0.1.0`** (`17` files) packed in `AL9VFS1`.

---

## 1. Execution Model: BIR Bytecode VM (Not In-Browser AOT WASM)

Mode B compiles user-authored `.blood` source through the real Blood K2 frontend and BIR lowerer/linker and executes it in Blood's program-mode **BIR Bytecode VM (`blood.eval.eval_run`)**.

- In-browser ahead-of-time `.wasm` emission is **not supported** (`blood.drive.main` requires POSIX `dladdr` and external native `clang`/`wasm-ld`).
- Authored models stay strictly in local memory with zero automatic network uploads.
- For models requiring `10,000–100,000` states, compile ahead-of-time via Mode A (`packages/engine/scripts/build.sh`).

---

## 2. File Header, Metadata Directives & Entrypoint Contract

Each Mode B module declares a `namespace` and a zero-argument `pub fn run() -> str` entrypoint returning a canonical JSON verdict envelope:

```blood
// @model-id: my-vault-model
// @title: My Vault Model (Guarded)
// @variant: guarded
// @domain: paused ∈ {false, true}, balance ∈ {0..2}
// @assumption: Single atomic step per transaction; bounded 2-unit domain.
// @exclusion: Abstract finite-state model only; does not audit deployed bytecode.
// @invariant: no_withdraw_when_paused :: !withdrew_while_paused
// @actions: withdraw, pause, unpause
namespace my_vault_model;

pub fn run() -> str {
    // Run verification and return canonical JSON string
    "..."
}
```

`inspectBloodSource()` (`packages/authoring/src/model-inspector.js`) parses these `@` header comments directly from source text with zero hardcoded model tables.

### Canonical `pub fn run() -> str` JSON Output

```json
{
  "model": "Airlock",
  "variant": "buggy",
  "verdict": "FAIL",
  "proofKind": "Violated",
  "terminationReason": "VIOLATION",
  "discoveredStates": 4,
  "examinedEdges": 6,
  "maxStateDepth": 2,
  "rawVerifyDepth": 2,
  "exhausted": false,
  "witness": {
    "invariant": "no_both_open",
    "actions": ["open_inner", "open_outer"],
    "states": [
      { "inner": false, "outer": false },
      { "inner": true, "outer": false },
      { "inner": true, "outer": true }
    ]
  }
}
```

- On `PASS` or `INCONCLUSIVE`, `"witness"` MUST be `null` (never fabricated).
- On `INCONCLUSIVE`, set `"proofKind": "Bounded"` and `"terminationReason"` to `"MAX_STATES"`, `"MAX_EDGES"`, or `"MAX_DEPTH"`.
- On `FAIL`, `states.length` MUST equal `actions.length + 1` (`states[0]` is initial state; `states[i + 1]` follows `actions[i]`).

---

## 3. Implementing `verify.Model<S, A>` and `verify.Named<A>`

Define finite state and action types using `@derive(Eq, Hash, Copy, Show)` for states and `@derive(Eq, Copy, Show)` for actions:

```blood
@derive(Eq, Hash, Copy, Show)
pub struct DoorState {
    pub inner: bool,
    pub outer: bool,
}

@derive(Eq, Copy, Show)
pub enum DoorAction {
    OpenInner,
    OpenOuter,
    CloseInner,
    CloseOuter,
}

@derive(Copy)
pub struct DoorModel {
    pub guarded: bool,
}

impl verify.Named<DoorAction> for DoorModel {
    fn action_name(_m: DoorModel, a: DoorAction) -> str {
        match a {
            .OpenInner => "open_inner",
            .OpenOuter => "open_outer",
            .CloseInner => "close_inner",
            .CloseOuter => "close_outer",
        }
    }
}

impl verify.Model<DoorState, DoorAction> for DoorModel {
    fn init(_m: DoorModel, mut out: Vec<DoorState>) {
        out.push(DoorState { inner: false, outer: false })
    }

    fn actions(m: DoorModel, s: DoorState, mut out: Vec<DoorAction>) {
        if step_door(m, s, .OpenInner) is .Some { out.push(.OpenInner) }
        // Push enabled actions in deterministic order
    }

    fn step(m: DoorModel, s: DoorState, a: DoorAction) -> Option<DoorState> {
        step_door(m, s, a)
    }

    fn check(_m: DoorModel, s: DoorState, mut broken: Vec<verify.FailureId>) {
        if s.inner && s.outer {
            broken.push(verify.FailureId.invariant(
                "airlock_breach",
                verify.FailureKind.Custom("no_both_open")
            ))
        }
    }
}
```

### Direct `pkg/verify 0.1.0` Exploration (Small/Sparse Models `<= 1,000` States)

```blood
let sp = verify.spec<DoorModel, DoorState, DoorAction>(m)
let opts = verify.ExploreOptions {
    name: "airlock_safe",
    max_states: Option.Some(2000u64),
    max_depth: Option.Some(256u64),
    deadlock: false,
}
let found = sp.try_explore(opts)
```

### Bounded-Edge BFS Driver Pattern (Denser Graphs)

`packages/authoring/templates/bounded-edge-template.blood` provides a pre-admission bounded-edge BFS driver over the exact same `verify.Model<S, A>` trait:
- Checks `edges >= max_edges`, `states.len() >= max_states`, and `d >= max_depth` **before admitting** each transition.
- Omits `Space.edges` retention, reducing BIR VM steps by `6.64×` on dense bounded graphs (`25,965` vs `172,509` steps at `max_edges = 60` on a `50×8` graph) and AOT WASM memory by `2.71×` (`7.75 MiB` vs `21.00 MiB` at `100k` states / `1M` edges).

### Starter Templates
`@al9/authoring` includes 7 starter templates under `packages/authoring/templates/`:
`airlock-safe.blood`, `airlock-buggy.blood`, `escrow-safe.blood`, `escrow-buggy.blood`, `timelock-safe.blood`, `timelock-buggy.blood`, and `bounded-edge-template.blood`.

---

## 4. Operational Limits, Quirks & Stack Cliff

| Limit / Property | Operational Default | Hard Ceiling / Behavior |
|---|---|---|
| **Source UTF-8 Size** | `262,144 B` (`256 KiB`) | Pre-flight rejection in `< 1 ms` → `ERROR / SOURCE_SIZE_LIMIT_EXCEEDED` |
| **Max Reachable States** | `2,000` (`<= 1,000` fast envelope) | Hard max `5,000` (`10,000` exceeds `64 MiB` logical VM cap) |
| **Max Examined Edges** | `10,000` | Enforced via bounded-edge driver + host defense-in-depth |
| **Max Depth** | `256` | Hard max `1,024` |
| **BIR VM Steps (`maxSteps`)** | `5,000,000` | Hard max `50,000,000` → `INCONCLUSIVE / STEP_BUDGET_EXHAUSTED` |
| **BIR VM Memory (`maxBytes`)** | `16 MiB` logical (`~367 MiB` physical VFS) | Hard max `64 MiB` logical (`6.00×` logical-to-physical amplification) |
| **BIR VM Allocations (`maxAllocs`)** | `250,000` | Hard max `1,000,000` |
| **Wall-Time Timeout** | `25,000 ms` (VFS) / `5,000 ms` (standalone) | Main-thread `worker.terminate()` → `INCONCLUSIVE / WALL_TIME_TIMEOUT` |

### Known `pkg/verify 0.1.0` & Blood `v0.0.24` Nuances
1. **Revisit-Edge Depth Inflation (`space.blood:699`):** `pkg/verify 0.1.0` updates `Graph.depth` on revisit edges. Compute true `maxStateDepth` from shortest-path trace lengths and report both `maxStateDepth` and `rawVerifyDepth`.
2. **No Native `ExploreOptions.max_edges`:** Use the bounded-edge BFS driver when bounding edge count.
3. **Typed Integer Literals:** Use explicit integer suffixes (`0u64`, `1u8`, `256u64`) and `.to_u64()` / `.to_u32()` conversions.
4. **Expression Nesting Stack Cliff (`72 → 80..96`):** `browser-compiler.wasm` uses a `1 MiB` `--stack-first` stack. Nesting `<= 72` passes; `80..96` traps cleanly (`ERROR / STACK_OVERFLOW_OR_OOB_TRAP`) with automatic worker recycling; `>= 128` is caught by Blood's parser depth guard (`COMPILE_ERROR`). Keep expression and `if`/`match` nesting `<= 32` levels.
