# System Architecture

> Licensed under [CC-BY-4.0](../LICENSE-DOCS).

Airlock Core is a zero-dependency finite-state verification engine, browser-native Blood authoring runtime, canonical evidence/replay library, and deterministic snapshot/Merkle toolkit, paired with optional experimental Solana Devnet attestation programs. Every core verification and replay workflow runs locally in Node.js (v22+) or a modern browser with **zero wallets**, **zero backend compute**, and **zero `COOP`/`COEP` headers**.

---

## 1. Dual-Mode Verification Architecture

Airlock Core separates verification into two explicit execution modes sharing one canonical evidence format (`al9.evidence-bundle.v1`) and one non-false-pass verdict discipline:

```text
┌────────────────────────────────────────────────────────────────────────────┐
│                           Airlock Core Libraries                           │
│                  (Zero-Dependency Pure ES Modules, Node/Web)               │
├─────────────────────────────────────┬──────────────────────────────────────┤
│     MODE A: Curated Precompiled     │    MODE B: Desktop Blood Authoring   │
│           (@al9/engine)             │          (@al9/authoring)            │
│                                     │                                      │
│ • 16 freestanding wasm32 modules    │ • browser-compiler.wasm (--opt 3)    │
│   (M0–M7 guarded & teaching)        │ • stdlib-verify-v0.0.24.vfs (404 f)  │
│ • 24.8–28.0 KiB gzip each           │ • 11.05 MB gzip combined (opt-in)    │
│ • 0 host imports, 64 MiB max mem    │ • 0 host imports, 0 C stubs          │
│ • Up to 100k states / 1M edges      │ • 1,000–5,000 state BIR VM envelope  │
│ • Desktop + Mobile + Node 22+       │ • Desktop-only (mobile gated off)    │
│ • Dedicated Web Worker (al9-w-v1)   │ • Dedicated Web Worker + recycling   │
├─────────────────────────────────────┴──────────────────────────────────────┤
│              Shared Evidence & Replay Engine (@al9/evidence)               │
│ • Strict RFC 8259 JSON parser (1 MiB cap, duplicate-key & surrogate guard) │
│ • RFC 8785 JCS canonicalization + SHA-256 (WebCrypto / node:crypto)        │
│ • Volatile telemetry strictly excluded from deterministic digests          │
│ • Independent WASM step replay (Mode A) & local recompilation (Mode B)     │
├─────────────────────────────────────┬──────────────────────────────────────┤
│  Optional Solana Registry (Devnet)  │   Snapshot & Eligibility (Local)     │
│  solana/programs/airlock_registry/  │  packages/snapshots/ + merkle_drop   │
│                                     │                                      │
│ • Read-only finalized Devnet lookup │ • Deterministic Merkle v1 generator  │
│ • Zero wallet required              │ • 100% local in-memory lookup        │
│ • Commits canonical digests ONLY    │ • 7 distinct UI states               │
│ • audited: false / Devnet ONLY      │ • Synthetic test mint ONLY           │
└─────────────────────────────────────┴──────────────────────────────────────┘
```

### Key Architectural Distinctions

1. **BIR Bytecode VM vs. AOT WebAssembly (No In-Browser AOT `.wasm` Emission):**
   - **Mode A (`@al9/engine`)** compiles curated models ahead-of-time using pinned Blood `v0.0.24` and `wasi-sdk-35.0` into freestanding `wasm32-unknown-unknown` modules (`--opt z`, `--max-memory=67108864`).
   - **Mode B (`@al9/authoring`)** does **not** emit `.wasm` binaries in the browser. Blood `v0.0.24`'s native AOT driver (`blood.drive.main`) requires POSIX `dladdr` and external native `clang`/`wasm-ld` binaries, making in-browser AOT `.wasm` emission **NO-GO**. Instead, Mode B compiles user-authored `.blood` source through the real Blood K2 frontend and BIR lowerer/linker and executes it inside Blood's program-mode **BIR Bytecode VM (`blood.eval.eval_run`)** over unmodified `std` (`387` files) and `pkg/verify 0.1.0` (`17` files).
2. **Zero-Import Freestanding WebAssembly:**
   - All 8 Mode A WASM modules and the Mode B `browser-compiler.wasm` declare **`0` host imports** (`WebAssembly.Module.imports(mod).length === 0`) and `0` C stubs.
   - Mode A modules expose the unified `al9-engine-v1` ABI (`memory`, `blood_alloc`, `blood_free`, `model_root`, `model_metadata`, `model_verify_run`, `model_step`, `model_check_state`, `model_actions_mask`).
3. **Zero `COOP`/`COEP` Requirement:**
   - Neither Mode A nor Mode B uses `SharedArrayBuffer`. Applications integrating Airlock Core do not require cross-origin isolation headers (`Cross-Origin-Opener-Policy` / `Cross-Origin-Embedder-Policy`).
4. **Worker Isolation & Non-Blocking Cancellation:**
   - In browsers, verification executes inside dedicated ES module Web Workers.
   - Cancellation and wall-time timeouts are enforced from the main thread via immediate `worker.terminate()` paired with monotonic `runId` late-message discard.

---

## 2. Verdict Discipline & Six Mandatory Safety Invariants

Both Mode A and Mode B enforce six non-false-pass invariants:

1. **Interrupted runs cannot `PASS`:** Active cancellation produces `CANCELLED`.
2. **Incomplete runs cannot `PASS`:** State, edge, depth, step, memory, allocation, or wall-time exhaustion produces `INCONCLUSIVE`.
3. **Resource traps cannot `PASS`:** WASM linear-memory OOM, stack-cliff traps (`depth 80–96`), or missing/tampered artifacts produce `ERROR`.
4. **Compilation failure is distinct from counterexample:** Syntax, type, unbound-name, and parser-depth errors produce `COMPILE_ERROR` — never verification `FAIL`.
5. **No fabricated witnesses:** `witness` is strictly `null` on `PASS`, `INCONCLUSIVE`, `ERROR`, `COMPILE_ERROR`, and `CANCELLED`.
6. **Three distinct verification claims are never conflated:**
   - **Independent Replay (`REPLAY_VERIFIED`)** — confirms a witness trace transitions step-by-step from the initial state to a violating state under the matching build.
   - **Shortest-Path Confirmation (`SHORTEST_PATH_CONFIRMED`)** — requires a separate BFS exploration confirming no shorter violating path exists.
   - **On-Chain Digest Commitment (`ON_CHAIN_COMMITTED`)** — confirms an on-chain PDA stores matching canonical digests (`establishesModelTruth: false`).

---

## 3. Abstract Model vs. Implementation vs. Deployed Bytecode

Airlock Core operates strictly on **bounded finite-state abstractions**:

- **Abstract Model:** A finite transition system `(S, A, init, actions, step, check)` defined in Blood over explicit bounded domains.
- **Implementation:** The Blood source code and compiled WASM/BIR artifacts executing BFS exploration and step replay.
- **Deployed Bytecode:** Production smart-contract binaries (e.g., Solana BPF/SBF ELF programs) executing against real account state, CPIs, rent, compute budgets, and transaction scheduling.

A `PASS` verdict verifies only the **abstract model** within its declared finite bounds and assumptions. It never certifies or audits deployed smart-contract bytecode.

---

## 4. Optional Solana & Snapshot Separation

- **Zero Wallet Requirement for Verification:** Mode A verification, Mode B authoring, evidence export/replay, Devnet `airlock_registry` read-only inspection, and local snapshot eligibility checks require zero wallet connections and zero transaction signatures.
- **Privacy-Preserving Local Lookup:** `@airlock-nine/snapshots` downloads the same public snapshot for all visitors, verifies SHA-256 and Merkle Format v1 (`al9.merkle.v1`) roots locally, and evaluates queried addresses 100% in memory (`0` network requests containing the address, `0` storage writes).
- **Experimental Status:** Both `airlock_registry` and `airlock_merkle_drop` declare `audited: false` and `mainnetAuthorized: false` and are restricted to Localnet and Solana Devnet.
