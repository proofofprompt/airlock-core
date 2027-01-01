# Known Limitations & Scope Boundaries

> Licensed under [CC-BY-4.0](../LICENSE-DOCS).

Airlock Core documents its engineering boundaries explicitly. Do not represent any limitation below as resolved until the underlying prerequisite has been completed and independently verified.

---

## 1. State-Space & Resource Bounds

- **Mode A (`@al9/engine`, Precompiled AOT WASM):** Default operational limits are `100,000` reachable states, `1,000,000` examined edges, `5,000 ms` wall-time deadline, and a hard compile-time `64 MiB` (`67,108,864 B`) WASM linear memory ceiling. Models exceeding these bounds halt as `INCONCLUSIVE` or `ERROR` — never `PASS`.
- **Mode B (`@al9/authoring`, BIR Bytecode VM):** Full 404-file `std` + `pkg/verify` compilation requires `~4.5–8.6 s` and `327.9–332.6 MiB` baseline linear memory on reference desktop hardware, scaling to `580.8 MiB` at `5,000` states. `10,000` states is unreachable (`VM byte cap spent (67108864)` at `706.4 MiB`).
- **Expression Nesting Stack Cliff (`72 → 80..96`):** `browser-compiler.wasm` uses a `1 MiB` `--stack-first` stack. Nesting depth `<= 72` succeeds; `80..96` traps cleanly (`ERROR / STACK_OVERFLOW_OR_OOB_TRAP`) and recycles the worker; `>= 128` is rejected by Blood's parser depth guard (`COMPILE_ERROR`).
- **Mobile Exclusion for Mode B:** Mode B requires an `11.05 MB` gzip download (`36.83 MiB` raw) and `328–581 MiB` RAM; mobile viewports (`< 768px`), touch devices, and `< 4 GiB` memory devices are gated off (`DESKTOP_REQUIRED`) and directed to Mode A.

---

## 2. No In-Browser AOT `.wasm` Emission (`NO-GO`)

- In-browser ahead-of-time `.wasm` emission (`blood.drive.main`) is **`NO-GO`** on Blood `v0.0.24` because the native driver depends on POSIX `dladdr` and external native `clang`/`wasm-ld` binaries.
- Mode B executes authored Blood models in Blood's **BIR Bytecode VM (`blood.eval.eval_run`)**. Larger models (`10,000–100,000` states) must be compiled ahead-of-time via Mode A (`packages/engine/scripts/build.sh`).

---

## 3. Blood Toolchain Pre-Alpha Maturity

- Airlock Core pins **Blood `v0.0.24`** (`41b020de0f8213cccfbd1d538d937ca0eb4b9c1a`) and **`pkg/verify 0.1.0`** (`blake3:aba798d9...`).
- Blood is a pre-alpha (`0.0.x`) language and compiler. Future upstream versions may introduce breaking syntax, stdlib, or `pkg/verify` API changes requiring re-pinning and full regression testing.
- **Mode B `macos-arm64` Path C `browser-compiler.wasm` Path Sensitivity:** Canonical bit-for-bit Mode B `.wasm` reproduction is pinned to `linux-x86_64` (`/tmp/airlock-core-toolchains/wasi-sdk-35.0-linux-x86_64`, SHA-256 `06f09d91...`). Because Blood `v0.0.24` (`clang_config_hash_files()`) folds the absolute path of `<WASI_DIR>/bin/clang.cfg` into ThinLTO shard keys and macOS assigns each user a unique `$TMPDIR` (`/var/folders/...`), local `macos-arm64` Path C rebuilds are self-deterministic per host (with identical non-`code` sections, `0` host imports, zero embedded host paths, and byte-exact `stdlib-verify-v0.0.24.vfs`) rather than cross-machine bit-identical to the historical `macos-arm64` reference digest (`07ccfe85...`). Mode A (`@al9/engine`, `M0`–`M7`) is unaffected and reproduces byte-identically.
- Known `pkg/verify 0.1.0` nuances — revisit-edge `Graph.depth` inflation (`space.blood:699`), `Space.edges` retention, and absence of native `ExploreOptions.max_edges` — are mitigated via dual-depth reporting (`maxStateDepth` + `rawVerifyDepth`) and the bounded-edge BFS driver (`bounded_bfs.blood` / `bounded-edge-template.blood`).

---

## 4. Non-Audit Disclaimer (Abstract Model vs. Deployed Bytecode)

- All curated models (`M0`–`M7`) and user-authored Mode B models are **bounded finite-state abstractions**.
- Passing finite-state verification proves only that the abstract transition system satisfies its declared invariants within its finite domain and assumptions.
- Finite-model verification does **not** audit deployed Solana BPF/SBF bytecode, Rust/Anchor account deserialization, PDA seed collisions, CPI reentrancy, compute-unit exhaustion, transaction scheduling, or integer overflow widths.
- On-chain `airlock_registry` commitments (`establishesModelTruth: false`) record canonical digests and signer identities only; they do not establish model truth or guarantee off-chain artifact availability.

---

## 5. Experimental Solana Programs & Mainnet Prohibition

- Both `solana/programs/airlock_registry` and `solana/programs/airlock_merkle_drop` explicitly declare **`audited: false`** and **`mainnetAuthorized: false`**.
- Neither program has undergone an external third-party smart-contract security audit. Deployment to `mainnet-beta` or handling real funds is prohibited.
- All snapshot fixtures under `packages/snapshots/` use a disposable Devnet SPL test mint (`AL9-SYNTH-TEST-S1`, `HX2GWvzQryx89kw1hNxjbqxReTtbgEBgxKKx82EEqEGR`) with zero monetary value.
- Public Solana Devnet RPC `requestAirdrop` returns `HTTP 410` (faucet closed on RPC); automated tests use localnet (`solana-test-validator`) and read-only finalized Devnet inspection.

---

## 6. Untested Platforms

- Direct browser verification covers `6/6` desktop cells: macOS `27.2.1` (`arm64`) and Ubuntu `24.04.5 LTS` (`aarch64` container) × Chromium, Firefox, WebKit.
- **Desktop Windows**, **bare-metal `x86_64` Linux** (browser harness), **iOS Safari**, and **Android Chrome** have not been directly measured on real hardware and are not claimed as verified.
