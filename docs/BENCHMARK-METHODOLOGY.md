# Benchmark Methodology & Empirical Resource Envelopes

> Licensed under [CC-BY-4.0](../LICENSE-DOCS).

All performance and memory figures in Airlock Core strictly separate **Mode A (Precompiled AOT WASM)** from **Mode B (In-Browser BIR Bytecode VM)**, and strictly separate **Native**, **Node.js**, and **Browser** execution environments.

---

## 1. Reference Measurement Hardware & Environments

Unless noted otherwise, reference measurements were collected on:
- **macOS Desktop Reference Host:** Apple M1 Pro (10 CPUs, 16 GiB RAM), macOS `27.2.1` (`arm64`), Node.js `v22.20.0`, Chromium `161.0.8219.4`, Firefox `162.0.1`, WebKit `27.2`.
- **Linux Container Reference Host:** Ubuntu `24.04.5 LTS` (`aarch64`, Docker `--network=none`), Chromium `161.0.8219.4`, Firefox `162.0.1`, WebKit `27.2`.

> **Environment Separation Rule:** Measurements from Native CLI toolchains, Node.js WebAssembly runtimes, and Browser Web Workers are never mixed into a single headline metric. Untested architectures (`x86_64` bare-metal Linux, Windows, mobile SoCs) are not inferred.

---

## 2. Mode A — Curated Precompiled AOT WASM (`@al9/engine`)

Mode A compiles Blood `v0.0.24` models ahead-of-time to freestanding `wasm32-unknown-unknown` (`--opt z`, `--max-memory=67108864`, `0` host imports).

### Node.js & Browser Worker Measurements (AOT WASM)

| Workload | Driver | Environment | Measured Wall Time | Peak WASM Linear Memory | Notes |
|---|---|---|---:|---:|---|
| `M0`–`M3` curated models (`3`–`229` states) | `bounded_bfs.blood` / `pkg/verify 0.1.0` | Node.js v22 & Browser Worker | `< 5 ms` | `1.31–1.38 MiB` (`21–22` WASM pages, incl. `1 MiB` stack) | Deterministic zero-diff parity with Python/JS oracles |
| `100,000` states / `1,000,000` edges (compact) | `bounded_bfs.blood` (no `Space.edges`) | Node.js v22 / Browser Worker | `19.3–25.8 ms` | `7.75 MiB` (`14.75 MiB` compact full graph) | `2.71×` lower memory than `pkg/verify` `Space.edges` (`21.00 MiB`) |
| `100,000` states (`64 B` wide state) | `pkg/verify 0.1.0` | Node.js v22 / Browser Worker | `< 30 ms` | `39.75 MiB` | Within `64 MiB` hard linker cap |
| `200,000` states / `1,600,000` edges | Exhaustive AOT WASM | Node.js v22 / Browser Worker | `41.8 ms` | `48.75 MiB` | Operational default capped at `100k` states / `1M` edges |
| Bounded edge halt (`maxEdges = 5,000` on `100k × B=16`) | `bounded_bfs.blood` | Node.js v22 / Browser Worker | `0.8 ms` | `1.31 MiB` | Pre-admission halt; host post-check alone OOMs under `16 MiB` cap |
| Cancellation & UI responsiveness (sustained compute) | Dedicated Web Worker (`worker.terminate()`) | Browser (Chromium) | `0.0 ms` terminate / `0.1 ms` UI ready | Recycled `> 16 MiB` | Max `requestAnimationFrame` gap `16.67–16.8 ms` (60 FPS) |

### Mode A Memory & Worker Recycling Behavior
- Hard compile-time linker ceiling: `--max-memory=67108864` (`64 MiB`, `1024` pages). Out-of-memory allocations (e.g., `70 MiB` or `500k × B=10`) trap cleanly as `ERROR / WASM_OOM_OR_TRAP`.
- `25` consecutive worker recycle cycles measured `+8.3 KiB` JS heap delta after GC (`0` memory leaks).

---

## 3. Mode B — Browser-Native Blood BIR Bytecode VM (`@al9/authoring`)

Mode B runs the Blood `v0.0.24` K2 compiler (`browser-compiler.wasm`, `--opt 3`, `0` host imports) and `blood.eval` BIR Bytecode VM over the 404-file `AL9VFS1` pack (`387 std` + `17 pkg/verify 0.1.0`).

### Browser Measurements (6-Cell Desktop Matrix, Cold vs. Warm Worker)

| Workload / Metric | Environment | Measured Wall Time | Peak WASM Linear Memory | Notes |
|---|---|---:|---:|---|
| Reference VFS compile + eval (`p1_vault_safe`) | Browser — macOS Chromium `161` | `5,233.4 ms` (cold init `124.6 ms`) | `317.75 MiB` | `--opt 3` is `1.54×` faster than `--opt z` (`~7.0–7.6 s`) |
| Reference VFS compile + eval (`p1_vault_safe`) | Browser — macOS WebKit `27.2` | `4,804 ms` (cold init `114 ms`) | `317.75 MiB` | Zero console/page errors; offline `ECONNREFUSED` PASS |
| Reference VFS compile + eval (`p1_vault_safe`) | Browser — macOS Firefox `162` | `8,616 ms` (cold init `6,044 ms`) | `317.75 MiB` | Zero console/page errors; offline `ECONNREFUSED` PASS |
| Reference VFS compile + eval (`p1_vault_safe`) | Browser — Linux `aarch64` Chromium / WebKit / Firefox | `5,904.2 ms` / `5,665 ms` / `7,612 ms` | `317.75 MiB` | Docker `--network=none`; bit-identical digests across all 6 cells |
| Warm persistent worker reuse (6 consecutive runs) | Browser Worker (Chromium) | `5.93 s → 4.50 s` (`~24%` faster) | `327.94–332.6 MiB` (`0 B` leaked) | Recycled automatically above `400 MiB` VFS or on fault |
| `1,000` DAG states (full VFS BIR) | Browser Worker (Chromium) | `4.48–6.44 s` (`1.45M` BIR steps) | `332.6 MiB` | Fast interactive envelope (`<= 1,000` states) |
| `5,000` DAG states (full VFS BIR) | Browser Worker (Chromium) | `5.59–7.47 s` | `580.8 MiB` | Hard upper state limit (`hardMaxStates = 5,000`) |
| `10,000` DAG states (full VFS BIR) | Browser Worker (Chromium) | **UNREACHABLE** | `706.4 MiB` | Traps at `VM byte cap spent (67108864)` (`INCONCLUSIVE`) |

### Node.js & Native Comparisons (Mode B)
- **Native Blood CLI (`blood 0.0.24` native binary):** Used offline for ahead-of-time Mode A compilation (`packages/engine/scripts/build.sh`) and Mode B compiler/VFS builds (`packages/authoring/scripts/build.sh`). Native execution is not comparable to in-browser BIR interpretation and is never reported as browser performance.
- **Node.js v22 (`packages/authoring/test/run-tests.mjs`):** Executes the exact same `browser-compiler.wasm` + `stdlib-verify-v0.0.24.vfs` artifacts under V8 WebAssembly for deterministic CI regression testing (30 tests covering verdicts, diagnostics, bounded-edge `6.64×` step reduction, `~18.4×` source-to-memory amplification, and `72 → 80..96` stack cliff recovery).

### Mode B Memory Amplification & Recycling Behavior
- **Exact `6.00×` BIR VM Amplification:** Measured across `1 / 4 / 16 / 64 MiB` logical `maxBytes` caps: `16 MiB` logical VM budget maps to `97.31 MiB` physical WASM memory (standalone) or `367.06 MiB` physical WASM memory (with full 404-file VFS loaded).
- **Source Amplification:** `~18.4×` source-to-WASM-memory amplification (`64 KiB → 2.63 MiB`, `1024 KiB → 19.81 MiB`), motivating the `256 KiB` pre-flight UTF-8 source cap.
- **Worker Recycling:** Because WASM linear memory cannot shrink without disposing the instance, `AuthoringClient` recycles the worker above `400 MiB` (VFS) / `64 MiB` (standalone) and after any trap, timeout, or cancellation (`20` recycle cycles measured `+36.2 KiB` JS heap delta).

---

## 4. Reproducible Measurement Protocol

To reproduce local timings cleanly:
1. Run `npm run test:engine` and `npm run test:evidence` on Node.js `>= 22.0.0` to verify Mode A timings and deterministic digests.
2. Separate volatile observations (`solveMs`, `memoryAfterBytes`) from deterministic verification digests — Airlock Core guarantees `nonDeterministicObservation` never affects `bundleDigest`.
3. When reporting new benchmark numbers, always record: (a) Mode A vs Mode B, (b) Native vs Node.js vs Browser + exact version, (c) CPU/RAM/OS/arch, (d) cold vs warm worker state, and (e) peak `WebAssembly.Memory.buffer.byteLength`.
