# Browser Integration & Compatibility Matrix

> Licensed under [CC-BY-4.0](../LICENSE-DOCS).

Airlock Core packages are pure ES modules designed to integrate cleanly into static web applications, Service Workers, and dedicated Web Workers with **zero `COOP`/`COEP` headers** and **zero `SharedArrayBuffer` usage**.

---

## 1. Web Worker Integration & Cancellation

### Mode A (`@al9/engine`)
- Instantiate `EngineClient` with a dedicated ES module Web Worker backed by `createWorkerMessageHandler()`.
- Always enforce wall-time deadlines (`5,000 ms` default) and user cancellations from the main thread via immediate `worker.terminate()`, discarding any late message whose `runId` does not match the active run.
- Automatically recycle the Mode A worker if linear memory exceeds `16 MiB` (`16,777,216 B`) or after any fault, cancellation, or timeout.
- Total Mode A payload across all 8 curated `.wasm` modules is `~211 KiB` (`~216 KB`) gzipped (`24.8–28.0 KiB` each), suitable for automatic Tier-1 Service Worker precaching.

### Mode B (`@al9/authoring`)
- **Never** preload Mode B on landing pages or mobile devices. Mode B requires an explicit desktop opt-in download (`11.05 MB` gzip combined: `8.26 MB` `browser-compiler.wasm` + `2.79 MB` `stdlib-verify-v0.0.24.vfs`).
- Use `AuthoringClient` to stream download progress, verify WebCrypto SHA-256 digests against `authoring-manifest.json`, and atomically commit to Cache Storage (`NOT_INSTALLED → DOWNLOADING → VERIFYING → OFFLINE_READY`).
- Automatically recycle the Mode B worker after any trap, timeout, cancellation, or clean run exceeding `400 MiB` (VFS) / `64 MiB` (standalone), because WebAssembly linear memory cannot shrink without worker disposal.

### Zero `COOP`/`COEP` Requirement
Neither Mode A nor Mode B uses `SharedArrayBuffer` or cross-origin isolated timers. Standard static hosting headers (`application/wasm` for `.wasm`, `application/octet-stream` for `.vfs`, `Cache-Control: no-cache` for manifests) are sufficient.

---

## 2. Mobile & Low-Memory Gating Policy

Call `detectAuthoringCapabilities()` (`packages/authoring/src/capabilities.js`) before offering Mode B:

- **Mode A (Curated WASM):** Enabled on desktop and mobile viewports (layout verified at `360×800` and `200%` zoom). Requires WebAssembly core, ES module Web Workers, and `crypto.subtle`.
- **Mode B (Desktop Authoring):** Blocked with `DESKTOP_REQUIRED` on:
  - Viewports `< 768px` (`MOBILE_VIEWPORT`)
  - Touch/mobile device profiles (`MOBILE_DEVICE`)
  - Devices reporting `< 4 GiB` `navigator.deviceMemory` (`LOW_DEVICE_MEMORY`)
  - Browsers missing WebAssembly SIMD128, Bulk Memory, or BigInt64 (`MISSING_REQUIRED_FEATURES`)

Mode B's `328–581 MiB` linear memory footprint and `11.05 MB` gzip payload are unsuitable for mobile browsers; mobile users should be routed cleanly to Mode A.

---

## 3. Measured Browser Compatibility Matrix (6 Desktop Cells)

All `6/6` desktop cells below were directly measured against the pinned `--opt 3` `browser-compiler.wasm` (`07ccfe85...`, `0` host imports, `0` C stubs) and `stdlib-verify-v0.0.24.vfs` (`8cdaba3c...`, `404` files) **without `COOP`/`COEP` headers** (`crossOriginIsolated: false`, `sharedArrayBuffer: false`), including offline warm reloads verified under hard server shutdown (`ECONNREFUSED`, `0` network requests):

| Cell | OS & Architecture | Browser Engine & Version | Status | Cold Init | Reference VFS Eval | Peak WASM Linear Mem | Offline `ECONNREFUSED` Reload | Console / Page Errors |
|---|---|---|---:|---:|---:|---:|---:|---:|
| `macos/chromium` | macOS `27.2.1` (`arm64`, M1 Pro) | Chromium `161.0.8219.4` | **PASS** | `124.6 ms` | `5,233.4 ms` | `317.75 MiB` | **PASS** (`0` req) | `0` / `0` |
| `macos/firefox` | macOS `27.2.1` (`arm64`, M1 Pro) | Firefox `162.0.1` | **PASS** | `6,044 ms` | `8,616 ms` | `317.75 MiB` | **PASS** (`0` req) | `0` / `0` |
| `macos/webkit` | macOS `27.2.1` (`arm64`, M1 Pro) | WebKit `27.2` | **PASS** | `114 ms` | `4,804 ms` | `317.75 MiB` | **PASS** (`0` req) | `0` / `0` |
| `linux/chromium` | Ubuntu `24.04.5 LTS` (`aarch64`, Docker `--network=none`) | Chromium `161.0.8219.4` | **PASS** | `169.8 ms` | `5,904.2 ms` | `317.75 MiB` | **PASS** (`0` req) | `0` / `0` |
| `linux/firefox` | Ubuntu `24.04.5 LTS` (`aarch64`, Docker `--network=none`) | Firefox `162.0.1` | **PASS** | `598 ms` | `7,612 ms` | `317.75 MiB` | **PASS** (`0` req) | `0` / `0` |
| `linux/webkit` | Ubuntu `24.04.5 LTS` (`aarch64`, Docker `--network=none`) | WebKit `27.2` | **PASS** | `214 ms` | `5,665 ms` | `317.75 MiB` | **PASS** (`0` req) | `0` / `0` |

### Cross-Cell Determinism & Portability Results
- **Bit-Identical Canonical Digests:** `7/7` authoring verification cases and `3/3` compiler diagnostic cases produced `1` unique RFC 8785 SHA-256 digest across all `6/6` desktop cells (`0` differences).
- **Cross-OS / Cross-Browser Witness Portability:** `60/60` exported witnesses verified cleanly across engines and operating systems (`12/12` intra-macOS, `12/12` intra-Linux, `18/18` macOS → Linux, `18/18` Linux → macOS).
- **Tamper Rejection:** `18/18` tampered evidence artifacts were rejected across all 6 cells.
- **Memory Reporting:** Firefox and WebKit do not expose non-standard `performance.memory`; Airlock Core reads WASM linear memory directly from `WebAssembly.Memory.buffer.byteLength`.

---

## 4. Explicitly Untested Platforms (Not Inferred)

> **Non-Inference Disclosure:** Compatibility on untested platforms is **never** inferred from the 6-cell macOS `arm64` / Linux `aarch64` matrix above.

| Platform | Measurement Status | Policy |
|---|---|---|
| **Desktop Windows (Chromium / Firefox / Edge)** | **Untested** | Standard WebAssembly + Web Worker + Service Worker APIs are used, but Windows has not been directly measured and is not claimed as verified. |
| **Bare-Metal `x86_64` Linux** | **Untested** (Linux browser matrix ran in `aarch64` Ubuntu `24.04.5` container) | Not claimed as browser-verified until measured on `x86_64` desktop runners. |
| **Mobile Hardware (iOS Safari / Android Chrome)** | **Untested on real mobile hardware** | Mode A is enabled on mobile (`~211 KiB` / `~216 KB` gzip WASMs). Mode B is explicitly gated off on mobile (`DESKTOP_REQUIRED`). |
