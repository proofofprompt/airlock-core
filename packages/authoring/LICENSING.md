# Licensing & Redistribution Verification (`@al9/authoring`)

- **Package:** `packages/authoring/` (Airlock Browser-Native Blood Authoring Runtime)
- **Package License:** **Apache License, Version 2.0** (original JavaScript runtime, templates, build scripts, and Blood compiler wrapper). Bundled/compiled upstream Blood `v0.0.24` (`MIT`) and `wasi-sdk-35.0` (`Apache-2.0 WITH LLVM-exception`) artifacts carry full third-party attribution in [`THIRD-PARTY-NOTICES.txt`](./THIRD-PARTY-NOTICES.txt).
- **Redistribution Verdict:** **`CLEARED FOR BROWSER REDISTRIBUTION`** (100% permissive open-source licenses across `@al9/authoring` and all core zero-dependency browser/Node packages; zero copyleft / GPL / AGPL / proprietary restrictions in this bundle; full third-party notices bundled in [`THIRD-PARTY-NOTICES.txt`](./THIRD-PARTY-NOTICES.txt); see repository root `THIRD-PARTY-NOTICES.txt` § 5 for optional non-bundled Node.js Solana client dependencies).

---

## 1. Distributed Binary & Data Artifacts Inventory

| Artifact | Format | Contents | SHA-256 | Applicable Licenses |
|---|---|---|---|---|
| `dist/browser-compiler.wasm` | Freestanding `wasm32-unknown-unknown` (`--opt 3`, `0` host imports, `0` C stubs) | Blood `v0.0.24` K2 frontend, BIR lowerer/linker, `blood.eval` VM, `browser_compiler` wrapper; compiled/linked via `wasi-sdk-35.0` | `macos-arm64`: `07ccfe85b996051dd418d94426f9c3518293e40fc48eb09aee9a7a3e382d61ee`; `linux-x86_64` (canonical): `06f09d912c19a837b752021e4b00aec2f7db0e39ad0a62c50ffe2b405a3b85ff` | Blood `v0.0.24` (`MIT`), Blood embedded notices (musl `MIT`, jsdiff `BSD-3-Clause`, OpenCode `MIT`, Zmij `MIT`, Dragonbox `Apache-2.0 WITH LLVM-exception`), `wasi-sdk-35.0` (`Apache-2.0 WITH LLVM-exception` / `MIT` / `BSD`) |
| `dist/stdlib-verify-v0.0.24.vfs` | `AL9VFS1` binary pack (`404` unmodified `.blood` files) | `387` unmodified Blood `v0.0.24` `std` files + `17` unmodified `pkg/verify 0.1.0` files | `8cdaba3c28836fafe4186f1ca9e7dce1fffc8a480545c66f5b21f8694967e5df` (bit-for-bit identical across `macos-arm64` & `linux-x86_64`) | Blood `v0.0.24` (`MIT`), Unicode License V3 (`std/unicode.blood`, `std/url/idna/data.blood`), Zstandard (`BSD`), libdeflate (`MIT`), FDLIBM (`LicenseRef-FDLIBM`), Zmij (`MIT`), Dragonbox (`Apache-2.0 WITH LLVM-exception`) |

---

## 2. Upstream License Verification Record

### 2.1 Blood `v0.0.24` (`41b020de0f8213cccfbd1d538d937ca0eb4b9c1a`)
- **Verified Source Files:** `upstream-blood/LICENSE`, `upstream-blood/UNICODE-LICENSE.txt`, `upstream-blood/THIRD-PARTY-NOTICES.md`.
- **Primary License:** **MIT License**, `Copyright (c) 2026 Anomaly`.
- **Scope:** Covers the Blood compiler (`compiler/`), standard library (`std/`, 387 non-test files), `pkg/verify 0.1.0` (17 non-test files), and workspace packages (`pkg/core`, `pkg/diff`, `pkg/binfmt`).
- **Obligations:** Include the MIT copyright notice and permission notice in all copies or substantial portions of the software (satisfied by shipping [`THIRD-PARTY-NOTICES.txt`](./THIRD-PARTY-NOTICES.txt) alongside the browser assets and serving it at `/THIRD-PARTY-NOTICES.txt`).
- **Transitive Notices in `std` & `compiler`:** Verified directly from upstream `THIRD-PARTY-NOTICES.md`. Every component embedded in `std/` or `compiler/` (Unicode V3, Zstandard BSD, libdeflate MIT, musl MIT, FDLIBM permissive notice, Zmij MIT, Dragonbox Apache-2.0 with LLVM Exception, jsdiff BSD-3-Clause, OpenCode MIT) is permissive and reproduced verbatim in [`THIRD-PARTY-NOTICES.txt`](./THIRD-PARTY-NOTICES.txt).

### 2.2 `wasi-sdk-35.0` (`35.0+m`)
- **Verified Version Metadata:** `wasi-sdk-35.0/VERSION` (`clang 23.1.6-wasi-sdk`, `LLD 23.1.6`, `llvm 5b10d2d74929`, `wasi-libc 1b72a152edb3`).
- **Primary License:** **Apache License, Version 2.0 with LLVM Exceptions** (LLVM, Clang, LLD, compiler-rt) plus permissive **MIT / BSD-2-Clause / BSD-3-Clause** notices for `wasi-libc`.
- **Freestanding Target Clarification:** `browser-compiler.wasm` targets `wasm32-unknown-unknown --emit cdylib` with `0` host imports and `0` C stubs (no `wasi_snapshot_preview1` imports and no `wasi-libc` host syscalls linked). Even if LLVM compiler-rt runtime intrinsics are embedded into object output, the **LLVM Exception to Apache 2.0** explicitly permits binary redistribution without Sections 4(a)/(b)/(d) obligations, and we additionally include the full Apache-2.0 + LLVM Exception + wasi-sdk attribution in [`THIRD-PARTY-NOTICES.txt`](./THIRD-PARTY-NOTICES.txt) as defense-in-depth.

---

## 3. Deployment Checklist for Web Hosts

1. Serve `THIRD-PARTY-NOTICES.txt` at the Studio root with `Content-Type: text/plain; charset=utf-8`.
2. Link to `THIRD-PARTY-NOTICES.txt` in the Mode B installer disclosure and Studio footer / about modal.
3. Preserve unmodified SHA-256 digests pinned in [`dist/authoring-manifest.json`](./dist/authoring-manifest.json) whenever deploying `browser-compiler.wasm` and `stdlib-verify-v0.0.24.vfs`.
4. Do **not** modify upstream `std` or `pkg/verify` files inside `stdlib-verify-v0.0.24.vfs` without updating modification notices per Apache-2.0 §4(b) and re-running the verification suite.
