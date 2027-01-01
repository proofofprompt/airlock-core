---
name: Onboarding & clean-checkout friction report
about: Report clean-checkout timing, platform compatibility, or documentation friction (Path A / B / C)
title: "[ONBOARDING] "
labels: reproducibility, area:docs
---

> **Why this matters:** Airlock Core targets `< 5 minutes` from a clean checkout (with prerequisites) to first M3 counterexample and independent replay, and reports platform compatibility **only** for directly measured environments.
>
> **Security notice:** Do **not** include secrets, tokens, or vulnerability reports here. Follow `SECURITY.md` for private security disclosure.

## 1. Measured Environment
- **OS & kernel** (e.g., `uname -srm` or Windows build):
- **CPU / Architecture** (e.g., `arm64`, `x86_64`, RAM if running Path C):
- **Shell** (e.g., `zsh`, `bash`, PowerShell, WSL2):
- **Node.js version** (`node -v`):
- **Python version** (`python3 --version`, if applicable):
- **Repository commit SHA** (`git rev-parse HEAD`):

## 2. Validation Path & Measured Timings
- **Path attempted:**
  - [ ] Path A — Offline CLI demos (`npm run demo`, `npm run demo:m3`)
  - [ ] Path B — Offline artifact validation (`npm run validate:artifacts`)
  - [ ] Path C — Full source rebuild (`scripts/fetch-toolchains.sh`, `packages/authoring/scripts/build.sh`, `npm run test:authoring`)
- **Exact command(s) run:**
  ```bash
  ```
- **Measured wall-clock time** (e.g., `time npm run demo:m3`):
- **Outcome:**
  - [ ] Passed cleanly
  - [ ] Passed with confusing UX or doc mismatch
  - [ ] Failed / blocked

## 3. Friction Details & Error Output
- **What step was unclear, slow, or failed?**
- **Exact terminal output / error message** (redact any local usernames or sensitive paths):
  ```text
  ```

## 4. Suggested Improvement (Optional)
- Link any affected doc or script (e.g., `README.md`, `CONTRIBUTING.md`, `docs/QUICKSTART.md`, `scripts/validate-artifacts.sh`):
