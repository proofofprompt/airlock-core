#!/usr/bin/env bash
set -euo pipefail

CAP_BYTES="${MAX_WASM_MEMORY:-67108864}"

if [[ -n "${WASM_LD_BIN:-}" ]]; then
  REAL_LD="$WASM_LD_BIN"
elif [[ -n "${WASI_SDK_DIR:-}" ]]; then
  REAL_LD="$WASI_SDK_DIR/bin/wasm-ld"
else
  BASE_TMP="${TMPDIR:-/tmp}"
  CACHE_ROOT="${AIRLOCK_TOOLCHAIN_CACHE:-${BASE_TMP%/}/airlock-core-toolchains}"
  REAL_LD="$(find "$CACHE_ROOT" -maxdepth 4 -path '*/bin/wasm-ld' \( -type f -o -type l \) 2>/dev/null | while read -r p; do [[ -x "$p" ]] && echo "$p" && break; done || true)"
fi

if [[ -z "${REAL_LD:-}" || ! -x "$REAL_LD" ]]; then
  echo "error: wasm-ld not found or not executable${REAL_LD:+ at: $REAL_LD}" >&2
  echo "hint: run 'bash scripts/fetch-toolchains.sh' or set WASI_SDK_DIR / WASM_LD_BIN to a wasi-sdk-35.0 installation." >&2
  exit 1
fi

if [[ "$CAP_BYTES" == "0" || "$CAP_BYTES" == "none" ]]; then
  exec "$REAL_LD" "$@"
else
  exec "$REAL_LD" "$@" "--max-memory=${CAP_BYTES}"
fi
