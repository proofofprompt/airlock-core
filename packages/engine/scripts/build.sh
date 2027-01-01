#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENGINE_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$ENGINE_ROOT/../.." && pwd)"
FETCH_TOOLCHAINS="$REPO_ROOT/scripts/fetch-toolchains.sh"
WASM_LD_WRAP="$SCRIPT_DIR/wasm-ld-capped.sh"

chmod +x "$WASM_LD_WRAP"

# Acquire pinned Blood v0.0.24 + wasi-sdk-35.0 outside the Git repo unless explicitly provided
if [[ -z "${BLOOD_BIN:-}" || -z "${WASI_SDK_DIR:-}" ]]; then
  if [[ ! -f "$FETCH_TOOLCHAINS" ]]; then
    echo "error: toolchain fetcher not found at: $FETCH_TOOLCHAINS" >&2
    exit 1
  fi
  eval "$(bash "$FETCH_TOOLCHAINS" --print-env)"
fi

if [[ ! -x "${BLOOD_BIN:-}" ]]; then
  echo "error: Blood v0.0.24 binary not found at: ${BLOOD_BIN:-<unset>}" >&2
  echo "hint: run 'bash scripts/fetch-toolchains.sh' or set BLOOD_BIN=/path/to/blood (v0.0.24)" >&2
  exit 1
fi
if [[ ! -x "${WASI_SDK_DIR:-}/bin/clang" || ! -x "${WASI_SDK_DIR:-}/bin/wasm-ld" ]]; then
  echo "error: wasi-sdk-35.0 toolchain not found at: ${WASI_SDK_DIR:-<unset>}" >&2
  echo "hint: run 'bash scripts/fetch-toolchains.sh' or set WASI_SDK_DIR=/path/to/wasi-sdk-35.0" >&2
  exit 1
fi

# Always place ephemeral Blood caches outside the git repo
BASE_TMP="${TMPDIR:-/tmp}"
TOOLCHAIN_CACHE="${AIRLOCK_TOOLCHAIN_CACHE:-${BASE_TMP%/}/airlock-core-toolchains}"
BLOOD_SEED_PKG_CACHE="${BLOOD_SEED_PKG_CACHE:-${TOOLCHAIN_CACHE}/pkgs}"
RUN_CACHE="$(mktemp -d "${BASE_TMP%/}/al9-engine-cache.XXXXXX")"
trap 'rm -rf "$RUN_CACHE"' EXIT

mkdir -p "$BLOOD_SEED_PKG_CACHE" "$RUN_CACHE/pkgs" "$RUN_CACHE/xdg/blood/objs" "$RUN_CACHE/tmp" "$RUN_CACHE/db"

# Seed pinned pkg/verify (blake3:aba798d9...) into the shared outside-Git package cache if not present
VERIFY_HASH="aba798d9b2015ce8b0b00bd7c4b261c4eb4dce4e5ebe5681493b44d6226e4b0a"
if [[ ! -d "$BLOOD_SEED_PKG_CACHE/$VERIFY_HASH" ]] || ! ls "$BLOOD_SEED_PKG_CACHE"/.ws-* >/dev/null 2>&1; then
  echo "=== [0/4] Seeding pinned pkg/verify 0.1.0 into $BLOOD_SEED_PKG_CACHE ==="
  (
    cd "$ENGINE_ROOT/blood"
    BLOOD_TOOLCHAIN=local \
    BLOOD_OBJ_CACHE=0 \
    BLOOD_DB="$RUN_CACHE/seed-db" \
    BLOOD_PKG_CACHE="$BLOOD_SEED_PKG_CACHE" \
    XDG_CACHE_HOME="$RUN_CACHE/xdg" \
    TMPDIR="$RUN_CACHE/tmp" \
      "$BLOOD_BIN" pkg fetch
  )
fi

cp -R "$BLOOD_SEED_PKG_CACHE/." "$RUN_CACHE/pkgs/"

export BLOOD_TOOLCHAIN=local
export BLOOD_OFFLINE=1
export BLOOD_OBJ_CACHE=0
export BLOOD_DB="$RUN_CACHE/db"
export BLOOD_PKG_CACHE="$RUN_CACHE/pkgs"
export XDG_CACHE_HOME="$RUN_CACHE/xdg"
export TMPDIR="$RUN_CACHE/tmp"

mkdir -p "$ENGINE_ROOT/dist/models"

cd "$ENGINE_ROOT/blood"

echo "=== [1/4] Verifying pinned Blood version ==="
"$BLOOD_BIN" --version

echo "=== [2/4] Running blood check, lint, and native unit tests (frozen offline) ==="
"$BLOOD_BIN" check --frozen
"$BLOOD_BIN" lint --frozen
"$BLOOD_BIN" test --frozen

echo "=== [3/4] Compiling 16 freestanding wasm32-unknown-unknown cdylib modules (--max-memory=67108864) ==="
MODELS=(
  "m0_guarded.root:m0-guarded.wasm"
  "m0_teaching.root:m0-teaching.wasm"
  "m1_guarded.root:m1-guarded.wasm"
  "m1_teaching.root:m1-teaching.wasm"
  "m2_guarded.root:m2-guarded.wasm"
  "m2_teaching.root:m2-teaching.wasm"
  "m3_guarded.root:m3-guarded.wasm"
  "m3_teaching.root:m3-teaching.wasm"
  "m4_guarded.root:m4-guarded.wasm"
  "m4_teaching.root:m4-teaching.wasm"
  "m5_guarded.root:m5-guarded.wasm"
  "m5_teaching.root:m5-teaching.wasm"
  "m6_guarded.root:m6-guarded.wasm"
  "m6_teaching.root:m6-teaching.wasm"
  "m7_guarded.root:m7-guarded.wasm"
  "m7_teaching.root:m7-teaching.wasm"
)

for pair in "${MODELS[@]}"; do
  entry="${pair%%:*}"
  outfile="${pair##*:}"
  echo "  -> $entry => dist/models/$outfile"
  WASI_SDK_DIR="$WASI_SDK_DIR" \
  MAX_WASM_MEMORY=67108864 \
  BLOOD_CC="$WASI_SDK_DIR/bin/clang" \
  BLOOD_WASM_LD="$WASM_LD_WRAP" \
    "$BLOOD_BIN" build "$entry" --frozen --opt z --emit cdylib --target wasm32-unknown-unknown \
    -o "$ENGINE_ROOT/dist/models/$outfile"
done

echo "=== [4/4] Generating versioned dist/models-manifest.json and SHA256SUMS ==="
cd "$ENGINE_ROOT"
node ./scripts/generate-manifest.mjs

sha256_list() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$@"
  else
    sha256sum "$@"
  fi
}

{
  sha256_list pins.json package.json blood/workspace.blood blood/package.lock
  sha256_list dist/models/*.wasm dist/models-manifest.json
  sha256_list src/*.js scripts/* reference/* test/*
} > SHA256SUMS

echo "=== Build complete ==="
ls -lh dist/models/ dist/models-manifest.json
