#!/usr/bin/env bash
set -euo pipefail

# Public pinned toolchain acquisition for airlock-core:
# - Blood v0.0.24 (commit 41b020de0f8213cccfbd1d538d937ca0eb4b9c1a)
# - wasi-sdk-35.0 (release wasi-sdk-35)
#
# Stores all downloads, extracted toolchains, and optional upstream source strictly
# outside the Git checkout under:
#   ${AIRLOCK_TOOLCHAIN_CACHE:-${TMPDIR:-/tmp}/airlock-core-toolchains}
#
# Usage:
#   bash scripts/fetch-toolchains.sh [--with-source] [--print-env]

BLOOD_VERSION="0.0.24"
BLOOD_TAG="v0.0.24"
BLOOD_COMMIT="41b020de0f8213cccfbd1d538d937ca0eb4b9c1a"
BLOOD_REPO_URL="https://github.com/anomalyco/blood.git"
BLOOD_RELEASE_BASE="https://github.com/anomalyco/blood/releases/download/${BLOOD_TAG}"

WASI_SDK_RELEASE_TAG="wasi-sdk-35"
WASI_SDK_DIR_NAME="wasi-sdk-35.0"
WASI_SDK_RELEASE_BASE="https://github.com/WebAssembly/wasi-sdk/releases/download/${WASI_SDK_RELEASE_TAG}"

WITH_SOURCE=0
PRINT_ENV=0

for arg in "$@"; do
  case "$arg" in
    --with-source)
      WITH_SOURCE=1
      ;;
    --print-env)
      PRINT_ENV=1
      ;;
    -h|--help)
      cat <<'EOF'
Usage: fetch-toolchains.sh [--with-source] [--print-env]

Downloads and SHA-256-verifies pinned Blood v0.0.24 and wasi-sdk-35.0 into:
  ${AIRLOCK_TOOLCHAIN_CACHE:-${TMPDIR:-/tmp}/airlock-core-toolchains}

Options:
  --with-source  Also clone pinned upstream Blood v0.0.24 source
                 (commit 41b020de0f8213cccfbd1d538d937ca0eb4b9c1a).
  --print-env    Print shell export statements for resolved toolchain paths.
EOF
      exit 0
      ;;
    *)
      echo "error: unknown option: $arg" >&2
      exit 1
      ;;
  esac
done

detect_platform() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"
  case "${os}:${arch}" in
    Linux:x86_64|Linux:amd64)
      echo "linux-x86_64"
      ;;
    Linux:aarch64|Linux:arm64)
      echo "linux-arm64"
      ;;
    Darwin:arm64|Darwin:aarch64)
      echo "macos-arm64"
      ;;
    *)
      echo "error: unsupported host platform: ${os} ${arch} (supported: linux-x86_64, linux-arm64, macos-arm64)" >&2
      exit 1
      ;;
  esac
}

sha256_file() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  else
    echo "error: neither sha256sum nor shasum found on PATH" >&2
    exit 1
  fi
}

verify_sha256() {
  local file="$1"
  local expected="$2"
  local actual
  actual="$(sha256_file "$file")"
  if [[ "$actual" != "$expected" ]]; then
    echo "error: SHA-256 mismatch for $file" >&2
    echo "  expected: $expected" >&2
    echo "  actual:   $actual" >&2
    return 1
  fi
}

download_verified() {
  local url="$1"
  local dest="$2"
  local expected_sha="$3"

  if [[ -f "$dest" ]]; then
    if verify_sha256 "$dest" "$expected_sha" 2>/dev/null; then
      return 0
    fi
    rm -f "$dest"
  fi

  local tmp="${dest}.part.$$"
  echo "Downloading $(basename "$dest") ..." >&2
  curl -fL --retry 3 --retry-delay 2 -o "$tmp" "$url"
  verify_sha256 "$tmp" "$expected_sha"
  mv -f "$tmp" "$dest"
}

PLATFORM="$(detect_platform)"

case "$PLATFORM" in
  linux-x86_64)
    BLOOD_ARCHIVE="blood-0.0.24-linux-x86_64.tar.gz"
    BLOOD_SHA256="e17a873659d8efbc8b772a50fdfda5d4caa34918f03d69b7bbc519028aceda94"
    WASI_ARCHIVE="wasi-sdk-35.0-x86_64-linux.tar.gz"
    WASI_SHA256="92848e3c1e3ba924d88489232ab916af7e7ff143ae9dd5f0e437ee0ba4e88d72"
    ;;
  linux-arm64)
    BLOOD_ARCHIVE="blood-0.0.24-linux-arm64.tar.gz"
    BLOOD_SHA256="668b100fa33ad18a6ecd06977bf758c0c24eccdcdf2ea8f813d37d83c7f483d9"
    WASI_ARCHIVE="wasi-sdk-35.0-arm64-linux.tar.gz"
    WASI_SHA256="9f80f1cf1a9fcbcd205a9ac1f0a73b3e979b1f21a91838969429a4fd6401c76d"
    ;;
  macos-arm64)
    BLOOD_ARCHIVE="blood-0.0.24-macos-arm64.tar.gz"
    BLOOD_SHA256="092cfc0b1a1b47b59e237d0ccf419a0c39ccc57e2f88b348fea947490574fac7"
    WASI_ARCHIVE="wasi-sdk-35.0-arm64-macos.tar.gz"
    WASI_SHA256="257b6c4cf1fa06006418c59e7c53a5ccf7d7020a8f18698ddef5550c17db3109"
    ;;
esac

BASE_TMP="${TMPDIR:-/tmp}"
CACHE_ROOT="${AIRLOCK_TOOLCHAIN_CACHE:-${BASE_TMP%/}/airlock-core-toolchains}"
DOWNLOADS_DIR="${CACHE_ROOT}/downloads"
BLOOD_INSTALL_DIR="${CACHE_ROOT}/blood-${BLOOD_VERSION}-${PLATFORM}"
WASI_INSTALL_DIR="${CACHE_ROOT}/${WASI_SDK_DIR_NAME}-${PLATFORM}"
BLOOD_SOURCE_DIR="${CACHE_ROOT}/blood-src-${BLOOD_VERSION}"

mkdir -p "$DOWNLOADS_DIR"

# 1. Blood v0.0.24
BLOOD_TARBALL="${DOWNLOADS_DIR}/${BLOOD_ARCHIVE}"
BLOOD_MARKER="${BLOOD_INSTALL_DIR}/.sha256"
if [[ ! -f "$BLOOD_MARKER" || "$(cat "$BLOOD_MARKER" 2>/dev/null || true)" != "$BLOOD_SHA256" ]]; then
  download_verified "${BLOOD_RELEASE_BASE}/${BLOOD_ARCHIVE}" "$BLOOD_TARBALL" "$BLOOD_SHA256"
  rm -rf "$BLOOD_INSTALL_DIR"
  mkdir -p "$BLOOD_INSTALL_DIR"
  tar -xzf "$BLOOD_TARBALL" -C "$BLOOD_INSTALL_DIR"
  printf '%s\n' "$BLOOD_SHA256" > "$BLOOD_MARKER"
fi

# Locate extracted blood binary (either top-level or inside a single nested directory)
if [[ -x "${BLOOD_INSTALL_DIR}/blood" ]]; then
  BLOOD_BIN="${BLOOD_INSTALL_DIR}/blood"
else
  BLOOD_BIN="$(find "$BLOOD_INSTALL_DIR" -maxdepth 3 -name blood \( -type f -o -type l \) | while read -r p; do [[ -x "$p" ]] && echo "$p" && break; done || true)"
fi
if [[ -z "$BLOOD_BIN" || ! -x "$BLOOD_BIN" ]]; then
  echo "error: could not locate executable 'blood' binary inside ${BLOOD_INSTALL_DIR}" >&2
  exit 1
fi

# 2. wasi-sdk-35.0
WASI_TARBALL="${DOWNLOADS_DIR}/${WASI_ARCHIVE}"
WASI_MARKER="${WASI_INSTALL_DIR}/.sha256"
if [[ ! -f "$WASI_MARKER" || "$(cat "$WASI_MARKER" 2>/dev/null || true)" != "$WASI_SHA256" || ! -x "${WASI_INSTALL_DIR}/bin/wasm-ld" ]]; then
  download_verified "${WASI_SDK_RELEASE_BASE}/${WASI_ARCHIVE}" "$WASI_TARBALL" "$WASI_SHA256"
  rm -rf "$WASI_INSTALL_DIR"
  mkdir -p "$WASI_INSTALL_DIR"
  tar -xzf "$WASI_TARBALL" -C "$WASI_INSTALL_DIR" --strip-components=1
  printf '%s\n' "$WASI_SHA256" > "$WASI_MARKER"
fi

# Locate extracted wasi-sdk root containing bin/clang and bin/wasm-ld
if [[ -x "${WASI_INSTALL_DIR}/bin/clang" && -x "${WASI_INSTALL_DIR}/bin/wasm-ld" ]]; then
  WASI_SDK_DIR="${WASI_INSTALL_DIR}"
else
  WASI_CLANG="$(find "$WASI_INSTALL_DIR" -maxdepth 3 -path '*/bin/clang' \( -type f -o -type l \) | while read -r p; do [[ -x "$p" ]] && echo "$p" && break; done || true)"
  WASI_SDK_DIR="${WASI_CLANG%/bin/clang}"
fi
if [[ -z "$WASI_SDK_DIR" || ! -x "${WASI_SDK_DIR}/bin/clang" || ! -x "${WASI_SDK_DIR}/bin/wasm-ld" ]]; then
  echo "error: could not locate bin/clang and bin/wasm-ld inside ${WASI_INSTALL_DIR}" >&2
  exit 1
fi

# 3. Optional pinned upstream Blood v0.0.24 source clone
if [[ "$WITH_SOURCE" -eq 1 ]]; then
  SRC_MARKER="${BLOOD_SOURCE_DIR}/.pinned-commit"
  if [[ ! -f "$SRC_MARKER" || "$(cat "$SRC_MARKER" 2>/dev/null || true)" != "$BLOOD_COMMIT" ]]; then
    rm -rf "$BLOOD_SOURCE_DIR"
    echo "Cloning pinned Blood ${BLOOD_TAG} (${BLOOD_COMMIT}) ..." >&2
    git clone --depth 1 --branch "$BLOOD_TAG" "$BLOOD_REPO_URL" "$BLOOD_SOURCE_DIR" >&2
    ACTUAL_COMMIT="$(git -C "$BLOOD_SOURCE_DIR" rev-parse HEAD)"
    if [[ "$ACTUAL_COMMIT" != "$BLOOD_COMMIT" ]]; then
      rm -rf "$BLOOD_SOURCE_DIR"
      echo "error: Blood source commit mismatch: expected ${BLOOD_COMMIT}, got ${ACTUAL_COMMIT}" >&2
      exit 1
    fi
    printf '%s\n' "$BLOOD_COMMIT" > "$SRC_MARKER"
  fi
fi

if [[ "$PRINT_ENV" -eq 1 ]]; then
  printf 'export AIRLOCK_TOOLCHAIN_CACHE=%q\n' "$CACHE_ROOT"
  printf 'export BLOOD_BIN=%q\n' "$BLOOD_BIN"
  printf 'export WASI_SDK_DIR=%q\n' "$WASI_SDK_DIR"
  if [[ "$WITH_SOURCE" -eq 1 ]]; then
    printf 'export BLOOD_SOURCE_DIR=%q\n' "$BLOOD_SOURCE_DIR"
  fi
else
  echo "Toolchains verified (${PLATFORM}):"
  echo "  AIRLOCK_TOOLCHAIN_CACHE=${CACHE_ROOT}"
  echo "  BLOOD_BIN=${BLOOD_BIN} (archive sha256: ${BLOOD_SHA256})"
  echo "  WASI_SDK_DIR=${WASI_SDK_DIR} (archive sha256: ${WASI_SHA256})"
  if [[ "$WITH_SOURCE" -eq 1 ]]; then
    echo "  BLOOD_SOURCE_DIR=${BLOOD_SOURCE_DIR} (commit: ${BLOOD_COMMIT})"
  fi
fi
