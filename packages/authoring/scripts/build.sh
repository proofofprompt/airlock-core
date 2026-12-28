#!/bin/sh
# Reproducible build & packaging script for @al9/authoring (Mode B Browser Compiler Runtime).
#
# - Uses strictly relative paths derived from SCRIPT_DIR.
# - Auto-detects host OS/arch (linux-x86_64, linux-arm64, macos-arm64).
# - Downloads pinned Blood v0.0.24, wasi-sdk-35.0, and upstream Blood v0.0.24 source
#   (commit 41b020de0f8213cccfbd1d538d937ca0eb4b9c1a) from public GitHub with SHA-256 verification.
# - Stores ALL caches, toolchains, upstream Blood v0.0.24 checkout, Blood K2 DB,
#   and XDG_CACHE_HOME strictly outside the Git repository under:
#     ${AIRLOCK_TOOLCHAIN_CACHE:-${TMPDIR:-/tmp}/airlock-core-toolchains}
# - Note: In-browser AOT .wasm emission (`blood.drive.main`) is architecturally NO-GO on
#   Blood v0.0.24 and is NOT required; browser authoring executes via Blood's BIR Bytecode VM
#   (`blood.eval`).
set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
PKG_DIR=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)

BLOOD_VER="0.0.24"
BLOOD_COMMIT="41b020de0f8213cccfbd1d538d937ca0eb4b9c1a"
WASI_SDK_VER="35.0"

PINNED_WASM_SHA_MACOS_ARM64="07ccfe85b996051dd418d94426f9c3518293e40fc48eb09aee9a7a3e382d61ee"
PINNED_WASM_SHA_LINUX_X86_64="06f09d912c19a837b752021e4b00aec2f7db0e39ad0a62c50ffe2b405a3b85ff"
PINNED_VFS_SHA="8cdaba3c28836fafe4186f1ca9e7dce1fffc8a480545c66f5b21f8694967e5df"

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        echo "ERROR: neither sha256sum nor shasum found in PATH" >&2
        exit 1
    fi
}

# Detect host OS/arch
HOST_OS=$(uname -s)
HOST_ARCH=$(uname -m)

case "${HOST_OS}:${HOST_ARCH}" in
    Linux:x86_64|Linux:amd64)
        HOST_PLATFORM="linux-x86_64"
        BLOOD_ARCHIVE="blood-${BLOOD_VER}-linux-x86_64.tar.gz"
        BLOOD_ARCHIVE_SHA="e17a873659d8efbc8b772a50fdfda5d4caa34918f03d69b7bbc519028aceda94"
        WASI_ARCHIVE="wasi-sdk-${WASI_SDK_VER}-x86_64-linux.tar.gz"
        WASI_ARCHIVE_SHA="92848e3c1e3ba924d88489232ab916af7e7ff143ae9dd5f0e437ee0ba4e88d72"
        PINNED_WASM_SHA="$PINNED_WASM_SHA_LINUX_X86_64"
        ;;
    Linux:aarch64|Linux:arm64)
        HOST_PLATFORM="linux-arm64"
        BLOOD_ARCHIVE="blood-${BLOOD_VER}-linux-arm64.tar.gz"
        BLOOD_ARCHIVE_SHA="668b100fa33ad18a6ecd06977bf758c0c24eccdcdf2ea8f813d37d83c7f483d9"
        WASI_ARCHIVE="wasi-sdk-${WASI_SDK_VER}-arm64-linux.tar.gz"
        WASI_ARCHIVE_SHA="9f80f1cf1a9fcbcd205a9ac1f0a73b3e979b1f21a91838969429a4fd6401c76d"
        PINNED_WASM_SHA=""
        ;;
    Darwin:arm64|Darwin:aarch64)
        HOST_PLATFORM="macos-arm64"
        BLOOD_ARCHIVE="blood-${BLOOD_VER}-macos-arm64.tar.gz"
        BLOOD_ARCHIVE_SHA="092cfc0b1a1b47b59e237d0ccf419a0c39ccc57e2f88b348fea947490574fac7"
        WASI_ARCHIVE="wasi-sdk-${WASI_SDK_VER}-arm64-macos.tar.gz"
        WASI_ARCHIVE_SHA="257b6c4cf1fa06006418c59e7c53a5ccf7d7020a8f18698ddef5550c17db3109"
        PINNED_WASM_SHA="$PINNED_WASM_SHA_MACOS_ARM64"
        ;;
    *)
        echo "ERROR: unsupported host platform '${HOST_OS}:${HOST_ARCH}'. Supported: linux-x86_64, linux-arm64, macos-arm64." >&2
        exit 1
        ;;
esac

# Strictly outside the Git repository
BASE_TMP="${TMPDIR:-/tmp}"
CACHE_ROOT="${AIRLOCK_TOOLCHAIN_CACHE:-${BASE_TMP%/}/airlock-core-toolchains}"
ARCHIVES_DIR="$CACHE_ROOT/downloads"
BUILD_RUN_DIR="$CACHE_ROOT/authoring-build-$$"
WS_DIR="$BUILD_RUN_DIR/ws"
DIST_DIR="$PKG_DIR/dist"

trap 'rm -rf "$BUILD_RUN_DIR"' EXIT
mkdir -p "$CACHE_ROOT" "$ARCHIVES_DIR" "$BUILD_RUN_DIR/tmp" "$BUILD_RUN_DIR/xdg" "$DIST_DIR"

# Reuse toolchains if already populated by scripts/fetch-toolchains.sh or prior runs
if [ -n "${BLOOD_BIN:-}" ] && [ -x "${BLOOD_BIN}" ]; then
    BLOOD_DIR="$(dirname "$BLOOD_BIN")"
elif [ -x "$CACHE_ROOT/blood-${BLOOD_VER}-${HOST_PLATFORM}/blood" ]; then
    BLOOD_DIR="$CACHE_ROOT/blood-${BLOOD_VER}-${HOST_PLATFORM}"
    BLOOD_BIN="$BLOOD_DIR/blood"
elif [ -x "$CACHE_ROOT/blood-${BLOOD_VER}/blood" ]; then
    BLOOD_DIR="$CACHE_ROOT/blood-${BLOOD_VER}"
    BLOOD_BIN="$BLOOD_DIR/blood"
elif [ -x "$CACHE_ROOT/toolchains/blood-${BLOOD_VER}/blood" ]; then
    BLOOD_DIR="$CACHE_ROOT/toolchains/blood-${BLOOD_VER}"
    BLOOD_BIN="$BLOOD_DIR/blood"
else
    BLOOD_DIR="$CACHE_ROOT/blood-${BLOOD_VER}-${HOST_PLATFORM}"
    BLOOD_BIN="$BLOOD_DIR/blood"
fi

if [ -n "${WASI_SDK_DIR:-}" ] && [ -x "${WASI_SDK_DIR}/bin/wasm-ld" ]; then
    WASI_DIR="$WASI_SDK_DIR"
elif [ -x "$CACHE_ROOT/wasi-sdk-${WASI_SDK_VER}-${HOST_PLATFORM}/bin/wasm-ld" ]; then
    WASI_DIR="$CACHE_ROOT/wasi-sdk-${WASI_SDK_VER}-${HOST_PLATFORM}"
elif NESTED_WASI_LD=$(find "$CACHE_ROOT/wasi-sdk-${WASI_SDK_VER}-${HOST_PLATFORM}" -maxdepth 3 -path "*/bin/wasm-ld" -type f 2>/dev/null | head -n 1) && [ -n "$NESTED_WASI_LD" ]; then
    WASI_DIR="$(dirname "$(dirname "$NESTED_WASI_LD")")"
elif [ -x "$CACHE_ROOT/wasi-sdk-${WASI_SDK_VER}/bin/wasm-ld" ]; then
    WASI_DIR="$CACHE_ROOT/wasi-sdk-${WASI_SDK_VER}"
elif [ -x "$CACHE_ROOT/toolchains/wasi-sdk-${WASI_SDK_VER}/bin/wasm-ld" ]; then
    WASI_DIR="$CACHE_ROOT/toolchains/wasi-sdk-${WASI_SDK_VER}"
else
    WASI_DIR="$CACHE_ROOT/wasi-sdk-${WASI_SDK_VER}-${HOST_PLATFORM}"
fi

if [ -n "${BLOOD_SOURCE_DIR:-}" ] && [ -d "${BLOOD_SOURCE_DIR}/std" ]; then
    UPSTREAM_DIR="$BLOOD_SOURCE_DIR"
elif [ -d "$CACHE_ROOT/blood-src-${BLOOD_VER}/std" ]; then
    UPSTREAM_DIR="$CACHE_ROOT/blood-src-${BLOOD_VER}"
elif [ -d "$CACHE_ROOT/upstream-blood-v${BLOOD_VER}/std" ]; then
    UPSTREAM_DIR="$CACHE_ROOT/upstream-blood-v${BLOOD_VER}"
elif [ -d "$CACHE_ROOT/blood-v${BLOOD_VER}-src/std" ]; then
    UPSTREAM_DIR="$CACHE_ROOT/blood-v${BLOOD_VER}-src"
else
    UPSTREAM_DIR="$CACHE_ROOT/blood-src-${BLOOD_VER}"
fi

# 1. Download & verify pinned Blood v0.0.24 toolchain outside Git
if [ ! -x "$BLOOD_BIN" ]; then
    BLOOD_TGZ="$ARCHIVES_DIR/$BLOOD_ARCHIVE"
    if [ ! -f "$BLOOD_TGZ" ]; then
        echo "Downloading $BLOOD_ARCHIVE ($HOST_PLATFORM)..."
        curl -fsSL -o "$BLOOD_TGZ" "https://github.com/anomalyco/blood/releases/download/v${BLOOD_VER}/${BLOOD_ARCHIVE}"
    fi
    GOT_SHA=$(sha256_file "$BLOOD_TGZ")
    if [ "$GOT_SHA" != "$BLOOD_ARCHIVE_SHA" ]; then
        rm -f "$BLOOD_TGZ"
        echo "ERROR: Blood archive SHA-256 mismatch: expected=$BLOOD_ARCHIVE_SHA got=$GOT_SHA" >&2
        exit 1
    fi
    mkdir -p "$BLOOD_DIR"
    tar -xzf "$BLOOD_TGZ" -C "$BLOOD_DIR"
    # Handle archives that either extract directly or into a nested directory
    if [ ! -x "$BLOOD_BIN" ]; then
        NESTED_BIN=$(find "$BLOOD_DIR" -maxdepth 3 -type f -name blood -perm -u+x | head -n 1 || true)
        if [ -n "$NESTED_BIN" ]; then
            BLOOD_BIN="$NESTED_BIN"
        fi
    fi
fi
[ -x "$BLOOD_BIN" ] || { echo "ERROR: blood executable not found after extraction under $BLOOD_DIR" >&2; exit 1; }

# 2. Download & verify pinned wasi-sdk-35.0 outside Git
if [ ! -x "$WASI_DIR/bin/wasm-ld" ]; then
    WASI_TGZ="$ARCHIVES_DIR/$WASI_ARCHIVE"
    if [ ! -f "$WASI_TGZ" ]; then
        echo "Downloading $WASI_ARCHIVE ($HOST_PLATFORM)..."
        curl -fsSL -o "$WASI_TGZ" "https://github.com/WebAssembly/wasi-sdk/releases/download/wasi-sdk-35/${WASI_ARCHIVE}"
    fi
    GOT_SHA=$(sha256_file "$WASI_TGZ")
    if [ "$GOT_SHA" != "$WASI_ARCHIVE_SHA" ]; then
        rm -f "$WASI_TGZ"
        echo "ERROR: wasi-sdk archive SHA-256 mismatch: expected=$WASI_ARCHIVE_SHA got=$GOT_SHA" >&2
        exit 1
    fi
    mkdir -p "$WASI_DIR"
    tar -xzf "$WASI_TGZ" -C "$WASI_DIR" --strip-components=1
fi
[ -x "$WASI_DIR/bin/wasm-ld" ] || { echo "ERROR: wasm-ld not found under $WASI_DIR/bin" >&2; exit 1; }

# 3. Clone & verify pinned upstream Blood v0.0.24 source outside Git
if [ ! -d "$UPSTREAM_DIR/std" ]; then
    echo "Cloning upstream Blood v${BLOOD_VER} source..."
    git clone --depth 1 --branch "v${BLOOD_VER}" https://github.com/anomalyco/blood.git "$UPSTREAM_DIR"
fi
if [ -d "$UPSTREAM_DIR/.git" ]; then
    GOT_COMMIT=$(git -C "$UPSTREAM_DIR" rev-parse HEAD)
    [ "$GOT_COMMIT" = "$BLOOD_COMMIT" ] || { echo "ERROR: Upstream Blood commit mismatch: $GOT_COMMIT != $BLOOD_COMMIT" >&2; exit 1; }
fi

export BLOOD_TOOLCHAIN=local
export BLOOD_OFFLINE=1
export BLOOD_OBJ_CACHE=0
export BLOOD_CC="$WASI_DIR/bin/clang"
export BLOOD_WASM_LD="$WASI_DIR/bin/wasm-ld"
export XDG_CACHE_HOME="$BUILD_RUN_DIR/xdg"
export TMPDIR="$BUILD_RUN_DIR/tmp"

echo "Host:      $HOST_PLATFORM"
echo "Toolchain: $("$BLOOD_BIN" --version)"
echo "Cache dir: $CACHE_ROOT"
echo "WASI dir:  $WASI_DIR"
if [ "$HOST_PLATFORM" = "linux-x86_64" ] && [ "$WASI_DIR" != "/tmp/airlock-core-toolchains/wasi-sdk-35.0-linux-x86_64" ]; then
    echo "NOTE: WASI_DIR differs from canonical linux-x86_64 path (/tmp/airlock-core-toolchains/wasi-sdk-35.0-linux-x86_64)." >&2
    echo "      Blood v0.0.24 folds clang --version InstalledDir into ThinLTO shard digests, which can alter the WASM SHA-256." >&2
fi

# 4. Assemble isolated compiler workspace outside Git and build --opt 3 browser-compiler.wasm
mkdir -p "$WS_DIR/pkg"
cp -R "$UPSTREAM_DIR/std" "$WS_DIR/std"
cp -R "$UPSTREAM_DIR/compiler" "$WS_DIR/compiler"
cp -R "$UPSTREAM_DIR/pkg/verify" "$WS_DIR/pkg/verify"
cp -R "$UPSTREAM_DIR/pkg/diff" "$WS_DIR/pkg/diff"
cp -R "$UPSTREAM_DIR/pkg/binfmt" "$WS_DIR/pkg/binfmt"
cp -R "$UPSTREAM_DIR/pkg/core" "$WS_DIR/pkg/core"
cp -R "$PKG_DIR/source/browser-compiler" "$WS_DIR/browser-compiler"

cat > "$WS_DIR/workspace.blood" <<'EOF'
Workspace {
    members: ["std", "pkg/verify", "pkg/diff", "pkg/binfmt", "pkg/core", "compiler", "browser-compiler"]
}
EOF

echo "Building browser-compiler.wasm (--opt 3, 0 C stubs, 0 host imports)..."
(cd "$WS_DIR" && "$BLOOD_BIN" --db "$BUILD_RUN_DIR/wasm-db" build browser-compiler --opt 3 --emit cdylib --target wasm32-unknown-unknown -o "$DIST_DIR/browser-compiler.wasm")

echo "Packing stdlib-verify-v0.0.24.vfs (404 unmodified files)..."
node "$SCRIPT_DIR/pack_vfs.mjs" --mode full --upstream "$UPSTREAM_DIR" --out "$DIST_DIR/stdlib-verify-v0.0.24.vfs"

# 5. Verify exact SHA-256 digests and zero host imports
WASM_SHA=$(sha256_file "$DIST_DIR/browser-compiler.wasm")
VFS_SHA=$(sha256_file "$DIST_DIR/stdlib-verify-v0.0.24.vfs")
WASM_BYTES=$(wc -c < "$DIST_DIR/browser-compiler.wasm" | tr -d ' ')
VFS_BYTES=$(wc -c < "$DIST_DIR/stdlib-verify-v0.0.24.vfs" | tr -d ' ')

echo "browser-compiler.wasm      SHA-256: $WASM_SHA ($WASM_BYTES bytes)"
echo "stdlib-verify-v0.0.24.vfs  SHA-256: $VFS_SHA ($VFS_BYTES bytes)"

if [ "${ALLOW_SHA_DRIFT:-0}" != "1" ]; then
    if [ -n "$PINNED_WASM_SHA" ]; then
        [ "$WASM_SHA" = "$PINNED_WASM_SHA" ] || { echo "ERROR: browser-compiler.wasm SHA-256 mismatch for $HOST_PLATFORM! expected=$PINNED_WASM_SHA got=$WASM_SHA (set ALLOW_SHA_DRIFT=1 to override)" >&2; exit 1; }
    else
        echo "NOTE: No pinned browser-compiler.wasm SHA-256 recorded yet for host '$HOST_PLATFORM' (got $WASM_SHA)."
    fi
    [ "$VFS_SHA" = "$PINNED_VFS_SHA" ] || { echo "ERROR: stdlib-verify-v0.0.24.vfs SHA-256 mismatch! expected=$PINNED_VFS_SHA got=$VFS_SHA (set ALLOW_SHA_DRIFT=1 to override)" >&2; exit 1; }
fi

node --input-type=module -e '
import fs from "node:fs";
const bytes = fs.readFileSync(process.argv[1]);
const mod = new WebAssembly.Module(bytes);
const imports = WebAssembly.Module.imports(mod);
if (imports.length !== 0) {
  console.error("Expected 0 host imports, got", imports);
  process.exit(1);
}
console.log("Verified 0 host imports on browser-compiler.wasm.");
' "$DIST_DIR/browser-compiler.wasm"

if [ -n "${BUILD_PROVENANCE_OUT:-}" ]; then
    node --input-type=module -e '
import fs from "node:fs";
import path from "node:path";
const outPath = process.argv[1];
const record = {
  schema: "al9.mode-b-build-provenance.v1",
  builtAtUtc: new Date().toISOString(),
  hostPlatform: process.argv[2],
  bloodVersion: process.argv[3],
  bloodCommit: process.argv[4],
  bloodArchive: process.argv[5],
  bloodArchiveSha256: process.argv[6],
  wasiSdkVersion: process.argv[7],
  wasiSdkArchive: process.argv[8],
  wasiSdkArchiveSha256: process.argv[9],
  wasiSdkDir: process.argv[10],
  optimization: "--opt 3",
  artifacts: {
    browserCompilerWasm: {
      bytes: Number(process.argv[11]),
      sha256: process.argv[12],
      expectedSha256: process.argv[13] || null,
      hostImports: 0
    },
    stdlibVerifyVfs: {
      bytes: Number(process.argv[14]),
      sha256: process.argv[15],
      expectedSha256: process.argv[16]
    }
  }
};
fs.mkdirSync(path.dirname(outPath), { recursive: true });
fs.writeFileSync(outPath, JSON.stringify(record, null, 2) + "\n", "utf8");
' "$BUILD_PROVENANCE_OUT" "$HOST_PLATFORM" "$BLOOD_VER" "$BLOOD_COMMIT" "$BLOOD_ARCHIVE" "$BLOOD_ARCHIVE_SHA" "$WASI_SDK_VER" "$WASI_ARCHIVE" "$WASI_ARCHIVE_SHA" "$WASI_DIR" "$WASM_BYTES" "$WASM_SHA" "$PINNED_WASM_SHA" "$VFS_BYTES" "$VFS_SHA" "$PINNED_VFS_SHA"
    echo "Wrote build provenance record: $BUILD_PROVENANCE_OUT"
fi

echo "@al9/authoring build & verification succeeded."
