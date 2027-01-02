#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

verify_checksums() {
  local dir="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$dir" && sha256sum -c SHA256SUMS)
  else
    (cd "$dir" && shasum -a 256 -c SHA256SUMS)
  fi
}

echo "=== Airlock Core — Path B: Distributed Artifact Validation (Offline) ==="
echo "Node.js: $(node -v)"
echo "Python:  $(python3 --version 2>&1 || echo 'not found')"

echo ""
echo "[1/8] Repository Hygiene Check"
node scripts/check-hygiene.mjs

echo ""
echo "[2/8] Committed SHA-256 Checksum Manifests (4 packages)"
verify_checksums packages/engine
verify_checksums packages/evidence
verify_checksums packages/snapshots
verify_checksums packages/authoring

echo ""
echo "[3/8] @al9/evidence Test Suite (RFC 8785 JCS, Strict JSON, Independent Replay)"
node packages/evidence/test/run-tests.mjs

echo ""
echo "[4/8] Cross-Package RFC 8785 JCS Parity (@al9/engine, @al9/evidence, @airlock-nine/snapshots)"
node scripts/test-jcs-parity.mjs

echo ""
echo "[5/8] @al9/engine Artifact & Oracle Parity Suite (No External Toolchains)"
node packages/engine/test/run-tests.mjs

echo ""
echo "[6/8] @airlock-nine/snapshots Test Suite"
npm --prefix packages/snapshots test

echo ""
echo "[7/8] Offline CLI Demonstrations (M0 Default + M3 Multisig)"
node examples/cli-demo/demo.mjs
echo ""
node examples/cli-demo/m3-demo.mjs

echo ""
echo "[8/8] @al9/authoring Test Suite (Optional Local Mode B Binaries)"
if [[ -f "packages/authoring/dist/browser-compiler.wasm" && -f "packages/authoring/dist/stdlib-verify-v0.0.24.vfs" ]]; then
  node packages/authoring/test/run-tests.mjs
else
  echo "  [SKIP] Mode B binaries not built locally (packages/authoring/dist/{browser-compiler.wasm,stdlib-verify-v0.0.24.vfs})."
  echo "         Source rebuild verification (Path C) is separate: see docs/REPRODUCIBILITY.md."
fi

echo ""
echo "=== Path B Distributed Artifact Validation Complete ==="
echo "Note: Offline artifact validation does not rebuild WASM binaries from Blood source."
echo "      For Path C (complete source reproduction), run 'npm run test:engine:rebuild'"
echo "      and see docs/REPRODUCIBILITY.md."
