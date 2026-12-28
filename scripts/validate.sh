#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "=== Airlock Core Validation Suite ==="
echo "Node.js: $(node -v)"

echo ""
echo "[1/6] Repository Hygiene Check"
node scripts/check-hygiene.mjs

echo ""
echo "[2/6] @al9/evidence Test Suite"
node packages/evidence/test/run-tests.mjs

echo ""
echo "[3/6] @al9/engine Test Suite"
node packages/engine/test/run-tests.mjs

echo ""
echo "[4/6] @airlock-nine/snapshots Test Suite"
npm --prefix packages/snapshots test

echo ""
echo "[5/6] Standalone CLI Demo (examples/cli-demo/demo.mjs)"
node examples/cli-demo/demo.mjs

echo ""
echo "[6/6] @al9/authoring Test Suite (Optional Mode B Binaries)"
if [[ -f "packages/authoring/dist/browser-compiler.wasm" && -f "packages/authoring/dist/stdlib-verify-v0.0.24.vfs" ]]; then
  node packages/authoring/test/run-tests.mjs
else
  echo "  [SKIP] Mode B binaries not built locally (packages/authoring/dist/{browser-compiler.wasm,stdlib-verify-v0.0.24.vfs})."
  echo "         See docs/REPRODUCIBILITY.md to build them locally and run 'npm run test:authoring'."
fi

echo ""
echo "=== Airlock Core Validation Complete ==="
