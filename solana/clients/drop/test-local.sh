#!/usr/bin/env bash
# Airlock Nine — Isolated Local Validator Integration Suite (`airlock_merkle_drop`)
#
# EXPERIMENTAL, UNAUDITED, DEVNET/LOCALNET-ORIENTED REFERENCE TEST HARNESS.
# Runs ZERO devnet writes and ZERO mainnet traffic.
#
# Runs:
#   1. packages/snapshots JS unit tests (Merkle v1 golden fixtures, shuffle repro, 7 UI states)
#   2. airlock_merkle_drop Rust unit tests (1-, 2-, 3-leaf golden Merkle v1 parity)
#   3. Builds airlock_merkle_drop.so & IDL if missing or --rebuild passed
#   4. Starts isolated solana-test-validator on dynamic ephemeral ports (${TMPDIR:-/tmp}/al9-drop-localtest)
#   5. Runs all acceptance tests + reconciliation + read-only eligibility client
#   6. Writes solana/manifests/localnet-drop.json
#
# Prerequisites:
#   - solana-cli (tested with 4.4.2 / Agave) and solana-test-validator on PATH
#   - anchor-cli (0.32.1) and cargo/rustc on PATH
#   - node >= 22 with `npm ci` run in solana/clients/drop/

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
SNAPSHOTS_DIR="${REPO_ROOT}/packages/snapshots"
DROP_PROGRAM_DIR="${REPO_ROOT}/solana/programs/airlock_merkle_drop"
TEMP_BASE="${TMPDIR:-/tmp}/al9-drop-localtest"
DROP_KEYS_DIR="${TEMP_BASE}/keys"
mkdir -p "${DROP_KEYS_DIR}"

REBUILD=0
while [ $# -gt 0 ]; do
  case "$1" in
    --rebuild) REBUILD=1; shift 1 ;;
    *) echo "Unknown arg: $1" >&2; exit 1 ;;
  esac
done

PYTHON_BIN="${PYTHON_BIN:-$(command -v python3)}"

echo "=== Airlock Merkle Drop Local Validator Integration Suite (ZERO devnet writes) ==="
echo "UTC Start: $(date -u +%Y-%m-%dT%H:%M:%SZ)"

echo ""
echo "--- Step 1: Snapshot & Merkle v1 JS Unit Tests ---"
(cd "${SNAPSHOTS_DIR}" && npm test)

echo ""
echo "--- Step 2: Anchor Rust Unit Tests (1-, 2-, 3-leaf Golden Merkle v1 Parity) ---"
(cd "${DROP_PROGRAM_DIR}" && cargo test)

SO_PATH="${DROP_PROGRAM_DIR}/target/deploy/airlock_merkle_drop.so"
IDL_PATH="${DROP_PROGRAM_DIR}/idl/airlock_merkle_drop.json"

if [ "${REBUILD}" -eq 1 ] || [ ! -f "${SO_PATH}" ] || [ ! -f "${IDL_PATH}" ]; then
  echo ""
  echo "--- Step 3: Building airlock_merkle_drop.so & IDL ---"
  (cd "${DROP_PROGRAM_DIR}" && anchor build)
  mkdir -p "${DROP_PROGRAM_DIR}/idl"
  cp "${DROP_PROGRAM_DIR}/target/idl/airlock_merkle_drop.json" "${IDL_PATH}"
fi

# Generate disposable localnet keys strictly under TMPDIR (never inside repo)
for name in program-keypair publisher claimant-1 claimant-2 non-claimant; do
  kp="${DROP_KEYS_DIR}/${name}.json"
  if [ ! -f "${kp}" ]; then
    solana-keygen new --no-bip39-passphrase --silent -o "${kp}" >/dev/null
    chmod 600 "${kp}"
  fi
done

PROGRAM_KEYPAIR="${DROP_KEYS_DIR}/program-keypair.json"
PROGRAM_ID="$(solana-keygen pubkey "${PROGRAM_KEYPAIR}")"
LOCAL_PAYER="${DROP_KEYS_DIR}/local-authority-payer.json"
solana-keygen new --no-bip39-passphrase --silent --force -o "${LOCAL_PAYER}" >/dev/null
chmod 600 "${LOCAL_PAYER}"
PAYER_PUBKEY="$(solana-keygen pubkey "${LOCAL_PAYER}")"

# Pick dynamic ephemeral free ports
read -r RPC_PORT FAUCET_PORT DYN_START DYN_END < <("${PYTHON_BIN}" - <<'PY'
import socket, random
def is_free(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", port))
        except OSError:
            return False
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
        try:
            u.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True

bases = list(range(20100, 29000, 60))
random.shuffle(bases)
for base in bases:
    rpc, ws, faucet = base, base + 1, base + 2
    dyn_start, dyn_end = base + 10, base + 45
    if all(is_free(p) for p in [rpc, ws, faucet, dyn_start, dyn_start + 1, dyn_start + 2]):
        print(rpc, faucet, dyn_start, dyn_end)
        break
PY
)

RPC_URL="http://127.0.0.1:${RPC_PORT}"
LEDGER_DIR="${TEMP_BASE}/ledger"
VALIDATOR_LOG="${LEDGER_DIR}/validator.log"
rm -rf "${LEDGER_DIR}"
mkdir -p "${LEDGER_DIR}"

echo ""
echo "--- Step 4: Starting ephemeral solana-test-validator on ${RPC_URL} ---"
solana-test-validator \
  --ledger "${LEDGER_DIR}" \
  --bind-address 127.0.0.1 \
  --rpc-port "${RPC_PORT}" \
  --faucet-port "${FAUCET_PORT}" \
  --dynamic-port-range "${DYN_START}-${DYN_END}" \
  --mint "${PAYER_PUBKEY}" \
  --reset \
  --quiet \
  > "${VALIDATOR_LOG}" 2>&1 &
VALIDATOR_PID=$!

cleanup() {
  if kill -0 "${VALIDATOR_PID}" 2>/dev/null; then
    kill "${VALIDATOR_PID}" 2>/dev/null || true
    wait "${VALIDATOR_PID}" 2>/dev/null || true
  fi
}
trap cleanup EXIT

READY=0
for i in $(seq 1 60); do
  if solana --url "${RPC_URL}" slot >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 0.5
done
if [ "${READY}" -ne 1 ]; then
  echo "ERROR: solana-test-validator failed to become ready." >&2
  tail -n 40 "${VALIDATOR_LOG}" || true
  exit 1
fi
echo "Validator ready at slot $(solana --url "${RPC_URL}" slot)"

echo ""
echo "--- Step 5: Deploying airlock_merkle_drop (${PROGRAM_ID}) to local validator ---"
DEPLOY_BUFFER="${DROP_KEYS_DIR}/local-deploy-buffer.json"
solana-keygen new --no-bip39-passphrase --silent --force -o "${DEPLOY_BUFFER}" >/dev/null
solana program deploy \
  --url "${RPC_URL}" \
  --keypair "${LOCAL_PAYER}" \
  --program-id "${PROGRAM_KEYPAIR}" \
  --buffer "${DEPLOY_BUFFER}" \
  --output json \
  "${SO_PATH}"
rm -f "${DEPLOY_BUFFER}"

DEPLOY_SLOT="$(solana --url "${RPC_URL}" slot)"
for i in $(seq 1 40); do
  if [ "$(solana --url "${RPC_URL}" slot)" -ge $((DEPLOY_SLOT + 2)) ]; then
    break
  fi
  sleep 0.25
done

echo ""
echo "--- Step 6: Running Full Acceptance & Reconciliation Suite ---"
node "${SCRIPT_DIR}/test-local.mjs" \
  --rpc "${RPC_URL}" \
  --program-id "${PROGRAM_ID}" \
  --idl "${IDL_PATH}" \
  --payer "${LOCAL_PAYER}" \
  --keys-dir "${DROP_KEYS_DIR}" \
  --out-manifest "${REPO_ROOT}/solana/manifests/localnet-drop.json"

echo ""
echo "=== Airlock Merkle Drop Local Validator Integration Suite PASSED ==="
echo "UTC End: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
