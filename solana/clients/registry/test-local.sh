#!/usr/bin/env bash
# Airlock Nine — Isolated Local Validator Integration Test Suite (`airlock_registry`)
#
# EXPERIMENTAL, UNAUDITED, DEVNET/LOCALNET-ORIENTED REFERENCE TEST HARNESS.
# Runs ZERO devnet writes and ZERO mainnet traffic.
# Spins up an ephemeral solana-test-validator on dynamic localhost ports with
# ledger and disposable keys strictly under ${TMPDIR:-/tmp}, deploys airlock_registry.so,
# runs all unit + on-chain integration + wallet-free read-only checks, and
# writes solana/manifests/localnet-registry.json.
#
# Prerequisites:
#   - solana-cli (tested with 4.4.2 / Agave) and solana-test-validator on PATH
#   - anchor-cli (0.32.1) and cargo/rustc on PATH (if rebuilding .so/IDL)
#   - node >= 22 with `npm ci` run in solana/clients/registry/
#   - Optional artifact paths via ARTIFACT_PATH, ALT_ARTIFACT_PATH, TAMPERED_ARTIFACT_PATH

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
PROGRAM_DIR="${REPO_ROOT}/solana/programs/airlock_registry"
TEMP_BASE="${TMPDIR:-/tmp}/al9-reg-localtest"
KEYS_DIR="${TEMP_BASE}/keys"
mkdir -p "${KEYS_DIR}"

PYTHON_BIN="${PYTHON_BIN:-$(command -v python3)}"

SO_PATH="${PROGRAM_DIR}/target/deploy/airlock_registry.so"
IDL_PATH="${PROGRAM_DIR}/idl/airlock_registry.json"
PROGRAM_KEYPAIR="${KEYS_DIR}/program-keypair.json"

if [ ! -f "${SO_PATH}" ] || [ ! -f "${IDL_PATH}" ]; then
  echo "--- Building airlock_registry ---"
  (cd "${PROGRAM_DIR}" && anchor build)
  mkdir -p "${PROGRAM_DIR}/idl"
  cp "${PROGRAM_DIR}/target/idl/airlock_registry.json" "${IDL_PATH}"
fi

# Generate disposable localnet keypairs strictly under TMPDIR (never inside repo)
solana-keygen new --no-bip39-passphrase --silent --force -o "${PROGRAM_KEYPAIR}" >/dev/null
PROGRAM_ID="$(solana-keygen pubkey "${PROGRAM_KEYPAIR}")"

echo "=== Airlock Nine Registry Local Test Suite (Experimental / Localnet Only) ==="
echo "UTC Start:  $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "Program ID: ${PROGRAM_ID}"
echo "solana:     $(solana --version)"
echo "node:       $(node --version)"

for role in authority badge-issuer verifier finder outsider; do
  solana-keygen new --no-bip39-passphrase --silent --force -o "${KEYS_DIR}/${role}.json" >/dev/null
done

AUTH_PK="$(solana-keygen pubkey "${KEYS_DIR}/authority.json")"
ISSUER_PK="$(solana-keygen pubkey "${KEYS_DIR}/badge-issuer.json")"
VERIFIER_PK="$(solana-keygen pubkey "${KEYS_DIR}/verifier.json")"
FINDER_PK="$(solana-keygen pubkey "${KEYS_DIR}/finder.json")"
OUTSIDER_PK="$(solana-keygen pubkey "${KEYS_DIR}/outsider.json")"

# Pick dynamic ephemeral localhost ports
read -r RPC_PORT FAUCET_PORT DYN_START DYN_END < <("${PYTHON_BIN}" - <<'PY'
import socket, random
def is_free(port):
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        with socket.socket(socket.AF_INET, kind) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(("127.0.0.1", port))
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
rm -rf "${LEDGER_DIR}"
mkdir -p "${LEDGER_DIR}"

VALIDATOR_LOG="${LEDGER_DIR}/validator.log"
echo "Starting ephemeral solana-test-validator on ${RPC_URL} (ledger: ${LEDGER_DIR})..."
solana-test-validator \
  --ledger "${LEDGER_DIR}" \
  --bind-address 127.0.0.1 \
  --rpc-port "${RPC_PORT}" \
  --faucet-port "${FAUCET_PORT}" \
  --dynamic-port-range "${DYN_START}-${DYN_END}" \
  --mint "${AUTH_PK}" \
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
  echo "ERROR: solana-test-validator failed to start." >&2
  tail -n 40 "${VALIDATOR_LOG}" || true
  exit 1
fi
echo "Validator ready at slot $(solana --url "${RPC_URL}" slot)"

for pk in "${ISSUER_PK}" "${VERIFIER_PK}" "${FINDER_PK}" "${OUTSIDER_PK}"; do
  solana --url "${RPC_URL}" --keypair "${KEYS_DIR}/authority.json" \
    transfer --allow-unfunded-recipient "${pk}" 5 >/dev/null
done

DEPLOY_BUFFER="${KEYS_DIR}/deploy-buffer.json"
solana-keygen new --no-bip39-passphrase --silent --force -o "${DEPLOY_BUFFER}" >/dev/null
echo "Deploying airlock_registry.so to local validator..."
solana program deploy \
  --url "${RPC_URL}" \
  --keypair "${KEYS_DIR}/authority.json" \
  --program-id "${PROGRAM_KEYPAIR}" \
  --buffer "${DEPLOY_BUFFER}" \
  --output json \
  "${SO_PATH}"
rm -f "${DEPLOY_BUFFER}"

DEPLOY_SLOT="$(solana --url "${RPC_URL}" slot)"
for i in $(seq 1 40); do
  CUR_SLOT="$(solana --url "${RPC_URL}" slot)"
  if [ "${CUR_SLOT}" -ge $((DEPLOY_SLOT + 2)) ]; then
    break
  fi
  sleep 0.25
done

ARTIFACT_ARGS=()
if [ -n "${ARTIFACT_PATH:-}" ]; then
  ARTIFACT_ARGS+=(--artifact "${ARTIFACT_PATH}")
fi
if [ -n "${ALT_ARTIFACT_PATH:-}" ]; then
  ARTIFACT_ARGS+=(--alt-artifact "${ALT_ARTIFACT_PATH}")
fi
if [ -n "${TAMPERED_ARTIFACT_PATH:-}" ]; then
  ARTIFACT_ARGS+=(--tampered-artifact "${TAMPERED_ARTIFACT_PATH}")
fi

echo ""
node "${SCRIPT_DIR}/test-local.mjs" \
  --rpc "${RPC_URL}" \
  --program-id "${PROGRAM_ID}" \
  --idl "${IDL_PATH}" \
  --authority "${KEYS_DIR}/authority.json" \
  --badge-issuer "${KEYS_DIR}/badge-issuer.json" \
  --verifier "${KEYS_DIR}/verifier.json" \
  --finder "${KEYS_DIR}/finder.json" \
  --outsider "${KEYS_DIR}/outsider.json" \
  "${ARTIFACT_ARGS[@]}" \
  --manifest-out "${REPO_ROOT}/solana/manifests/localnet-registry.json"

echo "Manifest written: ${REPO_ROOT}/solana/manifests/localnet-registry.json"
echo "UTC End: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
