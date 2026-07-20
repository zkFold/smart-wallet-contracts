#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/common.sh
source "${SCRIPT_DIR}/common.sh"

SMART_WALLET_SCRIPT_LABEL=cardano-contract-test

REPO_ROOT="$(smart_wallet_repo_root)"
TEMP_DIR="$(mktemp -d)"
WORK_DIR="${TEMP_DIR}/cardano"

cleanup() {
  if [[ -n "${SMART_WALLET_KEEP_CARDANO_CONTRACT_TEST_TMP:-}" ]]; then
    smart_wallet_log "keeping temporary contract test workspace: ${TEMP_DIR}"
  else
    rm -rf "${TEMP_DIR}"
  fi
}
trap cleanup EXIT

smart_wallet_require_command python3

cp -R "${REPO_ROOT}/cardano" "${WORK_DIR}"
rm -rf \
  "${WORK_DIR}/artifacts" \
  "${WORK_DIR}/build" \
  "${WORK_DIR}/docs" \
  "${WORK_DIR}/plutus.json"

python3 "${SCRIPT_DIR}/cardano_contract_fixture.py" \
  "${REPO_ROOT}" \
  "${WORK_DIR}" \
  --mode integration

aiken check -D "${WORK_DIR}"
