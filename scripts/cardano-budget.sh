#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/common.sh
source "${SCRIPT_DIR}/common.sh"

SMART_WALLET_SCRIPT_LABEL=cardano-budget

REPO_ROOT="$(smart_wallet_repo_root)"
TEST_NAME="full_claim_spend_accepts_synthetic_sigma_vector"
MAX_MEM="${CARDANO_MAX_TX_EX_MEM:-14000000}"
MAX_CPU="${CARDANO_MAX_TX_EX_STEPS:-10000000000}"
TEMP_DIR="$(mktemp -d)"
WORK_DIR="${TEMP_DIR}/cardano"
CHECK_OUTPUT="${TEMP_DIR}/aiken-check-output.txt"

cleanup() {
  if [[ -n "${SMART_WALLET_KEEP_CARDANO_BUDGET_TMP:-}" ]]; then
    smart_wallet_log "keeping temporary budget workspace: ${TEMP_DIR}"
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
  --mode budget

set +e
aiken check \
  -D \
  -m "${TEST_NAME}" \
  "${WORK_DIR}" \
  >"${CHECK_OUTPUT}" 2>&1
set -e

python3 - "${CHECK_OUTPUT}" "${TEST_NAME}" "${MAX_MEM}" "${MAX_CPU}" <<'PY'
import json
import pathlib
import sys

output_path = pathlib.Path(sys.argv[1])
test_name = sys.argv[2]
max_mem = int(sys.argv[3])
max_cpu = int(sys.argv[4])
raw = output_path.read_text()
json_start = raw.find("{")

if json_start < 0:
    print(raw, file=sys.stderr)
    raise SystemExit("missing Aiken JSON output")

data = json.loads(raw[json_start:])

if data["summary"]["failed"] != 0:
    print(raw, file=sys.stderr)
    raise SystemExit("Aiken reported a failing budget test")

found = None
for module in data["modules"]:
    for test in module["tests"]:
        if test["title"] == test_name:
            found = test
            break
    if found is not None:
        break

if found is None:
    print(raw, file=sys.stderr)
    raise SystemExit(f"missing budget test: {test_name}")

units = found["execution_units"]
mem = int(units["mem"])
cpu = int(units["cpu"])
mem_pct = mem * 100 / max_mem
cpu_pct = cpu * 100 / max_cpu

print("Cardano full claim execution budget")
print(f"test: {test_name}")
print(f"mem: {mem} / {max_mem} ({mem_pct:.1f}%)")
print(f"cpu: {cpu} / {max_cpu} ({cpu_pct:.1f}%)")

if mem > max_mem or cpu > max_cpu:
    raise SystemExit("Cardano full claim exceeds configured execution budget")
PY
