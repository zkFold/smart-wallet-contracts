#!/usr/bin/env bash

smart_wallet_repo_root() {
  cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd
}

smart_wallet_log() {
  printf '[%s] %s\n' "${SMART_WALLET_SCRIPT_LABEL:-smart-wallet}" "$*" >&2
}

smart_wallet_fail() {
  printf '[%s] error: %s\n' "${SMART_WALLET_SCRIPT_LABEL:-smart-wallet}" "$*" >&2
  exit 1
}

smart_wallet_require_command() {
  command -v "$1" >/dev/null 2>&1 || smart_wallet_fail "missing required command: $1"
}
