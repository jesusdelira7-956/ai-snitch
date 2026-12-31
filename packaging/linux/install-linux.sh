#!/usr/bin/env bash
set -euo pipefail

DRY_RUN=0
if [[ "${1:-}" == "--dry-run" ]]; then
  DRY_RUN=1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"

run_cmd() {
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "[dry-run] $*"
  else
    "$@"
  fi
}

run_cmd install -Dm755 "${ROOT_DIR}/target/release/ai-snitchd" /usr/local/bin/ai-snitchd
run_cmd install -Dm755 "${ROOT_DIR}/target/release/ai-snitch-run" /usr/local/bin/ai-snitch-run
run_cmd install -Dm755 "${ROOT_DIR}/target/release/ai-snitch-desktop" /usr/local/bin/ai-snitch-desktop
run_cmd install -Dm644 "${SCRIPT_DIR}/ai-snitchd.service" /etc/systemd/system/ai-snitchd.service
run_cmd install -Dm644 "${SCRIPT_DIR}/ai-snitch.desktop" /usr/share/applications/ai-snitch.desktop
run_cmd systemctl daemon-reload
run_cmd systemctl enable --now ai-snitchd.service

echo "AI-Snitch Linux installation complete (dry_run=${DRY_RUN})."
