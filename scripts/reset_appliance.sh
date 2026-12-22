#!/usr/bin/env bash
# OLG Software Factory Reset (REQ-OLG-STR-03)
# Clears operational credentials, enrollment/discovery state, and mutable client config
# while strictly preserving /etc/olg/factory (OLG_CERTS) and /usr/share/olg/pki2/{config.json,manufacturing_root.pub}.
set -euo pipefail

TARGET_ROOT="${OLG_RESET_ROOT:-}"
NO_REBOOT="false"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --target-root)
      TARGET_ROOT="${2:-}"
      shift 2
      ;;
    --no-reboot)
      NO_REBOOT="true"
      shift
      ;;
    *)
      echo "Usage: reset_appliance.sh [--target-root <dir>] [--no-reboot]" >&2
      exit 2
      ;;
  esac
done

if [ -z "$TARGET_ROOT" ] && [ "$NO_REBOOT" = "true" ] && [ "${OLG_ALLOW_LIVE_NO_REBOOT:-false}" != "true" ]; then
  echo "ERROR: --no-reboot on a live host requires OLG_ALLOW_LIVE_NO_REBOOT=true (maintenance/test use only)." >&2
  exit 2
fi

# 1. Establish reset-in-progress / reboot-required marker BEFORE modifying any files.
mkdir -p "${TARGET_ROOT}/run/olg"
chmod 0700 "${TARGET_ROOT}/run/olg" 2>/dev/null || true
printf 'factory-reset\n' > "${TARGET_ROOT}/run/olg/reboot-required"

# 2. Serialize against startup_node.sh orchestrator execution.
exec 9>"${TARGET_ROOT}/run/olg/orchestrator.lock"
if command -v flock >/dev/null 2>&1; then
  flock -x 9
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if ! declare -F log_info >/dev/null 2>&1; then
  log_info()  { echo "[INFO] $*"; }
  log_error() { echo "[ERROR] $*" >&2; }
fi
if [ -f "$SCRIPT_DIR/lib/pki2.sh" ]; then
  # shellcheck source=scripts/lib/pki2.sh
  source "$SCRIPT_DIR/lib/pki2.sh"
fi

# 3. Quiesce credential-consuming services before deleting operational state.
if [ -z "$TARGET_ROOT" ]; then
  if command -v systemctl >/dev/null 2>&1; then
    if ! systemctl stop olg-pki2 >/dev/null 2>&1 || systemctl is-active --quiet olg-pki2 2>/dev/null; then
      log_error "Failed to stop olg-pki2; aborting reset without deleting operational state."
      exit 1
    fi
    if ! systemctl stop olg-orchestrator >/dev/null 2>&1 || systemctl is-active --quiet olg-orchestrator 2>/dev/null; then
      log_error "Failed to stop olg-orchestrator; aborting reset without deleting operational state."
      exit 1
    fi
  fi
  COMPOSE_FILE="${OLG_RESET_COMPOSE_FILE:-/opt/olg/docker-compose.yml}"
  if [ -f "$COMPOSE_FILE" ] && command -v docker >/dev/null 2>&1; then
    if ! pki2_stop_ucentral_client "$COMPOSE_FILE"; then
      log_error "Failed to stop ucentral-client; aborting reset without deleting operational state."
      exit 1
    fi
  fi
fi

# 4. Clear mutable operational state while preserving /etc/olg/factory and /usr/share/olg/pki2.
rm -rf "${TARGET_ROOT}/etc/olg/device-certs"/*
rm -rf "${TARGET_ROOT}/etc/olg/client"/*
rm -f  "${TARGET_ROOT}/etc/olg/discovery.state.json"
rm -f  "${TARGET_ROOT}/etc/olg/credential-generation.json"
rm -f  "${TARGET_ROOT}/etc/ucentral/interface_map.json"
rm -f  "${TARGET_ROOT}/run/olg/factory-verification.json"
rm -f  "${TARGET_ROOT}/run/olg/boot-pki2-context.json"
rm -f  "${TARGET_ROOT}/run/olg/ucentral-auth.json"
rm -f  "${TARGET_ROOT}/run/olg/cloud-state.json"
rm -f  "${TARGET_ROOT}/run/olg/local-state.json"

echo "OLG operational state cleared; /etc/olg/factory preserved. Full system reboot is required."
if [ -z "$TARGET_ROOT" ] && [ "$NO_REBOOT" != "true" ]; then
  if command -v systemctl >/dev/null 2>&1 && systemctl reboot; then
    exit 0
  fi
  if command -v reboot >/dev/null 2>&1 && reboot; then
    exit 0
  fi
  echo "ERROR: Reboot failed after factory reset; /run/olg/reboot-required remains set to block startup." >&2
  exit 1
fi
