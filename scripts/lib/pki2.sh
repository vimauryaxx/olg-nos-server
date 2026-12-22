#!/usr/bin/env bash
# PKI 2.0 startup helper functions sourced by scripts/startup_node.sh.
# Explicit arguments and exit codes are used instead of mutating caller globals.

# pki2_validate_runtime_config <bin_path> <config_file>
# Delegates immutable runtime config validation strictly to `pki2_client --mode validate-config`.
# Returns 0 only if bin_path is executable and config_file is present and valid; 1 otherwise.
pki2_validate_runtime_config() {
  local bin_path="${1:-}"
  local cfg_file="${2:-}"

  if [ -z "$bin_path" ] || [ ! -x "$bin_path" ]; then
    log_error "PKI 2.0 pki2_client binary was not found; failing closed and blocking cloud onboarding."
    return 1
  fi

  local err_file err_msg
  err_file=$(mktemp)
  if ! "$bin_path" --mode validate-config --host-config "$cfg_file" --output json >/dev/null 2>"$err_file"; then
    err_msg=$(cat "$err_file" 2>/dev/null || true)
    rm -f "$err_file"
    log_error "PKI 2.0 runtime config validation failed: ${err_msg:-unknown error}; failing closed and blocking cloud onboarding."
    return 1
  fi
  rm -f "$err_file"
  return 0
}

# _pki2_run_docker_compose <timeout_secs> <args...>
# Runs docker compose with an individual command timeout when `timeout` is available.
_pki2_run_docker_compose() {
  local cmd_timeout="${1:-5}"
  shift
  if command -v timeout >/dev/null 2>&1; then
    timeout -k 2 "$cmd_timeout" docker compose "$@"
  else
    docker compose "$@"
  fi
}

# pki2_stop_ucentral_client <compose_file> [max_attempts]
# Stops ucentral-client with per-command timeouts, bounded overall wait, and explicit
# status verification without ignoring status query errors.
# Returns:
#   0 -> confirmed inactive
#   1 -> stop failed or container remained active
#   2 -> status query failed (unknown container state)
pki2_stop_ucentral_client() {
  local compose_file="${1:-}"
  local max_attempts="${2:-3}"
  local retry_delay="${PKI2_STOP_RETRY_DELAY:-1}"
  local cmd_timeout="${PKI2_DOCKER_CMD_TIMEOUT:-5}"
  local max_wait="${PKI2_ISOLATION_MAX_WAIT_SECS:-15}"

  if [ -z "$compose_file" ] || [ ! -f "$compose_file" ]; then
    log_error "ISOLATION_FAILURE: Cannot stop ucentral-client; compose file '${compose_file:-<empty>}' is missing."
    return 1
  fi

  local start_ts now_ts attempt=1 stop_rc=0 ps_rc=0 running_id="" last_err="stop_failed"
  start_ts=$(date +%s)
  while [ "$attempt" -le "$max_attempts" ]; do
    now_ts=$(date +%s)
    if [ $((now_ts - start_ts)) -ge "$max_wait" ]; then
      log_error "ISOLATION_FAILURE: Bounded overall isolation wait (${max_wait}s) exceeded."
      break
    fi

    stop_rc=0
    _pki2_run_docker_compose "$cmd_timeout" -f "$compose_file" stop ucentral-client >/dev/null 2>&1 || stop_rc=$?
    if [ "$stop_rc" -ne 0 ] && [ "$attempt" -gt 1 ]; then
      _pki2_run_docker_compose "$cmd_timeout" -f "$compose_file" kill ucentral-client >/dev/null 2>&1 || true
    fi

    ps_rc=0
    running_id=$(_pki2_run_docker_compose "$cmd_timeout" -f "$compose_file" ps -q --status running ucentral-client 2>/dev/null) || ps_rc=$?

    if [ "$ps_rc" -eq 0 ] && [ -z "$running_id" ]; then
      return 0
    fi

    if [ "$ps_rc" -ne 0 ]; then
      last_err="status_query_failed"
      log_error "ucentral-client status query failed (attempt $attempt/$max_attempts, exit $ps_rc)."
    elif [ -n "$running_id" ]; then
      last_err="still_running"
      log_error "ucentral-client ($running_id) still active after stop (attempt $attempt/$max_attempts)."
      _pki2_run_docker_compose "$cmd_timeout" -f "$compose_file" kill ucentral-client >/dev/null 2>&1 || true
    else
      last_err="stop_failed"
    fi

    if [ "$attempt" -lt "$max_attempts" ] && [ "$retry_delay" != "0" ]; then
      sleep "$retry_delay"
    fi
    attempt=$((attempt + 1))
  done

  if [ "$last_err" = "status_query_failed" ]; then
    log_error "ISOLATION_FAILURE: Unable to verify ucentral-client inactivity after $max_attempts attempts (status query failed)."
    return 2
  fi
  log_error "ISOLATION_FAILURE: Failed to stop ucentral-client via '$compose_file' after $max_attempts attempts."
  return 1
}

# pki2_check_image_compatibility <image_details_json>
# Prevents upgrade/rollback to a non-PKI2 image (requires pki2_supported == true).
pki2_check_image_compatibility() {
  local details_file="${1:-}"
  if [ -z "$details_file" ] || [ ! -f "$details_file" ]; then
    log_error "Image compatibility check failed: missing '$details_file'."
    return 1
  fi
  if [ "$(jq -r '.pki2_supported // false' "$details_file" 2>/dev/null || echo false)" != "true" ]; then
    log_error "Image '$details_file' does not enforce PKI 2.0 (pki2_supported != true); rejecting."
    return 1
  fi
  return 0
}

# pki2_find_client_bin <candidate_path...>
# Prints the first executable pki2_client path to stdout. Returns 1 if not found.
pki2_find_client_bin() {
  local candidate
  for candidate in "$@"; do
    if [ -n "$candidate" ] && [ -x "$candidate" ]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

# pki2_verify_factory <bin_path> <config_file> <wan_pci> <interface_map_file> [mfg_pubkey] [factory_dir]
# Prints the verified factory serial to stdout on success. Returns 1 on failure.
pki2_verify_factory() {
  local bin_path="${1:-}"
  local cfg_file="${2:-}"
  local wan_pci="${3:-}"
  local iface_map="${4:-}"
  local mfg_pubkey="${5:-/usr/share/olg/pki2/manufacturing_root.pub}"
  local factory_dir="${6:-/etc/olg/factory}"

  if [ -z "$bin_path" ] || [ ! -x "$bin_path" ]; then
    log_error "PKI 2.0 pki2_client binary was not found; blocking cloud onboarding."
    return 1
  fi

  log_info "Running PKI 2.0 factory identity verification via $bin_path..." >&2
  local err_file out_json err_msg serial
  err_file=$(mktemp)
  if out_json=$("$bin_path" --mode verify-factory --factory-dir "$factory_dir" --host-config "$cfg_file" --manufacturing-pubkey "$mfg_pubkey" --wan-pci "$wan_pci" --interface-map "$iface_map" --output json 2>"$err_file"); then
    rm -f "$err_file"
    serial=$(jq -r '.serial // empty' <<< "$out_json" 2>/dev/null || true)
    if [ -n "$serial" ]; then
      log_info "PKI 2.0 factory identity verified (serial: $serial) [OK]." >&2
      printf '%s\n' "$serial"
      return 0
    fi
    log_error "PKI 2.0 factory verification returned empty serial; blocking cloud onboarding."
    return 1
  fi

  err_msg=$(cat "$err_file" 2>/dev/null || true)
  rm -f "$err_file"
  log_error "PKI 2.0 factory identity verification failed: ${err_msg:-unknown error}"
  log_error "Blocking cloud onboarding while preserving local routing functionality."
  return 1
}

# pki2_should_write_interface_map <factory_verified>
# Returns 0 only when factory_verified is "true"; 1 otherwise (no legacy/disabled mode).
pki2_should_write_interface_map() {
  local factory_verified="${1:-false}"
  [ "$factory_verified" = "true" ]
}

# pki2_has_operational_certs <device_certs_dir>
# Returns 0 if operational.pem, key.pem, and operational.ca exist and are non-empty.
# Note: existence only indicates whether enrollment may be skipped; callers MUST still
# validate credentials with pki2_verify_operational_certs before starting cloud onboarding.
pki2_has_operational_certs() {
  local dir="${1:-/etc/olg/device-certs}"
  [ -s "$dir/operational.pem" ] && [ -s "$dir/key.pem" ] && [ -s "$dir/operational.ca" ]
}

# pki2_verify_operational_certs <bin_path> <config_file> <factory_dir> <device_certs_dir>
# Performs full cryptographic and policy validation of existing operational credentials.
pki2_verify_operational_certs() {
  local bin_path="${1:-}"
  local cfg_file="${2:-}"
  local factory_dir="${3:-/etc/olg/factory}"
  local device_dir="${4:-/etc/olg/device-certs}"

  if [ -z "$bin_path" ] || [ ! -x "$bin_path" ]; then
    log_error "PKI 2.0 pki2_client binary was not found; cannot validate operational credentials."
    return 1
  fi

  local err_file out_json err_msg serial
  err_file=$(mktemp)
  if out_json=$("$bin_path" --mode verify-operational --factory-dir "$factory_dir" --host-config "$cfg_file" --device-certs-dir "$device_dir" --output json 2>"$err_file"); then
    rm -f "$err_file"
    serial=$(jq -r '.serial // empty' <<< "$out_json" 2>/dev/null || true)
    if [ -n "$serial" ]; then
      log_info "PKI 2.0 operational credentials verified (serial: $serial) [OK]." >&2
      return 0
    fi
    log_error "PKI 2.0 operational credential verification returned empty serial; blocking cloud onboarding."
    return 1
  fi

  err_msg=$(cat "$err_file" 2>/dev/null || true)
  rm -f "$err_file"
  log_error "PKI 2.0 operational credential verification failed: ${err_msg:-unknown error}"
  return 1
}

# pki2_enroll_operational <bin_path> <config_file> <factory_dir> <device_certs_dir>
# Runs Phase 4 initial EST enrollment (/simpleenroll) after VyOS WAN routing is up.
pki2_enroll_operational() {
  local bin_path="${1:-}"
  local cfg_file="${2:-}"
  local factory_dir="${3:-/etc/olg/factory}"
  local device_dir="${4:-/etc/olg/device-certs}"

  if [ -z "$bin_path" ] || [ ! -x "$bin_path" ]; then
    log_error "PKI 2.0 pki2_client binary was not found; skipping EST enrollment."
    return 1
  fi

  log_info "Running Phase 4 EST operational enrollment via $bin_path..." >&2
  local err_file out_json err_msg
  err_file=$(mktemp)
  if out_json=$("$bin_path" --mode enroll --factory-dir "$factory_dir" --host-config "$cfg_file" --device-certs-dir "$device_dir" --output json 2>"$err_file"); then
    rm -f "$err_file"
    log_info "EST enrollment completed successfully for $(jq -r '.serial // "unknown"' <<< "$out_json" 2>/dev/null || echo "appliance") [OK]." >&2
    return 0
  fi

  err_msg=$(cat "$err_file" 2>/dev/null || true)
  rm -f "$err_file"
  log_error "EST operational enrollment failed: ${err_msg:-unknown error}"
  return 1
}

# pki2_begin_orchestrator_execution <boot_ctx_file> <local_state_file> <cloud_state_file> [auth_lock_file]
# Atomically revokes any stale orchestrator authorization and marks local state INITIALIZING
# under a short critical section before factory verification or hardware setup runs.
pki2_begin_orchestrator_execution() {
  local boot_ctx_file="${1:?boot_ctx_file required}"
  local local_state_file="${2:?local_state_file required}"
  local cloud_state_file="${3:?cloud_state_file required}"
  local auth_lock_file="${4:-/run/olg/pki2-auth.lock}"

  local now_ts
  now_ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
  mkdir -p "$(dirname "$boot_ctx_file")" "$(dirname "$local_state_file")" "$(dirname "$cloud_state_file")" "$(dirname "$auth_lock_file")"

  (
    if command -v flock >/dev/null 2>&1; then
      flock -w 5 8 || true
    fi
    rm -f "$boot_ctx_file" "$(dirname "$boot_ctx_file")/ucentral-auth.json"
    jq -n \
      --arg state "INITIALIZING" \
      --arg updated_at "$now_ts" \
      '{state: $state, updated_at: $updated_at}' > "${local_state_file}.tmp"
    chmod 0644 "${local_state_file}.tmp" 2>/dev/null || true
    mv -f "${local_state_file}.tmp" "$local_state_file"

    jq -n \
      --arg state "ENROLLMENT_PENDING" \
      --arg last_error "orchestrator initializing" \
      --argjson permanent false \
      --arg updated_at "$now_ts" \
      '{state: $state, last_error: $last_error, permanent: $permanent, updated_at: $updated_at}' > "${cloud_state_file}.tmp"
    chmod 0644 "${cloud_state_file}.tmp" 2>/dev/null || true
    mv -f "${cloud_state_file}.tmp" "$cloud_state_file"
  ) 8>"$auth_lock_file"
}

# pki2_write_local_handoff <boot_ctx_file> <local_state_file> <cloud_state_file> <factory_verified> <serial> <isolation_confirmed> <compose_file> <factory_dir> <device_certs_dir> <config_file> [execution_id] [auth_lock_file]
# Writes separated local readiness and boot PKI2 handoff context for olg-pki2.service.
pki2_write_local_handoff() {
  local boot_ctx_file="${1:?boot_ctx_file required}"
  local local_state_file="${2:?local_state_file required}"
  local cloud_state_file="${3:?cloud_state_file required}"
  local factory_verified="${4:-false}"
  local serial="${5:-}"
  local isolation_confirmed="${6:-false}"
  local compose_file="${7:-/opt/olg/docker-compose.yml}"
  local factory_dir="${8:-/etc/olg/factory}"
  local device_certs_dir="${9:-/etc/olg/device-certs}"
  local config_file="${10:-/usr/share/olg/pki2/config.json}"
  local execution_id="${11:-}"
  local auth_lock_file="${12:-/run/olg/pki2-auth.lock}"

  local now_ts boot_id=""
  now_ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
  if [ -r /proc/sys/kernel/random/boot_id ]; then
    boot_id=$(tr -d '[:space:]' < /proc/sys/kernel/random/boot_id 2>/dev/null || true)
  fi
  [ -z "$boot_id" ] && boot_id="boot-$(date +%s)-$$"
  if [ -z "$execution_id" ] && [ -r /proc/sys/kernel/random/uuid ]; then
    execution_id=$(tr -d '[:space:]' < /proc/sys/kernel/random/uuid 2>/dev/null || true)
  fi
  [ -z "$execution_id" ] && execution_id="exec-$(date +%s)-$$"

  mkdir -p "$(dirname "$boot_ctx_file")" "$(dirname "$local_state_file")" "$(dirname "$cloud_state_file")" "$(dirname "$auth_lock_file")"

  (
    if command -v flock >/dev/null 2>&1; then
      flock -w 5 8 || true
    fi

    jq -n \
      --arg state "READY" \
      --arg vyos "reachable" \
      --arg nats "ready" \
      --arg updated_at "$now_ts" \
      '{state: $state, vyos: $vyos, nats: $nats, updated_at: $updated_at}' > "${local_state_file}.tmp"
    chmod 0644 "${local_state_file}.tmp" 2>/dev/null || true
    mv -f "${local_state_file}.tmp" "$local_state_file"

    local fv_bool=false iso_bool=false
    [ "$factory_verified" = "true" ] && fv_bool=true
    [ "$isolation_confirmed" = "true" ] && iso_bool=true

    jq -n \
      --arg boot_id "$boot_id" \
      --arg execution_id "$execution_id" \
      --argjson factory_verified "$fv_bool" \
      --arg serial "$serial" \
      --argjson isolation_confirmed "$iso_bool" \
      --arg compose_file "$compose_file" \
      --arg factory_dir "$factory_dir" \
      --arg device_certs_dir "$device_certs_dir" \
      --arg host_config_path "$config_file" \
      --arg local_state "READY" \
      --arg updated_at "$now_ts" \
      '{
        boot_id: $boot_id,
        execution_id: $execution_id,
        factory_verified: $factory_verified,
        serial: $serial,
        isolation_confirmed: $isolation_confirmed,
        compose_file: $compose_file,
        factory_dir: $factory_dir,
        device_certs_dir: $device_certs_dir,
        host_config_path: $host_config_path,
        local_state: $local_state,
        updated_at: $updated_at
      }' > "${boot_ctx_file}.tmp"
    chmod 0600 "${boot_ctx_file}.tmp" 2>/dev/null || true
    mv -f "${boot_ctx_file}.tmp" "$boot_ctx_file"

    local init_cloud_state="ENROLLMENT_PENDING" init_err="" init_perm=false
    if [ "$fv_bool" != "true" ]; then
      init_cloud_state="ENROLLMENT_BLOCKED"
      init_err="factory identity verification failed on current boot"
      init_perm=true
    elif [ "$iso_bool" != "true" ]; then
      init_cloud_state="ISOLATION_FAILURE"
      init_err="ucentral-client isolation not confirmed during startup"
    fi
    jq -n \
      --arg state "$init_cloud_state" \
      --arg serial "$serial" \
      --arg last_error "$init_err" \
      --argjson permanent "$init_perm" \
      --arg updated_at "$now_ts" \
      '{state: $state, serial: $serial, last_error: $last_error, permanent: $permanent, updated_at: $updated_at}' > "${cloud_state_file}.tmp"
    chmod 0644 "${cloud_state_file}.tmp" 2>/dev/null || true
    mv -f "${cloud_state_file}.tmp" "$cloud_state_file"
  ) 8>"$auth_lock_file"
}

# pki2_apply_ucentral_lifecycle <compose_file> <factory_verified>
pki2_apply_ucentral_lifecycle() {
  local compose_file="${1:-}"
  local factory_verified="${2:-false}"

  if pki2_should_write_interface_map "$factory_verified"; then
    docker compose -f "$compose_file" up -d ucentral-client
    return $?
  fi

  log_error "PKI 2.0 factory verification failed: ucentral-client will NOT be started (cloud onboarding blocked)."
  pki2_stop_ucentral_client "$compose_file"
}

# pki2_sync_interface_maps <factory_verified> <iface_map_file> <guest_map_file> <sys_serial> <allow_fallback> <mappings_json>
# Writes /etc/ucentral/interface_map.json only when PKI 2.0 factory verification succeeds.
# Always writes a local-only hardware map to guest_map_file so VyOS local routing works
# even when factory identity verification fails (without writing an unverified serial).
pki2_sync_interface_maps() {
  local factory_verified="${1:-false}"
  local iface_map_file="${2:?iface_map_file required}"
  local guest_map_file="${3:?guest_map_file required}"
  local sys_serial="${4:-}"
  local allow_fallback="${5:-false}"
  local mappings_json="${6:-}"

  if pki2_should_write_interface_map "$factory_verified"; then
    local tmp_file="${iface_map_file}.tmp"
    cat <<EOF > "$tmp_file"
{
  "serial": "${sys_serial}",
  "allow_inferred_fallback": ${allow_fallback},
  "mappings": [
    ${mappings_json}
  ]
}
EOF
    chmod 0644 "$tmp_file" 2>/dev/null || true
    mv -f "$tmp_file" "$iface_map_file"
    log_info "Reconciled interface map at $iface_map_file (serial: $sys_serial) [OK]."

    cp -f "$iface_map_file" "$guest_map_file"
    chmod 0644 "$guest_map_file" 2>/dev/null || true
    log_info "Synchronized interface map to guest secrets at $guest_map_file [OK]."
    return 0
  fi

  log_error "PKI 2.0 factory verification failed: preserving existing $iface_map_file untouched (tamper/diagnostic evidence retained)."
  local guest_tmp="${guest_map_file}.tmp"
  cat <<EOF > "$guest_tmp"
{
  "serial": "",
  "allow_inferred_fallback": ${allow_fallback},
  "mappings": [
    ${mappings_json}
  ]
}
EOF
  chmod 0644 "$guest_tmp" 2>/dev/null || true
  mv -f "$guest_tmp" "$guest_map_file"
  log_info "Synchronized local-only hardware interface map to $guest_map_file (cloud identity omitted) [OK]."
}

# pki2_is_valid_mac <mac>
pki2_is_valid_mac() {
  local mac
  mac=$(printf '%s' "${1:-}" | tr '[:upper:]' '[:lower:]')
  [[ "$mac" =~ ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ ]] || return 1
  [ "$mac" != "00:00:00:00:00:00" ] && [ "$mac" != "ff:ff:ff:ff:ff:ff" ]
}

# pki2_recover_mapping_mac <pci_address> <role> <map_file...>
# Recovers a validated mac_address from existing interface_map.json files when sysfs MAC
# discovery is unavailable (e.g., NIC already bound to vfio-pci).
pki2_recover_mapping_mac() {
  local pci_address="${1:-}"
  local role="${2:-}"
  shift 2
  local map_file mac=""
  for map_file in "$@"; do
    [ -n "$map_file" ] && [ -f "$map_file" ] || continue
    mac=$(jq -r --arg pci "$pci_address" --arg role "$role" '
      .mappings[]? |
      select(
        if $pci != "" then
          (.pci_address == $pci) and (($role == "") or (.role == $role or .vyos_port == $role))
        elif $role != "" then
          (.role == $role or .vyos_port == $role)
        else
          false
        end
      ) |
      .mac_address // empty
    ' "$map_file" 2>/dev/null | head -n1 || true)
    mac=$(printf '%s' "$mac" | tr '[:upper:]' '[:lower:]')
    if pki2_is_valid_mac "$mac"; then
      printf '%s\n' "$mac"
      return 0
    fi
  done
  return 1
}

# pki2_verify_factory_mount <factory_dir>
# Unconditionally verifies that factory_dir is mounted read-only (ro) as ext4 from the
# unique OLG_CERTS device (and not on the root filesystem). Fails closed on missing OLG_CERTS
# or blkid errors.
pki2_verify_factory_mount() {
  local factory_dir="${1:-/etc/olg/factory}"

  local certs_devs certs_dev blkid_rc=0
  certs_devs=$(blkid -o device -t LABEL=OLG_CERTS 2>/dev/null) || blkid_rc=$?
  if [ "$blkid_rc" -eq 2 ] || { [ "$blkid_rc" -eq 0 ] && [ -z "$certs_devs" ]; }; then
    log_error "OLG_CERTS partition not found; cannot verify factory mount '$factory_dir'."
    return 1
  elif [ "$blkid_rc" -ne 0 ]; then
    log_error "blkid inspection for OLG_CERTS failed (exit $blkid_rc); failing closed."
    return 1
  fi
  if [ "$(printf '%s\n' "$certs_devs" | wc -l)" -ne 1 ]; then
    log_error "Multiple OLG_CERTS partitions found ($certs_devs); refusing ambiguous factory mount."
    return 1
  fi
  certs_dev="$certs_devs"

  if [ ! -d "$factory_dir" ]; then
    log_error "Factory mount directory '$factory_dir' does not exist."
    return 1
  fi

  local mnt_info mnt_source mnt_fstype mnt_opts root_source actual_label
  mnt_info=$(findmnt -n -o SOURCE,FSTYPE,OPTIONS --mountpoint "$factory_dir" 2>/dev/null || true)
  if [ -z "$mnt_info" ]; then
    log_error "OLG_CERTS is not mounted at '$factory_dir'; refusing to trust unmounted factory directory."
    return 1
  fi

  read -r mnt_source mnt_fstype mnt_opts <<< "$mnt_info"
  root_source=$(findmnt -n -o SOURCE --mountpoint / 2>/dev/null || true)
  if [ -n "$root_source" ] && [ "$mnt_source" = "$root_source" ]; then
    log_error "Factory directory '$factory_dir' is backed by root filesystem '$root_source'."
    return 1
  fi
  if [ "$mnt_source" != "$certs_dev" ]; then
    log_error "Factory mount source '$mnt_source' does not match OLG_CERTS device '$certs_dev'."
    return 1
  fi
  if [ "$mnt_fstype" != "ext4" ]; then
    log_error "Factory mount '$factory_dir' filesystem is '$mnt_fstype' (expected ext4)."
    return 1
  fi
  actual_label=$(blkid -s LABEL -o value "$mnt_source" 2>/dev/null || true)
  if [ "$actual_label" != "OLG_CERTS" ]; then
    log_error "Factory mount source '$mnt_source' label is '$actual_label' (expected OLG_CERTS)."
    return 1
  fi
  if [[ ",$mnt_opts," != *",ro,"* ]]; then
    log_error "Factory mount '$factory_dir' is not mounted read-only (options: $mnt_opts)."
    return 1
  fi
  return 0
}
