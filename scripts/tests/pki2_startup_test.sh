#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

log_info() { echo "[INFO] $*"; }
log_error() { echo "ERR: $*" >&2; }

# shellcheck source=../lib/pki2.sh
source "$REPO_ROOT/scripts/lib/pki2.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

assert_eq() {
  local got="$1" want="$2" msg="$3"
  if [ "$got" != "$want" ]; then
    echo "FAIL ($msg): got=$got want=$want" >&2
    exit 1
  fi
}

# Build real pki2_client binary so validate-config is tested end-to-end with Go
PKI2_BIN="$TMP_DIR/pki2_client"
(cd "$REPO_ROOT/tools" && go build -o "$PKI2_BIN" ./cmd/pki2_client)

# 1. Missing immutable runtime config must fail closed (no legacy mode)
if pki2_validate_runtime_config "$PKI2_BIN" "$TMP_DIR/nonexistent.json" 2>/dev/null; then
  echo "FAIL: missing runtime config must fail closed" >&2
  exit 1
fi

if pki2_should_write_interface_map "false"; then
  echo "FAIL: unverified state must never allow writing ucentral interface_map.json" >&2
  exit 1
fi

# 2. Legacy enabled:false config must be rejected (fail closed)
printf '{"enabled":false,"est_url":"https://est.example.com"}\n' > "$TMP_DIR/disabled.json"
if pki2_validate_runtime_config "$PKI2_BIN" "$TMP_DIR/disabled.json" 2>/dev/null; then
  echo "FAIL: enabled=false must be rejected" >&2
  exit 1
fi

# 3. Valid immutable runtime config
printf '{"est_url":"https://est.example.com/.well-known/est","environment":"production"}\n' > "$TMP_DIR/pki2.json"
if ! pki2_validate_runtime_config "$PKI2_BIN" "$TMP_DIR/pki2.json"; then
  echo "FAIL: valid runtime config must pass" >&2
  exit 1
fi

# 4. Corrupt / invalid-type / missing-est_url runtime configs fail closed
for bad_body in '{bad json' '{"environment":"production"}' '{"est_url":"http://est.example.com"}' '{"est_url":"https://est.example.com","environment":null}'; do
  printf '%s' "$bad_body" > "$TMP_DIR/corrupt.json"
  if pki2_validate_runtime_config "$PKI2_BIN" "$TMP_DIR/corrupt.json" 2>/dev/null; then
    echo "FAIL: invalid runtime config ($bad_body) must fail closed" >&2
    exit 1
  fi
done

# 5. Missing pki2_client binary must fail closed
if pki2_validate_runtime_config "" "$TMP_DIR/pki2.json" 2>/dev/null; then
  echo "FAIL: missing pki2_client binary must fail closed" >&2
  exit 1
fi

# 6. Verify factory success and failure with mock pki2_client & mock docker
MOCK_BIN_DIR="$TMP_DIR/bin"
mkdir -p "$MOCK_BIN_DIR"
DOCKER_LOG="$TMP_DIR/docker.log"
COMPOSE_FILE="$TMP_DIR/docker-compose.yml"
: > "$COMPOSE_FILE"

cat <<EOF > "$MOCK_BIN_DIR/docker"
#!/usr/bin/env bash
echo "\$*" >> "$DOCKER_LOG"
EOF
chmod +x "$MOCK_BIN_DIR/docker"
export PATH="$MOCK_BIN_DIR:$PATH"

cat <<EOF > "$TMP_DIR/pki2_ok"
#!/usr/bin/env bash
echo "\$*" > "$TMP_DIR/pki2_args.log"
echo '{"serial":"089798eeb450","hardware_verified":true}'
EOF
chmod +x "$TMP_DIR/pki2_ok"

serial=$(pki2_verify_factory "$TMP_DIR/pki2_ok" "$TMP_DIR/pki2.json" "0000:02:00.0" "$TMP_DIR/iface.json" "$TMP_DIR/mfg.pub" "$TMP_DIR/custom_factory")
assert_eq "$serial" "089798eeb450" "pki2_verify_factory should return serial"
grep -q -- "--factory-dir $TMP_DIR/custom_factory" "$TMP_DIR/pki2_args.log"
if grep -q 'PKI2_FACTORY_DIR:-' "$REPO_ROOT/scripts/startup_node.sh"; then
  echo "FAIL: startup_node.sh must not allow PKI2_FACTORY_DIR production override" >&2
  exit 1
fi

if ! pki2_should_write_interface_map "true"; then
  echo "FAIL: verified PKI2 should allow writing interface_map.json" >&2
  exit 1
fi

pki2_apply_ucentral_lifecycle "$COMPOSE_FILE" "true"
grep -q "up -d ucentral-client" "$DOCKER_LOG"

cat <<'EOF' > "$TMP_DIR/pki2_fail"
#!/usr/bin/env bash
echo "IDENTITY_TAMPER_DETECTED: mismatch" >&2
exit 1
EOF
chmod +x "$TMP_DIR/pki2_fail"

: > "$DOCKER_LOG"
if pki2_verify_factory "$TMP_DIR/pki2_fail" "$TMP_DIR/pki2.json" "0000:02:00.0" "$TMP_DIR/iface.json" >/dev/null 2>&1; then
  echo "FAIL: pki2_verify_factory should fail on exit 1" >&2
  exit 1
fi

if pki2_should_write_interface_map "false"; then
  echo "FAIL: failed PKI2 verification must not overwrite interface_map.json" >&2
  exit 1
fi

pki2_apply_ucentral_lifecycle "$COMPOSE_FILE" "false"
grep -q "stop ucentral-client" "$DOCKER_LOG"
if grep -q "up -d ucentral-client" "$DOCKER_LOG"; then
  echo "FAIL: failed PKI2 verification must not start ucentral-client" >&2
  exit 1
fi

# 6b. Missing compose file or failing docker compose stop must fail closed
if pki2_stop_ucentral_client "$TMP_DIR/missing-compose.yml" 2>/dev/null; then
  echo "FAIL: pki2_stop_ucentral_client must fail when compose file is missing" >&2
  exit 1
fi
if pki2_apply_ucentral_lifecycle "$TMP_DIR/missing-compose.yml" "false" 2>/dev/null; then
  echo "FAIL: pki2_apply_ucentral_lifecycle must fail when compose file is missing" >&2
  exit 1
fi

cat <<'EOF' > "$MOCK_BIN_DIR/docker"
#!/usr/bin/env bash
exit 1
EOF
chmod +x "$MOCK_BIN_DIR/docker"
if pki2_stop_ucentral_client "$COMPOSE_FILE" 2>/dev/null; then
  echo "FAIL: pki2_stop_ucentral_client must fail when docker compose stop fails" >&2
  exit 1
fi
if pki2_apply_ucentral_lifecycle "$COMPOSE_FILE" "false" 2>/dev/null; then
  echo "FAIL: pki2_apply_ucentral_lifecycle must fail when docker compose stop fails" >&2
  exit 1
fi
cat <<EOF > "$MOCK_BIN_DIR/docker"
#!/usr/bin/env bash
echo "\$*" >> "$DOCKER_LOG"
EOF
chmod +x "$MOCK_BIN_DIR/docker"

# 7. Decoupled local hardware map vs cloud identity map on verification failure & success
UCENTRAL_MAP="$TMP_DIR/ucentral_interface_map.json"
GUEST_MAP="$TMP_DIR/guest_interface_map.json"
SAMPLE_MAPPING='{"host_port":"eth0","pci_address":"0000:02:00.0","vyos_port":"wan","role":"wan"}'

# 7a. Fresh uncommissioned cold boot (no pre-existing ucentral map) -> guest map written, ucentral map NOT created
rm -f "$UCENTRAL_MAP" "$GUEST_MAP"
pki2_sync_interface_maps "false" "$UCENTRAL_MAP" "$GUEST_MAP" "" "false" "$SAMPLE_MAPPING"
if [ -e "$UCENTRAL_MAP" ]; then
  echo "FAIL: uncommissioned failed verification must not create ucentral interface_map.json" >&2
  exit 1
fi
if [ ! -f "$GUEST_MAP" ] || ! jq -e '.mappings | length == 1' "$GUEST_MAP" >/dev/null; then
  echo "FAIL: guest interface_map.json must be populated for VyOS local routing" >&2
  exit 1
fi
assert_eq "$(jq -r '.serial' "$GUEST_MAP")" "" "guest map serial must be empty on failed verification"

# 7a-bis. When WAN is already bound to vfio-pci, prefer guest map over stale/tampered cloud map,
# require strict PCI match, and validate returned MACs.
cat <<'EOF' > "$UCENTRAL_MAP"
{
  "serial": "deadbeefcafe",
  "mappings": [
    {"host_port": "eth0", "pci_address": "0000:02:00.0", "mac_address": "aa:bb:cc:dd:ee:ff", "vyos_port": "wan", "role": "wan"}
  ]
}
EOF
cat <<'EOF' > "$GUEST_MAP"
{
  "serial": "",
  "allow_inferred_fallback": false,
  "mappings": [
    {"host_port": "eth0", "pci_address": "0000:02:00.0", "mac_address": "08:97:98:EE:B4:50", "vyos_port": "wan", "role": "wan"}
  ]
}
EOF
recovered_wan_mac=$(pki2_recover_mapping_mac "0000:02:00.0" "wan" "$GUEST_MAP" "$UCENTRAL_MAP")
assert_eq "$recovered_wan_mac" "08:97:98:ee:b4:50" "must prefer guest map over stale cloud map and lowercase MAC"

if pki2_recover_mapping_mac "0000:09:00.0" "wan" "$GUEST_MAP" >/dev/null 2>&1; then
  echo "FAIL: role=wan must not match when PCI address differs" >&2
  exit 1
fi

cat <<'EOF' > "$GUEST_MAP"
{
  "serial": "",
  "mappings": [
    {"host_port": "eth0", "pci_address": "0000:02:00.0", "mac_address": "00:00:00:00:00:00", "vyos_port": "wan", "role": "wan"},
    {"host_port": "eth1", "pci_address": "0000:03:00.0", "mac_address": "not-a-mac", "vyos_port": "lan1", "role": "lan"}
  ]
}
EOF
if pki2_recover_mapping_mac "0000:02:00.0" "wan" "$GUEST_MAP" >/dev/null 2>&1; then
  echo "FAIL: all-zero MAC must be rejected" >&2
  exit 1
fi
if pki2_recover_mapping_mac "0000:03:00.0" "lan" "$GUEST_MAP" >/dev/null 2>&1; then
  echo "FAIL: malformed MAC must be rejected" >&2
  exit 1
fi

# 7b. Existing tampered ucentral map -> preserved untouched, guest map still updated
printf '{"serial":"deadbeefcafe"}' > "$UCENTRAL_MAP"
pki2_sync_interface_maps "false" "$UCENTRAL_MAP" "$GUEST_MAP" "" "false" "$SAMPLE_MAPPING"
assert_eq "$(jq -r '.serial' "$UCENTRAL_MAP")" "deadbeefcafe" "tampered ucentral map must be preserved"
if ! jq -e '.mappings[0].vyos_port == "wan"' "$GUEST_MAP" >/dev/null; then
  echo "FAIL: guest map must still be updated for local routing" >&2
  exit 1
fi

# 7c. Successful verification -> both ucentral map and guest map carry verified serial
pki2_sync_interface_maps "true" "$UCENTRAL_MAP" "$GUEST_MAP" "089798eeb450" "false" "$SAMPLE_MAPPING"
assert_eq "$(jq -r '.serial' "$UCENTRAL_MAP")" "089798eeb450" "verified ucentral map serial"
assert_eq "$(jq -r '.serial' "$GUEST_MAP")" "089798eeb450" "verified guest map serial"

# 8. Runtime mount verification (blkid + findmnt)
FACTORY_MNT="$TMP_DIR/factory_mnt"
mkdir -p "$FACTORY_MNT"
cat <<'EOF' > "$MOCK_BIN_DIR/blkid"
#!/usr/bin/env bash
if [ "$1" = "-o" ] && [ "$2" = "device" ]; then
  if [ -n "${MOCK_BLKID_EXIT:-}" ]; then
    exit "$MOCK_BLKID_EXIT"
  fi
  echo "${MOCK_BLKID_DEVICE:-/dev/nvme0n1p3}"
elif [ "$1" = "-s" ] && [ "$2" = "LABEL" ]; then
  echo "${MOCK_BLKID_LABEL:-OLG_CERTS}"
fi
EOF
cat <<'EOF' > "$MOCK_BIN_DIR/findmnt"
#!/usr/bin/env bash
if [ "$*" = "-n -o SOURCE --mountpoint /" ]; then
  echo "/dev/nvme0n1p2"
elif [[ "$*" == *"--mountpoint"* ]]; then
  echo "${MOCK_FINDMNT_LINE:-/dev/nvme0n1p3 ext4 ro,nosuid,nodev,noexec}"
fi
EOF
chmod +x "$MOCK_BIN_DIR/blkid" "$MOCK_BIN_DIR/findmnt"

if ! pki2_verify_factory_mount "$FACTORY_MNT"; then
  echo "FAIL: valid read-only ext4 OLG_CERTS mount must pass" >&2
  exit 1
fi
if MOCK_BLKID_EXIT=2 pki2_verify_factory_mount "$FACTORY_MNT" 2>/dev/null; then
  echo "FAIL: missing OLG_CERTS partition must fail closed" >&2
  exit 1
fi
if MOCK_BLKID_EXIT=1 pki2_verify_factory_mount "$FACTORY_MNT" 2>/dev/null; then
  echo "FAIL: blkid error must fail closed" >&2
  exit 1
fi
if PKI2_REQUIRE_FACTORY_MOUNT=false pki2_verify_factory_mount "$FACTORY_MNT" 2>/dev/null && MOCK_BLKID_EXIT=2 PKI2_REQUIRE_FACTORY_MOUNT=false pki2_verify_factory_mount "$FACTORY_MNT" 2>/dev/null; then
  echo "FAIL: PKI2_REQUIRE_FACTORY_MOUNT=false must not bypass OLG_CERTS mount verification" >&2
  exit 1
fi
if MOCK_FINDMNT_LINE="/dev/nvme0n1p3 ext4 rw,relatime" pki2_verify_factory_mount "$FACTORY_MNT" 2>/dev/null; then
  echo "FAIL: rw factory mount must be rejected" >&2
  exit 1
fi
if MOCK_FINDMNT_LINE="/dev/nvme0n1p3 xfs ro" pki2_verify_factory_mount "$FACTORY_MNT" 2>/dev/null; then
  echo "FAIL: non-ext4 factory mount must be rejected" >&2
  exit 1
fi
if MOCK_FINDMNT_LINE="/dev/nvme0n1p2 ext4 ro" pki2_verify_factory_mount "$FACTORY_MNT" 2>/dev/null; then
  echo "FAIL: wrong source / rootfs factory mount must be rejected" >&2
  exit 1
fi
if MOCK_BLKID_LABEL="WRONG_LABEL" pki2_verify_factory_mount "$FACTORY_MNT" 2>/dev/null; then
  echo "FAIL: wrong label factory mount must be rejected" >&2
  exit 1
fi

# 9. reset_appliance.sh preserves /etc/olg/factory and /usr/share/olg/pki2/* while clearing operational state
RESET_ROOT="$TMP_DIR/reset_root"
mkdir -p "$RESET_ROOT/etc/olg/factory" "$RESET_ROOT/usr/share/olg/pki2" "$RESET_ROOT/etc/olg/device-certs" "$RESET_ROOT/etc/olg/client" "$RESET_ROOT/etc/ucentral" "$RESET_ROOT/run/olg"
printf 'birth-cert' > "$RESET_ROOT/etc/olg/factory/birth.crt"
printf 'mfg-pub' > "$RESET_ROOT/usr/share/olg/pki2/manufacturing_root.pub"
printf '{"est_url":"https://est.example.com"}\n' > "$RESET_ROOT/usr/share/olg/pki2/config.json"
printf 'op-cert' > "$RESET_ROOT/etc/olg/device-certs/operational.pem"
printf '{}' > "$RESET_ROOT/etc/olg/device-certs/pending-enroll.json"
printf 'client-cfg' > "$RESET_ROOT/etc/olg/client/config.json"
printf '{}' > "$RESET_ROOT/etc/ucentral/interface_map.json"
printf '{}' > "$RESET_ROOT/run/olg/factory-verification.json"
printf '{}' > "$RESET_ROOT/run/olg/boot-pki2-context.json"
printf '{}' > "$RESET_ROOT/run/olg/cloud-state.json"
printf '{}' > "$RESET_ROOT/run/olg/local-state.json"

bash "$REPO_ROOT/scripts/reset_appliance.sh" --target-root "$RESET_ROOT" --no-reboot >/dev/null
assert_eq "$(cat "$RESET_ROOT/etc/olg/factory/birth.crt")" "birth-cert" "reset must preserve birth.crt"
assert_eq "$(cat "$RESET_ROOT/usr/share/olg/pki2/manufacturing_root.pub")" "mfg-pub" "reset must preserve /usr/share/olg/pki2/manufacturing_root.pub"
if [ ! -f "$RESET_ROOT/usr/share/olg/pki2/config.json" ]; then
  echo "FAIL: reset must preserve /usr/share/olg/pki2/config.json" >&2
  exit 1
fi
if [ ! -f "$RESET_ROOT/run/olg/reboot-required" ]; then
  echo "FAIL: reset_appliance.sh must create /run/olg/reboot-required" >&2
  exit 1
fi
if bash "$REPO_ROOT/scripts/reset_appliance.sh" --no-reboot 2>/dev/null; then
  echo "FAIL: live --no-reboot without OLG_ALLOW_LIVE_NO_REBOOT=true must be rejected" >&2
  exit 1
fi
if ! grep -q "orchestrator.lock" "$REPO_ROOT/scripts/startup_node.sh" || ! grep -q "orchestrator.lock" "$REPO_ROOT/scripts/reset_appliance.sh"; then
  echo "FAIL: reset_appliance.sh and startup_node.sh must serialize via /run/olg/orchestrator.lock" >&2
  exit 1
fi
if ! grep -q "pki2_stop_ucentral_client" "$REPO_ROOT/scripts/reset_appliance.sh"; then
  echo "FAIL: reset_appliance.sh must reuse pki2_stop_ucentral_client" >&2
  exit 1
fi
if [ -e "$RESET_ROOT/etc/olg/device-certs/operational.pem" ] || [ -e "$RESET_ROOT/etc/olg/device-certs/pending-enroll.json" ] || [ -e "$RESET_ROOT/etc/olg/client/config.json" ] || [ -e "$RESET_ROOT/etc/ucentral/interface_map.json" ] || [ -e "$RESET_ROOT/run/olg/boot-pki2-context.json" ] || [ -e "$RESET_ROOT/run/olg/cloud-state.json" ] || [ -e "$RESET_ROOT/run/olg/local-state.json" ]; then
  echo "FAIL: reset_appliance.sh did not clear operational/lifecycle state" >&2
  exit 1
fi

# 10. T07, T21, T32, T39, T40: Env override cannot disable, empty OLG_CERTS blocks,
# non-PKI2 image rejected, active ucentral-client stop verified, compose restart=on-failure.
if OLG_PKI2_ENABLED=false pki2_should_write_interface_map "false"; then
  echo "FAIL: T07 OLG_PKI2_ENABLED=false must not enable unverified onboarding" >&2
  exit 1
fi

EMPTY_FACTORY="$TMP_DIR/empty_factory"
mkdir -p "$EMPTY_FACTORY/lost+found"
printf '%s\n' '-----BEGIN PUBLIC KEY-----' 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==' '-----END PUBLIC KEY-----' > "$TMP_DIR/dummy_mfg.pub"
if "$PKI2_BIN" --mode verify-factory --host-config "$TMP_DIR/pki2.json" --factory-dir "$EMPTY_FACTORY" --manufacturing-pubkey "$TMP_DIR/dummy_mfg.pub" --boot-record "$TMP_DIR/boot.json" --interface-map "$TMP_DIR/empty_iface.json" --skip-ownership-check >/dev/null 2>"$TMP_DIR/empty_err"; then
  echo "FAIL: T21 empty OLG_CERTS must fail verification" >&2
  exit 1
fi
grep -q "FACTORY_PROVISIONING_REQUIRED" "$TMP_DIR/empty_err"

printf '{"pki2_supported":true}\n' > "$TMP_DIR/img_ok.json"
printf '{"pki2_supported":false}\n' > "$TMP_DIR/img_old.json"
if ! pki2_check_image_compatibility "$TMP_DIR/img_ok.json"; then
  echo "FAIL: T32 valid PKI2 image must be accepted" >&2
  exit 1
fi
if pki2_check_image_compatibility "$TMP_DIR/img_old.json" 2>/dev/null; then
  echo "FAIL: T32 non-PKI2 image must be rejected" >&2
  exit 1
fi

cat <<'EOF' > "$MOCK_BIN_DIR/docker"
#!/usr/bin/env bash
if [[ "$*" == *"ps -q --status running ucentral-client"* ]]; then
  echo "still-running-id"
fi
EOF
chmod +x "$MOCK_BIN_DIR/docker"
set +e
PKI2_STOP_RETRY_DELAY=0 pki2_stop_ucentral_client "$COMPOSE_FILE" 2>/dev/null
rc=$?
set -e
assert_eq "$rc" "1" "T39 active ucentral-client after retries must return 1"

# Status query failure (docker compose ps fails) must return 2 (distinct from confirmed inactivity)
cat <<'EOF' > "$MOCK_BIN_DIR/docker"
#!/usr/bin/env bash
if [[ "$*" == *"ps -q --status running ucentral-client"* ]]; then
  exit 1
fi
EOF
chmod +x "$MOCK_BIN_DIR/docker"
set +e
PKI2_STOP_RETRY_DELAY=0 pki2_stop_ucentral_client "$COMPOSE_FILE" 2>/dev/null
rc=$?
set -e
assert_eq "$rc" "2" "T39 status query failure must return 2 instead of treating state as stopped"

# Bounded retry succeeds when container stops on second attempt
ATTEMPT_FILE="$TMP_DIR/stop_attempts"
echo "0" > "$ATTEMPT_FILE"
cat <<EOF > "$MOCK_BIN_DIR/docker"
#!/usr/bin/env bash
if [[ "\$*" == *"ps -q --status running ucentral-client"* ]]; then
  n=\$(cat "$ATTEMPT_FILE")
  n=\$((n + 1))
  echo "\$n" > "$ATTEMPT_FILE"
  if [ "\$n" -lt 2 ]; then
    echo "running-first-attempt"
  fi
fi
EOF
chmod +x "$MOCK_BIN_DIR/docker"
if ! PKI2_STOP_RETRY_DELAY=0 pki2_stop_ucentral_client "$COMPOSE_FILE" 2>/dev/null; then
  echo "FAIL: bounded retry should succeed when container stops on attempt 2" >&2
  exit 1
fi

if ! grep -q "restart: on-failure" "$REPO_ROOT/config/docker-compose.yml"; then
  echo "FAIL: T40 ucentral-client must use restart: on-failure" >&2
  exit 1
fi

if grep -q 'CLOUD_ISOLATION_FAILED' "$REPO_ROOT/scripts/startup_node.sh" || grep -q 'Pre-verification ucentral-client stop did not confirm isolation' "$REPO_ROOT/scripts/startup_node.sh"; then
  echo "FAIL: startup_node.sh must fail closed immediately on ucentral-client isolation failure" >&2
  exit 1
fi

# 11. Phase 4 operational cert presence, validation gate & EST enrollment hook
OP_DIR="$TMP_DIR/device_certs"
mkdir -p "$OP_DIR"
if pki2_has_operational_certs "$OP_DIR"; then
  echo "FAIL: empty device-certs dir must not report operational certs present" >&2
  exit 1
fi
printf 'cert' > "$OP_DIR/operational.pem"
printf 'key' > "$OP_DIR/key.pem"
printf 'ca' > "$OP_DIR/operational.ca"
if ! pki2_has_operational_certs "$OP_DIR"; then
  echo "FAIL: populated device-certs dir must report operational certs present" >&2
  exit 1
fi
# Dummy non-PEM files must NEVER pass operational credential validation (even with real pki2_client)
if pki2_verify_operational_certs "$PKI2_BIN" "$TMP_DIR/pki2.json" "$FACTORY_MNT" "$OP_DIR" 2>/dev/null; then
  echo "FAIL: pki2_verify_operational_certs must reject invalid/dummy operational files" >&2
  exit 1
fi
# Valid stub response should succeed, failing stub response should fail
if ! pki2_verify_operational_certs "$TMP_DIR/pki2_ok" "$TMP_DIR/pki2.json" "$FACTORY_MNT" "$OP_DIR" >/dev/null 2>&1; then
  echo "FAIL: pki2_verify_operational_certs should succeed when pki2_client --mode verify-operational succeeds" >&2
  exit 1
fi
grep -q -- "--mode verify-operational" "$TMP_DIR/pki2_args.log"
if pki2_verify_operational_certs "$TMP_DIR/pki2_fail" "$TMP_DIR/pki2.json" "$FACTORY_MNT" "$OP_DIR" >/dev/null 2>&1; then
  echo "FAIL: pki2_verify_operational_certs should fail when pki2_client --mode verify-operational fails" >&2
  exit 1
fi
# 12. F25/F50/F52: Bounded docker timeout, separated local/cloud handoff, and status CLI
HANG_BIN="$TMP_DIR/hang_bin"
mkdir -p "$HANG_BIN"
cat <<'EOF_HANG' > "$HANG_BIN/docker"
#!/usr/bin/env bash
sleep 30
exit 0
EOF_HANG
chmod +x "$HANG_BIN/docker"
t_start=$(date +%s)
if PATH="$HANG_BIN:$PATH" PKI2_DOCKER_CMD_TIMEOUT=1 PKI2_ISOLATION_MAX_WAIT_SECS=2 PKI2_STOP_RETRY_DELAY=0 pki2_stop_ucentral_client "$COMPOSE_FILE" 3 2>/dev/null; then
  echo "FAIL: hanging docker command must not report confirmed isolation" >&2
  exit 1
fi
t_elapsed=$(( $(date +%s) - t_start ))
if [ "$t_elapsed" -ge 10 ]; then
  echo "FAIL: hanging docker isolation check exceeded bounded timeout (${t_elapsed}s)" >&2
  exit 1
fi

HANDOFF_DIR="$TMP_DIR/handoff"
pki2_write_local_handoff "$HANDOFF_DIR/boot.json" "$HANDOFF_DIR/local.json" "$HANDOFF_DIR/cloud.json" "true" "089798eeb450" "false" "$COMPOSE_FILE" "$FACTORY_MNT" "$OP_DIR" "$TMP_DIR/pki2.json" "exec-test-1" "$HANDOFF_DIR/auth.lock"
assert_eq "$(jq -r '.state' "$HANDOFF_DIR/local.json")" "READY" "local state must be READY even on isolation failure"
assert_eq "$(jq -r '.state' "$HANDOFF_DIR/cloud.json")" "ISOLATION_FAILURE" "cloud state must record ISOLATION_FAILURE"
assert_eq "$(jq -r '.execution_id' "$HANDOFF_DIR/boot.json")" "exec-test-1" "boot context must record execution_id"

# Entry revocation must remove stale boot context and mark local state INITIALIZING.
pki2_begin_orchestrator_execution "$HANDOFF_DIR/boot.json" "$HANDOFF_DIR/local.json" "$HANDOFF_DIR/cloud.json" "$HANDOFF_DIR/auth.lock"
if [ -e "$HANDOFF_DIR/boot.json" ]; then
  echo "FAIL: pki2_begin_orchestrator_execution must revoke stale boot context" >&2
  exit 1
fi
assert_eq "$(jq -r '.state' "$HANDOFF_DIR/local.json")" "INITIALIZING" "local state must be INITIALIZING on orchestrator entry"

# Re-publish READY handoff for status CLI test.
pki2_write_local_handoff "$HANDOFF_DIR/boot.json" "$HANDOFF_DIR/local.json" "$HANDOFF_DIR/cloud.json" "true" "089798eeb450" "false" "$COMPOSE_FILE" "$FACTORY_MNT" "$OP_DIR" "$TMP_DIR/pki2.json" "exec-test-2" "$HANDOFF_DIR/auth.lock"
status_json=$("$PKI2_BIN" --mode status --local-state "$HANDOFF_DIR/local.json" --cloud-state "$HANDOFF_DIR/cloud.json" --output json)
assert_eq "$(jq -r '.local.state' <<< "$status_json")" "READY" "status CLI local state"
assert_eq "$(jq -r '.cloud.state' <<< "$status_json")" "ISOLATION_FAILURE" "status CLI cloud state"

pki2_write_local_handoff "$HANDOFF_DIR/boot.json" "$HANDOFF_DIR/local.json" "$HANDOFF_DIR/cloud.json" "false" "" "true" "$COMPOSE_FILE" "$FACTORY_MNT" "$OP_DIR" "$TMP_DIR/pki2.json" "exec-test-3" "$HANDOFF_DIR/auth.lock"
assert_eq "$(jq -r '.state' "$HANDOFF_DIR/local.json")" "READY" "local state must remain READY when factory identity fails"
assert_eq "$(jq -r '.state' "$HANDOFF_DIR/cloud.json")" "ENROLLMENT_BLOCKED" "cloud state must record ENROLLMENT_BLOCKED on invalid factory identity"

# 13. F55: startup_node.sh only requires nats:2.10-alpine (never ucentral-client:latest)
if grep -q 'REQUIRED_IMAGES=.*ucentral-client' "$REPO_ROOT/scripts/startup_node.sh"; then
  echo "FAIL: startup_node.sh must not require ucentral-client:latest for local readiness" >&2
  exit 1
fi
if ! grep -q 'REQUIRED_IMAGES=("nats:2.10-alpine")' "$REPO_ROOT/scripts/startup_node.sh"; then
  echo "FAIL: startup_node.sh must keep nats:2.10-alpine in REQUIRED_IMAGES" >&2
  exit 1
fi

if ! pki2_enroll_operational "$TMP_DIR/pki2_ok" "$TMP_DIR/pki2.json" "$FACTORY_MNT" "$OP_DIR" >/dev/null 2>&1; then
  echo "FAIL: pki2_enroll_operational should succeed when pki2_client succeeds" >&2
  exit 1
fi
grep -q -- "--mode enroll" "$TMP_DIR/pki2_args.log"
if pki2_enroll_operational "$TMP_DIR/pki2_fail" "$TMP_DIR/pki2.json" "$FACTORY_MNT" "$OP_DIR" >/dev/null 2>&1; then
  echo "FAIL: pki2_enroll_operational should return non-zero on pki2_client failure" >&2
  exit 1
fi

# 14. Phase 5 Finding 5: olg-discovery resolves WAN from real mappings[] (direct and bridged) and fails closed
DISC_STATE_DIR="$TMP_DIR/disc_state"
DISC_MAP_FILE="$TMP_DIR/interface_map.json"
DISC_SYS_NET="$TMP_DIR/sys_class_net"
mkdir -p "$DISC_STATE_DIR" "$DISC_SYS_NET/wan" "$DISC_SYS_NET/br0"
cat > "$DISC_MAP_FILE" <<'EOF'
{
  "serial": "089798eeb450",
  "allow_inferred_fallback": false,
  "mappings": [
    {
      "host_port": "eth0",
      "pci_address": "0000:01:00.0",
      "mac_address": "08:97:98:ee:b4:50",
      "vyos_port": "wan",
      "role": "wan"
    }
  ]
}
EOF
OLG_STATE_DIR="$DISC_STATE_DIR" OLG_INTERFACE_MAP_FILE="$TMP_DIR/missing_map.json" OLG_SYS_CLASS_NET="$DISC_SYS_NET" \
  interface=br0 reason=BOUND new_ip_address=192.0.2.10 new_option_224="gw.example.com:15002" \
  sh "$REPO_ROOT/scripts/vyos/olg-discovery"
if [ -e "$DISC_STATE_DIR/wan_dhcp_lease.json" ]; then
  echo "FAIL: olg-discovery must not write lease when WAN identity is unset" >&2
  exit 1
fi
OLG_STATE_DIR="$DISC_STATE_DIR" OLG_INTERFACE_MAP_FILE="$DISC_MAP_FILE" OLG_SYS_CLASS_NET="$DISC_SYS_NET" \
  interface=br1 reason=BOUND new_ip_address=192.0.2.11 new_option_224="rogue.example.com:15002" \
  sh "$REPO_ROOT/scripts/vyos/olg-discovery"
if [ -e "$DISC_STATE_DIR/wan_dhcp_lease.json" ]; then
  echo "FAIL: olg-discovery must reject non-WAN DHCP events" >&2
  exit 1
fi
OLG_STATE_DIR="$DISC_STATE_DIR" OLG_INTERFACE_MAP_FILE="$DISC_MAP_FILE" OLG_SYS_CLASS_NET="$DISC_SYS_NET" \
  interface=wan reason=BOUND new_ip_address=192.0.2.12 new_option_224="direct.example.com:15002" \
  sh "$REPO_ROOT/scripts/vyos/olg-discovery"
if [ ! -f "$DISC_STATE_DIR/wan_dhcp_lease.json" ] || ! grep -q "direct.example.com:15002" "$DISC_STATE_DIR/wan_dhcp_lease.json"; then
  echo "FAIL: olg-discovery must write lease for direct WAN interface from mappings[]" >&2
  exit 1
fi
rm -f "$DISC_STATE_DIR/wan_dhcp_lease.json"
ln -s "../br0" "$DISC_SYS_NET/wan/master"
OLG_STATE_DIR="$DISC_STATE_DIR" OLG_INTERFACE_MAP_FILE="$DISC_MAP_FILE" OLG_SYS_CLASS_NET="$DISC_SYS_NET" \
  interface=wan reason=BOUND new_ip_address=192.0.2.13 new_option_224="wrong.example.com:15002" \
  sh "$REPO_ROOT/scripts/vyos/olg-discovery"
if [ -e "$DISC_STATE_DIR/wan_dhcp_lease.json" ]; then
  echo "FAIL: olg-discovery must match bridge master (br0) when WAN port is enslaved" >&2
  exit 1
fi
OLG_STATE_DIR="$DISC_STATE_DIR" OLG_INTERFACE_MAP_FILE="$DISC_MAP_FILE" OLG_SYS_CLASS_NET="$DISC_SYS_NET" \
  interface=br0 reason=BOUND new_ip_address=192.0.2.14 new_option_224="bridged.example.com:15002" \
  sh "$REPO_ROOT/scripts/vyos/olg-discovery"
if [ ! -f "$DISC_STATE_DIR/wan_dhcp_lease.json" ] || ! grep -q "bridged.example.com:15002" "$DISC_STATE_DIR/wan_dhcp_lease.json"; then
  echo "FAIL: olg-discovery must write lease for bridged WAN master (br0)" >&2
  exit 1
fi

# 15. Phase 5 Finding 6: discovery_state bucket failure must not exit startup_node.sh and must retry in background
if grep -A 22 'bucket "discovery_state"' "$REPO_ROOT/scripts/startup_node.sh" | grep -q 'exit 1'; then
  echo "FAIL: startup_node.sh must not abort local startup if discovery_state bucket provisioning fails" >&2
  exit 1
fi
if ! grep -A 22 'bucket "discovery_state"' "$REPO_ROOT/scripts/startup_node.sh" | grep -q 'delay=$((delay \* 2))'; then
  echo "FAIL: startup_node.sh must retry discovery_state bucket provisioning with bounded backoff" >&2
  exit 1
fi

echo "PASS: pki2_startup_test.sh"
