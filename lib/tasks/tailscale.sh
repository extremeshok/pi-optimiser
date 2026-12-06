# >>> pi-task
# id: tailscale
# version: 1.3.0
# description: Install the Tailscale VPN client (optional subnet/exit router tuning)
# category: network
# default_enabled: 0
# power_sensitive: 0
# flags: --install-tailscale,--tailscale-router-tune
# gate_var: INSTALL_TAILSCALE
# <<< pi-task

pi_task_register tailscale \
  description="Install the Tailscale VPN client (optional subnet/exit router tuning)" \
  category=network \
  version=1.3.0 \
  default_enabled=0 \
  flags="--install-tailscale,--tailscale-router-tune" \
  gate_var=INSTALL_TAILSCALE

pi_tailscale_value_changed() {
  [[ ${INSTALL_TAILSCALE:-0} -eq 1 || ${TAILSCALE_ROUTER_TUNE:-0} -eq 1 ]] || return 1
  local want="false"
  [[ ${TAILSCALE_ROUTER_TUNE:-0} -eq 1 ]] && want="true"
  local stored
  stored=$(read_json_field "$CONFIG_OPTIMISER_STATE" "integrations.tailscale.router_tune" 2>/dev/null || echo "")
  [[ "$stored" != "$want" ]]
}

# Validate a downloaded signing key as a genuine OpenPGP public-key
# keyring (dearmoring if ASCII-armored) and install it atomically with
# 0644 root:root permissions. Refuses symlinks and HTML/non-PGP payloads.
_tailscale_install_key() {
  local src=$1 dst=$2
  if [[ -L "$dst" ]]; then
    log_error "tailscale: refusing to overwrite symlink at $dst"
    return 1
  fi
  local dst_dir staged _q_staged=""
  dst_dir=$(dirname "$dst")
  staged=$(mktemp "$dst_dir/.pi-optimiser-ts-key.XXXXXX") || return 1
  printf -v _q_staged '%q' "$staged"
  # shellcheck disable=SC2064  # path is shell-quoted via printf %q at trap setup
  trap "rm -f -- ${_q_staged}" RETURN

  if grep -q -- '-----BEGIN PGP' "$src" 2>/dev/null; then
    ensure_packages gnupg || return 1
    gpg --batch --dearmor < "$src" > "$staged" 2>/dev/null || return 1
  else
    cp -- "$src" "$staged" || return 1
  fi

  if [[ ! -s "$staged" ]]; then
    log_warn "tailscale: signing key payload is empty"
    return 1
  fi

  if command -v gpg >/dev/null 2>&1; then
    local gpg_keys=""
    if ! gpg_keys=$(gpg --batch --show-keys --with-colons "$staged" 2>/dev/null) \
       || ! grep -q '^pub:' <<<"$gpg_keys"; then
      log_warn "tailscale: downloaded signing key failed OpenPGP gpg validation"
      return 1
    fi
  else
    if ! TS_KEY_FILE="$staged" run_python <<'PY'
import os
import sys

with open(os.environ["TS_KEY_FILE"], "rb") as fh:
    data = fh.read(1048577)

if len(data) < 64 or len(data) > 1048576:
    sys.exit(1)

b0 = data[0]
# Accept binary OpenPGP Public-Key packet (tag 6):
#   old-format 1-byte length (0x98), 2-byte length (0x99), or new-format (0xc6).
if b0 == 0x99:
    if len(data) < 4:
        sys.exit(1)
    pkt_len = (data[1] << 8) | data[2]
    hdr_len = 3
elif b0 == 0x98:
    if len(data) < 3:
        sys.exit(1)
    pkt_len = data[1]
    hdr_len = 2
elif b0 == 0xC6:
    if len(data) < 3:
        sys.exit(1)
    l0 = data[1]
    if l0 < 192:
        pkt_len = l0
        hdr_len = 2
    elif l0 < 224:
        if len(data) < 4:
            sys.exit(1)
        pkt_len = ((l0 - 192) << 8) + data[2] + 192
        hdr_len = 3
    elif l0 == 255:
        if len(data) < 7:
            sys.exit(1)
        pkt_len = int.from_bytes(data[2:6], "big")
        hdr_len = 6
    else:
        sys.exit(1)
else:
    sys.exit(1)

if pkt_len < 32 or hdr_len + pkt_len > len(data):
    sys.exit(1)
# Public-Key packet version byte (RFC 4880/9580: v3, v4, v5, v6).
if data[hdr_len] not in (3, 4, 5, 6):
    sys.exit(1)
sys.exit(0)
PY
    then
      log_warn "tailscale: downloaded signing key failed binary OpenPGP packet validation"
      return 1
    fi
  fi

  chown root:root "$staged" 2>/dev/null || true
  chmod 0644 "$staged"
  mv -f -- "$staged" "$dst"
}

_tailscale_apply_router_tune() {
  ensure_packages ethtool || log_warn "Could not install ethtool; UDP GRO offload tuning will be skipped"

  local router_sysctl=/etc/sysctl.d/99-pi-optimiser-tailscale-router.conf
  if [[ -f "$router_sysctl" ]]; then
    backup_file "$router_sysctl"
  else
    record_created "$router_sysctl"
  fi
  local ipv6_fwd_line=""
  if [[ ${DISABLE_IPV6:-0} -eq 0 ]]; then
    ipv6_fwd_line=$'\n'"net.ipv6.conf.all.forwarding = 1"
  fi
  _pi_atomic_write "$router_sysctl" <<CFG
# Managed by pi-optimiser tailscale (--tailscale-router-tune)
net.ipv4.ip_forward = 1${ipv6_fwd_line}
CFG
  chmod 0644 "$router_sysctl" 2>/dev/null || true

  local sysctl_err
  sysctl_err=$(sysctl -p "$router_sysctl" 2>&1 >/dev/null) || true
  if [[ -n "$sysctl_err" ]]; then
    while IFS= read -r _ts_sysctl_line; do
      [[ -n "$_ts_sysctl_line" ]] && log_warn "tailscale sysctl: $_ts_sysctl_line"
    done <<<"$sysctl_err"
  fi
  log_info "Enabled IP forwarding for Tailscale subnet/exit router via $router_sysctl"

  # Persist UDP GRO forwarding offload across link events (NetworkManager)
  # and boots (systemd oneshot). Unsupported NICs are ignored gracefully.
  if [[ -d /etc/NetworkManager/dispatcher.d ]]; then
    local nm_hook=/etc/NetworkManager/dispatcher.d/99-pi-optimiser-tailscale-gro
    if [[ -f "$nm_hook" ]]; then
      backup_file "$nm_hook"
    else
      record_created "$nm_hook"
    fi
    _pi_atomic_write "$nm_hook" <<'HOOK'
#!/usr/bin/env bash
# Managed by pi-optimiser tailscale (--tailscale-router-tune)
iface=${1:-}
action=${2:-}
case "$action" in
  up|connectivity-change) ;;
  *) exit 0 ;;
esac
[[ "$iface" =~ ^[A-Za-z0-9_.:@-]{1,15}$ && "$iface" != -* ]] || exit 0
case "$iface" in
  lo|tailscale*|wg*|docker*|br-*|veth*) exit 0 ;;
esac
if command -v ethtool >/dev/null 2>&1; then
  ethtool -K "$iface" rx-udp-gro-forwarding on rx-gro-list off >/dev/null 2>&1 || true
fi
HOOK
    chown root:root "$nm_hook" 2>/dev/null || true
    chmod 0755 "$nm_hook" 2>/dev/null || true
    log_info "Installed NetworkManager dispatcher hook $nm_hook for Tailscale UDP GRO"
  fi

  local gro_unit=/etc/systemd/system/pi-optimiser-tailscale-gro.service
  write_systemd_unit "$gro_unit" <<'UNIT'
[Unit]
Description=Enable UDP GRO forwarding for Tailscale default-route interfaces (pi-optimiser)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
CapabilityBoundingSet=CAP_NET_ADMIN
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
ExecStart=/bin/sh -c 'set -f; command -v ethtool >/dev/null 2>&1 || exit 0; for dev in $(ip -o route show default 2>/dev/null | awk "{for(i=1;i<=NF;i++) if(\$i==\"dev\") print \$(i+1)}" | sort -u); do case "$dev" in ""|-*|lo|tailscale*|wg*|docker*|br-*|veth*|*[!A-Za-z0-9_.:@-]*) continue ;; esac; [ "${#dev}" -le 15 ] || continue; ethtool -K "$dev" rx-udp-gro-forwarding on rx-gro-list off 2>/dev/null || true; done'

[Install]
WantedBy=multi-user.target
UNIT
  pi_daemon_reload_now
  if unit_exists pi-optimiser-tailscale-gro.service; then
    systemctl enable pi-optimiser-tailscale-gro.service >/dev/null 2>&1 || log_warn "Unable to enable pi-optimiser-tailscale-gro.service"
  fi

  if command -v ethtool >/dev/null 2>&1 && command -v ip >/dev/null 2>&1; then
    local dev
    while IFS= read -r dev; do
      [[ "$dev" =~ ^[A-Za-z0-9_.:@-]{1,15}$ && "$dev" != -* ]] || continue
      case "$dev" in
        lo|tailscale*|wg*|docker*|br-*|veth*) continue ;;
      esac
      if ethtool -K "$dev" rx-udp-gro-forwarding on rx-gro-list off >/dev/null 2>&1; then
        log_info "Enabled rx-udp-gro-forwarding on $dev"
      else
        log_info "Interface $dev does not support rx-udp-gro-forwarding/rx-gro-list offload; continuing"
      fi
    done < <(ip -o route show default 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i=="dev") print $(i+1)}' | sort -u)
  fi
}

run_tailscale() {
  if [[ ${INSTALL_TAILSCALE:-0} -eq 0 && ${TAILSCALE_ROUTER_TUNE:-0} -eq 0 ]]; then
    log_info "Tailscale not requested; skipping"
    pi_skip_reason "not requested"
    return 2
  fi
  # Fail fast offline if Tailscale is not already installed.
  if [[ ${NETWORK_AVAILABLE:-1} -eq 0 ]] && ! is_package_installed tailscale; then
    log_warn "Network unavailable; cannot download Tailscale signing key/packages"
    pi_skip_reason "network unavailable"
    return 2
  fi
  load_os_release

  if [[ ${NETWORK_AVAILABLE:-1} -ne 0 ]] || ! is_package_installed tailscale; then
    ensure_packages ca-certificates curl
    local repo_id repo_suite key_dir list_dir key_url tmp_key
    repo_id=$OS_ID
    if [[ $repo_id == "raspbian" || $repo_id == "debian" ]]; then
      repo_id="debian"
    elif [[ $repo_id == "ubuntu" || $repo_id == "pop" ]]; then
      repo_id="ubuntu"
    elif [[ -n $OS_ID_LIKE && $OS_ID_LIKE == *debian* ]]; then
      repo_id="debian"
    fi
    repo_suite=$OS_CODENAME
    key_dir=$(dirname "$TAILSCALE_KEY_FILE")
    list_dir=$(dirname "$TAILSCALE_LIST_FILE")
    mkdir -p "$key_dir" "$list_dir"
    # Record the keyfile + apt list BEFORE writing so `--undo tailscale`
    # removes both and the repo is fully detached from apt.
    record_created "$TAILSCALE_KEY_FILE"
    record_created "$TAILSCALE_LIST_FILE"
    local _q_key=""
    tmp_key=$(mktemp) || { log_error "tailscale: mktemp failed"; return 1; }
    printf -v _q_key '%q' "$tmp_key"
    # shellcheck disable=SC2064  # path is shell-quoted via printf %q at trap setup
    trap "rm -f -- ${_q_key}" RETURN
    key_url="https://pkgs.tailscale.com/stable/${repo_id}/${repo_suite}.noarmor.gpg"
    # Download security policy lives in pi_curl_secure (lib/util/apt.sh).
    if pi_curl_secure "$key_url" -o "$tmp_key" && [[ -s "$tmp_key" ]]; then
      if ! _tailscale_install_key "$tmp_key" "$TAILSCALE_KEY_FILE"; then
        log_error "Failed to install Tailscale signing key from $key_url"
        return 1
      fi
    elif [[ $repo_suite != "bookworm" ]]; then
      local fallback_url="https://pkgs.tailscale.com/stable/${repo_id}/bookworm.noarmor.gpg"
      log_warn "Tailscale key for $repo_suite unavailable; falling back to bookworm"
      if pi_curl_secure "$fallback_url" -o "$tmp_key" && [[ -s "$tmp_key" ]] \
         && _tailscale_install_key "$tmp_key" "$TAILSCALE_KEY_FILE"; then
        repo_suite=bookworm
      else
        log_error "Failed to download Tailscale signing key from $fallback_url"
        return 1
      fi
    else
      log_error "Failed to download Tailscale signing key from $key_url"
      return 1
    fi
    _pi_atomic_write "$TAILSCALE_LIST_FILE" <<EOF
deb [signed-by=$TAILSCALE_KEY_FILE] https://pkgs.tailscale.com/stable/${repo_id} $repo_suite main
EOF
    chmod 644 "$TAILSCALE_LIST_FILE"
    log_info "Configured Tailscale repository for $repo_id $repo_suite"
    # shellcheck disable=SC2034  # reset to force a fresh apt_update_once
    APT_UPDATED=0
    if ! apt_update_once; then
      log_warn "apt-get update encountered issues after adding Tailscale repo"
    fi
    # ensure_packages waits out a held dpkg lock and short-circuits when
    # tailscale is already installed.
    if ! ensure_packages tailscale; then
      log_error "Failed to install tailscale package"
      return 1
    fi
  fi

  if unit_exists tailscaled.service; then
    systemctl enable --now tailscaled.service >/dev/null 2>&1 || log_warn "Unable to enable tailscaled.service"
  else
    log_warn "tailscaled.service not found after install"
  fi
  if command -v tailscale >/dev/null 2>&1; then
    if tailscale set --accept-routes=true >/dev/null 2>&1; then
      log_info "Enabled accept-routes on Tailscale client"
    else
      log_warn "tailscale set --accept-routes=true failed (device may not be logged in yet)"
    fi
  fi

  if [[ ${TAILSCALE_ROUTER_TUNE:-0} -eq 1 ]]; then
    _tailscale_apply_router_tune
    write_json_field "$CONFIG_OPTIMISER_STATE" "integrations.tailscale.router_tune" "true"
  else
    write_json_field "$CONFIG_OPTIMISER_STATE" "integrations.tailscale.router_tune" "false"
  fi
}
