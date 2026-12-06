# >>> pi-task
# id: headless_power
# version: 1.0.0
# description: Disable unused headless hardware (camera/display auto-detect, audio, optional Wi-Fi)
# category: display
# default_enabled: 0
# power_sensitive: 0
# flags: --headless-power-save,--disable-wifi
# gate_var: HEADLESS_POWER_SET
# reboot_required: true
# <<< pi-task

pi_task_register headless_power \
  description="Disable unused headless hardware (camera/display auto-detect, audio, optional Wi-Fi)" \
  category=display \
  version=1.0.0 \
  default_enabled=0 \
  power_sensitive=0 \
  flags="--headless-power-save,--disable-wifi" \
  gate_var=HEADLESS_POWER_SET \
  reboot_required=1

pi_headless_power_value_changed() {
  local stored_headless stored_wifi
  stored_headless=$(read_json_field "$CONFIG_OPTIMISER_STATE" "display.headless_power_save" 2>/dev/null || echo "0")
  stored_wifi=$(read_json_field "$CONFIG_OPTIMISER_STATE" "network.disable_wifi" 2>/dev/null || echo "0")
  [[ ${HEADLESS_POWER_SAVE:-0} -eq 1 && "$stored_headless" != "1" ]] && return 0
  [[ ${DISABLE_WIFI:-0} -eq 1 && "$stored_wifi" != "1" ]] && return 0
  return 1
}

# Return 0 if any wireless interface appears to be in active use:
#   (a) carries the IPv4 or IPv6 default route, OR
#   (b) owns the local IP address of the active $SSH_CONNECTION, OR
#   (c) is UP while no non-wireless, non-loopback physical interface is UP
#       with a non-link-local IP address.
# Used to prevent locking out a Wi-Fi-only or Wi-Fi-connected headless Pi
# unless the operator explicitly passes --force.
_headless_power_wifi_in_use() {
  local -A is_wifi=()
  local -a wifi_ifaces=()
  local wpath iface
  for wpath in /sys/class/net/*/wireless; do
    [[ -e "$wpath" ]] || continue
    iface=${wpath#/sys/class/net/}
    iface=${iface%/wireless}
    [[ -n "$iface" ]] || continue
    is_wifi["$iface"]=1
    wifi_ifaces+=("$iface")
  done

  # (a) Default IPv4 or IPv6 route via any wireless interface.
  if command -v ip >/dev/null 2>&1; then
    local dev
    while IFS= read -r dev; do
      [[ -n "$dev" ]] || continue
      if [[ -n "${is_wifi[$dev]:-}" ]]; then
        return 0
      fi
      if (( ${#wifi_ifaces[@]} == 0 )) && [[ "$dev" == wlan* || "$dev" == wlp* || "$dev" == wlx* ]]; then
        return 0
      fi
    done < <(
      {
        ip -o route show default 2>/dev/null || true
        ip -6 -o route show default 2>/dev/null || true
      } | awk '{for (i=1; i<=NF; i++) if ($i=="dev") print $(i+1)}'
    )
  fi

  # (b) Active SSH_CONNECTION local IP belongs to a wireless interface.
  if [[ -n "${SSH_CONNECTION:-}" ]] && command -v ip >/dev/null 2>&1; then
    local _ssh_c_ip="" _ssh_c_port="" ssh_local_ip="" _ssh_s_port=""
    read -r _ssh_c_ip _ssh_c_port ssh_local_ip _ssh_s_port <<<"$SSH_CONNECTION"
    ssh_local_ip=${ssh_local_ip%%%*}
    ssh_local_ip=${ssh_local_ip#::ffff:}
    if [[ -n "$ssh_local_ip" ]]; then
      if (( ${#wifi_ifaces[@]} > 0 )); then
        for iface in "${wifi_ifaces[@]}"; do
          if grep -Fxq -- "$ssh_local_ip" < <(
               ip -o addr show dev "$iface" 2>/dev/null | awk '{split($4,a,"/"); print a[1]}'
             ); then
            return 0
          fi
        done
      else
        local addr_dev addr_ip
        while read -r addr_dev addr_ip; do
          addr_ip=${addr_ip%%/*}
          if [[ "$addr_ip" == "$ssh_local_ip" ]] \
             && [[ "$addr_dev" == wlan* || "$addr_dev" == wlp* || "$addr_dev" == wlx* ]]; then
            return 0
          fi
        done < <(ip -o addr show 2>/dev/null | awk '{print $2, $4}')
      fi
    fi
  fi

  # (c) Any wireless interface is UP while no non-wireless, non-loopback
  # physical interface is UP with a non-link-local IP.
  if (( ${#wifi_ifaces[@]} > 0 )); then
    local wifi_up=0 state=""
    for iface in "${wifi_ifaces[@]}"; do
      state=""
      if [[ -r "/sys/class/net/$iface/operstate" ]]; then
        state=$(<"/sys/class/net/$iface/operstate")
      fi
      if [[ "$state" == "up" ]] \
         || { command -v ip >/dev/null 2>&1 && grep -q 'state UP' < <(ip -o link show dev "$iface" 2>/dev/null || true); }; then
        wifi_up=1
        break
      fi
    done

    if (( wifi_up == 1 )); then
      local has_other_physical=0 net_path dev_name dev_state
      for net_path in /sys/class/net/*; do
        [[ -d "$net_path" ]] || continue
        dev_name=${net_path#/sys/class/net/}
        [[ "$dev_name" != "lo" ]] || continue
        [[ -z "${is_wifi[$dev_name]:-}" ]] || continue
        # Require a backing hardware device (excludes virtual interfaces
        # such as tailscale0, wg*, docker0, br-*, veth*).
        [[ -e "$net_path/device" ]] || continue
        dev_state=""
        if [[ -r "$net_path/operstate" ]]; then
          dev_state=$(<"$net_path/operstate")
        fi
        if [[ "$dev_state" != "up" ]]; then
          if ! { command -v ip >/dev/null 2>&1 && grep -q 'state UP' < <(ip -o link show dev "$dev_name" 2>/dev/null || true); }; then
            continue
          fi
        fi
        if command -v ip >/dev/null 2>&1; then
          if ip -o addr show dev "$dev_name" 2>/dev/null \
             | awk '
                 /scope (link|host)/ { next }
                 {
                   split($4, a, "/")
                   ip = a[1]
                   if (ip == "" || ip ~ /^127\./ || ip ~ /^169\.254\./ || tolower(ip) ~ /^fe80:/ || ip == "::1") next
                   found = 1
                 }
                 END { exit(found ? 0 : 1) }
               '; then
            has_other_physical=1
            break
          fi
        fi
      done
      if (( has_other_physical == 0 )); then
        return 0
      fi
    fi
  fi

  return 1
}

run_headless_power() {
  if [[ ${HEADLESS_POWER_SET:-0} -eq 0 && ${HEADLESS_POWER_SAVE:-0} -eq 0 && ${DISABLE_WIFI:-0} -eq 0 ]]; then
    log_info "Headless power-saving options not requested; skipping"
    pi_skip_reason "not requested"
    return 2
  fi
  if [[ ${HEADLESS_POWER_SAVE:-0} -eq 0 && ${DISABLE_WIFI:-0} -eq 0 ]]; then
    log_info "Headless power-saving options not requested; skipping"
    pi_skip_reason "not requested"
    return 2
  fi
  if [[ ! -f "$CONFIG_TXT_FILE" ]]; then
    log_warn "config.txt not present; cannot apply headless power-saving directives"
    pi_skip_reason "config.txt missing"
    return 2
  fi

  local -a entries=()
  local headless_applied=0 wifi_applied=0

  if [[ ${HEADLESS_POWER_SAVE:-0} -eq 1 ]]; then
    entries+=(
      "camera_auto_detect=0"
      "display_auto_detect=0"
      "dtparam=audio=off"
    )
    headless_applied=1
  fi

  if [[ ${DISABLE_WIFI:-0} -eq 1 ]]; then
    if [[ ${FORCE:-0} -eq 0 ]] && _headless_power_wifi_in_use; then
      log_warn "Refusing to disable Wi-Fi because a wireless interface is in active use (default route, active SSH session, or no other physical interface is UP with a non-link-local IP; pass --force to override)"
      if [[ $headless_applied -eq 0 ]]; then
        pi_skip_reason "active wifi interface"
        return 2
      fi
    else
      entries+=("dtoverlay=disable-wifi")
      wifi_applied=1
    fi
  fi

  if (( ${#entries[@]} == 0 )); then
    pi_skip_reason "not requested"
    return 2
  fi

  backup_file "$CONFIG_TXT_FILE"
  local rc=0
  apply_config_entries "headless_power" all "${entries[@]}" || rc=$?
  case $rc in
    0)
      log_info "Applied headless hardware power-saving directives to $CONFIG_TXT_FILE"
      ;;
    1)
      log_info "Headless hardware power-saving directives already configured in $CONFIG_TXT_FILE"
      ;;
    *)
      log_warn "Failed to apply headless hardware power-saving directives to $CONFIG_TXT_FILE"
      return 1
      ;;
  esac

  local prev_headless prev_wifi
  prev_headless=$(read_json_field "$CONFIG_OPTIMISER_STATE" "display.headless_power_save" 2>/dev/null || echo "0")
  prev_wifi=$(read_json_field "$CONFIG_OPTIMISER_STATE" "network.disable_wifi" 2>/dev/null || echo "0")
  if [[ $headless_applied -eq 1 || "$prev_headless" == "1" ]]; then
    write_json_field "$CONFIG_OPTIMISER_STATE" "display.headless_power_save" "1"
  else
    write_json_field "$CONFIG_OPTIMISER_STATE" "display.headless_power_save" "0"
  fi
  if [[ $wifi_applied -eq 1 || "$prev_wifi" == "1" ]]; then
    write_json_field "$CONFIG_OPTIMISER_STATE" "network.disable_wifi" "1"
  else
    write_json_field "$CONFIG_OPTIMISER_STATE" "network.disable_wifi" "0"
  fi

  log_info "Reboot required for headless hardware power-saving settings to take effect"
}

pi_preview_headless_power() {
  [[ ${HEADLESS_POWER_SET:-0} -eq 0 && ${HEADLESS_POWER_SAVE:-0} -eq 0 && ${DISABLE_WIFI:-0} -eq 0 ]] && return 0
  local -a entries=()
  if [[ ${HEADLESS_POWER_SAVE:-0} -eq 1 ]]; then
    entries+=(
      "camera_auto_detect=0"
      "display_auto_detect=0"
      "dtparam=audio=off"
    )
  fi
  if [[ ${DISABLE_WIFI:-0} -eq 1 ]]; then
    if [[ ${FORCE:-0} -eq 1 ]] || ! _headless_power_wifi_in_use; then
      entries+=("dtoverlay=disable-wifi")
    fi
  fi
  if (( ${#entries[@]} > 0 )); then
    pi_preview_apply_entries "${entries[@]}"
  fi
  return 0
}
