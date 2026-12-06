# >>> pi-task
# id: wifi_bt_power
# version: 1.2.0
# description: Keep Wi-Fi awake; optionally disable Bluetooth
# category: network
# default_enabled: 0
# flags: --wifi-powersave-off,--disable-bluetooth
# gate_var: WIFI_POWERSAVE_OFF
# reboot_required: true
# <<< pi-task

pi_task_register wifi_bt_power \
  description="Keep Wi-Fi awake; optionally disable Bluetooth" \
  category=network \
  version=1.2.0 \
  default_enabled=0 \
  flags="--wifi-powersave-off,--disable-bluetooth" \
  gate_var=WIFI_POWERSAVE_OFF \
  reboot_required=1

pi_wifi_bt_power_value_changed() {
  local stored_wifi stored_bt
  stored_wifi=$(read_json_field "$CONFIG_OPTIMISER_STATE" "network.wifi_powersave_off" 2>/dev/null || echo "0")
  stored_bt=$(read_json_field "$CONFIG_OPTIMISER_STATE" "network.bluetooth_disabled" 2>/dev/null || echo "0")
  [[ ${WIFI_POWERSAVE_OFF:-0} -eq 1 && "$stored_wifi" != "1" ]] && return 0
  [[ ${DISABLE_BLUETOOTH:-0} -eq 1 && "$stored_bt" != "1" ]] && return 0
  return 1
}

run_wifi_bt_power() {
  local did=0

  if [[ ${WIFI_POWERSAVE_OFF:-0} -eq 1 ]]; then
    # NetworkManager (default on Bookworm/Trixie) resets iw power_save on
    # reconnect/roam unless configured via conf.d. Keep the iw systemd
    # oneshot as fallback for non-NM setups.
    if [[ -d /etc/NetworkManager/conf.d ]] || unit_exists NetworkManager.service; then
      local nm_conf=/etc/NetworkManager/conf.d/99-pi-optimiser-wifi-powersave.conf
      mkdir -p /etc/NetworkManager/conf.d
      if [[ -f "$nm_conf" ]]; then
        backup_file "$nm_conf"
      else
        record_created "$nm_conf"
      fi
      _pi_atomic_write "$nm_conf" <<'CFG'
[connection]
wifi.powersave = 2
CFG
      chmod 0644 "$nm_conf" 2>/dev/null || true
      if unit_exists NetworkManager.service && systemctl is-active --quiet NetworkManager.service 2>/dev/null; then
        systemctl reload NetworkManager.service >/dev/null 2>&1 || true
      fi
      log_info "Wi-Fi power save disabled via NetworkManager ($nm_conf)"
    else
      mkdir -p /etc/systemd/system
      local wifi_unit=/etc/systemd/system/pi-optimiser-wifi-powersave-off.service
      write_systemd_unit "$wifi_unit" <<'CFG'
[Unit]
Description=Disable Wi-Fi power save (pi-optimiser)
After=network.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'for d in /sys/class/net/wlan*; do iface=$(basename "$d"); /usr/sbin/iw dev "$iface" set power_save off >/dev/null 2>&1 || true; done'

[Install]
WantedBy=multi-user.target
CFG
      pi_daemon_reload_now
      if unit_exists pi-optimiser-wifi-powersave-off.service; then
        systemctl enable --now pi-optimiser-wifi-powersave-off.service >/dev/null 2>&1 || log_warn "Unable to enable wifi-powersave-off unit"
      fi
      log_info "Wi-Fi power save disabled (service enabled)"
    fi
    did=1
  fi

  if [[ ${DISABLE_BLUETOOTH:-0} -eq 1 ]]; then
    unit_disable_now hciuart.service
    unit_disable_now bluetooth.service
    unit_mask bluetooth.service
    if [[ -f "$CONFIG_TXT_FILE" ]]; then
      backup_file "$CONFIG_TXT_FILE"
      local rc=0
      ensure_config_line "dtoverlay=disable-bt" "$CONFIG_TXT_FILE" || rc=$?
      [[ $rc -eq 0 ]] && log_info "Added dtoverlay=disable-bt to config.txt. Reboot required for Bluetooth overlay change to take effect."
    fi
    log_info "Bluetooth disabled (service masked, overlay set). Reboot required to fully power down the Bluetooth controller."
    did=1
  fi

  if [[ $did -eq 0 ]]; then
    log_info "No Wi-Fi/BT power tweaks requested; skipping"
    pi_skip_reason "not requested"
    return 2
  fi
  write_json_field "$CONFIG_OPTIMISER_STATE" "network.wifi_powersave_off" "${WIFI_POWERSAVE_OFF:-0}"
  write_json_field "$CONFIG_OPTIMISER_STATE" "network.bluetooth_disabled" "${DISABLE_BLUETOOTH:-0}"
}

pi_preview_wifi_bt_power() {
  [[ ${DISABLE_BLUETOOTH:-0} -eq 1 ]] || return 0
  pi_preview_apply_entries "dtoverlay=disable-bt"
}
