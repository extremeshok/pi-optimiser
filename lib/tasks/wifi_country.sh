# >>> pi-task
# id: wifi_country
# version: 1.0.0
# description: Set Wi-Fi regulatory domain country code (unblocks 5GHz and rfkill)
# category: network
# default_enabled: 0
# power_sensitive: 0
# flags: --wifi-country
# gate_var: WIFI_COUNTRY
# <<< pi-task

pi_task_register wifi_country \
  description="Set Wi-Fi regulatory domain country code (unblocks 5GHz and rfkill)" \
  category=network \
  version=1.0.0 \
  default_enabled=0 \
  power_sensitive=0 \
  flags="--wifi-country" \
  gate_var=WIFI_COUNTRY

pi_wifi_country_value_changed() {
  [[ -n "${WIFI_COUNTRY:-}" ]] || return 1
  local requested stored
  requested=${WIFI_COUNTRY^^}
  stored=$(read_json_field "$CONFIG_OPTIMISER_STATE" "network.wifi_country" 2>/dev/null || echo "")
  [[ "$stored" != "$requested" ]]
}

# Sets the Wi-Fi regulatory domain so 5GHz channels and rfkill soft-blocks
# are cleared on headless images that were not pre-provisioned with Imager.
run_wifi_country() {
  if [[ -z ${WIFI_COUNTRY:-} ]]; then
    log_info "Wi-Fi country code not requested; skipping"
    pi_skip_reason "not requested"
    return 2
  fi

  local cc=${WIFI_COUNTRY^^}
  if ! validate_wifi_country "$cc"; then
    log_error "Invalid Wi-Fi country code '$WIFI_COUNTRY' (expected 2-letter ISO 3166-1 alpha-2 code, e.g. US, GB, DE)"
    return 1
  fi

  if command -v raspi-config >/dev/null 2>&1; then
    if raspi-config nonint do_wifi_country "$cc" >/dev/null 2>&1; then
      log_info "Configured Wi-Fi regulatory domain via raspi-config ($cc)"
    else
      log_warn "raspi-config nonint do_wifi_country $cc returned non-zero; continuing with modprobe/iw configuration"
    fi
  fi

  local regdom_conf=/etc/modprobe.d/99-pi-optimiser-wifi-country.conf
  if [[ -e "$regdom_conf" || -L "$regdom_conf" ]]; then
    backup_file "$regdom_conf"
  else
    record_created "$regdom_conf"
  fi

  _pi_atomic_write "$regdom_conf" <<CFG || return 1
# Managed by pi-optimiser (wifi_country)
options cfg80211 ieee80211_regdom=${cc}
CFG
  chmod 0644 "$regdom_conf" 2>/dev/null || true

  if command -v iw >/dev/null 2>&1; then
    iw reg set "$cc" >/dev/null 2>&1 || true
  fi
  if command -v rfkill >/dev/null 2>&1; then
    rfkill unblock wifi >/dev/null 2>&1 || true
  fi

  log_info "Set Wi-Fi regulatory domain to $cc (persisted at $regdom_conf)"
  write_json_field "$CONFIG_OPTIMISER_STATE" "network.wifi_country" "$cc"
}
