# >>> pi-task
# id: pi5_power_override
# version: 1.0.0
# description: Set Pi 5 non-PD PSU current limit (EEPROM) or USB max current override
# category: hardware-clocks
# default_enabled: 0
# power_sensitive: 1
# flags: --psu-max-current,--usb-max-current
# gate_var: PI5_POWER_OVERRIDE
# reboot_required: true
# <<< pi-task

pi_task_register pi5_power_override \
  description="Set Pi 5 non-PD PSU current limit (EEPROM) or USB max current override" \
  category=hardware-clocks \
  version=1.0.0 \
  default_enabled=0 \
  power_sensitive=1 \
  flags="--psu-max-current,--usb-max-current" \
  gate_var=PI5_POWER_OVERRIDE \
  reboot_required=1

pi_pi5_power_override_value_changed() {
  local stored_psu stored_usb
  stored_psu=$(read_json_field "$CONFIG_OPTIMISER_STATE" "hardware.psu_max_current" 2>/dev/null || echo "")
  stored_usb=$(read_json_field "$CONFIG_OPTIMISER_STATE" "hardware.usb_max_current" 2>/dev/null || echo "0")
  if [[ -n "${PSU_MAX_CURRENT:-}" && "$stored_psu" != "$PSU_MAX_CURRENT" ]]; then
    return 0
  fi
  if [[ ${USB_MAX_CURRENT:-0} -eq 1 && "$stored_usb" != "1" ]]; then
    return 0
  fi
  return 1
}

# Software trust override for Pi 5 boards powered by non-PD 5V/5A supplies
# or PoE+ HATs (e.g. 4500-5000 mA via GPIO/USB-C without USB-PD 5A PDO):
#   - PSU_MAX_CURRENT=<3000..5000> in EEPROM lifts the 600 mA USB-A limit
#     to 1.6 A and suppresses the non-PD 5A boot warning.
#   - usb_max_current_enable=1 in [pi5] lifts the USB current cap only.
run_pi5_power_override() {
  if [[ ${PI5_POWER_OVERRIDE:-0} -eq 0 && -z ${PSU_MAX_CURRENT:-} && ${USB_MAX_CURRENT:-0} -eq 0 ]]; then
    log_info "Pi 5 power override not requested; skipping"
    pi_skip_reason "not requested"
    return 2
  fi
  if [[ -z ${PSU_MAX_CURRENT:-} && ${USB_MAX_CURRENT:-0} -eq 0 ]]; then
    log_info "Pi 5 power override requested without PSU_MAX_CURRENT or USB_MAX_CURRENT; skipping"
    pi_skip_reason "not requested"
    return 2
  fi
  if ! is_pi5; then
    log_info "Pi 5 power override only applies to Pi 5 family; skipping"
    pi_skip_reason "Pi 5 family only"
    return 2
  fi
  if [[ ${POWER_HEALTHY:-1} -eq 0 ]]; then
    log_warn "Skipping Pi 5 power override because preflight flagged unhealthy power/thermal state"
    pi_skip_reason "power unhealthy"
    return 2
  fi
  if [[ ${POWER_HISTORY_CLEAN:-1} -eq 0 ]]; then
    log_warn "vcgencmd reports historical undervoltage/throttle since boot; verify your PSU/PoE+ HAT capacity before relying on this override"
  fi

  log_warn "Pi 5 power override is a software trust override: ensure your PSU or PoE+ HAT genuinely supplies the configured current to avoid brownouts or filesystem corruption"

  local did=0
  local rc=0

  if [[ -n ${PSU_MAX_CURRENT:-} ]]; then
    if ! validate_psu_max_current "$PSU_MAX_CURRENT"; then
      log_error "Invalid PSU_MAX_CURRENT '$PSU_MAX_CURRENT' (expected integer 3000..5000 mA)"
      return 1
    fi
    if ! command -v rpi-eeprom-config >/dev/null 2>&1; then
      log_warn "rpi-eeprom-config not available; cannot stage PSU_MAX_CURRENT=${PSU_MAX_CURRENT}"
      if [[ ${USB_MAX_CURRENT:-0} -eq 0 ]]; then
        pi_skip_reason "rpi-eeprom-config missing"
        return 2
      fi
    else
      rc=0
      pi_eeprom_stage_kv "PSU_MAX_CURRENT=${PSU_MAX_CURRENT}" || rc=$?
      case $rc in
        0)
          log_info "Staged PSU_MAX_CURRENT=${PSU_MAX_CURRENT} in Pi 5 EEPROM"
          write_json_field "$CONFIG_OPTIMISER_STATE" "hardware.psu_max_current" "$PSU_MAX_CURRENT"
          did=1
          ;;
        1)
          log_info "Pi 5 EEPROM already has PSU_MAX_CURRENT=${PSU_MAX_CURRENT}"
          write_json_field "$CONFIG_OPTIMISER_STATE" "hardware.psu_max_current" "$PSU_MAX_CURRENT"
          did=1
          ;;
        *)
          log_warn "Failed to stage PSU_MAX_CURRENT=${PSU_MAX_CURRENT} in EEPROM"
          return 1
          ;;
      esac
    fi
  fi

  if [[ ${USB_MAX_CURRENT:-0} -eq 1 ]]; then
    if [[ ! -f "$CONFIG_TXT_FILE" ]]; then
      log_warn "config.txt not present; cannot set usb_max_current_enable=1"
      if [[ $did -eq 0 ]]; then
        pi_skip_reason "config.txt missing"
        return 2
      fi
    else
      backup_file "$CONFIG_TXT_FILE"
      rc=0
      apply_config_entries "pi5_power_override" pi5 "usb_max_current_enable=1" || rc=$?
      case $rc in
        0)
          log_info "Enabled usb_max_current_enable=1 under [pi5] in $CONFIG_TXT_FILE"
          ;;
        1)
          log_info "usb_max_current_enable=1 already configured under [pi5]"
          ;;
        *)
          log_warn "Failed to apply usb_max_current_enable=1 to $CONFIG_TXT_FILE"
          return 1
          ;;
      esac
      write_json_field "$CONFIG_OPTIMISER_STATE" "hardware.usb_max_current" "1"
      did=1
    fi
  fi

  if [[ $did -eq 0 ]]; then
    pi_skip_reason "no power override applied"
    return 2
  fi

  log_info "Reboot required for Pi 5 power/USB current override to take effect"
}

pi_preview_pi5_power_override() {
  [[ ${USB_MAX_CURRENT:-0} -eq 1 ]] || return 0
  is_pi5 || return 0
  pi_preview_apply_entries --section pi5 "usb_max_current_enable=1"
}
