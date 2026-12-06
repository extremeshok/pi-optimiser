# >>> pi-task
# id: pi5_rtc_battery
# version: 1.0.0
# description: Enable Pi 5 RTC rechargeable ML2020 battery trickle charge (3.0V)
# category: hardware-clocks
# default_enabled: 0
# power_sensitive: 0
# flags: --pi5-rtc-charge
# gate_var: PI5_RTC_CHARGE
# reboot_required: true
# <<< pi-task

pi_task_register pi5_rtc_battery \
  description="Enable Pi 5 RTC rechargeable ML2020 battery trickle charge (3.0V)" \
  category=hardware-clocks \
  version=1.0.0 \
  default_enabled=0 \
  power_sensitive=0 \
  flags="--pi5-rtc-charge" \
  gate_var=PI5_RTC_CHARGE \
  reboot_required=1

# Enables 3.0V trickle charging (dtparam=rtc_bbat_vchg=3000000) for the
# official Raspberry Pi 5 rechargeable ML2020 RTC coin cell. Must remain
# strictly opt-in because enabling charging on a non-rechargeable primary
# lithium cell (e.g. CR2032) risks cell leakage or rupture.
run_pi5_rtc_battery() {
  if [[ ${PI5_RTC_CHARGE:-0} -eq 0 ]]; then
    log_info "Pi 5 RTC battery trickle charge not requested; skipping"
    pi_skip_reason "not requested"
    return 2
  fi
  if ! is_pi5; then
    log_info "Pi 5 RTC battery charging only applies to Pi 5 family; skipping"
    pi_skip_reason "Pi 5 family only"
    return 2
  fi
  if [[ ! -f "$CONFIG_TXT_FILE" ]]; then
    log_warn "config.txt not present; cannot enable RTC battery trickle charge"
    pi_skip_reason "config.txt missing"
    return 2
  fi

  log_warn "RTC battery trickle charge (3.0V) is ONLY safe with a rechargeable ML2020 coin cell; never enable with a non-rechargeable primary cell (e.g. CR2032)"

  backup_file "$CONFIG_TXT_FILE"
  local rc=0
  apply_config_entries "pi5_rtc_battery" pi5 "dtparam=rtc_bbat_vchg=3000000" || rc=$?
  case $rc in
    0)
      log_info "Enabled dtparam=rtc_bbat_vchg=3000000 under [pi5] in $CONFIG_TXT_FILE"
      ;;
    1)
      log_info "dtparam=rtc_bbat_vchg=3000000 already configured under [pi5]"
      ;;
    *)
      log_warn "Failed to apply dtparam=rtc_bbat_vchg=3000000 to $CONFIG_TXT_FILE"
      return 1
      ;;
  esac

  write_json_field "$CONFIG_OPTIMISER_STATE" "hardware.pi5_rtc_charge" "true"
  log_info "Reboot required for RTC battery trickle charging (3.0V) to activate"
}

pi_preview_pi5_rtc_battery() {
  [[ ${PI5_RTC_CHARGE:-0} -eq 0 ]] && return 0
  is_pi5 || return 0
  pi_preview_apply_entries --section pi5 "dtparam=rtc_bbat_vchg=3000000"
}
