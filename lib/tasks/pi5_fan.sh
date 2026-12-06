# >>> pi-task
# id: pi5_fan
# version: 1.2.0
# description: Apply a Pi 5 PWM fan curve (quiet, balanced, or aggressive)
# category: hardware-clocks
# default_enabled: 0
# power_sensitive: 1
# flags: --pi5-fan-profile,--pi5-fan-mode
# gate_var: INSTALL_PI5_FAN_PROFILE
# reboot_required: true
# <<< pi-task

pi_task_register pi5_fan \
  description="Apply a Pi 5 PWM fan curve (quiet, balanced, or aggressive)" \
  category=hardware-clocks \
  version=1.2.0 \
  default_enabled=0 \
  power_sensitive=1 \
  flags="--pi5-fan-profile,--pi5-fan-mode" \
  gate_var=INSTALL_PI5_FAN_PROFILE \
  reboot_required=1

pi_pi5_fan_value_changed() {
  [[ ${INSTALL_PI5_FAN_PROFILE:-0} -eq 1 ]] || return 1
  local want=${PI5_FAN_MODE:-balanced}
  want=${want,,}
  local stored
  stored=$(read_json_field "$CONFIG_OPTIMISER_STATE" "hardware.pi5_fan_mode" 2>/dev/null || echo "")
  [[ "$stored" != "$want" ]]
}

# Single source of truth for the PWM fan-curve dtparams, consumed by
# both run_pi5_fan and pi_preview_pi5_fan so --diff matches what is
# written (and to the same [pi5] section).
_pi5_fan_entries() {
  local mode=${1:-balanced}
  case "${mode,,}" in
    quiet)
      printf '%s\n' \
        "dtparam=fan_temp0=55000" \
        "dtparam=fan_temp0_hyst=5000" \
        "dtparam=fan_temp0_speed=60" \
        "dtparam=fan_temp1=65000" \
        "dtparam=fan_temp1_hyst=5000" \
        "dtparam=fan_temp1_speed=110" \
        "dtparam=fan_temp2=72000" \
        "dtparam=fan_temp2_hyst=5000" \
        "dtparam=fan_temp2_speed=180" \
        "dtparam=fan_temp3=78000" \
        "dtparam=fan_temp3_hyst=5000" \
        "dtparam=fan_temp3_speed=255"
      ;;
    aggressive)
      printf '%s\n' \
        "dtparam=fan_temp0=45000" \
        "dtparam=fan_temp0_hyst=5000" \
        "dtparam=fan_temp0_speed=100" \
        "dtparam=fan_temp1=55000" \
        "dtparam=fan_temp1_hyst=5000" \
        "dtparam=fan_temp1_speed=160" \
        "dtparam=fan_temp2=62000" \
        "dtparam=fan_temp2_hyst=5000" \
        "dtparam=fan_temp2_speed=215" \
        "dtparam=fan_temp3=70000" \
        "dtparam=fan_temp3_hyst=5000" \
        "dtparam=fan_temp3_speed=255"
      ;;
    *)
      printf '%s\n' \
        "dtparam=fan_temp0=50000" \
        "dtparam=fan_temp0_hyst=5000" \
        "dtparam=fan_temp0_speed=75" \
        "dtparam=fan_temp1=60000" \
        "dtparam=fan_temp1_hyst=5000" \
        "dtparam=fan_temp1_speed=125" \
        "dtparam=fan_temp2=67000" \
        "dtparam=fan_temp2_hyst=5000" \
        "dtparam=fan_temp2_speed=190" \
        "dtparam=fan_temp3=75000" \
        "dtparam=fan_temp3_hyst=5000" \
        "dtparam=fan_temp3_speed=255"
      ;;
  esac
}

run_pi5_fan() {
  if [[ ${INSTALL_PI5_FAN_PROFILE:-0} -eq 0 ]]; then
    log_info "Pi 5 fan profile not requested; skipping"
    pi_skip_reason "not requested"
    return 2
  fi
  if ! is_pi5; then
    log_info "Pi 5 fan profile only applies to Pi 5 / CM5; skipping"
    pi_skip_reason "model unsupported"
    return 2
  fi
  if is_pi500; then
    log_info "Pi 500 / Pi 500+ uses passive cooling (no PWM fan header); skipping fan profile"
    pi_skip_reason "fanless Pi 500/500+"
    return 2
  fi
  local mode=${PI5_FAN_MODE:-balanced}
  mode=${mode,,}
  if ! validate_fan_mode "$mode"; then
    log_error "Invalid Pi 5 fan mode '${PI5_FAN_MODE:-}' (expected quiet, balanced, or aggressive)"
    return 1
  fi
  if [[ ! -f "$CONFIG_TXT_FILE" ]]; then
    log_warn "config.txt not present; cannot apply fan profile"
    pi_skip_reason "config.txt missing"
    return 2
  fi
  backup_file "$CONFIG_TXT_FILE"
  local -a entries=()
  mapfile -t entries < <(_pi5_fan_entries "$mode")
  # Pi 5 fan dtparams live under [pi5] so a user file ending in
  # [none] or [pi4] doesn't silently swallow the fan curve.
  local rc=0
  apply_config_entries "" pi5 "${entries[@]}" || rc=$?
  case $rc in
    0) log_info "Applied Pi 5 PWM fan curve (mode: $mode). Reboot required for fan curve changes to take effect." ;;
    1) log_info "Pi 5 fan curve already present (mode: $mode)" ;;
    *) log_warn "One or more fan dtparams failed to apply"; return 1 ;;
  esac
  write_json_field "$CONFIG_OPTIMISER_STATE" "hardware.pi5_fan_mode" "$mode"
  write_json_field "$CONFIG_OPTIMISER_STATE" "fan.profile" "pi5_${mode}"
}

pi_preview_pi5_fan() {
  [[ ${INSTALL_PI5_FAN_PROFILE:-0} -eq 0 ]] && return 0
  is_pi5 || return 0
  is_pi500 && return 0
  local mode=${PI5_FAN_MODE:-balanced}
  mode=${mode,,}
  validate_fan_mode "$mode" || mode="balanced"
  local -a entries=()
  mapfile -t entries < <(_pi5_fan_entries "$mode")
  pi_preview_apply_entries --section pi5 "${entries[@]}"
}
