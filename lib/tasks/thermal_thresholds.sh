# >>> pi-task
# id: thermal_thresholds
# version: 1.1.0
# description: Set firmware thermal limits (temp_limit, initial_turbo)
# category: hardware-clocks
# default_enabled: 0
# power_sensitive: 1
# flags: --temp-limit,--temp-soft-limit,--initial-turbo
# gate_var: THERMAL_THRESHOLDS_SET
# reboot_required: true
# <<< pi-task

pi_task_register thermal_thresholds \
  description="Set firmware thermal limits (temp_limit, initial_turbo)" \
  category=hardware-clocks \
  version=1.1.0 \
  default_enabled=0 \
  power_sensitive=1 \
  flags="--temp-limit,--temp-soft-limit,--initial-turbo" \
  gate_var=THERMAL_THRESHOLDS_SET \
  reboot_required=1

run_thermal_thresholds() {
  if [[ ${THERMAL_THRESHOLDS_SET:-0} -eq 0 ]]; then
    log_info "Thermal thresholds not requested; skipping"
    pi_skip_reason "not requested"
    return 2
  fi
  if [[ ! -f "$CONFIG_TXT_FILE" ]]; then
    log_warn "config.txt not present; cannot tune thermals"
    pi_skip_reason "config.txt missing"
    return 2
  fi
  # Defense-in-depth: the CLI validates these, but the YAML path
  # also sets them. Enforce both integer format and firmware bounds
  # before writing to config.txt.
  if [[ -n ${TEMP_LIMIT:-} ]] && ! validate_int_range "$TEMP_LIMIT" 40 85; then
    log_error "Invalid TEMP_LIMIT '$TEMP_LIMIT' (expected integer in 40..85)"
    return 1
  fi
  if [[ -n ${TEMP_SOFT_LIMIT:-} ]] && ! validate_int_range "$TEMP_SOFT_LIMIT" 40 85; then
    log_error "Invalid TEMP_SOFT_LIMIT '$TEMP_SOFT_LIMIT' (expected integer in 40..85)"
    return 1
  fi
  if [[ -n ${INITIAL_TURBO:-} ]] && ! validate_int_range "$INITIAL_TURBO" 0 60; then
    log_error "Invalid INITIAL_TURBO '$INITIAL_TURBO' (expected integer in 0..60)"
    return 1
  fi
  backup_file "$CONFIG_TXT_FILE"
  local -a entries=()
  mapfile -t entries < <(_thermal_thresholds_entries)
  if (( ${#entries[@]} > 0 )); then
    local rc=0
    apply_config_entries "" all "${entries[@]}" || rc=$?
    case $rc in
      0) log_info "Applied thermal thresholds in config.txt. Reboot required for firmware thermal limits to take effect." ;;
      1) log_info "Thermal thresholds already match requested values" ;;
      *) log_warn "One or more thermal thresholds failed to apply"; return 1 ;;
    esac
  fi
  write_json_field "$CONFIG_OPTIMISER_STATE" "hardware.thermal.temp_limit" "${TEMP_LIMIT:-unset}"
  write_json_field "$CONFIG_OPTIMISER_STATE" "hardware.thermal.temp_soft_limit" "${TEMP_SOFT_LIMIT:-unset}"
  write_json_field "$CONFIG_OPTIMISER_STATE" "hardware.thermal.initial_turbo" "${INITIAL_TURBO:-unset}"
}

# Single source of truth for the firmware thermal entries, gated on
# which values the operator actually requested. Consumed by both
# run_thermal_thresholds and pi_preview_thermal_thresholds.
_thermal_thresholds_entries() {
  [[ -n ${TEMP_LIMIT:-} ]] && printf '%s\n' "temp_limit=$TEMP_LIMIT"
  [[ -n ${TEMP_SOFT_LIMIT:-} ]] && printf '%s\n' "temp_soft_limit=$TEMP_SOFT_LIMIT"
  [[ -n ${INITIAL_TURBO:-} ]] && printf '%s\n' "initial_turbo=$INITIAL_TURBO"
  return 0
}

pi_preview_thermal_thresholds() {
  [[ ${THERMAL_THRESHOLDS_SET:-0} -eq 0 ]] && return 0
  local -a entries=()
  mapfile -t entries < <(_thermal_thresholds_entries)
  (( ${#entries[@]} > 0 )) && pi_preview_apply_entries "${entries[@]}"
}
