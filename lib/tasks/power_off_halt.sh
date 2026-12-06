# >>> pi-task
# id: power_off_halt
# version: 1.1.0
# description: Cut idle power to ~0.01 W after shutdown (POWER_OFF_ON_HALT=1)
# category: firmware-eeprom
# default_enabled: 0
# power_sensitive: 1
# flags: --power-off-halt
# gate_var: POWER_OFF_HALT
# reboot_required: true
# <<< pi-task

pi_task_register power_off_halt \
  description="Cut idle power to ~0.01 W after shutdown (POWER_OFF_ON_HALT=1)" \
  category=firmware-eeprom \
  version=1.1.0 \
  default_enabled=0 \
  power_sensitive=1 \
  flags="--power-off-halt" \
  gate_var=POWER_OFF_HALT \
  reboot_required=1

# Applies the Pi 5 EEPROM tweak that cuts the 3V3 rail when the Pi is
# powered off, dropping idle current from ~1.2 W to ~0.01 W. Paired
# with WAKE_ON_GPIO=0 so GPIO wake does not keep the PMIC awake.
# Caveat: some HATs use the 3V3 rail to keep a coprocessor alive (e.g.
# RTCs with battery backup, certain PoE HATs), and CM5 IO Board PWM
# fans float high at 100% when 3V3 is cut.
#
# Reference:
#   https://www.jeffgeerling.com/blog/2023/reducing-raspberry-pi-5s-power-consumption-by-140x
run_power_off_halt() {
  if [[ ${POWER_OFF_HALT:-0} -eq 0 ]]; then
    log_info "POWER_OFF_ON_HALT not requested; skipping"
    pi_skip_reason "not requested"
    return 2
  fi
  if ! is_pi5; then
    log_info "POWER_OFF_ON_HALT only applies to Pi 5/500; skipping"
    pi_skip_reason "model unsupported"
    return 2
  fi
  if is_cm5; then
    log_warn "Skipping POWER_OFF_ON_HALT on Compute Module 5: cutting 3V3 on halt leaves the CM5 IO Board PWM fan running at 100% while powered off"
    pi_skip_reason "unsafe on CM5 (IO Board fan floats at 100%)"
    return 2
  fi
  if ! command -v rpi-eeprom-config >/dev/null 2>&1; then
    log_warn "rpi-eeprom-config not available; cannot set POWER_OFF_ON_HALT"
    pi_skip_reason "rpi-eeprom-config missing"
    return 2
  fi

  local rc=0
  pi_eeprom_stage_kv "POWER_OFF_ON_HALT=1" "WAKE_ON_GPIO=0" || rc=$?
  case $rc in
    0)
      log_info "Staged POWER_OFF_ON_HALT=1 and WAKE_ON_GPIO=0 in bootloader EEPROM. Reboot required (active after reboot + shutdown cycle)."
      log_info "Warning: 3V3 rail cuts on halt — detach any HAT that needs 3V3 while powered off"
      write_json_field "$CONFIG_OPTIMISER_STATE" "eeprom.power_off_on_halt" "1"
      write_json_field "$CONFIG_OPTIMISER_STATE" "eeprom.wake_on_gpio" "0"
      return 0
      ;;
    1)
      log_info "POWER_OFF_ON_HALT=1 and WAKE_ON_GPIO=0 already set in EEPROM"
      write_json_field "$CONFIG_OPTIMISER_STATE" "eeprom.power_off_on_halt" "1"
      write_json_field "$CONFIG_OPTIMISER_STATE" "eeprom.wake_on_gpio" "0"
      return 0
      ;;
    *)
      log_warn "Failed to stage POWER_OFF_ON_HALT=1 / WAKE_ON_GPIO=0 in EEPROM"
      return 1
      ;;
  esac
}
