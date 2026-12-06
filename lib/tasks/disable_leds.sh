# >>> pi-task
# id: disable_leds
# version: 1.1.0
# description: Turn off the activity, power, and ethernet LEDs (headless/rack)
# category: display
# default_enabled: 0
# power_sensitive: 0
# flags: --disable-leds
# gate_var: DISABLE_LEDS
# reboot_required: true
# <<< pi-task

pi_task_register disable_leds \
  description="Turn off the activity, power, and ethernet LEDs (headless/rack)" \
  category=display \
  version=1.1.0 \
  default_enabled=0 \
  flags="--disable-leds" \
  gate_var=DISABLE_LEDS \
  reboot_required=1

# Settings applied to /boot/firmware/config.txt:
#   act_led_trigger=none + act_led_activelow=off         — green activity LED
#   Pi 5 [pi5]: pwr_led_trigger=default-on + activelow=off — red PWR LED off
#   Pi 3/4/Zero [all]: pwr_led_trigger=none + activelow=off
#   eth_led0=4 + eth_led1=4                              — ethernet jack LEDs
#
# Saves ~5-15 mA total and stops the strobe in a server rack.
_disable_leds_common_entries() {
  printf '%s\n' \
    "dtparam=act_led_trigger=none" \
    "dtparam=act_led_activelow=off" \
    "dtparam=eth_led0=4" \
    "dtparam=eth_led1=4"
}

_disable_leds_pwr_entries() {
  if is_pi5; then
    printf '%s\n' \
      "dtparam=pwr_led_trigger=default-on" \
      "dtparam=pwr_led_activelow=off"
  else
    printf '%s\n' \
      "dtparam=pwr_led_trigger=none" \
      "dtparam=pwr_led_activelow=off"
  fi
}

run_disable_leds() {
  if [[ ${DISABLE_LEDS:-0} -eq 0 ]]; then
    log_info "LED disable not requested; skipping"
    pi_skip_reason "not requested"
    return 2
  fi
  if [[ ! -f "$CONFIG_TXT_FILE" ]]; then
    log_warn "config.txt not present; cannot disable LEDs"
    pi_skip_reason "config.txt missing"
    return 2
  fi
  backup_file "$CONFIG_TXT_FILE"
  local -a common_entries=() pwr_entries=()
  mapfile -t common_entries < <(_disable_leds_common_entries)
  mapfile -t pwr_entries < <(_disable_leds_pwr_entries)

  local pwr_section="all"
  is_pi5 && pwr_section="pi5"

  local rc1=0 rc2=0
  apply_config_entries "" all "${common_entries[@]}" || rc1=$?
  apply_config_entries "" "$pwr_section" "${pwr_entries[@]}" || rc2=$?

  if [[ $rc1 -eq 2 || $rc2 -eq 2 ]]; then
    log_warn "One or more LED disables failed to apply"
    return 1
  fi
  if [[ $rc1 -eq 0 || $rc2 -eq 0 ]]; then
    log_info "Status LEDs disabled in config.txt. Reboot required for LED changes to take effect."
    write_json_field "$CONFIG_OPTIMISER_STATE" "display.leds_disabled" "true"
  else
    log_info "LED disables already present in config.txt (Reboot required if not yet rebooted)"
  fi
}

pi_preview_disable_leds() {
  [[ ${DISABLE_LEDS:-0} -eq 0 ]] && return 0
  local -a common_entries=() pwr_entries=()
  mapfile -t common_entries < <(_disable_leds_common_entries)
  mapfile -t pwr_entries < <(_disable_leds_pwr_entries)
  pi_preview_apply_entries "${common_entries[@]}"
  if is_pi5; then
    pi_preview_apply_entries --section pi5 "${pwr_entries[@]}"
  else
    pi_preview_apply_entries "${pwr_entries[@]}"
  fi
}
