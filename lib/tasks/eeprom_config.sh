# >>> pi-task
# id: eeprom_config
# version: 1.3.0
# description: Tune bootloader EEPROM SDRAM_BANKLOW (Pi 4/400/5/500)
# category: firmware-eeprom
# default_enabled: 1
# power_sensitive: 1
# reboot_required: true
# <<< pi-task

pi_task_register eeprom_config \
  description="Tune bootloader EEPROM SDRAM_BANKLOW (Pi 4/400/5/500)" \
  category=firmware-eeprom \
  version=1.3.0 \
  default_enabled=1 \
  power_sensitive=1 \
  reboot_required=1

_eeprom_kernel_supports_numa() {
  if [[ -d /sys/devices/system/node/node1 ]]; then
    return 0
  fi
  if [[ -r /proc/cmdline ]] && grep -q 'numa=' /proc/cmdline 2>/dev/null; then
    return 0
  fi
  local kver major minor patch
  kver=$(uname -r 2>/dev/null | awk -F'[.-]' '{printf "%d.%d.%d", $1, $2, $3}')
  if [[ "$kver" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    IFS='.' read -r major minor patch <<< "$kver"
    if (( major > 6 )) \
       || { (( major == 6 )) && (( minor > 6 )); } \
       || { (( major == 6 )) && (( minor == 6 )) && (( patch >= 47 )); }; then
      return 0
    fi
  fi
  return 1
}

_eeprom_numa_node_count() {
  local -a nodes=()
  if [[ -d /sys/devices/system/node ]]; then
    shopt -s nullglob
    nodes=(/sys/devices/system/node/node[0-9]*)
    shopt -u nullglob
  fi
  printf '%d\n' "${#nodes[@]}"
}

run_eeprom_config() {
  if ! command -v rpi-eeprom-config >/dev/null 2>&1; then
    log_info "rpi-eeprom-config not available; skipping EEPROM tuning"
    pi_skip_reason "rpi-eeprom-config missing"
    return 2
  fi

  local bank_value=""
  local profile=""
  if is_pi5; then
    if ! _eeprom_kernel_supports_numa; then
      log_warn "Skipping SDRAM_BANKLOW=1 on Pi 5: kernel ${SYSTEM_KERNEL:-unknown} is below 6.6.47 and NUMA is not active (forcing SDRAM_BANKLOW=1 on non-NUMA kernels can cause decode regressions)"
      pi_skip_reason "non-NUMA kernel"
      return 2
    fi
    local numa_nodes
    numa_nodes=$(_eeprom_numa_node_count)
    log_info "Pi 5 NUMA check passed (active NUMA nodes: ${numa_nodes}, kernel: ${SYSTEM_KERNEL:-unknown})"
    bank_value=1
    profile="pi5"
  elif is_pi400; then
    bank_value=3
    profile="pi400"
  elif is_pi4; then
    bank_value=3
    profile="pi4"
  else
    log_info "EEPROM SDRAM tuning not applicable for model ${SYSTEM_MODEL:-unknown}"
    pi_skip_reason "model unsupported"
    return 2
  fi

  # On Pi 4 / Pi 400, SDRAM_BANKLOW=3 is already the stock firmware default
  # when unset; avoid unnecessary EEPROM flashing if unset or already 3.
  if [[ "$profile" == "pi4" || "$profile" == "pi400" ]]; then
    local effective_cfg current_bank=""
    if ! effective_cfg=$(pi_eeprom_read_effective); then
      log_warn "Unable to read current EEPROM configuration"
      pi_skip_reason "could not read eeprom config"
      return 2
    fi
    current_bank=$(awk -F= '/^[[:space:]]*SDRAM_BANKLOW[[:space:]]*=/{gsub(/[[:space:]]/,"",$2); val=$2} END{print val}' <<<"$effective_cfg")
    if [[ -z "$current_bank" || "$current_bank" == "3" ]]; then
      log_info "Pi 4/400 EEPROM SDRAM_BANKLOW is already stock default (${current_bank:-unset -> 3}); skipping unnecessary EEPROM flash"
      write_json_field "$CONFIG_OPTIMISER_STATE" "eeprom.sdram_banklow" "3"
      write_json_field "$CONFIG_OPTIMISER_STATE" "eeprom.profile" "$profile"
      return 0
    fi
  fi

  local rc=0
  pi_eeprom_stage_kv "SDRAM_BANKLOW=${bank_value}" || rc=$?
  case $rc in
    0)
      log_info "Staged SDRAM_BANKLOW=$bank_value in bootloader EEPROM (profile: $profile). Reboot required for EEPROM changes to take effect."
      local backup_path
      backup_path=$(read_json_field "$CONFIG_OPTIMISER_STATE" "eeprom.config_backup" 2>/dev/null || echo "")
      if [[ -n "$backup_path" ]]; then
        log_info "To revert: sudo rpi-eeprom-config --apply $backup_path && sudo reboot"
      fi
      write_json_field "$CONFIG_OPTIMISER_STATE" "eeprom.sdram_banklow" "$bank_value"
      write_json_field "$CONFIG_OPTIMISER_STATE" "eeprom.profile" "$profile"
      return 0
      ;;
    1)
      log_info "EEPROM config already has SDRAM_BANKLOW=$bank_value"
      write_json_field "$CONFIG_OPTIMISER_STATE" "eeprom.sdram_banklow" "$bank_value"
      write_json_field "$CONFIG_OPTIMISER_STATE" "eeprom.profile" "$profile"
      return 0
      ;;
    *)
      log_warn "Failed to stage SDRAM_BANKLOW=$bank_value in EEPROM"
      return 1
      ;;
  esac
}
