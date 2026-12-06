# >>> pi-task
# id: pcie_gen3
# version: 1.1.0
# description: Enable Pi 5 PCIe Gen 3 for faster NVMe HATs (unofficial)
# category: hardware-clocks
# default_enabled: 0
# power_sensitive: 1
# flags: --pcie-gen3
# gate_var: INSTALL_PCIE_GEN3
# reboot_required: true
# <<< pi-task

pi_task_register pcie_gen3 \
  description="Enable Pi 5 PCIe Gen 3 for faster NVMe HATs (unofficial)" \
  category=hardware-clocks \
  version=1.1.0 \
  default_enabled=0 \
  power_sensitive=1 \
  flags="--pcie-gen3" \
  gate_var=INSTALL_PCIE_GEN3 \
  reboot_required=1

_pcie_gen3_supported_model() {
  is_pi5 || return 1
  if is_pi500 && ! is_pi500_plus; then
    return 1
  fi
  return 0
}

run_pcie_gen3() {
  if [[ ${INSTALL_PCIE_GEN3:-0} -eq 0 ]]; then
    log_info "PCIe Gen 3 not requested; skipping"
    pi_skip_reason "not requested"
    return 2
  fi
  if ! is_pi5; then
    log_info "PCIe Gen 3 only applies to Pi 5 / CM5 / Pi 500+; skipping"
    pi_skip_reason "model unsupported"
    return 2
  fi
  if is_pi500 && ! is_pi500_plus; then
    log_info "Base Raspberry Pi 500 has no populated M.2/PCIe slot; skipping PCIe Gen 3"
    pi_skip_reason "base Pi 500 has no PCIe slot"
    return 2
  fi
  if [[ ! -f "$CONFIG_TXT_FILE" ]]; then
    log_warn "config.txt not present; cannot set PCIe gen"
    pi_skip_reason "config.txt missing"
    return 2
  fi
  backup_file "$CONFIG_TXT_FILE"
  local rc=0
  # Enable the PCIe interface explicitly alongside Gen 3 under [pi5] so
  # non-HAT+ M.2 adapters (without an ID EEPROM) also enumerate at Gen 3.
  apply_config_entries "" pi5 "dtparam=pciex1" "dtparam=pciex1_gen=3" || rc=$?
  case $rc in
    0)
      log_info "Enabled PCIe x1 and PCIe Gen 3 in config.txt (unofficial). Reboot required for PCIe speed changes to take effect."
      ;;
    1)
      log_info "PCIe x1 and PCIe Gen 3 already set in config.txt"
      ;;
    *)
      log_warn "Failed to set dtparam=pciex1 / dtparam=pciex1_gen=3"
      return 1
      ;;
  esac
  write_json_field "$CONFIG_OPTIMISER_STATE" "hardware.pcie_gen3" "enabled"
}

pi_preview_pcie_gen3() {
  [[ ${INSTALL_PCIE_GEN3:-0} -eq 0 ]] && return 0
  _pcie_gen3_supported_model || return 0
  # Preview into [pi5] to match where run_pcie_gen3 writes.
  pi_preview_apply_entries --section pi5 "dtparam=pciex1" "dtparam=pciex1_gen=3"
}
