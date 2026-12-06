# >>> pi-task
# id: nvme_boot
# version: 1.0.0
# description: Configure Pi 5 EEPROM NVMe boot order (0xf416) and PCIe boot probing
# category: storage
# default_enabled: 0
# power_sensitive: 0
# flags: --nvme-boot
# gate_var: NVME_BOOT
# reboot_required: true
# <<< pi-task

pi_task_register nvme_boot \
  description="Configure Pi 5 EEPROM NVMe boot order (0xf416) and PCIe boot probing" \
  category=storage \
  version=1.0.0 \
  default_enabled=0 \
  power_sensitive=0 \
  flags="--nvme-boot" \
  gate_var=NVME_BOOT \
  reboot_required=1

# Pi 5, CM5, and Pi 500+ expose a PCIe/M.2 slot; base Pi 500 does not.
_nvme_boot_supported_model() {
  is_pi5 || return 1
  if is_pi500 && ! is_pi500_plus; then
    return 1
  fi
  return 0
}

# Sets BOOT_ORDER=0xf416 (NVMe -> SD -> USB -> retry) and PCIE_PROBE=1
# (required by third-party non-HAT+ M.2 adapters lacking an ID EEPROM) in
# the Pi 5 bootloader EEPROM, and ensures dtparam=pciex1 is enabled under
# [pi5] in config.txt.
run_nvme_boot() {
  if [[ ${NVME_BOOT:-0} -eq 0 ]]; then
    log_info "NVMe boot configuration not requested; skipping"
    pi_skip_reason "not requested"
    return 2
  fi
  if ! _nvme_boot_supported_model; then
    log_info "NVMe boot requires a Pi 5, CM5, or Pi 500+ with a PCIe/M.2 slot; skipping"
    pi_skip_reason "no PCIe/M.2 slot on model"
    return 2
  fi
  if ! command -v rpi-eeprom-config >/dev/null 2>&1; then
    log_warn "rpi-eeprom-config not available; cannot configure NVMe boot order"
    pi_skip_reason "rpi-eeprom-config missing"
    return 2
  fi

  local rc=0
  pi_eeprom_stage_kv "BOOT_ORDER=0xf416" "PCIE_PROBE=1" || rc=$?
  case $rc in
    0)
      log_info "Staged BOOT_ORDER=0xf416 and PCIE_PROBE=1 in Pi 5 EEPROM"
      ;;
    1)
      log_info "Pi 5 EEPROM already has BOOT_ORDER=0xf416 and PCIE_PROBE=1"
      ;;
    *)
      log_warn "Failed to stage BOOT_ORDER=0xf416 and PCIE_PROBE=1 in EEPROM"
      return 1
      ;;
  esac

  if [[ -f "$CONFIG_TXT_FILE" ]]; then
    backup_file "$CONFIG_TXT_FILE"
    local cfg_rc=0
    apply_config_entries "nvme_boot" pi5 "dtparam=pciex1" || cfg_rc=$?
    case $cfg_rc in
      0)
        log_info "Enabled dtparam=pciex1 under [pi5] in $CONFIG_TXT_FILE"
        ;;
      1)
        log_info "dtparam=pciex1 already configured under [pi5]"
        ;;
      *)
        log_warn "Failed to apply dtparam=pciex1 to $CONFIG_TXT_FILE"
        return 1
        ;;
    esac
  else
    log_warn "config.txt not present; skipped dtparam=pciex1 (EEPROM keys were staged)"
  fi

  write_json_field "$CONFIG_OPTIMISER_STATE" "storage.nvme_boot" "true"
  log_info "Reboot required for NVMe boot order (0xf416) and PCIE_PROBE=1 to take effect"
}

pi_preview_nvme_boot() {
  [[ ${NVME_BOOT:-0} -eq 0 ]] && return 0
  _nvme_boot_supported_model || return 0
  pi_preview_apply_entries --section pi5 "dtparam=pciex1"
}
