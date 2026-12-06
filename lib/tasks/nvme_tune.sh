# >>> pi-task
# id: nvme_tune
# version: 1.1.0
# description: Disable NVMe APST (and optional PCIe ASPM) for Pi 5 NVMe HAT stability
# category: storage
# default_enabled: 0
# power_sensitive: 0
# flags: --nvme-tune,--pcie-no-aspm
# gate_var: NVME_TUNE
# reboot_required: true
# <<< pi-task

pi_task_register nvme_tune \
  description="Disable NVMe APST (and optional PCIe ASPM) for Pi 5 NVMe HAT stability" \
  category=storage \
  version=1.1.0 \
  default_enabled=0 \
  flags="--nvme-tune,--pcie-no-aspm" \
  gate_var=NVME_TUNE \
  reboot_required=1

pi_nvme_tune_value_changed() {
  [[ ${NVME_TUNE:-0} -eq 1 || ${PCIE_NO_ASPM:-0} -eq 1 ]] || return 1
  local want="false"
  [[ ${PCIE_NO_ASPM:-0} -eq 1 ]] && want="true"
  local stored
  stored=$(read_json_field "$CONFIG_OPTIMISER_STATE" "storage.pcie_no_aspm" 2>/dev/null || echo "")
  [[ "$stored" != "$want" ]]
}

_nvme_tune_supports_pcie_aspm() {
  is_pi5 || return 1
  if is_pi500 && ! is_pi500_plus; then
    return 1
  fi
  return 0
}

# APST (Autonomous Power State Transitions) is how NVMe drives drop
# into low-power states between bursts. It works well on laptops but a
# number of popular Pi 5 NVMe HAT + drive combos (WD SN770 early
# batches, some Samsung 9xx, a couple of Crucial P3 variants) produce
# "I/O timeout, disable APST" kernel messages and eventually drop the
# device. Setting default_ps_max_latency_us=0 on the kernel command
# line pins the drive at the full-performance state and sidesteps the
# dropout; the cost is marginally higher idle power.
#
# Opt-in --pcie-no-aspm additionally disables PCIe L0s/ASPM power
# management (dtparam=pciex1_no_l0s=on + pcie_aspm=off) to mitigate
# D3hot -> D0 dropouts on multi-NVMe HATs and finicky SSD controllers.
run_nvme_tune() {
  if [[ ${NVME_TUNE:-0} -eq 0 && ${PCIE_NO_ASPM:-0} -eq 0 ]]; then
    log_info "NVMe tuning not requested; skipping"
    pi_skip_reason "not requested"
    return 2
  fi
  if [[ ! -f "$CMDLINE_FILE" ]]; then
    log_warn "cmdline.txt not present; cannot set nvme parameters"
    pi_skip_reason "cmdline.txt missing"
    return 2
  fi
  backup_file "$CMDLINE_FILE"
  local changed=0 rc=0
  cmdline_ensure_token "nvme_core.default_ps_max_latency_us=0" "$CMDLINE_FILE" || rc=$?
  case $rc in
    0) log_info "Added nvme_core.default_ps_max_latency_us=0 to cmdline.txt"; changed=1 ;;
    1) log_info "NVMe APST disable already present in cmdline.txt" ;;
    *) log_warn "Failed to update cmdline.txt"; return 1 ;;
  esac
  write_json_field "$CONFIG_OPTIMISER_STATE" "storage.nvme_apst_disabled" "true"

  if [[ ${PCIE_NO_ASPM:-0} -eq 1 ]]; then
    if _nvme_tune_supports_pcie_aspm; then
      local aspm_rc=0
      cmdline_ensure_token "pcie_aspm=off" "$CMDLINE_FILE" || aspm_rc=$?
      case $aspm_rc in
        0) log_info "Added pcie_aspm=off to cmdline.txt"; changed=1 ;;
        1) log_info "pcie_aspm=off already present in cmdline.txt" ;;
        *) log_warn "Failed to add pcie_aspm=off to cmdline.txt"; return 1 ;;
      esac
      if [[ -f "$CONFIG_TXT_FILE" ]]; then
        backup_file "$CONFIG_TXT_FILE"
        local dt_rc=0
        ensure_config_key_value "dtparam=pciex1_no_l0s=on" "$CONFIG_TXT_FILE" pi5 || dt_rc=$?
        case $dt_rc in
          0) log_info "Added dtparam=pciex1_no_l0s=on to [pi5] in config.txt"; changed=1 ;;
          1) log_info "dtparam=pciex1_no_l0s=on already present in [pi5]" ;;
          *) log_warn "Failed to add dtparam=pciex1_no_l0s=on to config.txt"; return 1 ;;
        esac
      fi
      write_json_field "$CONFIG_OPTIMISER_STATE" "storage.pcie_no_aspm" "true"
    else
      log_warn "--pcie-no-aspm applies only to Pi 5 / CM5 / Pi 500+ with PCIe; skipping ASPM disable on ${SYSTEM_MODEL:-unknown}"
    fi
  else
    write_json_field "$CONFIG_OPTIMISER_STATE" "storage.pcie_no_aspm" "false"
  fi

  if (( changed == 1 )); then
    log_info "NVMe/PCIe power-state tuning updated. Reboot required for boot parameters to take effect."
  fi
}

pi_preview_nvme_tune() {
  [[ ${NVME_TUNE:-0} -eq 0 && ${PCIE_NO_ASPM:-0} -eq 0 ]] && return 0
  local target=${CMDLINE_FILE:-/boot/firmware/cmdline.txt}
  cmdline_ensure_token "nvme_core.default_ps_max_latency_us=0" "$target" >/dev/null 2>&1 || true
  if [[ ${PCIE_NO_ASPM:-0} -eq 1 ]] && _nvme_tune_supports_pcie_aspm; then
    cmdline_ensure_token "pcie_aspm=off" "$target" >/dev/null 2>&1 || true
    pi_preview_apply_entries --section pi5 "dtparam=pciex1_no_l0s=on"
  fi
}
