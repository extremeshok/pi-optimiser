# >>> pi-task
# id: pcie_compat
# version: 1.0.0
# description: Apply Pi 5 PCIe device compatibility overlays (no-mip, 32bit-dma)
# category: hardware-clocks
# default_enabled: 0
# power_sensitive: 0
# flags: --pcie-compat
# gate_var: PCIE_COMPAT
# reboot_required: true
# <<< pi-task

pi_task_register pcie_compat \
  description="Apply Pi 5 PCIe device compatibility overlays (no-mip, 32bit-dma)" \
  category=hardware-clocks \
  version=1.0.0 \
  default_enabled=0 \
  power_sensitive=0 \
  flags="--pcie-compat" \
  gate_var=PCIE_COMPAT \
  reboot_required=1

# Pi 5, CM5, and Pi 500+ expose a PCIe/M.2 slot; base Pi 500 does not.
_pcie_compat_supported_model() {
  is_pi5 || return 1
  if is_pi500 && ! is_pi500_plus; then
    return 1
  fi
  return 0
}

# Single source of truth mapping validated tokens to [pi5] overlays:
#   no-mip    -> dtoverlay=pciex1-compat-pi5,no-mip (ASM1166 SATA, switches)
#   32bit-dma -> dtoverlay=pcie-32bit-dma-pi5 (32-bit DMA cards)
_pcie_compat_entries() {
  local raw=${1:-}
  local -a compat_tokens=()
  local tok
  IFS=',' read -r -a compat_tokens <<<"$raw"
  for tok in "${compat_tokens[@]}"; do
    case "$tok" in
      no-mip)    printf '%s\n' "dtoverlay=pciex1-compat-pi5,no-mip" ;;
      32bit-dma) printf '%s\n' "dtoverlay=pcie-32bit-dma-pi5" ;;
    esac
  done
}

pi_pcie_compat_value_changed() {
  [[ -n "${PCIE_COMPAT:-}" ]] || return 1
  local stored
  stored=$(read_json_field "$CONFIG_OPTIMISER_STATE" "hardware.pcie_compat" 2>/dev/null || echo "")
  [[ "$stored" != "$PCIE_COMPAT" ]]
}

run_pcie_compat() {
  if [[ -z ${PCIE_COMPAT:-} ]]; then
    log_info "PCIe compatibility overlays not requested; skipping"
    pi_skip_reason "not requested"
    return 2
  fi
  if ! _pcie_compat_supported_model; then
    log_info "PCIe compatibility overlays require Pi 5, CM5, or Pi 500+ with a PCIe/M.2 slot; skipping"
    pi_skip_reason "no PCIe/M.2 slot on model"
    return 2
  fi
  if ! validate_pcie_compat "$PCIE_COMPAT"; then
    log_error "Invalid PCIE_COMPAT '$PCIE_COMPAT' (expected comma-separated values from: no-mip, 32bit-dma)"
    return 1
  fi
  if [[ ! -f "$CONFIG_TXT_FILE" ]]; then
    log_warn "config.txt not present; cannot apply PCIe compatibility overlays"
    pi_skip_reason "config.txt missing"
    return 2
  fi

  local -a entries=()
  mapfile -t entries < <(_pcie_compat_entries "$PCIE_COMPAT")
  if (( ${#entries[@]} == 0 )); then
    log_error "No PCIe compatibility overlays resolved for '$PCIE_COMPAT'"
    return 1
  fi

  backup_file "$CONFIG_TXT_FILE"
  local rc=0
  apply_config_entries "pcie_compat" pi5 "${entries[@]}" || rc=$?
  case $rc in
    0)
      log_info "Applied PCIe compatibility overlays (${PCIE_COMPAT}) under [pi5] in $CONFIG_TXT_FILE"
      ;;
    1)
      log_info "PCIe compatibility overlays (${PCIE_COMPAT}) already configured under [pi5]"
      ;;
    *)
      log_warn "Failed to apply PCIe compatibility overlays (${PCIE_COMPAT}) to $CONFIG_TXT_FILE"
      return 1
      ;;
  esac

  write_json_field "$CONFIG_OPTIMISER_STATE" "hardware.pcie_compat" "$PCIE_COMPAT"
  log_info "Reboot required for PCIe compatibility overlays (${PCIE_COMPAT}) to take effect"
}

pi_preview_pcie_compat() {
  [[ -n "${PCIE_COMPAT:-}" ]] || return 0
  _pcie_compat_supported_model || return 0
  validate_pcie_compat "$PCIE_COMPAT" || return 0
  local -a entries=()
  mapfile -t entries < <(_pcie_compat_entries "$PCIE_COMPAT")
  if (( ${#entries[@]} > 0 )); then
    pi_preview_apply_entries --section pi5 "${entries[@]}"
  fi
  return 0
}
