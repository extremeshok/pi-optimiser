# >>> pi-task
# id: disable_swap
# version: 1.2.0
# description: Turn off the default swap file (best with 2 GB+ RAM)
# category: storage
# default_enabled: 1
# power_sensitive: 0
# reboot_required: true
# <<< pi-task

pi_task_register disable_swap \
  description="Turn off the default swap file (best with 2 GB+ RAM)" \
  category=storage \
  version=1.2.0 \
  default_enabled=1 \
  reboot_required=1

run_disable_swap() {
  local result=0
  local rpi_swap_detected=0

  # Raspberry Pi OS Trixie (Debian 13) replaced dphys-swapfile with rpi-swap
  # (configured via /etc/rpi/swap.conf and /etc/rpi/swap.conf.d/*.conf).
  if [[ -f /etc/rpi/swap.conf ]] || is_package_installed rpi-swap; then
    rpi_swap_detected=1
    local rpi_swap_dropin="/etc/rpi/swap.conf.d/90-pi-optimiser-disable.conf"
    mkdir -p /etc/rpi/swap.conf.d
    if [[ -f "$rpi_swap_dropin" ]]; then
      backup_file "$rpi_swap_dropin"
    else
      record_created "$rpi_swap_dropin"
    fi
    if _pi_atomic_write "$rpi_swap_dropin" <<'CFG'
[Main]
Mechanism=none
CFG
    then
      chmod 0644 "$rpi_swap_dropin" 2>/dev/null || true
      log_info "Disabled rpi-swap via $rpi_swap_dropin (Mechanism=none). Reboot required for early-boot swap generator changes to take effect."
    else
      log_warn "Failed to write $rpi_swap_dropin"
      result=1
    fi
  fi

  if command -v dphys-swapfile >/dev/null 2>&1; then
    if ! dphys-swapfile swapoff >/dev/null 2>&1; then
      log_warn "dphys-swapfile swapoff reported an issue"
      result=1
    else
      log_info "Disabled swap via dphys-swapfile"
    fi
  fi
  if unit_exists dphys-swapfile.service; then
    if ! systemctl disable --now dphys-swapfile.service >/dev/null 2>&1; then
      log_warn "Unable to disable dphys-swapfile.service"
      result=1
    else
      log_info "Disabled dphys-swapfile.service"
    fi
  fi
  if [[ -f /etc/dphys-swapfile ]]; then
    backup_file /etc/dphys-swapfile
    sed -i 's/^CONF_SWAPSIZE=.*/CONF_SWAPSIZE=0/' /etc/dphys-swapfile
  fi
  swapoff -a >/dev/null 2>&1 || true
  if (( rpi_swap_detected == 0 )); then
    log_info "Swap disabled. Reboot required if swap units remain active in memory."
  fi
  return $result
}
