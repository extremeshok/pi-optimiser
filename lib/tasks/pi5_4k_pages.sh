# >>> pi-task
# id: pi5_4k_pages
# version: 1.0.0
# description: Switch Pi 5 to 4KB kernel pages (kernel8.img) for jemalloc/container compat
# category: hardware-clocks
# default_enabled: 0
# power_sensitive: 0
# flags: --pi5-4k-pages
# gate_var: PI5_4K_PAGES
# reboot_required: true
# <<< pi-task

pi_task_register pi5_4k_pages \
  description="Switch Pi 5 to 4KB kernel pages (kernel8.img) for jemalloc/container compat" \
  category=hardware-clocks \
  version=1.0.0 \
  default_enabled=0 \
  power_sensitive=0 \
  flags="--pi5-4k-pages" \
  gate_var=PI5_4K_PAGES \
  reboot_required=1

# Raspberry Pi 5 defaults to kernel_2712.img with a 16KB page size, which
# breaks applications built around 4KB assumptions (jemalloc builds such
# as Redis/Valkey/MongoDB/ClickHouse, select container images, and some
# PCIe device drivers). Switching to kernel8.img selects the standard
# 64-bit 4KB-page kernel shipped alongside kernel_2712.img in Pi OS.
run_pi5_4k_pages() {
  if [[ ${PI5_4K_PAGES:-0} -eq 0 ]]; then
    log_info "Pi 5 4KB kernel pages not requested; skipping"
    pi_skip_reason "not requested"
    return 2
  fi
  if ! is_pi5; then
    log_info "4KB kernel page override only applies to Pi 5 family; skipping"
    pi_skip_reason "Pi 5 family only"
    return 2
  fi
  if [[ ! -f "$CONFIG_TXT_FILE" ]]; then
    log_warn "config.txt not present; cannot switch Pi 5 kernel to 4KB pages"
    pi_skip_reason "config.txt missing"
    return 2
  fi

  local boot_dir kernel8_path
  boot_dir=$(dirname "$CONFIG_TXT_FILE")
  kernel8_path="$boot_dir/kernel8.img"
  if [[ ! -f "$kernel8_path" ]]; then
    log_warn "4KB kernel image not found at $kernel8_path; refusing to set kernel=kernel8.img to prevent boot failure"
    pi_skip_reason "kernel8.img missing"
    return 2
  fi

  backup_file "$CONFIG_TXT_FILE"
  local rc=0
  apply_config_entries "pi5_4k_pages" pi5 "kernel=kernel8.img" || rc=$?
  case $rc in
    0)
      log_info "Configured kernel=kernel8.img under [pi5] in $CONFIG_TXT_FILE"
      ;;
    1)
      log_info "kernel=kernel8.img already configured under [pi5]"
      ;;
    *)
      log_warn "Failed to apply kernel=kernel8.img to $CONFIG_TXT_FILE"
      return 1
      ;;
  esac

  write_json_field "$CONFIG_OPTIMISER_STATE" "hardware.pi5_4k_pages" "true"
  log_info "Reboot required for 4KB page size (kernel8.img) to take effect; verify with getconf PAGESIZE (expect 4096). Note: DKMS modules may need rebuilding for the 4KB kernel."
}

pi_preview_pi5_4k_pages() {
  [[ ${PI5_4K_PAGES:-0} -eq 0 ]] && return 0
  is_pi5 || return 0
  pi_preview_apply_entries --section pi5 "kernel=kernel8.img"
}
