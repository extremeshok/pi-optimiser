# >>> pi-task
# id: zram
# version: 1.3.0
# description: Use compressed RAM (ZRAM) as swap instead of writing to disk
# category: storage
# default_enabled: 0
# power_sensitive: 0
# flags: --install-zram,--zram-algo
# gate_var: INSTALL_ZRAM
# <<< pi-task

# Compute ZRAM size based on RAM tier with sensible caps.
determine_zram_target_mb() {
  local ram_mb=${SYSTEM_RAM_MB:-0}
  if (( ram_mb <= 0 )); then
    echo 0
    return
  fi
  local target max
  if (( ram_mb <= 2048 )); then
    target=$((ram_mb * 75 / 100))
    max=$((ram_mb * 75 / 100))
  elif (( ram_mb <= 4096 )); then
    target=$((ram_mb * 50 / 100))
    max=$((ram_mb / 2))
  elif (( ram_mb <= 8192 )); then
    target=$((ram_mb * 30 / 100))
    max=$((ram_mb / 2))
  else
    target=$((ram_mb * 25 / 100))
    max=$((ram_mb / 2))
  fi
  if (( target < 256 )); then
    target=256
  fi
  if (( max < 256 )); then
    max=256
  fi
  if (( target > max )); then
    target=$max
  fi
  echo "$target"
}

# Select preferred ZRAM compression algorithm (default lz4).
pick_zram_algorithm() {
  if [[ -n "${ZRAM_ALGO_OVERRIDE:-}" ]]; then
    echo "$ZRAM_ALGO_OVERRIDE"
    return
  fi
  echo "lz4"
}

_zram_uses_rpi_swap() {
  [[ -f /etc/rpi/swap.conf ]] || is_package_installed rpi-swap
}

pi_task_register zram \
  description="Use compressed RAM (ZRAM) as swap instead of writing to disk" \
  category=storage \
  version=1.3.0 \
  default_enabled=0 \
  flags="--install-zram,--zram-algo" \
  gate_var=INSTALL_ZRAM

pi_zram_value_changed() {
  local requested stored
  requested=$(pick_zram_algorithm)
  stored=$(read_json_field "$CONFIG_OPTIMISER_STATE" "zram.algorithm" 2>/dev/null || echo "")
  if [[ "$requested" == "disabled" ]]; then
    [[ "$stored" != "disabled" ]]
    return
  fi
  [[ ${INSTALL_ZRAM:-0} -eq 1 && "$stored" != "$requested" ]]
}

run_zram() {
  local rpi_swap_zram="/etc/rpi/swap.conf.d/90-pi-optimiser-zram.conf"
  local zram_algo_dropin="/etc/systemd/zram-generator.conf.d/90-pi-optimiser-algo.conf"

  if [[ $ZRAM_ALGO_OVERRIDE == "disabled" ]]; then
    local removed=0
    if [[ -f "$ZRAM_CONF_FILE" ]]; then
      backup_file "$ZRAM_CONF_FILE"
      rm -f "$ZRAM_CONF_FILE"
      removed=1
    fi
    if [[ -f "$zram_algo_dropin" || -L "$zram_algo_dropin" ]]; then
      backup_file "$zram_algo_dropin"
      rm -f -- "$zram_algo_dropin"
      removed=1
    fi
    if _zram_uses_rpi_swap; then
      mkdir -p /etc/rpi/swap.conf.d
      if [[ -f "$rpi_swap_zram" ]]; then
        backup_file "$rpi_swap_zram"
      else
        record_created "$rpi_swap_zram"
      fi
      _pi_atomic_write "$rpi_swap_zram" <<'CFG'
[Main]
Mechanism=none
CFG
      chmod 0644 "$rpi_swap_zram" 2>/dev/null || true
      removed=1
      pi_mark_reboot_required zram
      log_info "Configured rpi-swap Mechanism=none via $rpi_swap_zram. Reboot required for early-boot swap changes to take effect."
    elif [[ -f "$rpi_swap_zram" ]]; then
      backup_file "$rpi_swap_zram"
      rm -f "$rpi_swap_zram"
      removed=1
    fi
    if unit_exists dev-zram0.swap; then
      systemctl stop dev-zram0.swap >/dev/null 2>&1 || log_warn "Unable to stop dev-zram0.swap"
    fi
    if unit_exists systemd-zram-setup@.service; then
      systemctl stop systemd-zram-setup@zram0 >/dev/null 2>&1 || log_warn "Unable to stop systemd-zram-setup@zram0"
    fi
    swapoff /dev/zram0 >/dev/null 2>&1 || true
    pi_daemon_reload_now
    write_json_field "$CONFIG_OPTIMISER_STATE" "zram.size_mb" "disabled"
    write_json_field "$CONFIG_OPTIMISER_STATE" "zram.algorithm" "disabled"
    write_json_field "$CONFIG_OPTIMISER_STATE" "zram.last_configured" "$(date --iso-8601=seconds 2>/dev/null || date '+%Y-%m-%dT%H:%M:%S')"
    if (( removed == 1 )); then
      log_info "Disabled ZRAM configuration"
    else
      log_info "ZRAM already disabled"
    fi
    return 0
  fi

  if [[ $INSTALL_ZRAM -eq 0 ]]; then
    log_info "ZRAM not requested; skipping"
    pi_skip_reason "not requested"
    return 2
  fi

  local size_mb algo
  size_mb=$(determine_zram_target_mb)
  if (( size_mb <= 0 )); then
    log_warn "Unable to determine a suitable ZRAM size; skipping"
    pi_skip_reason "no RAM info"
    return 2
  fi

  algo=$(pick_zram_algorithm)
  if [[ $algo == "disabled" ]]; then
    log_warn "ZRAM algorithm set to disabled; skipping configuration"
    pi_skip_reason "algorithm disabled"
    return 2
  fi

  if [[ $DRY_RUN -eq 1 ]]; then
    if _zram_uses_rpi_swap; then
      log_info "[dry-run] Would configure rpi-swap ZRAM (${size_mb}MiB, algo $algo)"
    else
      log_info "[dry-run] Would configure systemd zram generator for ${size_mb}MiB swap (algo $algo)"
    fi
    return 0
  fi

  if [[ -n "$ZRAM_ALGO_OVERRIDE" ]]; then
    log_info "Using user-specified ZRAM compression algorithm: $algo"
  else
    log_info "Selected ZRAM compression algorithm: $algo"
  fi

  if _zram_uses_rpi_swap; then
    # Raspberry Pi OS Trixie manages zram0 via rpi-swap drop-ins under
    # /etc/rpi/swap.conf.d/ (which reads FixedSizeMiB, NOT CompressionAlgorithm).
    # Set the compression algorithm via a zram-generator drop-in that sorts
    # after rpi-swap's generated 80-rpi-enable.zram.conf.
    mkdir -p /etc/rpi/swap.conf.d /etc/systemd/zram-generator.conf.d
    if [[ -f "$rpi_swap_zram" ]]; then
      backup_file "$rpi_swap_zram"
    else
      record_created "$rpi_swap_zram"
    fi
    _pi_atomic_write "$rpi_swap_zram" <<CFG
[Main]
Mechanism=zram

[Zram]
FixedSizeMiB=${size_mb}
CFG
    chmod 0644 "$rpi_swap_zram" 2>/dev/null || true

    if [[ -f "$zram_algo_dropin" ]]; then
      backup_file "$zram_algo_dropin"
    else
      record_created "$zram_algo_dropin"
    fi
    _pi_atomic_write "$zram_algo_dropin" <<CFG
[zram0]
compression-algorithm = ${algo}
CFG
    chmod 0644 "$zram_algo_dropin" 2>/dev/null || true

    pi_mark_reboot_required zram
    log_info "Configured rpi-swap ZRAM drop-in at $rpi_swap_zram (${size_mb}MiB) and algorithm drop-in at $zram_algo_dropin (${algo}). Reboot required for early-boot swap generator changes to take effect."
  else
    ensure_packages systemd-zram-generator

    mkdir -p "$(dirname "$ZRAM_CONF_FILE")"
    if [[ -f "$ZRAM_CONF_FILE" ]]; then
      backup_file "$ZRAM_CONF_FILE"
    else
      record_created "$ZRAM_CONF_FILE"
    fi

    # systemd-zram-generator expects zram-size in MiB without a trailing unit.
    _pi_atomic_write "$ZRAM_CONF_FILE" <<CFG
[zram0]
zram-size = ${size_mb}
compression-algorithm = $algo
swap-priority = 100
CFG
    chmod 0644 "$ZRAM_CONF_FILE" 2>/dev/null || true

    log_info "Configured $ZRAM_CONF_FILE for ${size_mb}MiB ZRAM swap"
    pi_daemon_reload_now
    if unit_exists dev-zram0.swap; then
      systemctl start dev-zram0.swap >/dev/null 2>&1 || log_warn "Unable to start dev-zram0.swap"
    elif unit_exists systemd-zram-setup@.service; then
      systemctl start systemd-zram-setup@zram0 >/dev/null 2>&1 || log_warn "Unable to start systemd-zram-setup@zram0"
    else
      log_warn "dev-zram0.swap not found after daemon-reload; ZRAM will activate on next boot"
    fi
  fi

  write_json_field "$CONFIG_OPTIMISER_STATE" "zram.size_mb" "$size_mb"
  write_json_field "$CONFIG_OPTIMISER_STATE" "zram.algorithm" "$algo"
  write_json_field "$CONFIG_OPTIMISER_STATE" "zram.last_configured" "$(date --iso-8601=seconds 2>/dev/null || date '+%Y-%m-%dT%H:%M:%S')"

  if command -v zramctl >/dev/null 2>&1; then
    local zram_status
    zram_status=$(zramctl 2>/dev/null | sed 's/^/    /' || true)
    if [[ -n "$zram_status" ]]; then
      log_info "Current zramctl status:\n$zram_status"
    fi
  fi
  if command -v swapon >/dev/null 2>&1; then
    local swap_status
    swap_status=$(swapon --show 2>/dev/null | sed 's/^/    /' || true)
    if [[ -n "$swap_status" ]]; then
      log_info "Active swap devices:\n$swap_status"
    fi
  fi
}
