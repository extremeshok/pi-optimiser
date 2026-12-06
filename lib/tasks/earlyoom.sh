# >>> pi-task
# id: earlyoom
# version: 1.0.0
# description: Install and configure earlyoom to prevent OOM freezes
# category: system
# default_enabled: 0
# power_sensitive: 0
# flags: --install-earlyoom
# gate_var: INSTALL_EARLYOOM
# <<< pi-task

pi_task_register earlyoom \
  description="Install and configure earlyoom to prevent OOM freezes" \
  category=system \
  version=1.0.0 \
  default_enabled=0 \
  power_sensitive=0 \
  flags="--install-earlyoom" \
  gate_var=INSTALL_EARLYOOM

# Installs earlyoom so memory-constrained Pis terminate runaway processes
# cleanly before the kernel stalls in swap thrashing. Protects sshd,
# sshd-session (Debian 13 OpenSSH 9.8+), systemd, and tailscaled from
# termination so remote recovery stays intact.
run_earlyoom() {
  if [[ ${INSTALL_EARLYOOM:-0} -eq 0 ]]; then
    log_info "earlyoom not requested; skipping"
    pi_skip_reason "not requested"
    return 2
  fi

  ensure_packages earlyoom || return 1

  local earlyoom_conf=/etc/default/earlyoom
  local desired_content current_content=""
  desired_content=$(cat <<'CFG'
# Managed by pi-optimiser (earlyoom)
EARLYOOM_ARGS="-r 60 -m 5 -s 10 --avoid ^(sshd|sshd-session|systemd|tailscaled)$"
CFG
  )

  if [[ -f "$earlyoom_conf" ]]; then
    current_content=$(<"$earlyoom_conf")
  fi

  if [[ "$current_content" != "$desired_content" ]]; then
    if [[ -e "$earlyoom_conf" || -L "$earlyoom_conf" ]]; then
      backup_file "$earlyoom_conf"
    else
      record_created "$earlyoom_conf"
    fi
    _pi_atomic_write "$earlyoom_conf" <<<"$desired_content" || return 1
    chmod 0644 "$earlyoom_conf" 2>/dev/null || true
    log_info "Configured earlyoom arguments in $earlyoom_conf"
  else
    log_info "earlyoom configuration already up to date at $earlyoom_conf"
  fi

  if unit_exists earlyoom.service; then
    systemctl enable earlyoom.service >/dev/null 2>&1 \
      || log_warn "Unable to enable earlyoom.service"
    systemctl restart earlyoom.service >/dev/null 2>&1 \
      || log_warn "Unable to restart earlyoom.service"
    log_info "earlyoom.service enabled and restarted"
  else
    log_warn "earlyoom.service unit not found; manual service activation may be required"
  fi

  write_json_field "$CONFIG_OPTIMISER_STATE" "system.earlyoom" "true"
}
