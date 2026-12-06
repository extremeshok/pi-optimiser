# >>> pi-task
# id: sysctl_hardening
# version: 1.0.0
# description: Apply kernel network and memory security hardening sysctl drop-in
# category: security
# default_enabled: 0
# power_sensitive: 0
# flags: --hardened-sysctl
# gate_var: HARDENED_SYSCTL
# <<< pi-task

pi_task_register sysctl_hardening \
  description="Apply kernel network and memory security hardening sysctl drop-in" \
  category=security \
  version=1.0.0 \
  default_enabled=0 \
  power_sensitive=0 \
  flags="--hardened-sysctl" \
  gate_var=HARDENED_SYSCTL

# Writes a dedicated kernel and network hardening drop-in under
# /etc/sysctl.d/. Uses loose reverse-path filtering (rp_filter=2) so
# asymmetric VPN routing (Tailscale, WireGuard) continues to work cleanly.
run_sysctl_hardening() {
  if [[ ${HARDENED_SYSCTL:-0} -eq 0 ]]; then
    log_info "Kernel hardening sysctl drop-in not requested; skipping"
    pi_skip_reason "not requested"
    return 2
  fi

  local hardening_conf=/etc/sysctl.d/99-pi-optimiser-hardening.conf
  if [[ -e "$hardening_conf" || -L "$hardening_conf" ]]; then
    backup_file "$hardening_conf"
  else
    record_created "$hardening_conf"
  fi

  _pi_atomic_write "$hardening_conf" <<'CFG' || return 1
# Managed by pi-optimiser (sysctl_hardening)
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.unprivileged_bpf_disabled = 1
kernel.yama.ptrace_scope = 1
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
fs.protected_regular = 1
fs.protected_fifos = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
# Loose reverse-path filtering preserves Tailscale/WireGuard asymmetric routing.
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
CFG
  chmod 0644 "$hardening_conf" 2>/dev/null || true

  if command -v sysctl >/dev/null 2>&1; then
    # Capture stderr line by line so missing keys in containers or
    # IPv6-disabled kernels surface as warnings rather than aborting.
    local sysctl_err
    sysctl_err=$(sysctl -p "$hardening_conf" 2>&1 >/dev/null) || true
    if [[ -n "$sysctl_err" ]]; then
      local _hardening_line
      while IFS= read -r _hardening_line; do
        [[ -n "$_hardening_line" ]] && log_warn "sysctl_hardening: $_hardening_line"
      done <<<"$sysctl_err"
    fi
  else
    log_warn "sysctl command not found; $hardening_conf will take effect on next boot"
  fi

  log_info "Applied kernel network and memory hardening sysctl drop-in at $hardening_conf"
  write_json_field "$CONFIG_OPTIMISER_STATE" "security.hardened_sysctl" "true"
}
