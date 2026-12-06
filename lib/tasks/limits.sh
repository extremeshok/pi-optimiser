# >>> pi-task
# id: limits
# version: 1.2.0
# description: Raise per-user file-descriptor and process limits
# category: system
# default_enabled: 1
# power_sensitive: 0
# <<< pi-task

pi_task_register limits \
  description="Raise per-user file-descriptor and process limits" \
  category=system \
  version=1.2.0 \
  default_enabled=1

run_limits() {
  local limits_dir system_dir user_dir
  limits_dir=$(dirname "$LIMITS_CONF_FILE")
  mkdir -p "$limits_dir"
  record_created "$LIMITS_CONF_FILE"
  _pi_atomic_write "$LIMITS_CONF_FILE" <<'CFG'
* soft nofile 65535
* hard nofile 65535
root soft nofile 65535
root hard nofile 65535
* soft nproc 32768
* hard nproc 32768
root soft nproc 32768
root hard nproc 32768
CFG
  chmod 0644 "$LIMITS_CONF_FILE" 2>/dev/null || true
  log_info "Configured $LIMITS_CONF_FILE"

  # Use soft:hard (65535:524288) so systemd 252+ does not lower the
  # default hard NOFILE limit below 524288.
  system_dir=$(dirname "$SYSTEMD_SYSTEM_LIMITS")
  mkdir -p "$system_dir"
  record_created "$SYSTEMD_SYSTEM_LIMITS"
  _pi_atomic_write "$SYSTEMD_SYSTEM_LIMITS" <<'CFG'
[Manager]
DefaultLimitNOFILE=65535:524288
DefaultLimitNPROC=32768
CFG
  chmod 0644 "$SYSTEMD_SYSTEM_LIMITS" 2>/dev/null || true
  log_info "Configured $SYSTEMD_SYSTEM_LIMITS"

  user_dir=$(dirname "$SYSTEMD_USER_LIMITS")
  mkdir -p "$user_dir"
  record_created "$SYSTEMD_USER_LIMITS"
  _pi_atomic_write "$SYSTEMD_USER_LIMITS" <<'CFG'
[Manager]
DefaultLimitNOFILE=65535:524288
DefaultLimitNPROC=32768
CFG
  chmod 0644 "$SYSTEMD_USER_LIMITS" 2>/dev/null || true
  log_info "Configured $SYSTEMD_USER_LIMITS"

  pi_daemon_reload_now
  if unit_exists systemd-logind.service; then
    systemctl restart systemd-logind >/dev/null 2>&1 || log_warn "systemd-logind restart encountered an issue"
  fi
}
