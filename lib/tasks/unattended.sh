# >>> pi-task
# id: unattended
# version: 1.2.0
# description: Auto-install security updates every 6 hours
# category: system
# default_enabled: 1
# power_sensitive: 0
# <<< pi-task

pi_task_register unattended \
  description="Auto-install security updates every 6 hours" \
  category=system \
  version=1.2.0 \
  default_enabled=1

run_unattended() {
  load_os_release
  ensure_packages unattended-upgrades
  local os_origin=${OS_ID^}
  local codename=$OS_CODENAME
  local uu_bin
  uu_bin=$(command -v unattended-upgrade || true)
  if [[ -z "$uu_bin" ]]; then
    if [[ -x /usr/bin/unattended-upgrade ]]; then
      uu_bin=/usr/bin/unattended-upgrade
    elif [[ -x /usr/sbin/unattended-upgrade ]]; then
      uu_bin=/usr/sbin/unattended-upgrade
    else
      log_warn "unattended-upgrade binary not found; skipping timer setup"
      pi_skip_reason "unattended-upgrade binary missing"
      return 2
    fi
  fi

  # 32-bit Raspbian publishes security fixes directly in the main
  # codename suite rather than a separate <codename>-security suite.
  local raspbian_origin_line=""
  local apt_policy=""
  if command -v apt-cache >/dev/null 2>&1; then
    apt_policy=$(apt-cache policy 2>/dev/null || true)
  fi
  if [[ "${OS_ID,,}" == "raspbian" || "$apt_policy" == *"o=Raspbian"* ]]; then
    raspbian_origin_line=$'\n'"        \"origin=Raspbian,codename=${codename}\";"
  fi

  # record_created is edit-safe: if the file already exists it falls
  # back to backup_file, so --undo restores the prior content instead
  # of deleting it.
  record_created "$UNATTENDED_CONF_FILE"
  _pi_atomic_write "$UNATTENDED_CONF_FILE" <<CFG
Unattended-Upgrade::Origins-Pattern {
        "origin=${os_origin},codename=${codename}-security";
        "origin=Debian,codename=${codename}-security";${raspbian_origin_line}
        "origin=Raspberry Pi Foundation,codename=${codename}";
};
Unattended-Upgrade::Package-Blacklist {};
Unattended-Upgrade::InstallOnShutdown "false";
Unattended-Upgrade::Automatic-Reboot "false";
Unattended-Upgrade::MinimalSteps "true";
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
Unattended-Upgrade::Remove-New-Unused-Dependencies "true";
CFG
  chmod 0644 "$UNATTENDED_CONF_FILE" 2>/dev/null || true

  # Hardening rationale:
  #   - unattended-upgrade needs /var/lib/dpkg, /var/cache/apt,
  #     /var/log/unattended-upgrades and must invoke dpkg/apt hooks, so
  #     ProtectSystem=strict would break installs. Leave unset and rely
  #     on the milder directives below which don't block package ops.
  #   - ProtectHome=true — package upgrades never touch user homes.
  #   - NoNewPrivileges: intentionally NOT set — dpkg triggers may call
  #     helpers that legitimately need setuid (e.g. /usr/bin/sudo postinst
  #     chmod 4755). Forcing it would break some postinst scripts.
  #   - ExecStartPre=-/usr/bin/apt-get update -qq refreshes APT lists
  #     even when apt-daily.timer is masked; the leading '-' keeps offline
  #     runs from marking the unit failed.
  write_systemd_unit "$UNATTENDED_SERVICE" <<CFG
[Unit]
Description=Run unattended-upgrades (pi-optimiser)
Documentation=man:unattended-upgrade(8)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStartPre=-/usr/bin/apt-get update -qq
ExecStart=${uu_bin} --quiet
SuccessExitStatus=0 2
PrivateTmp=true
ProtectHome=true
ProtectKernelTunables=true
ProtectControlGroups=true
CFG
  # RandomizedDelaySec=30min prevents a thundering-herd against the
  # Debian/Raspbian mirrors when many Pis boot simultaneously (e.g. a
  # fleet coming back online after a site-wide power event).
  write_systemd_unit "$UNATTENDED_TIMER" <<'CFG'
[Unit]
Description=Run unattended-upgrades every 6 hours (pi-optimiser)
Documentation=man:unattended-upgrade(8)

[Timer]
OnBootSec=20min
OnUnitActiveSec=6h
RandomizedDelaySec=30min
AccuracySec=5min
Persistent=true

[Install]
WantedBy=timers.target
CFG
  pi_daemon_reload_now
  if unit_exists pi-unattended-upgrades.timer; then
    systemctl enable --now pi-unattended-upgrades.timer >/dev/null 2>&1 || log_warn "Could not enable pi-unattended-upgrades.timer"
  else
    log_warn "pi-unattended-upgrades.timer not found after daemon-reload"
  fi
}
