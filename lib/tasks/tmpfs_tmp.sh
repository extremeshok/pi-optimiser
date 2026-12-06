# >>> pi-task
# id: tmpfs_tmp
# version: 1.3.0
# description: Mount /tmp in RAM (tmpfs) to reduce disk writes
# category: storage
# default_enabled: 1
# power_sensitive: 0
# <<< pi-task

pi_task_register tmpfs_tmp \
  description="Mount /tmp in RAM (tmpfs) to reduce disk writes" \
  category=storage \
  version=1.3.0 \
  default_enabled=1

run_tmpfs_tmp() {
  local tmp_fstype=""
  tmp_fstype=$(findmnt -n -o FSTYPE /tmp 2>/dev/null || true)

  # POSIX ERE: use [[:space:]] not \s — portable across grep builds
  # even though GNU grep tolerates \s.
  if grep -E "^[[:space:]]*tmpfs[[:space:]]+/tmp[[:space:]]+tmpfs" /etc/fstab >/dev/null; then
    log_info "/tmp already defined as tmpfs in /etc/fstab"
    if mountpoint -q /tmp && [[ "$tmp_fstype" == "tmpfs" ]]; then
      return 0
    fi
    if mountpoint -q /tmp; then
      mount -o remount /tmp >/dev/null 2>&1 || true
    else
      mount /tmp >/dev/null 2>&1 || true
    fi
    return 0
  fi

  # Debian 13 (Trixie) enables systemd tmp.mount by default, sizing /tmp
  # dynamically to 50% of RAM. Leave it intact instead of appending a
  # fixed 200m fstab override that would shrink /tmp on 4-16GB Pis.
  local tmp_mount_enabled=""
  if unit_exists tmp.mount; then
    tmp_mount_enabled=$(systemctl is-enabled tmp.mount 2>/dev/null || true)
  fi
  if [[ "$tmp_fstype" == "tmpfs" || "$tmp_mount_enabled" == "enabled" ]]; then
    log_info "/tmp is already managed as tmpfs (fstype=${tmp_fstype:-tmp.mount}); keeping RAM-scaled tmp.mount intact"
    return 0
  fi

  backup_file /etc/fstab
  # Route through fstab_append_line so we get idempotency by
  # mountpoint, 6-field validation, and an atomic staged write
  # instead of a plain `echo >>` that could leave fstab truncated
  # on power loss. Returns 1 when /tmp already has an entry — not
  # an error, just a no-op.
  local rc=0
  fstab_append_line "$TMPFS_ENTRY" || rc=$?
  case $rc in
    0) log_info "Appended tmpfs entry for /tmp" ;;
    1) : ;; # already present
    *) log_warn "Refusing to append malformed fstab entry for /tmp"; return 1 ;;
  esac
  if mountpoint -q /tmp; then
    mount -o remount /tmp >/dev/null 2>&1 || true
  else
    mount /tmp >/dev/null 2>&1 || true
  fi
}
