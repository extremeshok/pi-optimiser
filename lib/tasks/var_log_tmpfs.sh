# >>> pi-task
# id: var_log_tmpfs
# version: 1.3.0
# description: Move /var/log to RAM to reduce disk writes
# category: storage
# default_enabled: 1
# power_sensitive: 0
# <<< pi-task

pi_task_register var_log_tmpfs \
  description="Move /var/log to RAM to reduce disk writes" \
  category=storage \
  version=1.3.0 \
  default_enabled=1

run_var_log_tmpfs() {
  # Stop journald around the archive/remount so no entries race into the
  # directory we're tearing down. Restart at the end regardless of outcome.
  local journald_stopped=0
  if unit_exists systemd-journald.service; then
    if systemctl stop systemd-journald >/dev/null 2>&1; then
      journald_stopped=1
    else
      log_warn "Could not stop systemd-journald before /var/log remount"
    fi
  fi

  if [[ -d /var/log/journal ]]; then
    local journal_entry
    journal_entry=$(find /var/log/journal -mindepth 1 -print -quit 2>/dev/null || true)
    if [[ -n "$journal_entry" ]]; then
      # systemd journals contain sensitive data (auth failures with
      # usernames/IPs, sudo invocations, secrets daemons log in the
      # clear). On-disk they are 0640 root:systemd-journal; the archive
      # MUST NOT downgrade that to world-readable. Write it under
      # /var/backups (a sibling of /var/log so it survives the tmpfs
      # mount) with umask 077 so it is created 0600 from the start (no
      # 0644 race window), and belt-and-suspenders chmod afterwards.
      # The rm must precede the mount: once tmpfs is mounted over
      # /var/log the underlying journal is shadowed and unreclaimable,
      # and it only runs after a successful archive, so no data is lost.
      local backup_tar backup_dir=/var/backups
      mkdir -p "$backup_dir"
      backup_tar="$backup_dir/pi-optimiser-journal.$(date +%Y%m%d%H%M%S).tar.gz"
      if ( umask 077; tar -czf "$backup_tar" -C /var/log journal ) >/dev/null 2>&1; then
        chmod 600 "$backup_tar" 2>/dev/null || true
        log_info "Archived existing journal to $backup_tar (mode 0600)"
        rm -rf /var/log/journal/* 2>/dev/null || true
      else
        log_warn "Failed to archive /var/log/journal prior to tmpfs mount"
      fi
    fi
  fi

  # Snapshot direct /var/log subdirectories BEFORE mounting tmpfs so we
  # preserve existing service log directories, modes, and ownership, merged
  # with baseline directories required by core and optional pi-optimiser tasks.
  local tmpfiles_body
  tmpfiles_body=$(run_python <<'PY'
import grp
import os
import pwd
import re
import stat

DIR_NAME_RE = re.compile(r"[A-Za-z0-9._+-]{1,128}")
OWNER_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


def safe_user(name):
    try:
        pwd.getpwnam(name)
        return name
    except KeyError:
        return "root"


def safe_group(name):
    try:
        grp.getgrnam(name)
        return name
    except KeyError:
        return "root"


entries = {
    "/var/log": ("0755", "root", "root"),
    "/var/log/apt": ("0755", "root", "root"),
    "/var/log/lightdm": ("0755", "root", "root"),
    "/var/log/samba": ("0755", "root", "root"),
    "/var/log/cups": ("0755", "root", safe_group("lp")),
    "/var/log/journal": ("2755", "root", safe_group("systemd-journal")),
    "/var/log/private": ("0700", "root", "root"),
    "/var/log/nginx": ("0750", safe_user("www-data"), safe_group("adm")),
    "/var/log/unattended-upgrades": ("0750", "root", safe_group("adm")),
    "/var/log/fail2ban": ("0755", "root", "root"),
}

if os.path.isdir("/var/log"):
    try:
        with os.scandir("/var/log") as it:
            for entry in it:
                name = entry.name
                if (
                    name in (".", "..")
                    or name.startswith("-")
                    or not DIR_NAME_RE.fullmatch(name)
                ):
                    continue
                try:
                    if not entry.is_dir(follow_symlinks=False):
                        continue
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                # Mask out the setuid bit (0o4000); preserve regular perms + sticky/sgid only.
                mode = f"{(st.st_mode & 0o3777):04o}"
                try:
                    user = pwd.getpwuid(st.st_uid).pw_name
                except KeyError:
                    user = "root"
                if not OWNER_NAME_RE.fullmatch(user):
                    user = "root"
                try:
                    group = grp.getgrgid(st.st_gid).gr_name
                except KeyError:
                    group = "root"
                if not OWNER_NAME_RE.fullmatch(group):
                    group = "root"
                entries[f"/var/log/{name}"] = (mode, user, group)
    except OSError:
        pass

mode, user, group = entries["/var/log"]
print(f"d /var/log {mode} {user} {group} -")
for path in sorted(p for p in entries if p != "/var/log"):
    mode, user, group = entries[path]
    print(f"d {path} {mode} {user} {group} -")
PY
  ) || {
    log_error "Failed to enumerate /var/log directories for tmpfiles.d"
    return 1
  }

  if grep -Eq '^tmpfs[[:space:]]+/var/log[[:space:]]+tmpfs' /etc/fstab; then
    log_info "/var/log already configured in fstab"
  else
    backup_file /etc/fstab
    # fstab_append_line atomically stages to .tmp + rename so an
    # interrupted edit can't leave /etc/fstab truncated, and it
    # validates 6-field layout + dedupes by mountpoint.
    local fstab_rc=0
    fstab_append_line "$VAR_LOG_TMPFS_ENTRY" || fstab_rc=$?
    case $fstab_rc in
      0) log_info "Added tmpfs entry for /var/log" ;;
      1) log_info "/var/log entry already present in fstab" ;;
      *) log_warn "Refusing to append malformed fstab entry for /var/log"; return 1 ;;
    esac
  fi

  if [[ -f "$VAR_LOG_TMPFILES" ]]; then
    backup_file "$VAR_LOG_TMPFILES"
  else
    record_created "$VAR_LOG_TMPFILES"
  fi
  # Atomic stage — /etc/tmpfiles.d/* is parsed at boot, so a half-
  # written config could prevent /var/log from being created.
  printf '%s\n' "$tmpfiles_body" | _pi_atomic_write "$VAR_LOG_TMPFILES"
  chmod 0644 "$VAR_LOG_TMPFILES" 2>/dev/null || true
  log_info "Ensured tmpfiles.d definition for /var/log exists"

  # Mount /var/log FIRST so systemd-tmpfiles populates the newly mounted
  # tmpfs (otherwise mounting empty tmpfs immediately shadows /var/log/apt
  # and breaks apt-get in subsequent tasks during the same run).
  if mountpoint -q /var/log; then
    local varlog_fstype
    varlog_fstype=$(findmnt -n -o FSTYPE /var/log 2>/dev/null || true)
    if [[ "$varlog_fstype" != "tmpfs" ]]; then
      mount -o remount /var/log >/dev/null 2>&1 || true
    fi
  else
    mount /var/log >/dev/null 2>&1 || true
  fi

  if command -v systemd-tmpfiles >/dev/null 2>&1; then
    systemd-tmpfiles --create "$VAR_LOG_TMPFILES" >/dev/null 2>&1 || true
  fi

  # Recreate our own log file on the freshly mounted /var/log tmpfs so
  # remaining tasks in this run continue appending to $LOG_FILE.
  # Refuse symlinks and create with final owner/mode atomically via install.
  if [[ -n "${LOG_FILE:-}" ]]; then
    if [[ -L "$LOG_FILE" ]]; then
      log_warn "Refusing to recreate symlinked log file at $LOG_FILE"
    elif [[ ! -f "$LOG_FILE" ]]; then
      mkdir -p "$(dirname "$LOG_FILE")" 2>/dev/null || true
      if getent group adm >/dev/null 2>&1; then
        install -o root -g adm -m 0640 /dev/null "$LOG_FILE" 2>/dev/null || true
      else
        install -o root -g root -m 0600 /dev/null "$LOG_FILE" 2>/dev/null || true
      fi
    fi
  fi

  if (( journald_stopped == 1 )); then
    if ! systemctl start systemd-journald >/dev/null 2>&1; then
      # journald is critical; a silent "completed" here would leave
      # the system without a working system log. Return 1 so --status
      # reflects the true state and the operator can intervene.
      log_error "Failed to restart systemd-journald after /var/log remount"
      return 1
    fi
  fi
}
