# >>> pi-task
# id: fstab
# version: 1.3.0
# description: Reduce SD-card wear by tuning root filesystem mount options
# category: storage
# default_enabled: 1
# power_sensitive: 0
# <<< pi-task

pi_task_register fstab \
  description="Reduce SD-card wear by tuning root filesystem mount options" \
  category=storage \
  version=1.3.0 \
  default_enabled=1

run_fstab() {
  if [[ ! -f /etc/fstab ]]; then
    log_warn "/etc/fstab missing; skipping root mount tuning"
    pi_skip_reason "fstab missing"
    return 2
  fi

  local root_line root_fstype="" root_opts=""
  root_line=$(awk '!/^[[:space:]]*#/ && NF >= 4 && $2 == "/" {print $3, $4; exit}' /etc/fstab 2>/dev/null || true)
  if [[ -z "$root_line" ]]; then
    log_info "No root (/) entry found in /etc/fstab; skipping"
    return 0
  fi
  read -r root_fstype root_opts <<< "$root_line"
  local fstype_lower=${root_fstype,,}
  local needs_edit=0
  if [[ ",${root_opts}," != *",noatime,"* ]]; then
    needs_edit=1
  fi
  if [[ "$fstype_lower" == "ext3" || "$fstype_lower" == "ext4" ]]; then
    if [[ ",${root_opts}," != *",commit="* || ",${root_opts}," != *",errors="* ]]; then
      needs_edit=1
    fi
  fi

  if (( needs_edit == 0 )); then
    log_info "Root filesystem (${root_fstype}) mount options already optimal"
    return 0
  fi

  backup_file /etc/fstab
  local result=""
  result=$(run_python <<'PY'
import os
from pathlib import Path

path = Path('/etc/fstab')
# Normalise any CR so a CRLF-ish fstab doesn't gain mixed endings.
raw = path.read_text().replace('\r\n', '\n').replace('\r', '\n')
lines = raw.splitlines()
updated_lines = []
changed = False
for line in lines:
    stripped = line.strip()
    if not stripped or stripped.startswith('#'):
        updated_lines.append(line)
        continue
    parts = line.split()
    if len(parts) >= 4 and parts[1] == '/':
        fstype = parts[2].lower()
        opts = parts[3].split(',')
        ordered = []
        seen = set()
        for opt in opts:
            if opt and opt not in seen:
                ordered.append(opt)
                seen.add(opt)
        if 'noatime' not in seen:
            ordered.append('noatime')
            seen.add('noatime')
            changed = True
        # commit= and errors=remount-ro are ext3/ext4-specific; adding
        # them to btrfs/xfs/f2fs/etc. can prevent the root fs from mounting.
        if fstype in ('ext3', 'ext4'):
            if not any(o.startswith('commit=') for o in seen):
                ordered.append('commit=60')
                seen.add('commit=60')
                changed = True
            if not any(o.startswith('errors=') for o in seen):
                ordered.append('errors=remount-ro')
                seen.add('errors=remount-ro')
                changed = True
        parts[3] = ','.join(ordered)
        line = "\t".join(parts[:4])
        if len(parts) > 4:
            line = line + "\t" + "\t".join(parts[4:])
    updated_lines.append(line)

if changed:
    # Atomic write: a half-written /etc/fstab can make the system
    # unbootable. Stage to .tmp, fsync, then os.replace().
    payload = "\n".join(updated_lines) + "\n"
    tmp = path.with_suffix(path.suffix + '.pi-optimiser.tmp')
    with open(tmp, 'w') as fh:
        fh.write(payload)
        fh.flush()
        os.fsync(fh.fileno())
    try:
        st = path.stat()
        os.chown(tmp, st.st_uid, st.st_gid)
        os.chmod(tmp, st.st_mode & 0o7777)
    except FileNotFoundError:
        os.chmod(tmp, 0o644)
    os.replace(tmp, path)
    try:
        dfd = os.open(str(path.parent), os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass
print('changed' if changed else 'unchanged')
PY
  ) || return 1

  if [[ "$result" == "changed" ]]; then
    if [[ "$fstype_lower" == "ext3" || "$fstype_lower" == "ext4" ]]; then
      log_info "Applied noatime, commit=60, and errors=remount-ro to ${root_fstype} root filesystem"
    else
      log_info "Applied noatime to ${root_fstype} root filesystem (skipped ext3/ext4-only options)"
    fi
    remount_path /
  else
    log_info "Root filesystem (${root_fstype}) mount options already optimal"
  fi
}
