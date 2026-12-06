# ======================================================================
# lib/features/snapshot.sh — pre-run config snapshot + restore
#
# Functions: pi_take_snapshot, pi_restore_snapshot
#
# --snapshot  tars a curated list of paths into
#             /etc/pi-optimiser/snapshots/<YYYYMMDDHHMMSS>.tgz and exits.
#
# --restore <path>  untars a snapshot into / after a confirmation
#                   (suppressed by --yes / --non-interactive).
# ======================================================================

PI_SNAPSHOT_DIR="/etc/pi-optimiser/snapshots"

# Paths included in a snapshot. Directories are traversed; missing
# entries are silently skipped.
declare -a PI_SNAPSHOT_PATHS=(
  /etc/fstab
  /etc/hosts
  /etc/hostname
  /etc/timezone
  /etc/default/locale
  /etc/localtime
  /etc/dphys-swapfile
  /etc/rpi/swap.conf
  /etc/rpi/swap.conf.d
  /etc/resolv.conf
  /etc/kbd/config
  /etc/lightdm
  /etc/xdg/labwc
  /etc/NetworkManager/conf.d
  /etc/fail2ban/jail.d
  /etc/ssh/sshd_config
  /etc/ssh/sshd_config.d
  /etc/nginx/sites-available
  /etc/nginx/sites-enabled
  /etc/sysctl.d
  /etc/security/limits.d
  /etc/systemd/journald.conf.d
  /etc/systemd/system.conf.d
  /etc/systemd/user.conf.d
  /etc/systemd/resolved.conf.d
  /etc/systemd/system/pi-optimiser-cpu-governor.service
  /etc/systemd/system/pi-optimiser-wifi-powersave-off.service
  /etc/systemd/system/pi-unattended-upgrades.service
  /etc/systemd/system/pi-unattended-upgrades.timer
  /etc/systemd/zram-generator.conf
  /etc/tmpfiles.d/pi-optimiser-varlog.conf
  /etc/apt/apt.conf.d/20pi-optimiser
  /etc/apt/apt.conf.d/51pi-optimiser-unattended.conf
  /etc/apt/sources.list.d/tailscale.list
  /etc/apt/sources.list.d/docker.list
  /etc/pi-optimiser
  /boot/firmware/config.txt
  /boot/firmware/cmdline.txt
)

pi_take_snapshot() {
  if [[ ${DRY_RUN:-0} -eq 1 ]]; then
    log_info "[dry-run] would snapshot ${#PI_SNAPSHOT_PATHS[@]} paths to $PI_SNAPSHOT_DIR"
    return 0
  fi
  if [[ -L "$PI_SNAPSHOT_DIR" ]]; then
    log_error "Refusing symlink snapshot directory: $PI_SNAPSHOT_DIR"
    return 1
  fi
  install -d -m 0700 "$PI_SNAPSHOT_DIR"
  local ts archive
  ts=$(date +%Y%m%d%H%M%S)
  archive="$PI_SNAPSHOT_DIR/$ts.tgz"

  local -a snap_existing=()
  local p
  for p in "${PI_SNAPSHOT_PATHS[@]}"; do
    [[ -e "$p" ]] && snap_existing+=("$p")
  done
  if (( ${#snap_existing[@]} == 0 )); then
    log_warn "No snapshot sources found; aborting"
    return 1
  fi

  log_info "Snapshotting ${#snap_existing[@]} paths to $archive"
  # Store as RELATIVE paths (tar -P strips the leading /, which is the
  # default for GNU tar without -P or --absolute-names). On restore we
  # extract against / so the effective destination is the same, but
  # the archive itself can be safely untarred into a staging directory
  # first for inspection without risking system writes.
  # Exclude our own snapshots/backups/state dirs to avoid self-recursion.
  if ( umask 077; tar -czf "$archive" \
       --exclude="$PI_SNAPSHOT_DIR" \
       --exclude="$MARKER_DIR/backups" \
       --exclude="$MARKER_DIR/state.json" \
       --exclude="$MARKER_DIR/state.schema" \
       --exclude="$MARKER_DIR/state" \
       --exclude="$MARKER_DIR/config-optimisations.json" \
       "${snap_existing[@]}" 2>/dev/null ); then
    chmod 600 "$archive"
    local size_bytes
    size_bytes=$(stat -c%s "$archive" 2>/dev/null || stat -f%z "$archive" 2>/dev/null || echo "0")
    log_info "Snapshot written: $archive ($size_bytes bytes)"
    printf '%s\n' "$archive"
    return 0
  fi
  log_error "Snapshot failed"
  return 1
}

pi_restore_snapshot() {
  local archive=$1
  if [[ ! -f "$archive" ]]; then
    log_error "Snapshot file not found: $archive"
    return 1
  fi
  if [[ ! -s "$archive" ]] || ! tar -tzf "$archive" >/dev/null 2>&1; then
    log_error "Snapshot file is empty or corrupt: $archive"
    return 1
  fi
  if [[ ${DRY_RUN:-0} -eq 1 ]]; then
    log_info "[dry-run] would restore $archive to /"
    local -a _members=()
    mapfile -t _members < <(tar -tzf "$archive" 2>/dev/null || true)
    local _m _shown=0
    for _m in "${_members[@]}"; do
      printf '[dry-run]   %s\n' "$_m"
      _shown=$((_shown + 1))
      (( _shown >= 10 )) && break
    done
    return 0
  fi
  if [[ ${PI_NON_INTERACTIVE:-0} -ne 1 ]]; then
    echo "About to overwrite system config from: $archive"
    echo "This will touch /etc/* and /boot/firmware/* entries from the snapshot."
    echo "Pass --yes to skip this prompt."
    read -r -p "Continue? [y/N] " answer </dev/tty
    case ${answer,,} in
      y|yes) ;;
      *) log_warn "Restore cancelled"; return 0 ;;
    esac
  fi

  # Defensive pre-scan (fail-closed): allow ONLY regular files, dirs, and
  # safe symlinks constrained to PI_SNAPSHOT_PATHS prefixes. Reject any
  # hardlink, device node, FIFO, SUID/SGID mode bit, absolute member path,
  # traversal, or symlink escape.
  local allowed_spec
  allowed_spec=$(printf '%s\n' "${PI_SNAPSHOT_PATHS[@]}")
  local bad="" scan_rc=0
  bad=$(ARCHIVE="$archive" PI_SNAPSHOT_ALLOWED="$allowed_spec" \
    PI_SNAPSHOT_MARKER_DIR="${MARKER_DIR:-/etc/pi-optimiser}" run_python <<'PY'
import os
import posixpath
import tarfile

archive = os.environ["ARCHIVE"]
marker_dir = os.environ.get("PI_SNAPSHOT_MARKER_DIR", "/etc/pi-optimiser").rstrip("/")

# Support isolated test harnesses that override MARKER_DIR under a
# synthetic root (e.g. /tmp/pi-optimiser-restore.XXXX/etc/pi-optimiser).
root_prefix = ""
if marker_dir != "/etc/pi-optimiser" and marker_dir.endswith("/etc/pi-optimiser"):
    synth = marker_dir[:-len("/etc/pi-optimiser")].strip("/")
    if synth and ".." not in synth.split("/"):
        root_prefix = synth

# Known directory roots from PI_SNAPSHOT_PATHS whose descendants are allowed.
dir_roots = {
    "etc/rpi/swap.conf.d",
    "etc/lightdm",
    "etc/xdg/labwc",
    "etc/NetworkManager/conf.d",
    "etc/fail2ban/jail.d",
    "etc/ssh/sshd_config.d",
    "etc/nginx/sites-available",
    "etc/nginx/sites-enabled",
    "etc/sysctl.d",
    "etc/security/limits.d",
    "etc/systemd/journald.conf.d",
    "etc/systemd/system.conf.d",
    "etc/systemd/user.conf.d",
    "etc/systemd/resolved.conf.d",
    "etc/pi-optimiser",
}

allowed_exact = {
    "etc/locale.conf",
    "boot/config.txt",
    "boot/cmdline.txt",
}
for raw in os.environ.get("PI_SNAPSHOT_ALLOWED", "").splitlines():
    p = raw.strip().lstrip("/")
    if not p:
        continue
    allowed_exact.add(p)

# Ancestor directories of any allowed entry may appear as directory
# members in tar archives (never as files or symlinks).
ancestor_dirs = set()
for p in list(allowed_exact) + list(dir_roots):
    cur = posixpath.dirname(p)
    while cur and cur != ".":
        ancestor_dirs.add(cur)
        cur = posixpath.dirname(cur)

# Known safe distro symlink target prefixes for leaf system symlinks.
safe_abs_sym_targets = {
    "etc/localtime": ("/usr/share/zoneinfo/",),
    "etc/resolv.conf": ("/run/systemd/resolve/", "/run/NetworkManager/", "/etc/"),
    "etc/default/locale": ("/etc/locale.conf",),
}


def clean_member_path(name: str) -> str:
    while name.startswith("./"):
        name = name[2:]
    return name.rstrip("/")


def escapes_root(resolved: str) -> bool:
    return resolved == ".." or resolved.startswith("../")


def is_allowed_path(rel: str, is_dir: bool) -> bool:
    if rel in allowed_exact:
        return True
    for d in dir_roots:
        if rel == d or rel.startswith(d + "/"):
            return True
    if is_dir and rel in ancestor_dirs:
        return True
    return False


def is_allowed_symlink_target(rel_name: str, target: str) -> bool:
    if not target or "\x00" in target:
        return False
    # Never allow replacing an allowed directory root with a symlink.
    if rel_name in dir_roots or rel_name in ancestor_dirs:
        return False
    if target.startswith("/"):
        norm_t = posixpath.normpath(target)
        if norm_t == "/dev/null" and rel_name.startswith("etc/systemd/system/"):
            return True
        if rel_name.startswith("etc/nginx/sites-enabled/") and norm_t.startswith("/etc/nginx/sites-available/"):
            return True
        for prefix in safe_abs_sym_targets.get(rel_name, ()):
            if norm_t == prefix or norm_t.startswith(prefix):
                return True
        return False
    parent = posixpath.dirname(rel_name)
    resolved = posixpath.normpath(posixpath.join(parent, target))
    if escapes_root(resolved):
        return False
    if rel_name == "etc/localtime" and resolved.startswith("usr/share/zoneinfo/"):
        return True
    if rel_name == "etc/resolv.conf" and (
        resolved.startswith("run/systemd/resolve/")
        or resolved.startswith("run/NetworkManager/")
    ):
        return True
    return is_allowed_path(resolved, is_dir=False)


seen_symlinks = set()

with tarfile.open(archive, "r:gz") as tf:
    for m in tf.getmembers():
        raw_name = m.name
        if "\x00" in raw_name:
            print(f"path:{raw_name}")
            raise SystemExit(1)
        name = clean_member_path(raw_name)
        if not name or name == ".":
            continue
        if name.startswith("/") or ".." in name.split("/") or escapes_root(posixpath.normpath(name)):
            print(f"path:{raw_name}")
            raise SystemExit(1)
        norm = posixpath.normpath(name)

        # Explicitly reject hardlinks, devices, FIFOs, and any non-(file|dir|symlink) type.
        if m.islnk() or m.isdev() or m.ischr() or m.isblk() or m.isfifo():
            print(f"type:{raw_name}")
            raise SystemExit(1)
        if not (m.isfile() or m.isdir() or m.issym()):
            print(f"type:{raw_name}")
            raise SystemExit(1)

        # Reject SUID/SGID mode bits.
        if (m.mode & 0o6000) != 0:
            print(f"mode:{raw_name}:{oct(m.mode)}")
            raise SystemExit(1)

        # Reject any member that traverses an earlier symlink member.
        check_p = posixpath.dirname(norm)
        while check_p and check_p != ".":
            if check_p in seen_symlinks:
                print(f"symtraverse:{raw_name}")
                raise SystemExit(1)
            check_p = posixpath.dirname(check_p)

        # Strip synthetic test root prefix when MARKER_DIR is relocated.
        if root_prefix:
            if norm == root_prefix:
                if not m.isdir():
                    print(f"scope:{raw_name}")
                    raise SystemExit(1)
                continue
            if not norm.startswith(root_prefix + "/"):
                print(f"scope:{raw_name}")
                raise SystemExit(1)
            rel = norm[len(root_prefix) + 1:]
        else:
            rel = norm

        if not is_allowed_path(rel, is_dir=m.isdir()):
            print(f"scope:{raw_name}")
            raise SystemExit(1)

        if m.issym():
            target = (m.linkname or "").strip()
            if not is_allowed_symlink_target(rel, target):
                print(f"link:{raw_name}->{m.linkname}")
                raise SystemExit(1)
            seen_symlinks.add(norm)
PY
  ) || scan_rc=$?
  if [[ $scan_rc -ne 0 || -n "$bad" ]]; then
    log_error "Snapshot contains unsafe member or failed pre-scan: ${bad:-rc=$scan_rc}"
    return 1
  fi

  # Backup journals from before the restore are now stale — they
  # reference backup paths the restore overwrote, and `--undo` would
  # effectively undo the restore. Rename the journals dir aside so
  # subsequent `--undo` exits with a clean "no journal" message.
  if [[ -d "$MARKER_DIR/backups" ]]; then
    local stale
    stale="$MARKER_DIR/backups.pre-restore-$(date +%Y%m%d%H%M%S)"
    mv -f "$MARKER_DIR/backups" "$stale" 2>/dev/null \
      && log_info "Stepped stale backup journals aside at $stale"
  fi

  log_info "Extracting snapshot onto the live filesystem"
  # --no-same-owner prevents chown forgery; --no-same-permissions prevents
  # mode/SUID forgery; --no-overwrite-dir keeps existing dirs' modes intact.
  local tar_out rc=0
  tar_out=$(tar -xzf "$archive" -C / \
        --no-same-owner \
        --no-same-permissions \
        --no-overwrite-dir 2>&1) || rc=$?
  if [[ $rc -ne 0 ]]; then
    log_error "Snapshot extraction failed: $tar_out"
    return 1
  fi
  log_info "Snapshot restore complete. Some changes require a reboot."
}
