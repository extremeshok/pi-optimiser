# >>> pi-task
# id: screen_blanking
# version: 1.2.0
# description: Stop the console and desktop from blanking the screen
# category: display
# default_enabled: 1
# power_sensitive: 0
# skip_var: KEEP_SCREEN_BLANKING
# reboot_required: true
# <<< pi-task

pi_task_register screen_blanking \
  description="Stop the console and desktop from blanking the screen" \
  category=display \
  version=1.2.0 \
  default_enabled=1 \
  skip_var=KEEP_SCREEN_BLANKING \
  reboot_required=1

# Safely inspect or edit a labwc autostart file without following symlinks.
# When target_user is non-empty and we are running as root for a non-root
# user, privileges are dropped to target_user inside Python before touching
# the user's home tree.
_screen_blanking_labwc_op() {
  local mode=$1 base_dir=$2 rel_dir=$3 filename=$4 target_user=${5:-}
  LABWC_MODE="$mode" LABWC_BASE_DIR="$base_dir" LABWC_REL_DIR="$rel_dir" \
  LABWC_FILENAME="$filename" LABWC_TARGET_USER="$target_user" \
  run_python <<'PY'
import errno
import os
import pwd
import re
import secrets
import stat

mode = os.environ["LABWC_MODE"]
base_dir = os.environ["LABWC_BASE_DIR"]
rel_dir = os.environ["LABWC_REL_DIR"]
filename = os.environ["LABWC_FILENAME"]
target_user = os.environ.get("LABWC_TARGET_USER", "")

if target_user:
    try:
        pw = pwd.getpwnam(target_user)
    except KeyError:
        print("missing")
        raise SystemExit(0)
    if os.geteuid() == 0 and pw.pw_uid != 0:
        os.setgroups([])
        os.setegid(pw.pw_gid)
        os.seteuid(pw.pw_uid)

dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
cur_fd = None
try:
    try:
        st_base = os.lstat(base_dir)
    except FileNotFoundError:
        print("missing")
        raise SystemExit(0)
    if stat.S_ISLNK(st_base.st_mode):
        print("unsafe:symlink_base")
        raise SystemExit(0)
    if not stat.S_ISDIR(st_base.st_mode):
        print("missing")
        raise SystemExit(0)
    try:
        cur_fd = os.open(base_dir, dir_flags)
    except FileNotFoundError:
        print("missing")
        raise SystemExit(0)
    except NotADirectoryError:
        print("unsafe:not_dir")
        raise SystemExit(0)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            print("unsafe:symlink_base")
            raise SystemExit(0)
        raise

    for part in [p for p in rel_dir.split("/") if p]:
        try:
            st_part = os.lstat(part, dir_fd=cur_fd)
        except FileNotFoundError:
            print("missing")
            raise SystemExit(0)
        if stat.S_ISLNK(st_part.st_mode):
            print("unsafe:symlink_dir")
            raise SystemExit(0)
        if not stat.S_ISDIR(st_part.st_mode):
            print("unsafe:not_dir")
            raise SystemExit(0)
        try:
            next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
        except FileNotFoundError:
            print("missing")
            raise SystemExit(0)
        except NotADirectoryError:
            print("unsafe:not_dir")
            raise SystemExit(0)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                print("unsafe:symlink_dir")
                raise SystemExit(0)
            raise
        os.close(cur_fd)
        cur_fd = next_fd

    labwc_fd = cur_fd
    try:
        src_fd = os.open(
            filename,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=labwc_fd,
        )
    except FileNotFoundError:
        print("missing")
        raise SystemExit(0)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            print("unsafe:symlink_file")
            raise SystemExit(0)
        raise

    st = os.fstat(src_fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(src_fd)
        print("unsafe:not_regular")
        raise SystemExit(0)

    with os.fdopen(src_fd, "r", encoding="utf-8", errors="replace") as fh:
        lines = fh.read().splitlines()

    out = []
    changed = False
    pat = re.compile(r"(^|[\s/;&|])swayidle($|[\s;&|])")
    for line in lines:
        stripped = line.lstrip()
        if stripped and not stripped.startswith("#") and pat.search(stripped):
            out.append("# disabled by pi-optimiser: " + line)
            changed = True
        else:
            out.append(line)

    if not changed:
        print("unchanged")
        raise SystemExit(0)

    if mode == "check":
        print("needs_edit")
        raise SystemExit(0)

    payload = ("\n".join(out) + "\n").encode("utf-8")
    file_mode = st.st_mode & 0o777
    tmp_name = None
    tmp_fd = None
    for _ in range(16):
        candidate = f".{filename}.{secrets.token_hex(8)}.tmp"
        try:
            tmp_fd = os.open(
                candidate,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                file_mode,
                dir_fd=labwc_fd,
            )
            tmp_name = candidate
            break
        except FileExistsError:
            continue
    if tmp_fd is None or tmp_name is None:
        raise RuntimeError("unable to allocate temporary file for labwc autostart")

    try:
        with os.fdopen(tmp_fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fchmod(fh.fileno(), file_mode)
            if not target_user and os.geteuid() == 0:
                os.fchown(fh.fileno(), st.st_uid, st.st_gid)
            os.fsync(fh.fileno())
        os.replace(tmp_name, filename, src_dir_fd=labwc_fd, dst_dir_fd=labwc_fd)
        tmp_name = None
        try:
            os.fsync(labwc_fd)
        except OSError:
            pass
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name, dir_fd=labwc_fd)
            except OSError:
                pass
    print("changed")
finally:
    if cur_fd is not None:
        try:
            os.close(cur_fd)
        except OSError:
            pass
PY
}

# Comment out active swayidle blanking lines in a labwc autostart file
# while preserving original file ownership and permissions safely.
_screen_blanking_disable_labwc_file() {
  local base_dir=$1 rel_dir=$2 filename=$3 target_user=${4:-}
  local full_path="${base_dir}/${rel_dir}/${filename}"
  local status="" rc=0
  status=$(_screen_blanking_labwc_op check "$base_dir" "$rel_dir" "$filename" "$target_user") || rc=$?
  if [[ $rc -ne 0 ]]; then
    log_warn "Failed to inspect labwc autostart at $full_path"
    return 0
  fi
  case "$status" in
    missing|unchanged)
      return 0
      ;;
    unsafe:*)
      log_warn "Refusing to edit unsafe labwc autostart at $full_path (${status#unsafe:})"
      return 0
      ;;
    needs_edit)
      ;;
    *)
      return 0
      ;;
  esac

  if [[ ! -L "$full_path" && -f "$full_path" ]]; then
    backup_file "$full_path"
  fi

  local result=""
  rc=0
  result=$(_screen_blanking_labwc_op apply "$base_dir" "$rel_dir" "$filename" "$target_user") || rc=$?
  if [[ $rc -eq 0 && "$result" == "changed" ]]; then
    log_info "Disabled swayidle screen blanking in labwc autostart ($full_path)"
  elif [[ "$result" == unsafe:* ]]; then
    log_warn "Refusing to edit unsafe labwc autostart at $full_path (${result#unsafe:})"
  elif [[ $rc -ne 0 ]]; then
    log_warn "Failed to update labwc autostart at $full_path"
  fi
}

run_screen_blanking() {
  if [[ ${KEEP_SCREEN_BLANKING:-0} -eq 1 ]]; then
    log_info "Screen blanking preserved by user request"
    pi_skip_reason "screen blanking preserved"
    return 2
  fi
  if command -v raspi-config >/dev/null 2>&1; then
    if raspi-config nonint do_blanking 1 >/dev/null 2>&1; then
      log_info "Disabled screen blanking via raspi-config"
    else
      log_warn "raspi-config could not disable screen blanking"
    fi
  fi

  if [[ -f "$CMDLINE_FILE" ]]; then
    backup_file "$CMDLINE_FILE"
    local rc=0
    cmdline_ensure_token "consoleblank=0" "$CMDLINE_FILE" || rc=$?
    case $rc in
      0) log_info "Added consoleblank=0 to $CMDLINE_FILE. Reboot required for console blanking change to take effect." ;;
      1) log_info "consoleblank=0 already present in $CMDLINE_FILE" ;;
      *) log_warn "Failed to update $CMDLINE_FILE with consoleblank=0" ;;
    esac
  fi

  # Wayland / labwc (default desktop compositor on Bookworm/Trixie):
  # comment out swayidle lines in both the desktop user's autostart
  # (preserving ownership) and the system-wide /etc/xdg/labwc/autostart.
  local desktop_user="" desktop_home=""
  if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" ]]; then
    desktop_user=$SUDO_USER
  else
    desktop_user=$(getent passwd 1000 2>/dev/null | cut -d: -f1 || true)
  fi
  if [[ -n "$desktop_user" ]]; then
    desktop_home=$(getent passwd "$desktop_user" 2>/dev/null | cut -d: -f6 || true)
  fi
  if [[ -n "$desktop_home" && ! -L "$desktop_home" && -d "$desktop_home" ]]; then
    _screen_blanking_disable_labwc_file "$desktop_home" ".config/labwc" "autostart" "$desktop_user"
  fi
  _screen_blanking_disable_labwc_file "/etc/xdg" "labwc" "autostart" ""

  if [[ -f /etc/kbd/config && ! -L /etc/kbd/config ]]; then
    backup_file /etc/kbd/config
    if grep -q '^BLANK_TIME=' /etc/kbd/config; then
      sed -i 's/^BLANK_TIME=.*/BLANK_TIME=0/' /etc/kbd/config
    else
      echo 'BLANK_TIME=0' >> /etc/kbd/config
    fi
    if grep -q '^POWERDOWN_TIME=' /etc/kbd/config; then
      sed -i 's/^POWERDOWN_TIME=.*/POWERDOWN_TIME=0/' /etc/kbd/config
    else
      echo 'POWERDOWN_TIME=0' >> /etc/kbd/config
    fi
    log_info "Configured console blanking and powerdown timers to 0"
  fi

  # LightDM X11 fallback — only write drop-in if LightDM is installed.
  local lightdm_dir
  lightdm_dir=$(dirname "$LIGHTDM_NOBLANK_FILE")
  if [[ -d "$lightdm_dir" ]] && { command -v lightdm >/dev/null 2>&1 || is_package_installed lightdm; }; then
    record_created "$LIGHTDM_NOBLANK_FILE"
    _pi_atomic_write "$LIGHTDM_NOBLANK_FILE" <<'CFG'
[Seat:*]
xserver-command=X -s 0 -dpms
CFG
    chmod 0644 "$LIGHTDM_NOBLANK_FILE" 2>/dev/null || true
    log_info "Configured LightDM to disable DPMS and screen blanking"
  fi

  return 0
}

pi_preview_screen_blanking() {
  [[ ${KEEP_SCREEN_BLANKING:-0} -eq 1 ]] && return 0
  local target=${CMDLINE_FILE:-/boot/firmware/cmdline.txt}
  cmdline_ensure_token "consoleblank=0" "$target" >/dev/null 2>&1 || true
}
