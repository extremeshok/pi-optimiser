# ======================================================================
# lib/util/python.sh — embedded Python helper
#
# Fixes the cross-cutting bug where Python heredocs in other helpers
# silently swallow exceptions. `run_python` runs a script on stdin,
# captures stdout, propagates non-zero exit, and logs stderr.
#
# Usage:
#   result=$(VAR1=x VAR2=y run_python <<'PY'
#   ...python source reading os.environ...
#   PY
#   )
#   # $? is 0 on success, non-zero on Python exception.
#
# Functions: run_python
# ======================================================================

# Run embedded Python from stdin. Propagates non-zero exit codes and
# forwards stderr to the log. Stdout is returned to the caller.
run_python() {
  local rc=0
  local stderr_file _rm_cmd
  stderr_file=$(mktemp)
  # Clean up on any return path — a shell-level signal arriving between
  # the python3 call and the explicit rm -f would otherwise leak
  # /tmp/tmp.XXXXX. RETURN fires on every exit, including error.
  printf -v _rm_cmd 'rm -f -- %q' "$stderr_file"
  # shellcheck disable=SC2064
  trap "$_rm_cmd" RETURN
  python3 - 2>"$stderr_file" || rc=$?
  if [[ $rc -ne 0 && -s "$stderr_file" ]]; then
    while IFS= read -r line; do
      log_warn "python: $line"
    done <"$stderr_file"
  fi
  rm -f -- "$stderr_file"
  return $rc
}

# Atomic file writer: read stdin into a staging file, then have Python
# os.replace() it into place after fsync + parent-dir fsync. Use this
# anywhere a plain `cat > /etc/foo` would otherwise risk leaving a
# half-written system file on power loss — which is alarmingly easy
# to hit on a Pi.
#
# Usage:
#   _pi_atomic_write /etc/foo/bar.conf <<'CFG'
#   key = value
#   CFG
# Preserves existing mode if present, otherwise writes 0644. stdin is
# captured to a tempfile so the inner python3 heredoc doesn't have to
# contend for it (run_python already uses python3's stdin for the
# script body, so we can't also stream payload there).
_pi_atomic_write() {
  local target=$1
  if [[ -z "$target" ]]; then
    return 2
  fi
  local payload_file _rm_cmd
  payload_file=$(mktemp) || return 2
  printf -v _rm_cmd 'rm -f -- %q' "$payload_file"
  # shellcheck disable=SC2064
  trap "$_rm_cmd" RETURN
  cat >"$payload_file" || return 2
  PI_ATOMIC_TARGET="$target" PI_ATOMIC_PAYLOAD="$payload_file" run_python <<'PY'
import os
import sys
import tempfile
from pathlib import Path

target = Path(os.environ['PI_ATOMIC_TARGET'])
payload_file = os.environ['PI_ATOMIC_PAYLOAD']
if os.path.islink(target):
    print(f"refusing to write through symlink: {target}", file=sys.stderr)
    sys.exit(1)
target.parent.mkdir(parents=True, exist_ok=True)
with open(payload_file, 'rb') as fh:
    payload = fh.read()

orig_st = None
try:
    st = os.lstat(target)
    if os.path.islink(target):
        print(f"refusing to write through symlink: {target}", file=sys.stderr)
        sys.exit(1)
    orig_st = st
except FileNotFoundError:
    orig_st = None

fd, tmp_path = tempfile.mkstemp(dir=str(target.parent), prefix='.pi-optimiser.')
fd_closed = False
try:
    with os.fdopen(fd, 'wb') as fh:
        fd_closed = True
        fh.write(payload)
        fh.flush()
        if orig_st is not None:
            try:
                os.fchown(fh.fileno(), orig_st.st_uid, orig_st.st_gid)
            except (OSError, PermissionError):
                pass
            os.fchmod(fh.fileno(), orig_st.st_mode & 0o7777)
        else:
            os.fchmod(fh.fileno(), 0o644)
        os.fsync(fh.fileno())
    if os.path.islink(target):
        raise OSError(f"refusing to replace symlink: {target}")
    os.replace(tmp_path, target)
except BaseException:
    if not fd_closed:
        try:
            os.close(fd)
        except OSError:
            pass
    try:
        os.unlink(tmp_path)
    except OSError:
        pass
    raise
try:
    dfd = os.open(str(target.parent), os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
except OSError:
    pass
PY
}
