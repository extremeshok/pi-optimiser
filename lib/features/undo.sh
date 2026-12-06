# ======================================================================
# lib/features/undo.sh — per-task undo using the backup journal
#
# Functions: pi_undo_task
#
# Reads $MARKER_DIR/backups/<task>.json (populated by backup_file) and
# restores each original file from its most recent .pi-optimiser.*
# backup. The task's completion marker is cleared so the task re-runs
# cleanly on the next invocation.
# ======================================================================

pi_undo_task() {
  local task=$1
  if [[ -z "$task" ]]; then
    log_error "--undo requires a task id"
    return 1
  fi
  # task flows into a filesystem path below; refuse anything that
  # could escape /etc/pi-optimiser/backups/.
  if ! validate_task_id "$task"; then
    log_error "--undo: invalid task id '$task' (expected snake_case)"
    return 1
  fi
  local journal="$MARKER_DIR/backups/${task}.json"
  if [[ -L "$journal" ]]; then
    log_error "--undo: refusing symlink journal at $journal"
    return 1
  fi
  if [[ ! -f "$journal" ]]; then
    # A task can complete without making file changes (the desired
    # state already matched, or it only wrote new files). In that case
    # there is nothing to restore — this is a clean no-op, not a
    # failure. We leave the completion marker intact so re-runs stay
    # idempotent.
    if is_task_done "$task"; then
      log_info "Task '$task' completed cleanly but made no file changes to undo"
      return 0
    fi
    log_warn "No backup journal for task '$task' at $journal"
    return 1
  fi

  if [[ ${DRY_RUN:-0} -eq 1 ]]; then
    log_info "[dry-run] would roll back backups recorded in $journal"
    JOURNAL="$journal" run_python <<'PY' 2>/dev/null || true
import json, os
with open(os.environ["JOURNAL"]) as fh:
    data = json.load(fh)
runs = data.get("runs", [])
if not runs:
    print("  (no runs recorded)")
else:
    last = runs[-1]
    for entry in last.get("files", []):
        original = entry.get("original")
        if entry.get("created"):
            print(f"  rm {original}")
        else:
            print(f"  {original} <- {entry.get('backup')}")
PY
    return 0
  fi

  if [[ ${PI_NON_INTERACTIVE:-0} -ne 1 ]]; then
    echo "About to restore files from the most recent run of '$task'."
    echo "Journal: $journal"
    echo "Pass --yes to skip this prompt."
    read -r -p "Continue? [y/N] " answer </dev/tty
    case ${answer,,} in
      y|yes) ;;
      *) log_warn "Undo cancelled"; return 0 ;;
    esac
  fi

  # Phase 1: stop and disable any created systemd unit files BEFORE
  # deleting them so systemd can still read each unit's [Install]
  # section and tear down its enable symlinks cleanly.
  local _pre_units _pre_path _pre_unit
  _pre_units=$(JOURNAL="$journal" run_python <<'PY' || true
import json, os
try:
    with open(os.environ["JOURNAL"]) as fh:
        data = json.load(fh)
except Exception:
    raise SystemExit(0)
runs = data.get("runs", [])
if not runs:
    raise SystemExit(0)
for entry in runs[-1].get("files", []):
    if not entry.get("created"):
        continue
    p = entry.get("original")
    if (isinstance(p, str) and p.startswith("/etc/systemd/system/")
            and ".." not in p.split("/") and os.path.normpath(p) == p
            and os.path.lexists(p)):
        print(p)
PY
  )
  while IFS= read -r _pre_path; do
    [[ -z "$_pre_path" ]] && continue
    case "$_pre_path" in
      /etc/systemd/system/*.service|/etc/systemd/system/*.timer|/etc/systemd/system/*.socket|/etc/systemd/system/*.path|/etc/systemd/system/*.mount)
        _pre_unit=$(basename "$_pre_path")
        if declare -F unit_exists >/dev/null 2>&1 && unit_exists "$_pre_unit"; then
          systemctl disable --now "$_pre_unit" >/dev/null 2>&1 || true
        fi
        ;;
    esac
  done <<< "$_pre_units"

  # Phase 2: remove created files and restore backed-up edits. Capture
  # the Python output so the shell can trigger daemon-reload and parse
  # SUMMARY counts.
  #
  # Defence-in-depth: the journal is root:root 0600, but we still
  # refuse to act on an `original` path that isn't absolute or that
  # contains a `..` component. A corrupted/malicious journal with
  # `original=/../etc/passwd` would otherwise have os.remove follow
  # the traversal. Same guard for `backup`.
  local _undo_out
  _undo_out=$(JOURNAL="$journal" run_python <<'PY'
import errno, json, os, secrets, stat, sys

journal_path = os.environ["JOURNAL"]
with open(journal_path) as fh:
    data = json.load(fh)
runs = data.get("runs", [])
if not runs:
    print("NOJOURNAL")
    sys.exit(0)
last = runs[-1]  # most recent run is appended last
restored = 0
removed = 0
missing = 0
rejected = 0
failed = 0

DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
FILE_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


class _RejectError(Exception):
    pass


def _safe_path(p):
    """Reject traversal / relative paths in journal entries. Returns
    the path unchanged when safe, or None when unsafe."""
    if not isinstance(p, str) or not p:
        return None
    if not p.startswith("/") or p == "/":
        return None
    if "\x00" in p:
        return None
    if ".." in p.split("/"):
        return None
    if os.path.normpath(p) != p:
        return None
    return p


def _replace_at(src_name, dst_name, dfd):
    if os.replace in os.supports_dir_fd:
        os.replace(src_name, dst_name, src_dir_fd=dfd, dst_dir_fd=dfd)
    else:
        os.rename(src_name, dst_name, src_dir_fd=dfd, dst_dir_fd=dfd)


def _open_parent_dir_nofollow(abs_path):
    """Walk parent components from '/' with O_RDONLY | O_DIRECTORY | O_NOFOLLOW.
    Refuses any symlink component. Returns (dir_fd, basename, non_root_owner)."""
    parent = os.path.dirname(abs_path)
    base = os.path.basename(abs_path)
    if not base or base in (".", ".."):
        raise _RejectError("invalid target basename")
    cur_fd = os.open("/", DIR_OPEN_FLAGS)
    non_root_owner = None
    try:
        for comp in [p for p in parent.split("/") if p]:
            try:
                next_fd = os.open(comp, DIR_OPEN_FLAGS, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise _RejectError(f"symlink or non-directory component '{comp}'") from exc
                raise
            os.close(cur_fd)
            cur_fd = next_fd
            st = os.fstat(cur_fd)
            if st.st_uid != 0:
                non_root_owner = (st.st_uid, st.st_gid)
        return cur_fd, base, non_root_owner
    except BaseException:
        os.close(cur_fd)
        raise


def _run_as_dir_owner(drop_owner, fn):
    """Execute fn() directly when root-owned or non-root, or inside a
    privilege-dropped child process when running as root on a non-root dir."""
    if os.geteuid() != 0 or drop_owner is None:
        return fn()
    drop_uid, drop_gid = drop_owner
    r_fd, w_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r_fd)
        try:
            os.setgroups([])
            os.setgid(drop_gid)
            os.setuid(drop_uid)
            res = fn()
            if res is not None:
                os.write(w_fd, ("OK:" + str(res)).encode("utf-8"))
            os.close(w_fd)
            os._exit(0)
        except _RejectError as exc:
            try:
                os.write(w_fd, ("REJECT:" + str(exc)).encode("utf-8"))
            except OSError:
                pass
            os.close(w_fd)
            os._exit(2)
        except BaseException as exc:
            try:
                os.write(w_fd, ("FAIL:" + str(exc)).encode("utf-8"))
            except OSError:
                pass
            os.close(w_fd)
            os._exit(1)
    os.close(w_fd)
    chunks = []
    try:
        while True:
            buf = os.read(r_fd, 4096)
            if not buf:
                break
            chunks.append(buf)
    finally:
        os.close(r_fd)
    _, status = os.waitpid(pid, 0)
    msg = b"".join(chunks).decode("utf-8", errors="replace")
    if os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0:
        return msg[3:] if msg.startswith("OK:") else None
    if os.WIFEXITED(status) and os.WEXITSTATUS(status) == 2:
        raise _RejectError(msg[7:] if msg.startswith("REJECT:") else (msg or "rejected"))
    err_detail = msg[5:] if msg.startswith("FAIL:") else (msg or f"helper exited status {status}")
    raise OSError(err_detail)


def _read_backup_nofollow(abs_backup):
    """Read regular backup bytes and stat via O_DIRECTORY|O_NOFOLLOW + O_NOFOLLOW."""
    dfd, base, _ = _open_parent_dir_nofollow(abs_backup)
    try:
        try:
            fd = os.open(base, os.O_RDONLY | FILE_NOFOLLOW, dir_fd=dfd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise _RejectError("backup path is a symlink") from exc
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise _RejectError("backup path is not a regular file")
            parts = []
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                parts.append(chunk)
            return b"".join(parts), st
        finally:
            os.close(fd)
    finally:
        os.close(dfd)


def _read_symlink_backup(abs_backup):
    dfd, base, _ = _open_parent_dir_nofollow(abs_backup)
    try:
        return os.readlink(base, dir_fd=dfd)
    finally:
        os.close(dfd)


for entry in last.get("files", []):
    original = entry.get("original")
    if not original:
        continue
    safe_original = _safe_path(original)
    if safe_original is None:
        print(f"REJECT\t{original}\tunsafe path")
        rejected += 1
        continue

    if entry.get("created"):
        try:
            try:
                dfd, base, non_root_owner = _open_parent_dir_nofollow(safe_original)
            except FileNotFoundError:
                print(f"GONE\t{safe_original}")
                continue
            try:
                def _do_unlink():
                    try:
                        st = os.lstat(base, dir_fd=dfd)
                    except FileNotFoundError:
                        return "GONE"
                    if non_root_owner is not None and stat.S_ISLNK(st.st_mode):
                        raise _RejectError("created target in non-root dir is a symlink")
                    os.unlink(base, dir_fd=dfd)
                    return "REMOVED"

                outcome = _run_as_dir_owner(non_root_owner, _do_unlink)
            finally:
                os.close(dfd)
            if outcome == "GONE":
                print(f"GONE\t{safe_original}")
            else:
                print(f"REMOVED\t{safe_original}")
                removed += 1
        except _RejectError as exc:
            print(f"REJECT\t{safe_original}\t{exc}")
            rejected += 1
        except Exception as e:
            print(f"FAIL\t{safe_original}\t{e}")
            failed += 1
        continue

    backup = entry.get("backup")
    if not backup:
        continue
    safe_backup = _safe_path(backup)
    if safe_backup is None:
        print(f"REJECT\t{backup}\tunsafe backup path")
        rejected += 1
        continue
    if not os.path.lexists(safe_backup):
        print(f"MISSING\t{safe_backup}")
        missing += 1
        continue

    try:
        if entry.get("is_symlink"):
            target = entry.get("link_target") or _read_symlink_backup(safe_backup)
            dfd, base, non_root_owner = _open_parent_dir_nofollow(safe_original)
            try:
                def _do_restore_symlink():
                    tmp_link = f".pi-optimiser-undo.{secrets.token_hex(8)}"
                    os.symlink(target, tmp_link, dir_fd=dfd)
                    try:
                        _replace_at(tmp_link, base, dfd)
                    except BaseException:
                        try:
                            os.unlink(tmp_link, dir_fd=dfd)
                        except OSError:
                            pass
                        raise

                _run_as_dir_owner(non_root_owner, _do_restore_symlink)
            finally:
                os.close(dfd)
        else:
            payload, bak_st = _read_backup_nofollow(safe_backup)
            mode = entry.get("mode")
            if mode is None:
                mode = bak_st.st_mode & 0o7777
            uid = entry.get("uid")
            gid = entry.get("gid")
            dfd, base, non_root_owner = _open_parent_dir_nofollow(safe_original)
            try:
                def _do_restore_file():
                    try:
                        cur_st = os.lstat(base, dir_fd=dfd)
                        if stat.S_ISLNK(cur_st.st_mode):
                            raise _RejectError("target is a symlink")
                    except FileNotFoundError:
                        pass
                    tmp_name = f".pi-optimiser-undo.{secrets.token_hex(8)}"
                    open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | FILE_NOFOLLOW
                    fd = os.open(tmp_name, open_flags, 0o600, dir_fd=dfd)
                    fd_closed = False
                    try:
                        view = memoryview(payload)
                        while view:
                            written = os.write(fd, view)
                            view = view[written:]
                        if non_root_owner is None and uid is not None and gid is not None:
                            try:
                                os.fchown(fd, int(uid), int(gid))
                            except (OSError, PermissionError):
                                pass
                        if mode is not None:
                            try:
                                os.fchmod(fd, int(mode) & 0o7777)
                            except OSError:
                                pass
                        os.fsync(fd)
                        os.close(fd)
                        fd_closed = True
                        try:
                            cur_st = os.lstat(base, dir_fd=dfd)
                            if stat.S_ISLNK(cur_st.st_mode):
                                raise _RejectError("target became a symlink")
                        except FileNotFoundError:
                            pass
                        _replace_at(tmp_name, base, dfd)
                    except BaseException:
                        if not fd_closed:
                            try:
                                os.close(fd)
                            except OSError:
                                pass
                        try:
                            os.unlink(tmp_name, dir_fd=dfd)
                        except OSError:
                            pass
                        raise
                    try:
                        os.fsync(dfd)
                    except OSError:
                        pass

                _run_as_dir_owner(non_root_owner, _do_restore_file)
            finally:
                os.close(dfd)
        print(f"RESTORED\t{safe_original}\t<-\t{safe_backup}")
        restored += 1
    except _RejectError as exc:
        print(f"REJECT\t{safe_original}\t{exc}")
        rejected += 1
    except Exception as e:
        print(f"FAIL\t{safe_original}\t{e}")
        failed += 1
print(f"SUMMARY\tlast_run={last.get('run_id')}\trestored={restored}\tremoved={removed}\tmissing={missing}\trejected={rejected}\tfailed={failed}")
PY
  ) || { log_error "undo: journal parse failed"; return 1; }
  printf '%s\n' "$_undo_out"

  # Phase 3: systemd housekeeping after files are removed/restored.
  # Created unit files were already stopped and disabled in Phase 1
  # before deletion; now reload the daemon if any file under
  # /etc/systemd/ was removed or restored.
  #
  # Also parse the SUMMARY line so missing/rejected/failed entries
  # surface as a non-zero exit. A silent "no backup, no restore" used
  # to sail through with exit 0 — operators would think the rollback
  # succeeded when nothing had actually been touched.
  local _reload_needed=0 _line _path
  local _summary_line="" _rc=0
  while IFS= read -r _line; do
    [[ -z "$_line" ]] && continue
    case "$_line" in
      REMOVED$'\t'*)
        _path=${_line#REMOVED$'\t'}
        case "$_path" in
          /etc/systemd/*)
            _reload_needed=1
            ;;
        esac
        ;;
      RESTORED$'\t'*)
        _path=${_line#RESTORED$'\t'}
        _path=${_path%%$'\t'*}
        case "$_path" in
          /etc/systemd/*)
            _reload_needed=1
            ;;
        esac
        ;;
      SUMMARY$'\t'*)
        _summary_line=$_line
        ;;
    esac
  done <<< "$_undo_out"
  if (( _reload_needed == 1 )); then
    if declare -F pi_daemon_reload_now >/dev/null 2>&1; then
      pi_daemon_reload_now
    elif command -v systemctl >/dev/null 2>&1; then
      systemctl daemon-reload >/dev/null 2>&1 || true
    fi
  fi

  # Parse the SUMMARY line for missing/failed/rejected counts. These
  # are hard failures: a MISSING backup means the operator cleaned up
  # the restore target and there's nothing we can do; a REJECT means
  # the journal carried an unsafe path we refused to touch; a FAIL
  # means an exception was raised mid-restore. In all three cases the
  # state is not what the operator asked for, so we must exit non-zero.
  if [[ -n "$_summary_line" ]]; then
    local _kv _k _v _missing=0 _rejected=0 _failed=0
    for _kv in ${_summary_line#SUMMARY$'\t'}; do
      _k=${_kv%%=*}
      _v=${_kv#*=}
      case "$_k" in
        missing)  _missing=$_v ;;
        rejected) _rejected=$_v ;;
        failed)   _failed=$_v ;;
      esac
    done
    if (( _missing > 0 )); then
      log_error "undo: $_missing backup file(s) are gone — cannot restore; see MISSING lines above"
      _rc=1
    fi
    if (( _rejected > 0 )); then
      log_error "undo: $_rejected journal entry/entries refused as unsafe paths (see REJECT lines)"
      _rc=1
    fi
    if (( _failed > 0 )); then
      log_error "undo: $_failed file(s) failed to restore/remove; see FAIL lines above"
      _rc=1
    fi
  fi
  if (( _rc != 0 )); then
    # Don't clear the completion marker on partial failure — the
    # operator needs to investigate before the task re-runs.
    log_warn "Leaving completion marker for '$task' intact; resolve the errors above and retry"
    return "$_rc"
  fi

  # Clear the completion marker so the task will be re-evaluated.
  clear_task_state "$task"
  log_info "Cleared state for task '$task'; next run will re-evaluate it"
}

# Roll back every task that has a journal in $MARKER_DIR/backups/,
# walking most-recent-run first. Useful after a problematic run when
# the operator wants to revert en masse.
pi_undo_all() {
  local dir="$MARKER_DIR/backups"
  if [[ ! -d "$dir" ]]; then
    log_info "No backup journals to undo at $dir"
    return 0
  fi
  if [[ ${DRY_RUN:-0} -eq 1 ]]; then
    log_info "[dry-run] would undo all journaled tasks"
    find "$dir" -maxdepth 1 -type f -name '*.json' \
      -printf '  %f\n' 2>/dev/null | sed 's/\.json$//'
    return 0
  fi
  if [[ ${PI_NON_INTERACTIVE:-0} -ne 1 ]]; then
    echo "About to --undo every task with a backup journal under $dir."
    echo "Pass --yes to skip this prompt."
    read -r -p "Continue? [y/N] " answer </dev/tty
    case ${answer,,} in
      y|yes) ;;
      *) log_warn "Undo-all cancelled"; return 0 ;;
    esac
  fi
  local rc=0 any_fail=0
  # Walk journals in reverse mtime order so the most recent run is
  # undone last (we prefer newest-first per-task, so older tasks
  # don't clobber newer ones when paths overlap).
  local journal tid
  while IFS= read -r journal; do
    tid=$(basename "$journal" .json)
    log_info "--undo --all: rolling back '$tid'"
    PI_NON_INTERACTIVE=1 pi_undo_task "$tid" || { any_fail=1; rc=$?; }
  done < <(find "$dir" -maxdepth 1 -type f -name '*.json' -printf '%T@ %p\n' \
           2>/dev/null | sort -rn | awk '{print $2}')
  if (( any_fail == 0 )); then
    log_info "All journaled tasks rolled back"
    # Everything is rolled back; the reboot-required flag is no
    # longer meaningful. Clear it so the next --report doesn't
    # scream REBOOT REQUIRED.
    write_json_field "$CONFIG_OPTIMISER_STATE" "reboot.required" "false"
    write_json_field "$CONFIG_OPTIMISER_STATE" "reboot.cleared_at" \
      "$(date --iso-8601=seconds 2>/dev/null || date '+%Y-%m-%dT%H:%M:%S')"
  else
    log_warn "Some tasks failed to roll back (last rc=$rc)"
  fi
  return $rc
}
