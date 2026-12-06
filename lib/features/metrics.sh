# ======================================================================
# lib/features/metrics.sh — Prometheus textfile-collector emitter
#
# Writes a .prom file summarising the most recent run so node-exporter's
# textfile collector can surface pi-optimiser state in Prometheus.
#
# Output path is picked in order:
#   1. $PI_METRICS_PATH (explicit override; config.yaml or env)
#   2. /var/lib/prometheus/node-exporter/pi-optimiser.prom
#      (Debian/Pi OS prometheus-node-exporter default; directory must exist)
#   3. /var/lib/node_exporter/textfile_collector/pi-optimiser.prom
#      (upstream node_exporter default; directory must exist)
#   4. /etc/pi-optimiser/metrics/pi-optimiser.prom (fallback)
#
# Disabled when PI_METRICS_ENABLED=0, under --dry-run, or under --diff.
#
# Functions: pi_metrics_write
# Globals (read): SUMMARY_COMPLETED, SUMMARY_FAILED, SUMMARY_SKIPPED,
#                 PI_METRICS_ENABLED, PI_METRICS_PATH, DRY_RUN,
#                 PI_DIFF_MODE, SCRIPT_VERSION
# ======================================================================

PI_METRICS_DEBIAN_PATH="/var/lib/prometheus/node-exporter/pi-optimiser.prom"
PI_METRICS_DEFAULT_PATH="/var/lib/node_exporter/textfile_collector/pi-optimiser.prom"
PI_METRICS_FALLBACK_PATH="/etc/pi-optimiser/metrics/pi-optimiser.prom"

# Emit one `pi_optimiser_task_status{task=...,status=...} 1` line per
# entry. SUMMARY_* entries are either bare task ids ("fstab") or
# "task (annotation)" strings (e.g. "fstab (frozen)"); stripping at the
# first space recovers the id in both cases.
_pi_metrics_emit_status() {
  local status=$1 entry task
  shift
  for entry in "$@"; do
    task=${entry%% *}
    printf 'pi_optimiser_task_status{task="%s",status="%s"} 1\n' "$task" "$status"
  done
}

# Emit read-only Pi 5 PMIC telemetry lines when available (graceful no-op
# on non-Pi 5 models or when vcgencmd pmic_read_adc is unavailable).
_pi_metrics_emit_pmic() {
  declare -F is_pi5 >/dev/null 2>&1 || return 0
  is_pi5 || return 0
  command -v vcgencmd >/dev/null 2>&1 || return 0
  local pmic_raw
  pmic_raw=$(vcgencmd pmic_read_adc 2>/dev/null || true)
  [[ -n "$pmic_raw" ]] || return 0
  PMIC_RAW="$pmic_raw" run_python <<'PY' 2>/dev/null || true
import os, re

raw = os.environ.get("PMIC_RAW", "")
currents = {}
volts = {}
for line in raw.splitlines():
    m = re.match(r"^\s*([A-Za-z0-9_]+)_A\s+current\(\d+\)=([0-9.]+)A\s*$", line)
    if m:
        currents[m.group(1)] = float(m.group(2))
        continue
    m = re.match(r"^\s*([A-Za-z0-9_]+)_V\s+volt\(\d+\)=([0-9.]+)V\s*$", line)
    if m:
        volts[m.group(1)] = float(m.group(2))

shared = set(currents) & set(volts)
if shared:
    total_w = sum(currents[k] * volts[k] for k in shared)
    print("# HELP pi_optimiser_pmic_power_watts Estimated Pi 5 PMIC total rail power in watts.")
    print("# TYPE pi_optimiser_pmic_power_watts gauge")
    print(f"pi_optimiser_pmic_power_watts {total_w:.4f}")
if "EXT5V" in volts:
    print("# HELP pi_optimiser_pmic_ext5v_volts Pi 5 PMIC external 5V input rail voltage.")
    print("# TYPE pi_optimiser_pmic_ext5v_volts gauge")
    print(f"pi_optimiser_pmic_ext5v_volts {volts['EXT5V']:.4f}")
if "BATT" in volts:
    print("# HELP pi_optimiser_pmic_batt_volts Pi 5 PMIC RTC battery voltage.")
    print("# TYPE pi_optimiser_pmic_batt_volts gauge")
    print(f"pi_optimiser_pmic_batt_volts {volts['BATT']:.4f}")
PY
}

pi_metrics_write() {
  [[ "${PI_METRICS_ENABLED:-1}" == "1" ]] || return 0
  [[ "${DRY_RUN:-0}" == "0" ]] || return 0
  [[ "${PI_DIFF_MODE:-0}" == "0" ]] || return 0

  local target
  if [[ -n "${PI_METRICS_PATH:-}" ]]; then
    if declare -F validate_metrics_path >/dev/null 2>&1 \
        && ! validate_metrics_path "$PI_METRICS_PATH"; then
      log_warn "metrics: invalid metrics path '$PI_METRICS_PATH'; skipping .prom emit"
      return 0
    fi
    target=$PI_METRICS_PATH
  elif [[ -d "$(dirname "$PI_METRICS_DEBIAN_PATH")" && ! -L "$(dirname "$PI_METRICS_DEBIAN_PATH")" ]]; then
    target=$PI_METRICS_DEBIAN_PATH
  elif [[ -d "$(dirname "$PI_METRICS_DEFAULT_PATH")" && ! -L "$(dirname "$PI_METRICS_DEFAULT_PATH")" ]]; then
    target=$PI_METRICS_DEFAULT_PATH
  else
    target=$PI_METRICS_FALLBACK_PATH
  fi

  # Reboot-required is an integer for Prometheus clarity.
  local reboot_flag=0
  if declare -F pi_reboot_required >/dev/null 2>&1 && pi_reboot_required; then
    reboot_flag=1
  fi

  local metrics_payload
  metrics_payload=$(
    cat <<PROM
# HELP pi_optimiser_task_status Per-task status from the most recent run.
# TYPE pi_optimiser_task_status gauge
PROM
    _pi_metrics_emit_status completed ${SUMMARY_COMPLETED[@]+"${SUMMARY_COMPLETED[@]}"}
    _pi_metrics_emit_status failed    ${SUMMARY_FAILED[@]+"${SUMMARY_FAILED[@]}"}
    _pi_metrics_emit_status skipped   ${SUMMARY_SKIPPED[@]+"${SUMMARY_SKIPPED[@]}"}
    cat <<PROM
# HELP pi_optimiser_tasks_completed_total Tasks completed in the most recent run.
# TYPE pi_optimiser_tasks_completed_total gauge
pi_optimiser_tasks_completed_total ${#SUMMARY_COMPLETED[@]}
# HELP pi_optimiser_tasks_failed_total Tasks failed in the most recent run.
# TYPE pi_optimiser_tasks_failed_total gauge
pi_optimiser_tasks_failed_total ${#SUMMARY_FAILED[@]}
# HELP pi_optimiser_tasks_skipped_total Tasks skipped in the most recent run.
# TYPE pi_optimiser_tasks_skipped_total gauge
pi_optimiser_tasks_skipped_total ${#SUMMARY_SKIPPED[@]}
# HELP pi_optimiser_last_run_timestamp_seconds Unix time of the most recent run.
# TYPE pi_optimiser_last_run_timestamp_seconds gauge
pi_optimiser_last_run_timestamp_seconds $(date +%s)
# HELP pi_optimiser_reboot_required 1 if the most recent run flagged a reboot.
# TYPE pi_optimiser_reboot_required gauge
pi_optimiser_reboot_required $reboot_flag
# HELP pi_optimiser_version_info Installed pi-optimiser version.
# TYPE pi_optimiser_version_info gauge
pi_optimiser_version_info{version="${SCRIPT_VERSION:-unknown}"} 1
PROM
    _pi_metrics_emit_pmic
  )

  # Write atomically via dir_fd + O_DIRECTORY|O_NOFOLLOW parent walk,
  # O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW random temp, fchmod(0644) on the
  # open fd, and renameat/os.replace inside dir_fd (with privilege drop
  # when the parent directory is owned by a non-root user such as
  # prometheus/node_exporter). Never perform post-rename path-based chmod.
  if ! METRICS_TARGET="$target" METRICS_PAYLOAD="$metrics_payload" run_python <<'PY'; then
import errno, os, secrets, stat, sys

target = os.environ["METRICS_TARGET"]
payload = (os.environ["METRICS_PAYLOAD"].rstrip("\n") + "\n").encode("utf-8")

if not target.startswith("/") or ".." in target.split("/") or os.path.normpath(target) != target:
    print(f"metrics: unsafe target path: {target}", file=sys.stderr)
    sys.exit(1)

parent = os.path.dirname(target)
base = os.path.basename(target)
if not base or not base.endswith(".prom"):
    print(f"metrics: invalid target filename: {target}", file=sys.stderr)
    sys.exit(1)

dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
file_nofollow = getattr(os, "O_NOFOLLOW", 0)


def _replace_at(src_name, dst_name, dfd):
    if os.replace in os.supports_dir_fd:
        os.replace(src_name, dst_name, src_dir_fd=dfd, dst_dir_fd=dfd)
    else:
        os.rename(src_name, dst_name, src_dir_fd=dfd, dst_dir_fd=dfd)


cur_fd = os.open("/", dir_flags)
non_root_owner = None
try:
    for comp in [p for p in parent.split("/") if p]:
        try:
            next_fd = os.open(comp, dir_flags, dir_fd=cur_fd)
        except FileNotFoundError:
            if non_root_owner is not None:
                print(f"metrics: refusing to create directory inside non-root tree: {comp}", file=sys.stderr)
                sys.exit(1)
            os.mkdir(comp, 0o755, dir_fd=cur_fd)
            next_fd = os.open(comp, dir_flags, dir_fd=cur_fd)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                print(f"metrics: refusing symlink or non-directory component '{comp}' in {target}", file=sys.stderr)
                sys.exit(1)
            raise
        os.close(cur_fd)
        cur_fd = next_fd
        st = os.fstat(cur_fd)
        if st.st_uid != 0:
            non_root_owner = (st.st_uid, st.st_gid)

    dfd = cur_fd

    def _write_in_dir():
        try:
            st_cur = os.lstat(base, dir_fd=dfd)
            if stat.S_ISLNK(st_cur.st_mode):
                raise OSError(f"refusing symlink target: {target}")
        except FileNotFoundError:
            pass
        tmp_name = f".pi-optimiser.prom.{secrets.token_hex(8)}"
        fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | file_nofollow, 0o600, dir_fd=dfd)
        fd_closed = False
        try:
            view = memoryview(payload)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            os.fchmod(fd, 0o644)
            os.fsync(fd)
            os.close(fd)
            fd_closed = True
            try:
                st_cur = os.lstat(base, dir_fd=dfd)
                if stat.S_ISLNK(st_cur.st_mode):
                    raise OSError(f"target became symlink: {target}")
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

    if os.geteuid() == 0 and non_root_owner is not None:
        drop_uid, drop_gid = non_root_owner
        r_fd, w_fd = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(r_fd)
            try:
                os.setgroups([])
                os.setgid(drop_gid)
                os.setuid(drop_uid)
                _write_in_dir()
                os.close(w_fd)
                os._exit(0)
            except BaseException as exc:
                try:
                    os.write(w_fd, str(exc).encode("utf-8"))
                except OSError:
                    pass
                os.close(w_fd)
                os._exit(1)
        os.close(w_fd)
        err_chunks = []
        try:
            while True:
                buf = os.read(r_fd, 4096)
                if not buf:
                    break
                err_chunks.append(buf)
        finally:
            os.close(r_fd)
        _, status = os.waitpid(pid, 0)
        if not (os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0):
            err_msg = b"".join(err_chunks).decode("utf-8", errors="replace")
            print(f"metrics: failed writing {target}: {err_msg}", file=sys.stderr)
            sys.exit(1)
    else:
        _write_in_dir()
finally:
    os.close(cur_fd)
PY
    log_warn "metrics: failed writing $target; skipping .prom emit"
    return 0
  fi
  log_info "Wrote Prometheus metrics to $target"
}
