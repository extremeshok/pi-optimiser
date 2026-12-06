# >>> pi-task
# id: docker
# version: 1.3.0
# description: Install Docker Engine and enable the service
# category: integrations
# default_enabled: 0
# power_sensitive: 0
# flags: --install-docker,--docker-buildx-multiarch,--docker-cgroupv2
# gate_var: INSTALL_DOCKER
# <<< pi-task

pi_task_register docker \
  description="Install Docker Engine and enable the service" \
  category=integrations \
  version=1.3.0 \
  default_enabled=0 \
  flags="--install-docker,--docker-buildx-multiarch,--docker-cgroupv2" \
  gate_var=INSTALL_DOCKER

_docker_configure_log_rotation() {
  local daemon_json=/etc/docker/daemon.json
  if [[ -L "$daemon_json" ]]; then
    log_warn "docker: refusing to modify symlink at $daemon_json"
    return 1
  fi
  mkdir -p /etc/docker
  if [[ -f "$daemon_json" ]]; then
    backup_file "$daemon_json"
  else
    record_created "$daemon_json"
  fi
  local result="" rc=0
  result=$(DOCKER_DAEMON_JSON="$daemon_json" run_python <<'PY'
import json
import os
import tempfile
from pathlib import Path

path = Path(os.environ["DOCKER_DAEMON_JSON"])
if path.is_symlink():
    raise SystemExit(f"refusing to modify symlink {path}")
if path.exists():
    raw = path.read_text(encoding="utf-8").strip()
    if raw:
        try:
            data = json.loads(raw)
        except Exception as exc:
            raise SystemExit(f"invalid JSON in {path}: {exc}")
        if not isinstance(data, dict):
            raise SystemExit(f"expected JSON object in {path}")
    else:
        data = {}
else:
    data = {}

if "log-driver" in data or "log-opts" in data:
    print("preserved")
    raise SystemExit(0)

data["log-driver"] = "json-file"
data["log-opts"] = {
    "max-size": "10m",
    "max-file": "3",
}

fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".daemon.json.", suffix=".tmp")
try:
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
        fh.write("\n")
        fh.flush()
        try:
            st = path.lstat()
            os.fchown(fh.fileno(), st.st_uid, st.st_gid)
            os.fchmod(fh.fileno(), st.st_mode & 0o777)
        except FileNotFoundError:
            os.fchmod(fh.fileno(), 0o644)
        os.fsync(fh.fileno())
    os.replace(tmp, path)
    tmp = None
finally:
    if tmp is not None:
        try:
            os.unlink(tmp)
        except OSError:
            pass
try:
    dfd = os.open(str(path.parent), os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
except OSError:
    pass
print("updated")
PY
  ) || rc=$?
  if [[ $rc -ne 0 ]]; then
    log_warn "docker: could not update $daemon_json for log rotation; leaving existing config intact"
    return 1
  fi
  if [[ "$result" == "updated" ]]; then
    log_info "docker: configured json-file log rotation (max-size=10m, max-file=3) in $daemon_json"
    return 0
  fi
  log_info "docker: existing log-driver/log-opts in $daemon_json preserved"
  return 1
}

_docker_key_cleanup() {
  local f
  if (( ${#_docker_key_tmpfiles[@]} > 0 )); then
    for f in "${_docker_key_tmpfiles[@]}"; do
      [[ -n "$f" ]] && rm -f -- "$f"
    done
  fi
}

# Download, validate as a non-empty OpenPGP public key, and atomically
# install Docker's APT signing keyring.
_docker_install_gpg_key() {
  local repo_id=$1 dst=$2
  if [[ -L "$dst" ]]; then
    log_warn "docker: refusing to overwrite symlink at $dst"
    return 1
  fi
  local key_dir
  key_dir=$(dirname "$dst")
  local -a _docker_key_tmpfiles=()
  trap '_docker_key_cleanup' RETURN

  local tmp_raw tmp_key
  tmp_raw=$(mktemp) || return 1
  _docker_key_tmpfiles+=("$tmp_raw")
  tmp_key=$(mktemp "$key_dir/.pi-optimiser-docker-key.XXXXXX") || return 1
  _docker_key_tmpfiles+=("$tmp_key")

  if ! pi_curl_secure "https://download.docker.com/linux/${repo_id}/gpg" -o "$tmp_raw"; then
    return 1
  fi
  if [[ ! -s "$tmp_raw" ]]; then
    return 1
  fi

  if grep -q -- '-----BEGIN PGP' "$tmp_raw" 2>/dev/null; then
    gpg --batch --dearmor < "$tmp_raw" > "$tmp_key" 2>/dev/null || return 1
  else
    cp -- "$tmp_raw" "$tmp_key" || return 1
  fi

  if [[ ! -s "$tmp_key" ]]; then
    return 1
  fi
  local gpg_keys=""
  if ! gpg_keys=$(gpg --batch --show-keys --with-colons "$tmp_key" 2>/dev/null) \
     || ! grep -q '^pub:' <<<"$gpg_keys"; then
    log_warn "docker: downloaded signing key failed OpenPGP validation"
    return 1
  fi

  chown root:root "$tmp_key" 2>/dev/null || true
  chmod 0644 "$tmp_key"
  mv -f -- "$tmp_key" "$dst"
}

_docker_is_debian_13_plus() {
  local ver=""
  if [[ -r /etc/os-release ]]; then
    ver=$(awk -F= '/^VERSION_ID=/{gsub(/"/,"",$2); print $2; exit}' /etc/os-release 2>/dev/null || true)
  fi
  ver=${ver%%.*}
  [[ "$ver" =~ ^[0-9]+$ ]] && (( 10#$ver >= 13 ))
}

run_docker() {
  if [[ ${INSTALL_DOCKER:-0} -eq 0 ]]; then
    log_info "Docker install not requested; skipping"
    pi_skip_reason "not requested"
    return 2
  fi
  # Fail fast offline: the install pulls a GPG key and apt index over
  # HTTPS. Letting it run would burn the flock and fail halfway through
  # with a mangled repo list on disk.
  if [[ ${NETWORK_AVAILABLE:-1} -eq 0 ]]; then
    log_warn "Network unavailable; cannot download Docker signing key/packages"
    pi_skip_reason "network unavailable"
    return 2
  fi
  load_os_release
  local arch repo_id repo_configured=0
  arch=$(dpkg --print-architecture)
  repo_id=$OS_ID
  if [[ $repo_id == "raspbian" || $repo_id == "debian" ]]; then
    repo_id="debian"
  elif [[ $repo_id == "ubuntu" ]]; then
    repo_id="ubuntu"
  elif [[ -n $OS_ID_LIKE && $OS_ID_LIKE == *debian* ]]; then
    repo_id="debian"
  fi

  ensure_packages ca-certificates curl gnupg
  install -m 0755 -d /etc/apt/keyrings
  # Download security policy lives in pi_curl_secure (lib/util/apt.sh).
  if [[ ! -f "$DOCKER_KEY_FILE" ]]; then
    # Register the keyfile as "created" BEFORE the download so --undo
    # cleans it up even if a partial run dies between download and
    # repo-list write.
    record_created "$DOCKER_KEY_FILE"
    if _docker_install_gpg_key "$repo_id" "$DOCKER_KEY_FILE"; then
      repo_configured=1
    else
      log_warn "Failed to download or validate Docker signing key; using distribution packages"
    fi
  else
    repo_configured=1
  fi

  if [[ $repo_configured -eq 1 ]]; then
    local docker_suite=$OS_CODENAME
    if ! pi_curl_secure --connect-timeout 10 --max-time 30 \
           -I "https://download.docker.com/linux/${repo_id}/dists/${docker_suite}/Release" >/dev/null 2>&1; then
      if [[ $docker_suite != "bookworm" ]]; then
        log_warn "Docker repo for $docker_suite unavailable; falling back to bookworm"
        docker_suite=bookworm
      fi
    fi
    record_created "$DOCKER_LIST_FILE"
    _pi_atomic_write "$DOCKER_LIST_FILE" <<EOF
deb [arch=$arch signed-by=$DOCKER_KEY_FILE] https://download.docker.com/linux/${repo_id} $docker_suite stable
EOF
    chmod 644 "$DOCKER_LIST_FILE"
  fi

  APT_UPDATED=0
  apt_update_once || true

  local installed=0
  if [[ $repo_configured -eq 1 ]]; then
    if ensure_packages docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin; then
      installed=1
    else
      log_warn "Docker CE packages unavailable from upstream repo; falling back to Debian packages"
    fi
  fi

  if [[ $installed -eq 0 ]]; then
    # shellcheck disable=SC2034  # reset to force a fresh apt_update_once
    APT_UPDATED=0
    apt_update_once || true
    if ! ensure_packages docker.io; then
      log_error "Failed to install Docker packages"
      return 1
    fi
    if apt-cache show docker-cli >/dev/null 2>&1; then
      ensure_packages docker-cli || log_warn "Could not install optional docker-cli package"
    fi
    if apt-cache show docker-compose >/dev/null 2>&1; then
      ensure_packages docker-compose || log_warn "Could not install optional docker-compose package"
    fi
  fi

  local daemon_json_updated=0
  if _docker_configure_log_rotation; then
    daemon_json_updated=1
  fi

  if unit_exists docker.service; then
    systemctl enable --now docker.service >/dev/null 2>&1 || log_warn "Unable to enable docker.service"
    if (( daemon_json_updated == 1 )); then
      systemctl restart docker.service >/dev/null 2>&1 || log_warn "Unable to restart docker.service after daemon.json update"
    fi
  else
    log_warn "docker.service not found after install"
  fi

  if command -v usermod >/dev/null 2>&1; then
    local target_user=${SUDO_USER:-}
    if [[ -n $target_user && $target_user != "root" ]]; then
      usermod -aG docker "$target_user" 2>/dev/null || log_warn "Could not add $target_user to docker group"
    fi
  fi

  # Sub-option: --docker-buildx-multiarch installs Debian-signed QEMU
  # user-mode emulation so buildx can target arm/amd64/riscv64 images
  # without running an unpinned privileged third-party container.
  # Debian 13+ (Trixie) replaces deprecated qemu-user-static with
  # qemu-user + qemu-user-binfmt.
  if [[ ${DOCKER_BUILDX_MULTIARCH:-0} -eq 1 ]]; then
    if _docker_is_debian_13_plus || apt-cache show qemu-user-binfmt >/dev/null 2>&1; then
      ensure_packages qemu-user qemu-user-binfmt
      log_info "docker: qemu-user + qemu-user-binfmt installed for multi-arch buildx"
    else
      ensure_packages qemu-user-static binfmt-support
      log_info "docker: qemu-user-static + binfmt-support installed for multi-arch buildx"
    fi
    if unit_exists systemd-binfmt.service; then
      systemctl restart systemd-binfmt.service >/dev/null 2>&1 \
        || log_warn "Unable to restart systemd-binfmt.service"
    fi
    if command -v update-binfmts >/dev/null 2>&1; then
      update-binfmts --enable >/dev/null 2>&1 \
        || log_warn "Unable to enable binfmt handlers via update-binfmts"
    fi
    write_json_field "$CONFIG_OPTIMISER_STATE" "docker.buildx_multiarch" "enabled"
  fi

  # Sub-option: --docker-cgroupv2 ensures memory cgroups are enabled in
  # cmdline.txt (required on Pi OS for docker stats and memory limits) and
  # adds systemd.unified_cgroup_hierarchy=1 only when not already unified.
  if [[ ${DOCKER_CGROUPV2:-0} -eq 1 ]]; then
    if [[ -f "$CMDLINE_FILE" ]]; then
      backup_file "$CMDLINE_FILE"
      local -a cg_tokens=(cgroup_enable=memory cgroup_memory=1)
      if [[ ! -f /sys/fs/cgroup/cgroup.controllers ]]; then
        cg_tokens+=(systemd.unified_cgroup_hierarchy=1)
      fi
      local tok rc cg_changed=0 cg_failed=0
      for tok in "${cg_tokens[@]}"; do
        rc=0
        cmdline_ensure_token "$tok" "$CMDLINE_FILE" || rc=$?
        case $rc in
          0) cg_changed=1 ;;
          1) : ;;
          *)
            cg_failed=1
            log_warn "docker: failed to add $tok to $CMDLINE_FILE"
            ;;
        esac
      done
      if (( cg_changed == 1 )); then
        log_info "docker: enabled memory cgroups in $CMDLINE_FILE. Reboot required for cgroup changes to take effect."
        pi_mark_reboot_required "docker:cgroupv2"
      elif (( cg_failed == 0 )); then
        log_info "docker: memory cgroup parameters already present in $CMDLINE_FILE"
      fi
      write_json_field "$CONFIG_OPTIMISER_STATE" "docker.cgroup_v2" "enabled"
    else
      log_warn "cmdline.txt not found; cannot enable memory cgroups / cgroup v2"
    fi
  fi
}

pi_preview_docker() {
  [[ ${INSTALL_DOCKER:-0} -eq 0 ]] && return 0
  [[ ${DOCKER_CGROUPV2:-0} -eq 0 ]] && return 0
  local target=${CMDLINE_FILE:-/boot/firmware/cmdline.txt}
  cmdline_ensure_token "cgroup_enable=memory" "$target" >/dev/null 2>&1 || true
  cmdline_ensure_token "cgroup_memory=1" "$target" >/dev/null 2>&1 || true
  if [[ ! -f /sys/fs/cgroup/cgroup.controllers ]]; then
    cmdline_ensure_token "systemd.unified_cgroup_hierarchy=1" "$target" >/dev/null 2>&1 || true
  fi
}
