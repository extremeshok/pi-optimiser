# >>> pi-task
# id: secure_ssh
# version: 1.3.0
# description: Harden SSH (PermitRootLogin no + fail2ban; optional --ssh-key-only)
# category: security
# default_enabled: 0
# power_sensitive: 0
# flags: --secure-ssh,--ssh-key-only
# gate_var: SECURE_SSH
# <<< pi-task

pi_task_register secure_ssh \
  description="Harden SSH (PermitRootLogin no + fail2ban; optional --ssh-key-only)" \
  category=security \
  version=1.3.0 \
  default_enabled=0 \
  flags="--secure-ssh,--ssh-key-only" \
  gate_var=SECURE_SSH

pi_secure_ssh_value_changed() {
  [[ ${SECURE_SSH:-0} -eq 1 || ${SSH_KEY_ONLY:-0} -eq 1 ]] || return 1
  local want="false"
  [[ ${SSH_KEY_ONLY:-0} -eq 1 ]] && want="true"
  local stored
  stored=$(read_json_field "$CONFIG_OPTIMISER_STATE" "security.ssh.key_only" 2>/dev/null || echo "")
  [[ "$stored" != "$want" ]]
}

# Detect the EFFECTIVE SSH listen port (honours sshd_config.d drop-ins);
# fall back to 22. Delegates to the shared resolver in lib/util/sshd.sh
# so secure_ssh and ufw_firewall can never disagree on the port.
_secure_ssh_port() {
  pi_sshd_effective_port
}

_secure_ssh_cleanup_tmpfiles() {
  local f
  if (( ${#_secure_ssh_tmpfiles[@]} > 0 )); then
    for f in "${_secure_ssh_tmpfiles[@]}"; do
      [[ -n "$f" ]] && rm -f -- "$f"
    done
  fi
}

# Verify at least one valid, OpenSSH StrictModes-compliant public key exists
# in the target non-root operator's ~/.ssh/authorized_keys before disabling
# password authentication. Prints the verified path on stdout and returns 0
# if a valid key is found; returns 1 otherwise.
_secure_ssh_verify_authorized_keys() {
  local target_user="" home_dir=""
  if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" ]]; then
    target_user=$SUDO_USER
  else
    target_user=$(getent passwd 1000 2>/dev/null | cut -d: -f1 || true)
  fi
  if [[ -n "$target_user" ]]; then
    home_dir=$(getent passwd "$target_user" 2>/dev/null | cut -d: -f6 || true)
  fi
  if [[ -z "$target_user" || -z "$home_dir" ]]; then
    return 1
  fi
  local auth_keys="$home_dir/.ssh/authorized_keys"
  if TARGET_USER="$target_user" HOME_DIR="$home_dir" run_python <<'PY'
import base64
import errno
import os
import pwd
import stat
import sys

target_user = os.environ["TARGET_USER"]
home_dir = os.environ["HOME_DIR"]

try:
    pw = pwd.getpwnam(target_user)
except KeyError:
    sys.exit(1)

allowed_uids = (0, pw.pw_uid)
allowed_types = {
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
}

def strict_mode_ok(st):
    return st.st_uid in allowed_uids and (st.st_mode & 0o022) == 0

def valid_ssh2_blob(key_type, blob_b64):
    try:
        blob = base64.b64decode(blob_b64, validate=True)
    except Exception:
        return False
    if len(blob) < 32 or len(blob) > 8192:
        return False
    name_len = int.from_bytes(blob[:4], "big")
    if name_len <= 0 or name_len > 128 or 4 + name_len >= len(blob):
        return False
    declared = blob[4:4 + name_len].decode("ascii", errors="replace")
    if declared == key_type:
        return True
    if key_type.startswith("sk-") and declared == key_type.split("@", 1)[0]:
        return True
    return False

dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
home_fd = None
ssh_fd = None
auth_fd = None
try:
    # OpenSSH StrictModes: home dir, ~/.ssh, and authorized_keys must all be
    # non-symlinks owned by target_user or root and not group/world-writable.
    try:
        st_home_l = os.lstat(home_dir)
        if stat.S_ISLNK(st_home_l.st_mode) or not stat.S_ISDIR(st_home_l.st_mode):
            sys.exit(1)
        home_fd = os.open(home_dir, dir_flags)
        st_home = os.fstat(home_fd)
        if not stat.S_ISDIR(st_home.st_mode) or not strict_mode_ok(st_home):
            sys.exit(1)

        st_ssh_l = os.lstat(".ssh", dir_fd=home_fd)
        if stat.S_ISLNK(st_ssh_l.st_mode) or not stat.S_ISDIR(st_ssh_l.st_mode):
            sys.exit(1)
        ssh_fd = os.open(".ssh", dir_flags, dir_fd=home_fd)
        st_ssh = os.fstat(ssh_fd)
        if not stat.S_ISDIR(st_ssh.st_mode) or not strict_mode_ok(st_ssh):
            sys.exit(1)

        st_auth_l = os.lstat("authorized_keys", dir_fd=ssh_fd)
        if stat.S_ISLNK(st_auth_l.st_mode) or not stat.S_ISREG(st_auth_l.st_mode):
            sys.exit(1)
        auth_fd = os.open(
            "authorized_keys",
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=ssh_fd,
        )
        st_auth = os.fstat(auth_fd)
        if (
            not stat.S_ISREG(st_auth.st_mode)
            or st_auth.st_size <= 0
            or not strict_mode_ok(st_auth)
        ):
            sys.exit(1)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            sys.exit(1)
        sys.exit(1)

    with os.fdopen(auth_fd, "r", encoding="utf-8", errors="ignore") as fh:
        auth_fd = None
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#") or len(line) > 16384:
                continue
            tokens = line.split()
            for idx, tok in enumerate(tokens[:-1]):
                if tok in allowed_types and valid_ssh2_blob(tok, tokens[idx + 1]):
                    sys.exit(0)
finally:
    for fd in (auth_fd, ssh_fd, home_fd):
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
sys.exit(1)
PY
  then
    printf '%s\n' "$auth_keys"
    return 0
  fi
  return 1
}

run_secure_ssh() {
  if [[ ${SECURE_SSH:-0} -eq 0 && ${SSH_KEY_ONLY:-0} -eq 0 ]]; then
    log_info "Secure SSH not requested; skipping"
    pi_skip_reason "not requested"
    return 2
  fi

  local ssh_config=/etc/ssh/sshd_config
  if [[ ! -f "$ssh_config" ]]; then
    log_warn "sshd_config not found; skipping SSH hardening"
    pi_skip_reason "sshd_config missing"
    return 2
  fi

  local key_only=${SSH_KEY_ONLY:-0}
  if (( key_only == 1 )); then
    local verified_keys=""
    if verified_keys=$(_secure_ssh_verify_authorized_keys); then
      log_info "Verified SSH public key(s) in $verified_keys; proceeding with key-only SSH hardening"
    else
      log_error "Lockout prevention: --ssh-key-only refused because no valid SSH public key was found in target user's ~/.ssh/authorized_keys"
      log_error "Import a key first (e.g. --ssh-import-github or --ssh-import-url) before disabling password authentication"
      return 1
    fi
  fi

  local ssh_port
  ssh_port=$(_secure_ssh_port)

  # Stage fail2ban + python3-systemd first so brute-force protection is
  # live before sshd reloads and backend = systemd works even when
  # APT::Install-Recommends=0. Track the configured SSH port so a custom
  # Port directive still gets jailed.
  ensure_packages fail2ban python3-systemd
  local jail_dir=/etc/fail2ban/jail.d
  local jail_file=$jail_dir/pi-optimiser-ssh.conf
  mkdir -p "$jail_dir"
  record_created "$jail_file"
  _pi_atomic_write "$jail_file" <<JAIL
[sshd]
enabled  = true
port     = ${ssh_port}
maxretry = 5
findtime = 600
bantime  = 600
backend  = systemd
JAIL
  chmod 0644 "$jail_file" 2>/dev/null || true
  log_info "Configured fail2ban jail for sshd on port ${ssh_port}"

  if unit_exists fail2ban.service; then
    systemctl enable --now fail2ban >/dev/null 2>&1 || log_warn "Unable to enable fail2ban service"
    # Restart so the freshly-written jail file is picked up even if
    # the daemon was already running before this task.
    systemctl restart fail2ban >/dev/null 2>&1 || true
  else
    log_warn "fail2ban.service not found after install; jail not active"
  fi

  # OpenSSH is first-match-wins: a 01- drop-in takes precedence over
  # cloud-init (50-cloud-init.conf) and distro fragments in sshd_config.d/.
  local dropin_dir=/etc/ssh/sshd_config.d
  local dropin=$dropin_dir/01-pi-optimiser-hardening.conf
  local legacy_dropin=$dropin_dir/99-pi-optimiser-hardening.conf
  if [[ -L "$dropin" ]]; then
    log_error "Refusing to overwrite symlink at $dropin"
    return 1
  fi
  if [[ -L "$ssh_config" ]]; then
    log_error "Refusing to modify symlink at $ssh_config"
    return 1
  fi
  mkdir -p "$dropin_dir"
  chmod 755 "$dropin_dir"

  local -a _secure_ssh_tmpfiles=()
  trap '_secure_ssh_cleanup_tmpfiles' RETURN

  # Stage inside $dropin_dir with a dot-prefix (ignored by sshd's *.conf
  # Include) so final mv -f is guaranteed same-filesystem atomic.
  local staging
  staging=$(mktemp "$dropin_dir/.pi-optimiser-ssh.XXXXXX") || {
    log_error "secure_ssh: failed to create staging file in $dropin_dir"
    return 1
  }
  _secure_ssh_tmpfiles+=("$staging")
  chmod 0644 "$staging"
  chown root:root "$staging" 2>/dev/null || true

  if (( key_only == 1 )); then
    cat <<'DROPIN' > "$staging"
# Managed by pi-optimiser secure_ssh (--ssh-key-only); do not edit by hand.
PermitRootLogin no
PermitEmptyPasswords no
PasswordAuthentication no
PubkeyAuthentication yes
KbdInteractiveAuthentication no
MaxAuthTries 3
X11Forwarding no
UsePAM yes
DROPIN
  else
    cat <<'DROPIN' > "$staging"
# Managed by pi-optimiser secure_ssh; do not edit by hand.
# PasswordAuthentication is intentionally omitted to preserve existing host policy.
PermitRootLogin no
PermitEmptyPasswords no
KbdInteractiveAuthentication no
UsePAM yes
DROPIN
  fi

  # Safety gate: validate the staged drop-in together with the live
  # sshd_config via sshd -t before touching any real file. Prepend the
  # staged drop-in to mirror OpenSSH first-match-wins precedence.
  local combined=""
  combined=$(mktemp) || {
    log_error "secure_ssh: failed to create validation file"
    return 1
  }
  _secure_ssh_tmpfiles+=("$combined")
  chmod 600 "$combined"
  printf '# --- pi-optimiser staged drop-in ---\n' > "$combined"
  cat "$staging" >> "$combined"
  printf '\n' >> "$combined"
  cat "$ssh_config" >> "$combined"

  if ! sshd -t -f "$combined" >/dev/null 2>&1; then
    local err
    err=$(sshd -t -f "$combined" 2>&1 || true)
    log_error "sshd configuration validation FAILED against staged drop-in; refusing to install"
    log_error "sshd -t: ${err}"
    return 1
  fi
  rm -f -- "$combined"

  # Remove legacy 99-pi-optimiser-hardening.conf if created by an older
  # version of pi-optimiser so it does not leave stale directives behind.
  if [[ -f "$legacy_dropin" && ! -L "$legacy_dropin" ]] \
     && grep -q 'Managed by pi-optimiser secure_ssh' "$legacy_dropin" 2>/dev/null; then
    backup_file "$legacy_dropin"
    rm -f -- "$legacy_dropin"
    log_info "Removed legacy $legacy_dropin in favour of $dropin"
  fi

  # Validation passed — enforce final ownership/mode on staging file
  # before same-filesystem atomic rename.
  record_created "$dropin"
  chown root:root "$staging" 2>/dev/null || true
  chmod 0644 "$staging"
  mv -f -- "$staging" "$dropin"

  # Final check against the real file tree.
  if ! sshd -t >/dev/null 2>&1; then
    log_error "sshd -t failed AFTER installing drop-in; investigate $dropin"
    return 1
  fi

  # Verify the distro's main sshd_config actually pulls in drop-ins. If
  # not (old OpenSSH, custom build, or removed Include), fall back to
  # editing the main file directly — still staged and validated first.
  if ! grep -Eq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/' "$ssh_config"; then
    log_warn "sshd_config has no Include for sshd_config.d; applying hardening directly to $ssh_config"
    backup_file "$ssh_config"
    local main_stage=""
    main_stage=$(mktemp /etc/ssh/.pi-optimiser-sshd.XXXXXX) || {
      log_error "secure_ssh: failed to create staging file in /etc/ssh"
      return 1
    }
    _secure_ssh_tmpfiles+=("$main_stage")
    chmod 600 "$main_stage"
    cp -- "$ssh_config" "$main_stage"
    SSHD_STAGE="$main_stage" update_sshd_config_option "PermitRootLogin" "no" "$main_stage"
    SSHD_STAGE="$main_stage" update_sshd_config_option "PermitEmptyPasswords" "no" "$main_stage"
    if (( key_only == 1 )); then
      SSHD_STAGE="$main_stage" update_sshd_config_option "PasswordAuthentication" "no" "$main_stage"
      SSHD_STAGE="$main_stage" update_sshd_config_option "PubkeyAuthentication" "yes" "$main_stage"
      SSHD_STAGE="$main_stage" update_sshd_config_option "MaxAuthTries" "3" "$main_stage"
      SSHD_STAGE="$main_stage" update_sshd_config_option "X11Forwarding" "no" "$main_stage"
    fi
    SSHD_STAGE="$main_stage" update_sshd_config_option "KbdInteractiveAuthentication" "no" "$main_stage"
    SSHD_STAGE="$main_stage" update_sshd_config_option "UsePAM" "yes" "$main_stage"
    if ! sshd -t -f "$main_stage" >/dev/null 2>&1; then
      local err
      err=$(sshd -t -f "$main_stage" 2>&1 || true)
      log_error "sshd -t failed on staged main sshd_config; refusing to replace it"
      log_error "sshd -t: ${err}"
      return 1
    fi
    chown root:root "$main_stage" 2>/dev/null || true
    chmod 0644 "$main_stage"
    mv -f -- "$main_stage" "$ssh_config"
    if ! sshd -t >/dev/null 2>&1; then
      log_error "sshd -t failed AFTER replacing $ssh_config; investigate immediately"
      return 1
    fi
  fi

  # Reload (not restart) so the live control socket survives and any
  # active SSH session is preserved. Fall back to restart only if reload
  # is unsupported on this init.
  if unit_exists ssh.service; then
    systemctl reload ssh >/dev/null 2>&1 \
      || systemctl restart ssh >/dev/null 2>&1 \
      || log_warn "Unable to reload ssh service"
  elif unit_exists sshd.service; then
    systemctl reload sshd >/dev/null 2>&1 \
      || systemctl restart sshd >/dev/null 2>&1 \
      || log_warn "Unable to reload sshd service"
  fi

  write_json_field "$CONFIG_OPTIMISER_STATE" "security.ssh.permit_root" "no"
  write_json_field "$CONFIG_OPTIMISER_STATE" "security.ssh.key_only" "$( (( key_only == 1 )) && echo "true" || echo "false" )"
  write_json_field "$CONFIG_OPTIMISER_STATE" "security.ssh.fail2ban" "enabled"
  write_json_field "$CONFIG_OPTIMISER_STATE" "security.ssh.port" "$ssh_port"

  if (( key_only == 1 )); then
    log_info "SSH hardened (key-only via $dropin) and fail2ban enabled on port ${ssh_port}"
  else
    log_info "SSH hardened (PermitRootLogin no via $dropin) and fail2ban enabled on port ${ssh_port}"
  fi
}
