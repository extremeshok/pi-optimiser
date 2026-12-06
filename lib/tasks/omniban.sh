# >>> pi-task
# id: omniban
# version: 1.2.0
# description: Install omniban, the unified firewall/IDS ban manager
# category: security
# default_enabled: 0
# power_sensitive: 0
# flags: --install-omniban
# gate_var: INSTALL_OMNIBAN
# refresh_days: always
# <<< pi-task

pi_task_register omniban \
  description="Install omniban, the unified firewall/IDS ban manager" \
  category=security \
  version=1.2.0 \
  default_enabled=0 \
  flags="--install-omniban" \
  gate_var=INSTALL_OMNIBAN \
  refresh_days=always

# omniban (https://github.com/extremeshok/omniban) is a single static Go
# binary that centralises IP-ban management across 19 backends including
# fail2ban, CrowdSec, sshguard, UFW, firewalld, Shorewall, nftables,
# iptables, ipset, and more. It ships no daemon and needs no config — it
# auto-detects whichever security tools are already installed and routes
# ban/unban commands back through the owning backend.
#
# The manifest runs this AFTER secure_ssh (fail2ban) and ufw_firewall so
# those backends already exist for omniban to detect on first run.
#
# Upstream publishes arm64 and amd64 release tarballs alongside a
# checksums.txt manifest on GitHub Releases. First install downloads
# both the architecture-matched tarball and checksums.txt over a hardened
# TLS channel (pi_curl_secure), verifies the SHA-256 digest before
# extracting only the `omniban` binary, and installs it atomically at
# /usr/local/bin/omniban. Once installed, `/usr/local/bin/omniban update
# --check` and `update` manage upgrades after verifying root ownership.
#
# Operators can pin a specific release tag by exporting
# OMNIBAN_VERSION=vX.Y.Z (validated before URL interpolation).
OMNIBAN_VERSION="${OMNIBAN_VERSION:-}"

_omniban_validate_version() {
  [[ ${1:-} =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.]+)?$ ]]
}

_omniban_cleanup() {
  local p
  if (( ${#_omniban_cleanup_paths[@]} > 0 )); then
    for p in "${_omniban_cleanup_paths[@]}"; do
      [[ -n "$p" ]] && rm -rf -- "$p"
    done
  fi
}

# Verify that an existing binary path is an absolute, regular, non-symlink
# file owned by root and not group/world-writable, in a root-owned directory.
_omniban_verify_trusted_bin() {
  local bin_path=$1
  [[ "$bin_path" == /* && -f "$bin_path" && ! -L "$bin_path" ]] || return 1
  OMNIBAN_BIN="$bin_path" run_python <<'PY'
import os
import stat
import sys

p = os.environ["OMNIBAN_BIN"]
try:
    st = os.lstat(p)
    pst = os.lstat(os.path.dirname(p))
except OSError:
    sys.exit(1)

if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or (st.st_mode & 0o022) != 0:
    sys.exit(1)
if not stat.S_ISDIR(pst.st_mode) or pst.st_uid != 0 or (pst.st_mode & 0o022) != 0:
    sys.exit(1)
sys.exit(0)
PY
}

_omniban_log_multiline() {
  local level=$1 line
  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    case "$level" in
      warn) log_warn "omniban: $line" ;;
      *)    log_info "omniban: $line" ;;
    esac
  done <<< "$2"
}

_omniban_update_if_needed() {
  local bin_path=$1
  local check_output check_rc=0
  check_output=$("$bin_path" update --check 2>&1) || check_rc=$?
  _omniban_log_multiline info "$check_output"
  case $check_rc in
    0)
      log_info "omniban is already current"
      write_json_field "$CONFIG_OPTIMISER_STATE" "security.omniban_last_check" \
        "$(date --iso-8601=seconds 2>/dev/null || date '+%Y-%m-%dT%H:%M:%S')"
      return 0
      ;;
    10)
      log_info "omniban update available; running $bin_path update"
      if ! "$bin_path" update; then
        log_error "omniban update failed"
        return 1
      fi
      write_json_field "$CONFIG_OPTIMISER_STATE" "security.omniban_last_update" \
        "$(date --iso-8601=seconds 2>/dev/null || date '+%Y-%m-%dT%H:%M:%S')"
      return 0
      ;;
    *)
      if grep -Eiq 'package|self[- ]?updat(e|er).*disabled|managed' <<<"$check_output"; then
        log_info "omniban appears package-managed; leaving updates to the package manager"
        write_json_field "$CONFIG_OPTIMISER_STATE" "security.omniban" "package-managed"
        write_json_field "$CONFIG_OPTIMISER_STATE" "security.omniban_last_check" \
          "$(date --iso-8601=seconds 2>/dev/null || date '+%Y-%m-%dT%H:%M:%S')"
        return 0
      fi
      _omniban_log_multiline warn "$check_output"
      log_warn "omniban update --check returned exit code $check_rc"
      return 1
      ;;
  esac
}

run_omniban() {
  if [[ ${INSTALL_OMNIBAN:-0} -eq 0 ]]; then
    log_info "omniban not requested; skipping"
    pi_skip_reason "not requested"
    return 2
  fi

  # Check architecture first: upstream publishes only arm64 and amd64
  # release binaries (no 32-bit armv7l/armv6l builds).
  local raw_arch=${SYSTEM_ARCH:-$(uname -m)}
  local arch=""
  case "$raw_arch" in
    aarch64|arm64) arch="arm64" ;;
    x86_64|amd64)  arch="amd64" ;;
    *)
      log_warn "omniban: unsupported architecture '$raw_arch' (only arm64 and amd64 releases are available); skipping"
      pi_skip_reason "unsupported architecture"
      return 2
      ;;
  esac

  # Fail fast offline: install and upgrade both download over HTTPS.
  # Running offline would leave a half-state.
  if [[ ${NETWORK_AVAILABLE:-1} -eq 0 ]]; then
    log_warn "Network unavailable; cannot download omniban"
    pi_skip_reason "network unavailable"
    return 2
  fi

  local omniban_bin=/usr/local/bin/omniban
  local existing_bin=""
  if [[ -e "$omniban_bin" || -L "$omniban_bin" ]]; then
    existing_bin=$omniban_bin
  elif command -v omniban >/dev/null 2>&1; then
    existing_bin=$(command -v omniban)
  fi

  if [[ -n "$existing_bin" ]]; then
    if ! _omniban_verify_trusted_bin "$existing_bin"; then
      log_error "omniban: refusing to execute untrusted or non-root-owned binary at $existing_bin"
      return 1
    fi
    log_info "omniban already installed at $existing_bin; checking for updates"
    _omniban_update_if_needed "$existing_bin" || return 1
    write_json_field "$CONFIG_OPTIMISER_STATE" "security.omniban" "installed"
    return 0
  fi

  ensure_packages ca-certificates curl

  local -a _omniban_cleanup_paths=()
  trap '_omniban_cleanup' RETURN

  local tmp_dir
  tmp_dir=$(mktemp -d) || { log_error "omniban: mktemp -d failed"; return 1; }
  _omniban_cleanup_paths+=("$tmp_dir")
  chmod 0700 "$tmp_dir"

  local ver="$OMNIBAN_VERSION"
  if [[ -n "$ver" ]]; then
    if ! _omniban_validate_version "$ver"; then
      log_error "omniban: invalid OMNIBAN_VERSION '$ver'"
      return 1
    fi
  else
    local release_json="$tmp_dir/latest.json"
    local latest_url="https://api.github.com/repos/extremeshok/omniban/releases/latest"
    if ! pi_curl_secure -H 'Accept: application/vnd.github+json' \
           --max-filesize 262144 "$latest_url" -o "$release_json" \
       || [[ ! -s "$release_json" ]]; then
      log_error "omniban: failed to query latest release metadata from $latest_url"
      return 1
    fi
    ver=$(RELEASE_JSON="$release_json" run_python <<'PY'
import json
import os
import sys

with open(os.environ["RELEASE_JSON"], "r", encoding="utf-8") as fh:
    data = json.load(fh)
tag = data.get("tag_name", "")
if not isinstance(tag, str) or not tag:
    sys.exit(1)
print(tag)
PY
    ) || {
      log_error "omniban: unable to parse tag_name from GitHub release metadata"
      return 1
    }
    if ! _omniban_validate_version "$ver"; then
      log_error "omniban: latest release tag '$ver' failed validation"
      return 1
    fi
  fi

  local ver_num="${ver#v}"
  local tarball_name="omniban_${ver_num}_linux_${arch}.tar.gz"
  local base_url="https://github.com/extremeshok/omniban/releases/download/${ver}"
  local tarball_url="${base_url}/${tarball_name}"
  local checksums_url="${base_url}/checksums.txt"
  local tarball_path="$tmp_dir/$tarball_name"
  local checksums_path="$tmp_dir/checksums.txt"

  if ! pi_curl_secure "$tarball_url" -o "$tarball_path" || [[ ! -s "$tarball_path" ]]; then
    log_error "omniban: failed to download release archive from $tarball_url"
    return 1
  fi
  if ! pi_curl_secure --max-filesize 65536 "$checksums_url" -o "$checksums_path" || [[ ! -s "$checksums_path" ]]; then
    log_error "omniban: failed to download checksums manifest from $checksums_url"
    return 1
  fi

  # Verify SHA-256 digest against checksums.txt and inspect the tar member
  # before extracting anything. Fails closed on any mismatch or anomaly.
  if ! TARBALL_PATH="$tarball_path" TARBALL_NAME="$tarball_name" \
       CHECKSUMS_PATH="$checksums_path" run_python <<'PY'
import hashlib
import hmac
import os
import re
import sys
import tarfile

tarball_path = os.environ["TARBALL_PATH"]
tarball_name = os.environ["TARBALL_NAME"]
checksums_path = os.environ["CHECKSUMS_PATH"]
hex64 = re.compile(r"^[0-9a-fA-F]{64}$")

expected = None
with open(checksums_path, "r", encoding="utf-8", errors="replace") as fh:
    for raw in fh:
        line = raw.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        digest, fname = parts[0], parts[-1]
        if fname.startswith("*"):
            fname = fname[1:]
        if fname != tarball_name:
            continue
        if not hex64.fullmatch(digest):
            print(f"invalid SHA-256 digest format for {tarball_name}", file=sys.stderr)
            sys.exit(1)
        if expected is not None and expected.lower() != digest.lower():
            print(f"conflicting SHA-256 entries for {tarball_name}", file=sys.stderr)
            sys.exit(1)
        expected = digest.lower()

if expected is None:
    print(f"no checksum entry found for {tarball_name}", file=sys.stderr)
    sys.exit(1)

h = hashlib.sha256()
with open(tarball_path, "rb") as fh:
    while True:
        chunk = fh.read(65536)
        if not chunk:
            break
        h.update(chunk)
actual = h.hexdigest().lower()
if not hmac.compare_digest(actual, expected):
    print(f"SHA-256 mismatch for {tarball_name}: expected {expected}, got {actual}", file=sys.stderr)
    sys.exit(1)

with tarfile.open(tarball_path, "r:gz") as tf:
    matches = [m for m in tf.getmembers() if m.name == "omniban"]
    if len(matches) != 1:
        print("expected exactly one 'omniban' member in release archive", file=sys.stderr)
        sys.exit(1)
    member = matches[0]
    if not member.isfile() or (member.mode & 0o6000) != 0:
        print("release 'omniban' member is not a plain regular file", file=sys.stderr)
        sys.exit(1)
PY
  then
    log_error "omniban: SHA-256 or archive integrity verification FAILED for $tarball_name"
    return 1
  fi

  if ! tar --no-same-owner --no-same-permissions -xzf "$tarball_path" -C "$tmp_dir" omniban; then
    log_error "omniban: failed to extract binary from $tarball_name"
    return 1
  fi
  if [[ ! -f "$tmp_dir/omniban" || -L "$tmp_dir/omniban" ]]; then
    log_error "omniban: extracted binary missing or unsafe"
    return 1
  fi
  if [[ -L "$omniban_bin" ]]; then
    log_error "omniban: refusing to overwrite symlink at $omniban_bin"
    return 1
  fi

  mkdir -p /usr/local/bin
  # Register the binary as created BEFORE installing so `--undo omniban`
  # removes it cleanly.
  record_created "$omniban_bin"

  local stage_bin
  stage_bin=$(mktemp /usr/local/bin/.omniban.XXXXXX) || {
    log_error "omniban: failed to create staging file in /usr/local/bin"
    return 1
  }
  _omniban_cleanup_paths+=("$stage_bin")
  if ! install -o root -g root -m 0755 "$tmp_dir/omniban" "$stage_bin"; then
    log_error "omniban: install failed"
    return 1
  fi
  if ! mv -f -- "$stage_bin" "$omniban_bin"; then
    log_error "omniban: atomic rename into $omniban_bin failed"
    return 1
  fi

  log_info "omniban $ver ($arch) verified via SHA-256 and installed at $omniban_bin"
  log_info "No configuration needed; run 'sudo omniban' for the TUI or 'omniban --help' for the CLI"
  write_json_field "$CONFIG_OPTIMISER_STATE" "security.omniban" "installed"
  write_json_field "$CONFIG_OPTIMISER_STATE" "security.omniban_version" "$ver"
}
