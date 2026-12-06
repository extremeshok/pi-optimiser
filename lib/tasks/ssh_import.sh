# >>> pi-task
# id: ssh_import
# version: 1.2.0
# description: Import SSH authorized_keys from GitHub or an HTTPS URL
# category: security
# default_enabled: 0
# power_sensitive: 0
# flags: --ssh-import-github,--ssh-import-url
# gate_var: SSH_IMPORT_GITHUB
# <<< pi-task

pi_task_register ssh_import \
  description="Import SSH authorized_keys from GitHub or an HTTPS URL" \
  category=security \
  version=1.2.0 \
  default_enabled=0 \
  flags="--ssh-import-github,--ssh-import-url" \
  gate_var=SSH_IMPORT_GITHUB

pi_ssh_import_value_changed() {
  [[ -n "${SSH_IMPORT_GITHUB:-}" || -n "${SSH_IMPORT_URL:-}" ]]
}

run_ssh_import() {
  if [[ -z "$SSH_IMPORT_GITHUB" && -z "$SSH_IMPORT_URL" ]]; then
    log_info "No SSH key import requested; skipping"
    pi_skip_reason "not requested"
    return 2
  fi
  # The import pulls keys over HTTPS — bail early rather than truncating
  # authorized_keys with a half-downloaded response.
  if [[ ${NETWORK_AVAILABLE:-1} -eq 0 ]]; then
    log_warn "Network unavailable; cannot fetch SSH keys from GitHub/URL"
    pi_skip_reason "network unavailable"
    return 2
  fi
  ensure_packages curl ca-certificates
  local target_user=${SUDO_USER:-}
  if [[ -z "$target_user" || "$target_user" == "root" ]]; then
    target_user=$(getent passwd 1000 2>/dev/null | cut -d: -f1)
  fi
  if [[ -z "$target_user" ]]; then
    log_warn "Unable to determine target user for SSH key import"
    pi_skip_reason "no target user"
    return 2
  fi
  local home_dir
  home_dir=$(getent passwd "$target_user" | cut -d: -f6)
  if [[ -z "$home_dir" || -L "$home_dir" || ! -d "$home_dir" ]]; then
    log_warn "Home directory for $target_user not found or unsafe"
    pi_skip_reason "home missing"
    return 2
  fi
  local authorized="$home_dir/.ssh/authorized_keys"

  # Inspect $home_dir/.ssh/authorized_keys with dropped privileges and
  # O_NOFOLLOW before touching backups or downloads. Prints one of:
  #   exists          — regular non-symlink authorized_keys exists
  #   missing         — .ssh or authorized_keys does not exist yet
  #   unsafe:<reason> — symlink or non-regular file encountered
  _ssh_import_inspect_target() {
    HOME_DIR="$home_dir" TARGET_USER="$target_user" run_python <<'PY'
import errno
import os
import pwd
import stat

home_dir = os.environ["HOME_DIR"]
target_user = os.environ["TARGET_USER"]
pw = pwd.getpwnam(target_user)
if os.geteuid() == 0 and pw.pw_uid != 0:
    os.setgroups([])
    os.setegid(pw.pw_gid)
    os.seteuid(pw.pw_uid)

dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
home_fd = None
ssh_fd = None
try:
    try:
        home_fd = os.open(home_dir, dir_flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            print("unsafe:home_symlink")
            raise SystemExit(0)
        raise

    try:
        ssh_fd = os.open(".ssh", dir_flags, dir_fd=home_fd)
    except FileNotFoundError:
        print("missing")
        raise SystemExit(0)
    except NotADirectoryError:
        print("unsafe:ssh_not_dir")
        raise SystemExit(0)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            print("unsafe:ssh_symlink")
            raise SystemExit(0)
        raise

    try:
        auth_fd = os.open(
            "authorized_keys",
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=ssh_fd,
        )
    except FileNotFoundError:
        print("missing")
        raise SystemExit(0)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            print("unsafe:authorized_keys_symlink")
            raise SystemExit(0)
        raise

    try:
        st = os.fstat(auth_fd)
        if not stat.S_ISREG(st.st_mode):
            print("unsafe:authorized_keys_not_regular")
            raise SystemExit(0)
    finally:
        os.close(auth_fd)

    print("exists")
finally:
    if ssh_fd is not None:
        try:
            os.close(ssh_fd)
        except OSError:
            pass
    if home_fd is not None:
        try:
            os.close(home_fd)
        except OSError:
            pass
PY
  }

  local target_status=""
  target_status=$(_ssh_import_inspect_target) || {
    log_error "Failed to inspect SSH directory for $target_user"
    return 1
  }
  if [[ "$target_status" == unsafe:* ]]; then
    log_error "Refusing SSH key import for $target_user: unsafe path (${target_status#unsafe:})"
    return 1
  fi

  local backup_prepared=0
  _ssh_import_prepare_backup() {
    (( backup_prepared == 1 )) && return 0
    if [[ "$target_status" == "exists" ]]; then
      if [[ ! -L "$authorized" && -f "$authorized" ]]; then
        backup_file "$authorized"
      fi
    else
      record_created "$authorized"
    fi
    backup_prepared=1
  }

  local tmp_keys _quoted_tmp=""
  tmp_keys=$(mktemp) || { log_error "ssh_import: mktemp failed"; return 1; }
  printf -v _quoted_tmp '%q' "$tmp_keys"
  # Clean up on any return path (including Ctrl-C mid-download) so a
  # curl aborted mid-flight doesn't leave /tmp/tmp.XXXXX behind with
  # partial key material. Explicit `rm -f "$tmp_keys"` calls on the
  # happy paths below are kept; RETURN catches the error paths too.
  # shellcheck disable=SC2064  # path is shell-quoted via printf %q at trap setup
  trap "rm -f -- ${_quoted_tmp}" RETURN
  local imported=0
  # Key imports use the shared download security policy (pi_curl_secure in
  # lib/util/apt.sh): HTTPS-only (we already reject non-https for
  # --ssh-import-url above), bounded redirects, TLS 1.2+, retry-with-
  # backoff. We pass --max-time 60 per call (tighter than the default) and
  # --max-filesize to cap the key payload.

  # Cap on downloaded key file size (128 KiB). A legitimate GitHub .keys
  # response is a few KiB at most; anything larger is either a mistake
  # or an attempt to wedge the box.
  local _max_keys_bytes=131072

  # Allowlist of acceptable key types. Rejects ssh-dss (DSA, deprecated),
  # ssh-rsa1 (SSH-1 RSA), and anything we don't recognise. This is the
  # modern OpenSSH set.
  local _allowed_key_types='ssh-ed25519,ssh-rsa,ssh-ecdsa,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com'

  # Validate and merge keys from a downloaded file into authorized_keys.
  # Reads and validates KEYS_FILE first, then permanently drops privileges
  # to TARGET_USER and walks HOME_DIR -> .ssh -> authorized_keys using
  # dir_fd + O_NOFOLLOW + atomic O_CREAT|O_EXCL|O_NOFOLLOW replacement.
  _ssh_import_merge_keys() {
    local keys_file=$1 src_label=$2
    KEYS_FILE="$keys_file" HOME_DIR="$home_dir" TARGET_USER="$target_user" \
    SRC="$src_label" ALLOWED_TYPES="$_allowed_key_types" run_python <<'PY'
import base64
import errno
import os
import pwd
import secrets
import stat
import sys
from pathlib import Path

allowed = {t.strip() for t in os.environ["ALLOWED_TYPES"].split(",") if t.strip()}
keys_path = Path(os.environ["KEYS_FILE"])
home_dir = os.environ["HOME_DIR"]
target_user = os.environ["TARGET_USER"]
src_label = os.environ["SRC"]

# Read downloaded keys BEFORE dropping privileges (tmp_keys is 0600 root).
raw = keys_path.read_text(encoding="utf-8", errors="replace")
lines = raw.splitlines()

# A legitimate .keys listing has at most a few dozen entries; cap to
# stop a hostile source from filling authorized_keys with garbage.
MAX_KEYS = 50
# Individual key lines should be well under 16 KiB. ssh-rsa 16384 is
# ~3 KiB base64; this is generous.
MAX_LINE = 16384

candidates = []
for lineno, raw_line in enumerate(lines, start=1):
    line = raw_line.strip()
    if not line or line.startswith("#"):
        continue
    if len(raw_line) > MAX_LINE:
        print(f"reject: line {lineno} exceeds {MAX_LINE} bytes", file=sys.stderr)
        sys.exit(2)
    parts = line.split()
    # A valid public key line is "<type> <base64-blob> [comment...]"
    # OpenSSH also accepts leading option lists ("from=..., no-pty ssh-...").
    # We reject option-lists — this importer only supports plain key lines.
    if len(parts) < 2:
        print(f"reject: line {lineno} does not look like a public key", file=sys.stderr)
        sys.exit(2)
    key_type = parts[0]
    if key_type not in allowed:
        print(f"reject: line {lineno} uses disallowed key type '{key_type}'", file=sys.stderr)
        sys.exit(2)
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except Exception:
        print(f"reject: line {lineno} has non-base64 key material", file=sys.stderr)
        sys.exit(2)
    if len(blob) < 32 or len(blob) > 8192:
        print(f"reject: line {lineno} key material has suspicious size ({len(blob)} bytes)", file=sys.stderr)
        sys.exit(2)
    # The blob's first 4-byte length-prefixed string must match the
    # declared key type (OpenSSH SSH2 wire format). This catches
    # type-vs-blob mismatches (e.g. tampered exports).
    name_len = int.from_bytes(blob[:4], "big")
    if name_len <= 0 or name_len > 128 or 4 + name_len >= len(blob):
        print(f"reject: line {lineno} malformed blob prefix", file=sys.stderr)
        sys.exit(2)
    declared = blob[4:4 + name_len].decode("ascii", errors="replace")
    if declared != key_type and not (
        key_type.startswith("ecdsa") and declared.startswith("ecdsa")
    ) and not (
        key_type.startswith("sk-") and declared == key_type.split("@", 1)[0]
    ):
        print(f"reject: line {lineno} declares '{key_type}' but blob names '{declared}'", file=sys.stderr)
        sys.exit(2)
    candidates.append(line)

if not candidates:
    print("reject: no valid public keys found", file=sys.stderr)
    sys.exit(2)

if len(candidates) > MAX_KEYS:
    print(f"reject: {len(candidates)} keys exceeds maximum of {MAX_KEYS}", file=sys.stderr)
    sys.exit(2)

# Drop privileges permanently before touching $home_dir/.ssh.
pw = pwd.getpwnam(target_user)
if os.geteuid() == 0 and pw.pw_uid != 0:
    os.setgroups([])
    os.setegid(pw.pw_gid)
    os.seteuid(pw.pw_uid)

dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
home_fd = None
ssh_fd = None
try:
    try:
        home_fd = os.open(home_dir, dir_flags)
    except OSError as exc:
        print(f"refused: cannot open home directory safely ({exc})", file=sys.stderr)
        sys.exit(3)

    try:
        os.mkdir(".ssh", 0o700, dir_fd=home_fd)
    except FileExistsError:
        pass

    try:
        ssh_fd = os.open(".ssh", dir_flags, dir_fd=home_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            print("refused: ~/.ssh is a symlink", file=sys.stderr)
        else:
            print(f"refused: cannot open ~/.ssh safely ({exc})", file=sys.stderr)
        sys.exit(3)

    os.fchmod(ssh_fd, 0o700)

    existing_text = ""
    auth_existed = False
    try:
        auth_fd = os.open(
            "authorized_keys",
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=ssh_fd,
        )
    except FileNotFoundError:
        auth_fd = None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            print("refused: authorized_keys is a symlink", file=sys.stderr)
        else:
            print(f"refused: cannot open authorized_keys safely ({exc})", file=sys.stderr)
        sys.exit(3)

    if auth_fd is not None:
        st = os.fstat(auth_fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(auth_fd)
            print("refused: authorized_keys is not a regular file", file=sys.stderr)
            sys.exit(3)
        auth_existed = True
        os.fchmod(auth_fd, 0o600)
        with os.fdopen(auth_fd, "r", encoding="utf-8", errors="replace") as fh:
            existing_text = fh.read()

    existing = set()
    for line in existing_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        matched = False
        for idx, tok in enumerate(parts[:-1]):
            if tok in allowed or tok.startswith(("ssh-", "ecdsa-sha2-", "sk-")):
                existing.add((tok, parts[idx + 1]))
                matched = True
                break
        if not matched and len(parts) >= 2:
            existing.add((parts[0], parts[1]))

    added = []
    for key in candidates:
        parts = key.split()
        marker = (parts[0], parts[1])
        if marker in existing:
            continue
        added.append(key)
        existing.add(marker)

    if added or not auth_existed:
        chunks = []
        if existing_text:
            chunks.append(existing_text)
            if not existing_text.endswith("\n"):
                chunks.append("\n")
        if added:
            chunks.append(f"\n# pi-optimiser import: {src_label}\n")
            for k in added:
                chunks.append(k + "\n")
        payload = "".join(chunks).encode("utf-8")

        tmp_name = None
        tmp_fd = None
        for _ in range(16):
            candidate = f".authorized_keys.{secrets.token_hex(8)}.tmp"
            try:
                tmp_fd = os.open(
                    candidate,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o600,
                    dir_fd=ssh_fd,
                )
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        if tmp_fd is None or tmp_name is None:
            print("error: unable to create temporary authorized_keys file", file=sys.stderr)
            sys.exit(3)

        try:
            with os.fdopen(tmp_fd, "wb") as fh:
                fh.write(payload)
                fh.flush()
                os.fchmod(fh.fileno(), 0o600)
                os.fsync(fh.fileno())
            os.replace(tmp_name, "authorized_keys", src_dir_fd=ssh_fd, dst_dir_fd=ssh_fd)
            tmp_name = None
            try:
                os.fsync(ssh_fd)
            except OSError:
                pass
        finally:
            if tmp_name is not None:
                try:
                    os.unlink(tmp_name, dir_fd=ssh_fd)
                except OSError:
                    pass

    print(len(added))
finally:
    if ssh_fd is not None:
        try:
            os.close(ssh_fd)
        except OSError:
            pass
    if home_fd is not None:
        try:
            os.close(home_fd)
        except OSError:
            pass
PY
  }

  if [[ -n "$SSH_IMPORT_GITHUB" ]]; then
    if ! validate_github_handle "$SSH_IMPORT_GITHUB"; then
      log_error "--ssh-import-github: '$SSH_IMPORT_GITHUB' is not a valid GitHub handle"
      rm -f -- "$tmp_keys"
      return 1
    fi
    local gh_url="https://github.com/${SSH_IMPORT_GITHUB}.keys"
    if pi_curl_secure --max-time 60 --max-filesize "$_max_keys_bytes" "$gh_url" -o "$tmp_keys" \
       && [[ -s "$tmp_keys" ]]; then
      _ssh_import_prepare_backup
      if _ssh_import_merge_keys "$tmp_keys" "github:$SSH_IMPORT_GITHUB" >/dev/null; then
        imported=1
        log_info "Imported SSH keys from $gh_url into $authorized"
      else
        log_warn "Rejected GitHub keys from $gh_url (validation failed; nothing written)"
      fi
    else
      log_warn "Failed to fetch GitHub keys from $gh_url"
    fi
  fi

  if [[ -n "$SSH_IMPORT_URL" ]]; then
    # Defense in depth: the CLI parser runs validate_https_url on --ssh-import-url,
    # but the YAML/TUI paths may also populate SSH_IMPORT_URL. Re-check here so
    # a crafted config file can't smuggle whitespace, control chars, shell
    # metacharacters, or user:pass@host credentials past the final curl.
    if ! validate_https_url "$SSH_IMPORT_URL"; then
      log_error "--ssh-import-url: URL failed strict https validation"
      rm -f -- "$tmp_keys"
      return 1
    fi
    if pi_curl_secure --max-time 60 --max-filesize "$_max_keys_bytes" "$SSH_IMPORT_URL" -o "$tmp_keys" \
       && [[ -s "$tmp_keys" ]]; then
      _ssh_import_prepare_backup
      if _ssh_import_merge_keys "$tmp_keys" "url:$SSH_IMPORT_URL" >/dev/null; then
        imported=1
        log_info "Imported SSH keys from $SSH_IMPORT_URL into $authorized"
      else
        log_warn "Rejected keys from $SSH_IMPORT_URL (validation failed; nothing written)"
      fi
    else
      log_warn "Failed to fetch keys from $SSH_IMPORT_URL"
    fi
  fi

  rm -f -- "$tmp_keys"

  if [[ $imported -eq 0 ]]; then
    pi_skip_reason "no keys imported"
    return 2
  fi
  write_json_field "$CONFIG_OPTIMISER_STATE" "ssh.keys_imported_for" "$target_user"
}
