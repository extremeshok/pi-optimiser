# ======================================================================
# lib/features/update.sh — self-update against the GitHub repo
#
# Functions: pi_check_update, pi_self_update,
#            pi_enable_update_timer, pi_disable_update_timer,
#            pi_update_verify_signature
#
# Update model (v1): download the tarball at the configured ref, stage
# a new release dir alongside the current one, verify it parses, then
# flip /opt/pi-optimiser/current via an atomic rename. Keeps N=2 old
# releases for --rollback.
#
# Ref resolution (environment or built-in default):
#   PI_OPTIMISER_REF   — branch/tag/commit to track (default: master)
#   PI_OPTIMISER_REPO  — owner/name on github.com (default: extremeshok/pi-optimiser)
#
# Integrity posture: TLS from GitHub + optional minisign verification
# (--require-signature). No implicit update path runs without an
# explicit --update or the opt-in timer.
# ======================================================================

PI_OPTIMISER_REPO_DEFAULT="extremeshok/pi-optimiser"
PI_OPTIMISER_REF_DEFAULT="master"
PI_UPDATE_TIMER_UNIT="pi-optimiser-update.timer"
PI_UPDATE_SERVICE_UNIT="pi-optimiser-update.service"
PI_UPDATE_SIG_PUBKEY="${PI_OPTIMISER_PUBKEY:-/etc/pi-optimiser/trusted.pub}"

# Matches install.sh — `-q` MUST stay first so ~/.curlrc is ignored even
# under `sudo -E`. Reject plaintext redirects, bound redirects/timeouts,
# and enforce TLS 1.2+.
PI_UPDATE_CURL_OPTS=(
  -q
  --fail --silent --show-error --location
  --proto '=https' --proto-redir '=https'
  --max-redirs 5
  --connect-timeout 15 --max-time 300
  --tlsv1.2
  --retry 3 --retry-delay 2 --retry-connrefused
)

_pi_update_validate_abs_path() {
  local p=${1:-}
  [[ -n "$p" && "$p" == /* && "$p" != "/" ]] || return 1
  [[ "$p" != *[[:space:][:cntrl:]]* ]] || return 1
  [[ "$p" != *"/../"* && "$p" != */.. && "$p" != "/.." ]] || return 1
  [[ "$p" =~ ^(/[A-Za-z0-9._+-]+)+$ ]] || return 1
}

# Pre-scan a downloaded release tarball before extraction (fail-closed).
# Rejects absolute paths, parent traversal, hardlinks, device nodes,
# FIFOs, SUID/SGID mode bits, and escaping symlinks.
_pi_update_prescan_tarball() {
  local archive=$1
  local bad="" scan_rc=0
  bad=$(ARCHIVE="$archive" run_python <<'PY'
import os, posixpath, tarfile

archive = os.environ["ARCHIVE"]
seen_symlinks = set()

with tarfile.open(archive, "r:gz") as tf:
    for m in tf.getmembers():
        raw_name = m.name
        if "\x00" in raw_name:
            print(f"path:{raw_name}")
            raise SystemExit(1)
        name = raw_name
        while name.startswith("./"):
            name = name[2:]
        name = name.rstrip("/")
        if not name or name == ".":
            continue
        if name.startswith("/") or ".." in name.split("/"):
            print(f"path:{raw_name}")
            raise SystemExit(1)
        norm = posixpath.normpath(name)
        if norm == ".." or norm.startswith("../"):
            print(f"path:{raw_name}")
            raise SystemExit(1)
        if m.islnk() or m.isdev() or m.ischr() or m.isblk() or m.isfifo():
            print(f"type:{raw_name}")
            raise SystemExit(1)
        if not (m.isfile() or m.isdir() or m.issym()):
            print(f"type:{raw_name}")
            raise SystemExit(1)
        if (m.mode & 0o6000) != 0:
            print(f"mode:{raw_name}:{oct(m.mode)}")
            raise SystemExit(1)
        check_p = posixpath.dirname(norm)
        while check_p and check_p != ".":
            if check_p in seen_symlinks:
                print(f"symtraverse:{raw_name}")
                raise SystemExit(1)
            check_p = posixpath.dirname(check_p)
        if m.issym():
            target = (m.linkname or "").strip()
            if not target or target.startswith("/") or "\x00" in target:
                print(f"link:{raw_name}->{m.linkname}")
                raise SystemExit(1)
            resolved = posixpath.normpath(posixpath.join(posixpath.dirname(norm), target))
            if resolved == ".." or resolved.startswith("../"):
                print(f"link:{raw_name}->{m.linkname}")
                raise SystemExit(1)
            seen_symlinks.add(norm)
PY
  ) || scan_rc=$?
  if [[ $scan_rc -ne 0 || -n "$bad" ]]; then
    log_error "Release tarball rejected by pre-scan: ${bad:-rc=$scan_rc}"
    return 1
  fi
  return 0
}

_pi_update_write_static_logrotate() {
  if [[ ! -d /etc/logrotate.d || -L /etc/logrotate.d/pi-optimiser ]]; then
    return 0
  fi
  local tmp_lr
  tmp_lr=$(mktemp /etc/logrotate.d/.pi-optimiser.XXXXXX 2>/dev/null) || return 0
  cat <<'LOGROTATE' > "$tmp_lr"
/var/log/pi-optimiser.log {
    weekly
    rotate 7
    compress
    delaycompress
    missingok
    notifempty
    create 0640 root adm
    su root root
}
LOGROTATE
  chmod 0644 "$tmp_lr" 2>/dev/null || true
  mv -f -- "$tmp_lr" /etc/logrotate.d/pi-optimiser 2>/dev/null || rm -f -- "$tmp_lr"
}

# Resolve the commit SHA at the configured ref via the GitHub API.
# Prints the 40-char hash on stdout. Returns non-zero on any failure.
pi_update_remote_sha() {
  local repo=${PI_OPTIMISER_REPO:-$PI_OPTIMISER_REPO_DEFAULT}
  local ref=${PI_OPTIMISER_REF:-$PI_OPTIMISER_REF_DEFAULT}
  if ! validate_github_repo "$repo"; then
    log_error "Invalid PI_OPTIMISER_REPO '$repo' (expected owner/name)"
    return 1
  fi
  if ! validate_git_ref "$ref"; then
    log_error "Invalid PI_OPTIMISER_REF '$ref'"
    return 1
  fi
  local url="https://api.github.com/repos/${repo}/commits/${ref}"
  local body
  body=$(mktemp)
  if ! curl "${PI_UPDATE_CURL_OPTS[@]}" -H 'Accept: application/vnd.github+json' "$url" -o "$body" 2>/dev/null; then
    rm -f "$body"
    return 1
  fi
  local sha
  sha=$(GH_BODY="$body" run_python <<'PY' || echo ""
import json, os, sys
try:
    with open(os.environ["GH_BODY"]) as fh:
        data = json.load(fh)
except Exception:
    sys.exit(1)
v = data.get("sha")
if not v:
    sys.exit(1)
print(v)
PY
  )
  rm -f "$body"
  if [[ -z "$sha" ]]; then
    return 1
  fi
  if ! validate_commit_sha "$sha"; then
    log_error "Remote returned an invalid commit SHA"
    return 1
  fi
  echo "$sha"
}

# Last-installed commit SHA, from state (CONFIG_OPTIMISER_STATE).
pi_update_installed_sha() {
  read_json_field "$CONFIG_OPTIMISER_STATE" "update.commit_sha" 2>/dev/null || echo ""
}

# --check-update: show whether a newer commit exists on the remote ref.
pi_check_update() {
  if [[ ${NETWORK_AVAILABLE:-1} -eq 0 ]]; then
    log_error "Network unavailable; cannot check for updates"
    return 1
  fi
  local remote installed
  remote=$(pi_update_remote_sha) || {
    log_error "Failed to resolve remote commit SHA"
    return 1
  }
  installed=$(pi_update_installed_sha)
  local ref=${PI_OPTIMISER_REF:-$PI_OPTIMISER_REF_DEFAULT}
  if [[ ${PI_OUTPUT_JSON:-0} -eq 1 ]]; then
    PI_REMOTE="$remote" PI_INSTALLED="$installed" PI_REF="$ref" run_python <<'PY'
import json, os, sys
out = {
    "ref": os.environ["PI_REF"],
    "remote_sha": os.environ["PI_REMOTE"],
    "installed_sha": os.environ["PI_INSTALLED"] or None,
    "update_available": os.environ["PI_REMOTE"] != os.environ["PI_INSTALLED"],
}
json.dump(out, sys.stdout, indent=2, sort_keys=True)
sys.stdout.write("\n")
PY
    if [[ -z "$installed" || "$installed" != "$remote" ]]; then
      return 10
    fi
    return 0
  fi
  echo "Ref:           $ref"
  echo "Remote SHA:    $remote"
  echo "Installed SHA: ${installed:-<unknown>}"
  if [[ -z "$installed" || "$installed" != "$remote" ]]; then
    echo "Status:        UPDATE AVAILABLE"
    # Non-zero exit so scripts can `if ! pi-optimiser --check-update;
    # then pi-optimiser --update; fi` without parsing output.
    return 10
  fi
  echo "Status:        up to date"
  return 0
}

# --update: stage + swap + flip launcher.
pi_self_update() {
  if [[ ${PI_OPTIMISER_BUNDLED:-0} -eq 1 ]]; then
    log_error "--update isn't supported on the single-file bundle."
    log_error "Download the latest bundle from the release page, or run install.sh."
    return 1
  fi
  if [[ ${DRY_RUN:-0} -eq 1 ]]; then
    local _remote
    _remote=$(pi_update_remote_sha 2>/dev/null || echo "<unreachable>")
    log_info "[dry-run] would self-update to ${_remote} (ref: ${PI_OPTIMISER_REF:-$PI_OPTIMISER_REF_DEFAULT})"
    return 0
  fi
  if [[ ${NETWORK_AVAILABLE:-1} -eq 0 ]]; then
    log_error "Network unavailable; cannot self-update"
    return 1
  fi
  local repo=${PI_OPTIMISER_REPO:-$PI_OPTIMISER_REPO_DEFAULT}
  local ref=${PI_OPTIMISER_REF:-$PI_OPTIMISER_REF_DEFAULT}
  if ! validate_github_repo "$repo"; then
    log_error "Invalid PI_OPTIMISER_REPO '$repo' (expected owner/name)"
    return 1
  fi
  if ! validate_git_ref "$ref"; then
    log_error "Invalid PI_OPTIMISER_REF '$ref'"
    return 1
  fi
  local remote installed
  remote=$(pi_update_remote_sha) || { log_error "Failed to resolve remote SHA"; return 1; }
  installed=$(pi_update_installed_sha)
  if [[ -n "$installed" && "$installed" == "$remote" && ${FORCE:-0} -eq 0 ]]; then
    log_info "Already on $remote (ref: $ref); nothing to do. Pass --force to reinstall."
    return 0
  fi

  log_info "Updating to $remote (ref: $ref)"

  local prefix="${PI_PREFIX:-/opt/pi-optimiser}"
  prefix="${prefix%/}"
  if ! _pi_update_validate_abs_path "$prefix"; then
    log_error "Invalid PI_PREFIX '$prefix' (expected safe absolute path)"
    return 1
  fi
  local launcher="${PI_OPTIMISER_BIN:-/usr/local/sbin/pi-optimiser}"
  if ! _pi_update_validate_abs_path "$launcher"; then
    log_error "Invalid PI_OPTIMISER_BIN '$launcher' (expected safe absolute path)"
    return 1
  fi
  local staging="$prefix/.staging"
  local release_dir
  release_dir="$prefix/releases/update-$(date +%Y%m%d%H%M%S)-${remote:0:7}"
  # Defense in depth: refuse to rm -rf "" or rm -rf "/" if prefix or
  # the resulting staging path ever end up empty (e.g. PI_PREFIX="" or
  # an ENV clobbering accident). The :? expansion aborts the function
  # with a loud shell error rather than obliterating the filesystem.
  : "${staging:?BUG: staging path is empty}"
  if [[ "$staging" == "/" || "$staging" == "/*" ]]; then
    log_error "Refusing to rm -rf suspicious staging path: $staging"
    return 1
  fi
  rm -rf -- "$staging"
  mkdir -p "$staging" "$prefix/releases"
  # Clean staging on any return path so an interrupted download (Ctrl-C
  # mid-tarball, signal during extract) doesn't leave /opt/pi-optimiser/
  # .staging/ behind with a partial tree. Explicit `rm -rf "$staging"`
  # on the happy path below is kept; RETURN makes error paths safe too.
  local _rm_staging_cmd
  printf -v _rm_staging_cmd 'rm -rf -- %q' "$staging"
  # shellcheck disable=SC2064
  trap "$_rm_staging_cmd" RETURN

  local verified_bundle_only=0
  if [[ ${PI_REQUIRE_SIGNATURE:-0} -eq 1 ]]; then
    if [[ -L "$PI_UPDATE_SIG_PUBKEY" || ! -f "$PI_UPDATE_SIG_PUBKEY" ]]; then
      log_error "--require-signature: trusted public key missing or symlink at $PI_UPDATE_SIG_PUBKEY"
      return 1
    fi
    if ! command -v minisign >/dev/null 2>&1; then
      log_error "--require-signature: minisign binary not installed"
      return 1
    fi
    # Prefer a signed standalone release bundle for version tags so zero
    # unverified tarball / lib/*.sh files are ever extracted or executed.
    if [[ -z "${PI_OPTIMISER_SIG_URL:-}" && "$ref" =~ ^v[0-9]+\.[0-9]+\.[0-9]+.*$ ]]; then
      local bundle_url="https://github.com/${repo}/releases/download/${ref}/pi-optimiser-${ref}.sh"
      local bundle_sig_url="${bundle_url}.minisig"
      local bundle_path="$staging/pi-optimiser.sh"
      local bundle_sig="$staging/pi-optimiser.sh.minisig"
      if curl "${PI_UPDATE_CURL_OPTS[@]}" "$bundle_url" -o "$bundle_path" 2>/dev/null \
         && curl "${PI_UPDATE_CURL_OPTS[@]}" "$bundle_sig_url" -o "$bundle_sig" 2>/dev/null; then
        if ! pi_update_verify_signature "$bundle_path" "$bundle_sig"; then
          log_error "Bundle signature verification failed; aborting update"
          return 1
        fi
        if ! bash -n "$bundle_path"; then
          log_error "Signed release bundle fails bash -n; aborting update"
          return 1
        fi
        verified_bundle_only=1
      fi
    fi
  fi

  if [[ $verified_bundle_only -eq 1 ]]; then
    install -d -m 0755 "$release_dir"
    install -m 0755 "$staging/pi-optimiser.sh" "$release_dir/pi-optimiser.sh"
    _pi_update_write_static_logrotate
    if [[ -d /etc/bash_completion.d && -x "$release_dir/pi-optimiser.sh" ]]; then
      "$release_dir/pi-optimiser.sh" --completion bash \
        > /etc/bash_completion.d/pi-optimiser 2>/dev/null \
        || rm -f /etc/bash_completion.d/pi-optimiser
    fi
  else
    local tar_url="https://codeload.github.com/${repo}/tar.gz/${remote}"
    local tar_path="$staging/source.tgz"
    if ! curl "${PI_UPDATE_CURL_OPTS[@]}" "$tar_url" -o "$tar_path"; then
      log_error "Failed to download tarball $tar_url"
      return 1
    fi

    # When --require-signature is set, verify a detached minisign signature
    # over the ENTIRE downloaded tarball BEFORE extraction (never verify
    # only pi-optimiser.sh while installing unverified lib/*.sh files).
    if [[ ${PI_REQUIRE_SIGNATURE:-0} -eq 1 ]]; then
      local tar_sig_url="${PI_OPTIMISER_SIG_URL:-https://github.com/${repo}/releases/download/${ref}/pi-optimiser-${ref}.tar.gz.minisig}"
      if declare -F validate_https_url >/dev/null 2>&1 && ! validate_https_url "$tar_sig_url"; then
        log_error "--require-signature: invalid signature URL '$tar_sig_url'"
        return 1
      fi
      local tar_sig="$staging/source.tgz.minisig"
      if ! curl "${PI_UPDATE_CURL_OPTS[@]}" "$tar_sig_url" -o "$tar_sig" 2>/dev/null; then
        log_error "--require-signature: failed to download tarball signature $tar_sig_url; aborting"
        return 1
      fi
      if ! pi_update_verify_signature "$tar_path" "$tar_sig"; then
        log_error "Tarball signature verification failed; aborting update"
        return 1
      fi
    fi

    if ! _pi_update_prescan_tarball "$tar_path"; then
      return 1
    fi
    if ! tar -xzf "$tar_path" -C "$staging" --no-same-owner --no-same-permissions; then
      log_error "Tarball extraction failed"
      return 1
    fi
    # GitHub's tar extracts under <repo>-<ref-or-sha>/
    local src_root
    src_root=$(find "$staging" -maxdepth 1 -mindepth 1 -type d | head -n1)
    if [[ -z "$src_root" ]]; then
      log_error "Unexpected tarball layout"
      return 1
    fi

    # Static syntax check on the new script before swapping.
    if ! bash -n "$src_root/pi-optimiser.sh"; then
      log_error "Staged pi-optimiser.sh fails bash -n; aborting update"
      return 1
    fi

    mkdir -p "$release_dir"
    local item
    for item in pi-optimiser.sh lib scripts share install.sh README.md AGENTS.md LICENSE SECURITY.md; do
      [[ -e "$src_root/$item" && ! -L "$src_root/$item" ]] && cp -a "$src_root/$item" "$release_dir/"
    done
    chmod +x "$release_dir/pi-optimiser.sh" 2>/dev/null || true

    # Keep /etc/logrotate.d/pi-optimiser in sync with the shipped copy.
    if [[ -f "$release_dir/share/logrotate/pi-optimiser" \
          && ! -L "$release_dir/share/logrotate/pi-optimiser" \
          && ! -L /etc/logrotate.d/pi-optimiser ]]; then
      install -m 0644 "$release_dir/share/logrotate/pi-optimiser" \
        /etc/logrotate.d/pi-optimiser 2>/dev/null || true
    fi
    # Refresh bash completion so new flags introduced by this update are
    # suggested by TAB.
    if [[ -d /etc/bash_completion.d && -x "$release_dir/pi-optimiser.sh" ]]; then
      "$release_dir/pi-optimiser.sh" --completion bash \
        > /etc/bash_completion.d/pi-optimiser 2>/dev/null \
        || rm -f /etc/bash_completion.d/pi-optimiser
    fi
    # Regenerate man page if pandoc is present.
    if command -v pandoc >/dev/null 2>&1 \
        && [[ -f "$release_dir/share/man/pi-optimiser.8.md" \
              && ! -L "$release_dir/share/man/pi-optimiser.8.md" ]]; then
      mkdir -p /usr/local/share/man/man8
      pandoc -s -t man "$release_dir/share/man/pi-optimiser.8.md" \
        | gzip -9 > /usr/local/share/man/man8/pi-optimiser.8.gz 2>/dev/null \
        || rm -f /usr/local/share/man/man8/pi-optimiser.8.gz
    fi
  fi

  ln -sfn "$release_dir" "$prefix/current.new"
  mv -Tf "$prefix/current.new" "$prefix/current"

  mkdir -p "$(dirname "$launcher")"
  ln -sf "$prefix/current/pi-optimiser.sh" "$launcher"

  # Retain only the 2 most recent releases to keep SD space free.
  local releases_root="$prefix/releases"
  mapfile -t releases < <(ls -1t "$releases_root" 2>/dev/null)
  local keep=${PI_OPTIMISER_KEEP:-2}
  if (( ${#releases[@]} > keep )); then
    local stale
    for stale in "${releases[@]:$keep}"; do
      [[ -z "$stale" ]] && continue
      rm -rf -- "${releases_root:?}/${stale:?}"
    done
  fi

  : "${staging:?BUG: staging path is empty}"
  rm -rf -- "$staging"

  write_json_field "$CONFIG_OPTIMISER_STATE" "update.commit_sha" "$remote"
  write_json_field "$CONFIG_OPTIMISER_STATE" "update.applied_at" \
    "$(date --iso-8601=seconds 2>/dev/null || date '+%Y-%m-%dT%H:%M:%S')"
  write_json_field "$CONFIG_OPTIMISER_STATE" "update.ref" "$ref"
  log_info "Update complete → $release_dir"
  log_info "Next run from the launcher will pick up the new release."
}

# Minisign signature verification over an entire downloaded release
# artefact (standalone bundle or tarball). Missing key/signature ->
# non-zero return -> --require-signature bails hard.
pi_update_verify_signature() {
  local target_file=${1:-}
  local sig_file=${2:-"${target_file}.minisig"}
  if [[ -z "$target_file" || -L "$target_file" || ! -f "$target_file" ]]; then
    log_warn "--require-signature: verification target missing or symlink: $target_file"
    return 1
  fi
  if [[ -L "$sig_file" || ! -f "$sig_file" ]]; then
    log_warn "--require-signature: signature file missing or symlink: $sig_file"
    return 1
  fi
  if [[ -L "$PI_UPDATE_SIG_PUBKEY" || ! -f "$PI_UPDATE_SIG_PUBKEY" ]]; then
    log_warn "--require-signature: public key not found or symlink at $PI_UPDATE_SIG_PUBKEY"
    return 1
  fi
  if ! command -v minisign >/dev/null 2>&1; then
    log_warn "--require-signature: minisign binary not installed"
    return 1
  fi
  if minisign -V -p "$PI_UPDATE_SIG_PUBKEY" -x "$sig_file" -m "$target_file" >/dev/null 2>&1; then
    log_info "Signature verified for $(basename "$target_file") against $PI_UPDATE_SIG_PUBKEY"
    return 0
  fi
  return 1
}

# Install a systemd timer that runs `pi-optimiser --update --yes` on a
# daily cadence with randomized delay.
pi_enable_update_timer() {
  if [[ ${DRY_RUN:-0} -eq 1 ]]; then
    log_info "[dry-run] would install $PI_UPDATE_TIMER_UNIT (daily + 6h jitter)"
    return 0
  fi
  local launcher=${PI_OPTIMISER_BIN:-/usr/local/sbin/pi-optimiser}
  if ! _pi_update_validate_abs_path "$launcher"; then
    log_error "Invalid PI_OPTIMISER_BIN '$launcher' (expected safe absolute path)"
    return 1
  fi
  if [[ ! -x "$launcher" && ! -L "$launcher" ]]; then
    log_error "Launcher $launcher missing; run the installer first"
    return 1
  fi
  mkdir -p /etc/systemd/system
  # Hardening notes:
  #   - ProtectSystem=strict mounts the entire filesystem read-only.
  #     Explicitly grant ReadWritePaths= only for the paths pi_self_update
  #     updates (/opt/pi-optimiser, /usr/local/sbin, /etc/pi-optimiser,
  #     /etc/logrotate.d, /etc/bash_completion.d, /usr/local/share/man,
  #     /var/log, and /run/pi-optimiser). Optional paths use a leading '-'
  #     so systemd does not fail namespace setup on minimal systems.
  #   - RuntimeDirectory=pi-optimiser ensures /run/pi-optimiser (0700)
  #     exists for the flock lockfile.
  #   - ProtectHome=true, NoNewPrivileges=true, PrivateTmp=true.
  local _svc_unit="/etc/systemd/system/$PI_UPDATE_SERVICE_UNIT"
  local _tmr_unit="/etc/systemd/system/$PI_UPDATE_TIMER_UNIT"
  local _svc_body _tmr_body
  _svc_body=$(cat <<CFG
[Unit]
Description=pi-optimiser self-update (opt-in)
Documentation=https://github.com/extremeshok/pi-optimiser
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ExecStart=$launcher --update --yes --no-tui
SuccessExitStatus=0
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
RuntimeDirectory=pi-optimiser
RuntimeDirectoryMode=0700
ReadWritePaths=/opt/pi-optimiser /usr/local/sbin /etc/pi-optimiser -/etc/logrotate.d -/etc/bash_completion.d -/usr/local/share/man /var/log /run/pi-optimiser
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
CFG
  )
  _tmr_body=$(cat <<'CFG'
[Unit]
Description=pi-optimiser self-update timer (opt-in)
Documentation=https://github.com/extremeshok/pi-optimiser

[Timer]
OnBootSec=30min
OnCalendar=daily
RandomizedDelaySec=6h
Persistent=true

[Install]
WantedBy=timers.target
CFG
  )
  if declare -F write_systemd_unit >/dev/null 2>&1; then
    printf '%s\n' "$_svc_body" | write_systemd_unit "$_svc_unit" || return 1
    printf '%s\n' "$_tmr_body" | write_systemd_unit "$_tmr_unit" || return 1
  else
    printf '%s\n' "$_svc_body" | _pi_atomic_write "$_svc_unit" || return 1
    chmod 0644 "$_svc_unit" 2>/dev/null || true
    printf '%s\n' "$_tmr_body" | _pi_atomic_write "$_tmr_unit" || return 1
    chmod 0644 "$_tmr_unit" 2>/dev/null || true
  fi
  if declare -F pi_daemon_reload_now >/dev/null 2>&1; then
    pi_daemon_reload_now
  elif command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  if ! unit_exists "$PI_UPDATE_TIMER_UNIT" \
      || ! systemctl enable --now "$PI_UPDATE_TIMER_UNIT" >/dev/null 2>&1; then
    log_error "Failed to enable $PI_UPDATE_TIMER_UNIT"
    return 1
  fi
  log_info "Update timer enabled: $PI_UPDATE_TIMER_UNIT (daily + up to 6h jitter)"
}

pi_disable_update_timer() {
  if [[ ${DRY_RUN:-0} -eq 1 ]]; then
    log_info "[dry-run] would disable and remove $PI_UPDATE_TIMER_UNIT"
    return 0
  fi
  if unit_exists "$PI_UPDATE_TIMER_UNIT"; then
    systemctl disable --now "$PI_UPDATE_TIMER_UNIT" >/dev/null 2>&1 || true
  fi
  rm -f "/etc/systemd/system/$PI_UPDATE_TIMER_UNIT" \
        "/etc/systemd/system/$PI_UPDATE_SERVICE_UNIT"
  if declare -F pi_daemon_reload_now >/dev/null 2>&1; then
    pi_daemon_reload_now
  elif command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  log_info "Update timer disabled"
}
