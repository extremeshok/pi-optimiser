# ======================================================================
# lib/util/log.sh — logging primitives
#
# Functions: init_logging, log_info, log_warn, log_error, log_with_level,
#            log_sanitize, on_err
# Globals (read):  LOG_FILE, CURRENT_TASK
# Globals (write): none
# ======================================================================

# Ensure log file exists and has correct permissions. 0640 root:adm is
# the Debian-logger convention: readable by members of adm (journalctl,
# log-checking sysadmins) but not world-readable. Fall back to 0600
# root:root when group adm does not exist (non-Debian hosts).
init_logging() {
  local log_dir
  log_dir=$(dirname "$LOG_FILE")
  if [[ -L "$LOG_FILE" ]]; then
    echo "pi-optimiser: refusing to log to symlink $LOG_FILE" >&2
    return 0
  fi
  if [[ ! -d "$log_dir" ]]; then
    install -d -m 0755 "$log_dir" 2>/dev/null || mkdir -p "$log_dir"
  fi
  if [[ ! -e "$LOG_FILE" ]]; then
    if getent group adm >/dev/null 2>&1; then
      install -o root -g adm -m 0640 /dev/null "$LOG_FILE" 2>/dev/null \
        || install -o root -g root -m 0600 /dev/null "$LOG_FILE" 2>/dev/null || true
    else
      install -o root -g root -m 0600 /dev/null "$LOG_FILE" 2>/dev/null || true
    fi
  elif [[ -f "$LOG_FILE" && ! -L "$LOG_FILE" ]]; then
    if getent group adm >/dev/null 2>&1; then
      chown root:adm "$LOG_FILE" 2>/dev/null || true
      chmod 0640 "$LOG_FILE" 2>/dev/null || true
    else
      chown root:root "$LOG_FILE" 2>/dev/null || true
      chmod 0600 "$LOG_FILE" 2>/dev/null || true
    fi
  fi
}

# Strip control characters that could be used to inject fake log lines
# or smuggle ANSI escape sequences through the log file.
#
# Threats this defends against:
#  - Log injection: `--hostname "pi\nrogue line"` would otherwise land
#    as two separate timestamped entries.
#  - CSI/OSC escape abuse: a log-viewer `cat`/`less` could be tricked
#    into hiding lines or rewriting the terminal title.
#  - Carriage returns: overwrite the current line, hiding content.
#
# Strips: CR, LF, NUL, BEL, ESC, and all C0 controls except TAB; also
# drops CSI (ESC [ …) and OSC (ESC ] …) sequences entirely.
#
# Called implicitly by log_with_level() for every argument so callers
# don't have to remember. Direct use is still supported for places that
# compose a message out of multiple variables before calling log_info.
log_sanitize() {
  local in=$*
  # Replace CR/LF whitespace first with a visible marker.
  in=${in//$'\r\n'/ | }
  in=${in//$'\n'/ | }
  in=${in//$'\r'/ | }
  # Fast path: printable characters (plus TAB) need no external tools.
  local _no_tab=${in//$'\t'/}
  if [[ "$_no_tab" =~ ^[[:print:]]*$ ]]; then
    printf '%s' "$in"
    return 0
  fi
  # Slow path: single-pass byte-oriented state machine strips 7-bit ANSI
  # CSI/OSC/ESC, UTF-8 C1 CSI/OSC/controls (\xc2[\x80-\x9f]), raw 8-bit
  # C1 CSI/OSC/controls (\x80-\x9f), and remaining C0/DEL (except TAB)
  # while keeping valid printable UTF-8 sequences intact.
  printf '%s\n' "$in" | LC_ALL=C awk '
    {
      s = $0
      n = length(s)
      out = ""
      i = 1
      while (i <= n) {
        c = substr(s, i, 1)
        if (c == "\033") {
          if (i + 1 <= n) {
            nxt = substr(s, i + 1, 1)
            if (nxt == "[") {
              i += 2
              while (i <= n && substr(s, i, 1) >= "0" && substr(s, i, 1) <= "?") i++
              while (i <= n && substr(s, i, 1) >= " " && substr(s, i, 1) <= "/") i++
              if (i <= n && substr(s, i, 1) >= "@" && substr(s, i, 1) <= "~") i++
              continue
            }
            if (nxt == "]") {
              i += 2
              while (i <= n) {
                ch = substr(s, i, 1)
                if (ch == "\007" || ch == "\234") { i++; break }
                if (ch == "\033" && i + 1 <= n && substr(s, i + 1, 1) == "\\") { i += 2; break }
                if (ch == "\302" && i + 1 <= n && substr(s, i + 1, 1) == "\234") { i += 2; break }
                i++
              }
              continue
            }
            if (nxt >= "@" && nxt <= "_") {
              i += 2; continue
            }
          }
          i++; continue
        }
        if (c >= "\302" && c <= "\337" && i + 1 <= n) {
          c2 = substr(s, i + 1, 1)
          if (c2 >= "\200" && c2 <= "\277") {
            if (c == "\302" && c2 == "\233") {
              i += 2
              while (i <= n && substr(s, i, 1) >= "0" && substr(s, i, 1) <= "?") i++
              while (i <= n && substr(s, i, 1) >= " " && substr(s, i, 1) <= "/") i++
              if (i <= n && substr(s, i, 1) >= "@" && substr(s, i, 1) <= "~") i++
              continue
            }
            if (c == "\302" && c2 == "\235") {
              i += 2
              while (i <= n) {
                ch = substr(s, i, 1)
                if (ch == "\007" || ch == "\234") { i++; break }
                if (ch == "\033" && i + 1 <= n && substr(s, i + 1, 1) == "\\") { i += 2; break }
                if (ch == "\302" && i + 1 <= n && substr(s, i + 1, 1) == "\234") { i += 2; break }
                i++
              }
              continue
            }
            if (c == "\302" && c2 <= "\237") {
              i += 2; continue
            }
            out = out c c2; i += 2; continue
          }
        }
        if (c >= "\340" && c <= "\357" && i + 2 <= n) {
          c2 = substr(s, i + 1, 1); c3 = substr(s, i + 2, 1)
          if (c2 >= "\200" && c2 <= "\277" && c3 >= "\200" && c3 <= "\277") {
            out = out c c2 c3; i += 3; continue
          }
        }
        if (c >= "\360" && c <= "\364" && i + 3 <= n) {
          c2 = substr(s, i + 1, 1); c3 = substr(s, i + 2, 1); c4 = substr(s, i + 3, 1)
          if (c2 >= "\200" && c2 <= "\277" && c3 >= "\200" && c3 <= "\277" && c4 >= "\200" && c4 <= "\277") {
            out = out c c2 c3 c4; i += 4; continue
          }
        }
        if (c == "\233") {
          i++
          while (i <= n && substr(s, i, 1) >= "0" && substr(s, i, 1) <= "?") i++
          while (i <= n && substr(s, i, 1) >= " " && substr(s, i, 1) <= "/") i++
          if (i <= n && substr(s, i, 1) >= "@" && substr(s, i, 1) <= "~") i++
          continue
        }
        if (c == "\235") {
          i++
          while (i <= n) {
            ch = substr(s, i, 1)
            if (ch == "\007" || ch == "\234") { i++; break }
            if (ch == "\033" && i + 1 <= n && substr(s, i + 1, 1) == "\\") { i += 2; break }
            if (ch == "\302" && i + 1 <= n && substr(s, i + 1, 1) == "\234") { i += 2; break }
            i++
          }
          continue
        }
        if ((c < "\040" && c != "\011") || c == "\177" || (c >= "\200" && c <= "\237")) {
          i++; continue
        }
        out = out c
        i++
      }
      printf "%s", out
    }
  '
}

# Write a log message with level tag to stdout and log file. The
# log-file append is best-effort — non-root invocations (--version,
# --help, etc.) can't write to /var/log/pi-optimiser.log but must not
# leak a "Permission denied" error to the user.
#
# Every message is passed through log_sanitize so user-supplied values
# (hostnames, URLs, error output) cannot inject newlines or ANSI
# escape codes into the log.
#
# When PI_OUTPUT_JSON=1, all log lines go to stderr so stdout is a
# clean JSON stream for `--status --output json`, `--report --output
# json`, `--check-update --output json`, etc.
log_with_level() {
  local level=$1
  shift
  local timestamp message raw
  # RFC3339 timestamp (ISO-8601 profile) so log aggregators and `date -d`
  # can round-trip every line. Prefer GNU date's `%:z` (colon offset,
  # e.g. `+01:00`) when available; fall back to `%z` (`+0100`) on BSD
  # date, which is still a valid RFC3339 profile for tooling we target.
  # Run the GNU probe once per process via a cached global.
  if [[ -z "${_PI_DATE_HAS_COLON_TZ:-}" ]]; then
    # GNU date returns e.g. `+01:00` / `-05:30`; BSD date emits the
    # literal string `:z`. Accept only offsets that start with `+`/`-`
    # and contain a `:` — that shape is GNU-specific.
    local _probe
    _probe=$(date +'%:z' 2>/dev/null)
    if [[ $_probe =~ ^[+-][0-9]{2}:[0-9]{2}$ ]]; then
      _PI_DATE_HAS_COLON_TZ=1
    else
      _PI_DATE_HAS_COLON_TZ=0
    fi
  fi
  if (( _PI_DATE_HAS_COLON_TZ == 1 )); then
    timestamp=$(date +'%Y-%m-%dT%H:%M:%S%:z')
  else
    timestamp=$(date +'%Y-%m-%dT%H:%M:%S%z')
  fi
  raw=$(log_sanitize "$*")
  message="$timestamp [$level] $raw"
  if [[ "$level" == "ERROR" || ${PI_OUTPUT_JSON:-0} -eq 1 ]]; then
    echo "$message" >&2
  else
    echo "$message"
  fi
  if [[ -L "$LOG_FILE" ]]; then
    if [[ -z "${_PI_LOG_SYMLINK_WARNED:-}" ]]; then
      echo "pi-optimiser: refusing to write to symlink log file $LOG_FILE" >&2
      _PI_LOG_SYMLINK_WARNED=1
    fi
  elif [[ -f "$LOG_FILE" && -w "$LOG_FILE" ]]; then
    echo "$message" >> "$LOG_FILE" 2>/dev/null || true
  elif [[ ! -e "$LOG_FILE" && -w "$(dirname "$LOG_FILE")" ]]; then
    if getent group adm >/dev/null 2>&1; then
      install -o root -g adm -m 0640 /dev/null "$LOG_FILE" 2>/dev/null \
        || install -m 0600 /dev/null "$LOG_FILE" 2>/dev/null || true
    else
      install -m 0600 /dev/null "$LOG_FILE" 2>/dev/null || true
    fi
    if [[ -f "$LOG_FILE" && ! -L "$LOG_FILE" && -w "$LOG_FILE" ]]; then
      echo "$message" >> "$LOG_FILE" 2>/dev/null || true
    fi
  fi
}

log_info()  { log_with_level INFO  "$@"; }
log_warn()  { log_with_level WARN  "$@"; }
log_error() { log_with_level ERROR "$@"; }

# Trap handler to log task failures with line numbers.
on_err() {
  local exit_code=$1
  local line_no=$2
  log_error "Failure (code=$exit_code) while running task '${CURRENT_TASK:-<startup>}' at line $line_no"
}
