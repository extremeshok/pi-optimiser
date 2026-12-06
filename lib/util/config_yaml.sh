# shellcheck disable=SC2034
# ======================================================================
# lib/util/config_yaml.sh — /etc/pi-optimiser/config.yaml round-trip
#
# Functions: pi_config_save, pi_config_load
#
# The YAML file is the persistent form of the CLI flag state, so TUI
# sessions can be re-played non-interactively with:
#   sudo pi-optimiser --config /etc/pi-optimiser/config.yaml --no-tui
# CLI flags always override on-disk values. Layout:
#   version: 1
#   profile: <name or custom>
#   integrations: { tailscale: bool, docker: bool, zram: {enabled, algo}, proxy_backend }
#   hardware: { overclock_conservative, pi5_fan_profile, ... }
#   security: { secure_ssh, ssh_import_github, ssh_import_url }
#   system:   { hostname, timezone, locale, keep_screen_blanking }
#   refresh:  { default_min_days, tasks: { task_id: days|manual|always } }
# ======================================================================

PI_CONFIG_DEFAULT="/etc/pi-optimiser/config.yaml"

pi_config_save() {
  local path=${1:-$PI_CONFIG_DEFAULT}
  local _frozen_ids=""
  if declare -p PI_FROZEN_TASKS >/dev/null 2>&1 && (( ${#PI_FROZEN_TASKS[@]} > 0 )); then
    _frozen_ids="${!PI_FROZEN_TASKS[*]}"
  fi
  local _refresh_task_pairs="" _refresh_task _refresh_value
  if declare -p PI_TASK_REFRESH_DAYS >/dev/null 2>&1; then
    for _refresh_task in "${!PI_TASK_REFRESH_DAYS[@]}"; do
      [[ -n "${PI_TASK_REFRESH_DAYS[$_refresh_task]:-}" ]] || continue
      _refresh_value=${PI_REFRESH_TASK_MIN_DAYS[$_refresh_task]:-${PI_TASK_REFRESH_DAYS[$_refresh_task]}}
      _refresh_task_pairs+="${_refresh_task}=${_refresh_value}"$'\n'
    done
  fi
  local _usb_gadget_mode="" _sudo_policy_mode=""
  if [[ ${USB_GADGET_DISABLE:-0} -eq 1 ]]; then
    _usb_gadget_mode="disable"
  elif [[ ${USB_GADGET_SET:-0} -eq 1 || ${USB_GADGET_ENABLE:-0} -eq 1 ]]; then
    _usb_gadget_mode="enable"
  fi
  if [[ ${SUDO_POLICY_PASSWORDLESS:-0} -eq 1 ]]; then
    _sudo_policy_mode="passwordless"
  elif [[ ${SUDO_POLICY_SET:-0} -eq 1 || ${SUDO_POLICY_REQUIRED:-0} -eq 1 ]]; then
    _sudo_policy_mode="password-required"
  fi
  mkdir -p "$(dirname "$path")"
  PI_CONFIG_PATH="$path" \
  PI_PROFILE_VAL="${PI_PROFILE:-custom}" \
  V_TAILSCALE="${INSTALL_TAILSCALE:-0}" \
  V_TAILSCALE_ROUTER_TUNE="${TAILSCALE_ROUTER_TUNE:-0}" \
  V_DOCKER="${INSTALL_DOCKER:-0}" \
  V_DOCKER_BUILDX="${DOCKER_BUILDX_MULTIARCH:-0}" \
  V_DOCKER_CGV2="${DOCKER_CGROUPV2:-0}" \
  V_WIREGUARD="${INSTALL_WIREGUARD:-0}" \
  V_ALLOW_BOTH_VPN="${ALLOW_BOTH_VPN:-0}" \
  V_ZRAM="${INSTALL_ZRAM:-0}" \
  V_ZRAM_ALGO="${ZRAM_ALGO_OVERRIDE:-}" \
  V_NODE_EXPORTER="${INSTALL_NODE_EXPORTER:-0}" \
  V_SMARTMON="${INSTALL_SMARTMONTOOLS:-0}" \
  V_CLI_MODERN="${INSTALL_CLI_MODERN:-0}" \
  V_NET_DIAG="${INSTALL_NET_DIAG:-0}" \
  V_DNS_CACHE="${ENABLE_DNS_CACHE:-0}" \
  V_PI_CONNECT="${INSTALL_PI_CONNECT:-0}" \
  V_HAILO="${INSTALL_HAILO:-0}" \
  V_HAILO_HW="${HAILO_HARDWARE:-auto}" \
  V_CHRONY="${INSTALL_CHRONY:-0}" \
  V_DISABLE_IPV6="${DISABLE_IPV6:-0}" \
  V_OMNIBAN="${INSTALL_OMNIBAN:-0}" \
  V_KIOSK_MONITOR="${INSTALL_KIOSK_MONITOR:-0}" \
  V_OC="${REQUEST_OC_CONSERVATIVE:-0}" \
  V_UNDERCLOCK="${REQUEST_UNDERCLOCK:-0}" \
  V_WATCHDOG="${INSTALL_WATCHDOG:-0}" \
  V_PI5FAN="${INSTALL_PI5_FAN_PROFILE:-0}" \
  V_PI5_FAN_MODE="${PI5_FAN_MODE:-}" \
  V_PI5_4K_PAGES="${PI5_4K_PAGES:-0}" \
  V_PI5_RTC_CHARGE="${PI5_RTC_CHARGE:-0}" \
  V_PSU_MAX_CURRENT="${PSU_MAX_CURRENT:-}" \
  V_USB_MAX_CURRENT="${USB_MAX_CURRENT:-0}" \
  V_PCIE_COMPAT="${PCIE_COMPAT:-}" \
  V_PCIE3="${INSTALL_PCIE_GEN3:-0}" \
  V_TEMP_LIMIT="${TEMP_LIMIT:-}" \
  V_TEMP_SOFT="${TEMP_SOFT_LIMIT:-}" \
  V_TURBO="${INITIAL_TURBO:-}" \
  V_WIFI="${WIFI_POWERSAVE_OFF:-0}" \
  V_DISBT="${DISABLE_BLUETOOTH:-0}" \
  V_QUIET_BOOT="${QUIET_BOOT:-0}" \
  V_DISABLE_LEDS="${DISABLE_LEDS:-0}" \
  V_NVME_TUNE="${NVME_TUNE:-0}" \
  V_NVME_BOOT="${NVME_BOOT:-0}" \
  V_PCIE_NO_ASPM="${PCIE_NO_ASPM:-0}" \
  V_HEADLESS_GPU="${HEADLESS_GPU_MEM:-0}" \
  V_HEADLESS_POWER_SAVE="${HEADLESS_POWER_SAVE:-0}" \
  V_DISABLE_WIFI="${DISABLE_WIFI:-0}" \
  V_WIFI_COUNTRY="${WIFI_COUNTRY:-}" \
  V_USB_UAS="${USB_UAS_QUIRKS:-0}" \
  V_USB_UAS_EXTRA="${USB_UAS_EXTRA:-}" \
  V_USB_GADGET_MODE="$_usb_gadget_mode" \
  V_FW_UPDATE="${FIRMWARE_UPDATE:-0}" \
  V_EEPROM="${EEPROM_UPDATE:-0}" \
  V_POWER_OFF_HALT="${POWER_OFF_HALT:-0}" \
  V_SECURE_SSH="${SECURE_SSH:-0}" \
  V_SSH_KEY_ONLY="${SSH_KEY_ONLY:-0}" \
  V_HARDENED_SYSCTL="${HARDENED_SYSCTL:-0}" \
  V_FIREWALL="${INSTALL_FIREWALL:-0}" \
  V_SUDO_POLICY="$_sudo_policy_mode" \
  V_GH="${SSH_IMPORT_GITHUB:-}" \
  V_URL="${SSH_IMPORT_URL:-}" \
  V_HOSTNAME="${REQUESTED_HOSTNAME:-}" \
  V_TZ="${REQUESTED_TIMEZONE:-}" \
  V_LOCALE="${REQUESTED_LOCALE:-}" \
  V_KEEP_BLANK="${KEEP_SCREEN_BLANKING:-0}" \
  V_REMOVE_CUPS="${REMOVE_CUPS:-0}" \
  V_CLOUD_INIT_FINALIZE="${CLOUD_INIT_FINALIZE:-0}" \
  V_EARLYOOM="${INSTALL_EARLYOOM:-0}" \
  V_PROXY="${PROXY_BACKEND:-}" \
  V_METRICS_ENABLED="${PI_METRICS_ENABLED:-1}" \
  V_METRICS_PATH="${PI_METRICS_PATH:-}" \
  V_REFRESH_DEFAULT="${PI_REFRESH_DEFAULT_MIN_DAYS:-}" \
  V_REFRESH_TASKS="$_refresh_task_pairs" \
  V_FROZEN="$_frozen_ids" \
  run_python <<'PY'
import os, re, tempfile
from pathlib import Path

def b(name): return "true" if os.environ.get(name, "0") == "1" else "false"
def clean_scalar(val):
    return "".join(ch for ch in str(val) if ord(ch) >= 0x20 and ord(ch) != 0x7f)

def s(name):
    # Backward-compat: older loaders could round-trip empty scalars as
    # literal "{}". Treat that legacy sentinel as unset on save.
    v = clean_scalar(os.environ.get(name, "") or "")
    if v in ("{}", "null", "None"):
        return ""
    return v

def q(val):
    cleaned = clean_scalar(val)
    return '"' + cleaned.replace("\\", "\\\\").replace('"', '\\"') + '"'

def safe_token(val, fallback):
    cleaned = clean_scalar(val).strip()
    if re.fullmatch(r"[A-Za-z0-9._-]+", cleaned):
        return cleaned
    return fallback

path = Path(os.environ["PI_CONFIG_PATH"])
lines = []
lines.append("# pi-optimiser config — edit with `sudo pi-optimiser --tui` or by hand.")
lines.append("version: 1")
lines.append(f'profile: {safe_token(s("PI_PROFILE_VAL"), "custom")}')
lines.append("integrations:")
lines.append(f'  tailscale: {b("V_TAILSCALE")}')
lines.append(f'  tailscale_router_tune: {b("V_TAILSCALE_ROUTER_TUNE")}')
lines.append(f'  wireguard: {b("V_WIREGUARD")}')
lines.append(f'  allow_both_vpn: {b("V_ALLOW_BOTH_VPN")}')
lines.append("  docker:")
lines.append(f'    enabled: {b("V_DOCKER")}')
lines.append(f'    buildx_multiarch: {b("V_DOCKER_BUILDX")}')
lines.append(f'    cgroup_v2: {b("V_DOCKER_CGV2")}')
lines.append("  zram:")
lines.append(f'    enabled: {b("V_ZRAM")}')
lines.append(f'    algo: {safe_token(s("V_ZRAM_ALGO"), "lz4")}')
lines.append(f'  proxy_backend: {q(s("V_PROXY"))}')
lines.append(f'  node_exporter: {b("V_NODE_EXPORTER")}')
lines.append(f'  smartmontools: {b("V_SMARTMON")}')
lines.append(f'  cli_modern: {b("V_CLI_MODERN")}')
lines.append(f'  net_diag: {b("V_NET_DIAG")}')
lines.append(f'  dns_cache: {b("V_DNS_CACHE")}')
lines.append(f'  pi_connect: {b("V_PI_CONNECT")}')
lines.append(f'  hailo: {b("V_HAILO")}')
lines.append(f'  hailo_hardware: {q(s("V_HAILO_HW") or "auto")}')
lines.append(f'  chrony: {b("V_CHRONY")}')
lines.append(f'  disable_ipv6: {b("V_DISABLE_IPV6")}')
lines.append(f'  omniban: {b("V_OMNIBAN")}')
lines.append(f'  kiosk_monitor: {b("V_KIOSK_MONITOR")}')
lines.append("hardware:")
lines.append(f'  overclock_conservative: {b("V_OC")}')
lines.append(f'  underclock: {b("V_UNDERCLOCK")}')
lines.append(f'  pi5_fan_profile: {b("V_PI5FAN")}')
fan_mode = s("V_PI5_FAN_MODE")
if not fan_mode and b("V_PI5FAN") == "true":
    fan_mode = "balanced"
lines.append(f'  pi5_fan_mode: {q(fan_mode)}')
lines.append(f'  pi5_4k_pages: {b("V_PI5_4K_PAGES")}')
lines.append(f'  pi5_rtc_charge: {b("V_PI5_RTC_CHARGE")}')
lines.append(f'  psu_max_current: {q(s("V_PSU_MAX_CURRENT"))}')
lines.append(f'  usb_max_current: {b("V_USB_MAX_CURRENT")}')
lines.append(f'  pcie_compat: {q(s("V_PCIE_COMPAT"))}')
lines.append(f'  pcie_gen3: {b("V_PCIE3")}')
lines.append(f'  watchdog: {b("V_WATCHDOG")}')
lines.append(f'  temp_limit: {q(s("V_TEMP_LIMIT"))}')
lines.append(f'  temp_soft_limit: {q(s("V_TEMP_SOFT"))}')
lines.append(f'  initial_turbo: {q(s("V_TURBO"))}')
lines.append(f'  wifi_powersave_off: {b("V_WIFI")}')
lines.append(f'  disable_bluetooth: {b("V_DISBT")}')
lines.append(f'  quiet_boot: {b("V_QUIET_BOOT")}')
lines.append(f'  disable_leds: {b("V_DISABLE_LEDS")}')
lines.append(f'  nvme_tune: {b("V_NVME_TUNE")}')
lines.append(f'  headless_gpu_mem: {b("V_HEADLESS_GPU")}')
lines.append(f'  usb_uas_quirks: {b("V_USB_UAS")}')
lines.append(f'  usb_uas_extra: {q(s("V_USB_UAS_EXTRA"))}')
lines.append(f'  usb_gadget: {q(s("V_USB_GADGET_MODE"))}')
lines.append("storage:")
lines.append(f'  nvme_boot: {b("V_NVME_BOOT")}')
lines.append(f'  pcie_no_aspm: {b("V_PCIE_NO_ASPM")}')
lines.append("display:")
lines.append(f'  headless_power_save: {b("V_HEADLESS_POWER_SAVE")}')
lines.append("network:")
lines.append(f'  disable_wifi: {b("V_DISABLE_WIFI")}')
lines.append(f'  wifi_country: {q(s("V_WIFI_COUNTRY"))}')
lines.append("firmware:")
lines.append(f'  firmware_update: {b("V_FW_UPDATE")}')
lines.append(f'  eeprom_update: {b("V_EEPROM")}')
lines.append(f'  power_off_halt: {b("V_POWER_OFF_HALT")}')
lines.append("security:")
lines.append(f'  secure_ssh: {b("V_SECURE_SSH")}')
lines.append(f'  ssh_key_only: {b("V_SSH_KEY_ONLY")}')
lines.append(f'  hardened_sysctl: {b("V_HARDENED_SYSCTL")}')
lines.append(f'  firewall: {b("V_FIREWALL")}')
lines.append(f'  sudo_policy: {q(s("V_SUDO_POLICY"))}')
lines.append(f'  ssh_import_github: {q(s("V_GH"))}')
lines.append(f'  ssh_import_url: {q(s("V_URL"))}')
lines.append("system:")
lines.append(f'  hostname: {q(s("V_HOSTNAME"))}')
lines.append(f'  timezone: {q(s("V_TZ"))}')
lines.append(f'  locale: {q(s("V_LOCALE"))}')
lines.append(f'  keep_screen_blanking: {b("V_KEEP_BLANK")}')
lines.append(f'  remove_cups: {b("V_REMOVE_CUPS")}')
lines.append(f'  cloud_init_finalize: {b("V_CLOUD_INIT_FINALIZE")}')
lines.append(f'  earlyoom: {b("V_EARLYOOM")}')
lines.append("refresh:")
lines.append(f'  default_min_days: {q(s("V_REFRESH_DEFAULT"))}')
lines.append("  tasks:")
refresh_pairs = []
for raw in os.environ.get("V_REFRESH_TASKS", "").splitlines():
    if "=" not in raw:
        continue
    task, value = raw.split("=", 1)
    task = clean_scalar(task).strip()
    value = clean_scalar(value).strip()
    if task and value and re.fullmatch(r"[a-z0-9_]+", task):
        refresh_pairs.append((task, value))
for task, value in sorted(refresh_pairs):
    lines.append(f'    {task}: {q(value)}')
lines.append("metrics:")
lines.append(f'  enabled: {b("V_METRICS_ENABLED")}')
lines.append(f'  path: {q(s("V_METRICS_PATH"))}')
frozen = sorted(
    x for x in (clean_scalar(t) for t in os.environ.get("V_FROZEN", "").split())
    if x and re.fullmatch(r"[a-z0-9_]+", x)
)
if frozen:
    lines.append("freeze_tasks: [" + ", ".join(frozen) + "]")
else:
    lines.append("freeze_tasks: []")

if os.path.islink(path):
    raise OSError(f"refusing to write config through symlink: {path}")
payload = ("\n".join(lines) + "\n").encode("utf-8")
fd, tmp_path = tempfile.mkstemp(dir=str(path.parent), prefix=".config.yaml.")
fd_closed = False
try:
    with os.fdopen(fd, "wb") as fh:
        fd_closed = True
        fh.write(payload)
        fh.flush()
        os.fchmod(fh.fileno(), 0o600)
        os.fsync(fh.fileno())
    os.replace(tmp_path, path)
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
PY
}

# pi_config_load <path>: parse a YAML config file and emit bash assignments
# for the globals it maps to. Caller must eval the output.
pi_config_load() {
  local path=${1:-$PI_CONFIG_DEFAULT}
  if [[ ! -f "$path" ]]; then
    log_warn "Config file not found: $path"
    return 1
  fi
  local script rc=0
  script=$(PI_CONFIG_PATH="$path" run_python <<'PY'
import os, sys
path = os.environ["PI_CONFIG_PATH"]
# Tiny YAML parser — handles the flat subset we emit. We avoid PyYAML
# since Pi OS doesn't ship it by default.
def parse(text):
    # Stack always retains a sentinel (-1, root) so top-level keys find
    # their parent without popping the root off. Without the sentinel
    # a sibling-at-indent-0 after the first nested block collapses into
    # the wrong dict.
    root = {}
    stack = [(-1, root)]
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        # List items (`- foo`) are accepted only as direct children of a
        # map key that already opened a block (e.g. `freeze_tasks:` then
        # `- fstab`). Keep the legacy behaviour: they're stored as keys
        # of the current dict so the downstream consumer can read them
        # via `isinstance(frozen, dict)`.
        if stripped.startswith("- ") or stripped == "-":
            indent = len(line) - len(line.lstrip())
            while stack[-1][0] >= indent:
                stack.pop()
            parent = stack[-1][1]
            if isinstance(parent, dict):
                parent[stripped] = ""
            continue
        # Every non-list line must be `key: value` or `key:` — reject
        # anything missing the colon so a malformed YAML like
        # `version 1` (missing `:`) fails loudly instead of silently
        # landing as an empty nested dict under key "version 1".
        if ":" not in stripped:
            raise ValueError(
                f"line {lineno}: missing ':' separator: {stripped!r}")
        indent = len(line) - len(line.lstrip())
        key, _, val = stripped.partition(":")
        val = val.strip()
        # Distinguish `key:` (map block) from explicit empty scalars like
        # `key: ""` or `key: # comment`, which must stay strings.
        has_rhs_token = (val != "")
        # Reject unbalanced quotes and unescape double-quoted scalars cleanly.
        if val.startswith('"'):
            out_chars = []
            idx = 1
            closed = False
            while idx < len(val):
                ch = val[idx]
                if ch == '\\' and idx + 1 < len(val):
                    nxt = val[idx + 1]
                    if nxt in ('"', '\\'):
                        out_chars.append(nxt)
                        idx += 2
                        continue
                    out_chars.append(ch)
                    idx += 1
                    continue
                if ch == '"':
                    rest = val[idx + 1:].strip()
                    if rest and not rest.startswith("#"):
                        raise ValueError(
                            f"line {lineno}: trailing garbage after quoted value: {val!r}")
                    closed = True
                    break
                out_chars.append(ch)
                idx += 1
            if not closed:
                raise ValueError(
                    f"line {lineno}: unbalanced quote in value: {val!r}")
            val = "".join(out_chars)
        elif val.startswith("'"):
            if len(val) < 2 or not val.endswith("'") or val.count("'") % 2 != 0:
                raise ValueError(
                    f"line {lineno}: unbalanced quote in value: {val!r}")
            val = val[1:-1]
        else:
            if val.count('"') % 2 != 0 or val.count("'") % 2 != 0:
                raise ValueError(
                    f"line {lineno}: unbalanced quote in value: {val!r}")
            # Look for ` #` or a leading `#` as the comment marker.
            for pos, ch in enumerate(val):
                if ch == "#" and (pos == 0 or val[pos-1] in (" ", "\t")):
                    val = val[:pos].rstrip()
                    break
        if any((ord(ch) < 0x20 and ch != "\t") or ord(ch) == 0x7f for ch in val):
            raise ValueError(f"line {lineno}: control character in scalar value")
        # Pop scopes whose indent is >= ours (they're closed now).
        while stack[-1][0] >= indent:
            stack.pop()
        parent = stack[-1][1]
        if val == "" and not has_rhs_token:
            child = {}
            parent[key.strip()] = child
            stack.append((indent, child))
        else:
            parent[key.strip()] = val
    return root

def fail(msg):
    print(f"pi-optimiser: {msg}", file=sys.stderr)
    sys.exit(1)

try:
    data = parse(open(path).read())
except Exception as e:
    fail(f"failed to parse {path}: {e}")

import re
import shlex

def bv(value): return "1" if str(value).lower() in ("true","1","yes","on") else "0"
# sv() shell-quotes its argument so malicious values can't break out of
# the assignment and trigger arbitrary execution when bash evals the
# emitted script. Without this, a YAML value like `x"; id; echo "y`
# would run `id` as root.
def sv(value): return shlex.quote(str(value))

def get(d, *keys, default=""):
    cur = d
    for k in keys:
        if isinstance(cur, dict) and k in cur:
            cur = cur[k]
        else:
            return default
    return cur

def get_str(d, *keys, default=""):
    v = get(d, *keys, default=default)
    if isinstance(v, dict):
        return default
    s = str(v)
    # Backward-compat: prior parser versions converted empty quoted
    # strings to dicts, which then saved as literal "{}".
    if s in ("{}", "null", "None"):
        return default
    return s

def has_ctrl(value):
    return any((ord(ch) < 0x20) or ord(ch) == 0x7f for ch in str(value))

def _valid_host_authority(authority):
    if not authority or "@" in authority:
        return False
    port = ""
    if authority.startswith("["):
        m = re.fullmatch(r"\[([0-9A-Fa-f:.]{2,45})\](?::([0-9]{1,5}))?", authority)
        if not m:
            return False
        host, port = m.group(1), m.group(2) or ""
        if ":" not in host or ":::" in host or re.match(r"^:[^:]", host) or re.search(r"[^:]:$", host):
            return False
        if not (re.search(r"[0-9A-Fa-f]", host) or host == "::"):
            return False
    else:
        if ":" in authority:
            host, port = authority.split(":", 1)
            if not re.fullmatch(r"[0-9]{1,5}", port):
                return False
        else:
            host = authority
        if not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?", host) or ".." in host:
            return False
    if port:
        p = int(port)
        if p < 1 or p > 65535:
            return False
    return True

def valid_https_url(url):
    if not url or len(url) > 2048 or not url.startswith("https://"):
        return False
    if has_ctrl(url) or re.search(r"[\s`\\'\";|<>(){}]", url):
        return False
    rest = url[len("https://"):]
    authority = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    return _valid_host_authority(authority)

def valid_proxy_backend_url(url):
    if not url or len(url) > 2048:
        return False
    if has_ctrl(url) or re.search(r"[\s`\\'\";|<>(){}]", url):
        return False
    if url.startswith("https://"):
        rest = url[len("https://"):]
    elif url.startswith("http://"):
        rest = url[len("http://"):]
    else:
        return False
    path_part = ""
    if "/" in rest:
        authority, tail = rest.split("/", 1)
        path_part = "/" + tail
    elif "?" in rest:
        authority, tail = rest.split("?", 1)
        path_part = "?" + tail
    else:
        authority = rest
    if not _valid_host_authority(authority):
        return False
    if path_part and not re.fullmatch(r"[/?][A-Za-z0-9._:/@%?&=+-]*", path_part):
        return False
    return True

def valid_github_handle(value):
    return re.fullmatch(r"[A-Za-z0-9](-?[A-Za-z0-9]){0,38}", value) is not None

def valid_hostname(value):
    return re.fullmatch(r"[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", value) is not None

def valid_timezone_name(value):
    return (
        value == "UTC"
        or re.fullmatch(r"[A-Za-z][A-Za-z0-9_+-]{0,63}(/[A-Za-z][A-Za-z0-9_+-]{0,63}){0,3}", value) is not None
    )

def valid_locale(value):
    return (
        value in ("C", "C.UTF-8", "POSIX")
        or re.fullmatch(r"[A-Za-z]{1,8}(_[A-Za-z]{1,8})?(\.[A-Za-z0-9-]{1,32})?(@[A-Za-z0-9]{1,32})?", value) is not None
    )

def valid_metrics_path(path):
    if (
        not path.startswith("/")
        or not path.endswith(".prom")
        or has_ctrl(path)
        or re.search(r"[\s`\\'\";|<>(){}]", path)
        or "/../" in path
        or path.endswith("/..")
        or "/./" in path
        or "//" in path
    ):
        return False
    parent = path.rsplit("/", 1)[0]
    if not parent:
        return False
    blocked = ("/etc/", "/boot/", "/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/proc/", "/sys/", "/dev/")
    if path.startswith(blocked):
        return False
    return True

def valid_usb_uas_list(value):
    return re.match(
        r"^[0-9a-fA-F]{4}:[0-9a-fA-F]{4}(:[a-z]+)?"
        r"(,[0-9a-fA-F]{4}:[0-9a-fA-F]{4}(:[a-z]+)?)*$",
        value,
    ) is not None

def valid_int_range(value, lo, hi):
    value = str(value).strip()
    if not re.match(r"^(0|[1-9][0-9]{0,9})$", value):
        return False
    n = int(value)
    return lo <= n <= hi

def valid_pcie_compat(value):
    if not value or has_ctrl(value) or not re.fullmatch(r"(no-mip|32bit-dma)(,(no-mip|32bit-dma))?", value):
        return False
    parts = value.split(",")
    return len(parts) == len(set(parts))

def valid_refresh_value(value):
    value = str(value).strip().lower()
    if value in ("manual", "always"):
        return True
    if re.match(r"^[0-9]+$", value):
        return int(value) <= 3650
    return False

def normalize_refresh_value(value):
    value = str(value).strip().lower()
    if re.match(r"^[0-9]+$", value):
        days = int(value)
        if days == 0:
            return "always"
        return str(days)
    return value

out = []
def has(d, *keys):
    cur = d
    for k in keys:
        if isinstance(cur, dict) and k in cur:
            cur = cur[k]
        else:
            return False
    return True

def emit_bool(var, d, *keys):
    if has(d, *keys):
        out.append(f'{var}={bv(get(d, *keys))}')

def emit_str(var, d, *keys):
    if has(d, *keys):
        val = get_str(d, *keys)
        if has_ctrl(val):
            fail(f"control character in config value for {var}")
        out.append(f'{var}={sv(val)}')

profile = get_str(data, "profile")
if profile:
    allowed_profiles = {"kiosk", "server", "desktop", "headless-iot", "custom"}
    if profile not in allowed_profiles:
        fail("unknown profile in config: " + profile)
    out.append(f'PI_PROFILE={sv(profile)}')
    if profile != "custom":
        out.append('if declare -F pi_apply_profile >/dev/null 2>&1; then pi_apply_profile "$PI_PROFILE" >/dev/null; fi')

i = data.get("integrations", {})
emit_bool("INSTALL_TAILSCALE", i, "tailscale")
if has(i, "tailscale_router_tune"):
    _trt = bv(get(i, "tailscale_router_tune"))
    out.append(f'TAILSCALE_ROUTER_TUNE={_trt}')
    if _trt == "1":
        out.append('INSTALL_TAILSCALE=1')
emit_bool("INSTALL_WIREGUARD", i, "wireguard")
emit_bool("ALLOW_BOTH_VPN", i, "allow_both_vpn")
docker = get(i, "docker", default={})
emit_bool("INSTALL_DOCKER", docker, "enabled")
emit_bool("DOCKER_BUILDX_MULTIARCH", docker, "buildx_multiarch")
emit_bool("DOCKER_CGROUPV2", docker, "cgroup_v2")
zram = get(i, "zram", default={})
emit_bool("INSTALL_ZRAM", zram, "enabled")
if has(zram, "algo"):
    algo = get_str(zram, "algo", default="").strip().lower()
    # Mirror the CLI's --zram-algo allowlist so a config.yaml value can't
    # bypass validation and flow into the systemd zram-generator config.
    if algo and algo not in ("lz4", "zstd", "disabled"):
        fail("invalid zram.algo in config (allowed: lz4, zstd, disabled)")
    elif algo and algo != "lz4":
        out.append(f'ZRAM_ALGO_OVERRIDE={sv(algo)}')
    elif algo == "lz4":
        out.append('ZRAM_ALGO_OVERRIDE=""')
if has(i, "proxy_backend"):
    _pb = get_str(i, "proxy_backend")
    if _pb and _pb.lower() not in ("off", "false", "disable", "disabled", "null", "none"):
        if not valid_proxy_backend_url(_pb):
            fail("invalid integrations.proxy_backend in config")
    out.append(f'PROXY_BACKEND={sv(_pb)}')
emit_bool("INSTALL_NODE_EXPORTER", i, "node_exporter")
emit_bool("INSTALL_SMARTMONTOOLS", i, "smartmontools")
emit_bool("INSTALL_CLI_MODERN", i, "cli_modern")
emit_bool("INSTALL_NET_DIAG", i, "net_diag")
emit_bool("ENABLE_DNS_CACHE", i, "dns_cache")
emit_bool("INSTALL_PI_CONNECT", i, "pi_connect")
emit_bool("INSTALL_HAILO", i, "hailo")
_hailo_hw = get_str(i, "hailo_hardware", default="").strip().lower()
if _hailo_hw:
    if _hailo_hw not in ("auto", "hat", "hat2"):
        fail("invalid hailo_hardware in config (allowed: auto, hat, hat2)")
    out.append(f'HAILO_HARDWARE={sv(_hailo_hw)}')
emit_bool("INSTALL_CHRONY", i, "chrony")
emit_bool("DISABLE_IPV6", i, "disable_ipv6")
emit_bool("INSTALL_OMNIBAN", i, "omniban")
emit_bool("INSTALL_KIOSK_MONITOR", i, "kiosk_monitor")

h = data.get("hardware", {})
emit_bool("REQUEST_OC_CONSERVATIVE", h, "overclock_conservative")
emit_bool("REQUEST_UNDERCLOCK", h, "underclock")
_fan_profile_val = bv(get(h, "pi5_fan_profile")) if has(h, "pi5_fan_profile") else None
emit_bool("INSTALL_PI5_FAN_PROFILE", h, "pi5_fan_profile")
_fan_mode = get_str(h, "pi5_fan_mode").strip().lower()
if _fan_mode:
    if _fan_mode not in ("quiet", "balanced", "aggressive"):
        fail("invalid hardware.pi5_fan_mode in config (allowed: quiet, balanced, aggressive)")
    out.append(f'PI5_FAN_MODE={sv(_fan_mode)}')
    if _fan_profile_val != "0":
        out.append('INSTALL_PI5_FAN_PROFILE=1')
elif has(h, "pi5_fan_mode"):
    out.append('PI5_FAN_MODE=""')
emit_bool("PI5_4K_PAGES", h, "pi5_4k_pages")
emit_bool("PI5_RTC_CHARGE", h, "pi5_rtc_charge")
_psu_max = get_str(h, "psu_max_current").strip()
if _psu_max:
    if not valid_int_range(_psu_max, 3000, 5000):
        fail("invalid hardware.psu_max_current in config (expected integer in 3000..5000)")
    out.append(f'PSU_MAX_CURRENT={sv(_psu_max)}; PI5_POWER_OVERRIDE=1')
elif has(h, "psu_max_current"):
    out.append('PSU_MAX_CURRENT=""')
if has(h, "usb_max_current"):
    _umc = bv(get(h, "usb_max_current"))
    out.append(f'USB_MAX_CURRENT={_umc}')
    if _umc == "1":
        out.append('PI5_POWER_OVERRIDE=1')
_pcie_compat = get_str(h, "pcie_compat").strip().lower()
if _pcie_compat:
    if not valid_pcie_compat(_pcie_compat):
        fail("invalid hardware.pcie_compat in config (allowed: no-mip, 32bit-dma)")
    out.append(f'PCIE_COMPAT={sv(_pcie_compat)}')
elif has(h, "pcie_compat"):
    out.append('PCIE_COMPAT=""')
emit_bool("INSTALL_PCIE_GEN3", h, "pcie_gen3")
emit_bool("INSTALL_WATCHDOG", h, "watchdog")
emit_bool("WIFI_POWERSAVE_OFF", h, "wifi_powersave_off")
emit_bool("DISABLE_BLUETOOTH", h, "disable_bluetooth")
emit_bool("QUIET_BOOT", h, "quiet_boot")
emit_bool("DISABLE_LEDS", h, "disable_leds")
emit_bool("NVME_TUNE", h, "nvme_tune")
emit_bool("HEADLESS_GPU_MEM", h, "headless_gpu_mem")
emit_bool("USB_UAS_QUIRKS", h, "usb_uas_quirks")
_uas_extra = get_str(h, "usb_uas_extra")
if _uas_extra:
    if not valid_usb_uas_list(_uas_extra):
        fail("invalid usb_uas_extra in config")
    out.append(f'USB_UAS_EXTRA={sv(_uas_extra)}; USB_UAS_QUIRKS=1')
_usb_gadget = get_str(h, "usb_gadget", default="").strip().lower()
if _usb_gadget:
    if _usb_gadget in ("enable", "enabled", "on", "true", "1"):
        out.append('USB_GADGET_SET=1; USB_GADGET_ENABLE=1; USB_GADGET_DISABLE=0')
    elif _usb_gadget in ("disable", "disabled", "off", "false", "0"):
        out.append('USB_GADGET_SET=1; USB_GADGET_ENABLE=0; USB_GADGET_DISABLE=1')
    else:
        fail("invalid hardware.usb_gadget in config (allowed: enable, disable)")
for v, var, lo, hi in (
    ("temp_limit", "TEMP_LIMIT", 40, 85),
    ("temp_soft_limit", "TEMP_SOFT_LIMIT", 40, 85),
    ("initial_turbo", "INITIAL_TURBO", 0, 60),
):
    val = get_str(h, v).strip()
    if val:
        if not valid_int_range(val, lo, hi):
            fail(f"invalid hardware.{v} in config (expected integer in {lo}..{hi})")
        out.append(f'{var}={sv(val)}; THERMAL_THRESHOLDS_SET=1')

st = data.get("storage", {})
emit_bool("NVME_BOOT", st, "nvme_boot")
if has(st, "pcie_no_aspm"):
    _pna = bv(get(st, "pcie_no_aspm"))
    out.append(f'PCIE_NO_ASPM={_pna}')
    if _pna == "1":
        out.append('NVME_TUNE=1')

disp = data.get("display", {})
if has(disp, "headless_power_save"):
    _hps = bv(get(disp, "headless_power_save"))
    out.append(f'HEADLESS_POWER_SAVE={_hps}')
    if _hps == "1":
        out.append('HEADLESS_POWER_SET=1')

net = data.get("network", {})
if has(net, "disable_wifi"):
    _dw = bv(get(net, "disable_wifi"))
    out.append(f'DISABLE_WIFI={_dw}')
    if _dw == "1":
        out.append('HEADLESS_POWER_SET=1')
_wifi_cc = get_str(net, "wifi_country").strip()
if _wifi_cc:
    if not re.match(r"^[A-Z]{2}$", _wifi_cc):
        fail("invalid network.wifi_country in config (expected 2-letter uppercase ISO code)")
    out.append(f'WIFI_COUNTRY={sv(_wifi_cc)}')
elif has(net, "wifi_country"):
    out.append('WIFI_COUNTRY=""')

f = data.get("firmware", {})
emit_bool("FIRMWARE_UPDATE", f, "firmware_update")
emit_bool("EEPROM_UPDATE", f, "eeprom_update")
emit_bool("POWER_OFF_HALT", f, "power_off_halt")

s = data.get("security", {})
emit_bool("SECURE_SSH", s, "secure_ssh")
if has(s, "ssh_key_only"):
    _sko = bv(get(s, "ssh_key_only"))
    out.append(f'SSH_KEY_ONLY={_sko}')
    if _sko == "1":
        out.append('SECURE_SSH=1')
emit_bool("HARDENED_SYSCTL", s, "hardened_sysctl")
if has(s, "ssh_import_github"):
    _gh = get_str(s, "ssh_import_github")
    if _gh and not valid_github_handle(_gh):
        fail("invalid security.ssh_import_github in config")
    out.append(f'SSH_IMPORT_GITHUB={sv(_gh)}')
if has(s, "ssh_import_url"):
    _url = get_str(s, "ssh_import_url")
    if _url and not valid_https_url(_url):
        fail("invalid security.ssh_import_url in config")
    out.append(f'SSH_IMPORT_URL={sv(_url)}')
emit_bool("INSTALL_FIREWALL", s, "firewall")
_sudo_policy = get_str(s, "sudo_policy", default="").strip().lower()
if _sudo_policy:
    if _sudo_policy in ("password-required", "required", "password", "require-password"):
        out.append('SUDO_POLICY_SET=1; SUDO_POLICY_REQUIRED=1; SUDO_POLICY_PASSWORDLESS=0')
    elif _sudo_policy in ("passwordless", "nopasswd", "no-password"):
        out.append('SUDO_POLICY_SET=1; SUDO_POLICY_REQUIRED=0; SUDO_POLICY_PASSWORDLESS=1')
    else:
        fail("invalid security.sudo_policy in config (allowed: password-required, passwordless)")

sy = data.get("system", {})
if has(sy, "hostname"):
    _hn = get_str(sy, "hostname")
    if _hn and not valid_hostname(_hn):
        fail("invalid system.hostname in config")
    out.append(f'REQUESTED_HOSTNAME={sv(_hn)}')
if has(sy, "timezone"):
    _tz = get_str(sy, "timezone")
    if _tz and not valid_timezone_name(_tz):
        fail("invalid system.timezone in config")
    out.append(f'REQUESTED_TIMEZONE={sv(_tz)}')
if has(sy, "locale"):
    _loc = get_str(sy, "locale")
    if _loc and not valid_locale(_loc):
        fail("invalid system.locale in config")
    out.append(f'REQUESTED_LOCALE={sv(_loc)}')
emit_bool("KEEP_SCREEN_BLANKING", sy, "keep_screen_blanking")
emit_bool("REMOVE_CUPS", sy, "remove_cups")
emit_bool("CLOUD_INIT_FINALIZE", sy, "cloud_init_finalize")
emit_bool("INSTALL_EARLYOOM", sy, "earlyoom")

# Refresh policy for completed maintenance tasks.
r = data.get("refresh", {})
if isinstance(r, dict):
    default_refresh = normalize_refresh_value(get_str(r, "default_min_days"))
    if default_refresh:
        if not valid_refresh_value(default_refresh):
            fail("invalid refresh.default_min_days in config")
        out.append(f'PI_REFRESH_DEFAULT_MIN_DAYS={sv(default_refresh)}')
    refresh_tasks = get(r, "tasks", default={})
    if isinstance(refresh_tasks, dict):
        for task, value in sorted(refresh_tasks.items()):
            task = str(task).strip()
            val = normalize_refresh_value(value)
            if not re.match(r"^[a-z0-9_]+$", task):
                fail("invalid refresh task id in config")
            if not valid_refresh_value(val):
                fail("invalid refresh interval for " + task)
            out.append(f'PI_REFRESH_TASK_MIN_DAYS[{sv(task)}]={sv(val)}')

# Prometheus metrics opt-in + optional path override.
m = data.get("metrics", {})
if isinstance(m, dict):
    enabled = get(m, "enabled", default="")
    if str(enabled).lower() in ("false", "0", "no", "off"):
        out.append('PI_METRICS_ENABLED=0')
    mpath = get_str(m, "path")
    if mpath:
        if not valid_metrics_path(mpath):
            fail("invalid metrics path in config")
        out.append(f'PI_METRICS_PATH={sv(mpath)}')

# Per-task freeze. Supports both inline and multi-line YAML:
#   freeze_tasks: [fstab, zram]         # inline → string "[fstab, zram]"
#   freeze_tasks:                        # multi-line → dict with keys
#     - fstab                            #   "- fstab" and "- zram"
#     - zram                             #   (our tiny parser doesn't grok lists)
frozen_ids = []
frozen = data.get("freeze_tasks", "")
if isinstance(frozen, str) and frozen.strip():
    raw = frozen.strip().lstrip("[").rstrip("]")
    frozen_ids = [p.strip().strip('"\'') for p in raw.split(",")]
elif isinstance(frozen, dict):
    frozen_ids = [k.lstrip("- ").strip() for k in frozen.keys()]
for fid in frozen_ids:
    if re.match(r"^[a-z0-9_]+$", fid):
        out.append(f'PI_FROZEN_TASKS[{sv(fid)}]=1')

print("\n".join(out))
PY
  ) || rc=$?
  if [[ $rc -ne 0 ]]; then
    [[ -n "$script" ]] && printf '%s\n' "$script" >&2
    return 1
  fi
  # The emitted script contains only shell-quoted assignments plus
  # trusted framework calls such as pi_apply_profile, so eval is safe
  # despite its reputation.
  local eval_rc=0
  eval "$script" || eval_rc=$?
  if [[ $eval_rc -ne 0 ]]; then
    return "$eval_rc"
  fi
  log_info "Loaded config from $path"
}
