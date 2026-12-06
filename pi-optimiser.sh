#!/usr/bin/env bash
# ======================================================================
# Coded by Adrian Jon Kriel :: admin@extremeshok.com
# Project home: https://github.com/extremeshok/pi-optimiser
# ======================================================================
# pi-optimiser.sh :: version 9.8.0
#======================================================================
# One-shot optimiser for Raspberry Pi OS desktops. Key capabilities:
#   - Removes bundled bloatware and trims apt caches for a lean install
#   - Tunes filesystems, tmpfs mounts, and journaling to minimise SD wear
#   - Hardens apt/systemd/autoupdate behaviour for predictable uptime
#   - Installs core CLI tooling plus optional extras like Tailscale/Docker
#   - Configures security-only unattended upgrades on a six-hour cadence
#   - Applies kernel/sysctl tweaks, raises file limits, and enables routing
#   - Adds display-friendly defaults (screen, KMS) that suit kiosks or can be skipped
#======================================================================
# Requirements:
#   - Raspberry Pi OS (Bookworm/Trixie or newer) with systemd
#   - Run as root (sudo ./pi-optimiser.sh)
# ======================================================================
set -euo pipefail
# Force a strict umask so every file/dir this script creates in /etc,
# /boot/firmware, /var/log or the install tree lands with sensible
# mode bits even if the invoking shell leaked a permissive umask
# (some CI environments, misconfigured sudoers, or broken /etc/profile
# entries can set umask 0000). Individual tasks still chmod explicitly
# where they need a specific mode (0600 for journals, 0644 for systemd
# units) — this is just the fallback.
umask 0022

if [[ ${BASH_VERSINFO[0]} -lt 4 ]]; then
  echo "pi-optimiser.sh requires Bash 4.0 or newer." >&2
  exit 1
fi

# Sanitize the runtime environment against inherited shell/Python/curl
# overrides (e.g. `sudo -E` preserving an unprivileged user's env).
IFS=$' \t\n'
unset CURL_HOME CURL_CA_BUNDLE SSL_CERT_FILE SSL_CERT_DIR \
      PYTHONSTARTUP PYTHONPATH PYTHONHOME PYTHONUSERBASE
if [[ ${EUID:-$(id -u)} -eq 0 && -z ${PI_OPTIMISER_TEST_KEEP_PATH:-} ]]; then
  _pi_clean_path=""
  _pi_seen_path=":"
  _pi_old_path=${PATH:-}
  IFS=':' read -ra _pi_path_parts <<< "$_pi_old_path"
  IFS=$' \t\n'
  for _pi_dir in "${_pi_path_parts[@]}"; do
    case "$_pi_dir" in
      /usr/local/sbin|/usr/local/bin|/usr/sbin|/usr/bin|/sbin|/bin)
        if [[ "$_pi_seen_path" != *":$_pi_dir:"* ]]; then
          _pi_clean_path="${_pi_clean_path:+$_pi_clean_path:}$_pi_dir"
          _pi_seen_path+="$_pi_dir:"
        fi
        ;;
      /*)
        # Retain extra absolute, root-owned, non-symlink, non-world-writable
        # directories (such as root-owned test stub dirs) while stripping
        # relative, user-owned, and world-writable PATH entries.
        if [[ "$_pi_dir" != *"/../"* && "$_pi_dir" != */.. \
              && "$_pi_dir" != *[[:space:][:cntrl:]]* \
              && -d "$_pi_dir" && ! -L "$_pi_dir" && -O "$_pi_dir" \
              && -z "$(PATH=/usr/sbin:/usr/bin:/sbin:/bin find "$_pi_dir" -maxdepth 0 -perm -0002 2>/dev/null)" ]]; then
          if [[ "$_pi_seen_path" != *":$_pi_dir:"* ]]; then
            _pi_clean_path="${_pi_clean_path:+$_pi_clean_path:}$_pi_dir"
            _pi_seen_path+="$_pi_dir:"
          fi
        fi
        ;;
    esac
  done
  for _pi_dir in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin; do
    if [[ "$_pi_seen_path" != *":$_pi_dir:"* ]]; then
      _pi_clean_path="${_pi_clean_path:+$_pi_clean_path:}$_pi_dir"
      _pi_seen_path+="$_pi_dir:"
    fi
  done
  PATH="$_pi_clean_path"
  export PATH
  unset _pi_clean_path _pi_seen_path _pi_old_path _pi_path_parts _pi_dir
fi

# Validate path override environment variables before sourcing features.
if [[ -n "${PI_OPTIMISER_PREFIX:-}" ]]; then
  if [[ ! "$PI_OPTIMISER_PREFIX" =~ ^(/[A-Za-z0-9._+-]+)+/?$ \
        || "$PI_OPTIMISER_PREFIX" == *"/../"* \
        || "$PI_OPTIMISER_PREFIX" == */.. \
        || "$PI_OPTIMISER_PREFIX" == "/.." \
        || "$PI_OPTIMISER_PREFIX" == *[[:space:][:cntrl:]]* ]]; then
    echo "pi-optimiser: invalid PI_OPTIMISER_PREFIX (expected safe absolute path)" >&2
    exit 1
  fi
fi
if [[ -n "${PI_OPTIMISER_BIN:-}" ]]; then
  if [[ ! "$PI_OPTIMISER_BIN" =~ ^(/[A-Za-z0-9._+-]+)+$ \
        || "$PI_OPTIMISER_BIN" == *"/../"* \
        || "$PI_OPTIMISER_BIN" == */.. \
        || "$PI_OPTIMISER_BIN" == "/.." \
        || "$PI_OPTIMISER_BIN" == *[[:space:][:cntrl:]]* ]]; then
    echo "pi-optimiser: invalid PI_OPTIMISER_BIN (expected safe absolute path)" >&2
    exit 1
  fi
fi

SCRIPT_NAME=$(basename "$0")
readonly SCRIPT_NAME
SCRIPT_VERSION="9.8.0"
readonly SCRIPT_VERSION

# Globals consumed by sourced lib/util/*.sh modules; shellcheck cannot
# see across source boundaries so SC2034 would flag them spuriously.
# shellcheck disable=SC2034
MARKER_DIR="/etc/pi-optimiser"
readonly MARKER_DIR
# shellcheck disable=SC2034
STATE_FILE="$MARKER_DIR/state"
# shellcheck disable=SC2034
readonly STATE_FILE
# Path constants consumed by lib/tasks/*.sh — all intentionally
# referenced across source boundaries, so SC2034 is noise here.
# NOTE: CMDLINE_FILE and CONFIG_TXT_FILE are intentionally NOT
# readonly — detect_boot_paths() in lib/util/hardware.sh rewrites
# them for pre-Bookworm Pi OS (legacy /boot/* vs /boot/firmware/*).
# shellcheck disable=SC2034
{
LOG_FILE="/var/log/pi-optimiser.log"
APT_CONF_FILE="/etc/apt/apt.conf.d/20pi-optimiser"
SYSCTL_CONF_FILE="/etc/sysctl.d/99-pi-optimiser.conf"
JOURNALD_CONF_FILE="/etc/systemd/journald.conf.d/99-pi-optimiser.conf"
TAILSCALE_LIST_FILE="/etc/apt/sources.list.d/tailscale.list"
TAILSCALE_KEY_FILE="/usr/share/keyrings/tailscale-archive-keyring.gpg"
TMPFS_ENTRY="tmpfs /tmp tmpfs defaults,nosuid,nodev,nofail,size=200m 0 0"
DOCKER_LIST_FILE="/etc/apt/sources.list.d/docker.list"
DOCKER_KEY_FILE="/etc/apt/keyrings/docker-archive-keyring.gpg"
CMDLINE_FILE="/boot/firmware/cmdline.txt"
CONFIG_TXT_FILE="/boot/firmware/config.txt"
LIGHTDM_NOBLANK_FILE="/etc/lightdm/lightdm.conf.d/99-pi-optimiser-no-blanking.conf"
VAR_LOG_TMPFS_ENTRY="tmpfs /var/log tmpfs defaults,nosuid,nodev,nofail,mode=0755,size=50m 0 0"
VAR_LOG_TMPFILES="/etc/tmpfiles.d/pi-optimiser-varlog.conf"
LIMITS_CONF_FILE="/etc/security/limits.d/99-pi-optimiser.conf"
SYSTEMD_SYSTEM_LIMITS="/etc/systemd/system.conf.d/99-pi-optimiser.conf"
SYSTEMD_USER_LIMITS="/etc/systemd/user.conf.d/99-pi-optimiser.conf"
CONFIG_OPTIMISER_STATE="/etc/pi-optimiser/config-optimisations.json"
UNATTENDED_CONF_FILE="/etc/apt/apt.conf.d/51pi-optimiser-unattended.conf"
UNATTENDED_SERVICE="/etc/systemd/system/pi-unattended-upgrades.service"
UNATTENDED_TIMER="/etc/systemd/system/pi-unattended-upgrades.timer"
ZRAM_CONF_FILE="/etc/systemd/zram-generator.conf"
CPU_GOVERNOR_SERVICE="/etc/systemd/system/pi-optimiser-cpu-governor.service"
EEPROM_STAGING_DIR="/etc/pi-optimiser/eeprom"
}
# Mark fixed paths readonly after assignment. CMDLINE_FILE and
# CONFIG_TXT_FILE are excluded (see note above).
# shellcheck disable=SC2034  # consumed by sourced lib/tasks/*.sh modules
readonly LOG_FILE APT_CONF_FILE SYSCTL_CONF_FILE JOURNALD_CONF_FILE \
  TAILSCALE_LIST_FILE TAILSCALE_KEY_FILE TMPFS_ENTRY \
  DOCKER_LIST_FILE DOCKER_KEY_FILE LIGHTDM_NOBLANK_FILE \
  VAR_LOG_TMPFS_ENTRY VAR_LOG_TMPFILES LIMITS_CONF_FILE \
  SYSTEMD_SYSTEM_LIMITS SYSTEMD_USER_LIMITS CONFIG_OPTIMISER_STATE \
  UNATTENDED_CONF_FILE UNATTENDED_SERVICE UNATTENDED_TIMER \
  ZRAM_CONF_FILE CPU_GOVERNOR_SERVICE EEPROM_STAGING_DIR

FORCE=0
KEEP_SCREEN_BLANKING=0
DRY_RUN=0
STATUS_ONLY=0
LIST_TASKS=0
INSTALL_TAILSCALE=0
INSTALL_DOCKER=0
REQUESTED_LOCALE=""
PROXY_BACKEND=""
ZRAM_ALGO_OVERRIDE=""
INSTALL_ZRAM=0
REQUEST_OC_CONSERVATIVE=0
SECURE_SSH=0
FIRMWARE_UPDATE=0
EEPROM_UPDATE=0
INSTALL_WATCHDOG=0
INSTALL_PI5_FAN_PROFILE=0
REQUESTED_TIMEZONE=""
REQUESTED_HOSTNAME=""
SSH_IMPORT_GITHUB=""
SSH_IMPORT_URL=""

# P2 additions — new opt-in task flags.
INSTALL_PCIE_GEN3=0
THERMAL_THRESHOLDS_SET=0
TEMP_LIMIT=""
TEMP_SOFT_LIMIT=""
INITIAL_TURBO=""
REQUEST_UNDERCLOCK=0
WIFI_POWERSAVE_OFF=0
DISABLE_BLUETOOTH=0
ENABLE_DNS_CACHE=0
INSTALL_WIREGUARD=0
ALLOW_BOTH_VPN=0
INSTALL_NODE_EXPORTER=0
INSTALL_SMARTMONTOOLS=0
INSTALL_CLI_MODERN=0
INSTALL_NET_DIAG=0
DOCKER_BUILDX_MULTIARCH=0
DOCKER_CGROUPV2=0

# P3 additions — framework features.
PI_OUTPUT_JSON=0
PI_NON_INTERACTIVE=0
PI_PROFILE=""
PI_REPORT=0
PI_SNAPSHOT_ONLY=0
PI_RESTORE_PATH=""
PI_UNDO_TASK=""

# P4 additions — installed-layout maintenance flags.
PI_UNINSTALL=0
PI_MIGRATE_INSTALL=0
PI_ROLLBACK=0
# shellcheck disable=SC2034  # read by lib/features/install.sh
PI_PREFIX="${PI_OPTIMISER_PREFIX:-/opt/pi-optimiser}"

# P5 additions — self-update + TUI.
PI_DO_UPDATE=0
PI_DO_CHECK_UPDATE=0
PI_UPDATE_TIMER_ENABLE=0
PI_UPDATE_TIMER_DISABLE=0
# shellcheck disable=SC2034  # read by lib/features/update.sh
PI_REQUIRE_SIGNATURE=0
PI_FORCE_TUI=0
PI_NO_TUI=0
PI_CONFIG_FILE=""
PI_LIST_PROFILES=0
PI_VALIDATE_CONFIG_PATH=""
PI_COMPLETION_SHELL=""
PI_SHOW_CONFIG=0
PI_UNDO_ALL=0
PI_AUTO_REBOOT=0
PI_SELF_TEST=0

# P7 additions (9.2.0) — headless-hardening + Geerling/NVMe tweaks.
POWER_OFF_HALT=0
INSTALL_FIREWALL=0
NVME_TUNE=0
QUIET_BOOT=0
DISABLE_LEDS=0
INSTALL_PI_CONNECT=0
REMOVE_CUPS=0
HEADLESS_GPU_MEM=0
INSTALL_CHRONY=0
DISABLE_IPV6=0
USB_UAS_QUIRKS=0
USB_UAS_EXTRA=""
INSTALL_HAILO=0
HAILO_HARDWARE="auto"
USB_GADGET_SET=0
USB_GADGET_ENABLE=0
USB_GADGET_DISABLE=0
CLOUD_INIT_FINALIZE=0
SUDO_POLICY_SET=0
SUDO_POLICY_REQUIRED=0
SUDO_POLICY_PASSWORDLESS=0
INSTALL_OMNIBAN=0
INSTALL_KIOSK_MONITOR=0

# Pi 5 hardware, NVMe, headless power, security, and networking opt-in flags.
# shellcheck disable=SC2034  # consumed by lib/tasks/*.sh and lib/util/config_yaml.sh
{
PI5_4K_PAGES=0
PI5_RTC_CHARGE=0
PI5_POWER_OVERRIDE=0
PSU_MAX_CURRENT=""
USB_MAX_CURRENT=0
NVME_BOOT=0
PCIE_COMPAT=""
PCIE_NO_ASPM=0
PI5_FAN_MODE="balanced"
INSTALL_EARLYOOM=0
HEADLESS_POWER_SET=0
HEADLESS_POWER_SAVE=0
DISABLE_WIFI=0
HARDENED_SYSCTL=0
WIFI_COUNTRY=""
SSH_KEY_ONLY=0
TAILSCALE_ROUTER_TUNE=0
}

# P6 additions — metrics, watch mode, per-task freeze, diff-preview.
# shellcheck disable=SC2034  # read by lib/features/metrics.sh
PI_METRICS_ENABLED=1
# shellcheck disable=SC2034  # read by lib/features/metrics.sh
PI_METRICS_PATH=""
PI_WATCH=0
# shellcheck disable=SC2034  # populated from config.yaml freeze_tasks
declare -A PI_FROZEN_TASKS=()
# shellcheck disable=SC2034  # toggled by --diff; read by config_txt/cmdline helpers
PI_CONFIG_PREVIEW=0
PI_DIFF_MODE=0
# shellcheck disable=SC2034  # buffer directory used by config-preview helpers
PI_CONFIG_PREVIEW_DIR=""

# shellcheck disable=SC2034  # used by lib/util/* modules
APT_UPDATED=0
CURRENT_TASK=""
# shellcheck disable=SC2034
OS_ID=""
# shellcheck disable=SC2034
OS_ID_LIKE=""
# shellcheck disable=SC2034
OS_CODENAME=""

# shellcheck disable=SC2034
SYSTEM_MODEL=""
# shellcheck disable=SC2034
SYSTEM_PI_GEN=""
# shellcheck disable=SC2034
SYSTEM_RAM_MB=0
# shellcheck disable=SC2034
SYSTEM_BOOT_DEVICE=""
# shellcheck disable=SC2034
SYSTEM_KERNEL=""
# shellcheck disable=SC2034
SYSTEM_FIRMWARE=""
# shellcheck disable=SC2034
SYSTEM_ARCH=""

declare -a PRECHECK_WARNINGS=()
declare -a PRECHECK_BLOCKERS=()
POWER_HEALTHY=1
# Historical throttle tracker — set to 0 by preflight when vcgencmd
# reports any 0x10000 / 0x40000 / 0x80000 bit set since boot; read by
# oc_conservative (and future OC tasks) to decline pushing clocks on a
# Pi that already browned out or hit thermal limits this power-cycle.
# shellcheck disable=SC2034
POWER_HISTORY_CLEAN=1
# shellcheck disable=SC2034  # read by lib/util/apt.sh and many tasks
NETWORK_AVAILABLE=1
# shellcheck disable=SC2034  # read by lib/util/apt.sh
APT_LOCK_BUSY=0

# shellcheck disable=SC2034  # consumed by lib/util/backup.sh
declare -A BACKED_UP=()
declare -A SKIP_TASKS=()
declare -a ONLY_TASKS=()
declare -a SUMMARY_COMPLETED=()
declare -a SUMMARY_SKIPPED=()
declare -a SUMMARY_FAILED=()
# Set to 1 only when this invocation marks reboot-required. Distinct
# from persistent reboot state in config-optimisations.json.
PI_RUN_REBOOT_REQUIRED=0

# ---- Task registry ---------------------------------------------------
# Each lib/tasks/<id>.sh calls pi_task_register with its metadata.
# PI_TASK_FLAGS / GATE_FLAG / GATE_VAR / DEFAULT are recorded for P3+
# features (--profile, --report, TUI preselection) and aren't consumed
# by the main loop today; shellcheck can't see cross-file reads.
# shellcheck disable=SC2034
declare -A PI_TASK_DESC=() PI_TASK_CATEGORY=() PI_TASK_VERSION=() \
          PI_TASK_FLAGS=() PI_TASK_POWER_SENSITIVE=() PI_TASK_DEFAULT=() \
          PI_TASK_GATE_FLAG=() PI_TASK_GATE_VAR=() PI_TASK_SKIP_VAR=() \
          PI_TASK_REBOOT_REQUIRED=() PI_TASK_ALWAYS_RUN=() PI_TASK_RUNNER=() \
          PI_TASK_REFRESH_DAYS=()
declare -a PI_TASK_ORDER=()

# Refresh overrides for maintenance tasks. Empty default means "use
# each task's registry default"; per-task values accept manual, always,
# or an integer day interval.
PI_REFRESH_DEFAULT_MIN_DAYS=""
# shellcheck disable=SC2034  # populated by CLI/config; read by refresh helpers
declare -A PI_REFRESH_TASK_MIN_DAYS=()
PI_REFRESH_DETAIL=""
PI_REFRESH_AGE_DAYS=""
PI_REFRESH_NEXT_DUE=""

TASK_SKIP_REASON=""

TASK_STATE_STATUS=""
TASK_STATE_TIMESTAMP=""
TASK_STATE_DESC=""
TASK_STATE_VERSION=""

# Register a task with metadata. Usage:
#   pi_task_register <id> key=value [key=value ...]
# Recognised keys: description, category, version, flags, gate_flag,
# gate_var, default_enabled, power_sensitive, refresh_days. Unknown keys
# are ignored so newer tasks on older framework versions degrade gracefully.
# shellcheck disable=SC2034
pi_task_register() {
  local id=$1
  shift
  # A second registration for the same id would silently override the
  # first — a paste error in lib/tasks/ could break a task without
  # anything tripping. Warn so the conflict is visible.
  if [[ -n "${PI_TASK_DESC[$id]:-}" ]]; then
    echo "pi-optimiser: duplicate task registration for '$id'; later definition wins" >&2
  fi
  PI_TASK_DESC[$id]="unknown"
  PI_TASK_CATEGORY[$id]="unknown"
  PI_TASK_VERSION[$id]="1.0.0"
  PI_TASK_FLAGS[$id]=""
  PI_TASK_GATE_FLAG[$id]=""
  PI_TASK_GATE_VAR[$id]=""
  PI_TASK_DEFAULT[$id]="1"
  PI_TASK_POWER_SENSITIVE[$id]="0"
  PI_TASK_REFRESH_DAYS[$id]=""
  PI_TASK_RUNNER[$id]="run_$id"
  local arg key value
  for arg in "$@"; do
    key=${arg%%=*}
    value=${arg#*=}
    case $key in
      description)     PI_TASK_DESC[$id]=$value ;;
      category)        PI_TASK_CATEGORY[$id]=$value ;;
      version)         PI_TASK_VERSION[$id]=$value ;;
      flags)           PI_TASK_FLAGS[$id]=$value ;;
      gate_flag)       PI_TASK_GATE_FLAG[$id]=$value ;;
      gate_var)        PI_TASK_GATE_VAR[$id]=$value ;;
      skip_var)        PI_TASK_SKIP_VAR[$id]=$value ;;
      reboot_required) PI_TASK_REBOOT_REQUIRED[$id]=$value ;;
      refresh_days)    PI_TASK_REFRESH_DAYS[$id]=$value ;;
      always_run)      PI_TASK_ALWAYS_RUN[$id]=$value ;;
      default_enabled) PI_TASK_DEFAULT[$id]=$value ;;
      power_sensitive) PI_TASK_POWER_SENSITIVE[$id]=$value ;;
      runner)          PI_TASK_RUNNER[$id]=$value ;;
    esac
  done
}

# Record a skip reason for the current task. Caller must `return 2`.
pi_skip_reason() {
  TASK_SKIP_REASON="$CURRENT_TASK ($*)"
}

# Source every lib/tasks/*.sh in sorted order; each file self-registers.
# A file is treated as a task only if it contains a `pi_task_register`
# call — stray scripts dropped in the directory by hand or by a sloppy
# rsync won't be re-executed (they'd re-enter main and exit 1).
pi_load_tasks() {
  local tasks_dir="$SCRIPT_DIR/lib/tasks"
  if [[ ! -d "$tasks_dir" ]]; then
    echo "pi-optimiser: missing task directory $tasks_dir" >&2
    exit 1
  fi
  # nullglob: an empty tasks/ directory should yield zero loop
  # iterations, not one pass on the literal "tasks/*.sh" string
  # (which the defensive `[[ -f ... ]] || continue` below would
  # discard anyway — but belt-and-braces is cheap here).
  local _task_file _nullglob_was_set=0
  shopt -q nullglob && _nullglob_was_set=1
  shopt -s nullglob
  for _task_file in "$tasks_dir"/*.sh; do
    [[ -f "$_task_file" ]] || continue
    if ! grep -q '^[[:space:]]*pi_task_register[[:space:]]' "$_task_file"; then
      log_warn "Skipping $_task_file (no pi_task_register call found)"
      continue
    fi
    # shellcheck source=/dev/null
    source "$_task_file"
  done
  (( _nullglob_was_set == 1 )) || shopt -u nullglob
}

# Load lib/MANIFEST and populate PI_TASK_ORDER. Strict on missing task
# files; lenient on registered tasks absent from the manifest (appends
# them at the end so drop-in task files still run).
pi_load_manifest() {
  local manifest="$SCRIPT_DIR/lib/MANIFEST"
  PI_TASK_ORDER=()
  if [[ ! -f "$manifest" ]]; then
    echo "pi-optimiser: missing lib/MANIFEST" >&2
    exit 1
  fi
  local line id
  local -A _manifest_seen=()
  while IFS= read -r line || [[ -n "$line" ]]; do
    line=${line%%#*}
    line=${line//[[:space:]]/}
    [[ -z "$line" ]] && continue
    if [[ -z "${PI_TASK_DESC[$line]:-}" ]]; then
      echo "pi-optimiser: MANIFEST lists '$line' but no task of that id is registered" >&2
      exit 1
    fi
    PI_TASK_ORDER+=("$line")
    _manifest_seen[$line]=1
  done < "$manifest"
  for id in "${!PI_TASK_DESC[@]}"; do
    if [[ -z "${_manifest_seen[$id]:-}" ]]; then
      log_warn "Task '$id' registered but missing from MANIFEST; appending to end"
      PI_TASK_ORDER+=("$id")
    fi
  done
}

# Print command usage information.
usage() {
  # When $0 starts with `./` the user invoked a checkout directly, so
  # keep the `./` prefix in the usage line. An absolute path (launcher
  # symlink, e.g. /usr/local/sbin/pi-optimiser) or a bare name means
  # pi-optimiser is installed — display just the command name.
  local invoke
  if [[ "$0" == ./* ]]; then
    invoke="./$SCRIPT_NAME"
  else
    invoke="$SCRIPT_NAME"
  fi
  cat <<USAGE
Usage: sudo $invoke [options]

Options:
  --force                Re-run tasks even if already completed
  --dry-run              Print actions without changing the system
  --status               Show current optimisation status and exit
  --list-tasks           List available optimisation tasks and exit
  --skip <task>          Skip the named task (may be repeated)
  --only <task>          Run only the named task (may be repeated)
  --install-tailscale    Configure the Tailscale repository and install the package
  --tailscale-router-tune Enable IP forwarding and UDP GRO offload for Tailscale routing
  --install-docker       Configure Docker repository if possible and install Engine
  --locale <locale>      Set default system locale (e.g. en_US.UTF-8)
  --proxy-backend <val>  Configure nginx reverse proxy backend (use off/disable/disabled to remove)
  --install-zram         Enable compressed ZRAM swap configuration task
  --zram-algo <algo>     Override ZRAM compression algorithm (lz4|zstd|disabled)
  --install-earlyoom     Install and enable earlyoom to prevent OOM freezes
  --overclock-conservative Enable CPU/GPU overclock profile (Pi 5/500 2.8 GHz, 4/400/3/Zero 2 firmware-safe)
  --secure-ssh           Harden sshd config and enable fail2ban protection
  --ssh-key-only         Disable SSH password auth (requires verified authorized_keys)
  --firmware-update      Run rpi-update non-interactively to install latest firmware
  --eeprom-update        Refresh Raspberry Pi bootloader EEPROM via rpi-eeprom-update
  --enable-watchdog      Enable hardware watchdog (dtparam=watchdog=on + systemd)
  --pi5-fan-profile      Apply a Pi 5 PWM fan curve (temps 50/60/67/75 C)
  --pi5-fan-mode <mode>  Pi 5 PWM fan curve preset: quiet | balanced | aggressive
  --timezone <tz>        Set system timezone (e.g. Europe/London)
  --hostname <name>      Set system hostname
  --ssh-import-github <u> Append authorized_keys from https://github.com/<u>.keys
  --ssh-import-url <url> Append authorized_keys from a https://... URL
  --pcie-gen3            Enable Pi 5 PCIe Gen 3 (dtparam=pciex1_gen=3)
  --pcie-compat <modes>  Pi 5 PCIe compatibility overlays: no-mip, 32bit-dma (comma-separated)
  --pi5-4k-pages         Pi 5: boot 4KB-page kernel (kernel8.img) for jemalloc/container compat
  --pi5-rtc-charge       Pi 5: enable 3.0V trickle charge for rechargeable ML2020 RTC battery
  --psu-max-current <mA> Pi 5 EEPROM: set non-PD PSU current limit (3000..5000 mA)
  --usb-max-current      Pi 5: lift USB-A current cap (usb_max_current_enable=1)
  --temp-limit <C>       Set firmware temp_limit (°C)
  --temp-soft-limit <C>  Set firmware temp_soft_limit (°C)
  --initial-turbo <sec>  Set firmware initial_turbo window (seconds)
  --underclock           Apply low-power underclock profile (conflicts with OC)
  --wifi-country <CC>    Set Wi-Fi regulatory domain ISO country code (e.g. GB, US)
  --wifi-powersave-off   Disable Wi-Fi power save via NetworkManager or systemd helper
  --disable-bluetooth    Disable and mask Bluetooth stack + overlay
  --enable-dns-cache     Enable systemd-resolved stub DNS cache
  --install-wireguard    Install wireguard-tools (mutex with Tailscale)
  --allow-both-vpn       Allow Tailscale + WireGuard together
  --install-node-exporter  Install prometheus-node-exporter on :9100
  --install-smartmontools  Install smartmontools + enable smartd
  --install-cli-modern   Install modern CLI bundle (ncdu/ripgrep/fd/bat/nvim)
  --install-net-diag     Install network diagnostics (nmap/iperf3/tcpdump)
  --docker-buildx-multiarch  Install qemu-user-static + seed binfmt for buildx
  --docker-cgroupv2      Enable memory cgroups in cmdline.txt for Docker
  --install-firewall     Install and enable UFW (deny-in, allow SSH + VPN meshes)
  --hardened-sysctl      Apply kernel network and memory security hardening sysctl drop-in
  --power-off-halt       Pi 5: cut 3V3 on shutdown (~0.01 W idle; disable if HATs use 3V3)
  --nvme-tune            Disable NVMe APST for compatibility with some Pi 5 NVMe HATs
  --nvme-boot            Pi 5: configure EEPROM NVMe boot order (0xf416) and PCIE_PROBE=1
  --pcie-no-aspm         Disable PCIe ASPM/L0s alongside NVMe APST for HAT stability
  --quiet-boot           Hide the rainbow splash and silence kernel log at boot
  --disable-leds         Turn off activity/power/ethernet LEDs (headless/rack)
  --install-pi-connect   Install Raspberry Pi Connect (browser-based remote access)
  --remove-cups          Purge CUPS/printer packages (auto on kiosk/server/headless-iot)
  --headless-gpu-mem     Pi <=4: shrink GPU mem split to 16 MB for headless (Pi 5 ignored)
  --headless-power-save  Disable camera/display auto-detect and audio on headless Pis
  --disable-wifi         Disable onboard Wi-Fi overlay (refuses if default route uses wlan*)
  --install-chrony       Replace systemd-timesyncd with chrony (flaky-network devices)
  --disable-ipv6         Disable IPv6 via sysctl (leaves a restorable drop-in)
  --usb-uas-quirks       Auto-detect known-bad USB-SATA adapters and disable UAS
  --usb-uas-extra <list> Extra VID:PID pairs for UAS quirks (comma-separated)
  --install-hailo        Pi 5: install Hailo NPU drivers for Hailo hardware
  --hailo-hardware <hw>  Hailo hardware family: auto | hat | hat2 (default: auto)
  --enable-usb-gadget    Trixie: enable USB Ethernet gadget mode via rpi-usb-gadget
  --disable-usb-gadget   Disable USB Ethernet gadget mode via rpi-usb-gadget
  --cloud-init-finalize  Disable cloud-init after first-boot provisioning has completed
  --sudo-password-required Remove Raspberry Pi passwordless sudo drop-ins
  --sudo-passwordless    Restore passwordless sudo for the sudo group
  --install-omniban      Install omniban, the unified firewall/IDS ban manager
  --install-kiosk-monitor Install kiosk-monitor, the self-healing fullscreen kiosk watchdog
  --profile <name>       Apply flag bundle: kiosk | server | desktop | headless-iot
  --report               Print a human-readable state report and exit
  --snapshot             Tar key config files to /etc/pi-optimiser/snapshots and exit
  --restore <path>       Restore a snapshot tarball and exit
  --undo <task>          Restore files changed during the last run of <task>
  --output <fmt>         Output format: text (default) or json
  --yes, -y              Non-interactive mode; assume yes to any future prompts
  --non-interactive      Alias of --yes
  --uninstall            Remove /opt/pi-optimiser install tree and launcher symlink
  --migrate              Copy this checkout into /opt/pi-optimiser and symlink the launcher
  --rollback             Flip /opt/pi-optimiser/current to the previous release
  --update               Self-update from the GitHub repo (master, unless PI_OPTIMISER_REF set)
  --check-update         Show whether a newer commit exists on the tracking ref
  --require-signature    Abort --update unless the release tarball carries a valid minisign signature
  --enable-update-timer  Install a daily systemd timer that runs --update --yes
  --disable-update-timer Remove the update timer and service unit
  --tui                  Launch the interactive whiptail menu (default on a TTY with no action flags)
  --no-tui               Suppress the interactive menu even on a TTY
  --config <path>        Read a YAML config file; CLI flags still override individual keys
  --no-config            Ignore /etc/pi-optimiser/config.yaml even if present
  --list-profiles        Print the built-in profiles and what they enable, then exit
  --validate-config <p>  Check a config.yaml for parse errors, then exit (no side effects)
  --completion <shell>   Emit a completion script for {bash,zsh} on stdout and exit
  --show-config          Print the effective config (CLI + YAML + defaults) and exit
  --undo --all           Roll back every task completed in the most recent run
  --self-test            Run every task's preconditions read-only and report results
  --reboot               Reboot immediately after a successful run (if reboot required)
  --keep-screen-blanking Keep default desktop blanking behaviour
  --watch                Re-run on config.yaml changes (requires inotify-tools)
  --no-metrics           Skip writing Prometheus textfile-collector metrics
  --metrics-path <path>  Override Prometheus metrics output path
  --diff                 Preview proposed config.txt/cmdline.txt changes without writing
  --freeze-task <id>     Treat <id> as completed even if its version bumps (repeatable)
  --refresh-default-days <days|0|manual|always>
                          Default refresh interval for refreshable completed tasks
  --refresh-task <task=days|0|manual|always>
                          Override refresh interval for one refreshable task (repeatable)
  --help                 Show this help message and exit
  --version              Print script version and exit

Tasks can be referenced by their short name shown with --list-tasks or --status.
USAGE
}

# Source shared utility modules from lib/util/. The main script resolves
# its own location so it can be invoked via symlink (e.g. the launcher
# at /usr/local/sbin/pi-optimiser) or absolute path. readlink -f chases
# the symlink to the real release tree under /opt/pi-optimiser/.
_pi_self=${BASH_SOURCE[0]}
if command -v readlink >/dev/null 2>&1; then
  _resolved=$(readlink -f "$_pi_self" 2>/dev/null || echo "$_pi_self")
else
  _resolved=$_pi_self
fi
SCRIPT_DIR=$(cd "$(dirname "$_resolved")" && pwd)
unset _pi_self _resolved
LIB_UTIL_DIR="$SCRIPT_DIR/lib/util"
if [[ ! -d "$LIB_UTIL_DIR" ]]; then
  echo "pi-optimiser: missing library directory $LIB_UTIL_DIR" >&2
  echo "  Re-download the project, run install.sh, or run --migrate from a checkout." >&2
  exit 1
fi
for _util in log python state backup config_txt cmdline fstab sshd apt systemd model hardware preflight validate config_yaml; do
  _util_path="$LIB_UTIL_DIR/${_util}.sh"
  if [[ ! -f "$_util_path" ]]; then
    echo "pi-optimiser: missing utility $_util_path" >&2
    exit 1
  fi
  # shellcheck source=/dev/null
  source "$_util_path"
done
unset _util _util_path

# Framework features live in lib/features/*.sh. Missing the directory
# is not fatal (older installs) but missing individual files is logged.
LIB_FEATURES_DIR="$SCRIPT_DIR/lib/features"
if [[ -d "$LIB_FEATURES_DIR" ]]; then
  for _feat in profiles report snapshot undo install update completion metrics watch diff; do
    _feat_path="$LIB_FEATURES_DIR/${_feat}.sh"
    if [[ -f "$_feat_path" ]]; then
      # shellcheck source=/dev/null
      source "$_feat_path"
    fi
  done
  unset _feat _feat_path
fi

# UI module — whiptail TUI.
LIB_UI_DIR="$SCRIPT_DIR/lib/ui"
if [[ -f "$LIB_UI_DIR/tui.sh" ]]; then
  # shellcheck source=/dev/null
  source "$LIB_UI_DIR/tui.sh"
fi

# Return previously configured proxy backend from state file.
get_stored_proxy_backend() {
  local backend
  if backend=$(read_json_field "$CONFIG_OPTIMISER_STATE" "proxy.backend" 2>/dev/null); then
    printf '%s\n' "$backend"
    return 0
  fi
  return 1
}

# Honour --skip/--only filters when deciding task execution.
should_run_task() {
  local task=$1
  if [[ -n ${SKIP_TASKS[$task]:-} ]]; then
    return 1
  fi
  if ((${#ONLY_TASKS[@]} > 0)); then
    local item
    for item in "${ONLY_TASKS[@]}"; do
      if [[ "$item" == "$task" ]]; then
        return 0
      fi
    done
    return 1
  fi
  return 0
}

# Return success when a task's gate is active. Most tasks have one
# gate_var, but a few represent multiple inputs in one task file.
pi_task_gate_active() {
  local task=$1
  case "$task" in
    ssh_import)
      [[ -n "${SSH_IMPORT_GITHUB:-}" || -n "${SSH_IMPORT_URL:-}" ]]
      return
      ;;
    wifi_bt_power)
      [[ ${WIFI_POWERSAVE_OFF:-0} -ne 0 || ${DISABLE_BLUETOOTH:-0} -ne 0 ]]
      return
      ;;
    zram)
      [[ ${INSTALL_ZRAM:-0} -ne 0 || "${ZRAM_ALGO_OVERRIDE:-}" == "disabled" ]]
      return
      ;;
    pi5_power_override)
      [[ ${PI5_POWER_OVERRIDE:-0} -ne 0 || -n "${PSU_MAX_CURRENT:-}" || ${USB_MAX_CURRENT:-0} -ne 0 ]]
      return
      ;;
    headless_power)
      [[ ${HEADLESS_POWER_SET:-0} -ne 0 || ${HEADLESS_POWER_SAVE:-0} -ne 0 || ${DISABLE_WIFI:-0} -ne 0 ]]
      return
      ;;
    nvme_tune)
      [[ ${NVME_TUNE:-0} -ne 0 || ${PCIE_NO_ASPM:-0} -ne 0 ]]
      return
      ;;
    secure_ssh)
      [[ ${SECURE_SSH:-0} -ne 0 || ${SSH_KEY_ONLY:-0} -ne 0 ]]
      return
      ;;
    tailscale)
      [[ ${INSTALL_TAILSCALE:-0} -ne 0 || ${TAILSCALE_ROUTER_TUNE:-0} -ne 0 ]]
      return
      ;;
  esac
  local gate=${PI_TASK_GATE_VAR[$task]:-}
  if [[ -n "$gate" ]]; then
    local val="${!gate:-}"
    [[ -n "$val" && "$val" != "0" ]]
    return
  fi
  return 0
}

pi_refresh_value_valid() {
  local value=${1,,}
  case "$value" in
    manual|always)
      return 0
      ;;
    ''|*[!0-9]*)
      return 1
      ;;
    *)
      (( 10#$value <= 3650 ))
      ;;
  esac
}

pi_refresh_normalize_value() {
  local value=${1,,}
  if [[ $value =~ ^[0-9]+$ ]]; then
    local days=$((10#$value))
    [[ $days -eq 0 ]] && value="always" || value=$days
  fi
  if pi_refresh_value_valid "$value"; then
    printf '%s\n' "$value"
    return 0
  fi
  return 1
}

pi_refresh_policy_for_task() {
  local task=$1
  local policy=""
  if [[ -n "${PI_REFRESH_TASK_MIN_DAYS[$task]+set}" ]]; then
    policy=${PI_REFRESH_TASK_MIN_DAYS[$task]}
  elif [[ -n "${PI_REFRESH_DEFAULT_MIN_DAYS:-}" && -n "${PI_TASK_REFRESH_DAYS[$task]:-}" ]]; then
    policy=$PI_REFRESH_DEFAULT_MIN_DAYS
  else
    policy=${PI_TASK_REFRESH_DAYS[$task]:-}
  fi
  [[ -n "$policy" ]] || return 1
  pi_refresh_normalize_value "$policy"
}

pi_refresh_policy_label() {
  local policy=$1
  case "$policy" in
    manual) printf '%s\n' "manual" ;;
    always) printf '%s\n' "every apply" ;;
    1)      printf '%s\n' "1 day" ;;
    *)      printf '%s\n' "$policy days" ;;
  esac
}

pi_refresh_task_due() {
  local task=$1
  local timestamp=$2
  PI_REFRESH_DETAIL=""
  PI_REFRESH_AGE_DAYS=""
  PI_REFRESH_NEXT_DUE=""

  local policy
  policy=$(pi_refresh_policy_for_task "$task") || return 1
  case "$policy" in
    manual)
      PI_REFRESH_DETAIL="refresh manual"
      return 1
      ;;
    always)
      PI_REFRESH_DETAIL="refresh every apply"
      return 0
      ;;
  esac

  local out
  out=$(PI_REFRESH_TS="$timestamp" PI_REFRESH_DAYS="$policy" run_python <<'PY' || printf 'invalid\t\t\t\n'
import os
from datetime import datetime, timezone, timedelta

raw = os.environ.get("PI_REFRESH_TS", "")
days = int(os.environ["PI_REFRESH_DAYS"])
try:
    # State timestamps are ISO-8601 with an offset. Accept trailing Z too
    # so hand-written state and older tooling still parse.
    ts = datetime.fromisoformat(raw.replace("Z", "+00:00"))
except Exception:
    print("invalid\t\t\t")
    raise SystemExit(0)
if ts.tzinfo is None:
    ts = ts.replace(tzinfo=timezone.utc)
now = datetime.now(ts.tzinfo)
due = ts + timedelta(days=days)
age = max(0, int((now - ts).total_seconds() // 86400))
status = "due" if now >= due else "fresh"
print(f"{status}\t{age}\t{due.date().isoformat()}\t{days}")
PY
  )
  local status _refresh_days
  IFS=$'\t' read -r status PI_REFRESH_AGE_DAYS PI_REFRESH_NEXT_DUE _refresh_days <<< "$out"
  if [[ $status == "invalid" ]]; then
    PI_REFRESH_DETAIL="refresh due (last timestamp unreadable)"
    return 0
  fi
  if [[ $status == "due" ]]; then
    PI_REFRESH_DETAIL="refresh due (${PI_REFRESH_AGE_DAYS}d >= ${_refresh_days}d)"
    return 0
  fi
  PI_REFRESH_DETAIL="next refresh ${PI_REFRESH_NEXT_DUE}"
  return 1
}

pi_refresh_task_status_label() {
  local task=$1
  local timestamp=$2
  local policy
  policy=$(pi_refresh_policy_for_task "$task") || return 1
  if [[ $policy == "manual" ]]; then
    printf '%s\n' "refresh manual"
    return 0
  fi
  pi_refresh_task_due "$task" "$timestamp" || true
  printf '%s\n' "$PI_REFRESH_DETAIL"
}

# Run a registered task with idempotent state tracking. Interprets the
# task runner's exit code: 0=done (mark completed), 2=skipped (no state
# change), anything else=failed.
apply_once() {
  local task=$1
  local desc=${PI_TASK_DESC[$task]:-$task}
  local runner=${PI_TASK_RUNNER[$task]:-run_$task}
  CURRENT_TASK="$task"
  TASK_SKIP_REASON=""
  # --freeze-task / config.yaml freeze_tasks: pin a task at its current
  # recorded version. Frozen always wins — over --force, --diff, and
  # --dry-run — since the user explicitly opted out of running this id.
  if [[ -n "${PI_FROZEN_TASKS[$task]:-}" ]]; then
    log_info "Skipping $task (frozen)"
    SUMMARY_SKIPPED+=("$task (frozen)")
    return 0
  fi
  # --diff runs before the already-completed short-circuit because the
  # user wants to see what the current config would do, even for tasks
  # that have already been applied. No state mutation, no real runner.
  if [[ ${PI_CONFIG_PREVIEW:-0} -eq 1 ]]; then
    local _preview_fn="pi_preview_${task}"
    if declare -F "$_preview_fn" >/dev/null 2>&1; then
      "$_preview_fn" || true
      SUMMARY_SKIPPED+=("$task (preview)")
    else
      SUMMARY_SKIPPED+=("$task (no preview available)")
    fi
    return 0
  fi
  # A task may define pi_<id>_value_changed to signal that the live
  # system state differs from the requested value (e.g. hostname /
  # timezone / locale where the user has asked for something different
  # from what is currently applied). When that hook returns 0, bypass
  # the already-completed short-circuit so the task re-runs.
  local _value_changed=1
  local _changed_fn="pi_${task}_value_changed"
  if declare -F "$_changed_fn" >/dev/null 2>&1 && "$_changed_fn"; then
    _value_changed=0
  fi
  local _gate_active=1
  if pi_task_gate_active "$task"; then
    _gate_active=0
  fi
  local _task_completed=1 _refresh_due=1 _refresh_detail="" \
        _version_due=1 _version_detail="" _current_version _ran_version
  _current_version=${PI_TASK_VERSION[$task]:-1.0.0}
  if is_task_done "$task"; then
    _task_completed=0
    _ran_version=${TASK_STATE_VERSION:-}
    if [[ ${_ran_version:-} != "$_current_version" ]]; then
      _version_detail="task version changed (${_ran_version:-unknown} -> $_current_version)"
      if [[ $_gate_active -eq 0 ]]; then
        _version_due=0
      fi
    fi
    if [[ $_gate_active -eq 0 && $_version_due -ne 0 && $_value_changed -ne 0 ]] \
       && pi_refresh_task_due "$task" "$TASK_STATE_TIMESTAMP"; then
      _refresh_due=0
      _refresh_detail=$PI_REFRESH_DETAIL
    elif [[ -n "${PI_TASK_REFRESH_DAYS[$task]:-}" || -n "${PI_REFRESH_TASK_MIN_DAYS[$task]+set}" ]]; then
      _refresh_detail=$(pi_refresh_task_status_label "$task" "$TASK_STATE_TIMESTAMP" 2>/dev/null || true)
    fi
  fi
  if [[ $FORCE -eq 0 && ${PI_TASK_ALWAYS_RUN[$task]:-0} != "1" && $_value_changed -ne 0 && $_version_due -ne 0 && $_refresh_due -ne 0 ]] \
       && [[ $_task_completed -eq 0 ]]; then
    if [[ -n "$_version_detail" && $_gate_active -ne 0 ]]; then
      log_info "Skipping $task (already completed; $_version_detail but task is not requested)"
      SUMMARY_SKIPPED+=("$task ($_version_detail; not requested)")
    elif [[ -n "$_refresh_detail" && "$_refresh_detail" != "refresh manual" ]]; then
      log_info "Skipping $task (already completed; $_refresh_detail)"
      SUMMARY_SKIPPED+=("$task ($_refresh_detail)")
    else
      log_info "Skipping $task (already completed)"
      SUMMARY_SKIPPED+=("$task (already completed)")
    fi
    return 0
  fi
  if [[ $_value_changed -eq 0 && $_task_completed -eq 0 ]]; then
    log_info "Re-running $task: requested value differs from current system state"
  elif [[ $_version_due -eq 0 ]] && [[ $_task_completed -eq 0 ]]; then
    log_info "Re-running $task: $_version_detail"
  elif [[ $_refresh_due -eq 0 ]] && [[ $_task_completed -eq 0 ]]; then
    log_info "Re-running $task: $_refresh_detail"
  fi
  if [[ $FORCE -eq 1 && $DRY_RUN -eq 0 && $_gate_active -eq 0 ]]; then
    # --force re-runs a task, so drop its completion marker to bypass the
    # is_task_done short-circuit. Guards:
    #   - $DRY_RUN -eq 0: --dry-run must not mutate state.json.
    #   - pi_task_gate_active: only clear a task that will ACTUALLY run.
    #     Without this, a blanket `--force` (no opt-in flags) wiped the
    #     completion marker of every gated task — docker, zram,
    #     node_exporter, ... — because the runner self-skips (return 2)
    #     and the rc==2 path never re-records state, leaving --status /
    #     --report / metrics showing installed tasks as never-run.
    clear_task_state "$task"
  fi
  log_info "Running task $task: $desc"
  if [[ $DRY_RUN -eq 1 ]]; then
    # Consult the task's gate_var/skip_var metadata (set by
    # pi_task_register) so dry-run can tell "opt-in not requested" and
    # "explicitly suppressed" apart from "would actually run".
    if ! pi_task_gate_active "$task"; then
      local _gate=${PI_TASK_GATE_VAR[$task]:-request}
      log_info "[dry-run] $task would skip — $_gate is unset"
      SUMMARY_SKIPPED+=("$task (not requested)")
      return 0
    fi
    local _skip=${PI_TASK_SKIP_VAR[$task]:-}
    if [[ -n "$_skip" ]]; then
      local _skip_val="${!_skip:-}"
      if [[ -n "$_skip_val" && "$_skip_val" != "0" ]]; then
        log_info "[dry-run] $task would skip — $_skip is set"
        SUMMARY_SKIPPED+=("$task (suppressed by $_skip)")
        return 0
      fi
    fi
    log_info "[dry-run] $task would run"
    SUMMARY_SKIPPED+=("$task (dry-run)")
    return 0
  fi
  local rc=0
  "$runner" || rc=$?
  case $rc in
    0)
      set_task_state "$task" "completed" "$desc"
      log_info "Completed task $task"
      SUMMARY_COMPLETED+=("$task")
      # Tasks that edit /boot/firmware/* or firmware/EEPROM flag the
      # run as needing a reboot via the `reboot_required=1` metadata.
      if [[ ${PI_TASK_REBOOT_REQUIRED[$task]:-0} == "1" ]]; then
        pi_mark_reboot_required "$task"
      fi
      ;;
    2)
      local reason=${TASK_SKIP_REASON:-"$task (task skipped)"}
      SUMMARY_SKIPPED+=("$reason")
      ;;
    *)
      set_task_state "$task" "failed" "$desc"
      log_error "Task $task failed (rc=$rc)"
      SUMMARY_FAILED+=("$task")
      if declare -F _backup_journal_flush >/dev/null 2>&1; then
        _backup_journal_flush "$task"
      fi
      return 1
      ;;
  esac
  # Flush the per-task NDJSON backup buffer with a single Python call
  # rather than invoking Python once per backed-up file. Even a task
  # that writes 10 files now pays ~100ms total instead of ~1s.
  if declare -F _backup_journal_flush >/dev/null 2>&1; then
    _backup_journal_flush "$task"
  fi
}

# Show current task status table, walking the registry in manifest order.
# The "current" column is the task's version on disk today; "ran" is the
# version that was recorded the last time the task completed. When they
# diverge, the next active apply reruns the task and records the new
# version on success.
print_status() {
  ensure_marker_store
  if [[ ${PI_OUTPUT_JSON:-0} -eq 1 ]]; then
    _print_status_json
    return 0
  fi
  printf '%-18s %-8s %-8s %-12s %-25s %s\n' "TASK" "CURRENT" "RAN" "STATUS" "TIMESTAMP" "DETAILS"
  printf '%-18s %-8s %-8s %-12s %-25s %s\n' "----" "-------" "---" "------" "---------" "-------"
  local task status timestamp details current_v ran_v desc
  for task in "${PI_TASK_ORDER[@]}"; do
    current_v=${PI_TASK_VERSION[$task]:-1.0.0}
    desc=${PI_TASK_DESC[$task]:-}
    if get_task_state "$task"; then
      status="$TASK_STATE_STATUS"
      timestamp="$TASK_STATE_TIMESTAMP"
      details="$TASK_STATE_DESC"
      ran_v=${TASK_STATE_VERSION:-"--"}
      if [[ "$status" == "completed" ]]; then
        if [[ "$ran_v" != "--" && "$ran_v" != "$current_v" ]]; then
          details+=" [task update pending: $ran_v -> $current_v]"
        fi
        local refresh_label
        refresh_label=$(pi_refresh_task_status_label "$task" "$timestamp" 2>/dev/null || true)
        [[ -n "$refresh_label" ]] && details+=" [$refresh_label]"
      fi
    else
      status="pending"
      timestamp="--"
      details="$desc"
      ran_v="--"
    fi
    printf '%-18s %-8s %-8s %-12s %-25s %s\n' \
      "$task" "$current_v" "$ran_v" "$status" "$timestamp" "$details"
  done
}

# JSON variant used when --output json is set.
_print_status_json() {
  local _version_pairs="" _task
  for _task in "${PI_TASK_ORDER[@]}"; do
    _version_pairs+="${_task}=${PI_TASK_VERSION[$_task]:-1.0.0}"$'\n'
  done
  STATE_JSON_PATH="$STATE_JSON_FILE" \
  PI_ORDER_LIST="${PI_TASK_ORDER[*]}" \
  PI_TASK_VERSION_LIST="$_version_pairs" \
  run_python <<'PY'
import json, os, sys
state_path = os.environ.get("STATE_JSON_PATH", "")
order = os.environ.get("PI_ORDER_LIST", "").split()
versions = {}
for raw in os.environ.get("PI_TASK_VERSION_LIST", "").splitlines():
    if "=" in raw:
        tid, version = raw.split("=", 1)
        versions[tid] = version
try:
    with open(state_path) as fh:
        state = json.load(fh)
except Exception:
    state = {}
tasks_state = (state.get("tasks") or {})

out = {
    "schema_version": state.get("schema_version", 2),
    "order": order,
    "tasks": [],
}
for tid in order:
    rec = tasks_state.get(tid, {})
    current_version = versions.get(tid, "1.0.0")
    ran_version = rec.get("task_version")
    out["tasks"].append({
        "id": tid,
        "status": rec.get("status", "pending"),
        "timestamp": rec.get("timestamp"),
        "task_version_current": current_version,
        "task_version_ran": ran_version,
        "task_version_pending": bool(ran_version and ran_version != current_version),
        "description": rec.get("description"),
    })
json.dump(out, sys.stdout, indent=2, sort_keys=True)
sys.stdout.write("\n")
PY
}

# Emit post-run summary across completed/skipped/failed tasks.
print_run_summary() {
  echo
  log_info "Run summary:"
  local item
  if ((${#SUMMARY_COMPLETED[@]} > 0)); then
    for item in "${SUMMARY_COMPLETED[@]}"; do
      log_info "  completed: $item"
    done
  else
    log_info "  completed: none"
  fi
  if ((${#SUMMARY_SKIPPED[@]} > 0)); then
    for item in "${SUMMARY_SKIPPED[@]}"; do
      log_info "  skipped: $item"
    done
  else
    log_info "  skipped: none"
  fi
  if ((${#SUMMARY_FAILED[@]} > 0)); then
    for item in "${SUMMARY_FAILED[@]}"; do
      log_warn "  failed: $item"
    done
  fi
  if ((${#PRECHECK_BLOCKERS[@]} > 0)); then
    log_warn "  preflight blockers: ${PRECHECK_BLOCKERS[*]}"
  fi
  if ((${#PRECHECK_WARNINGS[@]} > 0)); then
    log_warn "  preflight warnings: ${PRECHECK_WARNINGS[*]}"
  fi
  if [[ ${PI_RUN_REBOOT_REQUIRED:-0} -eq 1 ]]; then
    log_warn "  >>> REBOOT REQUIRED: one or more tasks changed boot/firmware config in this run <<<"
    log_warn "      Reboot the Pi when convenient for the changes to take effect."
  fi
}

# List all registered tasks in manifest order with their versions.
list_tasks() {
  printf '%-18s %-8s %-20s %s\n' "TASK" "VERSION" "CATEGORY" "DESCRIPTION"
  printf '%-18s %-8s %-20s %s\n' "----" "-------" "--------" "-----------"
  local task
  for task in "${PI_TASK_ORDER[@]}"; do
    printf '%-18s %-8s %-20s %s\n' \
      "$task" \
      "${PI_TASK_VERSION[$task]:-1.0.0}" \
      "${PI_TASK_CATEGORY[$task]:-unknown}" \
      "${PI_TASK_DESC[$task]:-}"
  done
  echo
  echo "Opt-in tasks require their respective --flag (see --help)."
}

# Parse CLI arguments and populate global flags.
# shellcheck disable=SC2034  # globals set here are read by lib/tasks/*.sh
parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --force)
        FORCE=1
        ;;
      --dry-run)
        DRY_RUN=1
        ;;
      --status)
        STATUS_ONLY=1
        ;;
      --list-tasks)
        LIST_TASKS=1
        ;;
      --skip)
        if [[ $# -lt 2 ]]; then
          echo "--skip requires a task name" >&2
          exit 1
        fi
        if ! validate_task_id "$2"; then
          echo "--skip: invalid task id '$2' (expected snake_case)" >&2
          exit 1
        fi
        SKIP_TASKS[$2]=1
        shift
        ;;
      --only)
        if [[ $# -lt 2 ]]; then
          echo "--only requires a task name" >&2
          exit 1
        fi
        if ! validate_task_id "$2"; then
          echo "--only: invalid task id '$2' (expected snake_case)" >&2
          exit 1
        fi
        ONLY_TASKS+=("$2")
        shift
        ;;
      --install-tailscale)
        INSTALL_TAILSCALE=1
        ;;
      --install-docker)
        INSTALL_DOCKER=1
        ;;
      --locale)
        if [[ $# -lt 2 ]]; then
          echo "--locale requires a locale value" >&2
          exit 1
        fi
        # Fail fast on obviously-malformed values. The run_locale task
        # re-validates before writing to /etc/default/locale.
        if ! validate_locale "$2"; then
          echo "--locale: invalid value '$2' (expected ll_CC[.encoding], e.g. en_GB.UTF-8)" >&2
          exit 1
        fi
        REQUESTED_LOCALE=$2
        shift
        ;;
      --install-zram)
        INSTALL_ZRAM=1
        ;;
      --proxy-backend)
        if [[ $# -lt 2 ]]; then
          echo "--proxy-backend requires a value" >&2
          exit 1
        fi
        # Fail-fast on malformed values. Keep CLI parsing aligned with
        # run_proxy(), which accepts these sentinels to disable/remove
        # proxy config.
        local _pb_lower=${2,,}
        case "$_pb_lower" in
          off|false|disable|disabled|null|none)
            ;;
          *)
            if ! validate_proxy_backend_url "$2"; then
              echo "--proxy-backend: invalid URL '$2' (expected http(s)://host[:port][/path] or off/disable/disabled)" >&2
              exit 1
            fi
            ;;
        esac
        PROXY_BACKEND=$2
        shift
        ;;
      --zram-algo)
        if [[ $# -lt 2 ]]; then
          echo "--zram-algo requires an algorithm name" >&2
          exit 1
        fi
        local algo_override=${2,,}
        case "$algo_override" in
          lz4|zstd|disabled)
            ZRAM_ALGO_OVERRIDE=$algo_override
            ;;
          *)
            echo "Unsupported --zram-algo value: $2 (allowed: lz4, zstd, disabled)" >&2
            exit 1
            ;;
        esac
        shift
        ;;
      --overclock-conservative)
        REQUEST_OC_CONSERVATIVE=1
        ;;
      --secure-ssh)
        SECURE_SSH=1
        ;;
      --firmware-update)
        FIRMWARE_UPDATE=1
        ;;
      --eeprom-update)
        EEPROM_UPDATE=1
        ;;
      --enable-watchdog)
        INSTALL_WATCHDOG=1
        ;;
      --pi5-fan-profile)
        INSTALL_PI5_FAN_PROFILE=1
        ;;
      --timezone)
        if [[ $# -lt 2 ]]; then
          echo "--timezone requires a zone name" >&2
          exit 1
        fi
        if ! validate_timezone_name "$2"; then
          echo "--timezone: invalid value '$2' (expected IANA zone like Europe/London)" >&2
          exit 1
        fi
        REQUESTED_TIMEZONE=$2
        shift
        ;;
      --hostname)
        if [[ $# -lt 2 ]]; then
          echo "--hostname requires a name" >&2
          exit 1
        fi
        if ! validate_hostname "$2"; then
          echo "--hostname: invalid value '$2' (expected RFC 1123 label, 1..63 chars)" >&2
          exit 1
        fi
        REQUESTED_HOSTNAME=$2
        shift
        ;;
      --ssh-import-github)
        if [[ $# -lt 2 ]]; then
          echo "--ssh-import-github requires a GitHub username" >&2
          exit 1
        fi
        if ! validate_github_handle "$2"; then
          echo "--ssh-import-github: invalid GitHub handle '$2'" >&2
          exit 1
        fi
        SSH_IMPORT_GITHUB=$2
        shift
        ;;
      --ssh-import-url)
        if [[ $# -lt 2 ]]; then
          echo "--ssh-import-url requires a URL" >&2
          exit 1
        fi
        if ! validate_https_url "$2"; then
          echo "--ssh-import-url: URL must begin with https://" >&2
          exit 1
        fi
        SSH_IMPORT_URL=$2
        shift
        ;;
      --pcie-gen3)            INSTALL_PCIE_GEN3=1 ;;
      --underclock)           REQUEST_UNDERCLOCK=1 ;;
      --wifi-powersave-off)   WIFI_POWERSAVE_OFF=1 ;;
      --disable-bluetooth)    DISABLE_BLUETOOTH=1 ;;
      --enable-dns-cache)     ENABLE_DNS_CACHE=1 ;;
      --install-wireguard)    INSTALL_WIREGUARD=1 ;;
      --allow-both-vpn)       ALLOW_BOTH_VPN=1 ;;
      --install-node-exporter) INSTALL_NODE_EXPORTER=1 ;;
      --install-smartmontools) INSTALL_SMARTMONTOOLS=1 ;;
      --install-cli-modern)   INSTALL_CLI_MODERN=1 ;;
      --install-net-diag)     INSTALL_NET_DIAG=1 ;;
      --docker-buildx-multiarch) DOCKER_BUILDX_MULTIARCH=1 ;;
      --power-off-halt)      POWER_OFF_HALT=1 ;;
      --install-firewall)    INSTALL_FIREWALL=1 ;;
      --nvme-tune)           NVME_TUNE=1 ;;
      --quiet-boot)          QUIET_BOOT=1 ;;
      --disable-leds)        DISABLE_LEDS=1 ;;
      --install-pi-connect)  INSTALL_PI_CONNECT=1 ;;
      --remove-cups)         REMOVE_CUPS=1 ;;
      --headless-gpu-mem)    HEADLESS_GPU_MEM=1 ;;
      --install-chrony)      INSTALL_CHRONY=1 ;;
      --disable-ipv6)        DISABLE_IPV6=1 ;;
      --usb-uas-quirks)      USB_UAS_QUIRKS=1 ;;
      --usb-uas-extra)
        if [[ $# -lt 2 ]]; then echo "--usb-uas-extra requires a VID:PID[,VID:PID] list" >&2; exit 1; fi
        if ! validate_usb_uas_list "$2"; then
          echo "--usb-uas-extra: invalid VID:PID list '$2'" >&2
          exit 1
        fi
        USB_UAS_EXTRA=$2; USB_UAS_QUIRKS=1; shift
        ;;
      --install-hailo)       INSTALL_HAILO=1 ;;
      --hailo-hardware)
        if [[ $# -lt 2 ]]; then echo "--hailo-hardware requires a value (auto|hat|hat2)" >&2; exit 1; fi
        case ${2,,} in
          auto|hat|hat2)
            HAILO_HARDWARE=${2,,}
            INSTALL_HAILO=1
            ;;
          *)
            echo "Unsupported --hailo-hardware value: $2 (allowed: auto, hat, hat2)" >&2
            exit 1
            ;;
        esac
        shift
        ;;
      --enable-usb-gadget)
        USB_GADGET_SET=1
        USB_GADGET_ENABLE=1
        USB_GADGET_DISABLE=0
        ;;
      --disable-usb-gadget)
        USB_GADGET_SET=1
        USB_GADGET_ENABLE=0
        USB_GADGET_DISABLE=1
        ;;
      --cloud-init-finalize) CLOUD_INIT_FINALIZE=1 ;;
      --sudo-password-required)
        SUDO_POLICY_SET=1
        SUDO_POLICY_REQUIRED=1
        SUDO_POLICY_PASSWORDLESS=0
        ;;
      --sudo-passwordless)
        SUDO_POLICY_SET=1
        SUDO_POLICY_REQUIRED=0
        SUDO_POLICY_PASSWORDLESS=1
        ;;
      --install-omniban)     INSTALL_OMNIBAN=1 ;;
      --install-kiosk-monitor) INSTALL_KIOSK_MONITOR=1 ;;
      --pi5-4k-pages)        PI5_4K_PAGES=1 ;;
      --pi5-rtc-charge)      PI5_RTC_CHARGE=1 ;;
      --psu-max-current)
        if [[ $# -lt 2 ]]; then echo "--psu-max-current requires a value in mA (3000..5000)" >&2; exit 1; fi
        if ! validate_psu_max_current "$2"; then
          echo "--psu-max-current: invalid value '$2' (expected integer in 3000..5000 mA)" >&2
          exit 1
        fi
        PSU_MAX_CURRENT=$((10#$2))
        PI5_POWER_OVERRIDE=1
        shift
        ;;
      --usb-max-current)
        USB_MAX_CURRENT=1
        PI5_POWER_OVERRIDE=1
        ;;
      --nvme-boot)           NVME_BOOT=1 ;;
      --pcie-compat)
        if [[ $# -lt 2 ]]; then echo "--pcie-compat requires modes (no-mip,32bit-dma)" >&2; exit 1; fi
        if ! validate_pcie_compat "$2"; then
          echo "--pcie-compat: invalid value '$2' (expected comma-separated values from: no-mip, 32bit-dma)" >&2
          exit 1
        fi
        PCIE_COMPAT=$2
        shift
        ;;
      --pcie-no-aspm)
        PCIE_NO_ASPM=1
        NVME_TUNE=1
        ;;
      --pi5-fan-mode)
        if [[ $# -lt 2 ]]; then echo "--pi5-fan-mode requires a mode (quiet|balanced|aggressive)" >&2; exit 1; fi
        if ! validate_fan_mode "$2"; then
          echo "--pi5-fan-mode: invalid value '$2' (allowed: quiet, balanced, aggressive)" >&2
          exit 1
        fi
        PI5_FAN_MODE=$2
        INSTALL_PI5_FAN_PROFILE=1
        shift
        ;;
      --install-earlyoom)    INSTALL_EARLYOOM=1 ;;
      --headless-power-save)
        HEADLESS_POWER_SAVE=1
        HEADLESS_POWER_SET=1
        ;;
      --disable-wifi)
        DISABLE_WIFI=1
        HEADLESS_POWER_SET=1
        ;;
      --hardened-sysctl)     HARDENED_SYSCTL=1 ;;
      --wifi-country)
        if [[ $# -lt 2 ]]; then echo "--wifi-country requires a 2-letter ISO country code (e.g. GB, US)" >&2; exit 1; fi
        local _wifi_cc=${2^^}
        if ! validate_wifi_country "$_wifi_cc"; then
          echo "--wifi-country: invalid value '$2' (expected 2-letter ISO 3166-1 alpha-2 code, e.g. GB, US)" >&2
          exit 1
        fi
        WIFI_COUNTRY=$_wifi_cc
        shift
        ;;
      --ssh-key-only)
        SSH_KEY_ONLY=1
        SECURE_SSH=1
        ;;
      --tailscale-router-tune)
        TAILSCALE_ROUTER_TUNE=1
        INSTALL_TAILSCALE=1
        ;;
      --docker-cgroupv2)      DOCKER_CGROUPV2=1 ;;
      --yes|-y|--non-interactive) PI_NON_INTERACTIVE=1 ;;
      --uninstall)           PI_UNINSTALL=1 ;;
      --migrate)             PI_MIGRATE_INSTALL=1 ;;
      --rollback)            PI_ROLLBACK=1 ;;
      --update)              PI_DO_UPDATE=1 ;;
      --check-update)        PI_DO_CHECK_UPDATE=1 ;;
      --require-signature)   PI_REQUIRE_SIGNATURE=1 ;;
      --enable-update-timer) PI_UPDATE_TIMER_ENABLE=1 ;;
      --disable-update-timer) PI_UPDATE_TIMER_DISABLE=1 ;;
      --tui)                 PI_FORCE_TUI=1 ;;
      --no-tui)              PI_NO_TUI=1 ;;
      --config)
        if [[ $# -lt 2 ]]; then echo "--config requires a path" >&2; exit 1; fi
        PI_CONFIG_FILE=$2; shift
        ;;
      --no-config)           : ;;
      --list-profiles)       PI_LIST_PROFILES=1 ;;
      --validate-config)
        if [[ $# -lt 2 ]]; then echo "--validate-config requires a path" >&2; exit 1; fi
        PI_VALIDATE_CONFIG_PATH=$2; shift
        ;;
      --completion)
        if [[ $# -lt 2 ]]; then echo "--completion requires a shell (bash|zsh)" >&2; exit 1; fi
        PI_COMPLETION_SHELL=$2; shift
        ;;
      --show-config)         PI_SHOW_CONFIG=1 ;;
      --self-test)           PI_SELF_TEST=1 ;;
      --reboot)              PI_AUTO_REBOOT=1 ;;
      --report)               PI_REPORT=1 ;;
      --snapshot)             PI_SNAPSHOT_ONLY=1 ;;
      --restore)
        if [[ $# -lt 2 ]]; then echo "--restore requires a path" >&2; exit 1; fi
        PI_RESTORE_PATH=$2; shift
        ;;
      --undo)
        if [[ $# -lt 2 ]]; then echo "--undo requires a task id or --all" >&2; exit 1; fi
        if [[ "$2" == "--all" ]]; then
          PI_UNDO_ALL=1
        else
          PI_UNDO_TASK=$2
        fi
        shift
        ;;
      --profile)
        if [[ $# -lt 2 ]]; then echo "--profile requires a name" >&2; exit 1; fi
        PI_PROFILE=$2; pi_apply_profile "$2"; shift
        ;;
      --output)
        if [[ $# -lt 2 ]]; then echo "--output requires a format" >&2; exit 1; fi
        case ${2,,} in
          json) PI_OUTPUT_JSON=1 ;;
          text|human) PI_OUTPUT_JSON=0 ;;
          *) echo "Unsupported --output value: $2 (allowed: text, json)" >&2; exit 1 ;;
        esac
        shift
        ;;
      --temp-limit)
        if [[ $# -lt 2 ]]; then echo "--temp-limit requires a value" >&2; exit 1; fi
        # TEMP_LIMIT is interpolated into a `temp_limit=$TEMP_LIMIT`
        # entry in /boot/firmware/config.txt. An embedded newline would
        # inject a second firmware directive (e.g. disable_eeprom).
        # Accept only a small integer range the firmware actually honours.
        if ! validate_int_range "$2" 40 85; then
          echo "--temp-limit expects an integer in 40..85 (degrees C)" >&2; exit 1
        fi
        TEMP_LIMIT=$((10#$2)); THERMAL_THRESHOLDS_SET=1; shift
        ;;
      --temp-soft-limit)
        if [[ $# -lt 2 ]]; then echo "--temp-soft-limit requires a value" >&2; exit 1; fi
        if ! validate_int_range "$2" 40 85; then
          echo "--temp-soft-limit expects an integer in 40..85 (degrees C)" >&2; exit 1
        fi
        TEMP_SOFT_LIMIT=$((10#$2)); THERMAL_THRESHOLDS_SET=1; shift
        ;;
      --initial-turbo)
        if [[ $# -lt 2 ]]; then echo "--initial-turbo requires a value" >&2; exit 1; fi
        # initial_turbo is documented as 0..60 seconds in the Pi firmware.
        if ! validate_int_range "$2" 0 60; then
          echo "--initial-turbo expects an integer in 0..60 (seconds)" >&2; exit 1
        fi
        INITIAL_TURBO=$((10#$2)); THERMAL_THRESHOLDS_SET=1; shift
        ;;
      --keep-screen-blanking)
        KEEP_SCREEN_BLANKING=1
        ;;
      --watch)
        PI_WATCH=1
        ;;
      --no-metrics)
        PI_METRICS_ENABLED=0
        ;;
      --metrics-path)
        if [[ $# -lt 2 ]]; then echo "--metrics-path requires a path" >&2; exit 1; fi
        if ! validate_metrics_path "$2"; then
          echo "--metrics-path: expected an absolute .prom path without whitespace or traversal" >&2
          exit 1
        fi
        PI_METRICS_PATH=$2; shift
        ;;
      --diff)
        PI_DIFF_MODE=1; PI_CONFIG_PREVIEW=1
        ;;
      --freeze-task)
        if [[ $# -lt 2 ]]; then echo "--freeze-task requires a task id" >&2; exit 1; fi
        if ! [[ $2 =~ ^[a-z0-9_]+$ ]]; then echo "--freeze-task '$2' is not a valid task id" >&2; exit 1; fi
        PI_FROZEN_TASKS[$2]=1; shift
        ;;
      --refresh-default-days)
        if [[ $# -lt 2 ]]; then echo "--refresh-default-days requires a value" >&2; exit 1; fi
        if ! PI_REFRESH_DEFAULT_MIN_DAYS=$(pi_refresh_normalize_value "$2"); then
          echo "--refresh-default-days expects manual, always, 0, or an integer day count (1..3650)" >&2
          exit 1
        fi
        shift
        ;;
      --refresh-task)
        if [[ $# -lt 2 ]]; then echo "--refresh-task requires task=value" >&2; exit 1; fi
        local _refresh_pair=$2 _refresh_task _refresh_value
        _refresh_task=${_refresh_pair%%=*}
        _refresh_value=${_refresh_pair#*=}
        if [[ "$_refresh_task" == "$_refresh_pair" || -z "$_refresh_task" || -z "$_refresh_value" ]]; then
          echo "--refresh-task expects task=value, e.g. eeprom_refresh=30" >&2
          exit 1
        fi
        if ! validate_task_id "$_refresh_task"; then
          echo "--refresh-task: invalid task id '$_refresh_task' (expected snake_case)" >&2
          exit 1
        fi
        if ! _refresh_value=$(pi_refresh_normalize_value "$_refresh_value"); then
          echo "--refresh-task expects manual, always, 0, or an integer day count (1..3650)" >&2
          exit 1
        fi
        PI_REFRESH_TASK_MIN_DAYS[$_refresh_task]=$_refresh_value
        shift
        ;;
      --help|-h)
        usage
        exit 0
        ;;
      --version)
        echo "$SCRIPT_NAME $SCRIPT_VERSION"
        exit 0
        ;;
      *)
        echo "Unknown option: $1" >&2
        usage
        exit 1
        ;;
    esac
    shift
  done

  pi_validate_mutex || exit 1
}

# Check mutually-exclusive gate-var combinations. Emits a human-readable
# error on each conflict found, returning 0 when state is coherent and
# 1 otherwise. Called from three paths:
#   - parse_args (CLI flags path — exit 1 on failure)
#   - main() after config.yaml load (YAML path — exit 1 on failure)
#   - _pi_tui_apply (interactive path — re-opens the menu on failure)
# Keep every genuine mutex in here so the three paths stay aligned.
pi_validate_mutex() {
  local rc=0

  # OC vs underclock — both edit arm_freq / gpu_freq in config.txt;
  # applying both leaves the outcome order-dependent.
  if [[ ${REQUEST_OC_CONSERVATIVE:-0} -eq 1 && ${REQUEST_UNDERCLOCK:-0} -eq 1 ]]; then
    echo "pi-optimiser: overclock-conservative and underclock conflict." >&2
    echo "  Pick one; they set opposing arm_freq / gpu_freq values." >&2
    rc=1
  fi

  # Tailscale vs WireGuard — both install a default VPN route and
  # fight over /etc/resolv.conf on some distros. Allow the combo only
  # when the operator explicitly opts in with --allow-both-vpn.
  if [[ ${INSTALL_TAILSCALE:-0} -eq 1 && ${INSTALL_WIREGUARD:-0} -eq 1 && ${ALLOW_BOTH_VPN:-0} -eq 0 ]]; then
    echo "pi-optimiser: tailscale and wireguard both selected." >&2
    echo "  Pass --allow-both-vpn (CLI) or set allow_both_vpn in config.yaml to run both." >&2
    rc=1
  fi

  # ZRAM install + zram-algo=disabled — not strictly conflicting (the
  # disabled branch wins and tears down zram-generator.conf) but worth
  # a warning so the user isn't surprised.
  if [[ ${INSTALL_ZRAM:-0} -eq 1 && "${ZRAM_ALGO_OVERRIDE:-}" == "disabled" ]]; then
    echo "pi-optimiser: install-zram + zram-algo=disabled — the 'disabled' branch wins." >&2
    echo "  Drop install-zram to tear ZRAM down, or drop zram-algo=disabled to install." >&2
    # Soft conflict: don't raise rc.
  fi

  if [[ ${USB_GADGET_ENABLE:-0} -eq 1 && ${USB_GADGET_DISABLE:-0} -eq 1 ]]; then
    echo "pi-optimiser: USB gadget enable and disable were both selected." >&2
    echo "  Pick --enable-usb-gadget or --disable-usb-gadget, not both." >&2
    rc=1
  fi

  if [[ ${SUDO_POLICY_REQUIRED:-0} -eq 1 && ${SUDO_POLICY_PASSWORDLESS:-0} -eq 1 ]]; then
    echo "pi-optimiser: sudo password-required and passwordless policies conflict." >&2
    echo "  Pick --sudo-password-required or --sudo-passwordless, not both." >&2
    rc=1
  fi

  return $rc
}

# Return success when the given task is flagged power-sensitive in the
# registry. Consumed by the main loop to gate tasks behind a healthy
# vcgencmd/throttle preflight.
is_power_sensitive_task() {
  [[ ${PI_TASK_POWER_SENSITIVE[$1]:-0} == "1" ]]
}

# Consolidated EXIT handler used by main's trap. Cleans up scratch
# state that pi_diff_flush / feature end-of-run paths would normally
# clear, but which leak if the process is killed mid-run (Ctrl-C,
# SIGTERM). Called unconditionally; each branch no-ops when its state
# wasn't set, so re-running the handler is safe.
_pi_main_cleanup() {
  local _rc=$?
  if [[ -n "${PI_CONFIG_PREVIEW_DIR:-}" && -d "${PI_CONFIG_PREVIEW_DIR}" ]]; then
    rm -rf "${PI_CONFIG_PREVIEW_DIR}" 2>/dev/null || true
  fi
  # Flush any pending backup-journal NDJSON buffers so Ctrl-C mid-run
  # still writes out the task journals (otherwise --undo would think
  # the interrupted task modified nothing).
  if declare -F _backup_journal_flush_all >/dev/null 2>&1; then
    _backup_journal_flush_all
  fi
  return $_rc
}

# Exit helper for explicit main-path returns. We disable ERR so expected
# non-zero feature codes (for example `--check-update` returning 10 for
# "update available") don't get misreported as startup failures.
_pi_main_exit() {
  local _rc=${1:-0}
  trap - ERR
  exit "$_rc"
}

# Entry point orchestrating argument parsing and task execution.
main() {
  # Tag every backup emitted by this run with a single stamp so --undo
  # can group them. Exported so run_python children see it.
  PI_RUN_STAMP=$(date -Iseconds)
  export PI_RUN_STAMP

  # Remember the original argv so --watch can strip itself and re-exec
  # with the same downstream flags.
  # shellcheck disable=SC2034  # read by lib/features/watch.sh
  PI_WATCH_ARGV=("$@")

  # Capture argv for the TUI gate check (skip the menu when any action
  # flag is explicitly passed). PI_CLI_ACTION_FLAGS is populated after
  # pi_load_tasks + pi_load_manifest below so PI_TASK_ORDER is non-empty.
  # shellcheck disable=SC2034  # read by lib/ui/tui.sh::pi_tui_should_launch
  PI_ARGV_RAW=" $* "

  # Pre-scan argv for flags that change config-load decisions. We need
  # to know these BEFORE parse_args so the saved config loads first
  # (giving CLI flags the final say) and info-only commands skip it
  # entirely. This is a deliberately lax scan — parse_args does the
  # strict validation shortly after.
  local _pi_info_only=0 _pi_no_config_early=0 _pi_cfg_path_early="" _pi_cfg_explicit=0
  local _arg _prev=""
  for _arg in "$@"; do
    if [[ "$_prev" == "--config" ]]; then
      _pi_cfg_path_early=$_arg
      _pi_cfg_explicit=1
      _prev=""
      continue
    fi
    if [[ "$_prev" == "--validate-config" || "$_prev" == "--completion" ]]; then
      _prev=""
      continue
    fi
    # Pre-set PI_OUTPUT_JSON so the config-load log line routes to
    # stderr instead of polluting a JSON stdout stream.
    if [[ "$_prev" == "--output" ]]; then
      case "${_arg,,}" in json) PI_OUTPUT_JSON=1 ;; esac
      _prev=""
      continue
    fi
    case "$_arg" in
      --help|-h|--version|--list-tasks|--list-profiles|--validate-config|--completion)
        _pi_info_only=1
        [[ "$_arg" == "--validate-config" ]] && _prev=--validate-config
        [[ "$_arg" == "--completion" ]] && _prev=--completion
        ;;
      --show-config)
        # --show-config wants config.yaml loaded so the output reflects
        # reality. It still exits before require_root / state-setup, so
        # no root privileges are needed.
        ;;
      --no-config)  _pi_no_config_early=1 ;;
      --config)     _prev=--config ;;
      --output)     _prev=--output ;;
    esac
  done
  unset _arg _prev

  # Load persisted config BEFORE parse_args so CLI flags win. Skipped
  # entirely for info-only commands (--help, --version, --list-tasks)
  # and when --no-config is passed. Explicit --config must fail loud
  # when missing or invalid; only an absent default config is optional.
  if [[ $_pi_info_only -eq 0 && $_pi_no_config_early -eq 0 ]]; then
    if [[ $_pi_cfg_explicit -eq 1 ]]; then
      if [[ -z "$_pi_cfg_path_early" ]]; then
        echo "pi-optimiser: --config requires a non-empty path" >&2
        exit 1
      fi
      if ! pi_config_load "$_pi_cfg_path_early"; then
        echo "pi-optimiser: failed to load config file '$_pi_cfg_path_early'" >&2
        exit 1
      fi
    elif [[ -f "${PI_CONFIG_DEFAULT:-/etc/pi-optimiser/config.yaml}" ]]; then
      pi_config_load "$PI_CONFIG_DEFAULT" || true
    fi
  fi

  parse_args "$@"

  # Tasks must be sourced before --list-tasks and before populating
  # PI_CLI_ACTION_FLAGS so the registry and PI_TASK_ORDER are populated.
  pi_load_tasks
  pi_load_manifest

  # Flags that clearly mean "don't show the menu." Global/mode flags are
  # listed here; every TASK flag is appended from the task registry just
  # below so this set stays in sync with all registered tasks.
  # shellcheck disable=SC2034
  PI_CLI_ACTION_FLAGS=(
    --force --dry-run --diff --status --list-tasks --list-profiles --report
    --validate-config --self-test --snapshot --restore
    --undo --update --check-update --enable-update-timer
    --disable-update-timer --uninstall --migrate --rollback
    --only --skip
    --hostname --timezone --locale --proxy-backend
    --profile --config --watch --freeze-task --reboot --keep-screen-blanking
  )
  # Append every flag declared in a task's `flags=` metadata (and the
  # value-companion flags that gate the same tasks). PI_TASK_FLAGS is the
  # single source of truth populated by pi_task_register.
  local _tid _tflag
  local -a _task_flag_tokens=()
  for _tid in "${PI_TASK_ORDER[@]}"; do
    [[ -n "${PI_TASK_FLAGS[$_tid]:-}" ]] || continue
    IFS=',' read -ra _task_flag_tokens <<< "${PI_TASK_FLAGS[$_tid]}"
    for _tflag in "${_task_flag_tokens[@]}"; do
      _tflag=${_tflag//[[:space:]]/}
      [[ -n "$_tflag" ]] && PI_CLI_ACTION_FLAGS+=("$_tflag")
    done
  done
  # Value-companion flags that tune a task but aren't its gate flag, so
  # they don't appear in PI_TASK_FLAGS. Adding them keeps the TUI gate
  # correct when only one of these is passed.
  PI_CLI_ACTION_FLAGS+=(
    --usb-uas-extra --zram-algo --temp-limit --temp-soft-limit
    --initial-turbo --docker-buildx-multiarch --docker-cgroupv2
    --wifi-powersave-off --disable-bluetooth --hailo-hardware
    --refresh-default-days --refresh-task
  )

  # --freeze-task takes a task id, but at parse_args time the registry
  # is empty so we can't validate. Do it now — fail loud on typos
  # instead of silently accepting them.
  if (( ${#PI_FROZEN_TASKS[@]} > 0 )); then
    local _fid
    for _fid in "${!PI_FROZEN_TASKS[@]}"; do
      if [[ -z "${PI_TASK_DESC[$_fid]:-}" ]]; then
        echo "pi-optimiser: --freeze-task '$_fid' is not a registered task id" >&2
        exit 1
      fi
    done
  fi

  if (( ${#PI_REFRESH_TASK_MIN_DAYS[@]} > 0 )); then
    local _rid
    for _rid in "${!PI_REFRESH_TASK_MIN_DAYS[@]}"; do
      if [[ -z "${PI_TASK_DESC[$_rid]:-}" ]]; then
        echo "pi-optimiser: refresh override '$_rid' is not a registered task id" >&2
        exit 1
      fi
      if [[ -z "${PI_TASK_REFRESH_DAYS[$_rid]:-}" ]]; then
        echo "pi-optimiser: refresh override '$_rid' is not refreshable" >&2
        exit 1
      fi
    done
  fi

  # --only / --skip ids pass the snake_case regex at parse time but we
  # can only confirm they're real task ids once the registry is loaded.
  # Without this check, `--only bogus_task` would leave the main loop
  # with an unmatched filter: every real task skipped as "filtered",
  # SUMMARY_FAILED stays empty, and the run exits 0 — effectively a
  # silent no-op. Fail loud instead.
  if (( ${#ONLY_TASKS[@]} > 0 )); then
    local _oid
    for _oid in "${ONLY_TASKS[@]}"; do
      if [[ -z "${PI_TASK_DESC[$_oid]:-}" ]]; then
        echo "pi-optimiser: --only '$_oid' is not a registered task id (see --list-tasks)" >&2
        exit 1
      fi
    done
  fi
  if (( ${#SKIP_TASKS[@]} > 0 )); then
    local _sid
    for _sid in "${!SKIP_TASKS[@]}"; do
      if [[ -z "${PI_TASK_DESC[$_sid]:-}" ]]; then
        echo "pi-optimiser: --skip '$_sid' is not a registered task id (see --list-tasks)" >&2
        exit 1
      fi
    done
  fi

  if [[ $LIST_TASKS -eq 1 ]]; then
    list_tasks
    exit 0
  fi
  # --list-profiles and --validate-config are info-only too; handle them
  # before state setup so non-root users can introspect without sudo.
  if [[ $PI_LIST_PROFILES -eq 1 ]]; then
    if declare -F pi_list_profiles >/dev/null 2>&1; then
      pi_list_profiles
    else
      echo "pi-optimiser: lib/features/profiles.sh missing pi_list_profiles" >&2
      exit 1
    fi
    exit 0
  fi
  if [[ -n "$PI_VALIDATE_CONFIG_PATH" ]]; then
    if declare -F pi_validate_config >/dev/null 2>&1; then
      local _rc=0
      pi_validate_config "$PI_VALIDATE_CONFIG_PATH" || _rc=$?
      exit $_rc
    fi
    echo "pi-optimiser: lib/features/profiles.sh missing pi_validate_config" >&2
    exit 1
  fi
  if [[ -n "$PI_COMPLETION_SHELL" ]]; then
    case "${PI_COMPLETION_SHELL,,}" in
      bash) pi_emit_completion_bash ;;
      zsh)  pi_emit_completion_zsh ;;
      *) echo "pi-optimiser: unsupported shell '$PI_COMPLETION_SHELL' (expected bash|zsh)" >&2; exit 1 ;;
    esac
    exit 0
  fi
  if [[ $PI_SHOW_CONFIG -eq 1 ]]; then
    if declare -F pi_show_effective_config >/dev/null 2>&1; then
      local _rc=0
      pi_show_effective_config || _rc=$?
      exit $_rc
    fi
    echo "pi-optimiser: lib/features/profiles.sh missing pi_show_effective_config" >&2
    exit 1
  fi

  require_root
  init_logging

  # Read-only commands (--status, --report, --check-update) return a
  # snapshot of state.json and must not block on the exclusive lock
  # held by a concurrent mutating run. Detect them here and skip the
  # flock for those paths; they're still read-only at the filesystem
  # level because set_task_state / write_json_field are only called
  # from the mutating task loop below.
  local _pi_read_only=0
  if [[ $STATUS_ONLY -eq 1 || $PI_REPORT -eq 1 || $PI_DO_CHECK_UPDATE -eq 1 ]]; then
    _pi_read_only=1
  fi

  # Serialize concurrent mutating runs (human + update-timer race)
  # under a flock in a root-owned 0700 directory so unprivileged local
  # users cannot pre-create the lockfile (DoS under fs.protected_regular).
  # Held for the rest of the process lifetime; the kernel releases it on
  # process exit so a crash never leaves a stale lock file.
  if [[ $_pi_read_only -eq 0 ]] && command -v flock >/dev/null 2>&1; then
    local _pi_lock_dir="/run/pi-optimiser"
    local _pi_lock_file="$_pi_lock_dir/lock"
    if [[ -L "$_pi_lock_dir" ]]; then
      ensure_marker_store
      _pi_lock_dir="$MARKER_DIR"
      _pi_lock_file="$MARKER_DIR/.lock"
    elif ! install -d -m 0700 -o root -g root "$_pi_lock_dir" 2>/dev/null; then
      if [[ -d "$_pi_lock_dir" && ! -L "$_pi_lock_dir" && -O "$_pi_lock_dir" ]]; then
        chmod 0700 "$_pi_lock_dir" 2>/dev/null || true
      else
        ensure_marker_store
        _pi_lock_dir="$MARKER_DIR"
        _pi_lock_file="$MARKER_DIR/.lock"
      fi
    fi
    if [[ -L "$_pi_lock_file" ]]; then
      log_error "Refusing symlink lock file: $_pi_lock_file"
      exit 1
    fi
    # shellcheck disable=SC2094  # fd 9 is our lock fd
    exec 9>"$_pi_lock_file"
    if ! flock -n 9; then
      log_error "Another pi-optimiser run is in progress ($_pi_lock_file held)."
      log_error "Wait for the other run to finish before retrying."
      exit 1
    fi
  fi

  trap 'on_err $? $LINENO' ERR
  # Cleanup scratch state on any exit path (incl. Ctrl-C: EXIT fires on
  # SIGINT/TERM/HUP under `set -e`). PI_CONFIG_PREVIEW_DIR is normally
  # cleaned by pi_diff_flush at end-of-run; a signal mid-run would
  # otherwise leave /tmp/pi-optimiser-diff.XXXXXX behind.
  trap '_pi_main_cleanup' EXIT
  ensure_marker_store
  load_os_release
  gather_system_info
  arch_sanity_banner
  preflight_checks
  if [[ $STATUS_ONLY -eq 1 ]]; then
    print_status
    _pi_main_exit 0
  fi
  if [[ $PI_REPORT -eq 1 ]]; then
    pi_generate_report
    _pi_main_exit 0
  fi
  # `set -e` + ERR trap would log a misleading "Failure at line …" for
  # a feature that legitimately returns non-zero (e.g. --undo against
  # a task that never ran). Use _run_feature to exit cleanly with the
  # feature's return code without tripping the trap.
  local _rc=0
  if [[ $PI_SNAPSHOT_ONLY -eq 1 ]]; then
    pi_take_snapshot || _rc=$?
    _pi_main_exit "$_rc"
  fi
  if [[ -n "$PI_RESTORE_PATH" ]]; then
    pi_restore_snapshot "$PI_RESTORE_PATH" || _rc=$?
    _pi_main_exit "$_rc"
  fi
  if [[ -n "$PI_UNDO_TASK" ]]; then
    pi_undo_task "$PI_UNDO_TASK" || _rc=$?
    _pi_main_exit "$_rc"
  fi
  if [[ $PI_UNDO_ALL -eq 1 ]]; then
    if declare -F pi_undo_all >/dev/null 2>&1; then
      pi_undo_all || _rc=$?
      _pi_main_exit "$_rc"
    fi
    echo "pi-optimiser: lib/features/undo.sh missing pi_undo_all" >&2
    _pi_main_exit 1
  fi
  if [[ $PI_UNINSTALL -eq 1 ]]; then
    pi_uninstall || _rc=$?
    _pi_main_exit "$_rc"
  fi
  if [[ $PI_MIGRATE_INSTALL -eq 1 ]]; then
    pi_migrate_install || _rc=$?
    _pi_main_exit "$_rc"
  fi
  if [[ $PI_ROLLBACK -eq 1 ]]; then
    pi_rollback_release || _rc=$?
    _pi_main_exit "$_rc"
  fi
  if [[ $PI_UPDATE_TIMER_ENABLE -eq 1 ]]; then
    pi_enable_update_timer || _rc=$?
    _pi_main_exit "$_rc"
  fi
  if [[ $PI_UPDATE_TIMER_DISABLE -eq 1 ]]; then
    pi_disable_update_timer || _rc=$?
    _pi_main_exit "$_rc"
  fi
  if [[ $PI_DO_CHECK_UPDATE -eq 1 ]]; then
    pi_check_update || _rc=$?
    _pi_main_exit "$_rc"
  fi
  if [[ $PI_DO_UPDATE -eq 1 ]]; then
    pi_self_update || _rc=$?
    _pi_main_exit "$_rc"
  fi
  if [[ $PI_SELF_TEST -eq 1 ]]; then
    if declare -F pi_self_test >/dev/null 2>&1; then
      pi_self_test || _rc=$?
      _pi_main_exit "$_rc"
    fi
    echo "pi-optimiser: lib/features/profiles.sh missing pi_self_test" >&2
    _pi_main_exit 1
  fi

  # Launch the TUI when appropriate. It populates PI_TUI_SELECTED and
  # the flag globals, then hands control back to the task loop below.
  if declare -F pi_tui_should_launch >/dev/null 2>&1 && pi_tui_should_launch; then
    if declare -F pi_tui_main >/dev/null 2>&1; then
      if ! pi_tui_main; then
        log_info "TUI exited without applying; nothing to do"
        _pi_main_exit 0
      fi
    fi
  fi
  # Under --diff, create and export PI_CONFIG_PREVIEW_DIR in the parent
  # shell before the task loop so subshell calls (`target=$(_pi_config_preview_target ...)`)
  # share a single preview directory instead of leaking per-subshell temp
  # dirs and losing the path before pi_diff_flush runs.
  if [[ $PI_DIFF_MODE -eq 1 && -z "${PI_CONFIG_PREVIEW_DIR:-}" ]]; then
    PI_CONFIG_PREVIEW_DIR=$(mktemp -d /tmp/pi-optimiser-diff.XXXXXX)
    chmod 0700 "$PI_CONFIG_PREVIEW_DIR"
    export PI_CONFIG_PREVIEW_DIR
  fi
  log_info "Starting pi-optimiser version $SCRIPT_VERSION (${#PI_TASK_ORDER[@]} tasks registered)"

  local task
  for task in "${PI_TASK_ORDER[@]}"; do
    if ! should_run_task "$task"; then
      log_info "Skipping $task (filtered)"
      SUMMARY_SKIPPED+=("$task (filtered)")
      continue
    fi
    if [[ $POWER_HEALTHY -eq 0 ]] && is_power_sensitive_task "$task"; then
      local reason="$task (skipped: power/thermal preflight blocker)"
      log_warn "Skipping $task because preflight detected power/thermal issues"
      SUMMARY_SKIPPED+=("$reason")
      continue
    fi
    # Proxy backend changes and ufw_firewall input changes are detected
    # by the tasks' own pi_<task>_value_changed hooks (proxy.sh /
    # ufw_firewall.sh), which apply_once consults to re-run a completed
    # task WITHOUT mutating state.json. That keeps --dry-run and --diff
    # side-effect free; the old hard-coded clear_task_state blocks here
    # leaked state writes into both preview modes.
    # apply_once returns non-zero on fatal task failure. Under `set -e`
    # that kills the loop immediately and skips every remaining task.
    # Capture the rc, keep going, and surface the failure at the end.
    apply_once "$task" || true
  done
  # Flush any deferred systemd daemon-reload from tasks that wrote units
  # but didn't need to enable them immediately (e.g. watchdog). No-op
  # when no task marked it pending; avoids paying ~100ms per task.
  if declare -F pi_daemon_reload_if_needed >/dev/null 2>&1; then
    pi_daemon_reload_if_needed
  fi
  print_run_summary
  if [[ $PI_DIFF_MODE -eq 1 ]] && declare -F pi_diff_flush >/dev/null 2>&1; then
    pi_diff_flush
  fi
  if declare -F pi_metrics_write >/dev/null 2>&1; then
    pi_metrics_write || true
  fi
  log_info "Optimisation run complete"

  # Optional post-run auto-reboot (--reboot). Only when the run completed
  # with no failures and a reboot is actually needed. Always uses
  # shutdown -r (restart) — remote Pis need to come back on their own.
  if [[ $PI_AUTO_REBOOT -eq 1 && ${#SUMMARY_FAILED[@]} -eq 0 ]]; then
    if [[ ${PI_RUN_REBOOT_REQUIRED:-0} -eq 1 ]]; then
      log_warn "--reboot: rebooting now"
      if ! shutdown -r now "pi-optimiser --reboot" >/dev/null 2>&1; then
        log_warn "shutdown -r now failed; reboot manually"
      fi
    else
      log_info "--reboot set but no task in this run flagged reboot-required; skipping"
    fi
  fi

  # --watch: parent drops the flock (fd 9) before blocking on inotify
  # so child re-runs can acquire their own lock. Task failures in the
  # first pass don't kill the watcher — the user can fix config.yaml
  # and save to trigger a retry.
  local _enter_watch=0
  if [[ "${PI_WATCH:-0}" == "1" ]] && declare -F pi_watch_loop >/dev/null 2>&1; then
    _enter_watch=1
  fi
  if (( ${#SUMMARY_FAILED[@]} > 0 )); then
    if [[ $_enter_watch -eq 1 ]]; then
      SUMMARY_COMPLETED=() SUMMARY_SKIPPED=() SUMMARY_FAILED=()
      exec 9>&- 2>/dev/null || true
      pi_watch_loop || true
      return 0
    fi
    exit 1
  fi
  if [[ $_enter_watch -eq 1 ]]; then
    exec 9>&- 2>/dev/null || true
    pi_watch_loop || true
  fi
}

main "$@"
