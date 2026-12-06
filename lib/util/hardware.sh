# ======================================================================
# lib/util/hardware.sh — Pi hardware detection
#
# Functions: detect_boot_paths, detect_boot_device, gather_system_info,
#            load_os_release, pi_eeprom_read_effective,
#            pi_eeprom_stage_kv
# Globals (write): CONFIG_TXT_FILE, CMDLINE_FILE, SYSTEM_MODEL,
#                  SYSTEM_PI_GEN, SYSTEM_RAM_MB, SYSTEM_BOOT_DEVICE,
#                  SYSTEM_KERNEL, SYSTEM_FIRMWARE, SYSTEM_ARCH,
#                  OS_ID, OS_ID_LIKE, OS_CODENAME,
#                  PI_EEPROM_PENDING_READY
# ======================================================================
# Globals populated below are consumed by the main script and other util
# modules; shellcheck cannot see across source boundaries.
# shellcheck disable=SC2034

# Reset per invocation so we never blindly build on a stale pending.conf
# left behind by a prior (possibly already rebooted) run.
PI_EEPROM_PENDING_READY=0

# Populate OS identification fields from /etc/os-release.
load_os_release() {
  if [[ -f /etc/os-release ]]; then
    # shellcheck disable=SC1091
    source /etc/os-release
    OS_ID=${ID:-raspbian}
    OS_CODENAME=${VERSION_CODENAME:-bookworm}
    OS_ID_LIKE=${ID_LIKE:-debian}
  else
    OS_ID="raspbian"
    OS_CODENAME="bookworm"
    OS_ID_LIKE="debian"
  fi
}

# Resolve the firmware config.txt / cmdline.txt paths, falling back to
# the pre-Bookworm /boot/* locations when /boot/firmware/ isn't mounted.
# If neither location has config.txt / cmdline.txt we leave the defaults
# untouched so tasks fail loudly with "config.txt missing" instead of
# silently no-opping against a bogus path.
detect_boot_paths() {
  if [[ ! -f /boot/firmware/config.txt && -f /boot/config.txt ]]; then
    CONFIG_TXT_FILE=/boot/config.txt
  fi
  if [[ ! -f /boot/firmware/cmdline.txt && -f /boot/cmdline.txt ]]; then
    CMDLINE_FILE=/boot/cmdline.txt
  fi
  # Unusual Pi image (boot partition not mounted, or custom image that
  # never shipped config.txt): warn once here rather than letting every
  # firmware task complain in turn. log_warn may not exist yet in very
  # early contexts — guard the call.
  if [[ ! -f $CONFIG_TXT_FILE && ! -f $CMDLINE_FILE ]]; then
    if command -v log_warn >/dev/null 2>&1; then
      log_warn "Neither /boot/firmware/ nor /boot/ contains config.txt/cmdline.txt; firmware tasks will skip"
    fi
  fi
}

# Infer root filesystem backing device type for logging/gating.
detect_boot_device() {
  local root_source
  root_source=$(findmnt -no SOURCE / 2>/dev/null || true)
  if [[ -z "$root_source" ]]; then
    SYSTEM_BOOT_DEVICE="unknown"
    return
  fi
  case "$root_source" in
    /dev/mmcblk*)
      SYSTEM_BOOT_DEVICE="sdcard"
      ;;
    /dev/sd*)
      SYSTEM_BOOT_DEVICE="usb"
      ;;
    /dev/nvme*)
      SYSTEM_BOOT_DEVICE="nvme"
      ;;
    PARTUUID=*)
      local partuuid resolved
      partuuid=${root_source#PARTUUID=}
      resolved=$(blkid -t "PARTUUID=$partuuid" -o device 2>/dev/null | head -n1 || true)
      if [[ -n "$resolved" ]]; then
        root_source="$resolved"
        case "$root_source" in
          /dev/mmcblk*) SYSTEM_BOOT_DEVICE="sdcard" ;;
          /dev/sd*)     SYSTEM_BOOT_DEVICE="usb" ;;
          /dev/nvme*)   SYSTEM_BOOT_DEVICE="nvme" ;;
          *)            SYSTEM_BOOT_DEVICE="$root_source" ;;
        esac
      else
        SYSTEM_BOOT_DEVICE="partuuid:$partuuid"
      fi
      ;;
    *)
      SYSTEM_BOOT_DEVICE="$root_source"
      ;;
  esac
}

# Collect model, RAM, kernel, firmware, architecture, and boot medium.
gather_system_info() {
  detect_boot_paths

  if [[ -r /proc/device-tree/model ]]; then
    # /proc/device-tree/model is NUL-terminated; some images have
    # trailing NULs, spaces, or carriage returns after "Rev 1.0". Strip
    # NUL, CR, LF, then trim leading/trailing whitespace so substring
    # matches (`*Raspberry Pi 5*`) and case-folded helpers (`is_pi400`)
    # behave consistently across Bookworm/Trixie and custom images.
    SYSTEM_MODEL=$(tr -d '\0\r\n' </proc/device-tree/model || true)
    # Bash parameter expansion trim: remove leading/trailing whitespace.
    SYSTEM_MODEL="${SYSTEM_MODEL#"${SYSTEM_MODEL%%[![:space:]]*}"}"
    SYSTEM_MODEL="${SYSTEM_MODEL%"${SYSTEM_MODEL##*[![:space:]]}"}"
  fi
  if [[ -z "$SYSTEM_MODEL" ]]; then
    SYSTEM_MODEL=$(uname -m)
  fi

  local _model_lower=${SYSTEM_MODEL,,}
  if [[ $_model_lower == *"raspberry pi 500+"* || $_model_lower == *"raspberry pi 500"* || $_model_lower == *"raspberry pi 5"* ]]; then
    SYSTEM_PI_GEN="5"
  elif [[ $_model_lower == *"raspberry pi 400"* || $_model_lower == *"raspberry pi 4"* ]]; then
    SYSTEM_PI_GEN="4"
  elif [[ $_model_lower == *"raspberry pi 3"* ]]; then
    SYSTEM_PI_GEN="3"
  elif [[ $_model_lower == *"raspberry pi zero 2"* ]]; then
    SYSTEM_PI_GEN="zero2"
  # Compute Modules report as "Raspberry Pi Compute Module N" — which does
  # NOT contain the "Raspberry Pi N" substring the checks above match, so
  # without these they fell through to gen "other" and every model-gated
  # task (KMS overlays, pi5_fan, overclock, ...) silently skipped on a CM.
  # Map each CM to its Pi-class silicon: CM5/BCM2712 -> 5, CM4(+CM4S)/
  # BCM2711 -> 4, CM3(+)/BCM2837 -> 3.
  elif [[ $_model_lower == *"compute module 5"* ]]; then
    SYSTEM_PI_GEN="5"
  elif [[ $_model_lower == *"compute module 4"* ]]; then
    SYSTEM_PI_GEN="4"
  elif [[ $_model_lower == *"compute module 3"* ]]; then
    SYSTEM_PI_GEN="3"
  elif [[ $_model_lower == *"raspberry pi"* ]]; then
    SYSTEM_PI_GEN="other"
  else
    SYSTEM_PI_GEN="unknown"
  fi

  local mem_kb
  if mem_kb=$(awk '/MemTotal/ {print $2}' /proc/meminfo 2>/dev/null); then
    SYSTEM_RAM_MB=$((mem_kb / 1024))
  fi

  SYSTEM_KERNEL=$(uname -r)
  SYSTEM_ARCH=$(uname -m)

  if [[ -r /proc/device-tree/chosen/firmware/revision ]]; then
    SYSTEM_FIRMWARE=$(tr -d '\0' </proc/device-tree/chosen/firmware/revision | tr -d '\n' || true)
  fi
  if [[ -z "$SYSTEM_FIRMWARE" && -r /proc/cpuinfo ]]; then
    SYSTEM_FIRMWARE=$(awk -F': ' '/^Revision/ {print $2}' /proc/cpuinfo | head -n1)
  fi
  detect_boot_device

  log_info "Detected hardware model: ${SYSTEM_MODEL:-unknown} (Pi generation: ${SYSTEM_PI_GEN:-unknown}, RAM: ${SYSTEM_RAM_MB} MB, arch: ${SYSTEM_ARCH:-unknown})"
  log_info "Kernel: ${SYSTEM_KERNEL:-unknown}; Firmware: ${SYSTEM_FIRMWARE:-unknown}"
  if [[ -n "$SYSTEM_BOOT_DEVICE" ]]; then
    log_info "Root filesystem appears to run from: $SYSTEM_BOOT_DEVICE"
  fi
}

# Read the effective bootloader EEPROM config for this invocation.
# Once a task in the current run has staged changes to pending.conf
# (PI_EEPROM_PENDING_READY=1), subsequent EEPROM tasks read pending.conf
# so all KEY=VAL updates compose into a single pieeprom.upd instead of
# clobbering earlier tasks from the same run.
pi_eeprom_read_effective() {
  local staging_dir=${EEPROM_STAGING_DIR:-/etc/pi-optimiser/eeprom}
  if [[ ${PI_EEPROM_PENDING_READY:-0} -eq 1 && -f "$staging_dir/pending.conf" ]]; then
    cat "$staging_dir/pending.conf"
    return 0
  fi
  if ! command -v rpi-eeprom-config >/dev/null 2>&1; then
    return 1
  fi
  rpi-eeprom-config 2>/dev/null
}

# Merge one or more KEY=VAL updates into the bootloader EEPROM config and
# apply via `rpi-eeprom-config --apply`. Composes cleanly across multiple
# EEPROM tasks in the same invocation using $EEPROM_STAGING_DIR/pending.conf.
#
# Return codes:
#   0 — changed and applied (active after reboot)
#   1 — unchanged (all requested KEY=VAL already set in effective config)
#   2 — unavailable / invalid arguments / read or apply failure
pi_eeprom_stage_kv() {
  if (( $# == 0 )); then
    return 2
  fi
  if ! command -v rpi-eeprom-config >/dev/null 2>&1; then
    return 2
  fi
  local pair updates_payload=""
  for pair in "$@"; do
    if [[ "$pair" == *$'\n'* || "$pair" == *$'\r'* \
          || ! "$pair" =~ ^[A-Z0-9_]+=[A-Za-z0-9._:/xX-]+$ ]]; then
      return 2
    fi
    updates_payload+="${pair}"$'\n'
  done

  local staging_dir=${EEPROM_STAGING_DIR:-/etc/pi-optimiser/eeprom}
  local current_conf new_conf _rm_cmd
  current_conf=$(mktemp) || return 2
  new_conf=$(mktemp) || { rm -f -- "$current_conf"; return 2; }
  printf -v _rm_cmd 'rm -f -- %q %q' "$current_conf" "$new_conf"
  # shellcheck disable=SC2064
  trap "$_rm_cmd" RETURN

  if ! pi_eeprom_read_effective > "$current_conf"; then
    return 2
  fi

  local merge_status="" rc=0
  merge_status=$(CONF_IN="$current_conf" CONF_OUT="$new_conf" \
    EEPROM_UPDATES="$updates_payload" run_python <<'PY'
import os
from pathlib import Path

src = Path(os.environ["CONF_IN"])
dst = Path(os.environ["CONF_OUT"])
raw_updates = os.environ.get("EEPROM_UPDATES", "")

order = []
updates = {}
for raw in raw_updates.splitlines():
    if "=" not in raw:
        continue
    k, v = raw.split("=", 1)
    k_clean = k.strip()
    if not k_clean:
        continue
    k_up = k_clean.upper()
    if k_up not in updates:
        order.append(k_up)
    updates[k_up] = (k_clean, v.strip())

lines = src.read_text().replace("\r\n", "\n").replace("\r", "\n").splitlines() if src.exists() else []
out = []
emitted = set()
changed = False

for line in lines:
    stripped = line.strip()
    if not stripped or stripped.startswith("#") or "=" not in stripped:
        out.append(line)
        continue
    line_key = stripped.split("=", 1)[0].strip().upper()
    if line_key in updates:
        k_orig, val = updates[line_key]
        expected = f"{k_orig}={val}"
        if line_key not in emitted:
            out.append(expected)
            emitted.add(line_key)
            if stripped != expected:
                changed = True
        else:
            changed = True
        continue
    out.append(line)

for k_up in order:
    if k_up not in emitted:
        k_orig, val = updates[k_up]
        out.append(f"{k_orig}={val}")
        changed = True

dst.write_text("\n".join(out) + "\n")
print("changed" if changed else "unchanged")
PY
  ) || rc=$?
  if [[ $rc -ne 0 ]]; then
    return 2
  fi
  merge_status=${merge_status//$'\n'/}
  if [[ "$merge_status" != "changed" ]]; then
    return 1
  fi

  if [[ -L "$staging_dir" ]]; then
    if declare -F log_warn >/dev/null 2>&1; then
      log_warn "Refusing symlink EEPROM staging directory: $staging_dir"
    fi
    return 2
  fi
  install -d -m 0700 "$staging_dir" || return 2

  local had_pending=${PI_EEPROM_PENDING_READY:-0}
  if [[ $had_pending -eq 0 ]]; then
    local backup_path tmp_bak
    backup_path="$staging_dir/boot.conf.$(date +%Y%m%d%H%M%S).bak"
    if tmp_bak=$(mktemp "$staging_dir/.boot.conf.XXXXXX" 2>/dev/null); then
      chmod 600 "$tmp_bak" 2>/dev/null || true
      if cat "$current_conf" > "$tmp_bak" && mv -f -- "$tmp_bak" "$backup_path"; then
        if [[ -n "${CONFIG_OPTIMISER_STATE:-}" ]] && declare -F write_json_field >/dev/null 2>&1; then
          write_json_field "$CONFIG_OPTIMISER_STATE" "eeprom.config_backup" "$backup_path"
        fi
        if declare -F log_info >/dev/null 2>&1; then
          log_info "Backed up pre-change EEPROM config to $backup_path"
          log_info "To revert EEPROM changes: sudo rpi-eeprom-config --apply $backup_path && sudo reboot"
        fi
      else
        rm -f -- "$tmp_bak" 2>/dev/null || true
      fi
    fi
  fi

  local pending_conf="$staging_dir/pending.conf"
  if [[ -L "$pending_conf" ]]; then
    if declare -F log_warn >/dev/null 2>&1; then
      log_warn "Refusing symlink EEPROM pending config: $pending_conf"
    fi
    return 2
  fi
  local tmp_pending
  tmp_pending=$(mktemp "$staging_dir/.pending.conf.XXXXXX") || return 2
  chmod 600 "$tmp_pending" 2>/dev/null || true
  if ! cat "$new_conf" > "$tmp_pending" || ! mv -f -- "$tmp_pending" "$pending_conf"; then
    rm -f -- "$tmp_pending" 2>/dev/null || true
    return 2
  fi

  if rpi-eeprom-config --apply "$pending_conf" >/dev/null 2>&1; then
    PI_EEPROM_PENDING_READY=1
    return 0
  fi

  # Roll pending.conf back to the last successfully staged config if this
  # apply failed so later tasks do not build on unapplied edits.
  if [[ $had_pending -eq 1 ]]; then
    local tmp_rollback
    if tmp_rollback=$(mktemp "$staging_dir/.pending.conf.XXXXXX" 2>/dev/null); then
      chmod 600 "$tmp_rollback" 2>/dev/null || true
      cat "$current_conf" > "$tmp_rollback" && mv -f -- "$tmp_rollback" "$pending_conf" \
        || rm -f -- "$tmp_rollback" 2>/dev/null || true
    fi
  fi
  if declare -F log_warn >/dev/null 2>&1; then
    log_warn "rpi-eeprom-config --apply failed for $pending_conf"
  fi
  return 2
}
