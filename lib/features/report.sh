# ======================================================================
# lib/features/report.sh — human-readable state report
#
# Functions: pi_generate_report
#
# Called when --report is passed. Dumps a current-state overview
# covering hardware, runtime tuning, disk usage, task history. Honours
# --output json.
# ======================================================================

pi_generate_report() {
  if [[ ${PI_OUTPUT_JSON:-0} -eq 1 ]]; then
    _pi_generate_report_json
    return $?
  fi
  _pi_generate_report_text
}

_pi_generate_report_text() {
  local divider="------------------------------------------------------------"
  echo "pi-optimiser — Current State ($(date '+%Y-%m-%d %H:%M'))"
  echo "$divider"
  echo "System"
  printf '  %-16s %s\n' "Model"       "${SYSTEM_MODEL:-unknown}"
  printf '  %-16s %s\n' "Pi gen"      "${SYSTEM_PI_GEN:-unknown}"
  printf '  %-16s %s\n' "Kernel"      "${SYSTEM_KERNEL:-unknown}"
  printf '  %-16s %s\n' "Arch"        "${SYSTEM_ARCH:-unknown}"
  local page_size="" page_label="(unknown)"
  if command -v getconf >/dev/null 2>&1; then
    page_size=$(getconf PAGESIZE 2>/dev/null || true)
    if [[ $page_size =~ ^[0-9]+$ ]] && (( page_size >= 1024 )); then
      page_label="${page_size} ($((page_size / 1024))K)"
    elif [[ -n "$page_size" ]]; then
      page_label="$page_size"
    fi
  fi
  printf '  %-16s %s\n' "Page size"   "$page_label"
  local numa_count=0 numa_dir
  if [[ -d /sys/devices/system/node ]]; then
    for numa_dir in /sys/devices/system/node/node[0-9]*; do
      [[ -d "$numa_dir" ]] && numa_count=$((numa_count + 1))
    done
  fi
  if (( numa_count > 0 )); then
    printf '  %-16s %s\n' "NUMA nodes"  "$numa_count"
  else
    printf '  %-16s %s\n' "NUMA nodes"  "(unavailable)"
  fi
  printf '  %-16s %s\n' "RAM"         "${SYSTEM_RAM_MB:-0} MB"
  printf '  %-16s %s\n' "Firmware"    "${SYSTEM_FIRMWARE:-unknown}"
  printf '  %-16s %s\n' "Boot device" "${SYSTEM_BOOT_DEVICE:-unknown}"
  echo
  echo "Runtime"
  local throttled temp governor
  if command -v vcgencmd >/dev/null 2>&1; then
    throttled=$(vcgencmd get_throttled 2>/dev/null | cut -d= -f2)
    temp=$(vcgencmd measure_temp 2>/dev/null | cut -d= -f2)
  else
    throttled="(vcgencmd not available)"
    temp="(vcgencmd not available)"
  fi
  if [[ -r /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor ]]; then
    governor=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null)
  else
    governor="(cpufreq unavailable)"
  fi
  printf '  %-16s %s\n' "Throttle"     "$throttled"
  printf '  %-16s %s\n' "SoC temp"     "$temp"
  printf '  %-16s %s\n' "CPU governor" "$governor"
  if declare -F is_pi5 >/dev/null 2>&1 && is_pi5 && command -v vcgencmd >/dev/null 2>&1; then
    local pmic_raw pmic_line
    pmic_raw=$(vcgencmd pmic_read_adc 2>/dev/null || true)
    if [[ -n "$pmic_raw" ]]; then
      pmic_line=$(PMIC_RAW="$pmic_raw" run_python <<'PY' 2>/dev/null || true
import os, re
raw = os.environ.get("PMIC_RAW", "")
currents, volts = {}, {}
for line in raw.splitlines():
    m = re.match(r"^\s*([A-Za-z0-9_]+)_A\s+current\(\d+\)=([0-9.]+)A\s*$", line)
    if m:
        currents[m.group(1)] = float(m.group(2))
        continue
    m = re.match(r"^\s*([A-Za-z0-9_]+)_V\s+volt\(\d+\)=([0-9.]+)V\s*$", line)
    if m:
        volts[m.group(1)] = float(m.group(2))
shared = set(currents) & set(volts)
parts = []
if shared:
    total_w = sum(currents[k] * volts[k] for k in shared)
    parts.append(f"{total_w:.2f} W")
details = []
if "EXT5V" in volts:
    details.append(f"EXT5V: {volts['EXT5V']:.2f} V")
if "BATT" in volts:
    details.append(f"BATT: {volts['BATT']:.2f} V")
if parts and details:
    print(f"{parts[0]} ({', '.join(details)})")
elif parts:
    print(parts[0])
elif details:
    print(", ".join(details))
PY
      )
      if [[ -n "$pmic_line" ]]; then
        printf '  %-16s %s\n' "PMIC power"  "$pmic_line"
      fi
    fi
  fi
  if command -v swapon >/dev/null 2>&1; then
    printf '  %-16s %s\n' "Swap"       "$(swapon --show --noheadings 2>/dev/null | awk '{printf "%s %s %s ", $1, $3, $4}' | sed 's/ $//')"
  fi
  if command -v zramctl >/dev/null 2>&1; then
    printf '  %-16s %s\n' "ZRAM"       "$(zramctl --noheadings 2>/dev/null | awk '{printf "%s %s ratio=%s ", $1, $2, $5}' | sed 's/ $//')"
  fi
  echo
  echo "Disk (root)"
  df -Ph / 2>/dev/null | awk 'NR==2 {printf "  %-16s %s used of %s (%s)\n", "Root", $3, $2, $5}'
  if [[ -e /boot/firmware ]]; then
    df -Ph /boot/firmware 2>/dev/null | awk 'NR==2 {printf "  %-16s %s used of %s (%s)\n", "/boot/firmware", $3, $2, $5}'
  fi
  echo
  echo "Tasks"
  printf '  %-16s %s\n' "State schema" "v$(pi_state_schema_version)"
  local total=${#PI_TASK_ORDER[@]} done=0 failed=0 pending=0
  local tid
  for tid in "${PI_TASK_ORDER[@]}"; do
    if get_task_state "$tid"; then
      case $TASK_STATE_STATUS in
        completed) done=$((done+1)) ;;
        failed)    failed=$((failed+1)) ;;
        *)         pending=$((pending+1)) ;;
      esac
    else
      pending=$((pending+1))
    fi
  done
  printf '  %-16s %d registered / %d completed / %d failed / %d pending\n' \
    "Registry" "$total" "$done" "$failed" "$pending"
  if declare -F pi_reboot_required >/dev/null 2>&1 && pi_reboot_required; then
    local _rebr
    _rebr=$(read_json_field "$CONFIG_OPTIMISER_STATE" "reboot.reason" 2>/dev/null || echo unspecified)
    printf '  %-16s REBOOT REQUIRED (last flagged by: %s)\n' "Status" "$_rebr"
  fi
  echo
  echo "Optional integrations"
  local line
  for line in \
    "tailscale::tailscale" \
    "docker::docker" \
    "fail2ban::fail2ban-client" \
    "omniban::omniban" \
    "kiosk-monitor::kiosk-monitor" \
    "rpi-update::rpi-update" \
    "rpi-eeprom-update::rpi-eeprom-update" \
    ; do
    local label=${line%%::*}
    local bin=${line##*::}
    if command -v "$bin" >/dev/null 2>&1; then
      printf '  %-16s installed (%s)\n' "$label" "$(command -v "$bin")"
    else
      printf '  %-16s not installed\n' "$label"
    fi
  done
  echo "$divider"
}

_pi_generate_report_json() {
  STATE_JSON_PATH="$STATE_JSON_FILE" \
  CONFIG_STATE_PATH="${CONFIG_OPTIMISER_STATE:-/etc/pi-optimiser/config-optimisations.json}" \
  PI_ORDER_LIST="${PI_TASK_ORDER[*]}" \
  PI_MODEL="${SYSTEM_MODEL:-}" \
  PI_GEN="${SYSTEM_PI_GEN:-}" \
  PI_KERNEL="${SYSTEM_KERNEL:-}" \
  PI_ARCH="${SYSTEM_ARCH:-}" \
  PI_RAM="${SYSTEM_RAM_MB:-0}" \
  PI_FIRMWARE="${SYSTEM_FIRMWARE:-}" \
  PI_BOOT_DEV="${SYSTEM_BOOT_DEVICE:-}" \
  run_python <<'PY'
import glob, json, os, re, subprocess, sys

def safe_run(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=3).stdout.strip()
    except Exception:
        return ""

try:
    with open(os.environ["STATE_JSON_PATH"]) as fh:
        state = json.load(fh)
except Exception:
    state = {}

tasks_state = state.get("tasks") or {}
order = os.environ.get("PI_ORDER_LIST", "").split()
summary = {"completed": 0, "failed": 0, "pending": 0}
for tid in order:
    st = tasks_state.get(tid, {}).get("status", "pending")
    summary[st] = summary.get(st, 0) + 1

try:
    with open(os.environ["CONFIG_STATE_PATH"]) as fh:
        cfg = json.load(fh)
except Exception:
    cfg = {}
reboot = cfg.get("reboot", {}) if isinstance(cfg, dict) else {}

page_size_bytes = None
try:
    page_size_bytes = int(os.sysconf("SC_PAGESIZE"))
except Exception:
    raw_ps = safe_run(["getconf", "PAGESIZE"])
    if raw_ps.isdigit():
        page_size_bytes = int(raw_ps)

numa_dirs = [
    p for p in glob.glob("/sys/devices/system/node/node*")
    if os.path.isdir(p) and re.match(r"^node[0-9]+$", os.path.basename(p))
]
numa_nodes = len(numa_dirs) if numa_dirs else None

pmic = None
if os.environ.get("PI_GEN") == "5":
    pmic_raw = safe_run(["vcgencmd", "pmic_read_adc"])
    if pmic_raw:
        currents, volts = {}, {}
        for line in pmic_raw.splitlines():
            m = re.match(r"^\s*([A-Za-z0-9_]+)_A\s+current\(\d+\)=([0-9.]+)A\s*$", line)
            if m:
                currents[m.group(1)] = float(m.group(2))
                continue
            m = re.match(r"^\s*([A-Za-z0-9_]+)_V\s+volt\(\d+\)=([0-9.]+)V\s*$", line)
            if m:
                volts[m.group(1)] = float(m.group(2))
        shared = set(currents) & set(volts)
        pmic_data = {}
        if shared:
            pmic_data["power_watts"] = round(sum(currents[k] * volts[k] for k in shared), 4)
        if "EXT5V" in volts:
            pmic_data["ext5v_volts"] = round(volts["EXT5V"], 4)
        if "BATT" in volts:
            pmic_data["batt_volts"] = round(volts["BATT"], 4)
        if pmic_data:
            pmic = pmic_data

out = {
    "generated_at": safe_run(["date", "-Iseconds"]),
    "system": {
        "model": os.environ["PI_MODEL"],
        "pi_gen": os.environ["PI_GEN"],
        "kernel": os.environ["PI_KERNEL"],
        "arch": os.environ["PI_ARCH"],
        "page_size_bytes": page_size_bytes,
        "numa_nodes": numa_nodes,
        "ram_mb": int(os.environ["PI_RAM"] or 0),
        "firmware": os.environ["PI_FIRMWARE"],
        "boot_device": os.environ["PI_BOOT_DEV"],
    },
    "runtime": {
        "throttled": safe_run(["vcgencmd", "get_throttled"]).split("=", 1)[-1],
        "soc_temp": safe_run(["vcgencmd", "measure_temp"]).split("=", 1)[-1],
        "pmic": pmic,
    },
    "schema_version": state.get("schema_version", 2),
    "task_summary": {
        "total": len(order),
        **summary,
    },
    "reboot_required": reboot.get("required", "false") == "true",
    "reboot_reason": reboot.get("reason"),
}
json.dump(out, sys.stdout, indent=2, sort_keys=True)
sys.stdout.write("\n")
PY
}
