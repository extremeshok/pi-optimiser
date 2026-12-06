# ======================================================================
# lib/ui/tui.sh — whiptail-based interactive UI
#
# Functions: pi_tui_available, pi_tui_main, pi_tui_should_launch
#
# Design: the TUI never calls task runners directly. It edits in-memory
# globals (the same ones CLI flags set) and then invokes the existing
# task-dispatch loop from main(). Writing the active config to
# /etc/pi-optimiser/config.yaml is left to pi_config_save so a later
# CLI run with --config <file> reproduces the same session.
# ======================================================================

# Widget sizes. Defaults fit an 80x25 console; pi_tui_resize() scales
# them up toward the real terminal size when whiptail launches, so
# long descriptions stop getting truncated on a wide terminal.
PI_WHIP_HEIGHT=22
PI_WHIP_WIDTH=78
PI_WHIP_MENU_ROWS=12

# Recompute the three widget sizes from the live terminal. Clamped so
# we never render tinier than 80x24 (unreadable) or wider than 160
# columns (whiptail lines wrap awkwardly past that).
pi_tui_resize() {
  local cols lines
  cols=$(tput cols 2>/dev/null || echo 80)
  lines=$(tput lines 2>/dev/null || echo 24)
  local w=$((cols - 4))
  (( w < 78 )) && w=78
  (( w > 160 )) && w=160
  local h=$((lines - 2))
  (( h < 22 )) && h=22
  (( h > 40 )) && h=40
  local rows=$((h - 10))
  (( rows < 10 )) && rows=10
  (( rows > 24 )) && rows=24
  PI_WHIP_WIDTH=$w
  PI_WHIP_HEIGHT=$h
  PI_WHIP_MENU_ROWS=$rows
}

# Readable palette matching raspi-config on Pi OS.
PI_NEWT_COLORS='
root=,blue
window=,lightgray
border=black,lightgray
title=black,lightgray
button=black,cyan
actbutton=white,blue
checkbox=black,lightgray
actcheckbox=black,cyan
listbox=black,lightgray
actlistbox=black,cyan
label=black,lightgray
'

pi_tui_available() {
  command -v whiptail >/dev/null 2>&1 || return 1
  # whiptail renders garbage on a non-capable terminal; bail out so
  # the caller falls back to plain stdout.
  case "${TERM:-dumb}" in
    dumb|"") return 1 ;;
  esac
  return 0
}

# Decide if we should launch the TUI given current CLI flags + TTY.
pi_tui_should_launch() {
  # Explicit user preference wins both ways.
  if [[ ${PI_FORCE_TUI:-0} -eq 1 ]]; then
    return 0
  fi
  if [[ ${PI_NO_TUI:-0} -eq 1 || ${PI_NON_INTERACTIVE:-0} -eq 1 ]]; then
    return 1
  fi
  # Need whiptail and interactive stdin/stdout.
  if ! pi_tui_available; then
    return 1
  fi
  if [[ ! -t 0 || ! -t 1 ]]; then
    return 1
  fi
  # Skip TUI when the user clearly wants a batch action.
  local f
  for f in "${PI_CLI_ACTION_FLAGS[@]:-}"; do
    [[ -z "$f" ]] && continue
    if [[ " $PI_ARGV_RAW " == *" $f "* ]]; then
      return 1
    fi
  done
  return 0
}

_whiptail() {
  NEWT_COLORS="$PI_NEWT_COLORS" whiptail \
    --backtitle "pi-optimiser $SCRIPT_VERSION | ${SYSTEM_MODEL:-unknown} | $(hostname)" \
    "$@"
}

_pi_tui_suggest_profile() {
  local suggestion="custom"
  local boot=${SYSTEM_BOOT_DEVICE:-}
  local hdmi=""
  if compgen -G "/sys/class/drm/card*-HDMI*" >/dev/null 2>&1; then
    if grep -qli connected /sys/class/drm/card*-HDMI*/status 2>/dev/null; then
      hdmi=connected
    fi
  fi
  if systemctl is-enabled lightdm >/dev/null 2>&1; then
    suggestion=desktop
  elif [[ ${SYSTEM_PI_GEN:-} == "zero2" || ${SYSTEM_RAM_MB:-0} -lt 1024 ]]; then
    suggestion=headless-iot
  elif [[ "$boot" == "nvme" && -z "$hdmi" ]]; then
    suggestion=server
  elif [[ -n "$hdmi" ]]; then
    suggestion=kiosk
  fi
  echo "$suggestion"
}

_pi_tui_welcome() {
  local config=/etc/pi-optimiser/config.yaml
  if [[ -f "$config" ]]; then
    return 0  # returning user, skip the welcome wizard
  fi
  local suggestion
  suggestion=$(_pi_tui_suggest_profile)
  local choice
  choice=$(_whiptail --title "pi-optimiser — Welcome" \
    --radiolist "Detected: ${SYSTEM_MODEL:-?}, ${SYSTEM_RAM_MB:-0}MB.\nSuggested profile: $suggestion\nPick a starting profile (you can customise next):" \
    $PI_WHIP_HEIGHT $PI_WHIP_WIDTH 5 \
    kiosk        "HDMI kiosk — screen on, Wi-Fi always up"     "$([[ $suggestion == kiosk ]] && echo ON || echo OFF)" \
    server       "Headless server — tmpfs, ZRAM, hardened SSH" "$([[ $suggestion == server ]] && echo ON || echo OFF)" \
    desktop      "GUI Pi — modern CLI, keep swap"              "$([[ $suggestion == desktop ]] && echo ON || echo OFF)" \
    headless-iot "Zero 2 / IoT — watchdog, no BT, underclock"  "$([[ $suggestion == headless-iot ]] && echo ON || echo OFF)" \
    custom       "Start from zero"                             "$([[ $suggestion == custom ]] && echo ON || echo OFF)" \
    3>&1 1>&2 2>&3) || return 1
  if [[ -n "$choice" && "$choice" != "custom" ]]; then
    pi_apply_profile "$choice"
  fi
}

# Return 0 when the task's gate_var is set to an "enabled" value. Used
# by the category checklist to pre-tick items the operator opted into
# on a previous run (loaded from config.yaml) or via a CLI flag on
# this invocation. Handles both binary (INSTALL_TAILSCALE=1) and
# string (REQUESTED_HOSTNAME=pi5) gates.
_pi_tui_gate_active() {
  case "$1" in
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
  local gate=${PI_TASK_GATE_VAR[$1]:-}
  [[ -z "$gate" ]] && return 1
  local val=${!gate:-}
  case $val in
    ""|0) return 1 ;;
    *)    return 0 ;;
  esac
}

# Build a whiptail checklist for a category of tasks. Arguments:
#   $1 — category name (matches PI_TASK_CATEGORY values)
#   $2 — screen title
_pi_tui_category() {
  local category=$1
  local title=$2
  local -a items=()
  local tid state_status on already_done
  for tid in "${PI_TASK_ORDER[@]}"; do
    if [[ "${PI_TASK_CATEGORY[$tid]}" != "$category" ]]; then
      continue
    fi
    state_status=""
    already_done=0
    if get_task_state "$tid"; then
      # Render `(completed 2026-04-19)` when we have a timestamp, else
      # just `(completed)`. Non-"completed" statuses (failed, pending)
      # show verbatim so operators can distinguish them at a glance.
      if [[ "$TASK_STATE_STATUS" == "completed" ]]; then
        already_done=1
        local iso_date="${TASK_STATE_TIMESTAMP%%T*}"
        local refresh_label=""
        refresh_label=$(pi_refresh_task_status_label "$tid" "$TASK_STATE_TIMESTAMP" 2>/dev/null || true)
        if [[ -n "$iso_date" ]]; then
          state_status=" (completed $iso_date"
        else
          state_status=" (completed"
        fi
        [[ -n "$refresh_label" ]] && state_status+="; $refresh_label"
        state_status+=")"
      else
        state_status=" ($TASK_STATE_STATUS)"
      fi
    fi
    if [[ -n "${PI_TUI_SELECTED[$tid]:-}" ]]; then
      on=ON
    elif _pi_tui_gate_active "$tid"; then
      # Gate variable says "enabled" — either from config.yaml (the
      # user opted in on a previous run) or from a CLI flag on this
      # invocation. Pre-tick so the operator sees their prior choices
      # reflected and can confirm-or-change without re-selecting from
      # scratch. Applies whether or not the task has already run.
      on=ON
    elif [[ $already_done -eq 1 ]]; then
      # Keep previously-completed tasks pre-ticked across TUI sessions
      # so a follow-up run starts from the operator's current state
      # instead of looking like everything reset to defaults.
      on=ON
    elif [[ ${PI_TASK_DEFAULT[$tid]:-1} == "1" && $already_done -eq 0 ]]; then
      on=ON
    else
      on=OFF
    fi
    items+=("$tid" "${PI_TASK_DESC[$tid]}${state_status}" "$on")
  done
  if (( ${#items[@]} == 0 )); then
    return 0
  fi
  local selected
  selected=$(_whiptail --title "$title" \
    --checklist "SPACE to toggle, ENTER to confirm" \
    $PI_WHIP_HEIGHT $PI_WHIP_WIDTH $PI_WHIP_MENU_ROWS \
    "${items[@]}" \
    3>&1 1>&2 2>&3) || return 0
  # Remember that this category was visited. _pi_tui_apply clears gates
  # only for visited categories, so un-ticking an item actually shrinks
  # the applied set — without wiping state for categories the operator
  # never opened.
  PI_TUI_VISITED_CATEGORIES[$category]=1
  # Clear existing selections in this category.
  local id
  for id in "${PI_TASK_ORDER[@]}"; do
    if [[ "${PI_TASK_CATEGORY[$id]}" == "$category" ]]; then
      unset 'PI_TUI_SELECTED[$id]'
    fi
  done
  for id in $selected; do
    id=${id//\"/}
    PI_TUI_SELECTED[$id]=1
  done
}

_pi_tui_form_timezone() {
  local default=${REQUESTED_TIMEZONE:-$(cat /etc/timezone 2>/dev/null || echo UTC)}
  local tz
  tz=$(_whiptail --title "Timezone" \
    --inputbox "IANA zone (e.g. Europe/London):" 10 60 "$default" \
    3>&1 1>&2 2>&3) || return 0
  if [[ -n "$tz" ]]; then
    # Reject shell metacharacters / path traversal BEFORE the file test
    # so a crafted entry like "../etc/passwd" can't sneak past. Mirrors
    # the --timezone CLI path in pi-optimiser.sh.
    if ! validate_timezone_name "$tz"; then
      _whiptail --title "Timezone" --msgbox "Invalid zone name: $tz (expected IANA zone like Europe/London)" 8 60
      return 0
    fi
    if [[ -f "/usr/share/zoneinfo/$tz" ]]; then
      REQUESTED_TIMEZONE=$tz
    else
      _whiptail --title "Timezone" --msgbox "Unknown zone: $tz" 8 50
    fi
  fi
}

_pi_tui_form_hostname() {
  local default=${REQUESTED_HOSTNAME:-$(hostname 2>/dev/null)}
  local name
  name=$(_whiptail --title "Hostname" \
    --inputbox "Hostname (RFC 1123 label; a-z 0-9 and '-', 1..63 chars):" 10 60 "$default" \
    3>&1 1>&2 2>&3) || return 0
  if [[ -n "$name" ]]; then
    if validate_hostname "$name"; then
      REQUESTED_HOSTNAME=$name
    else
      _whiptail --title "Hostname" --msgbox "Invalid hostname: $name" 8 50
    fi
  fi
}

_pi_tui_form_proxy() {
  local default=${PROXY_BACKEND:-}
  local url url_lower
  url=$(_whiptail --title "NGINX reverse proxy" \
    --inputbox "Backend URL, or off/disable/disabled to tear it down:" 10 60 "$default" \
    3>&1 1>&2 2>&3) || return 0
  # Empty clears the setting; the disable sentinels match CLI/runtime
  # handling in parse_args()/run_proxy(). Any other value must survive
  # the same injection-safe validator used before writing nginx config.
  url_lower=${url,,}
  if [[ -n "$url" ]]; then
    case "$url_lower" in
      off|false|disable|disabled|null|none)
        ;;
      *)
        if ! validate_proxy_backend_url "$url"; then
          _whiptail --title "NGINX reverse proxy" --msgbox \
            "Invalid backend URL: $url\n\nExpected http(s)://host[:port][/path] or off/disable/disabled." 10 60
          return 0
        fi
        ;;
    esac
  fi
  PROXY_BACKEND=$url
}

_pi_tui_form_locale() {
  local default=${REQUESTED_LOCALE:-}
  local loc
  loc=$(_whiptail --title "System locale" \
    --menu "Pick a locale (or choose Other to type):" $PI_WHIP_HEIGHT $PI_WHIP_WIDTH 10 \
      "en_GB.UTF-8" "British English" \
      "en_US.UTF-8" "US English" \
      "de_DE.UTF-8" "Deutsch" \
      "fr_FR.UTF-8" "Français" \
      "es_ES.UTF-8" "Español" \
      "it_IT.UTF-8" "Italiano" \
      "nl_NL.UTF-8" "Nederlands" \
      "pt_BR.UTF-8" "Português (BR)" \
      "ja_JP.UTF-8" "Japanese" \
      "zh_CN.UTF-8" "Simplified Chinese" \
      "other"       "Type a locale manually…" \
    3>&1 1>&2 2>&3) || return 0
  if [[ "$loc" == "other" ]]; then
    loc=$(_whiptail --title "System locale" \
      --inputbox "Locale code (e.g. en_ZA.UTF-8):" 10 60 "$default" \
      3>&1 1>&2 2>&3) || return 0
  fi
  # Apply the same validator the --locale CLI path uses. /etc/default/locale
  # is shell-sourced by /etc/profile, so an unvalidated value written here
  # would be a code-exec vector on next login.
  if [[ -n "$loc" ]] && ! validate_locale "$loc"; then
    _whiptail --title "System locale" --msgbox \
      "Invalid locale: $loc\n\nExpected ll_CC[.encoding][@modifier], e.g. en_GB.UTF-8." 10 60
    return 0
  fi
  REQUESTED_LOCALE=$loc
}

_pi_tui_form_ssh_import() {
  local choice
  choice=$(_whiptail --title "SSH key import" \
    --menu "Where should authorized_keys be pulled from?" 14 60 3 \
      github  "From a GitHub username (https://github.com/<u>.keys)" \
      url     "From an arbitrary https:// URL" \
      cancel  "Skip SSH key import" \
    3>&1 1>&2 2>&3) || return 0
  case $choice in
    github)
      local name
      name=$(_whiptail --inputbox "GitHub username:" 10 60 \
        "${SSH_IMPORT_GITHUB:-}" 3>&1 1>&2 2>&3) || return 0
      # Match --ssh-import-github CLI validation so a crafted handle
      # can't reach curl unescaped.
      if [[ -n "$name" ]] && ! validate_github_handle "$name"; then
        _whiptail --title "SSH key import" --msgbox \
          "Invalid GitHub handle: $name\n\n1..39 chars, alphanumerics and single hyphens, no leading/trailing hyphen." 10 60
        return 0
      fi
      SSH_IMPORT_GITHUB=$name
      ;;
    url)
      local url
      url=$(_whiptail --inputbox "https:// URL to authorized_keys:" 10 60 \
        "${SSH_IMPORT_URL:-}" 3>&1 1>&2 2>&3) || return 0
      if [[ -n "$url" ]] && ! validate_https_url "$url"; then
        _whiptail --msgbox "URL must begin with https://" 8 50
        return 0
      fi
      SSH_IMPORT_URL=$url
      ;;
  esac
}

_pi_tui_form_zram_algo() {
  local choice
  choice=$(_whiptail --title "ZRAM algorithm" \
    --menu "Select ZRAM compression algorithm (or disable ZRAM):" 14 68 3 \
      lz4      "lz4 (fast, default)" \
      zstd     "zstd (higher compression ratio)" \
      disabled "disabled (tear down ZRAM config)" \
    3>&1 1>&2 2>&3) || return 0
  case $choice in
    lz4)
      ZRAM_ALGO_OVERRIDE=""
      INSTALL_ZRAM=1
      ;;
    zstd)
      ZRAM_ALGO_OVERRIDE="zstd"
      INSTALL_ZRAM=1
      ;;
    disabled)
      ZRAM_ALGO_OVERRIDE="disabled"
      INSTALL_ZRAM=0
      ;;
  esac
}

_pi_tui_form_wifi_country() {
  local cc
  cc=$(_whiptail --title "Wi-Fi country code" \
    --inputbox "2-letter ISO 3166-1 alpha-2 country code (e.g. GB, US; empty to clear):" 10 72 "${WIFI_COUNTRY:-}" \
    3>&1 1>&2 2>&3) || return 0
  if [[ -z "$cc" ]]; then
    WIFI_COUNTRY=""
    return 0
  fi
  cc=${cc^^}
  if ! validate_wifi_country "$cc"; then
    _whiptail --title "Wi-Fi country code" --msgbox \
      "Invalid country code: $cc\n\nExpected 2-letter ISO 3166-1 alpha-2 code (e.g. GB, US, DE)." 10 64
    return 0
  fi
  WIFI_COUNTRY=$cc
}

_pi_tui_form_psu_max_current() {
  local val
  val=$(_whiptail --title "Pi 5 PSU max current" \
    --inputbox "Non-PD PSU current limit in mA (3000..5000; empty to clear):" 10 68 "${PSU_MAX_CURRENT:-}" \
    3>&1 1>&2 2>&3) || return 0
  if [[ -z "$val" ]]; then
    PSU_MAX_CURRENT=""
    if [[ ${USB_MAX_CURRENT:-0} -eq 0 ]]; then
      PI5_POWER_OVERRIDE=0
    fi
    return 0
  fi
  if ! validate_psu_max_current "$val"; then
    _whiptail --title "Pi 5 PSU max current" --msgbox \
      "Invalid PSU current limit: $val\n\nExpected an integer between 3000 and 5000 mA." 10 64
    return 0
  fi
  PSU_MAX_CURRENT=$((10#$val))
  PI5_POWER_OVERRIDE=1
}

_pi_tui_form_pcie_compat() {
  local choice
  choice=$(_whiptail --title "Pi 5 PCIe compatibility overlays" \
    --menu "Choose PCIe compatibility overlays for [pi5]:" 15 72 4 \
      no-mip            "Disable MSI-X interrupt proxy (ASM1166 SATA, switches)" \
      32bit-dma         "Force 32-bit DMA addressing for legacy PCIe cards" \
      no-mip,32bit-dma  "Enable both no-mip and 32bit-dma overlays" \
      clear             "Clear PCIe compatibility overlays" \
    3>&1 1>&2 2>&3) || return 0
  if [[ "$choice" == "clear" ]]; then
    PCIE_COMPAT=""
    return 0
  fi
  if ! validate_pcie_compat "$choice"; then
    _whiptail --title "Pi 5 PCIe compatibility overlays" --msgbox \
      "Invalid PCIe compatibility mode: $choice" 8 60
    return 0
  fi
  PCIE_COMPAT=$choice
}

_pi_tui_form_pi5_fan_mode() {
  local choice
  choice=$(_whiptail --title "Pi 5 fan curve preset" \
    --menu "Choose Pi 5 PWM fan curve mode:" 14 68 3 \
      quiet      "Quiet (55 / 65 / 72 / 78 C)" \
      balanced   "Balanced (50 / 60 / 67 / 75 C, default)" \
      aggressive "Aggressive (45 / 55 / 62 / 70 C)" \
    3>&1 1>&2 2>&3) || return 0
  if ! validate_fan_mode "$choice"; then
    _whiptail --title "Pi 5 fan curve preset" --msgbox \
      "Invalid fan mode: $choice" 8 50
    return 0
  fi
  PI5_FAN_MODE=$choice
  # shellcheck disable=SC2034  # consumed by run_pi5_fan after TUI apply
  INSTALL_PI5_FAN_PROFILE=1
}

_pi_tui_form_thermal() {
  local choice val
  while true; do
    choice=$(_whiptail --title "Thermal thresholds" \
      --menu "Firmware thermal settings (empty clears a field):" 15 68 5 \
        temp_limit      "temp_limit (40..85 C): ${TEMP_LIMIT:-<unset>}" \
        temp_soft_limit "temp_soft_limit (40..85 C): ${TEMP_SOFT_LIMIT:-<unset>}" \
        initial_turbo   "initial_turbo (0..60 s): ${INITIAL_TURBO:-<unset>}" \
        clear           "Clear all thermal thresholds" \
        back            "<- Back to Values" \
      3>&1 1>&2 2>&3) || return 0
    case $choice in
      temp_limit)
        val=$(_whiptail --title "temp_limit" \
          --inputbox "Hard thermal limit in degrees C (40..85; empty to clear):" 10 64 "${TEMP_LIMIT:-}" \
          3>&1 1>&2 2>&3) || continue
        if [[ -z "$val" ]]; then
          TEMP_LIMIT=""
        elif validate_int_range "$val" 40 85; then
          TEMP_LIMIT=$((10#$val))
        else
          _whiptail --title "temp_limit" --msgbox "Expected integer in 40..85." 8 50
        fi
        ;;
      temp_soft_limit)
        val=$(_whiptail --title "temp_soft_limit" \
          --inputbox "Soft thermal limit in degrees C (40..85; empty to clear):" 10 64 "${TEMP_SOFT_LIMIT:-}" \
          3>&1 1>&2 2>&3) || continue
        if [[ -z "$val" ]]; then
          TEMP_SOFT_LIMIT=""
        elif validate_int_range "$val" 40 85; then
          TEMP_SOFT_LIMIT=$((10#$val))
        else
          _whiptail --title "temp_soft_limit" --msgbox "Expected integer in 40..85." 8 50
        fi
        ;;
      initial_turbo)
        val=$(_whiptail --title "initial_turbo" \
          --inputbox "Early-boot turbo window in seconds (0..60; empty to clear):" 10 64 "${INITIAL_TURBO:-}" \
          3>&1 1>&2 2>&3) || continue
        if [[ -z "$val" ]]; then
          INITIAL_TURBO=""
        elif validate_int_range "$val" 0 60; then
          INITIAL_TURBO=$((10#$val))
        else
          _whiptail --title "initial_turbo" --msgbox "Expected integer in 0..60." 8 50
        fi
        ;;
      clear)
        TEMP_LIMIT=""
        TEMP_SOFT_LIMIT=""
        INITIAL_TURBO=""
        ;;
      back|"")
        break
        ;;
    esac
    if [[ -n "${TEMP_LIMIT:-}" || -n "${TEMP_SOFT_LIMIT:-}" || -n "${INITIAL_TURBO:-}" ]]; then
      THERMAL_THRESHOLDS_SET=1
    else
      # shellcheck disable=SC2034  # consumed by run_thermal_thresholds after TUI apply
      THERMAL_THRESHOLDS_SET=0
    fi
  done
}

_pi_tui_form_sudo_policy() {
  local choice
  choice=$(_whiptail --title "Sudo password policy" \
    --menu "Select Raspberry Pi sudo password policy:" 14 70 3 \
      password-required "Require password for sudo (remove NOPASSWD drop-ins)" \
      passwordless      "Restore passwordless sudo for the sudo group" \
      unset             "Leave sudo policy unchanged" \
    3>&1 1>&2 2>&3) || return 0
  case $choice in
    password-required)
      SUDO_POLICY_SET=1
      SUDO_POLICY_REQUIRED=1
      SUDO_POLICY_PASSWORDLESS=0
      ;;
    passwordless)
      SUDO_POLICY_SET=1
      SUDO_POLICY_REQUIRED=0
      SUDO_POLICY_PASSWORDLESS=1
      ;;
    unset)
      SUDO_POLICY_SET=0
      SUDO_POLICY_REQUIRED=0
      SUDO_POLICY_PASSWORDLESS=0
      ;;
  esac
}

_pi_tui_form_hailo_hardware() {
  local choice
  choice=$(_whiptail --title "Hailo hardware family" \
    --menu "Choose Hailo NPU hardware target (Pi 5):" 14 68 3 \
      auto "Auto-detect installed/PCIe Hailo hardware (default)" \
      hat  "Hailo Kit / HAT+ (hailo-all)" \
      hat2 "Hailo HAT+ 2 (hailo-h10-all)" \
    3>&1 1>&2 2>&3) || return 0
  case $choice in
    auto|hat|hat2)
      HAILO_HARDWARE=$choice
      # shellcheck disable=SC2034  # consumed by run_hailo after TUI apply
      INSTALL_HAILO=1
      ;;
  esac
}

_pi_tui_form_usb_gadget() {
  local choice
  choice=$(_whiptail --title "USB Ethernet gadget mode" \
    --menu "Configure Debian 13+ USB Ethernet gadget mode:" 14 68 3 \
      enable  "Enable USB Ethernet gadget mode" \
      disable "Disable USB Ethernet gadget mode" \
      unset   "Leave USB gadget mode unchanged" \
    3>&1 1>&2 2>&3) || return 0
  case $choice in
    enable)
      USB_GADGET_SET=1
      USB_GADGET_ENABLE=1
      USB_GADGET_DISABLE=0
      ;;
    disable)
      USB_GADGET_SET=1
      USB_GADGET_ENABLE=0
      USB_GADGET_DISABLE=1
      ;;
    unset)
      USB_GADGET_SET=0
      USB_GADGET_ENABLE=0
      USB_GADGET_DISABLE=0
      ;;
  esac
}

_pi_tui_form_usb_uas_extra() {
  local val
  val=$(_whiptail --title "USB UAS quirks extra VID:PID list" \
    --inputbox "Comma-separated VID:PID pairs (e.g. 152d:0578,174c:55aa; empty to clear):" 10 74 "${USB_UAS_EXTRA:-}" \
    3>&1 1>&2 2>&3) || return 0
  if [[ -z "$val" ]]; then
    USB_UAS_EXTRA=""
    return 0
  fi
  if ! validate_usb_uas_list "$val"; then
    _whiptail --title "USB UAS quirks" --msgbox \
      "Invalid VID:PID list: $val\n\nExpected comma-separated hex pairs like 152d:0578,174c:55aa." 10 68
    return 0
  fi
  USB_UAS_EXTRA=$val
  # shellcheck disable=SC2034  # consumed by run_usb_uas_quirks after TUI apply
  USB_UAS_QUIRKS=1
}

_pi_tui_forms_menu() {
  local choice sudo_lbl gadget_lbl thermal_lbl
  while true; do
    sudo_lbl="<unset>"
    if [[ ${SUDO_POLICY_PASSWORDLESS:-0} -eq 1 ]]; then
      sudo_lbl="passwordless"
    elif [[ ${SUDO_POLICY_REQUIRED:-0} -eq 1 ]]; then
      sudo_lbl="password-required"
    fi
    gadget_lbl="<unset>"
    if [[ ${USB_GADGET_DISABLE:-0} -eq 1 ]]; then
      gadget_lbl="disable"
    elif [[ ${USB_GADGET_ENABLE:-0} -eq 1 ]]; then
      gadget_lbl="enable"
    fi
    thermal_lbl="limit=${TEMP_LIMIT:-unset} soft=${TEMP_SOFT_LIMIT:-unset} turbo=${INITIAL_TURBO:-unset}"
    choice=$(_whiptail --title "Values" \
      --menu "Set values for opt-in tasks (current values shown):" \
        $PI_WHIP_HEIGHT $PI_WHIP_WIDTH $PI_WHIP_MENU_ROWS \
        hostname        "Hostname: ${REQUESTED_HOSTNAME:-<unset>}" \
        timezone        "Timezone: ${REQUESTED_TIMEZONE:-<unset>}" \
        locale          "Locale: ${REQUESTED_LOCALE:-<unset>}" \
        proxy           "Proxy backend: ${PROXY_BACKEND:-<unset>}" \
        ssh_keys        "SSH import: gh=${SSH_IMPORT_GITHUB:-} url=${SSH_IMPORT_URL:-}" \
        zram_algo       "ZRAM algorithm: ${ZRAM_ALGO_OVERRIDE:-lz4}" \
        wifi_country    "Wi-Fi country: ${WIFI_COUNTRY:-<unset>}" \
        psu_max_current "Pi 5 PSU max current (mA): ${PSU_MAX_CURRENT:-<unset>}" \
        pcie_compat     "Pi 5 PCIe compat overlays: ${PCIE_COMPAT:-<unset>}" \
        pi5_fan_mode    "Pi 5 fan curve mode: ${PI5_FAN_MODE:-balanced}" \
        thermal         "Thermal limits: ${thermal_lbl}" \
        sudo_policy     "Sudo password policy: ${sudo_lbl}" \
        hailo_hardware  "Hailo hardware family: ${HAILO_HARDWARE:-auto}" \
        usb_gadget      "USB Ethernet gadget: ${gadget_lbl}" \
        usb_uas_extra   "USB UAS extra VID:PID: ${USB_UAS_EXTRA:-<unset>}" \
        back            "<- Back to main menu" \
      3>&1 1>&2 2>&3) || return 0
    case $choice in
      hostname)        _pi_tui_form_hostname ;;
      timezone)        _pi_tui_form_timezone ;;
      locale)          _pi_tui_form_locale ;;
      proxy)           _pi_tui_form_proxy ;;
      ssh_keys)        _pi_tui_form_ssh_import ;;
      zram_algo)       _pi_tui_form_zram_algo ;;
      wifi_country)    _pi_tui_form_wifi_country ;;
      psu_max_current) _pi_tui_form_psu_max_current ;;
      pcie_compat)     _pi_tui_form_pcie_compat ;;
      pi5_fan_mode)    _pi_tui_form_pi5_fan_mode ;;
      thermal)         _pi_tui_form_thermal ;;
      sudo_policy)     _pi_tui_form_sudo_policy ;;
      hailo_hardware)  _pi_tui_form_hailo_hardware ;;
      usb_gadget)      _pi_tui_form_usb_gadget ;;
      usb_uas_extra)   _pi_tui_form_usb_uas_extra ;;
      back|"")         return 0 ;;
    esac
  done
}

_pi_tui_refresh_set_task() {
  local task=$1 current choice value
  current=$(pi_refresh_policy_for_task "$task" 2>/dev/null || echo manual)
  choice=$(_whiptail --title "Refresh policy: $task" \
    --radiolist "Run this completed task again when it is selected and stale:" \
    15 72 6 \
      manual "Only with --force or explicit run-now workflows" "$([[ $current == manual ]] && echo ON || echo OFF)" \
      always "Every apply while selected" "$([[ $current == always ]] && echo ON || echo OFF)" \
      7      "Every 7 days" "$([[ $current == 7 ]] && echo ON || echo OFF)" \
      30     "Every 30 days" "$([[ $current == 30 ]] && echo ON || echo OFF)" \
      90     "Every 90 days" "$([[ $current == 90 ]] && echo ON || echo OFF)" \
      custom "Type a custom day interval" OFF \
    3>&1 1>&2 2>&3) || return 0
  choice=${choice//\"/}
  if [[ $choice == "custom" ]]; then
    value=$(_whiptail --title "Custom refresh interval" \
      --inputbox "Days between refresh checks (1..3650), or 0 for every apply:" \
      10 72 "${current/manual/30}" \
      3>&1 1>&2 2>&3) || return 0
  else
    value=$choice
  fi
  if ! value=$(pi_refresh_normalize_value "$value"); then
    _whiptail --title "Refresh policy" --msgbox \
      "Invalid refresh interval. Use manual, always, or an integer day count from 0 to 3650." 9 72
    return 0
  fi
  # shellcheck disable=SC2034  # consumed by refresh helpers after TUI apply
  PI_REFRESH_TASK_MIN_DAYS[$task]=$value
}

_pi_tui_refresh_menu() {
  local choice label policy
  while true; do
    local -a items=()
    local tid
    for tid in "${PI_TASK_ORDER[@]}"; do
      [[ -n "${PI_TASK_REFRESH_DAYS[$tid]:-}" ]] || continue
      policy=$(pi_refresh_policy_for_task "$tid" 2>/dev/null || echo manual)
      label=$(pi_refresh_policy_label "$policy")
      items+=("$tid" "${PI_TASK_DESC[$tid]} (${label})")
    done
    items+=("default" "Default for refreshable tasks: ${PI_REFRESH_DEFAULT_MIN_DAYS:-task defaults}")
    items+=("back" "<- Back to main menu")
    choice=$(_whiptail --title "Refresh policies" \
      --menu "Completed maintenance tasks rerun only when selected and stale." \
      $PI_WHIP_HEIGHT $PI_WHIP_WIDTH $PI_WHIP_MENU_ROWS \
      "${items[@]}" \
      3>&1 1>&2 2>&3) || return 0
    choice=${choice//\"/}
    case $choice in
      default)
        local def
        def=$(_whiptail --title "Default refresh interval" \
          --inputbox "Default for refreshable tasks. Leave empty for task defaults; use manual, always, or days:" \
          10 78 "${PI_REFRESH_DEFAULT_MIN_DAYS:-}" \
          3>&1 1>&2 2>&3) || continue
        if [[ -z "$def" ]]; then
          PI_REFRESH_DEFAULT_MIN_DAYS=""
        elif def=$(pi_refresh_normalize_value "$def"); then
          PI_REFRESH_DEFAULT_MIN_DAYS=$def
        else
          _whiptail --title "Refresh policy" --msgbox "Invalid default refresh interval." 8 60
        fi
        ;;
      back|"")
        return 0
        ;;
      *)
        _pi_tui_refresh_set_task "$choice"
        ;;
    esac
  done
}

_pi_tui_apply() {
  # Translate the checklist selection into --only + gate-variable flips.
  # Without the flips, each task's own gate_var check (e.g.
  # `[[ $INSTALL_TAILSCALE -eq 1 ]]`) would still see 0 and skip the
  # task with "not requested" — the exact bug a TUI is meant to avoid.
  # Value-typed gate_vars (hostnames, timezones, URLs) are set via the
  # "values" forms menu; we never coerce them to "1".
  local tid gate
  local _preserve_wifi=0 _preserve_bt=0 _preserve_zram_disabled=0 _preserve_zram_algo=""
  local _preserve_usb_gadget_mode="" _preserve_sudo_policy_mode=""
  local _preserve_psu_max="" _preserve_usb_max=0
  local _preserve_headless_save=0 _preserve_disable_wifi=0
  local _preserve_pcie_compat="" _preserve_wifi_country=""
  local _preserve_pcie_no_aspm=0 _preserve_ssh_key_only=0 _preserve_ts_router=0
  local _preserve_temp_limit="" _preserve_temp_soft="" _preserve_initial_turbo=""
  local _preserve_uas_extra=""
  if [[ -n "${PI_TUI_SELECTED[wifi_bt_power]:-}" ]]; then
    _preserve_wifi=${WIFI_POWERSAVE_OFF:-0}
    _preserve_bt=${DISABLE_BLUETOOTH:-0}
  fi
  if [[ -n "${PI_TUI_SELECTED[zram]:-}" ]]; then
    if [[ "${ZRAM_ALGO_OVERRIDE:-}" == "disabled" ]]; then
      _preserve_zram_disabled=1
    elif [[ -n "${ZRAM_ALGO_OVERRIDE:-}" ]]; then
      # A non-default algo (e.g. zstd) set via config.yaml / CLI must
      # survive the visited-category reset below, otherwise re-selecting
      # zram in the storage menu silently downgrades it to the lz4
      # default both at runtime and in the saved config.yaml.
      _preserve_zram_algo=$ZRAM_ALGO_OVERRIDE
    fi
  fi
  if [[ -n "${PI_TUI_SELECTED[usb_gadget]:-}" ]]; then
    if [[ ${USB_GADGET_DISABLE:-0} -eq 1 ]]; then
      _preserve_usb_gadget_mode="disable"
    elif [[ ${USB_GADGET_ENABLE:-0} -eq 1 ]]; then
      _preserve_usb_gadget_mode="enable"
    fi
  fi
  if [[ -n "${PI_TUI_SELECTED[sudo_policy]:-}" ]]; then
    if [[ ${SUDO_POLICY_PASSWORDLESS:-0} -eq 1 ]]; then
      _preserve_sudo_policy_mode="passwordless"
    elif [[ ${SUDO_POLICY_REQUIRED:-0} -eq 1 ]]; then
      _preserve_sudo_policy_mode="password-required"
    fi
  fi
  if [[ -n "${PI_TUI_SELECTED[pi5_power_override]:-}" ]]; then
    _preserve_psu_max=${PSU_MAX_CURRENT:-}
    _preserve_usb_max=${USB_MAX_CURRENT:-0}
  fi
  if [[ -n "${PI_TUI_SELECTED[headless_power]:-}" ]]; then
    _preserve_headless_save=${HEADLESS_POWER_SAVE:-0}
    _preserve_disable_wifi=${DISABLE_WIFI:-0}
  fi
  if [[ -n "${PI_TUI_SELECTED[pcie_compat]:-}" ]]; then
    _preserve_pcie_compat=${PCIE_COMPAT:-}
  fi
  if [[ -n "${PI_TUI_SELECTED[wifi_country]:-}" ]]; then
    _preserve_wifi_country=${WIFI_COUNTRY:-}
  fi
  if [[ -n "${PI_TUI_SELECTED[nvme_tune]:-}" ]]; then
    _preserve_pcie_no_aspm=${PCIE_NO_ASPM:-0}
  fi
  if [[ -n "${PI_TUI_SELECTED[secure_ssh]:-}" ]]; then
    _preserve_ssh_key_only=${SSH_KEY_ONLY:-0}
  fi
  if [[ -n "${PI_TUI_SELECTED[tailscale]:-}" ]]; then
    _preserve_ts_router=${TAILSCALE_ROUTER_TUNE:-0}
  fi
  if [[ -n "${PI_TUI_SELECTED[thermal_thresholds]:-}" ]]; then
    _preserve_temp_limit=${TEMP_LIMIT:-}
    _preserve_temp_soft=${TEMP_SOFT_LIMIT:-}
    _preserve_initial_turbo=${INITIAL_TURBO:-}
  fi
  if [[ -n "${PI_TUI_SELECTED[usb_uas_quirks]:-}" ]]; then
    _preserve_uas_extra=${USB_UAS_EXTRA:-}
  fi
  # For every category the operator visited, reset that category's
  # binary gates to 0 first. Ticked items in the loop below then
  # flip back to 1. Un-visited categories keep their state so
  # saving YAML after a narrow edit doesn't clobber prior opt-ins.
  for tid in "${PI_TASK_ORDER[@]}"; do
    [[ -n "${PI_TUI_VISITED_CATEGORIES[${PI_TASK_CATEGORY[$tid]}]:-}" ]] || continue
    case "$tid" in
      wifi_bt_power)
        WIFI_POWERSAVE_OFF=0
        DISABLE_BLUETOOTH=0
        continue
        ;;
      zram)
        INSTALL_ZRAM=0
        ZRAM_ALGO_OVERRIDE=""
        continue
        ;;
      usb_gadget)
        USB_GADGET_SET=0
        USB_GADGET_ENABLE=0
        USB_GADGET_DISABLE=0
        continue
        ;;
      sudo_policy)
        SUDO_POLICY_SET=0
        SUDO_POLICY_REQUIRED=0
        SUDO_POLICY_PASSWORDLESS=0
        continue
        ;;
      pi5_power_override)
        PI5_POWER_OVERRIDE=0
        PSU_MAX_CURRENT=""
        USB_MAX_CURRENT=0
        continue
        ;;
      headless_power)
        HEADLESS_POWER_SET=0
        HEADLESS_POWER_SAVE=0
        DISABLE_WIFI=0
        continue
        ;;
      pcie_compat)
        PCIE_COMPAT=""
        continue
        ;;
      wifi_country)
        WIFI_COUNTRY=""
        continue
        ;;
      nvme_tune)
        NVME_TUNE=0
        PCIE_NO_ASPM=0
        continue
        ;;
      secure_ssh)
        SECURE_SSH=0
        SSH_KEY_ONLY=0
        continue
        ;;
      tailscale)
        INSTALL_TAILSCALE=0
        TAILSCALE_ROUTER_TUNE=0
        continue
        ;;
      thermal_thresholds)
        THERMAL_THRESHOLDS_SET=0
        TEMP_LIMIT=""
        TEMP_SOFT_LIMIT=""
        INITIAL_TURBO=""
        continue
        ;;
      usb_uas_quirks)
        USB_UAS_QUIRKS=0
        USB_UAS_EXTRA=""
        continue
        ;;
    esac
    gate=${PI_TASK_GATE_VAR[$tid]:-}
    case $gate in
      ""|REQUESTED_HOSTNAME|REQUESTED_TIMEZONE|REQUESTED_LOCALE|PROXY_BACKEND|SSH_IMPORT_GITHUB|SSH_IMPORT_URL|PCIE_COMPAT|WIFI_COUNTRY)
        : # No gate or value-typed — don't reset.
        ;;
      *)
        printf -v "$gate" '%s' 0
        ;;
    esac
  done
  ONLY_TASKS=()
  for tid in "${PI_TASK_ORDER[@]}"; do
    [[ -n "${PI_TUI_SELECTED[$tid]:-}" ]] || continue
    ONLY_TASKS+=("$tid")
    case "$tid" in
      wifi_bt_power)
        if [[ ${WIFI_POWERSAVE_OFF:-0} -eq 0 && ${DISABLE_BLUETOOTH:-0} -eq 0 ]]; then
          if [[ $_preserve_wifi -eq 1 ]]; then
            WIFI_POWERSAVE_OFF=1
          fi
          if [[ $_preserve_bt -eq 1 ]]; then
            DISABLE_BLUETOOTH=1
          fi
          if [[ $_preserve_wifi -eq 0 && $_preserve_bt -eq 0 ]]; then
            WIFI_POWERSAVE_OFF=1
          fi
        fi
        continue
        ;;
      zram)
        if [[ $_preserve_zram_disabled -eq 1 ]]; then
          ZRAM_ALGO_OVERRIDE=disabled
        else
          INSTALL_ZRAM=1
          # Restore a non-default algo (zstd) captured before the reset.
          [[ -n $_preserve_zram_algo ]] && ZRAM_ALGO_OVERRIDE=$_preserve_zram_algo
        fi
        continue
        ;;
      usb_gadget)
        # shellcheck disable=SC2034  # consumed by run_usb_gadget after TUI apply
        USB_GADGET_SET=1
        if [[ $_preserve_usb_gadget_mode == "disable" ]]; then
          USB_GADGET_ENABLE=0
          USB_GADGET_DISABLE=1
        else
          USB_GADGET_ENABLE=1
          USB_GADGET_DISABLE=0
        fi
        continue
        ;;
      sudo_policy)
        # shellcheck disable=SC2034  # consumed by run_sudo_policy after TUI apply
        SUDO_POLICY_SET=1
        if [[ $_preserve_sudo_policy_mode == "passwordless" ]]; then
          SUDO_POLICY_REQUIRED=0
          SUDO_POLICY_PASSWORDLESS=1
        else
          SUDO_POLICY_REQUIRED=1
          SUDO_POLICY_PASSWORDLESS=0
        fi
        continue
        ;;
      pi5_power_override)
        PI5_POWER_OVERRIDE=1
        [[ -n "$_preserve_psu_max" ]] && PSU_MAX_CURRENT=$_preserve_psu_max
        if [[ $_preserve_usb_max -eq 1 ]]; then
          USB_MAX_CURRENT=1
        fi
        # Default to USB max current override if ticked fresh without a
        # PSU current limit set via Values.
        if [[ -z "${PSU_MAX_CURRENT:-}" && ${USB_MAX_CURRENT:-0} -eq 0 ]]; then
          USB_MAX_CURRENT=1
        fi
        continue
        ;;
      headless_power)
        HEADLESS_POWER_SET=1
        if [[ $_preserve_headless_save -eq 1 ]]; then
          HEADLESS_POWER_SAVE=1
        fi
        if [[ $_preserve_disable_wifi -eq 1 ]]; then
          DISABLE_WIFI=1
        fi
        # Default to headless power-save (never turn on DISABLE_WIFI
        # implicitly when ticked fresh in the Display checklist).
        if [[ ${HEADLESS_POWER_SAVE:-0} -eq 0 && ${DISABLE_WIFI:-0} -eq 0 ]]; then
          HEADLESS_POWER_SAVE=1
        fi
        continue
        ;;
      pcie_compat)
        PCIE_COMPAT=$_preserve_pcie_compat
        continue
        ;;
      wifi_country)
        WIFI_COUNTRY=$_preserve_wifi_country
        continue
        ;;
      nvme_tune)
        NVME_TUNE=1
        if [[ $_preserve_pcie_no_aspm -eq 1 ]]; then
          PCIE_NO_ASPM=1
        fi
        continue
        ;;
      secure_ssh)
        SECURE_SSH=1
        if [[ $_preserve_ssh_key_only -eq 1 ]]; then
          SSH_KEY_ONLY=1
        fi
        continue
        ;;
      tailscale)
        INSTALL_TAILSCALE=1
        if [[ $_preserve_ts_router -eq 1 ]]; then
          TAILSCALE_ROUTER_TUNE=1
        fi
        continue
        ;;
      thermal_thresholds)
        TEMP_LIMIT=$_preserve_temp_limit
        TEMP_SOFT_LIMIT=$_preserve_temp_soft
        INITIAL_TURBO=$_preserve_initial_turbo
        if [[ -n "$TEMP_LIMIT" || -n "$TEMP_SOFT_LIMIT" || -n "$INITIAL_TURBO" ]]; then
          # shellcheck disable=SC2034  # consumed by run_thermal_thresholds after TUI apply
          THERMAL_THRESHOLDS_SET=1
        fi
        continue
        ;;
      usb_uas_quirks)
        # shellcheck disable=SC2034  # consumed by run_usb_uas_quirks after TUI apply
        USB_UAS_QUIRKS=1
        USB_UAS_EXTRA=$_preserve_uas_extra
        continue
        ;;
    esac
    gate=${PI_TASK_GATE_VAR[$tid]:-}
    case $gate in
      ""|REQUESTED_HOSTNAME|REQUESTED_TIMEZONE|REQUESTED_LOCALE|PROXY_BACKEND|SSH_IMPORT_GITHUB|SSH_IMPORT_URL|PCIE_COMPAT|WIFI_COUNTRY)
        : # No gate_var, or a string-valued gate set via the forms menu.
        ;;
      *)
        printf -v "$gate" '%s' 1
        ;;
    esac
  done
  # Second pass: tasks in categories the operator never opened keep their
  # default behaviour, so the TUI's applied set matches what the SAME
  # config would do from the CLI. Without this:
  #   - a value-typed task whose value was set only via the Values menu
  #     (proxy backend, SSH import, hostname/timezone/locale) would be
  #     saved to config.yaml but never actually run on this Apply; and
  #   - every default-enabled foundational task (full_upgrade, sysctl,
  #     fstab, ...) in an unvisited category would be silently dropped.
  # Visited categories are skipped here because there the checklist ticks
  # are authoritative (un-ticking must be able to remove a task).
  local _seen
  for tid in "${PI_TASK_ORDER[@]}"; do
    [[ -n "${PI_TUI_SELECTED[$tid]:-}" ]] && continue
    [[ -n "${PI_TUI_VISITED_CATEGORIES[${PI_TASK_CATEGORY[$tid]}]:-}" ]] && continue
    if [[ ${PI_TASK_DEFAULT[$tid]:-1} == "1" ]] || _pi_tui_gate_active "$tid"; then
      # Guard against double-adding (a task is only reached once per loop,
      # but keep ONLY_TASKS free of duplicates for clean --only semantics).
      _seen=0
      local _ot
      for _ot in "${ONLY_TASKS[@]}"; do [[ "$_ot" == "$tid" ]] && { _seen=1; break; }; done
      [[ $_seen -eq 0 ]] && ONLY_TASKS+=("$tid")
    fi
  done
  if (( ${#ONLY_TASKS[@]} == 0 )); then
    _whiptail --msgbox "No tasks selected; nothing to apply." 8 50
    return 0
  fi
  # Mutex check — same rules as the CLI path (pi_validate_mutex). On
  # conflict, show the error text and return to the main menu so the
  # operator can fix the selection instead of losing progress.
  local mutex_msg
  if mutex_msg=$(pi_validate_mutex 2>&1); then
    :
  else
    _whiptail --title "Conflicting selections" --msgbox \
      "The selected tasks conflict.\n\n${mutex_msg}\n\nUncheck one side and try again." 16 72
    return 0
  fi
  _whiptail --yesno "Apply ${#ONLY_TASKS[@]} selected task(s) now?\n\nConfirming saves config to ${PI_CONFIG_DEFAULT:-/etc/pi-optimiser/config.yaml}." 10 64 || return 0
  pi_config_save
  # Signal main() to fall through and run the loop.
  PI_TUI_READY_TO_RUN=1
  return 0
}

# Render `print_status` output into a scrollable textbox. Wrapped in its
# own function so the RETURN trap fires when this function returns (not
# only when pi_tui_main returns), guaranteeing the tempfile is cleaned
# even on whiptail error. The INT trap cleans up without clearing main()'s
# EXIT cleanup handler.
_pi_tui_show_status() {
  local tmp _rm_cmd _int_cmd
  tmp=$(mktemp -t pi-optimiser-tui.XXXXXX) || return 0
  printf -v _rm_cmd 'rm -f -- %q' "$tmp"
  printf -v _int_cmd 'rm -f -- %q; exit 130' "$tmp"
  # shellcheck disable=SC2064
  trap "$_rm_cmd" RETURN
  # shellcheck disable=SC2064
  trap "$_int_cmd" INT
  print_status > "$tmp" 2>&1
  _whiptail --title "Status" --textbox "$tmp" $PI_WHIP_HEIGHT $PI_WHIP_WIDTH || true
  trap - INT
}

# Render `pi_check_update` into a textbox and, on confirm, run
# `pi_self_update` into a temp log and display the result via --textbox
# (whiptail does not support dialog's --programbox).
_pi_tui_show_update() {
  local tmp out _rm_cmd _int_cmd
  tmp=$(mktemp -t pi-optimiser-tui.XXXXXX) || return 0
  out=$(mktemp -t pi-optimiser-tui-update.XXXXXX) || { rm -f -- "$tmp"; return 0; }
  printf -v _rm_cmd 'rm -f -- %q %q' "$tmp" "$out"
  printf -v _int_cmd 'rm -f -- %q %q; exit 130' "$tmp" "$out"
  # shellcheck disable=SC2064
  trap "$_rm_cmd" RETURN
  # shellcheck disable=SC2064
  trap "$_int_cmd" INT
  pi_check_update > "$tmp" 2>&1 || true
  _whiptail --title "Check for updates" --textbox "$tmp" 18 78 || true
  if _whiptail --yesno "Run --update now?" 8 40; then
    local update_rc=0
    pi_self_update > "$out" 2>&1 || update_rc=$?
    if [[ $update_rc -eq 0 ]]; then
      printf '\n[Update completed successfully]\n' >> "$out"
    else
      printf '\n[Update exited with status %d]\n' "$update_rc" >> "$out"
    fi
    _whiptail --title "Update result" --textbox "$out" $PI_WHIP_HEIGHT $PI_WHIP_WIDTH || true
  fi
  trap - INT
}

pi_tui_main() {
  # Sanity-check environment up front.
  if ! pi_tui_available; then
    echo "pi-optimiser: whiptail unavailable or terminal unsupported; cannot launch TUI." >&2
    return 1
  fi
  pi_tui_resize
  declare -gA PI_TUI_SELECTED=()
  declare -gA PI_TUI_VISITED_CATEGORIES=()
  PI_TUI_READY_TO_RUN=0

  _pi_tui_welcome

  local choice
  while true; do
    choice=$(_whiptail --title "pi-optimiser — Main Menu" \
      --menu "SPACE scrolls, ENTER selects" \
        $PI_WHIP_HEIGHT $PI_WHIP_WIDTH $PI_WHIP_MENU_ROWS \
        storage    "Storage & filesystem tuning" \
        system     "System identity, limits, background services" \
        network    "Network stack, proxy, VPNs, DNS cache" \
        hardware   "Clocks, fan, watchdog, PCIe, EEPROM" \
        display    "Boot config, screen blanking, quiet boot, LEDs" \
        security   "SSH hardening, key import, firewall" \
        packages   "CLI, diagnostic, and monitoring bundles" \
        services   "Extra services (Docker, Raspberry Pi Connect)" \
        firmware   "Firmware + EEPROM refresh" \
        values     "Set values for opt-in tasks (hostname, TZ, …)" \
        refresh    "Set refresh intervals for completed maintenance tasks" \
        status     "View current state + task history" \
        apply      "Apply selected tasks" \
        update     "Self-update from GitHub" \
        exit       "Quit without applying" \
      3>&1 1>&2 2>&3) || break
    case $choice in
      storage)   _pi_tui_category storage          "Storage & filesystems" ;;
      system)    _pi_tui_category system           "System" ;;
      network)
        _pi_tui_category network          "Networking"
        if [[ -n "${PI_TUI_SELECTED[wifi_country]:-}" && -z "${WIFI_COUNTRY:-}" ]]; then
          _pi_tui_form_wifi_country
        fi
        ;;
      hardware)
        _pi_tui_category hardware-clocks "Hardware & clocks"
        if [[ -n "${PI_TUI_SELECTED[pcie_compat]:-}" && -z "${PCIE_COMPAT:-}" ]]; then
          _pi_tui_form_pcie_compat
        fi
        if [[ -n "${PI_TUI_SELECTED[oc_conservative]:-}" && -n "${PI_TUI_SELECTED[underclock]:-}" ]]; then
          local _clk
          _clk=$(_whiptail --title "Clock conflict" \
            --radiolist "Overclock and underclock both selected — pick one:" \
            12 64 2 \
            oc_conservative "Conservative overclock (faster)"  ON \
            underclock      "Low-power underclock (cooler/slower)" OFF \
            3>&1 1>&2 2>&3) || true
          case ${_clk//\"/} in
            oc_conservative) unset 'PI_TUI_SELECTED[underclock]' ;;
            underclock)      unset 'PI_TUI_SELECTED[oc_conservative]' ;;
          esac
        fi
        ;;
      display)   _pi_tui_category display          "Display" ;;
      security)  _pi_tui_category security         "Security" ;;
      packages)  _pi_tui_category packages         "Packages" ;;
      services)  _pi_tui_category integrations     "Extra services" ;;
      firmware)  _pi_tui_category firmware-eeprom  "Firmware & EEPROM" ;;
      values)    _pi_tui_forms_menu ;;
      refresh)   _pi_tui_refresh_menu ;;
      status)   _pi_tui_show_status ;;
      apply)
        if _pi_tui_apply && [[ ${PI_TUI_READY_TO_RUN:-0} -eq 1 ]]; then
          return 0
        fi
        ;;
      update)   _pi_tui_show_update ;;
      exit|"") return 1 ;;
    esac
  done
  return 1
}
