# ======================================================================
# lib/util/model.sh — Pi model helpers
#
# Consolidates the scattered `*raspberry pi 500*` / `*raspberry pi 400*`
# string checks so tasks ask a single question.
#
# Functions: pi_is_generation, is_pi5, is_cm5, is_pi500, is_pi500_plus,
#            is_pi4, is_cm4, is_pi400, is_pi3, is_pizero2,
#            pi_supports_kms_overlays, pi_supports_eeprom
# Globals (read): SYSTEM_PI_GEN, SYSTEM_MODEL
# ======================================================================

# Convenience helper to compare detected Pi generation.
pi_is_generation() {
  local target=$1
  [[ ${SYSTEM_PI_GEN:-unknown} == "$target" ]]
}

# Pi 5 / Pi 500 / Pi 500+ / CM5 (generation 5 covers all BCM2712 boards).
is_pi5() {
  pi_is_generation 5
}

# Compute Module 5 specifically (BCM2712).
is_cm5() {
  local lower=${SYSTEM_MODEL:-}
  lower=${lower,,}
  [[ $lower == *"compute module 5"* ]]
}

# Pi 500+ specifically (keyboard-form-factor Pi 5 with M.2 NVMe slot).
is_pi500_plus() {
  local lower=${SYSTEM_MODEL:-}
  lower=${lower,,}
  [[ $lower == *"raspberry pi 500+"* ]]
}

# Pi 500 or Pi 500+ (check is_pi500_plus when distinguishing M.2 support).
is_pi500() {
  local lower=${SYSTEM_MODEL:-}
  lower=${lower,,}
  [[ $lower == *"raspberry pi 500"* ]]
}

# Pi 4 / Pi 400 / CM4 (generation 4 covers all BCM2711 boards).
is_pi4() {
  pi_is_generation 4
}

# Compute Module 4 / CM4S specifically (BCM2711).
is_cm4() {
  local lower=${SYSTEM_MODEL:-}
  lower=${lower,,}
  [[ $lower == *"compute module 4"* ]]
}

# Pi 400 specifically (the keyboard-form-factor Pi 4).
is_pi400() {
  local lower=${SYSTEM_MODEL:-}
  lower=${lower,,}
  [[ $lower == *"raspberry pi 400"* ]]
}

is_pi3() {
  pi_is_generation 3
}

is_pizero2() {
  pi_is_generation zero2
}

# Determine if display KMS tweaks are applicable (Pi 4/5).
pi_supports_kms_overlays() {
  case ${SYSTEM_PI_GEN:-unknown} in
    4|5) return 0 ;;
    *)   return 1 ;;
  esac
}

# Bootloader EEPROM is present on Pi 4/5-class hardware (and their Compute
# Modules); Pi 3 / Zero 2 boot straight from the SD card with no EEPROM.
# Used by --self-test so it can report EEPROM support accurately instead
# of using the KMS-overlay check as a misleading proxy.
pi_supports_eeprom() {
  case ${SYSTEM_PI_GEN:-unknown} in
    4|5) return 0 ;;
    *)   return 1 ;;
  esac
}

