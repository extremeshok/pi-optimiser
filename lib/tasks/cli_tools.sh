# >>> pi-task
# id: cli_tools
# version: 1.2.0
# description: Install common command-line tools (htop, iftop, iotop, pigz, screen, tmux)
# category: packages
# default_enabled: 1
# power_sensitive: 0
# <<< pi-task

pi_task_register cli_tools \
  description="Install common command-line tools (htop, iftop, iotop, pigz, screen, tmux)" \
  category=packages \
  version=1.2.0 \
  default_enabled=1

run_cli_tools() {
  local -a packages=(
    htop
    iftop
    iotop
    locales-all
    pigz
    screen
    tmux
  )
  local -a missing=()
  local pkg
  for pkg in "${packages[@]}"; do
    if ! is_package_installed "$pkg"; then
      missing+=("$pkg")
    fi
  done
  if ((${#missing[@]} == 0)); then
    log_info "Essential CLI tools already installed"
    return 0
  fi
  ensure_packages "${missing[@]}"
}
