# >>> pi-task
# id: sysctl
# version: 1.4.0
# description: Tune kernel memory and network settings for server/desktop use
# category: system
# default_enabled: 1
# power_sensitive: 0
# <<< pi-task

pi_task_register sysctl \
  description="Tune kernel memory and network settings for server/desktop use" \
  category=system \
  version=1.4.0 \
  default_enabled=1

_sysctl_zram_active() {
  if [[ "${ZRAM_ALGO_OVERRIDE:-}" == "disabled" ]]; then
    return 1
  fi
  if [[ ${INSTALL_ZRAM:-0} -eq 1 || -b /dev/zram0 ]]; then
    return 0
  fi
  if [[ -f /etc/rpi/swap.conf ]]; then
    local mech="" file line val
    local -a swap_files=(/etc/rpi/swap.conf)
    if [[ -d /etc/rpi/swap.conf.d ]]; then
      shopt -s nullglob
      swap_files+=(/etc/rpi/swap.conf.d/*.conf)
      shopt -u nullglob
    fi
    for file in "${swap_files[@]}"; do
      [[ -r "$file" ]] || continue
      while IFS= read -r line; do
        if [[ $line =~ ^[[:space:]]*Mechanism[[:space:]]*=[[:space:]]*([A-Za-z0-9+_-]+) ]]; then
          val=${BASH_REMATCH[1],,}
          mech=$val
        fi
      done < "$file"
    done
    case "${mech:-zram}" in
      zram|zram+file|auto) return 0 ;;
      *) return 1 ;;
    esac
  fi
  return 1
}

run_sysctl() {
  local swappiness=10
  local page_cluster_line=""
  if _sysctl_zram_active; then
    swappiness=60
    page_cluster_line=$'\n'"vm.page-cluster = 0"
    log_info "ZRAM active or requested; tuning vm.swappiness=60 and vm.page-cluster=0"
  fi

  record_created "$SYSCTL_CONF_FILE"
  # Atomic write — a truncated sysctl fragment is rejected by sysctl(8)
  # on the next boot and its values never apply.
  _pi_atomic_write "$SYSCTL_CONF_FILE" <<CFG
vm.swappiness = ${swappiness}${page_cluster_line}
vm.vfs_cache_pressure = 50
vm.dirty_writeback_centisecs = 6000
vm.dirty_expire_centisecs = 12000
fs.inotify.max_user_watches = 524288
fs.file-max = 2097152
net.core.rmem_max = 33554432
net.core.wmem_max = 33554432
net.core.netdev_max_backlog = 4096
# NOTE: IP forwarding is intentionally NOT enabled here. A default
# pi-optimiser run targets ordinary single-homed hosts; turning every
# Pi into a router (net.ipv4.ip_forward=1) widens the network surface
# and is wrong for the overwhelming majority. Hosts that genuinely route
# (VPN gateway, NAT box) should set it deliberately. send_redirects=0 is
# kept as harmless hardening — a non-router has no business emitting
# ICMP redirects.
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
# TCP BBR + fq qdisc — Google's production default since ~2017. Better
# throughput and lower latency on lossy / high-RTT links than the
# kernel's CUBIC default. bbr requires fq (or fq_codel, but fq is the
# upstream recommendation) as the queueing discipline. No-op on older
# kernels that lack BBR; the task logs a warning in that case.
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
CFG
  # Capture stderr from sysctl -p so rejected keys are surfaced per line
  # instead of being swallowed with a vague "encountered an issue".
  local sysctl_err
  sysctl_err=$(sysctl -p "$SYSCTL_CONF_FILE" 2>&1 >/dev/null) || true
  if [[ -n "$sysctl_err" ]]; then
    while IFS= read -r _sysctl_line; do
      [[ -n "$_sysctl_line" ]] && log_warn "sysctl: $_sysctl_line"
    done <<<"$sysctl_err"
  fi
  # Verify BBR actually loaded — if the kernel lacks tcp_bbr, the
  # control value falls back to whatever was set before. Surface that
  # so operators on very old kernels know their BBR line is decorative.
  local active_cc
  active_cc=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo "")
  if [[ "$active_cc" != "bbr" ]]; then
    log_warn "TCP BBR not active (kernel reports congestion_control=$active_cc); upgrade the kernel to enable"
  fi
}
