---
title: PI-OPTIMISER
section: 8
header: System Manager's Manual
footer: pi-optimiser 9.8.0
date: 2026-12
---

# NAME

pi-optimiser — Raspberry Pi OS hardening and tuning framework

# SYNOPSIS

**pi-optimiser**

**pi-optimiser** \[*flags*\]

**pi-optimiser --only** *task* \[**--only** *task* ...\] \[**--yes**\]

**pi-optimiser --profile** {kiosk|server|desktop|headless-iot} \[**--yes**\]

**pi-optimiser --report** \[**--output** *fmt*\]

**pi-optimiser --update** \[**--require-signature**\] \[**--yes**\]

# DESCRIPTION

pi-optimiser is a modular hardening and tuning framework for
Raspberry Pi OS (Bookworm and Trixie+, 64-bit), targeting Pi 5,
Compute Module 5 (CM5), Pi 500, Pi 500+, Pi 4, CM4, Pi 400, Pi 3,
and Pi Zero 2. It ships 68 tasks across storage, networking,
security, packages, display, integrations, firmware, and hardware
tuning. Every task records completion state under
`/etc/pi-optimiser/state.json`.

The framework supports Raspberry Pi OS Trixie's `rpi-swap`, `labwc`
Wayland compositor, and RAM-scaled `tmp.mount`, alongside Bookworm's
`dphys-swapfile` and X11 LightDM. It includes a whiptail TUI
(launched on an interactive TTY with no action flags), opt-in
self-update from GitHub, configuration via
`/etc/pi-optimiser/config.yaml`, pre-change snapshots, per-task undo
via backup journals, Pi 5 PMIC power telemetry, and JSON output for
scripting.

For most operators the intended entry point is simply:

```text
sudo pi-optimiser
```

That opens the guided menu, suggests a starting profile, lets the
operator toggle task categories, fill in values such as hostname or
timezone, and then apply the selected changes. CLI flags remain the
advanced path for automation, remote rollouts, and repeatable batch
runs.

# INTERACTIVE MODE

When pi-optimiser is launched on an interactive TTY with no action
flags, it opens the whiptail interface by default.

The TUI flow is:

1. Welcome screen with a suggested profile.
2. Main menu with category-driven task selection.
3. Value forms for hostname, timezone, locale, proxy, SSH keys,
   Wi-Fi country, fan mode, PCIe/PSU overrides, and thermal limits.
4. Apply step that saves `/etc/pi-optimiser/config.yaml` (after
   confirmation) and runs the chosen tasks.

Use **--tui** to force the menu and **--no-tui** to suppress it.

# COMMON FLAGS

**--only** *task*
: Run only the named task. Repeatable.

**--skip** *task*
: Skip the named task. Repeatable.

**--dry-run**
: Print what would happen, no side effects. Classifies each task
as `(dry-run)` / `(not requested)` / `(suppressed by VAR)`.

**--force**
: Re-run tasks marked completed. Read-only under `--dry-run`.

**--yes**, **-y**, **--non-interactive**
: Skip confirmation prompts.

**--profile** *name*
: Apply the named flag bundle: *kiosk*, *server*, *desktop*,
*headless-iot*.

**--config** *path*
: Load a YAML config. CLI flags still override individual keys.
Fails non-zero if the explicitly specified file is missing or invalid.

**--no-config**
: Ignore `/etc/pi-optimiser/config.yaml` even if present.

**--tui**, **--no-tui**
: Force or suppress the interactive whiptail menu.

**--output** *fmt*
: Emit machine-readable output: *text* (default) or *json*.
Applies to **--status**, **--report**, **--check-update**,
**--list-profiles**, and **--show-config**.

# INFO COMMANDS

**--version**, **--help**
: Self-explanatory.

**--list-tasks**
: Show every registered task with version and category.

**--list-profiles**
: Show every profile and what it enables (text + JSON).

**--status**
: Task-by-task completion table with version drift (text + JSON).

**--report**
: Full system state overview — model, kernel, page size, NUMA node
count, throttle state, temperatures, Pi 5 PMIC power telemetry
(total rail watts, `EXT5V`, `BATT`), swap/ZRAM, disk, task summary,
and reboot-required flag (text + JSON).

**--show-config**
: Dump the effective config after CLI + YAML + defaults merge
(text + JSON).

**--validate-config** *path*
: Parse-check a YAML config without side effects.

**--completion** *shell*
: Emit a completion script for *bash* or *zsh* on stdout.

**--self-test**
: Run every task's hardware, OS, and binary-availability precondition
read-only; report pass/skip per task.

# MAINTENANCE & ROLLBACK

**--snapshot**
: Tar `/etc/fstab`, boot config, sysctl, limits, sshd, apt,
`/etc/rpi/swap.conf*`, `/etc/xdg/labwc`, `/etc/NetworkManager/conf.d`,
and `/etc/pi-optimiser` into `/etc/pi-optimiser/snapshots/<ts>.tgz`.

**--restore** *archive*
: Reverse a snapshot (fail-closed). Refuses archives with absolute
paths, `..` traversal, out-of-scope targets, hardlinks, device or
FIFO nodes, SUID/SGID bits, or escaping symlinks.

**--undo** *task*
: Restore the files *task* last modified from the journal at
`/etc/pi-optimiser/backups/<task>.json`, stop/disable created systemd
units before removing them, and clear the state marker.

**--undo --all**
: Roll back every task with a journal, most recent first.

**--reboot**
: If any reboot-required task succeeds, issue `shutdown -r now`
immediately after the run completes. Safe for remote Pis — always
restarts rather than halts.

**--diff**
: Preview mode. Invokes each config-editing task's preview
callback, diverts `config.txt` and `cmdline.txt` writes to a
scratch buffer, and prints a unified diff of every proposed
change against the current file. No side effects (metrics writes
are also skipped).

**--freeze-task** *id*
: Treat *id* as already-completed even under `--force` or when its
source version bumps. Repeatable. Also settable via
`freeze_tasks: [...]` in `config.yaml`.

**--refresh-default-days** *days|0|manual|always*
: Default stale interval for refreshable completed tasks. Empty config
uses each task's registry default.

**--refresh-task** *task=value*
: Override one refreshable task, for example `eeprom_refresh=30`,
`kiosk_monitor=always`, or `firmware_update=manual`. Repeatable.
`0` is an alias for `always`.

**--watch**
: After the initial run, block on `inotifywait` against
`config.yaml` and re-exec on change. Requires `inotify-tools`;
falls back to a 10-second polling loop when absent. Honours
`--dry-run`. Survives task failures; only SIGINT ends the watcher.

**--no-metrics**, **--metrics-path** *path*
: Skip or relocate the Prometheus textfile-collector output (default
auto-detects `/var/lib/prometheus/node-exporter/pi-optimiser.prom` on
Debian/Pi OS, then
`/var/lib/node_exporter/textfile_collector/pi-optimiser.prom`,
falling back to `/etc/pi-optimiser/metrics/pi-optimiser.prom`). On
Pi 5 family boards, also exports read-only PMIC gauges
(`pi_optimiser_pmic_power_watts`, `pi_optimiser_pmic_ext5v_volts`,
`pi_optimiser_pmic_batt_volts`).

# SYSTEM & IDENTITY FLAGS

**--locale** *locale*
: Configure the default system locale (e.g. `en_GB.UTF-8`) via
`/etc/default/locale`.

**--timezone** *tz*
: Set the system IANA timezone (e.g. `Europe/London`) via
`timedatectl set-timezone`.

**--hostname** *name*
: Set the RFC 1123 system hostname and update `/etc/hosts`.

**--cloud-init-finalize**
: Disable cloud-init after first-boot provisioning by creating
`/etc/cloud/cloud-init.disabled`, so local hostname and sudo policy
changes are not overwritten on later boots.

**--install-chrony**
: Install `chrony` as the active time sync daemon, replacing
`systemd-timesyncd` (which the package masks at install time).
Handles large clock steps and intermittent connectivity better on
mobile or remote IoT Pis.

**--install-earlyoom**
: Install and configure `earlyoom` (`/etc/default/earlyoom`) to
terminate runaway processes cleanly before swap thrashing freezes the
system. Protects `sshd`, `sshd-session`, `systemd`, and `tailscaled`
from OOM termination.

# STORAGE & FILESYSTEM FLAGS

**--install-zram**
: Enable compressed ZRAM swap sized by RAM tier. On Raspberry Pi OS
Trixie (`rpi-swap`), writes `FixedSizeMiB` to
`/etc/rpi/swap.conf.d/90-pi-optimiser-zram.conf` and the compression
algorithm to `/etc/systemd/zram-generator.conf.d/90-pi-optimiser-algo.conf`.
On Bookworm, configures `/etc/systemd/zram-generator.conf`
(`systemd-zram-generator`).

**--zram-algo** *lz4|zstd|disabled*
: Override the ZRAM compression algorithm (`lz4` default, `zstd`), or
pass `disabled` to tear down existing ZRAM configuration.

**--nvme-tune**
: Add `nvme_core.default_ps_max_latency_us=0` to `cmdline.txt` so
NVMe APST is disabled — works around Pi 5 NVMe HAT + SSD
combinations that experience I/O timeouts under APST. Reboot
required.

**--pcie-no-aspm**
: Pi 5 / CM5 / Pi 500+ only. Disable PCIe L0s and ASPM power
management (`dtparam=pciex1_no_l0s=on` under `[pi5]` and
`pcie_aspm=off` in `cmdline.txt`) to mitigate D3hot/D0 dropouts on
multi-NVMe HATs and finicky controllers. Implies `--nvme-tune`.
Reboot required.

**--nvme-boot**
: Pi 5 / CM5 / Pi 500+ only (skipped on base Pi 500). Stages
`BOOT_ORDER=0xf416` (NVMe, SD, USB, retry) and `PCIE_PROBE=1`
(required for third-party non-HAT+ M.2 adapters) in the bootloader
EEPROM via shared staging, and enables `dtparam=pciex1` under `[pi5]`
in `config.txt`. Reboot required.

**--usb-uas-quirks**
: Probe `lsusb` against a built-in list of USB-SATA/NVMe bridges
known to misbehave under UAS (JMS578, JMS567, JMS583, ASM1153E,
VL715, RTL9210) and append `usb-storage.quirks=VID:PID:u,...` to
`cmdline.txt`. Reboot required.

**--usb-uas-extra** *VID:PID[,VID:PID...]*
: Extend the UAS-quirk list with additional pairs discovered via
`dmesg | grep -i uas`. Implies `--usb-uas-quirks`.

# DISPLAY & POWER FLAGS

**--keep-screen-blanking**
: Preserve default console and desktop screen blanking behaviour
(skips the `screen_blanking` task).

**--quiet-boot**
: Hide the rainbow splash (`disable_splash=1`) and silence kernel
log output at boot (`quiet loglevel=3`). Reboot required.

**--disable-leds**
: Turn off the activity, power, and both ethernet LEDs for
headless or rack-mounted installs. Uses Pi 5-specific power LED
polarity (`pwr_led_trigger=default-on`, `pwr_led_activelow=off`)
under `[pi5]`. Reboot required.

**--headless-gpu-mem**
: Pi 4 / CM4 / Pi 400 / Pi 3 / Pi Zero 2 only. Set `gpu_mem=16` to
hand ~50-240 MB back to ARM on headless installs. Pi 5 family boards
skip automatically (unified memory architecture). Applied by `server`
and `headless-iot` profiles. Reboot required.

**--headless-power-save**
: Disable unused headless hardware in `config.txt`
(`camera_auto_detect=0`, `display_auto_detect=0`,
`dtparam=audio=off`). Reboot required.

**--disable-wifi**
: Disable onboard Wi-Fi by adding `dtoverlay=disable-wifi` to
`config.txt`. Refuses to apply if a wireless interface is in use
(active IPv4/IPv6 default route, active `$SSH_CONNECTION` local IP,
or wireless-only uplink with no wired non-link-local NIC up) unless
`--force` is passed. Never bundled into built-in profiles. Reboot
required.

# NETWORKING FLAGS

**--proxy-backend** *url|off|disable|disabled*
: Configure an NGINX reverse proxy on port 80 forwarding to *url*
(supports IPv4, hostnames, and bracketed IPv6 literals such as
`http://[::1]:8080`), or pass `off`/`disable`/`disabled` to remove
the proxy site.

**--enable-dns-cache**
: Enable the `systemd-resolved` local stub DNS cache for faster
lookups.

**--wifi-country** *CC*
: Set the Wi-Fi regulatory domain using a 2-letter ISO 3166-1 alpha-2
country code (e.g. `US`, `GB`, `DE`) via `raspi-config`, persistent
`/etc/modprobe.d/99-pi-optimiser-wifi-country.conf`, `iw reg set`,
and `rfkill unblock wifi`. Unblocks 5GHz channels on headless images.

**--wifi-powersave-off**
: Disable Wi-Fi power management via a NetworkManager drop-in
(`/etc/NetworkManager/conf.d/99-pi-optimiser-wifi-powersave.conf`,
`wifi.powersave = 2`) with an `iw` systemd oneshot fallback on
non-NetworkManager systems.

**--disable-bluetooth**
: Stop, disable, and mask `bluetooth.service` and `hciuart.service`,
and add `dtoverlay=disable-bt` to `config.txt`. Reboot required.

**--enable-usb-gadget**, **--disable-usb-gadget**
: Enable or disable Raspberry Pi OS Trixie (Debian 13+) USB Ethernet
gadget mode via `rpi-usb-gadget`. The enable path checks supported
models and installs the helper package when needed. Reboot required.

**--install-node-exporter**
: Install and enable `prometheus-node-exporter` exposing host metrics
on port 9100.

**--install-tailscale**
: Configure the official Tailscale repository, install `tailscale`,
enable `tailscaled.service`, and enable `--accept-routes=true`.
Mutually exclusive with `--install-wireguard` unless
`--allow-both-vpn` is passed.

**--tailscale-router-tune**
: Tune the host as a Tailscale subnet router or exit node: enables
IPv4 (and IPv6 when not disabled) forwarding via
`/etc/sysctl.d/99-pi-optimiser-tailscale-router.conf`, installs
`ethtool`, and persists `rx-udp-gro-forwarding on rx-gro-list off`
via a NetworkManager dispatcher hook and systemd oneshot unit.
Implies `--install-tailscale`.

**--install-wireguard**
: Install `wireguard-tools` (mutually exclusive with
`--install-tailscale` unless `--allow-both-vpn` is set). Configure
`/etc/wireguard` tunnels manually.

**--allow-both-vpn**
: Allow `--install-tailscale` and `--install-wireguard` to be enabled
in the same configuration.

**--disable-ipv6**
: Disable IPv6 via `/etc/sysctl.d/98-pi-optimiser-ipv6.conf`. The
drop-in is recorded in the backup journal so `--undo ipv6_disable`
restores IPv6 cleanly.

# HARDWARE, CLOCKS & FIRMWARE FLAGS

**--temp-limit** *C*
: Set firmware `temp_limit` in degrees Celsius (`40..85`). Reboot
required.

**--temp-soft-limit** *C*
: Set firmware `temp_soft_limit` in degrees Celsius (`40..85`).
Reboot required.

**--initial-turbo** *sec*
: Set firmware `initial_turbo` boost window in seconds (`0..60`).
Reboot required.

**--overclock-conservative**
: Apply a model-specific overclock profile (Pi 5 / CM5 / Pi 500 /
Pi 500+ to 2.8 GHz with `over_voltage_delta=30000`, Pi 4/CM4 to
1.75 GHz, Pi 400 to 2.0 GHz, Pi 3 to 1.4 GHz, Pi Zero 2 to 1.2 GHz).
Requires healthy power; mutually exclusive with `--underclock`.
Reboot required.

**--underclock**
: Apply a low-power underclock profile and disable the `performance`
CPU governor unit. Mutually exclusive with
`--overclock-conservative`. Reboot required.

**--pi5-fan-profile**
: Pi 5 / CM5 only (skipped on fanless Pi 500 and Pi 500+). Apply a
PWM active cooler fan curve under `[pi5]` via `dtparam=fan_temp*`
using the selected mode (`balanced` default: 50/60/67/75 C). Reboot
required.

**--pi5-fan-mode** *quiet|balanced|aggressive*
: Select the Pi 5 / CM5 PWM fan curve preset (`quiet`: 55/65/72/78 C;
`balanced`: 50/60/67/75 C; `aggressive`: 45/55/62/70 C). Implies
`--pi5-fan-profile`. Reboot required.

**--pcie-gen3**
: Pi 5 / CM5 / Pi 500+ only (skipped on base Pi 500). Enable PCIe
Gen 3 (`dtparam=pciex1` and `dtparam=pciex1_gen=3` under `[pi5]`)
for higher NVMe HAT throughput (unofficial). Reboot required.

**--pcie-compat** *modes*
: Pi 5 / CM5 / Pi 500+ only (skipped on base Pi 500). Apply
comma-separated PCIe device compatibility overlays under `[pi5]`:
`no-mip` (`dtoverlay=pciex1-compat-pi5,no-mip` for ASM1166 SATA
controllers and PCIe switches) and/or `32bit-dma`
(`dtoverlay=pcie-32bit-dma-pi5` for 32-bit DMA cards). Reboot
required.

**--pi5-4k-pages**
: Pi 5 family only. Switch from the default 16KB-page kernel
(`kernel_2712.img`) to the 4KB-page kernel (`kernel=kernel8.img`
under `[pi5]`) for jemalloc workloads (Redis, Valkey, MongoDB,
ClickHouse), select container images, and 4KB-only PCIe drivers.
Verifies `kernel8.img` exists before editing `config.txt`. Reboot
required.

**--pi5-rtc-charge**
: Pi 5 family only. Enable 3.0V trickle charging
(`dtparam=rtc_bbat_vchg=3000000` under `[pi5]`) for the official
rechargeable ML2020 RTC coin cell. NEVER enable with a
non-rechargeable primary lithium cell (such as CR2032). Reboot
required.

**--psu-max-current** *3000..5000*
: Pi 5 family only (power-sensitive). Stage
`PSU_MAX_CURRENT=<mA>` in the bootloader EEPROM via shared staging so
non-PD 5V/5A supplies and PoE+ HATs lift the 600 mA USB-A cap to
1.6 A and suppress the non-PD 5A boot warning. Software trust
override: verify PSU capacity first. Reboot required.

**--usb-max-current**
: Pi 5 family only (power-sensitive). Set `usb_max_current_enable=1`
under `[pi5]` in `config.txt` to lift the USB-A current cap. Reboot
required.

**--enable-watchdog**
: Enable the hardware watchdog (`dtparam=watchdog=on` in
`config.txt`) and configure systemd `RuntimeWatchdogSec=15`. Reboot
required.

**--eeprom-update**
: Refresh the Pi 4 / Pi 5 bootloader EEPROM via
`rpi-eeprom-update -a`. Works offline when local `pieeprom-*.bin`
images are present. Defaults to a 30-day refresh policy. Reboot
required when an update is staged.

**--firmware-update**
: Run `SKIP_WARNING=1 yes y | rpi-update` non-interactively to pull
the latest cutting-edge Raspberry Pi firmware. Defaults to `manual`
refresh policy. Skipped when preflight flags power/thermal blockers
or network is unavailable. Reboot required.

**--power-off-halt**
: Pi 5 / Pi 500 / Pi 500+ only (power-sensitive; skipped on CM5 so
the CM5 IO Board PWM fan does not float at 100% while powered off).
Stages `POWER_OFF_ON_HALT=1` and `WAKE_ON_GPIO=0` in the bootloader
EEPROM so the 3V3 rail cuts on shutdown (~0.01 W idle vs ~1.2 W).
Incompatible with HATs that require 3V3 while powered off. Reboot
required.

# SECURITY FLAGS

**--ssh-import-github** *user*
: Fetch `https://github.com/<user>.keys` over TLS and append
deduplicated keys to the login user's `~/.ssh/authorized_keys`.

**--ssh-import-url** *url*
: Fetch an `https://...` public-key list and append deduplicated keys
to the login user's `~/.ssh/authorized_keys`.

**--secure-ssh**
: Install `/etc/ssh/sshd_config.d/01-pi-optimiser-hardening.conf`
(first-match-wins over `50-cloud-init.conf`) setting
`PermitRootLogin no`, `PermitEmptyPasswords no`,
`KbdInteractiveAuthentication no`, and `UsePAM yes` (omitting
`PasswordAuthentication yes` so existing key-only SSH policies are
preserved), install `fail2ban` + `python3-systemd` with a
systemd-backed `sshd` jail on the effective SSH port, validate with
`sshd -t`, and reload `ssh`.

**--ssh-key-only**
: Lockout-safe key-only SSH hardening. Verifies at least one valid
SSH2 public key exists in the target operator's
`~/.ssh/authorized_keys` (enforcing OpenSSH `StrictModes` ownership,
non-group/world-writable permissions, and symlink refusal; refusing
to proceed if none is found), then sets `PasswordAuthentication no`,
`PubkeyAuthentication yes`, `MaxAuthTries 3`, and
`X11Forwarding no`. Implies `--secure-ssh`.

**--sudo-password-required**, **--sudo-passwordless**
: Remove Raspberry Pi passwordless sudo drop-ins and strip `NOPASSWD`
from cloud-init sudoers (pre-validated with `visudo -cf`), or restore
passwordless sudo for members of the `sudo` group.

**--install-firewall**
: Install UFW, set deny-in / allow-out, and open the detected
effective SSH port, ICMP, active proxy port, and any active
`tailscale0` or `wg*` interface.

**--hardened-sysctl**
: Install `/etc/sysctl.d/99-pi-optimiser-hardening.conf` with 23
kernel memory, filesystem, and network hardening keys
(`kptr_restrict=2`, `dmesg_restrict=1`, `unprivileged_bpf_disabled=1`,
`yama.ptrace_scope=1`, `fs.protected_{symlinks,hardlinks,regular,fifos}=1`,
`tcp_syncookies=1`, `all`/`default` redirect, `secure_redirects`,
and source-route disables, plus loose `rp_filter=2` so Tailscale
and WireGuard asymmetric routing keep working).

**--install-omniban**
: Install omniban, a single static binary (`arm64`/`amd64`; 32-bit
hosts skip cleanly) that centralises IP-ban management across 19
backends including fail2ban, CrowdSec, sshguard, UFW, firewalld,
Shorewall, nftables, iptables, and ipset. Downloads SHA-256-verified
GitHub Release tarballs (`checksums.txt`, optional `OMNIBAN_VERSION`
pin) instead of unverified remote scripts. Auto-detects whichever
security tools are installed. Runs after `secure_ssh` and
`ufw_firewall`. Enabled by the `server` profile. On later selected
applies it verifies root ownership before running
`/usr/local/bin/omniban update --check` and `update`.

# PACKAGES & INTEGRATIONS FLAGS

**--remove-cups**
: Force-purge CUPS + printer-driver packages (including Debian 13
`libcups2t64` / `libcupsimage2t64`). Done automatically for `kiosk`,
`server`, and `headless-iot` profiles and when `--headless-gpu-mem`
or `--headless-power-save` is set; use this flag to force the purge
on a plain-desktop install that does not need printing.

**--install-cli-modern**
: Install a modern CLI bundle (`ncdu`, `ripgrep`, `fd-find`, `bat`,
`neovim`).

**--install-net-diag**
: Install network diagnostic tools (`nmap`, `iperf3`, `tcpdump`).

**--install-smartmontools**
: Install `smartmontools` and enable `smartd` for NVMe/SSD health
monitoring.

**--install-docker**
: Configure the official Docker repository (with Debian `docker.io`
fallback), install Docker Engine, enable `docker.service`, add the
login user to the `docker` group, and configure non-destructive
`json-file` log rotation (`max-size: 10m`, `max-file: 3`) in
`/etc/docker/daemon.json`.

**--docker-buildx-multiarch**
: Install Debian-signed `qemu-user` + `qemu-user-binfmt` on Debian
13+ Trixie (or `qemu-user-static` + `binfmt-support` on Bookworm)
and activate binfmt handlers via `systemd-binfmt.service` /
`update-binfmts` for multi-arch buildx.

**--docker-cgroupv2**
: Enable memory cgroups (`cgroup_enable=memory cgroup_memory=1`, plus
`systemd.unified_cgroup_hierarchy=1` only when not already unified)
in `cmdline.txt` so `docker stats` and container memory limits work
on Raspberry Pi OS. Reboot required.

**--install-pi-connect**
: Install the official Raspberry Pi Connect package (`rpi-connect`,
or `rpi-connect-lite` when no desktop environment is detected). Run
`rpi-connect on` and `rpi-connect signin` afterwards to pair the
device.

**--install-hailo**
: Pi 5 / CM5 / Pi 500+ only. Install the Hailo NPU driver stack for
Raspberry Pi Hailo hardware. Defaults to automatic hardware selection
using PCIe device IDs (`1e60:45c4`, `1e60:2864`) and package state.
Reboot required.

**--hailo-hardware** *auto|hat|hat2*
: Select the Hailo package family. `auto` detects PCIe IDs and
installed packages; `hat` installs `hailo-all`; `hat2` installs
`hailo-h10-all`. Implies `--install-hailo`. Pair with `--pcie-gen3`
for full Hailo HAT throughput.

**--install-kiosk-monitor**
: Install kiosk-monitor, a self-healing watchdog that launches
fullscreen Chromium or VLC on one or two HDMI displays and restarts
a frozen instance automatically. Targets Raspberry Pi OS Trixie
Desktop or newer (`labwc` Wayland, with X11 fallback). Installs the
binary plus `kiosk-monitor.service`; configure via
`sudo kiosk-monitor --reconfig`. Enabled by the `kiosk` profile. On
later selected applies it compares local and upstream versions before
running `kiosk-monitor --update`.

# SELF-UPDATE (opt-in)

**--check-update**
: Exit 10 if a newer commit exists on the configured ref, 0 if
synced, non-zero on other errors (in both text and `--output json`
modes).

**--update**
: Pull the configured ref from GitHub
(env: `PI_OPTIMISER_REF`, default *master*), verify with
`bash -n` on the staged tree, atomic-swap
`/opt/pi-optimiser/current`, record commit SHA in state.

**--require-signature**
: Refuse `--update` unless a minisign signature is present
alongside the tarball. Verifier ships; the operator supplies
their own public key (no official signing pipeline — see the
README Security section for the rationale).

**--enable-update-timer**, **--disable-update-timer**
: Install/remove a daily systemd timer running `--update --yes`
with a 6h `RandomizedDelaySec`. The unit uses `ProtectSystem=strict`,
`RuntimeDirectory=pi-optimiser`, and explicit `ReadWritePaths`
covering the install tree, launcher, state, logrotate, completion,
man page, runtime lock, and log directories.

# INSTALL LAYOUT

**--migrate**
: Promote the calling checkout into `/opt/pi-optimiser/releases/`
and symlink `/usr/local/sbin/pi-optimiser`.

**--uninstall**
: Remove `/opt/pi-optimiser/` and the launcher symlink. State
at `/etc/pi-optimiser/` is preserved.

**--rollback**
: Flip `/opt/pi-optimiser/current` to the previous release.

# TASKS

Tasks execute in manifest order (`lib/MANIFEST`). Tasks marked
*(opt-in)* run only when their associated flag, profile, or config
key is enabled; unmarked tasks run by default.

1. **full_upgrade** (packages) — Full system upgrade (`apt-get update`, `full-upgrade`, `autoremove`, `autoclean`); always runs first.
2. **remove_bloat** (packages) — Purge preinstalled demo/educational packages (and CUPS on non-desktop profiles or `--remove-cups`).
3. **sysctl** (system) — Kernel writeback, ZRAM-aware swappiness (`60` + `page-cluster=0` with ZRAM, `10` otherwise), inotify, and net backlog tuning.
4. **cpu_governor** (hardware-clocks) — Pin CPU scaling governor to `performance` via systemd unit.
5. **apt_conf** (system) — Trim apt cache growth and quiet background apt timers.
6. **unattended** (system) — Security-only unattended upgrades on a 6-hour timer with pre-run `apt-get update`.
7. **cli_tools** (packages) — Install common CLI utilities (`htop`, `iftop`, `iotop`, `locales-all`, `pigz`, `screen`, `tmux`).
8. **chrony** *(opt-in, system)* — Replace `systemd-timesyncd` with `chrony` (`--install-chrony`).
9. **earlyoom** *(opt-in, system)* — Install and configure `earlyoom` to prevent OOM freezes (`--install-earlyoom`).
10. **fstab** (storage) — Add `noatime` and `commit=60` (ext3/ext4) to `/`.
11. **tmpfs_tmp** (storage) — Mount `/tmp` in RAM (200 MB fstab entry on Bookworm; preserves Trixie's RAM-scaled `tmp.mount`).
12. **journald** (storage) — Keep systemd journal volatile in RAM (50 MB cap).
13. **var_log_tmpfs** (storage) — Move `/var/log` to tmpfs (50 MB), capture subdir ownership/modes, and recreate via tmpfiles after mounting.
14. **disable_swap** (storage, reboot) — Disable swap via `rpi-swap` (`Mechanism=none`, Trixie) and `dphys-swapfile` (Bookworm).
15. **zram** *(opt-in, storage)* — Configure compressed ZRAM swap via `/etc/rpi/swap.conf.d/` (size) + `/etc/systemd/zram-generator.conf.d/` (algorithm) on Trixie, or `systemd-zram-generator` on Bookworm (`--install-zram`, `--zram-algo`).
16. **fstrim** (storage) — Enable weekly `fstrim.timer` for SSD/NVMe TRIM.
17. **nvme_tune** *(opt-in, storage, reboot)* — Disable NVMe APST and optional PCIe L0s/ASPM (`--nvme-tune`, `--pcie-no-aspm`).
18. **nvme_boot** *(opt-in, storage, reboot)* — Configure Pi 5/CM5/Pi 500+ EEPROM NVMe boot order (`0xf416`, `PCIE_PROBE=1`) and `dtparam=pciex1` (`--nvme-boot`).
19. **usb_uas_quirks** *(opt-in, storage, reboot)* — Disable UAS on known-broken USB-SATA/NVMe bridges (`--usb-uas-quirks`, `--usb-uas-extra`).
20. **locale** *(opt-in, system)* — Set default system locale (`--locale`).
21. **timezone** *(opt-in, system)* — Set system timezone (`--timezone`).
22. **hostname** *(opt-in, system)* — Set system hostname and `/etc/hosts` (`--hostname`).
23. **cloud_init_finalize** *(opt-in, system)* — Disable cloud-init after first-boot provisioning (`--cloud-init-finalize`).
24. **limits** (system) — Raise user and systemd file-descriptor and process limits.
25. **screen_blanking** (display, reboot) — Disable console, Wayland `labwc` (`swayidle`), and X11 LightDM screen blanking (skip with `--keep-screen-blanking`).
26. **disable_services** (system) — Disable `triggerhappy`, `bluetooth`, `hciuart`, `avahi-daemon` (socket + service), `ModemManager`, `cups`; mask `openipmi` (preserves `rsyslog`).
27. **quiet_boot** *(opt-in, display, reboot)* — Hide rainbow splash and silence boot kernel log (`--quiet-boot`).
28. **disable_leds** *(opt-in, display, reboot)* — Turn off activity, power, and ethernet LEDs (`--disable-leds`).
29. **headless_gpu_mem** *(opt-in, display, reboot)* — Set `gpu_mem=16` on headless Pi 4 and older (`--headless-gpu-mem`).
30. **headless_power** *(opt-in, display, reboot)* — Disable unused headless camera/display auto-detect and audio, plus guarded optional Wi-Fi disable (`--headless-power-save`, `--disable-wifi`).
31. **proxy** *(opt-in, network)* — Configure or remove the NGINX reverse proxy (`--proxy-backend`).
32. **dns_cache** *(opt-in, network)* — Enable `systemd-resolved` stub DNS cache (`--enable-dns-cache`).
33. **wifi_country** *(opt-in, network)* — Set Wi-Fi regulatory domain country code (`--wifi-country`).
34. **wifi_bt_power** *(opt-in, network, reboot)* — Disable Wi-Fi power save via NetworkManager/`iw` and optionally disable Bluetooth (`--wifi-powersave-off`, `--disable-bluetooth`).
35. **usb_gadget** *(opt-in, network, reboot)* — Enable or disable Trixie USB Ethernet gadget mode (`--enable-usb-gadget`, `--disable-usb-gadget`).
36. **node_exporter** *(opt-in, network)* — Install `prometheus-node-exporter` on `:9100` (`--install-node-exporter`).
37. **tailscale** *(opt-in, network)* — Install Tailscale (`tailscaled.service`) and optional subnet/exit router IP forwarding + UDP GRO tuning (`--install-tailscale`, `--tailscale-router-tune`).
38. **wireguard** *(opt-in, network)* — Install `wireguard-tools` (`--install-wireguard`).
39. **ipv6_disable** *(opt-in, network)* — Disable IPv6 via restorable sysctl drop-in (`--disable-ipv6`).
40. **boot_config** (display, reboot) — Apply recommended display firmware defaults (skips HDMI hotplug/audio on headless setups).
41. **libliftoff** (display, reboot) — Disable KMS liftoff to avoid compositor display glitches.
42. **thermal_thresholds** *(opt-in, hardware-clocks, reboot)* — Set firmware `temp_limit`, `temp_soft_limit`, and `initial_turbo` (`--temp-limit`, `--temp-soft-limit`, `--initial-turbo`).
43. **oc_conservative** *(opt-in, hardware-clocks, reboot)* — Apply per-model overclock profile (`--overclock-conservative`).
44. **underclock** *(opt-in, hardware-clocks, reboot)* — Apply low-power underclock profile and disable `performance` governor unit (`--underclock`).
45. **pi5_fan** *(opt-in, hardware-clocks, reboot)* — Apply Pi 5/CM5 PWM fan curve preset (`--pi5-fan-profile`, `--pi5-fan-mode`).
46. **pcie_gen3** *(opt-in, hardware-clocks, reboot)* — Enable Pi 5/CM5/Pi 500+ PCIe Gen 3 (`--pcie-gen3`).
47. **pcie_compat** *(opt-in, hardware-clocks, reboot)* — Apply Pi 5/CM5/Pi 500+ PCIe compatibility overlays (`--pcie-compat`).
48. **pi5_4k_pages** *(opt-in, hardware-clocks, reboot)* — Switch Pi 5 family to 4KB kernel pages (`kernel=kernel8.img`) (`--pi5-4k-pages`).
49. **pi5_rtc_battery** *(opt-in, hardware-clocks, reboot)* — Enable Pi 5 rechargeable ML2020 RTC battery 3.0V trickle charge (`--pi5-rtc-charge`).
50. **pi5_power_override** *(opt-in, hardware-clocks, reboot)* — Set Pi 5 EEPROM `PSU_MAX_CURRENT` or `usb_max_current_enable=1` (`--psu-max-current`, `--usb-max-current`).
51. **eeprom_config** (firmware-eeprom, reboot) — Tune bootloader EEPROM `SDRAM_BANKLOW` via shared staging (Pi 5 family -> 1 when NUMA-ready, Pi 4 family -> 3).
52. **watchdog** *(opt-in, hardware-clocks, reboot)* — Enable hardware watchdog and systemd `RuntimeWatchdogSec=15` (`--enable-watchdog`).
53. **ssh_import** *(opt-in, security)* — Import deduplicated `authorized_keys` from GitHub or HTTPS URL (`--ssh-import-github`, `--ssh-import-url`).
54. **secure_ssh** *(opt-in, security)* — Harden SSH via `01-pi-optimiser-hardening.conf` (`PermitRootLogin no`, `PermitEmptyPasswords no`, preserving existing key-only policies) and fail2ban + `python3-systemd`; optional lockout-safe key-only auth (`--secure-ssh`, `--ssh-key-only`).
55. **sudo_policy** *(opt-in, security)* — Reconcile Raspberry Pi sudo password policy (`--sudo-password-required`, `--sudo-passwordless`).
56. **ufw_firewall** *(opt-in, security)* — Install UFW with deny-in/allow-out and auto-open SSH, proxy, and VPN ports (`--install-firewall`).
57. **sysctl_hardening** *(opt-in, security)* — Apply kernel memory and network security hardening sysctl drop-in with loose `rp_filter=2` (`--hardened-sysctl`).
58. **omniban** *(opt-in, security)* — Install the omniban unified firewall/IDS ban manager (19 backends) from SHA-256-verified `arm64`/`amd64` GitHub Release binaries (`--install-omniban`).
59. **cli_bundle_modern** *(opt-in, packages)* — Install modern CLI bundle (`ncdu`, `ripgrep`, `fd`, `bat`, `neovim`) (`--install-cli-modern`).
60. **net_diag_bundle** *(opt-in, packages)* — Install network diagnostic tools (`nmap`, `iperf3`, `tcpdump`) (`--install-net-diag`).
61. **smartmontools** *(opt-in, packages)* — Install `smartmontools` and enable `smartd` (`--install-smartmontools`).
62. **docker** *(opt-in, integrations)* — Install Docker Engine with JSON log rotation, optional memory cgroups, and multi-arch buildx (`--install-docker`, `--docker-buildx-multiarch`, `--docker-cgroupv2`).
63. **pi_connect** *(opt-in, integrations)* — Install Raspberry Pi Connect (`--install-pi-connect`).
64. **hailo** *(opt-in, integrations, reboot)* — Install Hailo NPU drivers on Pi 5/CM5/Pi 500+ (`--install-hailo`, `--hailo-hardware`).
65. **kiosk_monitor** *(opt-in, display)* — Install the kiosk-monitor fullscreen Chromium/VLC watchdog (`--install-kiosk-monitor`).
66. **eeprom_refresh** *(opt-in, firmware-eeprom, conditional reboot)* — Refresh bootloader EEPROM via `rpi-eeprom-update -a` (`--eeprom-update`).
67. **firmware_update** *(opt-in, firmware-eeprom, conditional reboot)* — Pull cutting-edge firmware via `rpi-update` (`--firmware-update`).
68. **power_off_halt** *(opt-in, firmware-eeprom, reboot)* — Stage `POWER_OFF_ON_HALT=1` and `WAKE_ON_GPIO=0` on Pi 5/Pi 500/Pi 500+; skipped on CM5 (`--power-off-halt`).

# FILES

`/etc/pi-optimiser/state.json`
: Schema-v2 JSON task-completion record. Written by `set_task_state`.

`/etc/pi-optimiser/state.schema`
: Single integer; current schema version.

`/etc/pi-optimiser/config.yaml`
: User-editable config. Loaded before `parse_args` so CLI wins.

`/etc/pi-optimiser/backups/<task>.json`
: Per-task backup journal. Consumed by `--undo`.

`/etc/pi-optimiser/snapshots/<ts>.tgz`
: Snapshots, `chmod 0700` on the directory.

`/var/log/pi-optimiser.log`
: Run log (`0640 root:adm`). Rotated weekly by `/etc/logrotate.d/pi-optimiser`.

`/run/pi-optimiser/lock`
: `flock`-held lock inside a root-owned `0700` directory serializing
concurrent runs (fallback `/etc/pi-optimiser/.lock`).

`/opt/pi-optimiser/current -> releases/<id>/`
: Active release tree; flipped atomically by `--update`.

`/usr/local/sbin/pi-optimiser`
: Launcher symlink resolved via `readlink -f`.

`/etc/bash_completion.d/pi-optimiser`
: Bash completion, regenerated on install/update.

`/var/lib/prometheus/node-exporter/pi-optimiser.prom`
: Prometheus textfile metrics on Debian/Pi OS (preferred when the
directory exists). Falls back to
`/var/lib/node_exporter/textfile_collector/pi-optimiser.prom`, then
`/etc/pi-optimiser/metrics/pi-optimiser.prom`. Override via
`--metrics-path`.

# EXIT CODES

- **0** — success or read-only info command returned cleanly.
- **1** — one or more tasks failed, or a feature returned an error.
- **10** — `--check-update`: an update is available.

# SEE ALSO

**systemctl**(1), **flock**(1), **whiptail**(1), **minisign**(1),
**rpi-eeprom-config**(8), **rpi-update**(8)

Full documentation at
<https://github.com/extremeshok/pi-optimiser>.
