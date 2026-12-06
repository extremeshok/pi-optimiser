# pi-optimiser

**Raspberry Pi OS (Bookworm & Trixie) optimizer and hardening tool for Pi 5, Pi 500+, CM5, Pi 4, and Pi Zero 2.**

[![ShellCheck](https://github.com/extremeshok/pi-optimiser/actions/workflows/shellcheck.yml/badge.svg)](https://github.com/extremeshok/pi-optimiser/actions/workflows/shellcheck.yml)
[![Integration](https://github.com/extremeshok/pi-optimiser/actions/workflows/integration.yml/badge.svg)](https://github.com/extremeshok/pi-optimiser/actions/workflows/integration.yml)
[![Release](https://img.shields.io/github/v/release/extremeshok/pi-optimiser)](https://github.com/extremeshok/pi-optimiser/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Set up a Raspberry Pi faster, safer, and with less guesswork.

`pi-optimiser` is a menu-driven post-install setup tool for **Raspberry Pi OS (Bookworm/Trixie or newer, 64-bit)**. It helps you harden SSH, tune storage, configure networking, install common packages and services, and apply firmware or boot changes from one guided terminal workflow. New users can follow the menu or generate a custom command in the [Interactive Command & Config Builder](https://extremeshok.github.io/pi-optimiser/). Advanced users still get profiles, CLI flags, unified `--diff` previews, dry runs, snapshots, undo, and repeatable automation.

[Interactive Command & Config Builder](https://extremeshok.github.io/pi-optimiser/) | [Quick Start](#quick-start) | [Try Safely First](#try-safely-first-read-only) | [Compare](#why-pi-optimiser-vs-raspi-config-dietpi-or-ansible) | [Watch Demo](docs/media/pi-optimiser-demo.gif) | [Menu Workflow](#menu-driven-workflow) | [Advanced CLI](#advanced-cli--automation)

![pi-optimiser main menu](docs/media/main-menu.png)

## Why People Use It
- **Menu first, flags second**: the default experience is a guided `whiptail` flow instead of a wall of shell options.
- **Useful changes in one pass**: storage, security, packages, networking, display, services, and firmware tuning are grouped into one workflow.
- **Safer than ad-hoc tweaking**: read-only `--report`, unified `--diff` previews, dry runs, per-task state, backup journals, snapshots, and undo reduce the risk of hand-editing system files.
- **Built for real Raspberry Pi deployments**: Pi 5, CM5, Pi 500/500+, Pi 4/CM4/400, Pi 3, and Pi Zero 2 are first-class targets, with hardware-aware defaults, Raspberry Pi OS Bookworm/Trixie support, and preflight checks.

## Why `pi-optimiser` vs `raspi-config`, DietPi, or Ansible?

| Capability | `pi-optimiser` | `raspi-config` | DietPi | Ansible |
|------------|----------------|----------------|--------|---------|
| **OS compatibility** | Keeps stock **Raspberry Pi OS** (Bookworm & Trixie, Desktop or Lite) | Stock Raspberry Pi OS | Requires flashing the separate DietPi OS image | Any Linux, but requires an external control host and playbooks |
| **Interactive + repeatable** | Guided `whiptail` TUI saves `/etc/pi-optimiser/config.yaml`, plus 4 profiles, CLI flags, and [web builder](https://extremeshok.github.io/pi-optimiser/) | Interactive menu + `nonint` commands; no declarative config file | Menu + pre-boot `dietpi.txt` | Declarative YAML playbooks only; no local menu |
| **Unified `--diff` boot preview** | Built-in `--diff` prints `diff -u` for `/boot/firmware/config.txt` & `cmdline.txt` before touching disk | None | None | `--check --diff` available only after authoring roles |
| **Backup journals, `--undo`, & `--snapshot`** | Per-task backups + JSON journals (`--undo <task>`) and fail-closed `--snapshot` / `--restore` archives | Manual rollback | Full-filesystem `dietpi-backup`; no per-task file undo | Manual rollback handlers |
| **Pi 5 & Debian 13 (Trixie) coverage** | Native `rpi-swap` + `dphys-swapfile`, Wayland `labwc` (`swayidle`), 4K pages (`kernel8.img`), NVMe boot (`0xf416` + `PCIE_PROBE=1`), CM5 fan guard, live PMIC watts | Basic hardware/locale toggles | Custom OS stack with partial Pi OS parity | You maintain every Trixie/Pi 5 change yourself |
| **Security & server hardening** | Lockout-safe SSH (`--ssh-key-only`), UFW with auto-detected SSH/VPN ports, SHA-256-verified `omniban`, hardened sysctl, `earlyoom`, Prometheus metrics | Basic SSH enable/disable | Optional software installers | DIY or third-party roles |

## Common Use Cases
- **Headless server / homelab node**: start with `server` for hardened SSH, firewall, the omniban ban manager, DNS cache, node exporter, smartmontools, and LED-off defaults.
- **Daily desktop Pi**: start with `desktop` when you want the guided setup flow but prefer a lighter touch on services and swap.
- **Kiosk / signage box**: use `kiosk` for screen-first deployments that need quiet boot, ZRAM, reliable Wi-Fi, and the kiosk-monitor fullscreen watchdog.
- **Small remote or IoT system**: use `headless-iot` for watchdog, Bluetooth-off, underclock, quiet boot, and low-overhead headless defaults.

## What You Get
- **Menu-driven by default**: launch it on a real terminal and `whiptail` opens a guided flow with profile suggestions, category checklists, value forms, status screens, and an apply step that writes `/etc/pi-optimiser/config.yaml`.
- **Hardware-aware configuration** for Pi 5, CM5, Pi 500/500+, Pi 4/CM4/400, Pi 3, and Pi Zero 2, with preflight checks for throttling, power issues, and connectivity before any changes, plus Pi 5 PMIC power telemetry in `--report` and Prometheus metrics.
- **Storage longevity & Trixie compatibility**: aggressive apt hygiene, tmpfs mounts for `/tmp` (preserving Debian 13 Trixie's RAM-scaled `tmp.mount`) and `/var/log`, `rpi-swap` (Trixie) and `dphys-swapfile` (Bookworm) support, Wayland `labwc` screen blanking, journal rate limits, and pessimistic writeback tuning.
- **Optional extras** you can add à la carte: compressed ZRAM swap, `earlyoom`, NVMe boot order and PCIe compatibility overlays, 4KB kernel pages on Pi 5, Tailscale (with subnet/exit router UDP GRO tuning), Docker, per-model overclocking (Pi 5 family ships at 2.8 GHz), NGINX proxy, kiosk display tuning, the [kiosk-monitor](https://github.com/extremeshok/kiosk-monitor) fullscreen watchdog, the [omniban](https://github.com/extremeshok/omniban) firewall/IDS ban manager, bootloader EEPROM tuning, non-interactive `rpi-update`, kernel sysctl hardening, and SSH hardening with fail2ban and lockout-safe key-only auth.
- **Runtime tuning** pinned to `performance` via a systemd unit so the CPU governor stays set across reboots.
- **Auditability**: every task logs to `/var/log/pi-optimiser.log` (rotated weekly), state lives in `/etc/pi-optimiser/state.json` (schema v2, JSON), backups carry timestamped `.pi-optimiser.*` suffixes with `/etc/pi-optimiser/backups/<task>.json` journals for `--undo`, and `--snapshot` captures the full pre-change config tree.
- **Helpful introspection**: `--list-tasks`, `--list-profiles`, `--status`, `--report`, `--show-config`, `--validate-config`, and `--check-update`. Machine-readable `--output json` is supported by `--list-profiles`, `--status`, `--report`, `--show-config`, and `--check-update`.

## Quick Start

Prefer to assemble your exact flags or `config.yaml` visually first? Open the **[Interactive Command & Config Builder](https://extremeshok.github.io/pi-optimiser/)** (zero external dependencies, hardware-aware for Pi 5 / CM5 / Pi 500+ / Pi 4 / Pi Zero 2).

**Debian package install (`.deb`):**
```bash
curl -fsSLO https://github.com/extremeshok/pi-optimiser/releases/latest/download/pi-optimiser_9.8.0_all.deb
sudo apt install ./pi-optimiser_9.8.0_all.deb
```
Installs `/usr/sbin/pi-optimiser`, `/etc/logrotate.d/pi-optimiser`, bash/zsh completions, and the manpage cleanly through `apt`.

**One-liner install (self-updating layout):**
```bash
curl -fsSL https://raw.githubusercontent.com/extremeshok/pi-optimiser/master/install.sh | sudo bash
```
Pin a specific release by exporting `PI_OPTIMISER_REF=vX.Y.Z`
(e.g. `PI_OPTIMISER_REF=v9.8.0 curl … | sudo -E bash`) to freeze
the ref the installer and later `--update` runs track.

The bootstrap installs into `/opt/pi-optimiser/releases/<id>/`, flips
the `current` symlink, and drops a launcher at
`/usr/local/sbin/pi-optimiser`.

**Single-file bundle (no install):**
Download `pi-optimiser-<version>.sh` from the GitHub release page and
run it directly; the bundle inlines every task/util/feature module.

**From a git checkout:**
```bash
chmod +x pi-optimiser.sh
sudo ./pi-optimiser.sh
```
Or `sudo ./pi-optimiser.sh --migrate` to promote the checkout to an
installed layout under `/opt/pi-optimiser/`.

### Try safely first (read-only)

Before modifying a single file on your Pi, inspect live hardware telemetry and preview proposed boot-file edits with zero side effects.

**1. Inspect hardware, kernel page size, NUMA nodes, and Pi 5 PMIC power:**
```bash
sudo pi-optimiser --report
```
Example output on a Raspberry Pi 5 running Raspberry Pi OS Trixie:
```text
pi-optimiser — Current State (2026-12-06 08:30)
------------------------------------------------------------
System
  Model            Raspberry Pi 5 Model B Rev 1.0
  Pi gen           5
  Kernel           6.12.25+rpt-rpi-2712
  Arch             aarch64
  Page size        16384 (16K)
  NUMA nodes       8
  RAM              8051 MB
  Boot device      /dev/nvme0n1p2

Runtime
  Throttle         0x0
  SoC temp         47.8'C
  CPU governor     performance
  PMIC power       2.47 W (EXT5V: 5.14 V, BATT: 2.98 V)
  Swap             /dev/zram0 2.4G 12M

Tasks
  State schema     v2
  Registry         68 registered / 0 completed / 0 failed / 68 pending
------------------------------------------------------------
```

**2. Preview exact `/boot/firmware/config.txt` and `cmdline.txt` changes without writing:**
```bash
sudo pi-optimiser --diff --profile server
```
```diff
=== would edit: /boot/firmware/config.txt ===
--- /boot/firmware/config.txt (current)
+++ /boot/firmware/config.txt (proposed)
@@ -44,6 +44,14 @@
 [all]
-dtoverlay=vc4-kms-v3d
+dtoverlay=vc4-kms-v3d,no-liftoff
+disable_overscan=1
+dtparam=act_led_trigger=none
+dtparam=act_led_activelow=off
+dtparam=eth_led0=4
+dtparam=eth_led1=4
+
+[pi5]
+dtparam=pwr_led_trigger=default-on
+dtparam=pwr_led_activelow=off
```
You can also run `sudo pi-optimiser --dry-run --profile server` to see every task that would execute, or `sudo pi-optimiser --self-test` to check every task's hardware preconditions read-only.

### Launch the menu or apply non-interactively

After install, open the guided menu on an interactive terminal:
```bash
sudo pi-optimiser
```

![pi-optimiser terminal demo](docs/media/pi-optimiser-demo.gif)

When you choose **Apply**, the TUI writes `/etc/pi-optimiser/config.yaml`
automatically. That saved config becomes the repeatable input for later
batch runs, for example:
```bash
sudo pi-optimiser --no-tui --config /etc/pi-optimiser/config.yaml --yes
```

Typical first-run flow:
1. Run `sudo pi-optimiser`.
2. Accept or change the suggested profile on the welcome screen.
3. Walk the category menus and the **Values** form for hostname,
   timezone, locale, proxy, and SSH key import.
4. Select **Apply** to save the config and run the chosen tasks.
5. Reboot if the run tells you boot or firmware changes need it.

Helpful commands:
- `sudo pi-optimiser --status` – show task history, timestamps, and
  per-task version drift (`CURRENT` vs `RAN`).
- `sudo pi-optimiser --dry-run` – show which active tasks would rerun,
  including task-source upgrades where `CURRENT` differs from `RAN`.
- `sudo pi-optimiser --diff --profile server` – print unified diffs for
  proposed `config.txt` / `cmdline.txt` edits with zero writes.
- `sudo pi-optimiser --list-tasks` – see available tasks.
- `sudo pi-optimiser --list-profiles` – what each profile enables.
- `sudo pi-optimiser --report` – human-readable overview of system
  state (hardware, page size, NUMA nodes, Pi 5 PMIC power telemetry,
  runtime, disk, task summary).
- `sudo pi-optimiser --dry-run --profile server` – preview exactly
  which tasks would run under a profile, no side effects.
- `sudo pi-optimiser --check-update` – exit code 10 if an update
  is available, 0 if you're on the latest master.
- `sudo pi-optimiser --undo <task>` – restore files the task last
  modified from its backup journal.
- `sudo pi-optimiser --snapshot` / `--restore <archive>` – full
  pre-change config snapshot and rollback.

## Menu-Driven Workflow

For most users, the product is now:

```bash
sudo pi-optimiser
```

The interactive flow is:

```mermaid
flowchart LR
    A["Run: sudo pi-optimiser"] --> B["Welcome screen<br/>Suggested profile"]
    B --> C["Main menu"]
    C --> D["Category checklists<br/>Storage, System, Network, Security, Packages, Firmware"]
    C --> E["Values forms<br/>Hostname, timezone, locale, proxy, SSH import"]
    C --> F["Status / update screens"]
    D --> G["Apply selected changes"]
    E --> G
    F --> C
    G --> H["Save config.yaml and run selected tasks"]
```

What people see in the TUI:
- A welcome screen with a suggested profile such as `desktop`, `server`, `kiosk`, or `headless-iot`.
- A main menu that groups tasks by category instead of forcing users to remember dozens of flags.
- Value forms for common inputs so hostname, timezone, locale, proxy backend, and SSH key import can be filled in directly.
- An apply step that saves `/etc/pi-optimiser/config.yaml` and then runs the selected work.

In practice, treat the CLI flags as the advanced path. The default experience is the guided menu.

## Advanced CLI & Automation

The CLI is still fully supported for automation, remote rollouts, and
repeatable batch runs. Use it when you want to script the tool, pin a
profile, or run a single task non-interactively.

| Flag | Description |
|------|-------------|
| `--force` | Re-run tasks even if marked complete. |
| `--dry-run` | Log intended actions only. |
| `--status` | Print task status table and exit. |
| `--list-tasks` | Show task list with descriptions. |
| `--skip <task>` | Skip a task (repeatable). |
| `--only <task>` | Run only specific tasks (repeatable). |
| `--install-tailscale` | Enable the Tailscale task (`tailscaled.service`). |
| `--tailscale-router-tune` | Enable IP forwarding and persistent `ethtool` UDP GRO forwarding offload for Tailscale subnet routers and exit nodes (implies `--install-tailscale`). |
| `--install-wireguard` | Install `wireguard-tools` (mutex with Tailscale unless `--allow-both-vpn`). |
| `--install-docker` | Enable the Docker task (configures non-destructive JSON log rotation `10m` x 3). |
| `--docker-buildx-multiarch` | Install Debian-signed `qemu-user` + `qemu-user-binfmt` on Trixie (`qemu-user-static` + `binfmt-support` on Bookworm) and activate binfmt handlers for multi-arch buildx. |
| `--docker-cgroupv2` | Enable memory cgroups (`cgroup_enable=memory cgroup_memory=1`, plus `systemd.unified_cgroup_hierarchy=1` if needed) in `cmdline.txt`. Reboot required. |
| `--install-pi-connect` | Install Raspberry Pi Connect (WebRTC remote access). |
| `--install-hailo` | Pi 5/CM5/500+: install Hailo NPU drivers for Hailo hardware. Defaults to PCIe ID auto-detect. |
| `--hailo-hardware <auto\|hat\|hat2>` | Select Hailo package family. `auto` detects PCIe IDs and package state; `hat` uses `hailo-all`; `hat2` uses `hailo-h10-all`. |
| `--install-omniban` | Install [omniban](https://github.com/extremeshok/omniban) from SHA-256-verified GitHub Release binaries (`arm64`/`amd64`), a unified firewall/IDS ban manager across 19 backends (fail2ban, CrowdSec, UFW, nftables, …). |
| `--install-kiosk-monitor` | Install [kiosk-monitor](https://github.com/extremeshok/kiosk-monitor), a self-healing fullscreen Chromium/VLC kiosk watchdog. |
| `--install-firewall` | Install and enable UFW with deny-in + allow outbound, auto-opens SSH / active VPN / proxy ports. |
| `--hardened-sysctl` | Apply kernel network and memory security hardening sysctl drop-in (uses loose `rp_filter=2` for VPN compatibility). |
| `--install-node-exporter` | Install `prometheus-node-exporter` on `:9100`. |
| `--install-smartmontools` | Install `smartmontools` + enable `smartd`. |
| `--install-cli-modern` | Install a modern CLI bundle (ripgrep, fd, bat, neovim). |
| `--install-net-diag` | Install network-diagnostic tools (nmap, iperf3, tcpdump). |
| `--install-chrony` | Replace `systemd-timesyncd` with `chrony` (better on flaky networks). |
| `--install-earlyoom` | Install and configure `earlyoom` to terminate runaway processes before OOM freezes (protects `sshd`, `sshd-session`, `systemd`, `tailscaled`). |
| `--enable-dns-cache` | Enable the `systemd-resolved` stub DNS cache. |
| `--locale <locale>` | Configure system locale, e.g. `en_GB.UTF-8`. |
| `--proxy-backend <url|off|disable|disabled>` | Manage the NGINX proxy helper. |
| `--install-zram` | Enable the compressed ZRAM swap task via `/etc/rpi/swap.conf.d/` + `/etc/systemd/zram-generator.conf.d/` (Trixie) or `systemd-zram-generator` (Bookworm) (disabled by default). |
| `--zram-algo <lz4|zstd|disabled>` | Override the ZRAM compression or disable existing configuration. |
| `--overclock-conservative` | Apply CPU/GPU overclock profile (Pi 5/CM5/500/500+ runs at 2.8 GHz with `over_voltage_delta=30000`; other models use firmware-safe clocks). Requires healthy power. |
| `--underclock` | Apply a low-power underclock profile (mutex with `--overclock-conservative`). |
| `--pcie-gen3` | Pi 5/CM5/500+: enable PCIe Gen 3 (`dtparam=pciex1`, `dtparam=pciex1_gen=3`) for NVMe HATs. Reboot required. |
| `--pcie-compat <no-mip\|32bit-dma>` | Pi 5/CM5/500+: apply PCIe device compatibility overlays (`pciex1-compat-pi5,no-mip`, `pcie-32bit-dma-pi5`; comma-separated). Reboot required. |
| `--pi5-4k-pages` | Pi 5 family: switch to 4KB kernel pages (`kernel=kernel8.img`) for jemalloc, container, and PCIe driver compatibility. Reboot required. |
| `--pi5-rtc-charge` | Pi 5 family: enable 3.0V rechargeable ML2020 RTC battery trickle charge (`dtparam=rtc_bbat_vchg=3000000`). Rechargeable ML2020 cells only. Reboot required. |
| `--psu-max-current <3000..5000>` | Pi 5 family: set EEPROM `PSU_MAX_CURRENT` (mA) for non-PD 5V supplies or PoE+ HATs (software trust override; requires healthy power). Reboot required. |
| `--usb-max-current` | Pi 5 family: set `usb_max_current_enable=1` in `[pi5]` to lift the USB-A current limit (requires healthy power). Reboot required. |
| `--temp-limit <C>` | Set firmware `temp_limit` (degrees C, `40..85`). |
| `--temp-soft-limit <C>` | Set firmware `temp_soft_limit` (degrees C, `40..85`). |
| `--initial-turbo <sec>` | Set firmware `initial_turbo` window (seconds, `0..60`). |
| `--nvme-tune` | Disable NVMe APST (`nvme_core.default_ps_max_latency_us=0`) for compatibility with quirky Pi 5 NVMe HATs. Reboot required. |
| `--pcie-no-aspm` | Pi 5/CM5/500+: disable PCIe L0s/ASPM (`dtparam=pciex1_no_l0s=on`, `pcie_aspm=off`) for finicky multi-NVMe HATs (implies `--nvme-tune`). Reboot required. |
| `--nvme-boot` | Pi 5/CM5/500+: configure EEPROM NVMe boot order (`BOOT_ORDER=0xf416`, `PCIE_PROBE=1`) and `dtparam=pciex1`. Reboot required. |
| `--usb-uas-quirks` | Auto-detect known-bad USB-SATA/NVMe bridges and append `usb-storage.quirks` to `cmdline.txt`. |
| `--usb-uas-extra <list>` | Extra `VID:PID` pairs (comma-separated) for UAS quirks. |
| `--enable-usb-gadget` | Trixie: enable USB Ethernet gadget mode with `rpi-usb-gadget`. Reboot required. |
| `--disable-usb-gadget` | Disable USB Ethernet gadget mode with `rpi-usb-gadget`. Reboot required. |
| `--wifi-country <CC>` | Set Wi-Fi regulatory domain ISO 3166-1 alpha-2 country code (unblocks 5GHz channels and `rfkill`). |
| `--wifi-powersave-off` | Disable Wi-Fi power save via NetworkManager drop-in (`iw` systemd helper fallback). |
| `--disable-bluetooth` | Disable and mask the Bluetooth stack + overlay. |
| `--disable-ipv6` | Disable IPv6 via sysctl drop-in at `/etc/sysctl.d/98-pi-optimiser-ipv6.conf`. |
| `--quiet-boot` | Hide the rainbow splash and silence kernel log at boot. Reboot required. |
| `--disable-leds` | Turn off activity/power/ethernet LEDs (rack/headless). Reboot required. |
| `--headless-gpu-mem` | Pi 4/CM4/400/3/Zero 2 only: shrink the GPU memory split to 16 MB for headless deployments. Pi 5 family ignored. |
| `--headless-power-save` | Disable unused headless hardware (`camera_auto_detect=0`, `display_auto_detect=0`, `dtparam=audio=off`). Reboot required. |
| `--disable-wifi` | Disable onboard Wi-Fi (`dtoverlay=disable-wifi`). Refuses if Wi-Fi is actively in use (default route, active SSH session, or wireless-only uplink) unless `--force` is set. Reboot required. |
| `--power-off-halt` | Pi 5/500/500+ EEPROM: set `POWER_OFF_ON_HALT=1` and `WAKE_ON_GPIO=0` to cut 3V3 on shutdown (~0.01 W idle). Skipped on CM5 (IO Board fan guard) and skip if HATs need 3V3 while "off". |
| `--remove-cups` | Purge CUPS + printer-driver packages (auto-applied on `kiosk`/`server`/`headless-iot` and headless power/GPU flags). |
| `--secure-ssh` | Disable root SSH login and empty passwords (`01-pi-optimiser-hardening.conf`), preserve existing password/key policy, and enable fail2ban (`python3-systemd`). |
| `--ssh-key-only` | Lockout-safe key-only SSH auth (`PasswordAuthentication no`, `MaxAuthTries 3`, `X11Forwarding no`); requires a verified public key in `authorized_keys` (implies `--secure-ssh`). |
| `--sudo-password-required` | Remove Raspberry Pi passwordless sudo drop-ins and strip `NOPASSWD` from cloud-init's sudoers drop-in. |
| `--sudo-passwordless` | Restore passwordless sudo for members of the `sudo` group. |
| `--cloud-init-finalize` | Disable cloud-init after first-boot provisioning so local hostname/sudo changes persist. |
| `--firmware-update` | Run `rpi-update` non-interactively (`SKIP_WARNING=1`) to pull the latest Raspberry Pi firmware. Reboot required. |
| `--eeprom-update` | Refresh the Pi 4/5 bootloader EEPROM via `rpi-eeprom-update -a`. Reboot required. |
| `--enable-watchdog` | Add `dtparam=watchdog=on` to config.txt and wire systemd `RuntimeWatchdogSec=15`. Reboot required. |
| `--pi5-fan-profile` | Apply a Pi 5/CM5 PWM fan curve (`balanced` default: 50/60/67/75 C) via `dtparam=fan_temp*`. Skipped on fanless Pi 500/500+. |
| `--pi5-fan-mode <quiet\|balanced\|aggressive>` | Select Pi 5/CM5 PWM fan curve preset (`quiet`, `balanced`, or `aggressive`; implies `--pi5-fan-profile`). Reboot required. |
| `--timezone <tz>` | Set the system timezone via `timedatectl set-timezone`. |
| `--hostname <name>` | Set the system hostname and update `/etc/hosts`. |
| `--ssh-import-github <user>` | Append `https://github.com/<user>.keys` to the login user's `authorized_keys`. |
| `--ssh-import-url <url>` | Append a remote `https://…` key list to the login user's `authorized_keys`. |
| `--keep-screen-blanking` | Preserve default screen blanking. |
| `--profile <name>` | Apply a flag bundle: `kiosk` / `server` / `desktop` / `headless-iot`. |
| `--config <path>` | Load a YAML config first; CLI flags still win. |
| `--no-config` | Ignore `/etc/pi-optimiser/config.yaml` for this run. |
| `--list-profiles` | Print built-in profiles (text + `--output json`). |
| `--validate-config <path>` | Parse-check a YAML config without side effects. |
| `--report` | Human-readable state overview (text + `--output json`). |
| `--snapshot` / `--restore <path>` | Tar / untar `/etc/{fstab,hosts,…}` + `/boot/firmware/*`. |
| `--undo <task>` | Roll back files captured in `<task>`'s backup journal. |
| `--check-update` | Compare installed vs remote SHA on `master`. Exit 10 if ahead, 0 if synced. |
| `--update` | Pull the configured ref, verify, atomic-swap `current`, record SHA. |
| `--enable-update-timer` / `--disable-update-timer` | Opt-in daily systemd timer. |
| `--require-signature` | Refuse updates without a valid minisign signature. Verifier ships; there is no official signing pipeline (see Security notes below), so the operator supplies their own key. |
| `--migrate` / `--uninstall` / `--rollback` | Manage the `/opt/pi-optimiser` install tree. |
| `--tui` / `--no-tui` | Force or suppress the whiptail menu. |
| `--yes` / `--non-interactive` | Skip confirmation prompts. |
| `--output {text,json}` | Machine-readable mode for `--status`, `--report`, `--check-update`, `--list-profiles`, `--show-config`. |
| `--show-config` | Print the effective config (CLI + YAML + defaults). Honours `--output json`. |
| `--self-test` | Run every task's preconditions read-only and print a pass/skip table. No side effects. |
| `--completion {bash,zsh}` | Emit a completion script on stdout. |
| `--watch` | Re-run on `config.yaml` changes (uses `inotifywait`, polls every 10 s as fallback). |
| `--diff` | Preview proposed `config.txt` / `cmdline.txt` edits without writing. |
| `--freeze-task <id>` | Treat `<id>` as completed even if its code version bumps (repeatable). |
| `--refresh-default-days <days\|0\|manual\|always>` | Default stale interval for refreshable completed tasks. Empty config uses task defaults. |
| `--refresh-task <task=value>` | Override one refreshable task, e.g. `eeprom_refresh=30` or `firmware_update=manual`. Repeatable. |
| `--no-metrics` | Skip writing the Prometheus textfile-collector metrics. |
| `--metrics-path <path>` | Override the Prometheus metrics output path. |
| `--reboot` | Immediately reboot (`shutdown -r now`) after a successful run when any reboot-required task ran. Safe for remote Pis — always restarts, never halts. |
| `--allow-both-vpn` | Allow `--install-tailscale` and `--install-wireguard` together (normally mutex). |
| `--help` / `--version` | Self-explanatory. |

For non-interactive runs, combine flags as needed, for example:
```bash
sudo ./pi-optimiser.sh --install-tailscale --proxy-backend http://127.0.0.1:8080 --secure-ssh
```

Harden a headless box and add the omniban ban manager, or set up a
signage Pi with the kiosk-monitor watchdog:
```bash
sudo ./pi-optimiser.sh --secure-ssh --install-firewall --install-omniban --yes
sudo ./pi-optimiser.sh --profile kiosk --install-kiosk-monitor --yes
```

To force the menu on an installed system:
```bash
sudo pi-optimiser --tui
```

To suppress the menu and stay in batch mode:
```bash
sudo pi-optimiser --no-tui --profile server --yes
```

## Tasks & Behaviour
The script executes these tasks in order unless skipped. **Optional** tasks require their respective flags.

Tasks are listed below in execution order. A dagger (†) marks an opt-in task that only acts when its flag (or a profile / config value) is supplied; unmarked tasks run by default on every invocation.

| Task ID | Purpose |
|---------|---------|
| `full_upgrade` | **Always runs first on every invocation.** `apt-get update && full-upgrade && autoremove && autoclean`, fully non-interactive. Not idempotent by design — reruns every time to keep packages current. |
| `remove_bloat` | Purge bundled educational/demo packages and clean apt caches. |
| `sysctl` | Apply writeback, ZRAM-aware swappiness (`60` + `page-cluster=0` when ZRAM is active, `10` otherwise), inotify, and net backlog tweaks. |
| `cpu_governor` | Install a systemd unit that pins the CPU scaling governor to `performance` on every boot. |
| `apt_conf` | Harden unattended apt jobs and trim caches. |
| `unattended` | Configure security-only unattended upgrades on a 6-hour timer (refreshes package lists before applying). |
| `cli_tools` | Install common command-line tools (`htop`, `iftop`, `iotop`, `locales-all`, `pigz`, `screen`, `tmux`). |
| `chrony` † | Replace `systemd-timesyncd` with `chrony` for robust time sync on flaky-network Pis (`--install-chrony`). |
| `earlyoom` † | Install and configure `earlyoom` to terminate runaway processes before OOM freezes, protecting `sshd`, `sshd-session`, `systemd`, and `tailscaled` (`--install-earlyoom`). |
| `fstab` | Add `noatime` + `commit=60` (ext3/ext4) to `/`. |
| `tmpfs_tmp` | Mount `/tmp` in RAM (200 MB `/etc/fstab` entry on Bookworm; preserves Debian 13 Trixie's RAM-scaled `tmp.mount`). |
| `journald` | Keep the journal in RAM with 50 MB runtime limit. |
| `var_log_tmpfs` | Move `/var/log` to tmpfs (50 MB), capture existing subdirectory ownership/permissions, and recreate structure via tmpfiles. |
| `disable_swap` | Disable swap on both Trixie (`rpi-swap` `Mechanism=none` drop-in) and Bookworm (`dphys-swapfile`). |
| `zram` † | Configure compressed ZRAM swap via `/etc/rpi/swap.conf.d/` (size) + `/etc/systemd/zram-generator.conf.d/` (compression algorithm) on Trixie, or `systemd-zram-generator` on Bookworm (`--install-zram`, `--zram-algo`). |
| `fstrim` | Enable `fstrim.timer` for periodic SSD/NVMe TRIM. |
| `nvme_tune` † | Disable NVMe APST and optional PCIe L0s/ASPM for Pi 5 NVMe HAT stability (`--nvme-tune`, `--pcie-no-aspm`). |
| `nvme_boot` † | Pi 5 / CM5 / Pi 500+: configure EEPROM NVMe boot order (`BOOT_ORDER=0xf416`, `PCIE_PROBE=1`) and `dtparam=pciex1` (`--nvme-boot`). |
| `usb_uas_quirks` † | Disable UAS on known-broken USB-SATA adapters; auto-detects, plus extra `VID:PID` pairs via `--usb-uas-extra` (`--usb-uas-quirks`). |
| `locale` † | Set `/etc/default/locale` when `--locale` is provided. |
| `timezone` † | Set the system timezone when `--timezone` is provided. |
| `hostname` † | Set the system hostname when `--hostname` is provided. |
| `cloud_init_finalize` † | Disable cloud-init after first-boot provisioning (`--cloud-init-finalize`). |
| `limits` | Raise user/system file descriptor and process limits. |
| `screen_blanking` | Disable console, Wayland `labwc` (`swayidle`), and X11 LightDM blanking (unless `--keep-screen-blanking`). |
| `disable_services` | Turn off non-essential services: `triggerhappy`, `bluetooth`, `hciuart`, `avahi-daemon` (socket + service), `ModemManager`, `cups`, and mask `openipmi` (`rsyslog` is preserved). |
| `quiet_boot` † | Hide the rainbow splash and silence the kernel log at boot (`--quiet-boot`). |
| `disable_leds` † | Turn off activity/power/ethernet LEDs for headless or rack use (`--disable-leds`). |
| `headless_gpu_mem` † | Shrink the GPU memory split to 16 MB on headless Pi 4 and older; no-op on Pi 5 family (`--headless-gpu-mem`). |
| `headless_power` † | Disable unused headless hardware (`camera_auto_detect=0`, `display_auto_detect=0`, `dtparam=audio=off`; optional lockout-guarded `--disable-wifi`) (`--headless-power-save`, `--disable-wifi`). |
| `proxy` † | Manage the NGINX reverse proxy (`--proxy-backend URL` or disable). |
| `dns_cache` † | Enable the `systemd-resolved` stub DNS cache for faster lookups (`--enable-dns-cache`). |
| `wifi_country` † | Set Wi-Fi regulatory domain ISO 3166-1 alpha-2 country code to unblock 5GHz channels and `rfkill` (`--wifi-country`). |
| `wifi_bt_power` † | Keep Wi-Fi awake via NetworkManager drop-in / `iw` fallback (`--wifi-powersave-off`) and optionally disable the Bluetooth stack (`--disable-bluetooth`). |
| `usb_gadget` † | Enable or disable USB Ethernet gadget mode via `rpi-usb-gadget` (`--enable-usb-gadget`, `--disable-usb-gadget`). |
| `node_exporter` † | Export system metrics for Prometheus on `:9100` via `prometheus-node-exporter` (`--install-node-exporter`). |
| `tailscale` † | Install/enable Tailscale repository and `tailscaled.service`, with optional subnet/exit router IP forwarding and UDP GRO offload tuning (`--install-tailscale`, `--tailscale-router-tune`). |
| `wireguard` † | Install `wireguard-tools` (mutex with Tailscale unless `--allow-both-vpn`); configure `/etc/wireguard` yourself (`--install-wireguard`). |
| `ipv6_disable` † | Disable IPv6 via a restorable sysctl drop-in (`--disable-ipv6`). |
| `boot_config` | Apply display-friendly defaults for Pi 4/CM4/400 and Pi 5/CM5/500(+) firmware (skips HDMI hotplug/audio on headless setups). |
| `libliftoff` | Ensure vc4 KMS overlays disable liftoff to curb compositor glitches. |
| `thermal_thresholds` † | Set firmware thermal limits — `--temp-limit`, `--temp-soft-limit`, `--initial-turbo`. |
| `oc_conservative` † | Overclock per model — Pi 5/CM5/500/500+ to 2.8 GHz, Pi 4/CM4/400/3/Zero 2 firmware-safe clocks (`--overclock-conservative`). |
| `underclock` † | Apply a low-power underclock profile and disable the `performance` governor unit (conflicts with `--overclock-conservative`) (`--underclock`). |
| `pi5_fan` † | Pi 5 / CM5 PWM fan curve presets (`quiet`, `balanced`, `aggressive`) via `dtparam=fan_temp*` (`--pi5-fan-profile`, `--pi5-fan-mode`); skipped on fanless Pi 500/500+. |
| `pcie_gen3` † | Enable Pi 5 / CM5 / Pi 500+ PCIe Gen 3 (`dtparam=pciex1`, `dtparam=pciex1_gen=3`) for faster NVMe HATs — unofficial (`--pcie-gen3`). |
| `pcie_compat` † | Pi 5 / CM5 / Pi 500+: apply PCIe device compatibility overlays (`pciex1-compat-pi5,no-mip`, `pcie-32bit-dma-pi5`) (`--pcie-compat`). |
| `pi5_4k_pages` † | Pi 5 family: switch to 4KB kernel pages (`kernel=kernel8.img`) for jemalloc, container, and PCIe driver compatibility (`--pi5-4k-pages`). |
| `pi5_rtc_battery` † | Pi 5 family: enable 3.0V RTC battery trickle charge (`dtparam=rtc_bbat_vchg=3000000`; rechargeable ML2020 only) (`--pi5-rtc-charge`). |
| `pi5_power_override` † | Pi 5 family: set EEPROM `PSU_MAX_CURRENT` (3000..5000 mA) or `usb_max_current_enable=1` for non-PD PSUs / PoE+ HATs (`--psu-max-current`, `--usb-max-current`). |
| `eeprom_config` | Tune bootloader EEPROM `SDRAM_BANKLOW` (Pi 5/CM5/500(+) → 1 when NUMA-ready, Pi 4/CM4/400 → 3) via shared EEPROM staging. |
| `watchdog` † | Enable hardware watchdog and wire systemd to feed it (`--enable-watchdog`). |
| `ssh_import` † | Import `authorized_keys` from GitHub/URL (`--ssh-import-github`, `--ssh-import-url`). |
| `secure_ssh` † | Harden SSH (`PermitRootLogin no`, `PermitEmptyPasswords no` via `01-pi-optimiser-hardening.conf`, preserving existing key-only policies, + fail2ban with `python3-systemd`; optional lockout-safe key-only auth) (`--secure-ssh`, `--ssh-key-only`). |
| `sudo_policy` † | Require sudo passwords or restore passwordless sudo (`--sudo-password-required`, `--sudo-passwordless`). |
| `ufw_firewall` † | Install UFW with deny-inbound + allow-outbound; auto-opens SSH, active VPN, and proxy ports (`--install-firewall`). |
| `sysctl_hardening` † | Apply kernel network and memory security hardening sysctl drop-in (uses loose `rp_filter=2` for VPN compatibility) (`--hardened-sysctl`). |
| `omniban` † | Install the omniban unified firewall/IDS ban manager (19 backends) from SHA-256-verified `arm64`/`amd64` GitHub Release binaries (`--install-omniban`); auto-detects installed ban backends. |
| `cli_bundle_modern` † | Install a modern CLI bundle — `ncdu`, `ripgrep`, `fd`, `bat`, `neovim` (`--install-cli-modern`). |
| `net_diag_bundle` † | Install network-diagnostic tools — `nmap`, `iperf3`, `tcpdump` (`--install-net-diag`). |
| `smartmontools` † | Monitor NVMe/SSD health with `smartmontools` + `smartd` (`--install-smartmontools`). |
| `docker` † | Install Docker Engine with JSON log rotation, optional memory cgroups (`--docker-cgroupv2`), and multi-arch buildx (`--install-docker`, `--docker-buildx-multiarch`). |
| `pi_connect` † | Install Raspberry Pi Connect for browser-based remote access; pair with `rpi-connect signin` (`--install-pi-connect`). |
| `hailo` † | Pi 5 / CM5 / Pi 500+: install the Hailo NPU driver stack with PCIe ID auto-detection (`--install-hailo`, optional `--hailo-hardware`). |
| `kiosk_monitor` † | Install the kiosk-monitor fullscreen Chromium/VLC watchdog (`--install-kiosk-monitor`); configure with `sudo kiosk-monitor --reconfig`. |
| `eeprom_refresh` † | Refresh bootloader EEPROM via `rpi-eeprom-update -a` (`--eeprom-update`). |
| `firmware_update` † | Run `rpi-update` non-interactively to pull the latest firmware (`--firmware-update`). |
| `power_off_halt` † | Pi 5 / Pi 500/500+: set `POWER_OFF_ON_HALT=1` and `WAKE_ON_GPIO=0` for ~0.01 W idle; skipped on CM5 (IO Board fan guard) and skip if HATs need 3V3 (`--power-off-halt`). |

† Runs only when the associated flag is supplied (or when explicitly disabling).

### Refresh Policies

Completed tasks stay completed until one of four things happens: you pass
`--force`, the task's source metadata version changes, a task-specific tracked
value changes, or the task has a refresh interval and is stale. `--status`
compares the task version in the current source (`CURRENT`) against the version
that last completed (`RAN`). On the next apply, active tasks with a version
mismatch rerun and record the new version on success. `--freeze-task <id>` pins
a task when you deliberately do not want that automatic source-version rerun.

Maintenance checks add one more path: if a refreshable task is still selected
and its refresh policy is due, `pi-optimiser` runs the task. Firmware tasks use
age/manual policies. Manual upstream installers use `always`, but their task
bodies perform a version check first and only update when the upstream version
is newer.

Defaults:

| Task | Default refresh | Why |
|------|-----------------|-----|
| `eeprom_refresh` | 30 days | Checks for bootloader EEPROM updates from Raspberry Pi. |
| `omniban` | always | Manual upstream installer; selected applies run `omniban update --check`, then `omniban update` only when newer. |
| `kiosk_monitor` | always | Manual upstream installer; selected applies compare local `--version` with upstream `SCRIPT_VERSION`, then run `--update` only when newer. |
| `firmware_update` | manual | `rpi-update` is cutting-edge firmware and should stay deliberate. |

Config example:

```yaml
refresh:
  default_min_days: ""
  tasks:
    eeprom_refresh: "30"
    omniban: "always"
    kiosk_monitor: "always"
    firmware_update: "manual"
```

Values can be `manual`, `always`, `0` as an alias for `always`, or an integer
day count from 1 to 3650. The TUI has a Refresh policies panel for the same
settings. The remaining tasks are one-time configuration, repo-managed package
installation that is kept current by `full_upgrade`, remote config fetches that
rerun when explicitly requested, or systemd timer setup (`fstrim`, unattended
upgrades), so they are not time-refreshed by default. `full_upgrade` is separate
from refresh policy: it is marked `always_run`.

### Overclock Profiles
| Model | Profile Applied | Notes |
|-------|-----------------|-------|
| Pi 5 / CM5 / Pi 500 / Pi 500+ | `over_voltage_delta=30000`, `arm_freq=2800`, `gpu_freq=950` | 2.8 GHz A76 with +30 mV DVFS delta. Requires healthy power (checked in preflight) and solid cooling (note: Pi 500/500+ are passively cooled). |
| Pi 4 / CM4 | `arm_freq=1750`, `gpu_freq=600` | |
| Pi 400 | `arm_freq=2000`, `gpu_freq=600` | Matches official 2 GHz support. |
| Pi 3 | `arm_freq=1400`, `gpu_freq=500` | |
| Pi Zero 2 | `arm_freq=1200`, `gpu_freq=500` | |

If preflight detects undervoltage or throttling, the overclock, Pi 5 power override, EEPROM, and firmware-update tasks are skipped automatically.

### EEPROM SDRAM & Shared Staging
`eeprom_config` stages `SDRAM_BANKLOW` on Raspberry Pi bootloader EEPROMs via a shared staging helper so multiple EEPROM tasks in the same run (`eeprom_config`, `nvme_boot`, `pi5_power_override`, `power_off_halt`) compose cleanly instead of overwriting one another:

| Model | `SDRAM_BANKLOW` |
|-------|-----------------|
| Pi 5 / CM5 / Pi 500 / Pi 500+ | `1` (when kernel NUMA support is present) |
| Pi 4 / CM4 / Pi 400 | `3` |

The previous EEPROM configuration is backed up under `/etc/pi-optimiser/eeprom/boot.conf.*.bak` before changes are staged. Reboot to activate.

### Firmware Update (`--firmware-update`)
Runs `SKIP_WARNING=1 yes y | rpi-update` so the updater skips every `y/N` prompt and pulls the latest firmware branch. A reboot is required for the new firmware to take effect. Skipped automatically if preflight detects power/thermal blockers or the network is unreachable.

### SSH Hardening (`--secure-ssh`, `--ssh-key-only`)
- Writes `/etc/ssh/sshd_config.d/01-pi-optimiser-hardening.conf` (first-match-wins precedence over `50-cloud-init.conf`), setting `PermitRootLogin no` and `PermitEmptyPasswords no` while omitting `PasswordAuthentication yes` so any existing key-only SSH policy is preserved.
- Adding `--ssh-key-only` (implies `--secure-ssh`) verifies at least one valid SSH2 public key in the target user's `~/.ssh/authorized_keys` (enforcing OpenSSH `StrictModes` ownership/permission checks and symlink refusal) before disabling password authentication (`PasswordAuthentication no`, `PubkeyAuthentication yes`, `MaxAuthTries 3`, `X11Forwarding no`).
- Disables keyboard-interactive auth and ensures PAM stays enabled.
- Installs `fail2ban` + `python3-systemd` with a systemd-backed `sshd` jail (5 retries, 10-minute ban) on the effective SSH port.
- Validates with `sshd -t`, reloads the `ssh` service, and enables `fail2ban.service`.

## Hardware & Safety Checks
Before tasks run, the script:
1. Captures granular model (Pi 5, CM5, Pi 500, Pi 500+, Pi 4, CM4, Pi 400, Pi 3, Pi Zero 2), firmware, RAM size, boot device, kernel, page size, and NUMA nodes.
2. Parses `vcgencmd get_throttled` and temperature readings, logging warnings or blockers. On Pi 5 family boards, `--report` and Prometheus textfile metrics also surface read-only PMIC power telemetry (`vcgencmd pmic_read_adc`: estimated total rail power in watts, `EXT5V` rail voltage, and `BATT` RTC voltage).
3. Ensures the root filesystem has ≥512 MB free.
4. Tests network reachability (Google DNS and Cloudflare) to warn about package installs.

Power/thermal blockers skip safety-sensitive tasks (e.g., display tweaks and overclocking).


## Concurrency

A single `flock` at `/run/pi-optimiser/lock` (inside a root-owned `0700`
directory, falling back to `/etc/pi-optimiser/.lock`) serialises runs.
Two sudo invocations (e.g. a human triggering `--update` while the
daily timer fires) can't race on `state.json`, the backup journals,
or `config-optimisations.json`. The second invocation exits with a
clear error if it can't acquire the lock.

## Security posture

- **Self-update is opt-in.** `pi-optimiser` never reaches out to the
  network unless you pass `--update`, `--check-update`, or install
  the optional daily timer via `--enable-update-timer`. The daily
  update unit runs with `ProtectSystem=strict`, `RuntimeDirectory=pi-optimiser`,
  and scoped `ReadWritePaths`.
- **Update integrity.** Tarballs and bundles are fetched over HTTPS with
  `curl -q -fsSL` (system CA bundle). Verified tag installs run the
  SHA-256-verified standalone bundle directly without executing an
  unverified tarball. The staged tree's entry script is run through
  `bash -n` before the atomic `current` symlink flip, so syntactically-broken
  updates can't land. Opt-in minisign verification (`--require-signature`)
  verifies the complete release bundle or tarball before extraction —
  users who want stricter verification can sign releases with their own key.
  There is no official signing pipeline: for a single-maintainer
  project the signing key and the GitHub credentials share a blast
  radius, and TLS + pinned-tag + SHA-256 matches the trust posture
  of every other `curl | bash` installer on the internet.
- **Config file safety.** Values from `/etc/pi-optimiser/config.yaml`
  (and any `--config <path>`) are validated and `shlex.quote()`-ed in the
  Python emitter before the bash eval; saved configs are written atomically
  with mode `0600`. A malicious YAML cannot execute arbitrary shell as root.
- **Snapshot restore.** `--restore <tarball>` fails closed and refuses
  archives containing absolute paths, `..` traversal, out-of-scope targets,
  hardlinks, device/FIFO nodes, SUID/SGID bits, or escaping symlinks.
- **State file permissions & symlink hardening.** `/etc/pi-optimiser/snapshots`
  and `/etc/pi-optimiser/backups` are `0700`. Backups for non-root-owned
  paths are isolated under `/etc/pi-optimiser/backups/files/` (`0600`), and
  root edits to user-owned files (`labwc`, `authorized_keys`, undo, metrics)
  drop privileges and traverse via `O_NOFOLLOW` directory file descriptors.
- **Trust model.** When you pass `--update`, you are asking
  pi-optimiser to run code fetched from the GitHub repo. That's the
  same trust posture as any `curl | sudo bash` installer. Pin
  `PI_OPTIMISER_REF=v9.0.1` in your environment to freeze the ref,
  or never enable the update timer.

## Project Layout
From 8.0 onwards the tree is:

```
pi-optimiser.sh            Entry script
lib/MANIFEST               Task execution order
lib/util/*.sh              Shared helpers (15 modules)
lib/tasks/*.sh             One file per task (68 tasks)
lib/features/*.sh          Framework features (profiles, report, snapshot,
                           undo, install, update, completion, metrics,
                           watch, diff)
```

Task IDs are stable and map to `run_<id>` entry functions. Each task
file starts with a `# >>> pi-task ... # <<< pi-task` metadata fence
and calls `pi_task_register` at source time.

State lives at `/etc/pi-optimiser/state.json` with a schema integer at
`/etc/pi-optimiser/state.schema` (currently `2`). The script migrates
pre-8.0 pipe-CSV state automatically on first run and archives the
legacy file at `state.pi-optimiser.v1.bak`. Per-task versions are
recorded next to each completion marker so `--status` can show when a
task's code has moved on since it last ran.

### 9.0 Flags (self-update + TUI)
- `--update` — pull the latest commit on the configured ref (default
  `master`, override with `PI_OPTIMISER_REF=vX.Y.Z`) via the GitHub
  tarball API, verify with `bash -n`, stage, atomic-swap `current`.
- `--check-update` — print installed SHA vs remote SHA without mutating
  anything; honours `--output json`.
- `--enable-update-timer` / `--disable-update-timer` — opt-in daily
  systemd timer that runs `pi-optimiser --update --yes --no-tui` with
  6h `RandomizedDelaySec`.
- `--require-signature` — bail out of `--update` unless the release
  tarball carries a matching `minisign` signature (verifier is shipped;
  signing infrastructure is opt-in and not yet the default).
- `--tui` / `--no-tui` — force or suppress the `whiptail` menu.
  Default: TUI launches when invoked on a TTY with no action flags.
- `--config <path>` — read a YAML config file before parsing CLI flags.
  CLI flags still override individual keys. The TUI's **Apply** button
  saves to `/etc/pi-optimiser/config.yaml`, which every non-TUI run
  reads automatically.

Self-update never runs implicitly — `sudo pi-optimiser` never touches
the internet unless you pass `--update` or the timer is enabled.

### 8.0 Flags
- `--profile {kiosk,server,desktop,headless-iot}` — curated flag bundles.
- `--report` — human-readable or `--output json` state dump.
- `--snapshot` — tars `/etc/fstab`, boot config, sysctl, limits, sshd, etc. to `/etc/pi-optimiser/snapshots/<ts>.tgz`.
- `--restore <tarball>` — reverse of `--snapshot` (confirms unless `--yes`).
- `--undo <task>` — rolls back files captured during that task's last run using the journal at `/etc/pi-optimiser/backups/<task>.json`.
- `--output {text,json}` — applies to `--status`, `--report`, `--check-update`, `--list-profiles`, and `--show-config`.
- `--yes` / `-y` / `--non-interactive` — bypass confirmation prompts.

The main script sources every file in `lib/util/`, `lib/tasks/`, and
`lib/features/` at startup. Downloads must keep these directories
together; the entry script fails fast with an explanatory error if any
expected module is missing. A release bundle that inlines everything
into a single file ships via the GitHub release page for users who
prefer `curl | sudo bash`.

## Compatibility Notes
- Designed for Raspberry Pi OS with systemd (Bookworm and Trixie+), including Trixie's `rpi-swap`, `labwc` Wayland compositor, and RAM-scaled `tmp.mount`. Works on Desktop or Lite images.
- Optimised and tested on Pi 5, CM5, Pi 500, Pi 500+, Pi 4, CM4, Pi 400, Pi 3, and Pi Zero 2. Earlier models run most tasks with model-specific hardware tasks skipped automatically.
- Requires Bash 4+ (Pi OS ships with Bash 5). Run as `root` or via `sudo`.

## Logging & Rollback
- State: `/etc/pi-optimiser/state.json` stores per-task completion records and schema version.
- Backups: original files gain `.pi-optimiser.YYYYMMDDHHMMSS` suffixes, with per-task journals under `/etc/pi-optimiser/backups/`.
- Config snapshots: `--snapshot` writes tarballs under `/etc/pi-optimiser/snapshots/`.
- Config log: `/var/log/pi-optimiser.log` records actions when persistent logging is enabled on the system.

Use `--undo <task>` for task-level rollback, or `--snapshot` / `--restore <archive>` for broader config recovery.

## Troubleshooting
- **Menu did not appear**: run `sudo pi-optimiser --tui`. The guided UI needs an interactive TTY plus `whiptail`; otherwise the tool falls back to CLI mode.
- **Dry run first** on systems you care about: `sudo ./pi-optimiser.sh --dry-run`.
- **SSH access**: after enabling `--secure-ssh`, ensure key-based auth is in place. Root login via SSH is blocked.
- **Tailscale**: run `sudo tailscale up` manually after installation to join your network.
- **Docker**: a reboot is recommended to load the cgroup hierarchy cleanly if installing Docker.
- **omniban**: no configuration needed — run `sudo omniban` for the TUI or `omniban --help` for the CLI once installed.
- **kiosk-monitor**: set the screen URL/mode after install with `sudo kiosk-monitor --reconfig` (or edit `/etc/kiosk-monitor/kiosk-monitor.conf` and `sudo systemctl restart kiosk-monitor`).

## FAQ
- **Will pi-optimiser reboot or halt my Pi on its own?** No, not by default. If you pass `--reboot`, it will restart only when a reboot-required task ran in that same invocation. It does not halt or power off the system automatically.
- **Do I need to write a config file by hand?** No. The TUI generates `/etc/pi-optimiser/config.yaml` when you hit **Apply**, and you can reuse that file later with `--no-tui`.
- **Can I roll changes back?** Yes. Use `--undo <task>` for task-level rollback, or `--snapshot` and `--restore <archive>` for broader config recovery.
- **Does it work on Raspberry Pi OS Desktop and Lite?** Yes. The project is designed for Raspberry Pi OS with systemd on both desktop and headless images.

## Visual Assets

The repo now ships real captures from the current `whiptail` flow:
- `docs/media/main-menu.png`
- `docs/media/welcome-screen.png`
- `docs/media/security-checklist.png`
- `docs/media/values-form.png`
- `docs/media/pi-optimiser-demo.gif`

Supporting screens:

![pi-optimiser welcome screen](docs/media/welcome-screen.png)

![pi-optimiser security checklist](docs/media/security-checklist.png)

![pi-optimiser values screen](docs/media/values-form.png)

To refresh or replace the assets, follow [docs/media-plan.md](docs/media-plan.md).
