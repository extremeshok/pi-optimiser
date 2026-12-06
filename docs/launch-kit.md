# pi-optimiser Launch Kit

Ready-to-publish community announcements, awesome-list PR draft, and technical blog post for `pi-optimiser` (`v9.8.0`). Every section is written in plain technical language with exact flags, paths, and real Raspberry Pi OS (Bookworm and Trixie) behavior.

Before posting, verify:
- GitHub release `v9.8.0` is published with `pi-optimiser_9.8.0_all.deb` and `pi-optimiser-9.8.0.sh` attached.
- GitHub Pages is live at `https://extremeshok.github.io/pi-optimiser/`.

---

## 1. Show HN

**Submission Title:**
```text
Show HN: pi-optimiser – Menu-driven Raspberry Pi OS (Trixie/Pi 5) tuning with --diff and --undo
```

**Submission URL:**
```text
https://github.com/extremeshok/pi-optimiser
```

**Author Comment (paste immediately after submitting):**

I built pi-optimiser because I kept repeating the same 20-step post-install shell checklist on every fresh Raspberry Pi OS image, but I did not want to switch away from stock Raspberry Pi OS to a separate distribution or maintain a full Ansible inventory for a handful of boards. Running `sudo pi-optimiser` opens a guided `whiptail` TUI with four built-in profiles (`server`, `kiosk`, `desktop`, `headless-iot`) and 68 idempotent, versioned tasks; selecting Apply saves `/etc/pi-optimiser/config.yaml` so the exact same configuration can be replayed non-interactively across a fleet. Before mutating anything, you can inspect live telemetry with `--report`, generate real unified `diff -u` previews of `/boot/firmware/config.txt` and `cmdline.txt` via `--diff`, snapshot system configs with `--snapshot`/`--restore`, or roll back any individual task through its per-task JSON backup journal using `--undo <task>`.

Most of the recent work went into keeping up with real Raspberry Pi OS Trixie (Debian 13) and Pi 5 hardware quirks rather than carrying forward stale Bookworm/X11 assumptions. On Trixie, `dphys-swapfile` is gone in favor of `rpi-swap`, so ZRAM sizing goes into `/etc/rpi/swap.conf.d/` while compression algorithm overrides go into `/etc/systemd/zram-generator.conf.d/`, and Trixie's RAM-scaled `tmp.mount` is preserved instead of overwritten with a fixed 200 MB `/etc/fstab` cap. Display blanking comments out `swayidle` in Wayland `labwc` autostart files (dropping privileges and refusing symlinks) rather than assuming LightDM. On Pi 5 family boards, `--pi5-4k-pages` verifies `/boot/firmware/kernel8.img` exists before switching off the default 16KB `kernel_2712.img` for jemalloc/container workloads; `--nvme-boot` stages `BOOT_ORDER=0xf416` and `PCIE_PROBE=1` through a shared EEPROM staging layer so multiple EEPROM tasks compose cleanly; `--power-off-halt` cuts shutdown draw to ~0.01 W on Pi 5/500 but automatically skips Compute Module 5 because cutting 3V3 leaves the CM5 IO Board PWM fan floating at 100% while powered off; and `--report` plus Prometheus textfile metrics parse live PMIC watts from `vcgencmd pmic_read_adc`. The whole project is Bash 4+ and standard-library Python 3 only, passes ShellCheck at `--severity=warning`, runs a Docker integration harness against both Bookworm and Trixie, and ships as a native `.deb`, a self-updating install tree, or a standalone single-file bundle.

There is also a zero-dependency browser-based Interactive Command & Config Builder at https://extremeshok.github.io/pi-optimiser/ where you can pick your Pi model, see which flags are hardware-gated, preview the read-only `--report` and `--diff` commands, and export a ready-to-use `config.yaml` before touching your board. Repo: https://github.com/extremeshok/pi-optimiser — I would especially appreciate feedback from anyone testing on Pi 500+, CM5, or quirky third-party NVMe HATs.

---

## 2. r/raspberry_pi

**Title:**
```text
pi-optimiser v9.8.0: Keep stock Raspberry Pi OS (Bookworm & Trixie) while automating setup with a menu, --diff previews, and --undo
```

**Body:**

If you prefer staying on stock Raspberry Pi OS (Desktop or Lite) instead of flashing a custom distro, I maintain an open-source (MIT) post-install tool called **pi-optimiser** that turns the usual fresh-install setup into a single guided menu.

Instead of copying random forum snippets and editing `/boot/firmware/config.txt` by hand, you install it (now available as a standard `.deb` package as well as a one-liner or single-file bundle) and run `sudo pi-optimiser` to walk through Storage, System, Network, Security, Packages, and Firmware checklists.

### What makes it safer than ad-hoc scripts

- **Read-only inspection first**: `sudo pi-optimiser --report` prints hardware model, kernel page size (16K vs 4K), NUMA nodes, throttling status, CPU governor, ZRAM/swap, and live Pi 5 PMIC power draw in watts without changing a single file.
- **Exact boot-file previews**: `sudo pi-optimiser --diff --profile server` outputs a real `diff -u` of every proposed `/boot/firmware/config.txt` and `cmdline.txt` change with zero disk writes.
- **Per-task rollback and snapshots**: Every modified file gets backed up and recorded in a per-task JSON journal so `sudo pi-optimiser --undo <task>` reverts cleanly. Full config snapshots are available via `--snapshot` and `--restore <archive>`.
- **Built for Bookworm and Trixie**: Handles Debian 13 (Trixie) changes cleanly, including `rpi-swap` (instead of `dphys-swapfile`), Wayland `labwc` screen blanking (`swayidle`), and keeping Trixie's RAM-scaled `/tmp` tmpfs intact.
- **Repeatable config**: Hitting Apply in the TUI saves `/etc/pi-optimiser/config.yaml`, which you can reuse on your next Pi with `sudo pi-optimiser --no-tui --config /etc/pi-optimiser/config.yaml --yes`.

### Try it visually in your browser first

If you want to see what flags or `config.yaml` fit your board (Pi 5, Pi 500+, CM5, Pi 4, Pi 3, or Pi Zero 2) before installing anything, there is a static, zero-dependency **Interactive Command & Config Builder**:

https://extremeshok.github.io/pi-optimiser/

### Install via `.deb` (or one-liner)

```bash
curl -fsSLO https://github.com/extremeshok/pi-optimiser/releases/latest/download/pi-optimiser_9.8.0_all.deb
sudo apt install ./pi-optimiser_9.8.0_all.deb

# Read-only hardware report (makes zero changes)
sudo pi-optimiser --report

# Launch the guided menu
sudo pi-optimiser
```

GitHub repository: https://github.com/extremeshok/pi-optimiser

Happy to answer questions or hear what Pi OS Trixie / Pi 5 tweaks you think are still missing.

---

## 3. r/homelab

**Title:**
```text
Automating Raspberry Pi 5 / Trixie homelab nodes on stock Pi OS: NVMe boot, 4K pages, Docker cgroups, Tailscale UDP GRO, PMIC metrics, and config.yaml
```

**Body:**

For anyone running Raspberry Pi 5, CM5, or Pi 4 nodes in a homelab rack on stock Raspberry Pi OS (Bookworm or Debian 13 Trixie), I just released **pi-optimiser v9.8.0** (MIT, Bash 4+ and Python 3 only, no Ruby/Go/Node runtime, ships as a `.deb` or single-file bundle).

The goal is repeatable, auditable node provisioning on stock Pi OS without having to maintain custom Ansible playbooks every time Raspberry Pi OS changes swap, Wayland, or EEPROM conventions.

### Homelab and Pi 5 features in v9.8.0

- **NVMe boot and PCIe HAT stability**: `--nvme-boot` stages `BOOT_ORDER=0xf416` (NVMe -> SD -> USB -> retry), `PCIE_PROBE=1` (for non-HAT+ adapters lacking an ID EEPROM), and `dtparam=pciex1` under `[pi5]`. All EEPROM tasks (`eeprom_config`, `nvme_boot`, `pi5_power_override`, `power_off_halt`) go through a shared staging helper so they compose instead of clobbering each other. Optional `--pcie-gen3`, `--nvme-tune` (disables APST), `--pcie-no-aspm` (`dtparam=pciex1_no_l0s=on` + `pcie_aspm=off`), and `--pcie-compat no-mip,32bit-dma` cover finicky M.2 boards.
- **4KB kernel pages for containers and databases**: Pi 5 defaults to 16KB pages (`kernel_2712.img`), which trips up jemalloc builds like Redis, Valkey, MongoDB, ClickHouse, and certain container images. `--pi5-4k-pages` verifies `/boot/firmware/kernel8.img` exists on disk first, then sets `kernel=kernel8.img` under `[pi5]`.
- **Docker ready for production**: `--install-docker` adds non-destructive `json-file` log rotation (`10m` x 3, preserving any existing `log-driver`), `--docker-cgroupv2` appends `cgroup_enable=memory cgroup_memory=1` to `cmdline.txt` for `docker stats` and memory limits, and `--docker-buildx-multiarch` installs Debian-signed `qemu-user` + `qemu-user-binfmt` on Trixie (`qemu-user-static` + `binfmt-support` on Bookworm).
- **Tailscale subnet/exit router offload**: `--tailscale-router-tune` enables IP forwarding and persists `ethtool -K <dev> rx-udp-gro-forwarding on rx-gro-list off` via both a NetworkManager dispatcher hook and a hardened systemd oneshot unit.
- **Prometheus PMIC watt telemetry**: Installs `prometheus-node-exporter` on `:9100` (`--install-node-exporter`) and atomically emits a textfile `.prom` with per-task state, reboot-required gauge, and live Pi 5 PMIC readings (`pi_optimiser_pmic_power_watts`, `pi_optimiser_pmic_ext5v_volts`, `pi_optimiser_pmic_batt_volts`).
- **Lockout-safe hardening**: `--secure-ssh` writes a first-match-wins `01-pi-optimiser-hardening.conf` (ahead of `50-cloud-init.conf`), validates with `sshd -t`, and enables `fail2ban` with `python3-systemd`. Adding `--ssh-key-only` enforces OpenSSH `StrictModes` and validates an SSH2 key blob in `~/.ssh/authorized_keys` before disabling password auth. `--install-firewall` configures UFW deny-in/allow-out while resolving the effective SSH port and active `tailscale0`/`wg*`/proxy interfaces. `--install-omniban` installs SHA-256-verified `omniban` binaries for unified ban management across 19 backends (fail2ban, CrowdSec, UFW, nftables, etc.).
- **Inspect and preview before applying**: `--report` (text or `--output json`), `--diff` (real unified diffs of `config.txt`/`cmdline.txt`), `--dry-run`, `--snapshot`/`--restore`, and per-task `--undo <task>`.

### Repeatable `/etc/pi-optimiser/config.yaml`

You can build a fleet config interactively in the terminal (`sudo pi-optimiser`) or in the browser-based **Interactive Command & Config Builder** (https://extremeshok.github.io/pi-optimiser/), then apply it across nodes:

```yaml
version: 1
profile: server
integrations:
  tailscale: true
  tailscale_router_tune: true
  docker:
    enabled: true
    cgroup_v2: true
  zram:
    enabled: true
    algo: zstd
  node_exporter: true
  smartmontools: true
  omniban: true
hardware:
  pi5_4k_pages: true
  pi5_fan_profile: true
  pi5_fan_mode: "balanced"
  disable_leds: true
storage:
  nvme_boot: true
security:
  secure_ssh: true
  ssh_key_only: true
  firewall: true
  hardened_sysctl: true
system:
  earlyoom: true
```

Preview and apply:

```bash
curl -fsSLO https://github.com/extremeshok/pi-optimiser/releases/latest/download/pi-optimiser_9.8.0_all.deb
sudo apt install ./pi-optimiser_9.8.0_all.deb

sudo pi-optimiser --validate-config /etc/pi-optimiser/config.yaml
sudo pi-optimiser --diff --config /etc/pi-optimiser/config.yaml
sudo pi-optimiser --no-tui --config /etc/pi-optimiser/config.yaml --yes
```

Repo: https://github.com/extremeshok/pi-optimiser
Builder: https://extremeshok.github.io/pi-optimiser/

---

## 4. r/selfhosted

**Title:**
```text
pi-optimiser v9.8.0: Keeping self-hosted Raspberry Pis reliable on stock Pi OS (SD/NVMe longevity, earlyoom, Docker log caps, unattended updates, and --undo)
```

**Body:**

Most self-hosted Raspberry Pi outages come down to the same handful of avoidable causes: SD cards worn out by logs and swap, a runaway container freezing SSH/Tailscale in OOM thrashing, unbounded Docker container logs filling `/`, stale security packages, or a manual edit to `/boot/firmware/config.txt` that is hard to unwind.

I maintain **pi-optimiser** (MIT, open source) to handle those fundamentals cleanly on stock **Raspberry Pi OS (Bookworm and Debian 13 Trixie)** with a guided menu, declarative `config.yaml`, and built-in rollback.

### Reliability and longevity defaults for self-hosted boxes

- **Storage longevity (SD and NVMe)**: Adds `noatime` and `commit=60` to `/`, enables `fstrim.timer`, keeps systemd journald in RAM (50 MB cap), moves `/var/log` to tmpfs (recreating directory ownership/permissions via tmpfiles), preserves Trixie's RAM-scaled `/tmp` `tmp.mount`, disables disk swap (`rpi-swap` on Trixie, `dphys-swapfile` on Bookworm), and supports compressed ZRAM swap (`--install-zram`, `lz4` or `zstd`) plus `smartmontools`/`smartd`.
- **OOM freeze protection without losing remote access**: `--install-earlyoom` installs `earlyoom` configured with `-r 60 -m 5 -s 10 --avoid ^(sshd|sshd-session|systemd|tailscaled)$` (including `sshd-session` for Debian 13's OpenSSH 9.8+), so a leaking container is terminated cleanly before the Pi stops answering SSH or Tailscale.
- **Docker log rotation by default**: `--install-docker` writes `json-file` log rotation (`max-size: 10m`, `max-file: 3`) into `/etc/docker/daemon.json` only if you have not already configured your own `log-driver`, plus optional `--docker-cgroupv2` memory cgroups.
- **Security-only unattended refreshes**: Configures `unattended-upgrades` on a 6-hour systemd timer with `ExecStartPre=-/usr/bin/apt-get update -qq` and a 30-minute randomized delay, with automatic reboots disabled so services do not disappear unexpectedly.
- **Firewall and unified ban management**: `--secure-ssh` (with lockout-checked `--ssh-key-only`), `--install-firewall` (UFW auto-opening your live SSH port and active Tailscale/WireGuard interfaces), and `--install-omniban` (SHA-256-verified static binary that manages bans across 19 backends including fail2ban, CrowdSec, UFW, and nftables).
- **Safe preview and rollback**: Run `sudo pi-optimiser --report` or `sudo pi-optimiser --diff --profile server` first (strictly read-only). Every task journals the files it creates or edits so `sudo pi-optimiser --undo <task>` rolls back individual changes, and `--snapshot` / `--restore` handles full config archives.

### Quick start (`.deb` package)

```bash
curl -fsSLO https://github.com/extremeshok/pi-optimiser/releases/latest/download/pi-optimiser_9.8.0_all.deb
sudo apt install ./pi-optimiser_9.8.0_all.deb

# Inspect current state (read-only)
sudo pi-optimiser --report

# Preview boot-file changes before applying
sudo pi-optimiser --diff --profile server --install-docker --install-earlyoom
```

- GitHub: https://github.com/extremeshok/pi-optimiser
- Interactive Command & Config Builder (preview flags and `config.yaml` in browser): https://extremeshok.github.io/pi-optimiser/

---

## 5. Official Raspberry Pi Forums (General Discussion / Projects)

**Target Board:** General Discussion or Projects (`https://forums.raspberrypi.com`)

**Subject:**
```text
pi-optimiser v9.8.0 - Menu-driven Raspberry Pi OS (Bookworm/Trixie) setup & tuning tool (seeking Pi 500+, CM5, Zero 2 W test reports)
```

**Post Body:**

Hello everyone,

I have been maintaining **pi-optimiser** (MIT licensed, Bash 4+ and Python 3 only) as a post-install configuration, tuning, and hardening tool for stock **Raspberry Pi OS (Bookworm and Debian 13 Trixie, Desktop and Lite)**.

Running `sudo pi-optimiser` opens a `whiptail` menu grouped by category (Storage, System, Network, Security, Packages, Firmware) with four starting profiles (`server`, `desktop`, `kiosk`, `headless-iot`). Choosing Apply writes `/etc/pi-optimiser/config.yaml` for repeatable non-interactive runs. Everything is also accessible via CLI flags, with read-only inspection (`--report`, `--self-test`), unified boot-file previews (`--diff`), full config snapshots (`--snapshot` / `--restore`), and per-task rollback (`--undo <task>`).

Recent releases (up to `v9.8.0`) added full Raspberry Pi OS Trixie and Pi 5 family support:
- `rpi-swap` drop-ins (`/etc/rpi/swap.conf.d/` + `/etc/systemd/zram-generator.conf.d/`) alongside Bookworm `dphys-swapfile` support
- Wayland `labwc` screen blanking (`swayidle`) alongside LightDM fallback
- Preserving Trixie's RAM-scaled `tmp.mount`
- Pi 5 4KB kernel page switching (`kernel=kernel8.img`), NVMe boot order (`BOOT_ORDER=0xf416`, `PCIE_PROBE=1`), PCIe Gen 3 / ASPM / compatibility overlays, PWM fan curves, rechargeable ML2020 RTC battery charge, and read-only PMIC power telemetry (`vcgencmd pmic_read_adc`)
- Hardware safety guards: skips PWM fan profiles on fanless Pi 500/500+, skips PCIe/NVMe tasks on base Pi 500, skips `gpu_mem` splits on Pi 5, and skips `POWER_OFF_ON_HALT=1` on Compute Module 5 (to avoid the CM5 IO Board PWM fan floating at 100% on shutdown)
- Native Debian `.deb` packages attached to GitHub Releases alongside the standalone bundle and one-liner installer

**Hardware test reports requested**

If anyone has a **Raspberry Pi 500+**, **Compute Module 5 (CM5)**, or **Pi Zero 2 W** running Bookworm or Trixie and has two minutes to spare, I would really appreciate read-only test output (zero files modified):

```bash
curl -fsSLO https://github.com/extremeshok/pi-optimiser/releases/latest/download/pi-optimiser_9.8.0_all.deb
sudo apt install ./pi-optimiser_9.8.0_all.deb

sudo pi-optimiser --report
sudo pi-optimiser --self-test
```

Posting the `--report` / `--self-test` output in this thread or on GitHub Discussions helps verify model detection, EEPROM/PCIe precondition gates, and PMIC telemetry across every board revision.

- Repository: https://github.com/extremeshok/pi-optimiser
- Interactive Command & Config Builder: https://extremeshok.github.io/pi-optimiser/
- Discussions / hardware reports: https://github.com/extremeshok/pi-optimiser/discussions

Thanks in advance for any testing or feedback.

---

## 6. `thibmaek/awesome-raspberry-pi` Pull Request Draft

**Target Repository:** `https://github.com/thibmaek/awesome-raspberry-pi`
**Target File:** `README.md`
**Target Section:** `## Tools` (insert in alphabetical order under `P`, confirming current section heading and alphabetical sorting against upstream `master` before opening the PR)

**Single-Line Markdown Entry:**
```markdown
- [pi-optimiser](https://github.com/extremeshok/pi-optimiser) - Menu-driven Raspberry Pi OS (Bookworm/Trixie) tuning, hardening, and post-install automation with unified `--diff` previews, snapshots, and per-task `--undo`.
```

**Pull Request Title:**
```text
Add pi-optimiser to Tools
```

**Pull Request Body:**
```markdown
Adds [pi-optimiser](https://github.com/extremeshok/pi-optimiser) under `Tools`.

- **What it does:** Menu-driven (`whiptail` TUI) and CLI/YAML post-install setup, tuning, and hardening tool for stock Raspberry Pi OS (Bookworm & Trixie, Desktop and Lite) covering Pi 5, CM5, Pi 500+, Pi 4, Pi 3, and Pi Zero 2.
- **Why it fits:** Actively maintained MIT-licensed project with zero non-standard runtime dependencies (Bash 4+ and Python 3), CI-tested across Debian Bookworm and Trixie, native `.deb` and single-file release bundles, read-only `--report` and unified `--diff` previews, and per-task `--undo` rollback.
- **Formatting checked:** Single-line entry, concise objective description, alphabetical placement.
```

---

## 7. SEO Technical Blog Post for `extremeshok.com`

````markdown
---
title: "The Raspberry Pi 5 and Debian 13 (Trixie) Post-Install Checklist: rpi-swap, 4K Pages, NVMe Boot, CM5 Fans, and Safe Hardening"
slug: "raspberry-pi-5-debian-13-trixie-post-install-checklist"
description: "A practical, technical post-install checklist for Raspberry Pi 5, CM5, and Pi 500+ on Raspberry Pi OS Debian 13 (Trixie): rpi-swap ZRAM, 4KB kernel pages, NVMe boot EEPROM settings, CM5 fan float safety, Wayland labwc blanking, and lockout-safe SSH/UFW hardening."
tags:
  - raspberry-pi
  - raspberry-pi-5
  - debian-trixie
  - linux-hardening
  - homelab
  - nvme
---

# The Raspberry Pi 5 and Debian 13 (Trixie) Post-Install Checklist: rpi-swap, 4K Pages, NVMe Boot, CM5 Fans, and Safe Hardening

Many Raspberry Pi setup guides still assume Debian 12 (Bookworm), `dphys-swapfile`, X11 with LightDM, and Pi 4 boot parameters. Running those old recipes on a **Raspberry Pi 5**, **Compute Module 5 (CM5)**, or **Pi 500+** with **Raspberry Pi OS Debian 13 (Trixie)** ranges from silent no-ops to real regressions: shrunk `/tmp` mounts, broken containers under 16KB memory pages, non-HAT+ NVMe adapters failing to boot, or a CM5 fan spinning at 100% while powered off.

This checklist walks through each layer cleanly, explains *why* the underlying mechanism changed in Trixie and Pi 5, and gives both the manual commands and the automated way to preview and apply them safely with [pi-optimiser](https://github.com/extremeshok/pi-optimiser).

---

## 1. Capture a Read-Only Hardware Baseline First

Before editing boot configs or EEPROM settings, inspect what your board is actually running: kernel page size, NUMA topology, throttling history, and PMIC rail power.

```bash
# Model, kernel, and page size (16384 = 16KB default on Pi 5)
tr -d '\0' < /proc/device-tree/model; echo
uname -r
getconf PAGESIZE

# Active NUMA nodes (modern Pi 5 kernels expose 8 interleaved nodes)
ls -d /sys/devices/system/node/node[0-9]* 2>/dev/null | wc -l

# Thermal / undervoltage flags (0x0 means clean) and live temperature
vcgencmd get_throttled
vcgencmd measure_temp

# Pi 5 PMIC rail currents and voltages
vcgencmd pmic_read_adc
```

If `vcgencmd get_throttled` returns anything other than `0x0`, fix your power supply or cooling before applying overclocks, EEPROM overrides, or firmware updates.

With `pi-optimiser` installed, a single read-only command aggregates all of this — including computed total PMIC power in watts (`EXT5V` and `BATT` rails included):

```bash
sudo pi-optimiser --report
```

---

## 2. Swap, ZRAM, and `/tmp` on Debian 13 (Trixie): `rpi-swap` Replaces `dphys-swapfile`

### Why old swap tutorials silently fail on Trixie

Raspberry Pi OS Trixie replaced `dphys-swapfile` with `rpi-swap`, which generates early-boot ZRAM/swap configuration from `/etc/rpi/swap.conf` and drop-ins under `/etc/rpi/swap.conf.d/`. Editing `/etc/dphys-swapfile` does nothing on a clean Trixie image.

To disable swap cleanly on Trixie:

```bash
sudo mkdir -p /etc/rpi/swap.conf.d
sudo tee /etc/rpi/swap.conf.d/90-disable-swap.conf <<'EOF'
[Main]
Mechanism=none
EOF
```

If you want compressed **ZRAM swap** instead (ideal on 2 GB to 8 GB boards to avoid flash wear without risking abrupt OOM kills), there is a subtle Trixie detail: `rpi-swap` reads `FixedSizeMiB=` under `/etc/rpi/swap.conf.d/`, **not** `CompressionAlgorithm=`. To select `lz4` or `zstd`, place the size drop-in under `/etc/rpi/swap.conf.d/` and the compression algorithm override in a `zram-generator` drop-in that sorts after `rpi-swap`'s generated `80-rpi-enable.zram.conf`:

```bash
sudo mkdir -p /etc/rpi/swap.conf.d /etc/systemd/zram-generator.conf.d

sudo tee /etc/rpi/swap.conf.d/90-zram.conf <<'EOF'
[Main]
Mechanism=zram

[Zram]
FixedSizeMiB=2457
EOF

sudo tee /etc/systemd/zram-generator.conf.d/90-algo.conf <<'EOF'
[zram0]
compression-algorithm = zstd
EOF
```

Reboot for early-boot swap generator changes to take effect, then verify with `zramctl` and `swapon --show`.

When ZRAM is active, tune virtual memory sysctls for compressed RAM rather than spinning disk:

```ini
# /etc/sysctl.d/99-zram-tuning.conf
vm.swappiness = 60
vm.page-cluster = 0
```

Setting `vm.page-cluster = 0` disables multi-page swap readahead (helpful on sequential disks, pure overhead on random-access ZRAM), while `vm.swappiness = 60` lets the kernel compress cold anonymous pages earlier to keep file cache hot.

### Do not clobber Trixie's RAM-scaled `/tmp`

On Bookworm, mounting `/tmp` on tmpfs required adding a fixed-size line (commonly `size=200m`) to `/etc/fstab`. Debian 13 enables systemd's `tmp.mount` by default, sizing `/tmp` dynamically to 50% of RAM. Before appending an `/etc/fstab` line, check:

```bash
findmnt -n -o FSTYPE,SIZE /tmp
systemctl is-enabled tmp.mount
```

If `/tmp` is already `tmpfs`, leave `tmp.mount` intact rather than shrinking `/tmp` to 200 MB on an 8 GB or 16 GB Pi 5.

For the rest of your flash longevity baseline:
- Add `noatime,commit=60` to `/` in `/etc/fstab` (for ext3/ext4).
- Enable periodic SSD/NVMe TRIM with `sudo systemctl enable --now fstrim.timer`.
- Cap systemd journald in RAM (`Storage=volatile`, `RuntimeMaxUse=50M` in `/etc/systemd/journald.conf.d/`).

---

## 3. Wayland (`labwc`) Screen Blanking vs X11 (`LightDM`)

Modern Raspberry Pi OS Desktop images run the **Wayland `labwc`** compositor rather than X11/LightDM. Dropping an `xserver-command=X -s 0 -dpms` snippet into `/etc/lightdm/lightdm.conf.d/` has no effect on a Wayland session.

For kiosks or always-on displays on Bookworm/Trixie:
1. Append `consoleblank=0` to `/boot/firmware/cmdline.txt` for virtual console blanking.
2. Comment out active `swayidle` lines in `~/.config/labwc/autostart` and `/etc/xdg/labwc/autostart` (keeping LightDM config strictly as a fallback when LightDM is actually installed).
3. On headless servers, leave screen blanking alone — there is no compositor to configure.

---

## 4. 16KB vs 4KB Kernel Pages on Pi 5 (`kernel8.img`)

Raspberry Pi 5 boots `kernel_2712.img` by default, which uses **16KB memory pages** (`getconf PAGESIZE` returns `16384`). That improves TLB hit rates for general desktop workloads, but breaks software compiled with hard 4KB page assumptions — most noticeably jemalloc-backed workloads such as **Redis, Valkey, MongoDB, ClickHouse**, select multi-arch container images, and a few out-of-tree PCIe drivers.

Raspberry Pi OS already ships the standard 4KB-page 64-bit kernel alongside `kernel_2712.img` at `/boot/firmware/kernel8.img`. Always verify the file exists before editing `config.txt`:

```bash
ls -lh /boot/firmware/kernel8.img
```

Then add `kernel=kernel8.img` under `[pi5]` in `/boot/firmware/config.txt`:

```ini
[pi5]
kernel=kernel8.img
```

After rebooting, confirm the active page size:

```bash
getconf PAGESIZE
# Expected output: 4096
```

**Note:** If you use DKMS kernel modules (such as WireGuard on older kernels or third-party NIC/NPU drivers), verify they are built for the 4KB kernel headers after switching.

---

## 5. Pi 5 NVMe Boot, PCIe Gen 3, and Finicky M.2 HATs

Not every M.2 HAT carries an official HAT+ ID EEPROM. Without `PCIE_PROBE=1` in the bootloader EEPROM, third-party PCIe boards can fail to enumerate at boot even when they work fine once Linux starts.

### Recommended EEPROM boot settings (Pi 5, CM5, Pi 500+)

Inspect your current EEPROM config and back it up first:

```bash
sudo rpi-eeprom-config > /tmp/boot.conf.bak
```

Key directives for reliable NVMe-first boot:

```ini
BOOT_ORDER=0xf416
PCIE_PROBE=1
```

`BOOT_ORDER` is read right-to-left: `6` (NVMe) -> `1` (SD card) -> `4` (USB) -> `f` (restart loop). Pair this with `dtparam=pciex1` under `[pi5]` in `/boot/firmware/config.txt`. Note that the base Pi 500 has no PCIe/M.2 slot; only Pi 5, CM5, and Pi 500+ do.

### Tuning for speed or finicky NVMe drives

- **PCIe Gen 3 (unofficial, test thoroughly):** Add `dtparam=pciex1_gen=3` under `[pi5]` in `/boot/firmware/config.txt`. Roughly doubles sequential throughput (~800+ MB/s vs ~420 MB/s on Gen 2), though signal integrity varies by FFC cable and HAT.
- **Disabling NVMe APST (power-state hangs):** Append `nvme_core.default_ps_max_latency_us=0` to `/boot/firmware/cmdline.txt` if your SSD stalls or drops off the bus under idle transitions.
- **Multi-NVMe / PCIe switch stability:** Add `dtparam=pciex1_no_l0s=on` under `[pi5]` and `pcie_aspm=off` in `cmdline.txt`.
- **PCIe compatibility overlays:** Certain PCIe NICs, HBAs, and bridges require `dtoverlay=pciex1-compat-pi5,no-mip` or `dtoverlay=pcie-32bit-dma-pi5` under `[pi5]`.
- **Health monitoring:** Install `smartmontools` and enable `smartd` so failing NVMe blocks show up before filesystem corruption.
- **SDRAM NUMA interleaving:** On modern Pi 5 kernels (6.6.47+ with active NUMA nodes), `SDRAM_BANKLOW=1` in the EEPROM works alongside kernel NUMA interleaving; skip forcing it on older non-NUMA kernels.

---

## 6. CM5 Shutdown Fan Float, PWM Curves, and Pi 5 Power Settings

### The CM5 `POWER_OFF_ON_HALT=1` trap

On a standard Raspberry Pi 5, adding the following to the bootloader EEPROM cuts the 3V3 rail during shutdown, dropping powered-off idle consumption from roughly ~1.2 W down to **~0.01 W**:

```ini
POWER_OFF_ON_HALT=1
WAKE_ON_GPIO=0
```

**Do not enable this blindly on a Compute Module 5 (CM5).** On the CM5 IO Board, cutting the 3V3 rail leaves the PWM fan control line floating high, causing the attached fan to spin at **100% speed the entire time the board is powered off**. Also skip it on any Pi 5 carrying a HAT that relies on 3V3 while halted.

### PWM fan curves and passive boards

If the stock Pi 5 Active Cooler fan curve ramps too late or cycles audibly, you can set explicit four-stage thresholds under `[pi5]` in `/boot/firmware/config.txt` (temperatures in millidegrees Celsius, speeds 0-255):

```ini
[pi5]
dtparam=fan_temp0=50000
dtparam=fan_temp0_hyst=5000
dtparam=fan_temp0_speed=75
dtparam=fan_temp1=60000
dtparam=fan_temp1_hyst=5000
dtparam=fan_temp1_speed=125
dtparam=fan_temp2=67000
dtparam=fan_temp2_hyst=5000
dtparam=fan_temp2_speed=190
dtparam=fan_temp3=75000
dtparam=fan_temp3_hyst=5000
dtparam=fan_temp3_speed=255
```

Skip fan curves on the passively cooled Pi 500 and Pi 500+, which have no PWM fan header.

### RTC battery and non-PD power supplies

- **Rechargeable ML2020 RTC battery only:** Add `dtparam=rtc_bbat_vchg=3000000` under `[pi5]` to enable 3.0V trickle charging. Never set this with a non-rechargeable CR2032 cell.
- **Non-PD 5V/5A supplies or PoE+ HATs:** If your supply can deliver 5A but does not negotiate USB-PD 5V/5A, `PSU_MAX_CURRENT=5000` in EEPROM and `usb_max_current_enable=1` under `[pi5]` lift the USB-A current limit. Only set these when your power supply genuinely supports the load and `vcgencmd get_throttled` stays `0x0`.

---

## 7. Lockout-Safe Hardening, Containers, and Networking

### SSH hardening without locking yourself out

OpenSSH evaluates configuration **first-match-wins**. On cloud-init-provisioned Raspberry Pi OS images, `/etc/ssh/sshd_config.d/50-cloud-init.conf` can override later drop-ins (`99-*.conf`). Write hardening rules into `01-` instead:

```ini
# /etc/ssh/sshd_config.d/01-pi-optimiser-hardening.conf
PermitRootLogin no
PermitEmptyPasswords no
KbdInteractiveAuthentication no
UsePAM yes
```

Before adding `PasswordAuthentication no` (`MaxAuthTries 3`, `X11Forwarding no`):
1. Verify at least one valid SSH2 public key exists in the login user's `~/.ssh/authorized_keys` with strict ownership and permissions (`0700` on `~/.ssh`, `0600` on `authorized_keys`, no group/world write bits).
2. Always run `sudo sshd -t` before reloading `ssh.service`.
3. Use `systemctl reload ssh` (not restart) so your active control connection survives.
4. Pair SSH with `fail2ban` + `python3-systemd` (`backend = systemd`) pointing at your effective SSH port.

### UFW firewall and unified ban management

When enabling UFW on a remote Pi, detect the effective SSH listen port from `sshd_config` and `sshd_config.d/*.conf` *before* running `ufw --force enable`, allow ICMPv4 and ICMPv6 (required for IPv6 neighbor discovery and PMTUD), and open active VPN interfaces (`tailscale0`, `wg*`) plus any reverse-proxy ports.

If you run `fail2ban` alongside UFW, nftables, or CrowdSec, [omniban](https://github.com/extremeshok/omniban) provides a single static binary to view and manage bans across 19 firewall/IDS backends without adding another daemon.

### Prevent OOM lockups with `earlyoom`

On headless Pis running containers, kernel OOM thrashing can make SSH unresponsive long before the kernel OOM killer triggers. Installing `earlyoom` with `/etc/default/earlyoom` set to:

```ini
EARLYOOM_ARGS="-r 60 -m 5 -s 10 --avoid ^(sshd|sshd-session|systemd|tailscaled)$"
```

terminates the largest runaway process cleanly while protecting remote recovery daemons — note `sshd-session`, which Debian 13's OpenSSH 9.8+ uses for per-connection processes.

### Docker and Tailscale on Pi 5

- **Docker log caps:** Cap container logs in `/etc/docker/daemon.json` (`"log-driver": "json-file"`, `"max-size": "10m"`, `"max-file": "3"`) so chatty containers never exhaust your boot drive.
- **Docker memory cgroups:** Add `cgroup_enable=memory cgroup_memory=1` to `/boot/firmware/cmdline.txt` (and reboot) so `docker stats` and container memory limits work on Raspberry Pi OS.
- **Tailscale subnet/exit router throughput:** Enable `net.ipv4.ip_forward = 1` (plus IPv6 forwarding if used) and enable UDP GRO forwarding on your default-route NIC:

```bash
sudo ethtool -K eth0 rx-udp-gro-forwarding on rx-gro-list off
```

Persist that across link up events and reboots via a NetworkManager dispatcher script and a systemd oneshot unit.

---

## 8. Automating the Entire Checklist Safely with `pi-optimiser`

Everything in this checklist — with all of the model guards (`CM5`, `Pi 500+`, `Pi 5`, `Pi 4`, `Pi Zero 2`), Bookworm/Trixie detection, shared EEPROM staging, `sshd -t` validation, backup journals, and rollback — is built into [pi-optimiser](https://github.com/extremeshok/pi-optimiser).

### Install via `.deb`

```bash
curl -fsSLO https://github.com/extremeshok/pi-optimiser/releases/latest/download/pi-optimiser_9.8.0_all.deb
sudo apt install ./pi-optimiser_9.8.0_all.deb
```

### Inspect and preview first (zero mutations)

```bash
# Live hardware, page size, NUMA, and Pi 5 PMIC watts
sudo pi-optimiser --report

# Unified diff of proposed config.txt and cmdline.txt edits
sudo pi-optimiser --diff --profile server \
  --pi5-4k-pages --nvme-boot --install-docker --docker-cgroupv2 \
  --install-tailscale --tailscale-router-tune --install-earlyoom
```

### Build your command or `config.yaml` interactively

- **In your browser:** Open the zero-dependency [Interactive Command & Config Builder](https://extremeshok.github.io/pi-optimiser/) to select your exact Raspberry Pi model, toggle options with inline hardware warnings, and copy either the CLI command or a complete `/etc/pi-optimiser/config.yaml`.
- **On the Pi:** Run `sudo pi-optimiser` to walk the guided `whiptail` menu; hitting Apply saves `/etc/pi-optimiser/config.yaml` automatically for repeatable runs across your fleet.

### Roll back any change cleanly

```bash
# Take a full pre-change config snapshot
sudo pi-optimiser --snapshot

# Revert any single task via its backup journal
sudo pi-optimiser --undo pi5_4k_pages
```

Every task is idempotent, tracked with per-task versions in `/etc/pi-optimiser/state.json`, and verified with ShellCheck and Docker integration tests across both Bookworm and Trixie.
````
