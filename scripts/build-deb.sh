#!/usr/bin/env bash
# ======================================================================
# scripts/build-deb.sh -- build a native Debian .deb package for
# pi-optimiser from the standalone verified bundle.
#
# Usage:
#   scripts/build-deb.sh                         # dist/pi-optimiser_<ver>_all.deb
#   scripts/build-deb.sh /path/to/output.deb     # custom output path
#
# Package payload (Debian Policy compliant -- nothing under /usr/local):
#   /usr/sbin/pi-optimiser                                  (0755)
#   /etc/logrotate.d/pi-optimiser                           (0644, conffile)
#   /usr/share/bash-completion/completions/pi-optimiser     (0644)
#   /usr/share/zsh/vendor-completions/_pi-optimiser         (0644)
#   /usr/share/doc/pi-optimiser/copyright                   (0644)
#   /usr/share/doc/pi-optimiser/README.md                   (0644)
#   /usr/share/man/man8/pi-optimiser.8.gz                   (0644, if pandoc)
#
# Guarantees:
#   * Deterministic  -- pinned mtime (SOURCE_DATE_EPOCH / git commit),
#                       root:root ownership, sorted tar/ar layout, gzip -n.
#   * Cross-platform -- uses dpkg-deb -Zgzip --root-owner-group when
#                       available; falls back to stdlib Python ar+tar+gzip
#                       on hosts without dpkg-deb (such as macOS).
#   * Atomic         -- stages and verifies in a temporary file inside the
#                       output directory before atomic mv.
#   * Fail-closed    -- verifies inputs, generated completions, control
#                       metadata, and archive structure before publishing.
#   * Sidecar        -- writes <output>.sha256 with a bare filename so
#                       `sha256sum -c` works directly.
# ======================================================================
set -euo pipefail
umask 0022

if [[ ${BASH_VERSINFO[0]} -lt 4 ]]; then
  echo "build-deb.sh requires Bash 4.0 or newer." >&2
  exit 1
fi

usage() {
  cat <<'USAGE'
Usage: scripts/build-deb.sh [output.deb]

Builds a standalone Debian package (.deb) and matching .sha256 sidecar.
Default output: dist/pi-optimiser_<SCRIPT_VERSION>_all.deb
USAGE
}

if [[ $# -gt 1 ]]; then
  usage >&2
  exit 1
fi
if [[ $# -eq 1 && ( "$1" == "-h" || "$1" == "--help" ) ]]; then
  usage
  exit 0
fi

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
main="$root/pi-optimiser.sh"
bundle_script="$root/scripts/build-bundle.sh"
logrotate_src="$root/share/logrotate/pi-optimiser"
license_src="$root/LICENSE"
readme_src="$root/README.md"
man_src="$root/share/man/pi-optimiser.8.md"

for _req in "$main" "$bundle_script" "$logrotate_src" "$license_src" "$readme_src"; do
  if [[ ! -f "$_req" ]]; then
    echo "build-deb.sh: missing required input file: $_req" >&2
    exit 1
  fi
done
unset _req

version=$(sed -n 's/^SCRIPT_VERSION="\([^"]*\)".*/\1/p' "$main" | head -n 1)
if [[ -z "$version" || ! "$version" =~ ^[0-9][A-Za-z0-9.+~:-]*$ ]]; then
  echo "build-deb.sh: could not parse valid SCRIPT_VERSION from $main (got: '$version')" >&2
  exit 1
fi

output=${1:-"$root/dist/pi-optimiser_${version}_all.deb"}
output_dir=$(cd "$(dirname "$output")" 2>/dev/null && pwd || true)
if [[ -z "$output_dir" ]]; then
  mkdir -p "$(dirname "$output")"
  output_dir=$(cd "$(dirname "$output")" && pwd)
fi
output="$output_dir/$(basename "$output")"

# Pin a deterministic timestamp for reproducible archives.
if [[ -n "${SOURCE_DATE_EPOCH:-}" ]]; then
  if [[ ! "$SOURCE_DATE_EPOCH" =~ ^[0-9]+$ ]]; then
    echo "build-deb.sh: invalid SOURCE_DATE_EPOCH: '$SOURCE_DATE_EPOCH'" >&2
    exit 1
  fi
  build_epoch="$SOURCE_DATE_EPOCH"
else
  build_epoch=$(git -C "$root" log -1 --format=%ct 2>/dev/null || echo "1700000000")
  if [[ ! "$build_epoch" =~ ^[0-9]+$ ]]; then
    build_epoch="1700000000"
  fi
fi
export SOURCE_DATE_EPOCH="$build_epoch"

workdir=""
tmp_out=""
cleanup() {
  if [[ -n "$workdir" && -d "$workdir" ]]; then
    rm -rf -- "$workdir"
  fi
  if [[ -n "$tmp_out" && -e "$tmp_out" ]]; then
    rm -f -- "$tmp_out"
  fi
}
trap cleanup EXIT

workdir=$(mktemp -d "${TMPDIR:-/tmp}/pi-optimiser-deb.XXXXXX")
tmp_out=$(mktemp "$output_dir/.pi-optimiser-deb.XXXXXX.tmp")
tmp_bundle="$workdir/pi-optimiser-bundle.sh"
stage="$workdir/stage"

# 1. Build and verify the standalone bundle into the temp workspace.
bash "$bundle_script" "$tmp_bundle" >/dev/null
if [[ ! -s "$tmp_bundle" ]]; then
  echo "build-deb.sh: bundle build produced empty file at $tmp_bundle" >&2
  exit 1
fi

# 2. Assemble the Debian package staging tree.
mkdir -p \
  "$stage/DEBIAN" \
  "$stage/usr/sbin" \
  "$stage/etc/logrotate.d" \
  "$stage/usr/share/bash-completion/completions" \
  "$stage/usr/share/zsh/vendor-completions" \
  "$stage/usr/share/doc/pi-optimiser"

install -m 0755 "$tmp_bundle" "$stage/usr/sbin/pi-optimiser"
install -m 0644 "$logrotate_src" "$stage/etc/logrotate.d/pi-optimiser"
install -m 0644 "$license_src" "$stage/usr/share/doc/pi-optimiser/copyright"
install -m 0644 "$readme_src" "$stage/usr/share/doc/pi-optimiser/README.md"

env PI_OPTIMISER_SCRIPT_DIR=/nonexistent bash "$tmp_bundle" --completion bash \
  > "$stage/usr/share/bash-completion/completions/pi-optimiser"
chmod 0644 "$stage/usr/share/bash-completion/completions/pi-optimiser"
if [[ ! -s "$stage/usr/share/bash-completion/completions/pi-optimiser" ]]; then
  echo "build-deb.sh: failed to generate bash completion script" >&2
  exit 1
fi

env PI_OPTIMISER_SCRIPT_DIR=/nonexistent bash "$tmp_bundle" --completion zsh \
  > "$stage/usr/share/zsh/vendor-completions/_pi-optimiser"
chmod 0644 "$stage/usr/share/zsh/vendor-completions/_pi-optimiser"
if [[ ! -s "$stage/usr/share/zsh/vendor-completions/_pi-optimiser" ]]; then
  echo "build-deb.sh: failed to generate zsh completion script" >&2
  exit 1
fi

has_manpage=0
if command -v pandoc >/dev/null 2>&1 && [[ -f "$man_src" ]]; then
  mkdir -p "$stage/usr/share/man/man8"
  pandoc -s -t man "$man_src" \
    | gzip -9n > "$stage/usr/share/man/man8/pi-optimiser.8.gz"
  chmod 0644 "$stage/usr/share/man/man8/pi-optimiser.8.gz"
  if [[ ! -s "$stage/usr/share/man/man8/pi-optimiser.8.gz" ]]; then
    echo "build-deb.sh: pandoc generated empty manpage" >&2
    exit 1
  fi
  has_manpage=1
else
  echo "build-deb.sh: pandoc or manpage source not available; skipping manpage" >&2
fi

# 3. Compute deterministic Installed-Size (KiB) across payload files.
installed_size=$(python3 - "$stage" <<'PY'
import sys
from pathlib import Path

stage = Path(sys.argv[1])
total_kib = 0
for path in stage.rglob("*"):
    rel = path.relative_to(stage)
    if rel.parts and rel.parts[0] == "DEBIAN":
        continue
    if path.is_file() and not path.is_symlink():
        size = path.stat().st_size
        total_kib += max(1, (size + 1023) // 1024)
print(max(1, total_kib))
PY
)

if [[ ! "$installed_size" =~ ^[0-9]+$ ]]; then
  echo "build-deb.sh: failed to compute Installed-Size" >&2
  exit 1
fi

# 4. Write DEBIAN/conffiles and DEBIAN/control.
cat <<'CONFFILES' > "$stage/DEBIAN/conffiles"
/etc/logrotate.d/pi-optimiser
CONFFILES
chmod 0644 "$stage/DEBIAN/conffiles"

cat <<CONTROL > "$stage/DEBIAN/control"
Package: pi-optimiser
Version: ${version}
Section: admin
Priority: optional
Architecture: all
Maintainer: Adrian Jon Kriel <admin@extremeshok.com>
Homepage: https://github.com/extremeshok/pi-optimiser
Depends: bash (>= 4.0), python3, coreutils, util-linux
Recommends: whiptail, curl, ca-certificates
Installed-Size: ${installed_size}
Description: Raspberry Pi OS hardening and tuning framework
 Modular, idempotent system hardening and performance tuning framework
 for Raspberry Pi OS (Bookworm and Trixie+, 64-bit), targeting Pi 5,
 Pi 500+, CM5, Pi 4, Pi 3, and Pi Zero 2.
 .
 Provides a whiptail TUI, declarative YAML configuration, built-in
 profiles (kiosk, server, desktop, headless-iot), unified --diff
 previews, per-task backup journals with --undo, and hardware telemetry
 reporting via --report.
CONTROL
chmod 0644 "$stage/DEBIAN/control"

# 5. Normalize directory permissions and timestamps for deterministic builds.
python3 - "$stage" "$build_epoch" <<'PY'
import os
import sys
from pathlib import Path

stage = Path(sys.argv[1])
epoch = int(sys.argv[2])

paths = sorted(stage.rglob("*"), key=lambda p: len(p.parts), reverse=True)
for path in paths:
    if path.is_dir() and not path.is_symlink():
        os.chmod(path, 0o755)
    if not path.is_symlink():
        os.utime(path, (epoch, epoch))
os.chmod(stage, 0o755)
os.utime(stage, (epoch, epoch))
PY

# 6. Build the .deb package (dpkg-deb when available, else stdlib Python).
if command -v dpkg-deb >/dev/null 2>&1; then
  # Force gzip compression (-Zgzip) so packages built on Ubuntu hosts
  # (which default to zstd) install cleanly on Debian Bookworm as well
  # as Debian Trixie.
  dpkg-deb -Zgzip --root-owner-group --build "$stage" "$tmp_out" >/dev/null
else
  python3 - "$stage" "$tmp_out" "$build_epoch" <<'PY'
import gzip
import io
import os
import stat
import sys
import tarfile
from pathlib import Path

stage = Path(sys.argv[1])
out_path = Path(sys.argv[2])
mtime = int(sys.argv[3])


def build_tar_gz(root_dir, exclude_top=None):
    exclude = set(exclude_top or ())
    buf = io.BytesIO()
    with gzip.GzipFile(
        filename="", mode="wb", fileobj=buf, compresslevel=9, mtime=mtime
    ) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.GNU_FORMAT) as tar:
            root_info = tarfile.TarInfo("./")
            root_info.type = tarfile.DIRTYPE
            root_info.mode = 0o755
            root_info.uid = 0
            root_info.gid = 0
            root_info.uname = "root"
            root_info.gname = "root"
            root_info.mtime = mtime
            tar.addfile(root_info)

            def walk(current, rel_prefix):
                for entry in sorted(current.iterdir(), key=lambda p: p.name):
                    if not rel_prefix and entry.name in exclude:
                        continue
                    rel = f"{rel_prefix}/{entry.name}" if rel_prefix else entry.name
                    st = entry.lstat()
                    if stat.S_ISDIR(st.st_mode):
                        info = tarfile.TarInfo(f"./{rel}/")
                        info.type = tarfile.DIRTYPE
                        info.mode = stat.S_IMODE(st.st_mode)
                        info.uid = 0
                        info.gid = 0
                        info.uname = "root"
                        info.gname = "root"
                        info.mtime = mtime
                        tar.addfile(info)
                        walk(entry, rel)
                    elif stat.S_ISLNK(st.st_mode):
                        info = tarfile.TarInfo(f"./{rel}")
                        info.type = tarfile.SYMTYPE
                        info.linkname = os.readlink(entry)
                        info.mode = 0o777
                        info.uid = 0
                        info.gid = 0
                        info.uname = "root"
                        info.gname = "root"
                        info.mtime = mtime
                        tar.addfile(info)
                    elif stat.S_ISREG(st.st_mode):
                        data = entry.read_bytes()
                        info = tarfile.TarInfo(f"./{rel}")
                        info.type = tarfile.REGTYPE
                        info.mode = stat.S_IMODE(st.st_mode)
                        info.size = len(data)
                        info.uid = 0
                        info.gid = 0
                        info.uname = "root"
                        info.gname = "root"
                        info.mtime = mtime
                        tar.addfile(info, io.BytesIO(data))
                    else:
                        raise RuntimeError(f"unsupported file type in stage: {entry}")

            walk(root_dir, "")
    return buf.getvalue()


def ar_member(name, payload):
    name_bytes = name.encode("ascii")
    if len(name_bytes) > 16:
        raise ValueError(f"ar member name exceeds 16 bytes: {name!r}")
    header = (
        f"{name:<16}"
        f"{mtime:<12d}"
        f"{0:<6d}"
        f"{0:<6d}"
        f"{0o100644:<8o}"
        f"{len(payload):<10d}"
        "`\n"
    ).encode("ascii")
    if len(header) != 60:
        raise AssertionError(f"unexpected ar header size: {len(header)}")
    pad = b"\n" if (len(payload) % 2 == 1) else b""
    return header + payload + pad


deb_bytes = (
    b"!<arch>\n"
    + ar_member("debian-binary", b"2.0\n")
    + ar_member("control.tar.gz", build_tar_gz(stage / "DEBIAN"))
    + ar_member("data.tar.gz", build_tar_gz(stage, exclude_top={"DEBIAN"}))
)

with open(out_path, "wb") as fh:
    fh.write(deb_bytes)
    fh.flush()
    os.fsync(fh.fileno())
PY
fi

# 7. Fail-closed verification of the built .deb archive before publishing.
python3 - "$tmp_out" "$version" "$has_manpage" <<'PY'
import io
import sys
import tarfile
from pathlib import Path

deb_path = Path(sys.argv[1])
expected_version = sys.argv[2]
expect_manpage = sys.argv[3] == "1"

raw = deb_path.read_bytes()
if not raw.startswith(b"!<arch>\n"):
    raise SystemExit("build-deb.sh: missing ar magic header")

pos = 8
members = []
while pos < len(raw):
    if pos + 60 > len(raw):
        raise SystemExit("build-deb.sh: truncated ar member header")
    hdr = raw[pos : pos + 60]
    if hdr[58:60] != b"`\n":
        raise SystemExit(f"build-deb.sh: corrupt ar header trailer at offset {pos}")
    name = hdr[0:16].decode("ascii").strip().rstrip("/")
    size = int(hdr[48:58].decode("ascii").strip())
    pos += 60
    if pos + size > len(raw):
        raise SystemExit(f"build-deb.sh: truncated ar member payload for {name}")
    payload = raw[pos : pos + size]
    pos += size
    if size % 2 == 1:
        if pos >= len(raw) or raw[pos : pos + 1] != b"\n":
            raise SystemExit(f"build-deb.sh: missing even-byte padding after {name}")
        pos += 1
    members.append((name, payload))

names = [m[0] for m in members]
if names != ["debian-binary", "control.tar.gz", "data.tar.gz"]:
    raise SystemExit(f"build-deb.sh: unexpected ar members: {names}")

if members[0][1] != b"2.0\n":
    raise SystemExit(f"build-deb.sh: unexpected debian-binary: {members[0][1]!r}")

def inspect_tar(tar_bytes, label):
    entries = {}
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tar:
        for ti in tar.getmembers():
            if ti.uid != 0 or ti.gid != 0:
                raise SystemExit(
                    f"build-deb.sh: {label} entry {ti.name} not root:root "
                    f"({ti.uid}:{ti.gid})"
                )
            norm = ti.name[2:] if ti.name.startswith("./") else ti.name.lstrip("/")
            content = None
            if ti.isfile():
                fh = tar.extractfile(ti)
                content = fh.read() if fh is not None else b""
            entries[norm] = (ti, content)
    return entries

control_entries = inspect_tar(members[1][1], "control.tar.gz")
for req in ("control", "conffiles"):
    if req not in control_entries:
        raise SystemExit(f"build-deb.sh: control.tar.gz missing {req}")

control_text = control_entries["control"][1].decode("utf-8")
if "Package: pi-optimiser\n" not in control_text:
    raise SystemExit("build-deb.sh: control missing Package: pi-optimiser")
if f"Version: {expected_version}\n" not in control_text:
    raise SystemExit(f"build-deb.sh: control missing Version: {expected_version}")

conffiles_text = control_entries["conffiles"][1].decode("utf-8")
if "/etc/logrotate.d/pi-optimiser\n" not in conffiles_text:
    raise SystemExit("build-deb.sh: conffiles missing /etc/logrotate.d/pi-optimiser")

data_entries = inspect_tar(members[2][1], "data.tar.gz")
for path_key in data_entries:
    if path_key == "usr/local" or path_key.startswith("usr/local/"):
        raise SystemExit(f"build-deb.sh: forbidden /usr/local path in .deb: {path_key}")

required_files = {
    "usr/sbin/pi-optimiser": 0o755,
    "etc/logrotate.d/pi-optimiser": 0o644,
    "usr/share/bash-completion/completions/pi-optimiser": 0o644,
    "usr/share/zsh/vendor-completions/_pi-optimiser": 0o644,
    "usr/share/doc/pi-optimiser/copyright": 0o644,
    "usr/share/doc/pi-optimiser/README.md": 0o644,
}
if expect_manpage:
    required_files["usr/share/man/man8/pi-optimiser.8.gz"] = 0o644

for req_path, req_mode in required_files.items():
    if req_path not in data_entries:
        raise SystemExit(f"build-deb.sh: data.tar.gz missing {req_path}")
    ti, content = data_entries[req_path]
    if (ti.mode & 0o777) != req_mode:
        raise SystemExit(
            f"build-deb.sh: {req_path} has mode {oct(ti.mode & 0o777)}, expected {oct(req_mode)}"
        )
    if not content:
        raise SystemExit(f"build-deb.sh: {req_path} is empty")
PY

if command -v dpkg-deb >/dev/null 2>&1; then
  dpkg-deb --info "$tmp_out" >/dev/null
  dpkg-deb --contents "$tmp_out" >/dev/null
fi

# 8. Atomically publish the .deb and emit its .sha256 sidecar.
mv "$tmp_out" "$output"
tmp_out=""
chmod 0644 "$output"

sidecar="${output}.sha256"
(
  cd "$output_dir"
  base=$(basename "$output")
  side_base=$(basename "$sidecar")
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$base" > "$side_base"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$base" > "$side_base"
  else
    python3 - "$base" "$side_base" <<'PY'
import hashlib
import sys
from pathlib import Path

src = Path(sys.argv[1])
dst = Path(sys.argv[2])
digest = hashlib.sha256(src.read_bytes()).hexdigest()
dst.write_text(f"{digest}  {src.name}\n", encoding="utf-8")
PY
  fi
)

bytes=$(wc -c < "$output" | tr -d ' ')
echo "Wrote $output ($bytes bytes)"
echo "Wrote $sidecar"
