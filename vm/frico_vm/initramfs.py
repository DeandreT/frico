# SPDX-License-Identifier: MIT
"""Deterministic pure-Python newc cpio.gz initramfs builder for Holo Core aarch64 packages."""

from __future__ import annotations

from dataclasses import dataclass
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tarfile
from typing import Any

from ._package_snapshot import PackageSnapshotError, verified_package_path
from .manifest import (
    ManifestError,
    MemberDigestSpec,
    PackageSpec,
    RuntimeManifest,
    resolve_input_file,
    sha256_file,
    validate_aarch64_elf_bytes,
    validate_aarch64_elf_file,
    verify_inputs,
)

MAX_DECOMPRESSED_TAR_BYTES = 200 * 1024 * 1024
MAX_EXTRACTED_FILE_BYTES = 32 * 1024 * 1024


class InitramfsError(RuntimeError):
    """Raised when initramfs extraction, validation, or file output fails."""


@dataclass(frozen=True)
class CpioEntry:
    path: str
    mode: int
    data: bytes = b""
    rdev_major: int = 0
    rdev_minor: int = 0


@dataclass(frozen=True)
class InitramfsBuildReport:
    manifest_name: str
    kernel_profile: str
    enable_xr: bool
    output_path: str
    size: int
    sha256: str
    entry_count: int
    extracted_files: tuple[str, ...]
    verified_member_digests: dict[str, str]
    caller_xr_fixtures: dict[str, str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "manifest_name": self.manifest_name,
            "kernel_profile": self.kernel_profile,
            "enable_xr": self.enable_xr,
            "output_path": self.output_path,
            "size": self.size,
            "sha256": self.sha256,
            "entry_count": self.entry_count,
            "extracted_files": list(self.extracted_files),
            "verified_member_digests": dict(self.verified_member_digests),
            "caller_xr_fixtures": dict(self.caller_xr_fixtures),
        }


GUEST_INIT_SCRIPT = r"""#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Frico minimal isolated ARM64 guest verification init (Holo Core aarch64 userspace).
set -u
export PATH=/usr/bin:/bin
BB=/usr/bin/busybox

"$BB" mount -t proc proc /proc 2>/dev/null || true
"$BB" mount -t sysfs sysfs /sys 2>/dev/null || true
"$BB" mount -t devtmpfs devtmpfs /dev 2>/dev/null || true

echo "FRICO_VM_BOOT_START=1"
echo "FRICO_VM_UNAME_S=$("$BB" uname -s)"
echo "FRICO_VM_UNAME_M=$("$BB" uname -m)"
echo "FRICO_VM_UNAME_R=$("$BB" uname -r)"

if [ -r /proc/version ]; then
    IFS= read -r proc_ver < /proc/version || proc_ver=""
    echo "FRICO_VM_PROC_VERSION=$proc_ver"
fi

if [ -r /proc/cpuinfo ]; then
    cpu_arch=""
    cpu_feat=""
    while IFS= read -r line; do
        case "$line" in
            "CPU architecture"*)
                [ -z "$cpu_arch" ] && cpu_arch="${line#*: }"
                ;;
            Features*)
                [ -z "$cpu_feat" ] && cpu_feat="${line#*: }"
                ;;
        esac
    done < /proc/cpuinfo
    echo "FRICO_VM_CPU_ARCH=$cpu_arch"
    echo "FRICO_VM_CPU_FEATURES=$cpu_feat"
fi

echo "FRICO_VM_PAGESIZE=$(/usr/bin/getconf PAGESIZE)"
echo "FRICO_VM_LONG_BIT=$(/usr/bin/getconf LONG_BIT)"
echo "FRICO_VM_GLIBC_CONF=$(/usr/bin/getconf GNU_LIBC_VERSION)"
echo "FRICO_VM_BASH_VERSION=$BASH_VERSION"
echo "FRICO_VM_MACHTYPE=$MACHTYPE"

if [ -r /etc/os-release ]; then
    os_id=""
    while IFS= read -r line; do
        case "$line" in
            ID=*)
                os_id="${line#ID=}"
                ;;
        esac
    done < /etc/os-release
    echo "FRICO_VM_OS_RELEASE_ID=$os_id"
fi

bash_banner=$(/usr/bin/bash --version | "$BB" head -n 1)
echo "FRICO_VM_BASH_BANNER=$bash_banner"

ldso_banner=$(/usr/lib/ld-linux-aarch64.so.1 --version | "$BB" head -n 1)
echo "FRICO_VM_LDSO_BANNER=$ldso_banner"

libc_banner=$(/usr/lib/libc.so.6 | "$BB" head -n 1)
echo "FRICO_VM_LIBC_BANNER=$libc_banner"

bb_banner=$("$BB" --help | "$BB" head -n 1)
echo "FRICO_VM_BUSYBOX_BANNER=$bb_banner"

bash_sha=$("$BB" sha256sum /usr/bin/bash)
libc_sha=$("$BB" sha256sum /usr/lib/libc.so.6)
ldso_sha=$("$BB" sha256sum /usr/lib/ld-linux-aarch64.so.1)
bb_sha=$("$BB" sha256sum /usr/bin/busybox)
echo "FRICO_VM_BASH_SHA256=${bash_sha%% *}"
echo "FRICO_VM_LIBC_SHA256=${libc_sha%% *}"
echo "FRICO_VM_LDSO_SHA256=${ldso_sha%% *}"
echo "FRICO_VM_BUSYBOX_SHA256=${bb_sha%% *}"

echo "FRICO_VM_LDD_BASH_BEGIN"
/usr/lib/ld-linux-aarch64.so.1 --list /usr/bin/bash
echo "FRICO_VM_LDD_BASH_END"

# Bounded bidirectional serial handshake with host runner
handshake_ok=0
echo "FRICO_VM_HANDSHAKE_READY"
if IFS= read -r -t 10 hs_line; then
    hs_line="${hs_line%$'\r'}"
    case "$hs_line" in
        "FRICO_PING "*)
            hs_nonce="${hs_line#FRICO_PING }"
            if [ -n "$hs_nonce" ]; then
                echo "FRICO_VM_HANDSHAKE_PONG=$hs_nonce"
                handshake_ok=1
            else
                echo "FRICO_VM_HANDSHAKE_ERROR=empty_nonce"
            fi
            ;;
        *)
            echo "FRICO_VM_HANDSHAKE_ERROR=bad_command"
            ;;
    esac
else
    echo "FRICO_VM_HANDSHAKE_ERROR=timeout"
fi

# Controlled in-guest failure checks using Holo Core bash
/usr/bin/bash -c 'exit 42'
rc_exit=$?
echo "FRICO_VM_FAIL_EXIT_RC=$rc_exit"

/usr/bin/bash /nonexistent-frico-probe-target 2>/dev/null
rc_missing=$?
echo "FRICO_VM_FAIL_MISSING_RC=$rc_missing"

probe_mode="${FRICO_VM_PROBE_MODE:-normal}"
echo "FRICO_VM_PROBE_MODE=$probe_mode"

if [ "$probe_mode" = "force-fail" ]; then
    echo "FRICO_VM_FORCED_FAILURE=1"
    echo "FRICO_VM_RESULT=FAIL"
elif [ "$handshake_ok" -eq 1 ] && [ "$rc_exit" -eq 42 ] && [ "$rc_missing" -eq 127 ]; then
    echo "FRICO_VM_RESULT=PASS"
else
    echo "FRICO_VM_RESULT=FAIL"
fi

echo "FRICO_VM_SHUTDOWN_REQUEST=1"
"$BB" poweroff -f 2>/dev/null || echo o > /proc/sysrq-trigger 2>/dev/null || true
"$BB" sleep 5
"""


GUEST_XR_BLOCK_TEMPLATE = r"""
# Optional Holo Core libopenxr_loader + Frico ARM64 OpenXR capability probe integration
echo "FRICO_VM_XR_ENABLED=1"
xr_loader_sha=$("$BB" sha256sum /usr/lib/libopenxr_loader.so.1)
xr_jsoncpp_sha=$("$BB" sha256sum /usr/lib/libjsoncpp.so.26)
xr_stdcxx_sha=$("$BB" sha256sum /usr/lib/libstdc++.so.6)
xr_gccs_sha=$("$BB" sha256sum /usr/lib/libgcc_s.so.1)
xr_libm_sha=$("$BB" sha256sum /usr/lib/libm.so.6)
xr_libdl_sha=$("$BB" sha256sum /usr/lib/libdl.so.2)
xr_probe_sha=$("$BB" sha256sum /usr/bin/frico-xr-probe)
xr_mock_sha=$("$BB" sha256sum /usr/lib/libfrico_mock_openxr_runtime.so)
echo "FRICO_VM_XR_LOADER_SHA256=${xr_loader_sha%% *}"
echo "FRICO_VM_XR_JSONCPP_SHA256=${xr_jsoncpp_sha%% *}"
echo "FRICO_VM_XR_LIBSTDCXX_SHA256=${xr_stdcxx_sha%% *}"
echo "FRICO_VM_XR_LIBGCC_SHA256=${xr_gccs_sha%% *}"
echo "FRICO_VM_XR_LIBM_SHA256=${xr_libm_sha%% *}"
echo "FRICO_VM_XR_LIBDL_SHA256=${xr_libdl_sha%% *}"
echo "FRICO_VM_XR_PROBE_SHA256=${xr_probe_sha%% *}"
echo "FRICO_VM_XR_MOCK_SHA256=${xr_mock_sha%% *}"

echo "FRICO_VM_XR_LDD_LOADER_BEGIN"
/usr/lib/ld-linux-aarch64.so.1 --list /usr/lib/libopenxr_loader.so.1
echo "FRICO_VM_XR_LDD_LOADER_END"

echo "FRICO_VM_XR_LDD_PROBE_BEGIN"
/usr/lib/ld-linux-aarch64.so.1 --list /usr/bin/frico-xr-probe
echo "FRICO_VM_XR_LDD_PROBE_END"

"$BB" mkdir -p /tmp/xr_empty

echo "FRICO_VM_XR_POS_JSON_BEGIN"
HOME=/tmp/xr_empty \
XDG_CONFIG_HOME=/tmp/xr_empty \
XDG_CONFIG_DIRS=/tmp/xr_empty \
XDG_DATA_HOME=/tmp/xr_empty \
XDG_DATA_DIRS=/tmp/xr_empty \
XR_API_LAYER_PATH=/tmp/xr_empty \
XR_RUNTIME_JSON=/etc/openxr/frico_mock_runtime.json \
FRICO_MOCK_PROFILE=__MOCK_PROFILE__ \
/usr/bin/frico-xr-probe --format json 2>/dev/null
xr_pos_rc=$?
echo ""
echo "FRICO_VM_XR_POS_JSON_END"
echo "FRICO_VM_XR_POS_RC=$xr_pos_rc"

echo "FRICO_VM_XR_NEG_JSON_BEGIN"
HOME=/tmp/xr_empty \
XDG_CONFIG_HOME=/tmp/xr_empty \
XDG_CONFIG_DIRS=/tmp/xr_empty \
XDG_DATA_HOME=/tmp/xr_empty \
XDG_DATA_DIRS=/tmp/xr_empty \
XR_API_LAYER_PATH=/tmp/xr_empty \
XR_RUNTIME_JSON=/etc/openxr/does_not_exist_runtime.json \
/usr/bin/frico-xr-probe --format json 2>/dev/null
xr_neg_rc=$?
echo ""
echo "FRICO_VM_XR_NEG_JSON_END"
echo "FRICO_VM_XR_NEG_RC=$xr_neg_rc"
"""


GUEST_EXT4_ROOT_BLOCK = r"""
# Direct read-only ext4 rootfs verification (no initramfs)
"$BB" mount -t tmpfs tmpfs /tmp 2>/dev/null || true
"$BB" mount -t tmpfs tmpfs /run 2>/dev/null || true

echo "FRICO_VM_EXT4_ROOT_MODE=1"
root_fstype=""
root_source=""
root_majmin=""
root_opts=""
root_block_dev=""
if [ -r /proc/self/mountinfo ]; then
    while IFS= read -r mline; do
        set -- $mline
        if [ "${5:-}" = "/" ]; then
            root_majmin="${3:-}"
            vfs_opts="${6:-}"
            shift 6
            while [ "$#" -gt 0 ] && [ "$1" != "-" ]; do shift; done
            if [ "${1:-}" = "-" ]; then
                root_fstype="${2:-}"
                root_source="${3:-}"
                super_opts="${4:-}"
                root_opts="${vfs_opts},${super_opts}"
            fi
            break
        fi
    done < /proc/self/mountinfo
fi
if [ -n "$root_majmin" ] && [ -e "/sys/dev/block/$root_majmin" ]; then
    sys_target=$("$BB" readlink -f "/sys/dev/block/$root_majmin" 2>/dev/null || true)
    root_block_dev="${sys_target##*/}"
fi
echo "FRICO_VM_ROOT_FSTYPE=$root_fstype"
echo "FRICO_VM_ROOT_SOURCE=$root_source"
echo "FRICO_VM_ROOT_DEV_MAJMIN=$root_majmin"
echo "FRICO_VM_ROOT_BLOCK_DEV=$root_block_dev"
echo "FRICO_VM_ROOT_OPTS=$root_opts"

(echo "ro-probe" > /.frico_ro_probe) 2>/dev/null
root_write_rc=$?
echo "FRICO_VM_ROOT_WRITE_RC=$root_write_rc"

if [ -r /usr/share/frico/assembly-info.json ]; then
    echo "FRICO_VM_ASSEMBLY_INFO_PRESENT=1"
else
    echo "FRICO_VM_ASSEMBLY_INFO_PRESENT=0"
fi

p4_zram=$("$BB" sha256sum /usr/lib/systemd/zram-generator.conf.d/50-pico4.conf 2>/dev/null || true)
p4_sysctl=$("$BB" sha256sum /etc/sysctl.d/50-pico4-memory.conf 2>/dev/null || true)
p4_preset=$("$BB" sha256sum /usr/lib/systemd/system-preset/50-pico4-base.preset 2>/dev/null || true)
echo "FRICO_VM_PICO4_ZRAM_SHA256=${p4_zram%% *}"
echo "FRICO_VM_PICO4_SYSCTL_SHA256=${p4_sysctl%% *}"
echo "FRICO_VM_PICO4_PRESET_SHA256=${p4_preset%% *}"
"""


def render_guest_init_script(
    *,
    enable_xr: bool = False,
    expect_ext4_root: bool = False,
    mock_profile: str = "steam_frame_ref",
) -> str:
    """Render the MIT-licensed guest PID 1 init script (baseline, optional XR, optional ext4 root)."""
    script = GUEST_INIT_SCRIPT
    extra_conds: list[str] = []

    if expect_ext4_root:
        boot_anchor = 'echo "FRICO_VM_BOOT_START=1"'
        assert boot_anchor in script
        script = script.replace(
            boot_anchor,
            boot_anchor + "\n" + GUEST_EXT4_ROOT_BLOCK.lstrip("\n"),
            1,
        )
        extra_conds.append('[ "$root_fstype" = "ext4" ] && [ "$root_write_rc" -ne 0 ]')

    if enable_xr:
        xr_block = GUEST_XR_BLOCK_TEMPLATE.replace("__MOCK_PROFILE__", mock_profile)
        anchor = 'probe_mode="${FRICO_VM_PROBE_MODE:-normal}"'
        assert anchor in script
        script = script.replace(anchor, xr_block.lstrip("\n") + "\n" + anchor, 1)
        extra_conds.append('[ "$xr_pos_rc" -eq 0 ] && [ "$xr_neg_rc" -eq 1 ]')

    if extra_conds:
        old_cond = 'elif [ "$handshake_ok" -eq 1 ] && [ "$rc_exit" -eq 42 ] && [ "$rc_missing" -eq 127 ]; then'
        new_cond = (
            'elif [ "$handshake_ok" -eq 1 ] && [ "$rc_exit" -eq 42 ] && [ "$rc_missing" -eq 127 ] && '
            + " && ".join(extra_conds)
            + "; then"
        )
        assert old_cond in script
        script = script.replace(old_cond, new_cond, 1)

    return script


def _normalize_tar_path(raw_name: str) -> str:
    name = raw_name
    while name.startswith("./"):
        name = name[2:]
    if name.endswith("/"):
        name = name[:-1]
    if not name or "\x00" in name or name.startswith("/") or "\\" in name:
        raise InitramfsError(f"Unsafe tar member path: {raw_name!r}")
    parts = name.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise InitramfsError(f"Path traversal or invalid segment in tar member: {raw_name!r}")
    return name


def _validate_symlink_target(member_path: str, target: str) -> str:
    if not target or "\x00" in target or "\\" in target:
        raise InitramfsError(f"Unsafe symlink target for {member_path!r}: {target!r}")
    if target.startswith("/"):
        raise InitramfsError(f"Absolute symlink target not permitted in {member_path!r}: {target!r}")
    base_parts = member_path.split("/")[:-1]
    resolved: list[str] = list(base_parts)
    for part in target.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if not resolved:
                raise InitramfsError(
                    f"Symlink target escapes rootfs for {member_path!r}: {target!r}"
                )
            resolved.pop()
        else:
            resolved.append(part)
    return target


def _decompress_package_tar(pkg_path: Path) -> bytes:
    """Decompress a .pkg.tar.zst (or .tar/.tar.gz/.tar.xz in tests) with a strict byte cap."""
    name = pkg_path.name
    if name.endswith(".zst"):
        try:
            from compression import zstd as py_zstd  # type: ignore[import-not-found]
        except ImportError:
            py_zstd = None
        if py_zstd is not None:
            try:
                with py_zstd.open(pkg_path, mode="rb") as zf:
                    data = zf.read(MAX_DECOMPRESSED_TAR_BYTES + 1)
            except OSError as exc:
                raise InitramfsError(f"Failed decompressing {name}: {exc}") from exc
            if len(data) > MAX_DECOMPRESSED_TAR_BYTES:
                raise InitramfsError(
                    f"Decompressed archive {name} exceeds limit ({MAX_DECOMPRESSED_TAR_BYTES} bytes)"
                )
            return data
        zstd_bin = shutil.which("zstd")
        if not zstd_bin:
            raise InitramfsError("zstd executable not found and Python compression.zstd unavailable")
        proc = subprocess.Popen(
            [zstd_bin, "-dc", str(pkg_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc.stdout is not None and proc.stderr is not None
        out = bytearray()
        try:
            while True:
                chunk = proc.stdout.read(1 << 20)
                if not chunk:
                    break
                out.extend(chunk)
                if len(out) > MAX_DECOMPRESSED_TAR_BYTES:
                    proc.kill()
                    raise InitramfsError(
                        f"Decompressed archive {name} exceeds byte cap ({MAX_DECOMPRESSED_TAR_BYTES})"
                    )
            stderr_data = proc.stderr.read(4096)
            rc = proc.wait(timeout=15)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        if rc != 0:
            raise InitramfsError(
                f"zstd decompression failed for {name} (rc={rc}): {stderr_data.decode('utf-8', errors='replace').strip()}"
            )
        return bytes(out)

    if name.endswith(".tar"):
        try:
            data = pkg_path.read_bytes()
        except OSError as exc:
            raise InitramfsError(f"Failed reading {name}: {exc}") from exc
        if len(data) > MAX_DECOMPRESSED_TAR_BYTES:
            raise InitramfsError(f"Tar archive {name} exceeds byte cap")
        return data

    try:
        with tarfile.open(pkg_path, mode="r:*") as tf:
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:") as out_tf:
                for member in tf.getmembers():
                    if member.isreg():
                        extracted = tf.extractfile(member)
                        assert extracted is not None
                        out_tf.addfile(member, extracted)
                    else:
                        out_tf.addfile(member)
            return buf.getvalue()
    except (OSError, tarfile.TarError) as exc:
        raise InitramfsError(f"Failed reading archive {name}: {exc}") from exc


def extract_allowlisted_entries(
    pkg_path: Path, allowlist: tuple[str, ...]
) -> list[CpioEntry]:
    """Extract only allowlisted files/symlinks from a package tarball into CpioEntry objects."""
    wanted = set(allowlist)
    raw_tar = _decompress_package_tar(pkg_path)
    entries: list[CpioEntry] = []
    found: set[str] = set()

    try:
        with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tf:
            members_by_norm: dict[str, tarfile.TarInfo] = {}
            for m in tf.getmembers():
                try:
                    norm = _normalize_tar_path(m.name)
                except InitramfsError:
                    if ".." in m.name or m.name.startswith("/"):
                        raise
                    continue
                members_by_norm[norm] = m

            for norm in allowlist:
                member = members_by_norm.get(norm)
                if member is None:
                    continue
                found.add(norm)
                if member.issym():
                    target = _validate_symlink_target(norm, member.linkname)
                    entries.append(
                        CpioEntry(
                            path=norm,
                            mode=stat.S_IFLNK | 0o777,
                            data=target.encode("utf-8"),
                        )
                    )
                elif member.isreg():
                    if member.size > MAX_EXTRACTED_FILE_BYTES:
                        raise InitramfsError(
                            f"Member {norm} in {pkg_path.name} exceeds size limit ({member.size})"
                        )
                    stream = tf.extractfile(member)
                    if stream is None:
                        raise InitramfsError(f"Could not read regular file {norm} from {pkg_path.name}")
                    data = stream.read(MAX_EXTRACTED_FILE_BYTES + 1)
                    if len(data) > MAX_EXTRACTED_FILE_BYTES:
                        raise InitramfsError(f"Member {norm} stream exceeded size limit")
                    mode = 0o755 if (member.mode & 0o111) else 0o644
                    entries.append(CpioEntry(path=norm, mode=stat.S_IFREG | mode, data=data))
                elif member.islnk():
                    target_norm = _normalize_tar_path(member.linkname)
                    target_member = members_by_norm.get(target_norm)
                    if target_member is None or not target_member.isreg():
                        raise InitramfsError(
                            f"Hardlink target {member.linkname!r} for {norm!r} missing or non-regular in {pkg_path.name}"
                        )
                    stream = tf.extractfile(target_member)
                    if stream is None:
                        raise InitramfsError(f"Could not read hardlink target {target_norm}")
                    data = stream.read(MAX_EXTRACTED_FILE_BYTES + 1)
                    if len(data) > MAX_EXTRACTED_FILE_BYTES:
                        raise InitramfsError(f"Hardlink target {target_norm} exceeded size limit")
                    mode = 0o755 if (target_member.mode & 0o111) else 0o644
                    entries.append(CpioEntry(path=norm, mode=stat.S_IFREG | mode, data=data))
                else:
                    raise InitramfsError(
                        f"Unsupported tar member type {member.type!r} for allowlisted {norm!r} in {pkg_path.name}"
                    )
    except tarfile.TarError as exc:
        raise InitramfsError(f"Malformed tar archive {pkg_path.name}: {exc}") from exc

    missing = sorted(wanted - found)
    if missing:
        raise InitramfsError(
            f"Package {pkg_path.name} missing required allowlisted files: {', '.join(missing)}"
        )
    return entries


def encode_cpio_newc(entries: list[CpioEntry]) -> bytes:
    """Encode CpioEntry items into a deterministic SVR4 newc (070701) cpio byte stream."""

    def _pad4(length: int) -> bytes:
        rem = length % 4
        return b"\x00" * ((4 - rem) % 4)

    buf = io.BytesIO()
    for ino, entry in enumerate(entries, start=1):
        name_bytes = entry.path.encode("utf-8") + b"\x00"
        header = (
            f"070701"
            f"{ino:08x}"
            f"{entry.mode:08x}"
            f"{0:08x}"  # uid=0 (root)
            f"{0:08x}"  # gid=0 (root)
            f"{1:08x}"  # nlink=1
            f"{0:08x}"  # mtime=0 (deterministic)
            f"{len(entry.data):08x}"
            f"{0:08x}"  # devmajor
            f"{0:08x}"  # devminor
            f"{entry.rdev_major:08x}"
            f"{entry.rdev_minor:08x}"
            f"{len(name_bytes):08x}"
            f"{0:08x}"  # check
        ).encode("ascii")
        buf.write(header)
        buf.write(name_bytes)
        buf.write(_pad4(len(header) + len(name_bytes)))
        buf.write(entry.data)
        buf.write(_pad4(len(entry.data)))

    trailer = b"TRAILER!!!\x00"
    trailer_hdr = (
        f"070701"
        f"{0:08x}{0:08x}{0:08x}{0:08x}{1:08x}{0:08x}{0:08x}"
        f"{0:08x}{0:08x}{0:08x}{0:08x}{len(trailer):08x}{0:08x}"
    ).encode("ascii")
    buf.write(trailer_hdr)
    buf.write(trailer)
    buf.write(_pad4(len(trailer_hdr) + len(trailer)))
    return buf.getvalue()


def _write_fresh_gzip_file(output_path: Path, payload: bytes) -> None:
    """Write gzip payload exclusively to a brand-new path (never overwrites files or symlinks)."""
    if output_path.is_symlink() or output_path.exists():
        raise InitramfsError(
            f"Refusing to overwrite existing output path or symlink: {output_path}"
        )
    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise InitramfsError(
            f"Failed to create output parent directory {output_path.parent}: {exc}"
        ) from exc

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd: int | None = None
    created = False
    try:
        fd = os.open(str(output_path), flags, 0o644)
        created = True
        with os.fdopen(fd, "wb") as raw_out:
            fd = None
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw_out, compresslevel=6, mtime=0) as gz:
                gz.write(payload)
    except OSError as exc:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if created:
            try:
                output_path.unlink()
            except OSError:
                pass
        raise InitramfsError(f"Failed to write fresh initramfs {output_path}: {exc}") from exc


def collect_verified_holo_entries(
    manifest: RuntimeManifest,
    inputs_dir: Path,
    *,
    enable_xr: bool = False,
) -> tuple[list[CpioEntry], dict[str, str]]:
    """Extract and verify allowlisted Holo Core package entries (shared by initramfs & ext4)."""
    expected_digests: dict[str, MemberDigestSpec] = dict(manifest.expected_member_digests)
    extra_base_extract: dict[str, tuple[str, ...]] = {}
    packages_with_allowlists: list[tuple[PackageSpec, tuple[str, ...]]] = []

    if enable_xr:
        if manifest.xr_profile is None:
            raise InitramfsError("Manifest does not define an optional 'xr_profile' section")
        expected_digests.update(manifest.xr_profile.expected_member_digests)
        extra_base_extract = manifest.xr_profile.extra_extract_from_base

    for pkg in manifest.packages:
        allowlist = pkg.extract_files
        if pkg.name in extra_base_extract:
            extra_files = tuple(f for f in extra_base_extract[pkg.name] if f not in allowlist)
            allowlist = allowlist + extra_files
        packages_with_allowlists.append((pkg, allowlist))

    if enable_xr:
        assert manifest.xr_profile is not None
        for pkg in manifest.xr_profile.packages:
            packages_with_allowlists.append((pkg, pkg.extract_files))

    extracted: list[CpioEntry] = []
    seen_paths: set[str] = set()
    verified_members: dict[str, str] = {}

    for pkg, allowlist in packages_with_allowlists:
        pkg_path = resolve_input_file(inputs_dir, pkg.filename, ("holo", "packages", pkg.repo))
        if pkg_path is None:
            raise InitramfsError(f"Package {pkg.filename} missing under {inputs_dir}")
        try:
            with verified_package_path(pkg_path, pkg.size, pkg.sha256, follow_symlinks=True) as archive:
                pkg_entries = extract_allowlisted_entries(archive, allowlist)
        except PackageSnapshotError as exc:
            raise InitramfsError(str(exc)) from exc
        for entry in pkg_entries:
            if entry.path in seen_paths:
                raise InitramfsError(f"Duplicate extracted path: {entry.path}")
            seen_paths.add(entry.path)
            digest_spec = expected_digests.get(entry.path)
            if digest_spec is not None:
                if not stat.S_ISREG(entry.mode):
                    raise InitramfsError(f"Expected regular file for verified member {entry.path}")
                actual_sha = hashlib.sha256(entry.data).hexdigest()
                if actual_sha != digest_spec.sha256:
                    raise InitramfsError(
                        f"Extracted member SHA-256 mismatch for {entry.path}: "
                        f"got {actual_sha}, expected {digest_spec.sha256}"
                    )
                if digest_spec.require_aarch64_elf:
                    try:
                        validate_aarch64_elf_bytes(entry.data, entry.path)
                    except ManifestError as exc:
                        raise InitramfsError(str(exc)) from exc
                verified_members[entry.path] = actual_sha
            extracted.append(entry)

    missing_member_checks = set(expected_digests.keys()) - set(verified_members.keys())
    if missing_member_checks:
        raise InitramfsError(
            f"Manifest expected_member_digests were not present in extracted files: "
            f"{', '.join(sorted(missing_member_checks))}"
        )

    return extracted, verified_members


def render_mock_xr_runtime_manifest() -> bytes:
    """Return the explicit offline test-only Khronos OpenXR runtime manifest JSON."""
    return (
        json.dumps(
            {
                "file_format_version": "1.0.0",
                "runtime": {
                    "name": "Frico Deterministic Mock OpenXR Runtime",
                    "library_path": "/usr/lib/libfrico_mock_openxr_runtime.so",
                },
            },
            indent=2,
        )
        + "\n"
    ).encode("utf-8")


def build_initramfs(
    manifest: RuntimeManifest,
    inputs_dir: Path,
    output_path: Path,
    *,
    kernel_override: Path | None = None,
    kernel_profile: str | None = None,
    allow_unpinned_kernel: bool = False,
    enable_xr: bool = False,
    xr_probe_bin: Path | None = None,
    xr_mock_runtime: Path | None = None,
    init_script: str | None = None,
) -> InitramfsBuildReport:
    """Verify pinned Holo Core inputs and build a deterministic fresh-only cpio.gz initramfs."""
    # Fail fast before expensive extraction if output already exists or is a symlink
    if output_path.is_symlink() or output_path.exists():
        raise InitramfsError(
            f"Refusing to overwrite existing output path or symlink: {output_path}"
        )

    if enable_xr:
        if manifest.xr_profile is None:
            raise InitramfsError("Manifest does not define an optional 'xr_profile' section")
        if xr_probe_bin is None or xr_mock_runtime is None:
            raise InitramfsError(
                "--enable-xr requires both --xr-probe-bin and --xr-mock-runtime paths"
            )

    verification = verify_inputs(
        manifest,
        inputs_dir,
        kernel_override=kernel_override,
        kernel_profile=kernel_profile,
        allow_unpinned_kernel=allow_unpinned_kernel,
        enable_xr=enable_xr,
        xr_probe_bin=xr_probe_bin,
        xr_mock_runtime=xr_mock_runtime,
    )
    if not verification.passed:
        raise InitramfsError(
            "Input integrity verification failed before initramfs build: "
            + "; ".join(verification.errors)
        )

    extracted, verified_members = collect_verified_holo_entries(
        manifest, inputs_dir, enable_xr=enable_xr
    )
    seen_paths: set[str] = {e.path for e in extracted}

    caller_xr_fixtures: dict[str, str] = {}
    if enable_xr:
        assert xr_probe_bin is not None and xr_mock_runtime is not None
        for guest_path, host_path, label in (
            ("usr/bin/frico-xr-probe", xr_probe_bin, "Frico ARM64 OpenXR probe CLI"),
            ("usr/lib/libfrico_mock_openxr_runtime.so", xr_mock_runtime, "Frico mock OpenXR runtime"),
        ):
            if guest_path in seen_paths:
                raise InitramfsError(f"Duplicate initramfs path: {guest_path}")
            try:
                fsize, fsha = validate_aarch64_elf_file(host_path, label)
            except ManifestError as exc:
                raise InitramfsError(str(exc)) from exc
            if fsize > MAX_EXTRACTED_FILE_BYTES:
                raise InitramfsError(f"{label} exceeds size limit ({fsize} bytes)")
            try:
                data = host_path.read_bytes()
            except OSError as exc:
                raise InitramfsError(f"Failed reading {label} {host_path}: {exc}") from exc
            seen_paths.add(guest_path)
            extracted.append(CpioEntry(path=guest_path, mode=stat.S_IFREG | 0o755, data=data))
            caller_xr_fixtures[guest_path] = fsha

        seen_paths.add("etc/openxr/frico_mock_runtime.json")
        extracted.append(
            CpioEntry(
                path="etc/openxr/frico_mock_runtime.json",
                mode=stat.S_IFREG | 0o644,
                data=render_mock_xr_runtime_manifest(),
            )
        )

    dirs: set[str] = {"usr", "usr/bin", "usr/lib", "etc", "dev", "proc", "sys", "tmp", "run"}
    for entry in extracted:
        parts = entry.path.split("/")
        for depth in range(1, len(parts)):
            dirs.add("/".join(parts[:depth]))

    all_entries: list[CpioEntry] = []
    for d in sorted(dirs):
        all_entries.append(CpioEntry(path=d, mode=stat.S_IFDIR | 0o755))

    all_entries.extend(
        [
            CpioEntry(path="bin", mode=stat.S_IFLNK | 0o777, data=b"usr/bin"),
            CpioEntry(path="sbin", mode=stat.S_IFLNK | 0o777, data=b"usr/bin"),
            CpioEntry(path="lib", mode=stat.S_IFLNK | 0o777, data=b"usr/lib"),
            CpioEntry(path="lib64", mode=stat.S_IFLNK | 0o777, data=b"usr/lib"),
            CpioEntry(path="etc/os-release", mode=stat.S_IFLNK | 0o777, data=b"../usr/lib/os-release"),
            CpioEntry(path="dev/console", mode=stat.S_IFCHR | 0o600, rdev_major=5, rdev_minor=1),
            CpioEntry(path="dev/null", mode=stat.S_IFCHR | 0o666, rdev_major=1, rdev_minor=3),
        ]
    )

    all_entries.extend(sorted(extracted, key=lambda e: e.path))

    if init_script is not None:
        effective_init = init_script
    else:
        mock_profile = "steam_frame_ref"
        if enable_xr and manifest.xr_profile is not None:
            mock_profile = str(
                manifest.xr_profile.expected_guest_xr_facts.get("mock_profile", "steam_frame_ref")
            )
        effective_init = render_guest_init_script(enable_xr=enable_xr, mock_profile=mock_profile)

    all_entries.append(
        CpioEntry(path="init", mode=stat.S_IFREG | 0o755, data=effective_init.encode("utf-8"))
    )

    cpio_bytes = encode_cpio_newc(all_entries)
    _write_fresh_gzip_file(output_path, cpio_bytes)

    try:
        size, digest = sha256_file(output_path)
    except ManifestError as exc:
        raise InitramfsError(str(exc)) from exc

    return InitramfsBuildReport(
        manifest_name=manifest.name,
        kernel_profile=verification.kernel_profile,
        enable_xr=enable_xr,
        output_path=str(output_path),
        size=size,
        sha256=digest,
        entry_count=len(all_entries),
        extracted_files=tuple(sorted(e.path for e in extracted)),
        verified_member_digests=verified_members,
        caller_xr_fixtures=caller_xr_fixtures,
    )
