# SPDX-License-Identifier: MIT
"""Verified offline SteamOS Manager (26.4.1-2) PICO 4 identity-only profile & DTB matcher.

Aligned with the actual Valve ``steamos-manager`` package pinned by Overpressure's
PICO 4 ``packages.lock`` (commit ``a78867170d00cbc4cfc6854eb6968813da10eaf3``):
  - Package: ``steamos-manager-26.4.1-2-aarch64.pkg.tar.zst`` (MIT license)
  - Channel: ``https://holo-packages.steamos.cloud/archlinux-deckard-hotfixes/release/0.3.x/``
  - SHA-256: ``7b48224c305685487896434ca253250b9c63104ca22d6fd3ce4b497b9cc72931``

Key runtime facts verified directly from the shipped ``26.4.1-2`` binary and source:
  - Scans ONLY ``/usr/share/steamos-manager/devices/*.toml`` (unsorted ``read_dir``;
    first matching profile wins). ``/etc/steamos-manager/devices`` is NOT loaded.
  - Reads Devicetree root compatible list from ``/proc/device-tree/compatible``
    (NUL-separated string list) and optional relative nodes under ``/proc/device-tree``.
  - Ships ``steam-frame.toml`` (SM8650 Deckard) plus 27 DMI device profiles, and
    ships NO PICO 4 (``pico,phoenix``) profile.
  - All hardware tuning tables (``tdp_limit``, ``fan_speed``, ``gpu_performance``,
    ``gpu_power_profile``, ``battery_charge_limit``, ``performance_profile``,
    ``inputplumber``, ``cec_hw``, ``firmware_debug``) are optional; an identity-only
    ``[[device]]`` profile is valid in both shipped ``26.4.1-2`` and GitLab ``main``
    without activating any unverified power, thermal, GPU, or sysfs controls.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from typing import TYPE_CHECKING, Any

try:
    import tomllib  # Python 3.11+ stdlib
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

from .catalog import PICO4_BOARD_COMPATIBLE, REMAINING_HARD_BLOCKERS
from .elf_audit import EM_AARCH64, ELFParseError, analyze_elf, arm64_audit_batch
from .overlay import (
    OverlayStageError,
    _create_confined_fresh_root,
    _write_confined_new_file,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
SIBLING_VM_DIR = REPO_ROOT / "vm"

from . import _steamos_manager_config, _steamos_manager_dtb

if TYPE_CHECKING:
    from frico_vm.initramfs import CpioEntry

# Preserve the original module access paths for these definitions.
_UNSET = _steamos_manager_config._UNSET
AMBIGUOUS_PICO4_COMPATIBLES = _steamos_manager_config.AMBIGUOUS_PICO4_COMPATIBLES
OUI_PATTERN = _steamos_manager_config.OUI_PATTERN
PICO4_PROFILE_RELPATH = _steamos_manager_config.PICO4_PROFILE_RELPATH
PINNED_STEAMOS_MANAGER_BIN_RELPATH = (
    _steamos_manager_config.PINNED_STEAMOS_MANAGER_BIN_RELPATH
)
PINNED_STEAMOS_MANAGER_BIN_SHA256 = (
    _steamos_manager_config.PINNED_STEAMOS_MANAGER_BIN_SHA256
)
PINNED_STEAMOS_MANAGER_BIN_SIZE = (
    _steamos_manager_config.PINNED_STEAMOS_MANAGER_BIN_SIZE
)
PINNED_STEAMOSCTL_BIN_RELPATH = _steamos_manager_config.PINNED_STEAMOSCTL_BIN_RELPATH
PINNED_STEAMOSCTL_BIN_SHA256 = _steamos_manager_config.PINNED_STEAMOSCTL_BIN_SHA256
PINNED_STEAMOSCTL_BIN_SIZE = _steamos_manager_config.PINNED_STEAMOSCTL_BIN_SIZE
RELEASED_PICO4_DTB_SHA256 = _steamos_manager_config.RELEASED_PICO4_DTB_SHA256
STEAMOS_MANAGER_DEVICES_DIR = _steamos_manager_config.STEAMOS_MANAGER_DEVICES_DIR
STEAMOS_MANAGER_IGNORED_ETC_DEVICES_DIR = (
    _steamos_manager_config.STEAMOS_MANAGER_IGNORED_ETC_DEVICES_DIR
)
STEAMOS_MANAGER_TARGET = _steamos_manager_config.STEAMOS_MANAGER_TARGET
TUNING_CONFIG_SECTIONS = _steamos_manager_config.TUNING_CONFIG_SECTIONS
SteamosManagerError = _steamos_manager_config.SteamosManagerError
render_pico4_identity_profile = _steamos_manager_config.render_pico4_identity_profile
validate_device_config_toml = _steamos_manager_config.validate_device_config_toml
FDT_BEGIN_NODE = _steamos_manager_dtb.FDT_BEGIN_NODE
FDT_END = _steamos_manager_dtb.FDT_END
FDT_END_NODE = _steamos_manager_dtb.FDT_END_NODE
FDT_MAGIC = _steamos_manager_dtb.FDT_MAGIC
FDT_NOP = _steamos_manager_dtb.FDT_NOP
FDT_PROP = _steamos_manager_dtb.FDT_PROP
MAX_DTB_BYTES = _steamos_manager_dtb.MAX_DTB_BYTES
MAX_DTB_TOKENS = _steamos_manager_dtb.MAX_DTB_TOKENS
FdtDeviceTreeIdentity = _steamos_manager_dtb.FdtDeviceTreeIdentity
_align4 = _steamos_manager_dtb._align4
_read_cstr = _steamos_manager_dtb._read_cstr
evaluate_profiles_against_dtb = _steamos_manager_dtb.evaluate_profiles_against_dtb
match_device_config_against_dt = _steamos_manager_dtb.match_device_config_against_dt
parse_fdt_devicetree_identity = _steamos_manager_dtb.parse_fdt_devicetree_identity

RELEASED_PICO4_DTB_SIZE = 156848
DEFAULT_QEMU_CPU = "cortex-a76"
_SANDBOX_PIN_DIR = "/frico-pinned"
# Keep executable bind destinations outside the caller's /guest/usr tree.
_SANDBOX_MANAGER = f"{_SANDBOX_PIN_DIR}/{Path(PINNED_STEAMOS_MANAGER_BIN_RELPATH).name}"
_SANDBOX_CTL = f"{_SANDBOX_PIN_DIR}/{Path(PINNED_STEAMOSCTL_BIN_RELPATH).name}"

DEVICE_MODEL_RE = re.compile(r'Manager2\.DeviceModel:\s*\("([^"]*)",\s*"([^"]*)"\)')
HOST_LIB_SEARCH_DIRS: tuple[Path, ...] = (
    Path("/usr/lib"),
    Path("/lib64"),
    Path("/usr/lib64"),
    Path("/lib"),
)


# Host system directories that private staging must never target.
FORBIDDEN_HOST_PREFIXES: tuple[Path, ...] = tuple(
    Path(p)
    for p in (
        "/usr",
        "/etc",
        "/var",
        "/lib",
        "/lib64",
        "/bin",
        "/sbin",
        "/boot",
        "/sys",
        "/proc",
        "/dev",
        "/run",
        "/opt",
    )
)


def _reject_host_system_path(out_dir: Path) -> None:
    """Refuse staging into host OS system directories (even if non-existent)."""
    expanded = Path(os.path.abspath(os.fspath(out_dir)))
    if expanded == Path("/"):
        raise SteamosManagerError("Refusing to stage steamos-manager profile into '/'")
    for prefix in FORBIDDEN_HOST_PREFIXES:
        if expanded == prefix or prefix in expanded.parents:
            raise SteamosManagerError(
                f"Refusing to stage steamos-manager profile under host system path {prefix}: {out_dir}"
            )


def build_pico4_steamos_manager_cpio_entry() -> CpioEntry:
    """Return a single opt-in ``CpioEntry`` for ``/usr/share/steamos-manager/devices/pico-phoenix.toml``.

    Reuses ``vm/frico_vm/initramfs.py`` read-only so integrated ext4/initramfs runs can
    compose the verified identity-only PICO 4 profile directly without modifying host paths.
    """
    try:
        from frico_vm import initramfs as vm_initramfs  # type: ignore[import-not-found]
    except ImportError:
        vm_str = str(SIBLING_VM_DIR)
        if SIBLING_VM_DIR.is_dir() and vm_str not in sys.path:
            sys.path.insert(0, vm_str)
        try:
            from frico_vm import initramfs as vm_initramfs  # type: ignore[import-not-found]
        except ImportError as exc:
            raise SteamosManagerError(
                f"Unable to import CpioEntry from sibling vm/ ({SIBLING_VM_DIR}): {exc}"
            ) from exc

    content = render_pico4_identity_profile()
    parsed = validate_device_config_toml(f"/{PICO4_PROFILE_RELPATH}", content)
    if not parsed["valid_schema"] or not parsed["identity_only"]:
        raise SteamosManagerError(
            "Internal error: rendered PICO 4 profile failed self-validation"
        )

    return vm_initramfs.CpioEntry(
        path=PICO4_PROFILE_RELPATH,
        mode=stat.S_IFREG | 0o644,
        data=content.encode("utf-8"),
    )


def stage_pico4_steamos_manager_profile(out_dir: Path) -> dict[str, Any]:
    """Opt-in private image staging for the verified identity-only PICO 4 steamos-manager profile.

    Creates a fresh private directory (0700 dirs, 0600 files), refuses symlinks / ``..`` /
    existing targets / host system directories, and writes ONLY
    ``usr/share/steamos-manager/devices/pico-phoenix.toml`` plus ``manifest.json``.
    """
    _reject_host_system_path(out_dir)
    content = render_pico4_identity_profile()
    parsed = validate_device_config_toml(f"/{PICO4_PROFILE_RELPATH}", content)
    if not parsed["valid_schema"] or not parsed["identity_only"]:
        raise SteamosManagerError(
            "Internal error: rendered PICO 4 profile failed self-validation"
        )

    try:
        root_fd, out_real = _create_confined_fresh_root(out_dir)
    except OverlayStageError as exc:
        raise SteamosManagerError(str(exc)) from exc

    raw = content.encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    try:
        try:
            _write_confined_new_file(root_fd, PICO4_PROFILE_RELPATH, raw, 0o600)
        except OverlayStageError as exc:
            raise SteamosManagerError(str(exc)) from exc

        manifest: dict[str, Any] = {
            "schema_version": 1,
            "artifact_kind": "verified_steamos_manager_identity_profile_overlay",
            "target_steamos_manager": dict(STEAMOS_MANAGER_TARGET),
            "target_board_compatible": PICO4_BOARD_COMPATIBLE,
            "excluded_compatibles": sorted(
                AMBIGUOUS_PICO4_COMPATIBLES | {"qcom,sm8650"}
            ),
            "identity_only": True,
            "auto_tuning": False,
            "contains_sysfs_controls": False,
            "contains_proprietary_blobs": False,
            "license": "MIT",
            "output_dir": str(out_real),
            "staged_files": [
                {
                    "relative_path": PICO4_PROFILE_RELPATH,
                    "size_bytes": len(raw),
                    "sha256": digest,
                    "license": "MIT",
                    "active_inside_target_rootfs": True,
                    "identity_only": True,
                    "purpose": (
                        "Verified minimal identity-only steamos-manager 26.4.1-2 device profile "
                        "matching exact Devicetree compatible 'pico,phoenix' (no tuning controls)"
                    ),
                }
            ],
            "boot_ready": False,
            "remaining_hard_blockers": list(REMAINING_HARD_BLOCKERS),
        }
        manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
        try:
            _write_confined_new_file(root_fd, "manifest.json", manifest_bytes, 0o600)
        except OverlayStageError as exc:
            raise SteamosManagerError(str(exc)) from exc
        return manifest
    finally:
        os.close(root_fd)


def _read_regular_file(
    path: Path, label: str, *, limit: int, dir_fd: int | None = None
) -> bytes:
    def open_no_follow(name: str, flags: int) -> int:
        return os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)

    try:
        with open(path, "rb", opener=open_no_follow) as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise SteamosManagerError(f"{label} must be a regular non-symlink file")
            if info.st_size > limit:
                raise SteamosManagerError(f"{label} exceeds {limit} byte limit")
            data = source.read(limit + 1)
    except OSError as exc:
        raise SteamosManagerError(f"Cannot access {label} ({path}): {exc}") from exc
    if len(data) > limit:
        raise SteamosManagerError(f"{label} exceeds {limit} byte limit")
    return data


def _sandbox_sysroot(sysroot_dir: Path) -> Path:
    _reject_host_system_path(sysroot_dir)
    try:
        root = sysroot_dir.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise SteamosManagerError(f"Cannot resolve FOSS sysroot: {sysroot_dir}") from exc
    _reject_host_system_path(root)
    usr = root / "usr"
    if usr.is_symlink() or not usr.is_dir():
        raise SteamosManagerError(f"Verified FOSS sysroot missing real usr/ directory: {usr}")
    return root


def _verify_pinned_guest_binary(
    sysroot: Path,
    relpath: str,
    *,
    expected_size: int,
    expected_sha256: str,
    label: str,
    snapshot_dir: Path,
) -> Path:
    """Copy through a confined read and admit only the private, pinned ELF."""
    source = sysroot / relpath
    snapshot = snapshot_dir / source.name
    dir_flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        with ExitStack() as directories:
            directory = os.open("/", dir_flags)
            directories.callback(os.close, directory)
            for name in source.parts[1:-1]:
                directory = os.open(name, dir_flags, dir_fd=directory)
                directories.callback(os.close, directory)
            raw = _read_regular_file(
                Path(source.name), label, limit=expected_size, dir_fd=directory
            )
    except OSError as exc:
        raise SteamosManagerError(
            f"Cannot open pinned {label} below the sysroot without following symlinks"
        ) from exc
    if len(raw) != expected_size:
        raise SteamosManagerError(
            f"Pinned {label} integrity mismatch (refusing unpinned/arbitrary binary): "
            f"got size={len(raw)}, expected size={expected_size}"
        )
    system_src = REPO_ROOT / "system" / "src"
    if (system_src / "frico_system").is_dir() and str(system_src) not in sys.path:
        sys.path.insert(0, str(system_src))
    try:
        from frico_system.integrity import IntegrityError, verify_file_sha256
    except ImportError:
        raise SteamosManagerError("The offline Rust artifact adapter is unavailable.") from None
    try:
        with snapshot.open("xb") as output:
            output.write(raw)
            os.fchmod(output.fileno(), 0o500)
        _, size = verify_file_sha256(
            snapshot, expected_sha256, max_bytes=expected_size, label=label
        )
    except IntegrityError as exc:
        detail = str(exc).replace(str(snapshot), f"/{relpath}")
        raise SteamosManagerError(f"Pinned {label} integrity mismatch: {detail}") from None
    except OSError:
        raise SteamosManagerError(f"Cannot create private snapshot for {label}") from None
    if size != expected_size:
        raise SteamosManagerError(f"Pinned {label} snapshot size mismatch")
    try:
        elf = analyze_elf(snapshot, display_path=f"/{relpath}", follow_symlinks=False)
    except ELFParseError as exc:
        detail = str(exc).replace(str(snapshot), f"/{relpath}")
        raise SteamosManagerError(f"Pinned {label} failed ELF check: {detail}") from None
    if elf.machine_id != EM_AARCH64:
        raise SteamosManagerError(
            f"Pinned {label} is not AArch64 ELF (machine={elf.machine_name}); native execution forbidden"
        )
    return snapshot


def _resolve_host_elf_closure(
    binaries: Sequence[Path],
) -> tuple[Path, list[tuple[Path, str]]]:
    """Resolve ONLY the exact host interpreter + transitive DT_NEEDED libraries via pure-Python ELF parsing."""
    interp_path: Path | None = None
    soname_to_real: dict[str, Path] = {}
    queue: list[Path] = []
    seen_real: set[Path] = set()

    for b in binaries:
        real_b = b.resolve(strict=True)
        if real_b not in seen_real:
            seen_real.add(real_b)
            queue.append(real_b)

    while queue:
        cur = queue.pop(0)
        try:
            elf = analyze_elf(cur, follow_symlinks=True)
        except ELFParseError as exc:
            raise SteamosManagerError(
                f"Failed to inspect host helper ELF {cur}: {exc}"
            ) from exc

        if elf.interp:
            cand_interp = Path(elf.interp)
            if not cand_interp.is_file():
                raise SteamosManagerError(
                    f"Host ELF interpreter missing: {cand_interp}"
                )
            real_interp = cand_interp.resolve(strict=True)
            if interp_path is None:
                interp_path = real_interp
            elif interp_path != real_interp:
                raise SteamosManagerError(
                    f"Inconsistent host ELF interpreters: {interp_path} vs {real_interp}"
                )
            soname_to_real[cand_interp.name] = real_interp

        for soname in elf.needed_libs:
            if soname in soname_to_real:
                continue
            found: Path | None = None
            for search_dir in HOST_LIB_SEARCH_DIRS:
                cand = search_dir / soname
                if cand.is_file():
                    found = cand.resolve(strict=True)
                    break
            if found is None:
                raise SteamosManagerError(
                    f"Cannot resolve required host library {soname!r} for sandboxed helper {cur}"
                )
            soname_to_real[soname] = found
            if found not in seen_real:
                seen_real.add(found)
                queue.append(found)

    if interp_path is None:
        raise SteamosManagerError(
            "Could not determine host ELF dynamic linker for bwrap sandbox"
        )

    return interp_path, sorted(
        (real_p, soname) for soname, real_p in soname_to_real.items()
    )


def _require_host_sandbox_tool(name: str) -> Path:
    resolved = shutil.which(name)
    if resolved is None:
        raise SteamosManagerError(
            f"Required sandboxing tool {name!r} not found in PATH; refusing unisolated fallback"
        )
    return Path(resolved).resolve(strict=True)


def _build_bwrap_sandbox_command(
    *,
    bwrap_bin: Path,
    host_bins: Mapping[str, Path],
    extra_bwrap_args: Sequence[str],
    inner_argv: Sequence[str],
) -> tuple[list[str], Path]:
    """Build a fail-closed ``bwrap --unshare-all`` command with minimal ``/host-emu`` allowlist.

    Enforces:
      - ``--unshare-all`` (user, ipc, pid, net, uts, cgroup; never ``--share-net``)
      - ``--uid 1000 --gid 1000 --die-with-parent --new-session --clearenv``
      - Blank ``--tmpfs /`` root with ONLY allowlisted host binaries & their exact ELF libs
        bound read-only under ``/host-emu/{bin,lib}``
      - Minimal ``--dev /dev``, fresh ``--proc /proc``, private empty ``--tmpfs /sys``,
        private ``--tmpfs /etc``, private ``--tmpfs /tmp``
      - Zero host ``/home``, real ``/sys``, real ``/etc``, host ``/usr``, host D-Bus, or network
    """
    interp_real, host_libs = _resolve_host_elf_closure(list(host_bins.values()))

    cmd: list[str] = [
        str(bwrap_bin),
        "--unshare-all",
        "--uid",
        "1000",
        "--gid",
        "1000",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--tmpfs",
        "/",
        "--dir",
        "/host-emu",
        "--dir",
        "/host-emu/bin",
        "--dir",
        "/host-emu/lib",
        "--dir",
        "/tmp",
        "--dir",
        "/tmp/home",
        "--dir",
        "/tmp/run",
        "--dir",
        "/tmp/config",
        "--dir",
        "/tmp/state",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/sys",
        "--tmpfs",
        "/etc",
        "--setenv",
        "HOME",
        "/tmp/home",
        "--setenv",
        "XDG_CONFIG_HOME",
        "/tmp/config",
        "--setenv",
        "XDG_STATE_HOME",
        "/tmp/state",
        "--setenv",
        "XDG_RUNTIME_DIR",
        "/tmp/run",
        "--setenv",
        "RUST_LOG",
        "info",
    ]
    for bin_name, real_bin in sorted(host_bins.items()):
        cmd.extend(
            [
                "--ro-bind",
                str(real_bin.resolve(strict=True)),
                f"/host-emu/bin/{bin_name}",
            ]
        )
    for real_lib, soname in host_libs:
        cmd.extend(["--ro-bind", str(real_lib), f"/host-emu/lib/{soname}"])
    cmd.extend(extra_bwrap_args)
    cmd.append("--")
    cmd.extend(inner_argv)
    return cmd, interp_real


def verify_profile_with_manager_binary(
    profile_path: Path,
    *,
    sysroot_dir: Path,
    timeout_sec: float = 15.0,
) -> dict[str, Any]:
    """Validate a TOML profile using the pinned ``steamos-manager 26.4.1-2`` inside ``bwrap --unshare-all``.

    Fail-closed confinement:
      - Requires ``bwrap`` (``--unshare-all``) and ``qemu-aarch64``; no native execution or
        unisolated fallback if prerequisites are missing.
      - Verifies the exact pinned SHA-256 and AArch64 ELF of the private
        ``steamos-manager`` (``26.4.1-2``) snapshot passed to QEMU.
      - Exposes ONLY minimal allowlisted host libraries for ``qemu-aarch64`` under
        ``/host-emu/lib`` and the caller's read-only guest ``/guest/usr`` for runtime
        dependencies; zero host ``/usr``, ``/home``, real ``/sys``, real ``/etc``,
        host D-Bus, mounts, devices, or network.
    """
    if not (1.0 <= timeout_sec <= 60.0):
        raise SteamosManagerError(
            f"timeout_sec must be between 1 and 60, got {timeout_sec}"
        )
    if not profile_path.is_file():
        raise SteamosManagerError(f"Profile path is not a regular file: {profile_path}")

    bwrap_bin = _require_host_sandbox_tool("bwrap")
    qemu_bin = _require_host_sandbox_tool("qemu-aarch64")
    sysroot = _sandbox_sysroot(sysroot_dir)
    with tempfile.TemporaryDirectory(prefix="frico-sm-profile-") as td:
        manager = _verify_pinned_guest_binary(
            sysroot,
            PINNED_STEAMOS_MANAGER_BIN_RELPATH,
            expected_size=PINNED_STEAMOS_MANAGER_BIN_SIZE,
            expected_sha256=PINNED_STEAMOS_MANAGER_BIN_SHA256,
            label="steamos-manager 26.4.1-2 binary",
            snapshot_dir=Path(td),
        )
        interp_real, _ = _resolve_host_elf_closure([qemu_bin])
        cmd, _ = _build_bwrap_sandbox_command(
            bwrap_bin=bwrap_bin,
            host_bins={"qemu-aarch64": qemu_bin},
            extra_bwrap_args=[
                "--tmpfs",
                "/guest",
                "--ro-bind",
                str(sysroot / "usr"),
                "/guest/usr",
                "--symlink",
                "usr/lib",
                "/guest/lib",
                "--dir",
                _SANDBOX_PIN_DIR,
                "--ro-bind",
                str(manager),
                _SANDBOX_MANAGER,
                "--ro-bind",
                str(profile_path.resolve(strict=True)),
                "/tmp/profile.toml",
                "--setenv",
                "DBUS_SESSION_BUS_ADDRESS",
                "unix:path=/tmp/run/closed-session-bus",
                "--setenv",
                "DBUS_SYSTEM_BUS_ADDRESS",
                "unix:path=/tmp/run/closed-system-bus",
            ],
            inner_argv=[
                f"/host-emu/lib/{interp_real.name}",
                "--library-path",
                "/host-emu/lib",
                "/host-emu/bin/qemu-aarch64",
                "-cpu",
                DEFAULT_QEMU_CPU,
                "-L",
                "/guest",
                _SANDBOX_MANAGER,
                "--device-config",
                "/tmp/profile.toml",
            ],
        )
        try:
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            detail = str(exc).replace(td, "<private snapshot>")
            raise SteamosManagerError(f"Sandboxed steamos-manager invocation failed: {detail}") from None

    stdout = proc.stdout.strip().replace(td, "<private snapshot>")
    stderr = proc.stderr.strip().replace(td, "<private snapshot>")
    if stderr.startswith("bwrap:"):
        raise SteamosManagerError(f"bwrap sandbox enforcement failed: {stderr}")

    combined = f"{stdout}\n{stderr}"
    toml_error = (
        "TOML parse error" in stderr or "Failed to read config file" in combined
    )
    reached_closed_dbus = "Error connecting to DBus" in combined and not toml_error
    return {
        "sandbox": "bwrap_unshare_all_qemu_aarch64",
        "qemu_cpu": DEFAULT_QEMU_CPU,
        "profile_path": str(profile_path),
        "pinned_manager_sha256": PINNED_STEAMOS_MANAGER_BIN_SHA256,
        "return_code": proc.returncode,
        "toml_accepted": reached_closed_dbus,
        "toml_rejected": toml_error,
        "stdout": stdout,
        "stderr": stderr,
        "host_isolated": True,
        "physical_hardware_verified": False,
        "boot_ready": False,
    }


def _make_ephemeral_dbus_config(bus_type: str, socket_path: str) -> str:
    return (
        '<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"\n'
        ' "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">\n'
        "<busconfig>\n"
        f"  <type>{bus_type}</type>\n"
        "  <keep_umask/>\n"
        f"  <listen>unix:path={socket_path}</listen>\n"
        "  <auth>EXTERNAL</auth>\n"
        "  <auth>ANONYMOUS</auth>\n"
        "  <allow_anonymous/>\n"
        '  <policy context="default">\n'
        '    <allow send_destination="*" eavesdrop="true"/>\n'
        '    <allow eavesdrop="true"/>\n'
        '    <allow own="*"/>\n'
        "  </policy>\n"
        "</busconfig>\n"
    )


@arm64_audit_batch
def verify_automatic_selection_in_sandbox(
    *,
    sysroot_dir: Path,
    dtb_path: Path | None = None,
    compatible_list: Sequence[str] | None = None,
    extra_profiles: Mapping[str, str] | None = None,
    timeout_sec: float = 20.0,
) -> dict[str, Any]:
    """Exercise actual automatic ``DeviceConfig::load()`` selection inside ``bwrap --unshare-all``.

    Runs the pinned shipped ``steamos-manager 26.4.1-2`` binary WITHOUT ``--device-config``
    against the default ``/usr/share/steamos-manager/devices/*.toml`` search path (all
    shipped profiles from ``sysroot_dir`` plus optional ``extra_profiles``) and a private
    synthetic ``/proc/device-tree/compatible`` populated from ``dtb_path`` or
    ``compatible_list``. Queries ``Manager2.DeviceModel`` over ephemeral zero-activation
    in-sandbox ``dbus-daemon`` instances using the pinned ``steamosctl`` binary.

    Isolation & limits:
      - Strictly inside ``bwrap --unshare-all`` (zero host bus, host ``/home``, real
        ``/sys``, real ``/etc``, host ``/usr``, mounts, devices, activation, or network).
      - QEMU opens private pinned copies of both executables; guest dependencies
        still come from the caller's read-only sysroot.
      - Uses an empty read-only ``platform.toml`` and private in-memory tmpfs ``/sys``
        (never touches real sysfs).
      - Exercises synthetic Devicetree fixtures only (``physical_hardware_verified: False``).
      - Note: under ``qemu-aarch64 -L``, ``openat`` translates ``/proc/device-tree/compatible``
        to the guest prefix while ``statx`` (used by ``dt.present``) does not; this harness
        verifies ``dt.compatible`` selection and explicitly documents that boundary.
    """
    if not (2.0 <= timeout_sec <= 60.0):
        raise SteamosManagerError(
            f"timeout_sec must be between 2 and 60, got {timeout_sec}"
        )
    if (dtb_path is None) == (compatible_list is None):
        raise SteamosManagerError("Specify exactly one of dtb_path or compatible_list")

    dtb_sha256: str | None = None
    dtb_model: str | None = None
    if dtb_path is not None:
        dtb = _read_regular_file(dtb_path, "DTB file", limit=MAX_DTB_BYTES)
        dtb_sha256 = hashlib.sha256(dtb).hexdigest()
        dt_id = parse_fdt_devicetree_identity(dtb)
        compat_tuple = dt_id.root_compatible
        dtb_model = dt_id.root_model
    else:
        assert compatible_list is not None
        cleaned: list[str] = []
        for entry in compatible_list:
            if not isinstance(entry, str) or not entry or "\x00" in entry:
                raise SteamosManagerError(
                    f"Invalid Devicetree compatible entry: {entry!r}"
                )
            cleaned.append(entry)
        compat_tuple = tuple(cleaned)
    if not compat_tuple:
        raise SteamosManagerError("Devicetree root compatible list is empty")

    bwrap_bin = _require_host_sandbox_tool("bwrap")
    qemu_bin = _require_host_sandbox_tool("qemu-aarch64")
    dbus_daemon_bin = _require_host_sandbox_tool("dbus-daemon")
    sh_bin = _require_host_sandbox_tool("sh")
    sleep_bin = _require_host_sandbox_tool("sleep")
    mkdir_bin = _require_host_sandbox_tool("mkdir")
    mkfifo_bin = _require_host_sandbox_tool("mkfifo")

    sysroot_real = _sandbox_sysroot(sysroot_dir)
    shipped_devices_dir = sysroot_real / STEAMOS_MANAGER_DEVICES_DIR

    host_bins = {
        "qemu-aarch64": qemu_bin,
        "dbus-daemon": dbus_daemon_bin,
        "sh": sh_bin,
        "sleep": sleep_bin,
        "mkdir": mkdir_bin,
        "mkfifo": mkfifo_bin,
    }
    with tempfile.TemporaryDirectory(prefix="frico-sm-autosel-") as td:
        tmp = Path(td)
        manager = _verify_pinned_guest_binary(
            sysroot_real,
            PINNED_STEAMOS_MANAGER_BIN_RELPATH,
            expected_size=PINNED_STEAMOS_MANAGER_BIN_SIZE,
            expected_sha256=PINNED_STEAMOS_MANAGER_BIN_SHA256,
            label="steamos-manager 26.4.1-2 binary",
            snapshot_dir=tmp,
        )
        steamosctl = _verify_pinned_guest_binary(
            sysroot_real,
            PINNED_STEAMOSCTL_BIN_RELPATH,
            expected_size=PINNED_STEAMOSCTL_BIN_SIZE,
            expected_sha256=PINNED_STEAMOSCTL_BIN_SHA256,
            label="steamosctl 26.4.1-2 binary",
            snapshot_dir=tmp,
        )
        if (
            not shipped_devices_dir.is_dir()
            or shipped_devices_dir.resolve() != shipped_devices_dir
        ):
            raise SteamosManagerError(
                f"Verified FOSS sysroot missing real shipped devices dir: {shipped_devices_dir}"
            )
        interp_real, _ = _resolve_host_elf_closure(list(host_bins.values()))
        sm_share = tmp / "sm_share"
        sm_devs = sm_share / "devices"
        sm_devs.mkdir(parents=True)

        shipped_count = 0
        for item in sorted(shipped_devices_dir.iterdir()):
            if item.is_file() and not item.is_symlink() and item.suffix == ".toml":
                (sm_devs / item.name).write_bytes(item.read_bytes())
                shipped_count += 1
        if shipped_count == 0:
            raise SteamosManagerError(
                f"No shipped .toml device profiles found in {shipped_devices_dir}"
            )

        added_profiles: list[str] = []
        for fname, content in (extra_profiles or {}).items():
            if (
                not fname.endswith(".toml")
                or "/" in fname
                or "\\" in fname
                or fname in (".", "..")
                or "\x00" in fname
            ):
                raise SteamosManagerError(f"Unsafe extra_profiles filename: {fname!r}")
            (sm_devs / fname).write_text(content, encoding="utf-8")
            added_profiles.append(fname)

        # Empty platform.toml ensures zero external helper scripts or systemd units are configured
        (sm_share / "platform.toml").write_text(
            "# Empty isolated test platform.toml (no scripts/services)\n",
            encoding="utf-8",
        )

        dt_dir = tmp / "device-tree"
        dt_dir.mkdir()
        (dt_dir / "compatible").write_bytes(
            ("\x00".join(compat_tuple) + "\x00").encode("utf-8")
        )

        syn_etc = tmp / "syn_etc"
        syn_etc.mkdir()
        (syn_etc / "passwd").write_text(
            "sandbox:x:1000:1000::/tmp/home:/host-emu/bin/sh\n", encoding="utf-8"
        )
        (syn_etc / "group").write_text("sandbox:x:1000:\n", encoding="utf-8")
        (syn_etc / "nsswitch.conf").write_text(
            "passwd: files\ngroup: files\n", encoding="utf-8"
        )

        sys_bus_conf = tmp / "dbus-system.conf"
        ses_bus_conf = tmp / "dbus-session.conf"
        sys_bus_conf.write_text(
            _make_ephemeral_dbus_config("system", "/tmp/run/system-bus"),
            encoding="utf-8",
        )
        ses_bus_conf.write_text(
            _make_ephemeral_dbus_config("session", "/tmp/run/session-bus"),
            encoding="utf-8",
        )

        runner_script = tmp / "run-auto-select.sh"
        runner_script.write_text(
            f"""set -eu
LD=/host-emu/lib/{interp_real.name}
QEMU=/host-emu/bin/qemu-aarch64
QEMU_CPU={DEFAULT_QEMU_CPU}
export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/tmp/run/system-bus
export DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/run/session-bus

# In-memory tmpfs stub under private /sys so root daemon initializes without touching host sysfs
"$LD" --library-path /host-emu/lib /host-emu/bin/mkdir -p /sys/kernel/tracing/instances/steamos-log-submitter/events/oom/mark_victim
"$LD" --library-path /host-emu/lib /host-emu/bin/mkfifo /sys/kernel/tracing/instances/steamos-log-submitter/trace_pipe
exec 3<>/sys/kernel/tracing/instances/steamos-log-submitter/trace_pipe
printf '[services.ds_inhibit]\\nenabled = false\\n' >/etc/steamos-manager/state.toml

"$LD" --library-path /host-emu/lib /host-emu/bin/dbus-daemon --config-file=/tmp/dbus-system.conf --nofork >/tmp/dbus-sys.log 2>&1 &
"$LD" --library-path /host-emu/lib /host-emu/bin/dbus-daemon --config-file=/tmp/dbus-session.conf --nofork >/tmp/dbus-ses.log 2>&1 &

i=0
while {{ [ ! -S /tmp/run/system-bus ] || [ ! -S /tmp/run/session-bus ]; }} && [ $i -lt 40 ]; do
    i=$((i + 1))
    "$LD" --library-path /host-emu/lib /host-emu/bin/sleep 0.05
done

# Start pinned steamos-manager 26.4.1-2 with NO --device-config (default automatic discovery)
"$LD" --library-path /host-emu/lib "$QEMU" -cpu "$QEMU_CPU" -L /guest {_SANDBOX_MANAGER} -r >/tmp/sm-root.log 2>&1 &
"$LD" --library-path /host-emu/lib /host-emu/bin/sleep 0.3
"$LD" --library-path /host-emu/lib "$QEMU" -cpu "$QEMU_CPU" -L /guest {_SANDBOX_MANAGER} >/tmp/sm-user.log 2>&1 &

out=""
i=0
while [ $i -lt 40 ]; do
    out=$("$LD" --library-path /host-emu/lib "$QEMU" -cpu "$QEMU_CPU" -L /guest {_SANDBOX_CTL} get-all-properties 2>/tmp/ctl.err || true)
    case "$out" in
        *DeviceModel*) break ;;
    esac
    i=$((i + 1))
    "$LD" --library-path /host-emu/lib /host-emu/bin/sleep 0.1
done

printf '%s\\n' "$out"
exit 0
""",
            encoding="utf-8",
        )

        cmd, _ = _build_bwrap_sandbox_command(
            bwrap_bin=bwrap_bin,
            host_bins=host_bins,
            extra_bwrap_args=[
                "--tmpfs",
                "/var",
                "--dir",
                "/var/lib",
                "--dir",
                "/var/lib/steamos-manager",
                "--dir",
                "/etc/steamos-manager",
                "--ro-bind",
                str(syn_etc / "passwd"),
                "/etc/passwd",
                "--ro-bind",
                str(syn_etc / "group"),
                "/etc/group",
                "--ro-bind",
                str(syn_etc / "nsswitch.conf"),
                "/etc/nsswitch.conf",
                "--tmpfs",
                "/guest",
                "--ro-bind",
                str(sysroot_real / "usr"),
                "/guest/usr",
                "--symlink",
                "usr/lib",
                "/guest/lib",
                "--dir",
                _SANDBOX_PIN_DIR,
                "--ro-bind",
                str(manager),
                _SANDBOX_MANAGER,
                "--ro-bind",
                str(steamosctl),
                _SANDBOX_CTL,
                "--ro-bind",
                str(sm_share),
                "/guest/usr/share/steamos-manager",
                "--ro-bind",
                str(sm_share),
                "/usr/share/steamos-manager",
                "--dir",
                "/guest/proc",
                "--ro-bind",
                str(dt_dir),
                "/guest/proc/device-tree",
                "--ro-bind",
                str(sys_bus_conf),
                "/tmp/dbus-system.conf",
                "--ro-bind",
                str(ses_bus_conf),
                "/tmp/dbus-session.conf",
                "--ro-bind",
                str(runner_script),
                "/tmp/run-auto-select.sh",
            ],
            inner_argv=[
                f"/host-emu/lib/{interp_real.name}",
                "--library-path",
                "/host-emu/lib",
                "/host-emu/bin/sh",
                "/tmp/run-auto-select.sh",
            ],
        )

        try:
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            detail = str(exc).replace(td, "<private snapshot>")
            raise SteamosManagerError(f"Sandboxed automatic selection run failed: {detail}") from None

    stdout = proc.stdout.replace(td, "<private snapshot>")
    stderr = proc.stderr.strip().replace(td, "<private snapshot>")
    if stderr.startswith("bwrap:"):
        raise SteamosManagerError(f"bwrap sandbox enforcement failed: {stderr}")

    match = DEVICE_MODEL_RE.search(stdout)
    if match is None:
        raise SteamosManagerError(
            "Sandboxed steamos-manager/steamosctl did not return Manager2.DeviceModel "
            f"(rc={proc.returncode}, stderr={stderr!r}, stdout={stdout.strip()!r})"
        )
    device_model = [match.group(1), match.group(2)]
    return {
        "sandbox": "bwrap_unshare_all_qemu_aarch64_ephemeral_dbus",
        "qemu_cpu": DEFAULT_QEMU_CPU,
        "pinned_manager_sha256": PINNED_STEAMOS_MANAGER_BIN_SHA256,
        "pinned_steamosctl_sha256": PINNED_STEAMOSCTL_BIN_SHA256,
        "default_search_path_used": True,
        "device_config_override_used": False,
        "shipped_profile_count": shipped_count,
        "extra_profiles_installed": added_profiles,
        "dtb_path": str(dtb_path) if dtb_path is not None else None,
        "dtb_sha256": dtb_sha256,
        "dtb_model": dtb_model,
        "synthetic_root_compatible": list(compat_tuple),
        "device_model_observed": device_model,
        "selected": device_model != ["unknown", "unknown"],
        "return_code": proc.returncode,
        "host_isolated": True,
        "synthetic_devicetree": True,
        "physical_hardware_verified": False,
        "boot_ready": False,
    }
