# SPDX-License-Identifier: MIT
"""Read-only bridge to sibling frico_system, frico_steamframe, and frico_target for private ext4 rootfs assembly."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import importlib.util
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import sys
import tempfile
from typing import Any

from .initramfs import (
    CpioEntry,
    InitramfsError,
    MAX_EXTRACTED_FILE_BYTES,
    _validate_symlink_target,
    collect_verified_holo_entries,
    extract_allowlisted_entries,
    render_guest_init_script,
    render_mock_xr_runtime_manifest,
)
from .manifest import (
    InputVerificationReport,
    ManifestError,
    RuntimeManifest,
    VerifiedInput,
    resolve_input_file,
    sha256_file,
    validate_aarch64_elf_bytes,
    validate_aarch64_elf_file,
    verify_inputs,
)

# Key curated PICO 4 target/ files compared by SHA-256 between host stage_dir/manifest.json and live guest.
JOINT_TARGET_KEY_CHECKS: tuple[tuple[str, str, str], ...] = (
    (
        "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
        "FRICO_VM_TARGET_DRIVER_MONADO_SHA256",
        "xr",
    ),
    (
        "usr/lib/libopenxr_monado.so",
        "FRICO_VM_TARGET_LIBOPENXR_MONADO_SHA256",
        "xr",
    ),
    (
        "etc/openxr/1/active_runtime.json",
        "FRICO_VM_TARGET_ACTIVE_RUNTIME_SHA256",
        "xr_config",
    ),
    (
        "usr/share/openxr/1/openxr_monado.json",
        "FRICO_VM_TARGET_OPENXR_MONADO_JSON_SHA256",
        "xr_config",
    ),
    (
        "etc/pipewire/pipewire.conf.d/51-pico4-quantum.conf",
        "FRICO_VM_TARGET_AUDIO_PIPEWIRE_SHA256",
        "audio",
    ),
    (
        "usr/share/alsa/ucm2/conf.d/sm8250/PICO4.conf",
        "FRICO_VM_TARGET_AUDIO_UCM_SHA256",
        "audio",
    ),
    (
        "etc/NetworkManager/conf.d/50-pico4-wifi-address.conf",
        "FRICO_VM_TARGET_NET_WIFI_SHA256",
        "network",
    ),
    (
        "usr/lib/systemd/network/10-pico4-wlan.link",
        "FRICO_VM_TARGET_NET_LINK_SHA256",
        "network",
    ),
    (
        "usr/lib/systemd/zram-generator.conf.d/50-pico4.conf",
        "FRICO_VM_TARGET_ZRAM_SHA256",
        "network",
    ),
    (
        "usr/bin/pico4-fan",
        "FRICO_VM_TARGET_POWER_FAN_SHA256",
        "power",
    ),
    (
        "usr/libexec/pico4/battery-guard",
        "FRICO_VM_TARGET_POWER_BATT_SHA256",
        "power",
    ),
    (
        "usr/share/frico/pico4-target-manifest.json",
        "FRICO_VM_TARGET_MANIFEST_SHA256",
        "provenance",
    ),
)

# Paths from uncropped pico4-base / privileged hardware units that MUST NOT appear in curated --steamframe runs.
FORBIDDEN_UNCROPPED_TARGET_PATHS: tuple[str, ...] = (
    "usr/lib/systemd/system-preset/50-pico4-base.preset",
    "etc/sysctl.d/50-pico4-memory.conf",
    "usr/lib/systemd/system/pico4-fan.service",
    "usr/lib/systemd/system/pico4-monado.service",
    "usr/lib/systemd/system/pico4-session.service",
)

STEAMFRAME_INIT_PATH = "/usr/lib/systemd/systemd"
STEAMFRAME_SMOKE_TARGET = "frico-steamframe-smoke.target"

# Original MIT-licensed non-deployment systemd service running before frico-steamframe-report.service.
# Future ARM64 Monado client verification services attach cleanly with:
#   After=frico-vm-joint-probe.service
#   Before=frico-steamframe-report.service
#   symlinked under etc/systemd/system/frico-steamframe-smoke.target.wants/
FRICO_JOINT_PROBE_SERVICE = """# SPDX-License-Identifier: MIT
# NON-DEPLOYMENT VERIFICATION ARTIFACT: isolated QEMU joint ext4 + curated target + XR probe.
[Unit]
Description=Frico Joint Ext4 + Curated PICO 4 Target + OpenXR Probe
After=basic.target frico-steamframe-ok.service frico-steamframe-deliberate-fail.service
Before=frico-steamframe-report.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/libexec/frico/frico-vm-joint-probe.sh
StandardInput=tty
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
"""


class Ext4RootError(RuntimeError):
    """Raised when assembling or verifying the private ext4 rootfs fails."""


@dataclass(frozen=True)
class OverlayMountSpec:
    path: Path
    target_prefix: str = ""
    verify_manifest: bool = False


@dataclass(frozen=True)
class Ext4RootBuildReport:
    manifest_name: str
    kernel_profile: str
    enable_xr: bool
    output_path: str
    system_manifest_path: str
    size: int
    sha256: str
    volume_label: str
    entry_count: int
    e2fsck_verified: bool
    frico_system_packages: tuple[str, ...]
    verified_member_digests: dict[str, str]
    caller_xr_fixtures: dict[str, str]
    overlay_count: int
    init_path: str
    steamframe: bool = False
    target_overlay_tree_sha256: str | None = None
    target_packages: tuple[str, ...] = ()
    target_member_digests: dict[str, str] = field(default_factory=dict)
    deduped_paths: tuple[str, ...] = ()
    driver_smoke_enabled: bool = False
    target_verified_overlaps: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "manifest_name": self.manifest_name,
            "kernel_profile": self.kernel_profile,
            "enable_xr": self.enable_xr,
            "steamframe": self.steamframe,
            "driver_smoke_enabled": self.driver_smoke_enabled,
            "output_path": self.output_path,
            "system_manifest_path": self.system_manifest_path,
            "size": self.size,
            "sha256": self.sha256,
            "volume_label": self.volume_label,
            "entry_count": self.entry_count,
            "e2fsck_verified": self.e2fsck_verified,
            "frico_system_packages": list(self.frico_system_packages),
            "verified_member_digests": dict(self.verified_member_digests),
            "caller_xr_fixtures": dict(self.caller_xr_fixtures),
            "overlay_count": self.overlay_count,
            "init_path": self.init_path,
        }
        if self.steamframe:
            payload["target_overlay_tree_sha256"] = self.target_overlay_tree_sha256
            payload["target_packages"] = list(self.target_packages)
            payload["target_member_digests"] = dict(self.target_member_digests)
            payload["deduped_paths"] = list(self.deduped_paths)
            if self.driver_smoke_enabled:
                payload["target_verified_overlaps"] = list(self.target_verified_overlaps)
        return payload


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _import_frico_system() -> tuple[Any, Any]:
    """Import sibling system/src/frico_system strictly read-only without modifying system/."""
    try:
        from frico_system import assembler, vfs  # type: ignore[import-not-found]
        return assembler, vfs
    except ImportError:
        system_src = _repo_root() / "system" / "src"
        if not (system_src / "frico_system").is_dir():
            raise Ext4RootError(
                f"Sibling frico_system package not found at {system_src}; cannot assemble ext4 root"
            )
        if str(system_src) not in sys.path:
            sys.path.insert(0, str(system_src))
        try:
            from frico_system import assembler, vfs  # type: ignore[import-not-found]
            return assembler, vfs
        except ImportError as exc:
            raise Ext4RootError(f"Failed importing frico_system from {system_src}: {exc}") from exc


def _import_frico_steamframe() -> Any:
    """Import sibling steamframe/src/frico_steamframe.systemd_vm strictly read-only."""
    try:
        from frico_steamframe import systemd_vm  # type: ignore[import-not-found]
        return systemd_vm
    except ImportError:
        sf_src = _repo_root() / "steamframe" / "src"
        if not (sf_src / "frico_steamframe").is_dir():
            raise Ext4RootError(
                f"Sibling frico_steamframe package not found at {sf_src}; cannot run --steamframe mode"
            )
        if str(sf_src) not in sys.path:
            sys.path.insert(0, str(sf_src))
        try:
            from frico_steamframe import systemd_vm  # type: ignore[import-not-found]
            return systemd_vm
        except ImportError as exc:
            raise Ext4RootError(f"Failed importing frico_steamframe from {sf_src}: {exc}") from exc


def _import_frico_target() -> tuple[Any, Any, Any]:
    """Import sibling target/src/frico_target.{catalog,stager,verifier} strictly read-only."""
    try:
        from frico_target import catalog, stager, verifier  # type: ignore[import-not-found]
        return catalog, stager, verifier
    except ImportError:
        tgt_src = _repo_root() / "target" / "src"
        if not (tgt_src / "frico_target").is_dir():
            raise Ext4RootError(
                f"Sibling frico_target package not found at {tgt_src}; cannot stage curated PICO 4 target"
            )
        if str(tgt_src) not in sys.path:
            sys.path.insert(0, str(tgt_src))
        try:
            from frico_target import catalog, stager, verifier  # type: ignore[import-not-found]
            return catalog, stager, verifier
        except ImportError as exc:
            raise Ext4RootError(f"Failed importing frico_target from {tgt_src}: {exc}") from exc


_XR_MONADO_DIAG_CACHE: Any = None


def _import_frico_xr_monado_diag() -> Any:
    """Import sibling xr/tools/real_monado_openxr_diag.py strictly read-only."""
    global _XR_MONADO_DIAG_CACHE
    if _XR_MONADO_DIAG_CACHE is not None:
        return _XR_MONADO_DIAG_CACHE
    diag_path = _repo_root() / "xr" / "tools" / "real_monado_openxr_diag.py"
    if not diag_path.is_file():
        raise Ext4RootError(
            f"Sibling real Monado OpenXR diagnostic not found at {diag_path}; cannot run --steamframe --enable-xr"
        )
    spec = importlib.util.spec_from_file_location("_frico_xr_real_monado_diag_ro", diag_path)
    if spec is None or spec.loader is None:
        raise Ext4RootError(f"Failed creating module spec for {diag_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    try:
        spec.loader.exec_module(mod)
    except Exception as exc:
        sys.modules.pop(spec.name, None)
        raise Ext4RootError(f"Failed importing {diag_path}: {exc}") from exc
    _XR_MONADO_DIAG_CACHE = mod
    return mod


def _import_frico_xr_driver_smoke() -> Any:
    """Import sibling xr/driver/frico_xr_driver.smoke strictly read-only."""
    try:
        from frico_xr_driver import smoke as driver_smoke  # type: ignore[import-not-found]
        return driver_smoke
    except ImportError:
        drv_dir = _repo_root() / "xr" / "driver"
        if not (drv_dir / "frico_xr_driver" / "smoke.py").is_file():
            raise Ext4RootError(
                f"Sibling frico_xr_driver package not found at {drv_dir}; cannot run --xr-driver-probe-bin"
            )
        if str(drv_dir) not in sys.path:
            sys.path.insert(0, str(drv_dir))
        try:
            from frico_xr_driver import smoke as driver_smoke  # type: ignore[import-not-found]
            return driver_smoke
        except ImportError as exc:
            raise Ext4RootError(f"Failed importing frico_xr_driver from {drv_dir}: {exc}") from exc


REQUIRED_DRIVER_TARGET_OVERLAPS: tuple[str, ...] = (
    "usr/bin/monado-service",
    "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
    "usr/lib/libbasalt.so.2.0.1",
)

FRAME_PREFERRED_DRIVER_PACKAGES: dict[str, tuple[str, str]] = {
    "libdrm": ("archlinux-deckard-hotfixes-0.3.x", "2.4.134-1"),
    "systemd-libs": ("archlinux-deckard-hotfixes-0.3.x", "257.7-2.2"),
    "wayland": ("archlinux-deckard-hotfixes-0.3.x", "1.26.0-1"),
}


def _load_composed_driver_manifest(driver_smoke: Any) -> tuple[Any, Any, Any]:
    """Load and compose xr/driver/ base + service/Basalt delta manifests, verifying Frame pins."""
    try:
        base_manifest = driver_smoke.load_manifest()
        delta_manifest = driver_smoke.load_service_basalt_delta()
        full_manifest = driver_smoke.compose_service_basalt_manifest(base_manifest, delta_manifest)
    except Exception as exc:
        raise Ext4RootError(f"Failed loading xr/driver/ manifests: {exc}") from exc

    pkgs_by_name = {pkg.name: pkg for pkg in full_manifest.packages}
    for pkg_name, (exp_repo, exp_ver) in FRAME_PREFERRED_DRIVER_PACKAGES.items():
        pkg = pkgs_by_name.get(pkg_name)
        if pkg is None or pkg.repo != exp_repo or pkg.version != exp_ver:
            raise Ext4RootError(
                f"Expected Steam Frame {pkg_name} {exp_ver} ({exp_repo}) in xr/driver/ manifest, "
                f"got {pkg.version if pkg else None!r} ({pkg.repo if pkg else None!r})"
            )
    return base_manifest, delta_manifest, full_manifest


def reconcile_driver_entries_with_target(
    driver_entries: list[CpioEntry],
    staged_by_path: dict[str, dict[str, Any]],
) -> tuple[list[CpioEntry], tuple[str, ...]]:
    """Verify driver/ entries overlapping curated target/ are byte/mode-identical and avoid duplicating them."""
    non_target_entries: list[CpioEntry] = []
    verified_overlaps: list[str] = []

    for entry in driver_entries:
        _validate_rel_entry_path(entry.path)
        target_rec = staged_by_path.get(entry.path)
        if target_rec is None:
            non_target_entries.append(entry)
            continue

        kind = target_rec.get("kind")
        if stat.S_ISREG(entry.mode):
            if kind != "file":
                raise Ext4RootError(
                    f"Target overlap kind mismatch at /{entry.path}: driver has regular file, target has {kind!r}"
                )
            entry_sha = hashlib.sha256(entry.data).hexdigest()
            entry_mode = stat.S_IMODE(entry.mode)
            try:
                target_mode = int(str(target_rec.get("mode", "")), 8)
            except ValueError as exc:
                raise Ext4RootError(
                    f"Target manifest has malformed mode for /{entry.path}: {target_rec.get('mode')!r}"
                ) from exc
            if (
                entry_sha != target_rec.get("sha256")
                or len(entry.data) != target_rec.get("size_bytes")
                or entry_mode != target_mode
            ):
                raise Ext4RootError(
                    f"Target overlap mismatch at /{entry.path}: "
                    f"driver(sha={entry_sha}, size={len(entry.data)}, mode={oct(entry_mode)}) != "
                    f"target(sha={target_rec.get('sha256')!r}, size={target_rec.get('size_bytes')!r}, mode={oct(target_mode)})"
                )
            verified_overlaps.append(entry.path)
        elif stat.S_ISLNK(entry.mode):
            if kind != "symlink":
                raise Ext4RootError(
                    f"Target overlap kind mismatch at /{entry.path}: driver has symlink, target has {kind!r}"
                )
            try:
                entry_link = entry.data.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise Ext4RootError(f"Non-UTF-8 symlink target for /{entry.path}") from exc
            if entry_link != target_rec.get("linkname"):
                raise Ext4RootError(
                    f"Target overlap symlink target mismatch at /{entry.path}: "
                    f"driver={entry_link!r} != target={target_rec.get('linkname')!r}"
                )
            verified_overlaps.append(entry.path)
        else:
            raise Ext4RootError(
                f"Unsupported driver entry type colliding with target at /{entry.path}"
            )

    missing_required = sorted(set(REQUIRED_DRIVER_TARGET_OVERLAPS) - set(verified_overlaps))
    if missing_required:
        raise Ext4RootError(
            "Expected driver/target overlap(s) missing from curated target verification: "
            + ", ".join("/" + p for p in missing_required)
        )
    return non_target_entries, tuple(sorted(verified_overlaps))


def _validate_rel_entry_path(raw_path: str) -> tuple[str, ...]:
    """Validate that a staging entry path is strictly confined and normalized."""
    if not raw_path or "\x00" in raw_path or "\\" in raw_path:
        raise Ext4RootError(f"Unsafe staging entry path: {raw_path!r}")
    if raw_path.startswith("/") or raw_path.endswith("/"):
        raise Ext4RootError(f"Staging entry path must be relative without leading/trailing slash: {raw_path!r}")
    parts = tuple(raw_path.split("/"))
    if any(part in ("", ".", "..") for part in parts):
        raise Ext4RootError(f"Unsafe path traversal or empty segment in staging path: {raw_path!r}")
    return parts


def merge_verified_entries(entries: list[CpioEntry]) -> tuple[list[CpioEntry], tuple[str, ...]]:
    """Deduplicate identical entries across verified layers and reject conflicts or symlink-ancestor paths."""
    dirs: dict[str, CpioEntry] = {}
    non_dirs: dict[str, CpioEntry] = {}
    deduped: set[str] = set()

    for entry in entries:
        _validate_rel_entry_path(entry.path)
        if stat.S_ISDIR(entry.mode):
            if entry.path in non_dirs:
                raise Ext4RootError(f"Path conflict between directory and non-directory: {entry.path!r}")
            if entry.path not in dirs:
                dirs[entry.path] = entry
        elif stat.S_ISREG(entry.mode) or stat.S_ISLNK(entry.mode):
            if entry.path in dirs:
                raise Ext4RootError(f"Path conflict between directory and non-directory: {entry.path!r}")
            if stat.S_ISLNK(entry.mode):
                try:
                    target = entry.data.decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise Ext4RootError(f"Non-UTF-8 symlink target for {entry.path!r}") from exc
                try:
                    _validate_symlink_target(entry.path, target)
                except InitramfsError as exc:
                    raise Ext4RootError(str(exc)) from exc
            prev = non_dirs.get(entry.path)
            if prev is not None:
                same_type = stat.S_IFMT(prev.mode) == stat.S_IFMT(entry.mode)
                same_perm = (prev.mode & 0o777) == (entry.mode & 0o777)
                if same_type and same_perm and prev.data == entry.data:
                    deduped.add(entry.path)
                    continue
                raise Ext4RootError(
                    f"Conflicting entry across layers at {entry.path!r}: "
                    f"existing mode={oct(prev.mode)} ({len(prev.data)}B) vs "
                    f"incoming mode={oct(entry.mode)} ({len(entry.data)}B)"
                )
            non_dirs[entry.path] = entry
        else:
            raise Ext4RootError(
                f"Unsupported special file entry type ({oct(stat.S_IFMT(entry.mode))}) during staging: {entry.path!r}"
            )

    # Refuse ANY entry whose ancestor prefix is a non-directory (regular file OR symlink).
    all_paths = list(dirs.keys()) + list(non_dirs.keys())
    for path in all_paths:
        parts = path.split("/")
        for depth in range(1, len(parts)):
            ancestor = "/".join(parts[:depth])
            if ancestor in non_dirs:
                anc_kind = "symlink" if stat.S_ISLNK(non_dirs[ancestor].mode) else "non-directory"
                raise Ext4RootError(
                    f"Refusing path {path!r} beneath {anc_kind} ancestor {ancestor!r}"
                )

    merged: list[CpioEntry] = [dirs[p] for p in sorted(dirs)]
    merged.extend(non_dirs[p] for p in sorted(non_dirs) if stat.S_ISREG(non_dirs[p].mode))
    merged.extend(non_dirs[p] for p in sorted(non_dirs) if stat.S_ISLNK(non_dirs[p].mode))
    return merged, tuple(sorted(deduped))


def _open_or_create_confined_dir(root_fd: int, parts: tuple[str, ...]) -> tuple[int, list[int]]:
    """Walk/create directory segments strictly via dir_fd + O_DIRECTORY | O_NOFOLLOW (never follows symlinks)."""
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    cur_fd = root_fd
    opened: list[int] = []
    try:
        for idx, part in enumerate(parts):
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                try:
                    os.mkdir(part, 0o755, dir_fd=cur_fd)
                except OSError as exc:
                    rel = "/".join(parts[: idx + 1])
                    raise Ext4RootError(f"Failed creating staging directory {rel!r}: {exc}") from exc
                try:
                    next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                except OSError as exc:
                    rel = "/".join(parts[: idx + 1])
                    raise Ext4RootError(f"Failed opening created staging directory {rel!r}: {exc}") from exc
                os.fchmod(next_fd, 0o755)
            except OSError as exc:
                rel = "/".join(parts[: idx + 1])
                raise Ext4RootError(
                    f"Refusing non-directory or symlink ancestor while staging {rel!r}: {exc}"
                ) from exc
            opened.append(next_fd)
            cur_fd = next_fd
        return cur_fd, opened
    except BaseException:
        for fd in reversed(opened):
            try:
                os.close(fd)
            except OSError:
                pass
        raise


def _materialize_entries(stage_dir: Path, entries: list[CpioEntry]) -> None:
    """Materialize verified entries into a private staging base_dir using O_NOFOLLOW confinement.

    Rejects conflicting paths, special files, escaping paths/symlinks, and ANY traversal
    through a previously materialized symlink or non-directory ancestor.
    """
    merged, _ = merge_verified_entries(entries)

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        root_fd = os.open(stage_dir, dir_flags)
    except OSError as exc:
        raise Ext4RootError(f"Staging directory must be an existing non-symlink directory: {stage_dir} ({exc})") from exc

    file_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)

    try:
        for entry in merged:
            parts = _validate_rel_entry_path(entry.path)
            if stat.S_ISDIR(entry.mode):
                dir_fd, opened = _open_or_create_confined_dir(root_fd, parts)
                try:
                    clean_dir_mode = (entry.mode & 0o755) or 0o755
                    os.fchmod(dir_fd, clean_dir_mode)
                finally:
                    for fd in reversed(opened):
                        os.close(fd)
                continue

            parent_fd, opened = _open_or_create_confined_dir(root_fd, parts[:-1])
            leaf = parts[-1]
            try:
                if stat.S_ISREG(entry.mode):
                    clean_mode = (entry.mode & 0o777) & ~0o022
                    if clean_mode == 0:
                        clean_mode = 0o644
                    try:
                        fd = os.open(leaf, file_flags, clean_mode, dir_fd=parent_fd)
                    except OSError as exc:
                        raise Ext4RootError(
                            f"Refusing conflicting or symlink file destination during staging: {entry.path!r} ({exc})"
                        ) from exc
                    try:
                        with os.fdopen(fd, "wb", closefd=False) as fh:
                            fh.write(entry.data)
                        os.fchmod(fd, clean_mode)
                    finally:
                        os.close(fd)
                elif stat.S_ISLNK(entry.mode):
                    target = entry.data.decode("utf-8")
                    try:
                        os.symlink(target, leaf, dir_fd=parent_fd)
                    except OSError as exc:
                        raise Ext4RootError(
                            f"Refusing conflicting symlink destination during staging: {entry.path!r} ({exc})"
                        ) from exc
                else:
                    raise Ext4RootError(f"Unsupported entry type during ext4 staging: {entry.path!r}")
            finally:
                for fd in reversed(opened):
                    os.close(fd)
    finally:
        os.close(root_fd)


def _resolve_target_pkg_dir(inputs_dir: Path, selections: list[Any]) -> tuple[Path, Path | None]:
    """Locate the directory containing the 12 curated target packages and SHA256SUMS (flat dir preferred)."""
    pkg_dir = inputs_dir
    if selections:
        first_name = selections[0].filename
        if not (inputs_dir / first_name).is_file():
            for sub in ("overpressure", "target", "packages"):
                cand_dir = inputs_dir / sub
                if (cand_dir / first_name).is_file():
                    pkg_dir = cand_dir
                    break
    sha_path = pkg_dir / "SHA256SUMS"
    if not sha_path.is_file():
        sha_path_opt = resolve_input_file(inputs_dir, "SHA256SUMS", ("overpressure", "target", "packages"))
        return pkg_dir, sha_path_opt
    return pkg_dir, sha_path


def verify_steamframe_joint_inputs(
    manifest: RuntimeManifest,
    inputs_dir: Path,
    *,
    kernel_override: Path | None = None,
    kernel_profile: str | None = None,
    allow_unpinned_kernel: bool = False,
    enable_xr: bool = False,
    xr_probe_bin: Path | None = None,
    xr_mock_runtime: Path | None = None,
    xr_driver_probe_bin: Path | None = None,
) -> InputVerificationReport:
    """Verify flat offline inputs across vm/, steamframe/, curated target/, and optional xr/ delta pins."""
    if os.path.islink(inputs_dir) or not inputs_dir.is_dir():
        raise Ext4RootError(f"Inputs directory must be an existing non-symlink directory: {inputs_dir}")
    base_report = verify_inputs(
        manifest,
        inputs_dir,
        kernel_override=kernel_override,
        kernel_profile=kernel_profile,
        allow_unpinned_kernel=allow_unpinned_kernel,
        enable_xr=enable_xr,
        enable_ext4=True,
        steamframe=True,
        xr_probe_bin=xr_probe_bin,
        xr_mock_runtime=xr_mock_runtime,
    )

    errors = list(base_report.errors)
    verified = list(base_report.verified_inputs)
    seen_verified_paths: set[str] = {str(Path(item.path).resolve()) for item in verified}

    # Verify all 19 Steam Frame systemd FOSS packages (no Debian kernel needed)
    systemd_vm = _import_frico_steamframe()
    sf_manifest = systemd_vm.load_systemd_manifest()
    for pkg in sf_manifest.packages:
        pkg_path = resolve_input_file(
            inputs_dir, pkg.filename, ("packages", "holo", "deckard", pkg.repo)
        )
        if pkg_path is None:
            errors.append(f"Missing Steam Frame package {pkg.filename!r} under {inputs_dir}")
            continue
        try:
            size, digest = sha256_file(pkg_path)
        except ManifestError as exc:
            errors.append(str(exc))
            continue
        ok = True
        if size != pkg.size:
            errors.append(
                f"Steam Frame package size mismatch for {pkg.filename}: got {size}, expected {pkg.size}"
            )
            ok = False
        if digest != pkg.sha256:
            errors.append(
                f"Steam Frame package SHA-256 mismatch for {pkg.filename}: got {digest}, expected {pkg.sha256}"
            )
            ok = False
        if ok:
            resolved = str(pkg_path.resolve())
            if resolved not in seen_verified_paths:
                seen_verified_paths.add(resolved)
                verified.append(
                    VerifiedInput(
                        role="steamframe_package",
                        name=f"{pkg.name}-{pkg.version}",
                        path=str(pkg_path),
                        size=size,
                        sha256=digest,
                        pinned=True,
                    )
                )

    # Verify curated PICO 4 target/ SHA256SUMS + all 12 curated FOSS packages
    target_catalog, _, _ = _import_frico_target()
    selections = target_catalog.resolve_package_selection(profile="default")
    pkg_dir, sha_path = _resolve_target_pkg_dir(inputs_dir, selections)
    expected_sums_sha = str(target_catalog.UPSTREAM_PIN["sha256sums_sha256"])

    if sha_path is None or not sha_path.is_file():
        errors.append(f"Missing curated PICO 4 target SHA256SUMS under {inputs_dir}")
    else:
        try:
            sums_size, sums_sha = sha256_file(sha_path)
        except ManifestError as exc:
            errors.append(str(exc))
        else:
            if sums_sha != expected_sums_sha:
                errors.append(
                    f"Target SHA256SUMS digest mismatch for {sha_path}: "
                    f"got {sums_sha}, expected {expected_sums_sha}"
                )
            else:
                resolved = str(sha_path.resolve())
                if resolved not in seen_verified_paths:
                    seen_verified_paths.add(resolved)
                    verified.append(
                        VerifiedInput(
                            role="target_sha256sums",
                            name="overpressure-packages-2026.12.6-SHA256SUMS",
                            path=str(sha_path),
                            size=sums_size,
                            sha256=sums_sha,
                            pinned=True,
                        )
                    )

    for sel in selections:
        tpkg_path = pkg_dir / sel.filename
        if not tpkg_path.is_file():
            errors.append(f"Missing curated PICO 4 target package {sel.filename!r} under {pkg_dir}")
            continue
        try:
            tsize, tdigest = sha256_file(tpkg_path)
        except ManifestError as exc:
            errors.append(str(exc))
            continue
        if tdigest != sel.sha256:
            errors.append(
                f"Target package SHA-256 mismatch for {sel.filename}: got {tdigest}, expected {sel.sha256}"
            )
        else:
            resolved = str(tpkg_path.resolve())
            if resolved not in seen_verified_paths:
                seen_verified_paths.add(resolved)
                verified.append(
                    VerifiedInput(
                        role="pico4_target_package",
                        name=sel.pkgname,
                        path=str(tpkg_path),
                        size=tsize,
                        sha256=tdigest,
                        pinned=True,
                    )
                )

    if enable_xr:
        # Verify the minimal vulkan-icd-loader delta pin needed for real PICO 4 libopenxr_monado.so client ABI.
        xr_diag = _import_frico_xr_monado_diag()
        vk_pin = xr_diag.VULKAN_ICD_LOADER_DELTA_PIN
        vk_filename = str(vk_pin["filename"])
        vk_path = resolve_input_file(inputs_dir, vk_filename, ("holo", "packages", str(vk_pin.get("repo", "extra"))))
        if vk_path is None:
            errors.append(f"Missing Vulkan ICD loader package {vk_filename!r} under {inputs_dir}")
        else:
            try:
                vsize, vdigest = sha256_file(vk_path)
            except ManifestError as exc:
                errors.append(str(exc))
            else:
                vk_ok = True
                if vsize != int(vk_pin["size"]):
                    errors.append(
                        f"Vulkan ICD loader package size mismatch for {vk_filename}: "
                        f"got {vsize}, expected {vk_pin['size']}"
                    )
                    vk_ok = False
                if vdigest != str(vk_pin["sha256"]):
                    errors.append(
                        f"Vulkan ICD loader package SHA-256 mismatch for {vk_filename}: "
                        f"got {vdigest}, expected {vk_pin['sha256']}"
                    )
                    vk_ok = False
                if vk_ok:
                    resolved = str(vk_path.resolve())
                    if resolved not in seen_verified_paths:
                        seen_verified_paths.add(resolved)
                        verified.append(
                            VerifiedInput(
                                role="xr_vulkan_delta_package",
                                name=f"{vk_pin['name']}-{vk_pin['version']}",
                                path=str(vk_path),
                                size=vsize,
                                sha256=vdigest,
                                pinned=True,
                            )
                        )

    if xr_driver_probe_bin is not None:
        if not enable_xr:
            errors.append("--xr-driver-probe-bin requires --enable-xr")
        if xr_driver_probe_bin.is_symlink():
            errors.append(f"Refusing symlink --xr-driver-probe-bin: {xr_driver_probe_bin}")
        else:
            try:
                dsize, dsha = validate_aarch64_elf_file(
                    xr_driver_probe_bin, "Frico ARM64 OpenVR/Basalt driver smoke probe"
                )
            except ManifestError as exc:
                errors.append(str(exc))
            else:
                if dsize > MAX_EXTRACTED_FILE_BYTES:
                    errors.append(
                        f"Frico ARM64 OpenVR/Basalt driver smoke probe exceeds size limit ({dsize} bytes)"
                    )
                else:
                    resolved = str(xr_driver_probe_bin.resolve())
                    if resolved not in seen_verified_paths:
                        seen_verified_paths.add(resolved)
                        verified.append(
                            VerifiedInput(
                                role="xr_driver_probe_bin",
                                name=xr_driver_probe_bin.name,
                                path=str(xr_driver_probe_bin),
                                size=dsize,
                                sha256=dsha,
                                pinned=False,
                            )
                        )

        driver_smoke = _import_frico_xr_driver_smoke()
        _, _, full_driver_manifest = _load_composed_driver_manifest(driver_smoke)
        try:
            drv_report = driver_smoke.verify_package_inputs(full_driver_manifest, inputs_dir)
        except Exception as exc:
            errors.append(f"Driver closure input verification failed: {exc}")
        else:
            for err in drv_report.get("errors", ()):
                errors.append(f"Driver closure: {err}")
            for rec in drv_report.get("verified_packages", ()):
                resolved = str(Path(rec["path"]).resolve())
                if resolved not in seen_verified_paths:
                    seen_verified_paths.add(resolved)
                    verified.append(
                        VerifiedInput(
                            role="xr_driver_package",
                            name=str(rec["name"]),
                            path=str(rec["path"]),
                            size=int(rec["size"]),
                            sha256=str(rec["sha256"]),
                            pinned=True,
                        )
                    )

    manifest_label = f"{base_report.manifest_name}+steamframe+pico4-target"
    if xr_driver_probe_bin is not None:
        manifest_label += "+xr-driver-basalt"

    return InputVerificationReport(
        manifest_name=manifest_label,
        kernel_profile=base_report.kernel_profile,
        enable_xr=enable_xr,
        passed=len(errors) == 0,
        kernel_path=base_report.kernel_path,
        kernel_header=base_report.kernel_header,
        verified_inputs=tuple(verified),
        errors=tuple(errors),
    )


def _collect_vm_supplemental_entries(
    manifest: RuntimeManifest,
    inputs_dir: Path,
    *,
    enable_xr: bool,
) -> tuple[list[CpioEntry], dict[str, str]]:
    """Extract & verify BusyBox, glibc libm/libdl, and optional XR libs from vm/ manifest."""
    if manifest.xr_profile is None:
        raise Ext4RootError("Manifest missing 'xr_profile' required for libm/libdl/XR member pins")

    base_by_name = {pkg.name: pkg for pkg in manifest.packages}
    for req in ("busybox", "glibc"):
        if req not in base_by_name:
            raise Ext4RootError(f"Manifest missing required supplemental package {req!r}")

    glibc_extra = manifest.xr_profile.extra_extract_from_base.get("glibc", ())
    if not glibc_extra:
        raise Ext4RootError("Manifest xr_profile missing glibc libm/libdl extra_extract_from_base")

    extraction_plan: list[tuple[Any, tuple[str, ...]]] = [
        (base_by_name["busybox"], base_by_name["busybox"].extract_files),
        (base_by_name["glibc"], glibc_extra),
    ]
    expected_digests: dict[str, Any] = {}
    if "usr/bin/busybox" in manifest.expected_member_digests:
        expected_digests["usr/bin/busybox"] = manifest.expected_member_digests["usr/bin/busybox"]
    for rel in glibc_extra:
        if rel in manifest.xr_profile.expected_member_digests:
            expected_digests[rel] = manifest.xr_profile.expected_member_digests[rel]

    if enable_xr:
        for pkg in manifest.xr_profile.packages:
            extraction_plan.append((pkg, pkg.extract_files))
        expected_digests.update(manifest.xr_profile.expected_member_digests)

    entries: list[CpioEntry] = []
    verified_digests: dict[str, str] = {}

    for pkg, allowlist in extraction_plan:
        pkg_path = resolve_input_file(inputs_dir, pkg.filename, ("holo", "packages", pkg.repo))
        if pkg_path is None:
            raise Ext4RootError(f"Missing supplemental package {pkg.filename!r} under {inputs_dir}")
        size, digest = sha256_file(pkg_path)
        if size != pkg.size or digest != pkg.sha256:
            raise Ext4RootError(
                f"Supplemental package integrity mismatch for {pkg.filename}: "
                f"size={size} (expected {pkg.size}), sha256={digest} (expected {pkg.sha256})"
            )
        try:
            pkg_entries = extract_allowlisted_entries(pkg_path, allowlist)
        except InitramfsError as exc:
            raise Ext4RootError(str(exc)) from exc

        for entry in pkg_entries:
            spec = expected_digests.get(entry.path)
            if spec is not None:
                if not stat.S_ISREG(entry.mode):
                    raise Ext4RootError(f"Expected regular file for verified member {entry.path!r}")
                actual_sha = hashlib.sha256(entry.data).hexdigest()
                if actual_sha != spec.sha256:
                    raise Ext4RootError(
                        f"Extracted supplemental member SHA-256 mismatch for {entry.path!r}: "
                        f"got {actual_sha}, expected {spec.sha256}"
                    )
                if spec.require_aarch64_elf:
                    try:
                        validate_aarch64_elf_bytes(entry.data, entry.path)
                    except ManifestError as exc:
                        raise Ext4RootError(str(exc)) from exc
                verified_digests[entry.path] = actual_sha
            entries.append(entry)

    missing_verified = sorted(set(expected_digests.keys()) - set(verified_digests.keys()))
    if missing_verified:
        raise Ext4RootError(
            "Supplemental expected_member_digests were not verified: " + ", ".join(missing_verified)
        )
    return entries, verified_digests


def _resolve_staged_file_sha256(
    staged_by_path: dict[str, dict[str, Any]],
    rel_path: str,
) -> str:
    """Resolve the SHA-256 of a staged target file, following confined intra-overlay symlinks if needed."""
    cur = rel_path.lstrip("/")
    for _ in range(5):
        rec = staged_by_path.get(cur)
        if rec is None:
            raise Ext4RootError(f"Curated target manifest missing expected key path: /{cur}")
        kind = rec.get("kind")
        if kind == "file":
            sha = rec.get("sha256")
            if not isinstance(sha, str) or len(sha) != 64:
                raise Ext4RootError(f"Curated target manifest missing valid sha256 for /{cur}")
            return sha
        if kind == "symlink":
            linkname = rec.get("linkname")
            if not isinstance(linkname, str) or not linkname:
                raise Ext4RootError(f"Curated target manifest has invalid symlink target for /{cur}")
            if linkname.startswith("/"):
                next_parts = [p for p in PurePosixPath(linkname).parts if p not in ("/", "", ".")]
            else:
                parent_parts = list(PurePosixPath(cur).parent.parts)
                if parent_parts == ["."]:
                    parent_parts = []
                next_parts = parent_parts + [p for p in PurePosixPath(linkname).parts if p not in ("", ".")]
            resolved: list[str] = []
            for part in next_parts:
                if part == "..":
                    if not resolved:
                        raise Ext4RootError(f"Symlink /{cur} -> {linkname!r} escapes overlay root")
                    resolved.pop()
                else:
                    resolved.append(part)
            cur = "/".join(resolved)
            continue
        raise Ext4RootError(f"Unsupported staged entry kind {kind!r} for /{cur}")
    raise Ext4RootError(f"Symlink loop while resolving curated target path: /{rel_path}")


def render_steamframe_joint_probe_script(
    *,
    enable_xr: bool,
    mock_profile: str = "steam_frame_ref",
    enable_driver_smoke: bool = False,
) -> str:
    """Render the MIT-licensed systemd guest probe script (never forces poweroff or remounts /run)."""
    target_hash_lines: list[str] = []
    for rel_path, field_name, _ in JOINT_TARGET_KEY_CHECKS:
        abs_path = "/" + rel_path.lstrip("/")
        var_name = field_name.lower()
        target_hash_lines.append(
            f'{var_name}=$("$BB" sha256sum {abs_path} 2>/dev/null || true)\n'
            f'echo "{field_name}=${{{var_name}%% *}}"'
        )
    target_hash_block = "\n".join(target_hash_lines)

    omitted_paths_expr = " \\\n    ".join("/" + p.lstrip("/") for p in FORBIDDEN_UNCROPPED_TARGET_PATHS)

    xr_block = ""
    xr_pass_cond = ""
    if enable_xr:
        xr_block = f"""
# Isolated Holo Core OpenXR loader + Frico probe simulation (preserves target Monado configs)
echo "FRICO_VM_XR_ENABLED=1"
echo "FRICO_VM_XR_SIMULATION_MODE=mock_openxr_runtime"
xr_loader_sha=$("$BB" sha256sum /usr/lib/libopenxr_loader.so.1 2>/dev/null || true)
xr_jsoncpp_sha=$("$BB" sha256sum /usr/lib/libjsoncpp.so.26 2>/dev/null || true)
xr_stdcxx_sha=$("$BB" sha256sum /usr/lib/libstdc++.so.6 2>/dev/null || true)
xr_gccs_sha=$("$BB" sha256sum /usr/lib/libgcc_s.so.1 2>/dev/null || true)
xr_probe_sha=$("$BB" sha256sum /usr/bin/frico-xr-probe 2>/dev/null || true)
xr_mock_sha=$("$BB" sha256sum /usr/lib/libfrico_mock_openxr_runtime.so 2>/dev/null || true)
echo "FRICO_VM_XR_LOADER_SHA256=${{xr_loader_sha%% *}}"
echo "FRICO_VM_XR_JSONCPP_SHA256=${{xr_jsoncpp_sha%% *}}"
echo "FRICO_VM_XR_LIBSTDCXX_SHA256=${{xr_stdcxx_sha%% *}}"
echo "FRICO_VM_XR_LIBGCC_SHA256=${{xr_gccs_sha%% *}}"
echo "FRICO_VM_XR_LIBM_SHA256=${{libm_sha%% *}}"
echo "FRICO_VM_XR_LIBDL_SHA256=${{libdl_sha%% *}}"
echo "FRICO_VM_XR_PROBE_SHA256=${{xr_probe_sha%% *}}"
echo "FRICO_VM_XR_MOCK_SHA256=${{xr_mock_sha%% *}}"

echo "FRICO_VM_XR_LDD_LOADER_BEGIN"
/usr/lib/ld-linux-aarch64.so.1 --list /usr/lib/libopenxr_loader.so.1
echo "FRICO_VM_XR_LDD_LOADER_END"

echo "FRICO_VM_XR_LDD_PROBE_BEGIN"
/usr/lib/ld-linux-aarch64.so.1 --list /usr/bin/frico-xr-probe
echo "FRICO_VM_XR_LDD_PROBE_END"

# Use systemd-managed /run tmpfs (never mount over /run and never write to RO /)
"$BB" mkdir -p /run/frico-vm-xr-empty /run/frico-vm-xr-empty-run

echo "FRICO_VM_XR_POS_JSON_BEGIN"
HOME=/run/frico-vm-xr-empty \\
XDG_RUNTIME_DIR=/run/frico-vm-xr-empty-run \\
XDG_CONFIG_HOME=/run/frico-vm-xr-empty \\
XDG_CONFIG_DIRS=/run/frico-vm-xr-empty \\
XDG_DATA_HOME=/run/frico-vm-xr-empty \\
XDG_DATA_DIRS=/run/frico-vm-xr-empty \\
XR_API_LAYER_PATH=/run/frico-vm-xr-empty \\
XR_RUNTIME_JSON=/etc/openxr/frico_mock_runtime.json \\
FRICO_MOCK_PROFILE={mock_profile} \\
/usr/bin/frico-xr-probe --format json 2>/dev/null
xr_pos_rc=$?
echo ""
echo "FRICO_VM_XR_POS_JSON_END"
echo "FRICO_VM_XR_POS_RC=$xr_pos_rc"

echo "FRICO_VM_XR_NEG_JSON_BEGIN"
HOME=/run/frico-vm-xr-empty \\
XDG_RUNTIME_DIR=/run/frico-vm-xr-empty-run \\
XDG_CONFIG_HOME=/run/frico-vm-xr-empty \\
XDG_CONFIG_DIRS=/run/frico-vm-xr-empty \\
XDG_DATA_HOME=/run/frico-vm-xr-empty \\
XDG_DATA_DIRS=/run/frico-vm-xr-empty \\
XR_API_LAYER_PATH=/run/frico-vm-xr-empty \\
XR_RUNTIME_JSON=/etc/openxr/does_not_exist_runtime.json \\
/usr/bin/frico-xr-probe --format json 2>/dev/null
xr_neg_rc=$?
echo ""
echo "FRICO_VM_XR_NEG_JSON_END"
echo "FRICO_VM_XR_NEG_RC=$xr_neg_rc"

# Real PICO 4 Monado OpenXR client-ABI check via active_runtime.json (independent of mock;
# no monado-service, devices, GPU/DRM, or firmware; expects 46 extensions + XR_ERROR_RUNTIME_FAILURE).
unset XR_RUNTIME_JSON 2>/dev/null || true
echo "FRICO_VM_XR_MONADO_SCOPE=client_abi_only_no_service_or_hardware"
active_rt_link=$("$BB" readlink /etc/openxr/1/active_runtime.json 2>/dev/null || true)
echo "FRICO_VM_XR_MONADO_ACTIVE_LINK=$active_rt_link"
xr_libvulkan_sha=$("$BB" sha256sum /usr/lib/libvulkan.so.1 2>/dev/null || true)
echo "FRICO_VM_XR_LIBVULKAN_SHA256=${{xr_libvulkan_sha%% *}}"

echo "FRICO_VM_XR_LDD_MONADO_BEGIN"
/usr/lib/ld-linux-aarch64.so.1 --list /usr/lib/libopenxr_monado.so
echo "FRICO_VM_XR_LDD_MONADO_END"

echo "FRICO_VM_XR_MONADO_JSON_BEGIN"
HOME=/run/frico-vm-xr-empty \\
XDG_RUNTIME_DIR=/run/frico-vm-xr-empty-run \\
XDG_CONFIG_HOME=/run/frico-vm-xr-empty \\
XDG_CONFIG_DIRS=/run/frico-vm-xr-empty \\
XDG_DATA_HOME=/run/frico-vm-xr-empty \\
XDG_DATA_DIRS=/run/frico-vm-xr-empty \\
XR_API_LAYER_PATH=/run/frico-vm-xr-empty \\
/usr/bin/frico-xr-probe --format json 2>/run/frico-vm-monado.stderr
xr_monado_rc=$?
echo ""
echo "FRICO_VM_XR_MONADO_JSON_END"
echo "FRICO_VM_XR_MONADO_RC=$xr_monado_rc"

echo "FRICO_VM_XR_MONADO_STDERR_BEGIN"
"$BB" head -c 4096 /run/frico-vm-monado.stderr 2>/dev/null || true
echo ""
echo "FRICO_VM_XR_MONADO_STDERR_END"

# Verify target Monado active_runtime.json remained untouched after isolated XR probes
post_active_rt=$("$BB" sha256sum /etc/openxr/1/active_runtime.json 2>/dev/null || true)
echo "FRICO_VM_TARGET_ACTIVE_RUNTIME_POST_SHA256=${{post_active_rt%% *}}"
"""
        xr_pass_cond = ' && [ "$xr_pos_rc" -eq 0 ] && [ "$xr_neg_rc" -eq 1 ] && [ "$xr_monado_rc" -eq 1 ]'

        if enable_driver_smoke:
            xr_block += """
# Opt-in OpenVR driver_monado.so ABI + Basalt VIT 2.0.1 + monado-service ld.so --list checks
# (no driver Init(), no Basalt tracking API calls, no monado-service daemon activation)
echo "FRICO_VM_XR_DRIVER_ENABLED=1"
drv_probe_sha=$("$BB" sha256sum /usr/bin/frico-driver-smoke 2>/dev/null || true)
monado_svc_sha=$("$BB" sha256sum /usr/bin/monado-service 2>/dev/null || true)
basalt_sha=$("$BB" sha256sum /usr/lib/libbasalt.so.2.0.1 2>/dev/null || true)
echo "FRICO_VM_XR_DRIVER_PROBE_SHA256=${drv_probe_sha%% *}"
echo "FRICO_VM_XR_MONADO_SERVICE_SHA256=${monado_svc_sha%% *}"
echo "FRICO_VM_XR_BASALT_SHA256=${basalt_sha%% *}"

"$BB" mkdir -p /run/frico-vm-driver-home

echo "FRICO_VM_XR_DRIVER_JSON_BEGIN"
HOME=/run/frico-vm-driver-home \\
XDG_CONFIG_HOME=/run/frico-vm-driver-home \\
XDG_DATA_HOME=/run/frico-vm-driver-home \\
LC_ALL=C \\
/usr/bin/frico-driver-smoke /usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so 2>/run/frico-vm-driver.stderr
xr_driver_rc=$?
echo ""
echo "FRICO_VM_XR_DRIVER_JSON_END"
echo "FRICO_VM_XR_DRIVER_RC=$xr_driver_rc"

echo "FRICO_VM_XR_VIT_JSON_BEGIN"
HOME=/run/frico-vm-driver-home \\
XDG_CONFIG_HOME=/run/frico-vm-driver-home \\
XDG_DATA_HOME=/run/frico-vm-driver-home \\
LC_ALL=C \\
/usr/bin/frico-driver-smoke --vit /usr/lib/libbasalt.so.2.0.1 2>/run/frico-vm-vit.stderr
xr_vit_rc=$?
echo ""
echo "FRICO_VM_XR_VIT_JSON_END"
echo "FRICO_VM_XR_VIT_RC=$xr_vit_rc"

echo "FRICO_VM_XR_LDD_MONADO_SERVICE_BEGIN"
LD_WARN=yes LD_BIND_NOW=yes /usr/lib/ld-linux-aarch64.so.1 --list /usr/bin/monado-service 2>/run/frico-vm-monado-svc-ldd.stderr
xr_monado_svc_ldd_rc=$?
echo "FRICO_VM_XR_LDD_MONADO_SERVICE_END"
echo "FRICO_VM_XR_LDD_MONADO_SERVICE_RC=$xr_monado_svc_ldd_rc"

echo "FRICO_VM_XR_LDD_MONADO_SERVICE_STDERR_BEGIN"
"$BB" head -c 4096 /run/frico-vm-monado-svc-ldd.stderr 2>/dev/null || true
echo ""
echo "FRICO_VM_XR_LDD_MONADO_SERVICE_STDERR_END"
"""
            xr_pass_cond += ' && [ "$xr_driver_rc" -eq 0 ] && [ "$xr_vit_rc" -eq 0 ] && [ "$xr_monado_svc_ldd_rc" -eq 0 ]'

    return f"""#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# NON-DEPLOYMENT VERIFICATION ARTIFACT: joint ext4 + Steam Frame systemd + curated target + XR probe.
# Runs as a systemd oneshot service BEFORE frico-steamframe-report.service; never forces poweroff
# or mounts over systemd's /run.
set -u
export PATH=/usr/bin:/bin
BB=/usr/bin/busybox

echo "FRICO_VM_JOINT_SERVICE_START=1"
echo "FRICO_VM_SYSTEMD_INVOCATION_ID=${{INVOCATION_ID:-}}"

if [ -r /proc/version ]; then
    IFS= read -r proc_ver < /proc/version || proc_ver=""
    echo "FRICO_VM_PROC_VERSION=$proc_ver"
fi

if [ -r /proc/cpuinfo ]; then
    cpu_arch=""
    while IFS= read -r line; do
        case "$line" in
            "CPU architecture"*)
                [ -z "$cpu_arch" ] && cpu_arch="${{line#*: }}"
                ;;
        esac
    done < /proc/cpuinfo
    echo "FRICO_VM_CPU_ARCH=$cpu_arch"
fi

bb_banner=$("$BB" --help | "$BB" head -n 1)
echo "FRICO_VM_BUSYBOX_BANNER=$bb_banner"

# Verify direct read-only NVMe ext4 rootfs and systemd-owned /run tmpfs
echo "FRICO_VM_EXT4_ROOT_MODE=1"
root_fstype=""
root_source=""
root_majmin=""
root_opts=""
root_block_dev=""
run_fstype=""
if [ -r /proc/self/mountinfo ]; then
    while IFS= read -r mline; do
        set -- $mline
        mp="${{5:-}}"
        if [ "$mp" = "/" ] || [ "$mp" = "/run" ]; then
            majmin="${{3:-}}"
            vfs_opts="${{6:-}}"
            shift 6
            while [ "$#" -gt 0 ] && [ "$1" != "-" ]; do shift; done
            if [ "${{1:-}}" = "-" ]; then
                fst="${{2:-}}"
                src="${{3:-}}"
                sopts="${{4:-}}"
                if [ "$mp" = "/" ]; then
                    root_majmin="$majmin"
                    root_fstype="$fst"
                    root_source="$src"
                    root_opts="${{vfs_opts}},${{sopts}}"
                elif [ "$mp" = "/run" ]; then
                    run_fstype="$fst"
                fi
            fi
        fi
    done < /proc/self/mountinfo
fi
if [ -n "$root_majmin" ] && [ -e "/sys/dev/block/$root_majmin" ]; then
    sys_target=$("$BB" readlink -f "/sys/dev/block/$root_majmin" 2>/dev/null || true)
    root_block_dev="${{sys_target##*/}}"
fi
echo "FRICO_VM_ROOT_FSTYPE=$root_fstype"
echo "FRICO_VM_ROOT_SOURCE=$root_source"
echo "FRICO_VM_ROOT_DEV_MAJMIN=$root_majmin"
echo "FRICO_VM_ROOT_BLOCK_DEV=$root_block_dev"
echo "FRICO_VM_ROOT_OPTS=$root_opts"
echo "FRICO_VM_RUN_FSTYPE=$run_fstype"

(echo "ro-probe" > /.frico_ro_probe) 2>/dev/null
root_write_rc=$?
echo "FRICO_VM_ROOT_WRITE_RC=$root_write_rc"

# Supplemental Holo Core vm/ manifest binary + library digests
bb_sha=$("$BB" sha256sum /usr/bin/busybox 2>/dev/null || true)
libm_sha=$("$BB" sha256sum /usr/lib/libm.so.6 2>/dev/null || true)
libdl_sha=$("$BB" sha256sum /usr/lib/libdl.so.2 2>/dev/null || true)
echo "FRICO_VM_BUSYBOX_SHA256=${{bb_sha%% *}}"
echo "FRICO_VM_LIBM_SHA256=${{libm_sha%% *}}"
echo "FRICO_VM_LIBDL_SHA256=${{libdl_sha%% *}}"

# Embedded frico_system provenance + curated PICO 4 target/ key file digests
if [ -r /usr/share/frico/assembly-info.json ]; then
    echo "FRICO_VM_ASSEMBLY_INFO_PRESENT=1"
    asm_sha=$("$BB" sha256sum /usr/share/frico/assembly-info.json 2>/dev/null || true)
    echo "FRICO_VM_ASSEMBLY_INFO_SHA256=${{asm_sha%% *}}"
else
    echo "FRICO_VM_ASSEMBLY_INFO_PRESENT=0"
fi

{target_hash_block}

# Verify uncropped pico4-base presets/sysctls and target hardware services are absent
omitted_absent=1
for p in \\
    {omitted_paths_expr}; do
    if [ -e "$p" ] || [ -L "$p" ]; then
        omitted_absent=0
    fi
done
echo "FRICO_VM_TARGET_OMITTED_ABSENT=$omitted_absent"
{xr_block}
# Bounded bidirectional serial handshake with host runner over /dev/console
handshake_ok=0
echo "FRICO_VM_HANDSHAKE_READY"
if IFS= read -r -t 10 hs_line; then
    hs_line="${{hs_line%$'\\r'}}"
    case "$hs_line" in
        "FRICO_PING "*)
            hs_nonce="${{hs_line#FRICO_PING }}"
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

# Read FRICO_VM_PROBE_MODE directly from /proc/cmdline (systemd does not forward custom cmdline vars)
probe_mode="${{FRICO_VM_PROBE_MODE:-normal}}"
if [ -r /proc/cmdline ]; then
    IFS= read -r kcmdline < /proc/cmdline || kcmdline=""
    for tok in $kcmdline; do
        case "$tok" in
            FRICO_VM_PROBE_MODE=*)
                probe_mode="${{tok#FRICO_VM_PROBE_MODE=}}"
                ;;
        esac
    done
fi
echo "FRICO_VM_PROBE_MODE=$probe_mode"

if [ "$probe_mode" = "force-fail" ]; then
    echo "FRICO_VM_FORCED_FAILURE=1"
    echo "FRICO_VM_RESULT=FAIL"
    echo "FRICO_VM_JOINT_SERVICE_RAN=1"
    exit 17
elif [ "$root_fstype" = "ext4" ] && [ "$root_write_rc" -ne 0 ] && [ "$omitted_absent" -eq 1 ] && [ "$handshake_ok" -eq 1 ]{xr_pass_cond}; then
    echo "FRICO_VM_RESULT=PASS"
    echo "FRICO_VM_JOINT_SERVICE_RAN=1"
    exit 0
else
    echo "FRICO_VM_RESULT=FAIL"
    echo "FRICO_VM_JOINT_SERVICE_RAN=1"
    exit 18
fi
"""


def build_frico_joint_systemd_entries(
    *,
    enable_xr: bool,
    mock_profile: str = "steam_frame_ref",
    enable_driver_smoke: bool = False,
) -> list[CpioEntry]:
    """Return non-deployment systemd service entries wired before frico-steamframe-report.service."""
    script_text = render_steamframe_joint_probe_script(
        enable_xr=enable_xr,
        mock_profile=mock_profile,
        enable_driver_smoke=enable_driver_smoke,
    )
    return [
        CpioEntry(
            path="etc/systemd/system/frico-steamframe-smoke.target.wants",
            mode=stat.S_IFDIR | 0o755,
        ),
        CpioEntry(
            path="etc/systemd/system/frico-vm-joint-probe.service",
            mode=stat.S_IFREG | 0o644,
            data=FRICO_JOINT_PROBE_SERVICE.encode("utf-8"),
        ),
        CpioEntry(
            path="etc/systemd/system/frico-steamframe-smoke.target.wants/frico-vm-joint-probe.service",
            mode=stat.S_IFLNK | 0o777,
            data=b"../frico-vm-joint-probe.service",
        ),
        CpioEntry(
            path="usr/libexec/frico/frico-vm-joint-probe.sh",
            mode=stat.S_IFREG | 0o755,
            data=script_text.encode("utf-8"),
        ),
    ]


def build_ext4_rootfs(
    manifest: RuntimeManifest,
    inputs_dir: Path,
    output_path: Path,
    *,
    work_dir: Path,
    kernel_override: Path | None = None,
    kernel_profile: str | None = None,
    allow_unpinned_kernel: bool = False,
    enable_xr: bool = False,
    xr_probe_bin: Path | None = None,
    xr_mock_runtime: Path | None = None,
    xr_driver_probe_bin: Path | None = None,
    overlays: tuple[OverlayMountSpec, ...] = (),
    init_path: str = "/init",
    init_script: str | None = None,
    steamframe: bool = False,
    post_xr_units: tuple[CpioEntry, ...] = (),
) -> Ext4RootBuildReport:
    """Assemble a verified private 0600 ext4 root image via sibling frico_system.

    When ``steamframe=True``, composes authentic Steam Frame systemd 257.7-2.2 PID 1
    (from sibling ``frico_steamframe``), supplemental Holo Core BusyBox/libm/libdl/XR libs
    (from ``vm/`` manifest), and the curated 12-package PICO 4 overlay (staged and verified
    via sibling ``frico_target``) — omitting uncropped ``pico4-base`` presets and rejecting
    unverified overlays or user-supplied init overrides. When ``xr_driver_probe_bin`` is
    also provided, adds verified ARM64 driver/Basalt/monado-service shared libraries via
    ``frico_xr_driver.smoke.verified_driver_guest_entries`` without duplicating target files.
    """
    if manifest.ext4_profile is None:
        raise Ext4RootError("Manifest does not define an optional 'ext4_profile' section")
    if enable_xr and (xr_probe_bin is None or xr_mock_runtime is None):
        raise Ext4RootError("--enable-xr requires both --xr-probe-bin and --xr-mock-runtime paths")
    enable_driver_smoke = xr_driver_probe_bin is not None
    if enable_driver_smoke and not (steamframe and enable_xr):
        raise Ext4RootError("--xr-driver-probe-bin requires --root-mode ext4 --steamframe --enable-xr")

    if steamframe:
        if allow_unpinned_kernel:
            raise Ext4RootError("Verified --steamframe mode does not allow --allow-unpinned-kernel")
        if overlays:
            raise Ext4RootError(
                "Verified --steamframe mode does not accept caller --overlay-dir/--verified-overlay-dir; "
                "curated target/ is staged and verified automatically"
            )
        if init_path != STEAMFRAME_INIT_PATH:
            raise Ext4RootError(
                f"Verified --steamframe mode pins init_path to {STEAMFRAME_INIT_PATH!r}, got {init_path!r}"
            )
        if init_script is not None:
            raise Ext4RootError("Verified --steamframe mode does not allow custom /init scripts")

    effective_kp = kernel_profile or manifest.ext4_profile.default_kernel_profile
    if steamframe:
        verification = verify_steamframe_joint_inputs(
            manifest,
            inputs_dir,
            kernel_override=kernel_override,
            kernel_profile=effective_kp,
            allow_unpinned_kernel=False,
            enable_xr=enable_xr,
            xr_probe_bin=xr_probe_bin,
            xr_mock_runtime=xr_mock_runtime,
            xr_driver_probe_bin=xr_driver_probe_bin,
        )
    else:
        verification = verify_inputs(
            manifest,
            inputs_dir,
            kernel_override=kernel_override,
            kernel_profile=effective_kp,
            allow_unpinned_kernel=allow_unpinned_kernel,
            enable_xr=enable_xr,
            enable_ext4=True,
            xr_probe_bin=xr_probe_bin,
            xr_mock_runtime=xr_mock_runtime,
        )
    if not verification.passed:
        raise Ext4RootError(
            "Input integrity verification failed before ext4 assembly: "
            + "; ".join(verification.errors)
        )

    sys_asm, sys_vfs = _import_frico_system()

    mock_profile = "steam_frame_ref"
    if enable_xr and manifest.xr_profile is not None:
        mock_profile = str(
            manifest.xr_profile.expected_guest_xr_facts.get("mock_profile", "steam_frame_ref")
        )

    deduped_paths: tuple[str, ...] = ()
    target_overlay_tree_sha: str | None = None
    target_pkg_names: tuple[str, ...] = ()
    target_member_digests: dict[str, str] = {}
    target_verified_overlaps: tuple[str, ...] = ()

    work_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    stage_root = Path(tempfile.mkdtemp(prefix="frico-vm-ext4-stage-", dir=str(work_dir)))
    os.chmod(stage_root, 0o700)

    try:
        base_stage = stage_root / "base"
        inject_stage = stage_root / "inject"
        base_stage.mkdir(mode=0o700)
        inject_stage.mkdir(mode=0o700)

        sys_pkgs: list[Any] = []
        overlay_specs: list[Any] = []
        extra_symlinks: list[Any] = []

        if steamframe:
            # Stage & verify the 12 curated PICO 4 FOSS packages FIRST via sibling frico_target
            # so any driver/ entries overlapping curated target/ can be verified byte+mode-identical
            # and never duplicated or silently replaced across base_dir/overlay.
            target_catalog, target_stager, target_verifier = _import_frico_target()
            selections = target_catalog.resolve_package_selection(profile="default")
            pkg_dir, sha_path = _resolve_target_pkg_dir(inputs_dir, selections)
            if sha_path is None:
                raise Ext4RootError(f"Missing curated PICO 4 target SHA256SUMS under {inputs_dir}")
            target_stage_dir = stage_root / "pico4-target"
            try:
                target_manifest = target_stager.stage_pico4_target(
                    pkg_dir,
                    target_stage_dir,
                    sha256sums_path=sha_path,
                    profile="default",
                    work_dir=stage_root,
                    validate_xr=True,
                )
                target_verify = target_verifier.verify_staged_target(
                    target_stage_dir,
                    validate_xr=True,
                )
            except Exception as exc:
                raise Ext4RootError(f"Curated PICO 4 target staging/verification failed: {exc}") from exc
            if not target_verify.get("verified"):
                raise Ext4RootError(
                    "Curated PICO 4 target verifier failed: "
                    + "; ".join(str(e) for e in target_verify.get("errors", ()))
                )

            target_overlay_tree_sha = str(target_manifest.get("overlay_tree_sha256", ""))
            target_pkg_names = tuple(
                f"{p.get('pkgname', '')}-{p.get('pkgver', '')}"
                for p in target_manifest.get("packages", [])
                if isinstance(p, dict)
            )
            staged_by_path = {
                str(rec.get("relative_path", "")).lstrip("/"): rec
                for rec in target_manifest.get("staged_files", [])
                if isinstance(rec, dict)
            }
            for rel_path, _, _ in JOINT_TARGET_KEY_CHECKS:
                target_member_digests[rel_path] = _resolve_staged_file_sha256(staged_by_path, rel_path)

            overlay_specs.append(
                sys_asm.DirectoryLayerSpec(
                    path=target_stage_dir / "overlay",
                    layer_kind="overlay",
                    target_prefix="",
                    verify_manifest=False,
                )
            )

            systemd_vm = _import_frico_steamframe()
            sf_manifest = systemd_vm.load_systemd_manifest()
            try:
                sf_entries = systemd_vm.verified_systemd_guest_entries(
                    sf_manifest,
                    inputs_dir,
                    include_smoke_units=True,
                    include_test_machine_id=True,
                )
            except Exception as exc:
                raise Ext4RootError(f"Steam Frame systemd guest staging failed: {exc}") from exc

            vm_supp_entries, verified_members = _collect_vm_supplemental_entries(
                manifest, inputs_dir, enable_xr=enable_xr
            )
            monado_vulkan_entries: list[CpioEntry] = []
            if enable_xr:
                # Reuse sibling xr/tools/real_monado_openxr_diag.verify_inputs_dir to verify all 6
                # client-ABI packages + FOSS licenses + Build-IDs, and extract ONLY libvulkan.so.1*
                # from vulkan-icd-loader-1.4.328.1-1-aarch64.pkg.tar.zst preserving exact archive mode.
                xr_diag = _import_frico_xr_monado_diag()
                try:
                    diag_report, diag_extracted = xr_diag.verify_inputs_dir(inputs_dir)
                except Exception as exc:
                    raise Ext4RootError(
                        f"Real Monado OpenXR client-ABI input verification failed: {exc}"
                    ) from exc
                vk_pin = xr_diag.VULKAN_ICD_LOADER_DELTA_PIN
                vk_extract = tuple(vk_pin["extract_files"])
                vk_pkg_path = resolve_input_file(
                    inputs_dir,
                    str(vk_pin["filename"]),
                    ("holo", "packages", str(vk_pin.get("repo", "extra"))),
                )
                if vk_pkg_path is None:
                    raise Ext4RootError(f"Missing verified Vulkan ICD loader archive: {vk_pin['filename']}")
                try:
                    vk_entries = extract_allowlisted_entries(vk_pkg_path, vk_extract)
                except InitramfsError as exc:
                    raise Ext4RootError(str(exc)) from exc
                for ventry in vk_entries:
                    if ventry.path not in diag_extracted:
                        raise Ext4RootError(f"Verified vulkan-icd-loader missing expected file {ventry.path!r}")
                    dkind, dpayload = diag_extracted[ventry.path]
                    if dkind == "symlink" and stat.S_ISLNK(ventry.mode) and ventry.data.decode("utf-8") == dpayload:
                        monado_vulkan_entries.append(ventry)
                    elif dkind == "file" and stat.S_ISREG(ventry.mode) and ventry.data == dpayload:
                        monado_vulkan_entries.append(ventry)
                    else:
                        raise Ext4RootError(
                            f"Mismatch between verified vulkan-icd-loader member and extracted entry at {ventry.path!r}"
                        )
                for rel, meta in diag_report.get("verified_member_digests", {}).items():
                    if rel in vk_extract and isinstance(meta, dict) and isinstance(meta.get("sha256"), str):
                        verified_members[rel] = meta["sha256"]

            driver_lib_entries: list[CpioEntry] = []
            if enable_driver_smoke:
                # Reuse frico_xr_driver.smoke.verified_driver_guest_entries directly (no duplicate extractor).
                driver_smoke = _import_frico_xr_driver_smoke()
                _, _, full_driver_manifest = _load_composed_driver_manifest(driver_smoke)
                try:
                    raw_driver_entries = driver_smoke.verified_driver_guest_entries(
                        full_driver_manifest, inputs_dir
                    )
                except Exception as exc:
                    raise Ext4RootError(f"Verified xr/driver/ guest entry extraction failed: {exc}") from exc
                driver_lib_entries, target_verified_overlaps = reconcile_driver_entries_with_target(
                    list(raw_driver_entries), staged_by_path
                )
                for rel_extra in ("usr/bin/monado-service", "usr/lib/libbasalt.so.2.0.1"):
                    target_member_digests[rel_extra] = _resolve_staged_file_sha256(staged_by_path, rel_extra)

            joint_unit_entries = build_frico_joint_systemd_entries(
                enable_xr=enable_xr,
                mock_profile=mock_profile,
                enable_driver_smoke=enable_driver_smoke,
            )
            all_base_entries, deduped_paths = merge_verified_entries(
                list(sf_entries)
                + vm_supp_entries
                + monado_vulkan_entries
                + driver_lib_entries
                + joint_unit_entries
                + list(post_xr_units)
            )
            # Enforce zero non-directory overlap between base_stage and curated target/ overlay (no replacement).
            non_dir_base_paths = {e.path for e in all_base_entries if not stat.S_ISDIR(e.mode)}
            unexpected_overlaps = sorted(non_dir_base_paths & set(staged_by_path.keys()))
            if unexpected_overlaps:
                raise Ext4RootError(
                    "Refusing base/overlay replacement overlap against curated target/ on: "
                    + ", ".join("/" + p for p in unexpected_overlaps)
                )
        else:
            try:
                all_base_entries, verified_members = collect_verified_holo_entries(
                    manifest, inputs_dir, enable_xr=enable_xr
                )
            except InitramfsError as exc:
                raise Ext4RootError(str(exc)) from exc

        _materialize_entries(base_stage, all_base_entries)

        inject_specs: list[Any] = []
        caller_xr_fixtures: dict[str, str] = {}

        if enable_xr:
            assert xr_probe_bin is not None and xr_mock_runtime is not None
            xr_bins_to_inject: list[tuple[str, Path, str]] = [
                ("/usr/bin/frico-xr-probe", xr_probe_bin, "Frico ARM64 OpenXR probe CLI"),
                (
                    "/usr/lib/libfrico_mock_openxr_runtime.so",
                    xr_mock_runtime,
                    "Frico mock OpenXR runtime",
                ),
            ]
            if enable_driver_smoke:
                assert xr_driver_probe_bin is not None
                if xr_driver_probe_bin.is_symlink():
                    raise Ext4RootError(f"Refusing symlink --xr-driver-probe-bin: {xr_driver_probe_bin}")
                xr_bins_to_inject.append(
                    (
                        "/usr/bin/frico-driver-smoke",
                        xr_driver_probe_bin,
                        "Frico ARM64 OpenVR/Basalt driver smoke probe",
                    )
                )
            for guest_path, host_path, label in xr_bins_to_inject:
                try:
                    fsize, fsha = validate_aarch64_elf_file(host_path, label)
                except ManifestError as exc:
                    raise Ext4RootError(str(exc)) from exc
                if fsize > MAX_EXTRACTED_FILE_BYTES:
                    raise Ext4RootError(f"{label} exceeds size limit ({fsize} bytes)")
                inject_specs.append(
                    sys_asm.InjectFileSpec(
                        src=host_path,
                        dest=guest_path,
                        mode=0o755,
                        sha256=fsha,
                    )
                )
                caller_xr_fixtures[guest_path.lstrip("/")] = fsha

            # Explicit simulation runtime manifest at separate path; never overwrites target Monado active_runtime.json.
            mock_json_bytes = render_mock_xr_runtime_manifest()
            mock_json_path = inject_stage / "frico_mock_runtime.json"
            mock_json_path.write_bytes(mock_json_bytes)
            inject_specs.append(
                sys_asm.InjectFileSpec(
                    src=mock_json_path,
                    dest="/etc/openxr/frico_mock_runtime.json",
                    mode=0o644,
                    sha256=hashlib.sha256(mock_json_bytes).hexdigest(),
                )
            )

        if not steamframe:
            # Standalone ext4 mode: inject verification /init when booting /init + pinned ext4_profile package.
            if init_path == "/init":
                effective_init = (
                    init_script
                    if init_script is not None
                    else render_guest_init_script(
                        enable_xr=enable_xr,
                        expect_ext4_root=True,
                        mock_profile=mock_profile,
                    )
                )
                init_bytes = effective_init.encode("utf-8")
                init_file = inject_stage / "init"
                init_file.write_bytes(init_bytes)
                os.chmod(init_file, 0o755)
                inject_specs.append(
                    sys_asm.InjectFileSpec(
                        src=init_file,
                        dest="/init",
                        mode=0o755,
                        sha256=hashlib.sha256(init_bytes).hexdigest(),
                    )
                )

            for pkg in manifest.ext4_profile.packages:
                pkg_path = resolve_input_file(
                    inputs_dir, pkg.filename, ("overpressure", "p4", "holo", "packages", pkg.repo)
                )
                if pkg_path is None:
                    raise Ext4RootError(
                        f"Missing ext4 profile package {pkg.filename!r} under {inputs_dir}"
                    )
                sys_pkgs.append(
                    sys_asm.PackageSpec(
                        path=pkg_path,
                        sha256=pkg.sha256,
                        origin_url=pkg.url,
                        declared_license=", ".join(pkg.license) if pkg.license else None,
                    )
                )

            overlay_specs = [
                sys_asm.DirectoryLayerSpec(
                    path=ov.path,
                    layer_kind="overlay",
                    target_prefix=ov.target_prefix,
                    verify_manifest=ov.verify_manifest,
                )
                for ov in overlays
            ]
            extra_symlinks = [
                sys_asm.SymlinkSpec(path="/etc/os-release", target="../usr/lib/os-release"),
            ]

        config = sys_asm.AssemblyConfig(
            name=f"{manifest.name}-steamframe-ext4" if steamframe else f"{manifest.name}-ext4",
            description=(
                "Private read-only ARM64 ext4 rootfs combining Steam Frame FOSS systemd 257.7-2.2 PID 1, "
                "curated PICO 4 target/ payload, and isolated Frico verification probe (non-deployment)."
                if steamframe
                else "Private read-only ARM64 ext4 rootfs assembled via frico_system for isolated QEMU boot verification (not a flashable device image)."
            ),
            completeness="partial_subset",
            layout="usr-merge",
            volume_label=manifest.ext4_profile.volume_label,
            license_policy="foss-only",
            allowed_arches=frozenset({"aarch64", "any"}),
            require_aarch64_elf=True,
            allow_suid=False,
            ensure_runtime_dirs=True,
            embed_manifest=True,
            limits=sys_vfs.ResourceLimits(max_image_mib=512),
            base_dir=sys_asm.DirectoryLayerSpec(path=base_stage, layer_kind="base_dir"),
            packages=sys_pkgs,
            overlays=overlay_specs,
            inject_files=inject_specs,
            symlinks=extra_symlinks,
        )

        try:
            sys_manifest = sys_asm.assemble_ext4(
                config,
                output_path,
                work_dir=work_dir,
                verify=True,
                check_all_bytes=True,
            )
        except Exception as exc:
            raise Ext4RootError(f"frico_system ext4 assembly failed: {exc}") from exc

        entries_by_path = {
            str(e.get("path", "")).lstrip("/"): e
            for e in sys_manifest.get("entries", [])
            if isinstance(e, dict)
        }

        if steamframe:
            # Verify embedded assembly-info.json & curated target key digests in assembled ext4 manifest
            asm_rec = entries_by_path.get("usr/share/frico/assembly-info.json")
            if asm_rec is None or not isinstance(asm_rec.get("sha256"), str):
                raise Ext4RootError("Assembled ext4 manifest missing /usr/share/frico/assembly-info.json")
            target_member_digests["usr/share/frico/assembly-info.json"] = str(asm_rec["sha256"])

            for forbidden in FORBIDDEN_UNCROPPED_TARGET_PATHS:
                if forbidden in entries_by_path:
                    raise Ext4RootError(
                        f"Forbidden uncropped/privileged target file appeared in --steamframe ext4 image: /{forbidden}"
                    )

            for rel_path, expected_sha in target_member_digests.items():
                rec = entries_by_path.get(rel_path)
                if rec is None:
                    raise Ext4RootError(f"Assembled ext4 manifest missing expected target file: /{rel_path}")
                if rec.get("kind") == "file" and rec.get("sha256") != expected_sha:
                    raise Ext4RootError(
                        f"Assembled ext4 SHA-256 mismatch for /{rel_path}: "
                        f"got {rec.get('sha256')!r}, expected {expected_sha!r}"
                    )
        else:
            # Standalone ext4 mode: verify pinned pico4-base member digests
            for mpath, mspec in manifest.ext4_profile.expected_member_digests.items():
                rec = entries_by_path.get(mpath)
                if rec is None:
                    raise Ext4RootError(
                        f"Assembled ext4 manifest missing expected PICO 4 open component file: {mpath}"
                    )
                actual_sha = rec.get("sha256")
                if actual_sha != mspec.sha256:
                    raise Ext4RootError(
                        f"Assembled ext4 SHA-256 mismatch for {mpath}: got {actual_sha!r}, expected {mspec.sha256!r}"
                    )
                verified_members[mpath] = str(actual_sha)

        image_info = sys_manifest["image"]
        ver_info = sys_manifest.get("verification", {})
        sys_pkg_names = tuple(
            f"{p.get('pkgname', '')}-{p.get('pkgver', '')}"
            for p in sys_manifest.get("packages", [])
            if isinstance(p, dict)
        )
        return Ext4RootBuildReport(
            manifest_name=manifest.name,
            kernel_profile=verification.kernel_profile,
            enable_xr=enable_xr,
            output_path=str(output_path),
            system_manifest_path=str(sys_manifest["manifest_path"]),
            size=int(image_info["image_size_bytes"]),
            sha256=str(image_info["image_sha256"]),
            volume_label=str(image_info.get("volume_label", manifest.ext4_profile.volume_label)),
            entry_count=int(sys_manifest["entry_count"]),
            e2fsck_verified=bool(ver_info.get("verified", False)),
            frico_system_packages=sys_pkg_names,
            verified_member_digests=verified_members,
            caller_xr_fixtures=caller_xr_fixtures,
            overlay_count=len(overlay_specs),
            init_path=init_path,
            steamframe=steamframe,
            target_overlay_tree_sha256=target_overlay_tree_sha,
            target_packages=target_pkg_names,
            target_member_digests=target_member_digests,
            deduped_paths=deduped_paths,
            driver_smoke_enabled=enable_driver_smoke,
            target_verified_overlaps=target_verified_overlaps,
        )
    finally:
        shutil.rmtree(stage_root, ignore_errors=True)
