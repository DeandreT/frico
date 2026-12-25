# SPDX-License-Identifier: MIT
"""MIT-licensed, zero-blob PICO 4 non-active template staging generator.

Stages strictly non-active ``.template`` reference files into a **fresh,
non-existent** private output directory (mode 0700 dirs / 0600 files), checking
all ancestor path components top-down before creation to reject any symlinked
ancestor or ``..`` traversal and writing files via ``dir_fd`` with ``O_NOFOLLOW``.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
import stat
from typing import Any

from .catalog import PICO4_BOARD_COMPATIBLE, PICO4_IGNORE_PKGS, REMAINING_HARD_BLOCKERS


class OverlayStageError(ValueError):
    """Raised when an overlay output directory cannot be safely created or written."""


@dataclass
class StagedFile:
    relative_path: str
    size_bytes: int
    sha256: str
    license: str
    active: bool
    purpose: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _render_foss_pacman_template() -> str:
    ignore_line = " ".join(PICO4_IGNORE_PKGS)
    return f"""\
# SPDX-License-Identifier: MIT
# NON-ACTIVE TEMPLATE — Do not assume this file enforces policy until integrated into /etc/pacman.conf.
#
# Frico FOSS-only Holo Core aarch64 preview Pacman reference template for PICO 4 ('{PICO4_BOARD_COMPATIBLE}').
#
# Public preview channel (verified HTTP 200 on 2026-12-23):
#   https://holo-packages.steamos.cloud/holo-core-aarch64-preview/mash-20251118.3/
#
# Signature verification policy:
#   SigLevel = Required DatabaseRequired enforces trusted PGP signatures on both sync databases
#   and packages. Unsigned or untrusted repositories/packages CANNOT be installed under this
#   policy (including unsigned preview snapshots unless properly signed and trusted keys are
#   provisioned). Frico does not generate permissive signature settings.
#
# Guardrail & licensing boundaries:
#   - IgnorePkg below is ONLY an upgrade guardrail to reduce accidental installation of Steam
#     Frame SM8650/Deckard hardware and kernel packages during sysupgrades. It does NOT enforce
#     software licenses and does NOT prevent explicit manual `pacman -S <pkg>` installation.
#   - Public HTTP availability does NOT grant redistribution rights. Frico distributes zero
#     upstream binaries. Owners seeking Valve's proprietary Steam Client / SteamVR software for
#     personal use must review Valve's EULA at:
#       https://store.steampowered.com/steamos/download/?ver=steamframe

[options]
Architecture = aarch64
Color
CheckSpace
SigLevel = Required DatabaseRequired
IgnorePkg = {ignore_line}

[core]
Server = https://holo-packages.steamos.cloud/holo-core-aarch64-preview/mash-20251118.3/$repo/os/$arch

[extra]
Server = https://holo-packages.steamos.cloud/holo-core-aarch64-preview/mash-20251118.3/$repo/os/$arch
"""


def _render_pico_phoenix_steamos_manager_template() -> str:
    return f"""\
# SPDX-License-Identifier: MIT
# OPT-IN NON-ACTIVE TEMPLATE (steamos-manager only loads /usr/share/steamos-manager/devices/*.toml).
#
# Target Devicetree compatible aligned with community overpressure/linux phoenix/7.2 DTS
# (arch/arm64/boot/dts/qcom/sm8250-pico4-phoenix.dts):
#   compatible = "{PICO4_BOARD_COMPATIBLE}", "qcom,sm8250";
#
# Schema verified against Valve steamos-manager 26.4.1-2 (archlinux-deckard-hotfixes/release/0.3.x)
# and holo/steamos-manager hardware.rs: DeviceConfig tuning tables are Option<...> and are
# intentionally omitted here. For verified opt-in private image staging into
# usr/share/steamos-manager/devices/pico-phoenix.toml, use `stage-steamos-manager-profile`.

[[device]]
dt.compatible = "{PICO4_BOARD_COMPATIBLE}"
device = "pico_4"
variant = "phoenix"
friendly_name = "PICO 4"
"""


def _render_pico4_mesavars_template() -> str:
    return """\
#!/bin/sh
# SPDX-License-Identifier: MIT
# OPT-IN NON-ACTIVE TEMPLATE — Not sourced automatically by any OS session.
#
# Minimal Mesa Turnip (mainline DRM msm) + Gamescope WSI environment reference for PICO 4.
# Requires a mainline SM8250 DRM msm kernel and native aarch64 Mesa Turnip Vulkan ICD.
# Standard PICO 4 has no eye-tracking hardware (XR_META_foveation_eye_tracked unavailable).

export ENABLE_GAMESCOPE_WSI=1
export GAMESCOPE_MANGOAPP_SOCKET_DISABLE=1

if [ -f /usr/share/vulkan/icd.d/freedreno_icd.aarch64.json ]; then
    export VK_DRIVER_FILES="/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json"
fi
"""


def _render_pico4_zram_template() -> str:
    return """\
# SPDX-License-Identifier: MIT
# OPT-IN NON-ACTIVE TEMPLATE — Not loaded by systemd-zram-generator unless renamed to .conf
# under /etc/systemd/zram-generator.conf.d/ after verifying memory behavior on target hardware.
#
# Unverified baseline placeholder for documented 8 GB RAM PICO 4 hardware.

[zram0]
compression-algorithm = zstd
"""


def _create_confined_fresh_root(out_dir: Path) -> tuple[int, Path]:
    """Validate every ancestor top-down (no symlinks, no '..') and create fresh private 0700 root.

    Returns ``(root_dir_fd, canonical_out_path)``. Caller must close ``root_dir_fd``.
    """
    if ".." in out_dir.parts:
        raise OverlayStageError(
            f"Refusing output path containing '..' components: {out_dir}"
        )

    abs_path = out_dir if out_dir.is_absolute() else (Path.cwd() / out_dir)
    if ".." in abs_path.parts:
        raise OverlayStageError(f"Refusing ambiguous output path: {out_dir}")

    parts = abs_path.parts
    if len(parts) < 2:
        raise OverlayStageError(f"Refusing root filesystem as output path: {abs_path}")

    # Phase 1: check EVERY existing ancestor top-down before creating anything
    cur = Path(parts[0])
    missing_start: int | None = None
    for idx, part in enumerate(parts[1:], start=1):
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            missing_start = idx
            break
        except OSError as exc:
            raise OverlayStageError(
                f"Cannot inspect output path component {cur}: {exc}"
            ) from exc
        if stat.S_ISLNK(st.st_mode):
            raise OverlayStageError(f"Refusing symlink component in output path: {cur}")
        if not stat.S_ISDIR(st.st_mode):
            raise OverlayStageError(f"Non-directory component in output path: {cur}")

    if missing_start is None:
        raise OverlayStageError(
            f"Output path {out_dir} already exists; stage-overlay writes only to a fresh non-existent directory."
        )

    # Phase 2: step through existing ancestors via O_DIRECTORY | O_NOFOLLOW dir_fds, then mkdir missing tail (0700)
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    try:
        cur_fd = os.open(parts[0], dir_flags)
    except OSError as exc:
        raise OverlayStageError(
            f"Cannot open filesystem root {parts[0]}: {exc}"
        ) from exc

    try:
        for idx in range(1, len(parts)):
            part = parts[idx]
            if idx >= missing_start:
                try:
                    os.mkdir(part, 0o700, dir_fd=cur_fd)
                except OSError as exc:
                    raise OverlayStageError(
                        f"Cannot create fresh output directory component {part!r}: {exc}"
                    ) from exc
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise OverlayStageError(
                    f"Refusing unsafe/symlinked output component {part!r}: {exc}"
                ) from exc
            os.close(cur_fd)
            cur_fd = next_fd
    except Exception:
        os.close(cur_fd)
        raise

    return cur_fd, abs_path


def _write_confined_new_file(
    root_fd: int, rel_path: str, data: bytes, mode: int
) -> None:
    """Create intermediate 0700 dirs and write a new file via dir_fd + O_EXCL | O_NOFOLLOW."""
    rel = Path(rel_path)
    if rel.is_absolute() or ".." in rel.parts or not rel.parts:
        raise OverlayStageError(f"Unsafe relative output path: {rel_path!r}")

    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    open_fds: list[int] = []
    cur_fd = root_fd

    try:
        for part in rel.parts[:-1]:
            try:
                os.mkdir(part, 0o700, dir_fd=cur_fd)
            except FileExistsError:
                pass
            except OSError as exc:
                raise OverlayStageError(
                    f"Cannot create output subdir {part!r}: {exc}"
                ) from exc
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise OverlayStageError(
                    f"Refusing symlink/non-dir subdir {part!r}: {exc}"
                ) from exc
            open_fds.append(next_fd)
            cur_fd = next_fd

        fname = rel.parts[-1]
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            file_fd = os.open(fname, flags, mode, dir_fd=cur_fd)
        except OSError as exc:
            raise OverlayStageError(f"Cannot safely create {rel_path}: {exc}") from exc
        try:
            with os.fdopen(file_fd, "wb") as fh:
                fh.write(data)
        except OSError as exc:
            raise OverlayStageError(f"I/O error writing {rel_path}: {exc}") from exc
    finally:
        for fd in reversed(open_fds):
            try:
                os.close(fd)
            except OSError:
                pass


def stage_pico4_overlay(
    out_dir: Path,
    *,
    include_unverified_templates: bool = False,
) -> dict[str, Any]:
    """Write MIT-licensed non-active PICO 4 staging templates into a fresh private directory."""
    root_fd, out_real = _create_confined_fresh_root(out_dir)

    payloads: list[tuple[str, str, int, str]] = [
        (
            "templates/pacman/frico-holo-aarch64-foss.conf.template",
            _render_foss_pacman_template(),
            0o600,
            "Non-active FOSS Holo Core aarch64 pacman template (SigLevel=Required DatabaseRequired + Deckard IgnorePkg guardrail)",
        ),
    ]

    if include_unverified_templates:
        payloads.extend(
            [
                (
                    "templates/steamos-manager/pico-phoenix.toml.template",
                    _render_pico_phoenix_steamos_manager_template(),
                    0o600,
                    "Opt-in non-active steamos-manager identity template for exact compatible 'pico,phoenix' (no unverified CPU/GPU/power tuning)",
                ),
                (
                    "templates/env/pico4-mesavars.sh.template",
                    _render_pico4_mesavars_template(),
                    0o600,
                    "Opt-in non-active Mesa Turnip (DRM msm) + Gamescope WSI reference environment template",
                ),
                (
                    "templates/systemd/50-frico-pico4-zram.conf.template",
                    _render_pico4_zram_template(),
                    0o600,
                    "Opt-in non-active unverified zram-generator example template",
                ),
            ]
        )

    staged: list[StagedFile] = []
    try:
        for rel_path, content, mode, purpose in payloads:
            raw = content.encode("utf-8")
            _write_confined_new_file(root_fd, rel_path, raw, mode)
            staged.append(
                StagedFile(
                    relative_path=rel_path,
                    size_bytes=len(raw),
                    sha256=hashlib.sha256(raw).hexdigest(),
                    license="MIT",
                    active=False,
                    purpose=purpose,
                )
            )

        manifest: dict[str, Any] = {
            "schema_version": 2,
            "skeleton_kind": "non_active_template_skeleton",
            "operational_note": (
                "This directory is an offline non-active template skeleton, NOT a bootable or configured "
                "operating system. No active /etc/pacman.conf, /usr/share/steamos-manager/devices/*.toml, "
                "Vulkan ICDs, OpenXR runtimes, or ARM64 binaries are installed here."
            ),
            "target_board_compatible": PICO4_BOARD_COMPATIBLE,
            "target_device": "PICO 4 (A8110, codename phoenix)",
            "reference_os": "Valve Steam Frame OS (SteamOS 0.x) / Collabora Holo Core aarch64 preview",
            "license": "MIT",
            "contains_active_system_configs": False,
            "contains_proprietary_blobs": False,
            "include_unverified_templates": include_unverified_templates,
            "boot_ready": False,
            "output_dir": str(out_real),
            "staged_files": [s.to_dict() for s in staged],
            "remaining_hard_blockers": list(REMAINING_HARD_BLOCKERS),
        }

        manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
        _write_confined_new_file(root_fd, "manifest.json", manifest_bytes, 0o600)
        return manifest
    finally:
        os.close(root_fd)
