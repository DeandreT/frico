# SPDX-License-Identifier: MIT
"""Read-only consumer of the private PICO 4 firmware stage, never an assembly layer."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
import json
import os
from pathlib import Path
import re
import stat
from typing import Any, BinaryIO, Literal, cast

from ._base_inventory import MAX_SYMLINK_HOPS, _BaseEntry
from ._imports import _ensure_sys_path, _load_sibling_module, import_frico_target
from .safety import PathSafetyError, validate_existing_input_dir

_MANIFEST = "firmware-manifest.json"
_MAX_MANIFEST_BYTES = 16 * 1024
_MAX_STAGE_BYTES = 256 * 1024 * 1024
_MAX_STAGE_FILES = 1024
_MAX_STAGE_ENTRIES = 1064
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NOATIME
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOATIME
_ACDB_MAGIC = b"QCMSNDDB"
_SLPI_SENSORS = "usr/share/qcom/pico4/sensors"
_ADSP_AUDIO = "usr/share/qcom/pico4-audio"
_ADSP_LIBS = f"{_ADSP_AUDIO}/dsp/adsp"
_ACDB_DIR = "usr/lib/pico4-audio/acdb"
_SEPARATE_INPUTS = (
    "Per-unit SLPI registry and registry version",
    "Per-unit camera, IMU, and lens calibration",
    "Per-unit Wi-Fi and Bluetooth MACs",
    "Runtime P4AC audio export and optional per-unit audio profile",
)


class FirmwareStageError(PathSafetyError):
    """A stage precondition failed; messages contain only fixed labels or public Linux paths."""


def validate_stage_locations(
    *, bundle: Path, base: Path, stage: Path
) -> tuple[Path, Path, Path]:
    """Confine and separate all three input locations without reading their contents."""
    if not stage.is_absolute():
        raise FirmwareStageError(
            "--firmware-stage must be an absolute private directory path."
        )
    for path in (bundle, base, stage):
        # Linux treats // as /, but pathlib keeps a distinct anchor. Never collapse
        # '..': its meaning can change when an earlier component is a symlink.
        if path.anchor == "//" or ".." in path.parts:
            raise FirmwareStageError(
                "Comparison paths must use a single leading slash and no '..' components."
            )
    try:
        bundle = validate_existing_input_dir(bundle, "bundle")
        base = validate_existing_input_dir(base, "base")
        stage = validate_existing_input_dir(stage, "firmware stage")
    except (PathSafetyError, OSError) as exc:
        raise FirmwareStageError(
            "Bundle, base, and firmware stage must be accessible, confined directories without symlink components."
        ) from exc
    for other in (bundle, base):
        if stage == other or stage.is_relative_to(other) or other.is_relative_to(stage):
            raise FirmwareStageError(
                "Firmware stage must be separate from the base and bundle."
            )
    return bundle, base, stage


def stage_result(
    error: str | None = None, *, bluetooth: bool | None = None
) -> dict[str, Any]:
    return {
        "passed": error is None,
        "status": "stage_compatible" if error is None else "blocked",
        "errors": [error] if error is not None else [],
        "bluetooth": None
        if bluetooth is None
        else ("included" if bluetooth else "not_staged_optional"),
        "separate_owner_inputs": list(_SEPARATE_INPUTS),
        "authenticity_verified": False,
        "hardware_ready": False,
    }


def _manifest_counts(raw: bytes, *, target: str, version: str) -> dict[str, int]:
    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate manifest key")
            result[key] = value
        return result

    try:
        manifest = json.loads(raw, object_pairs_hook=unique_object)
    except (ValueError, RecursionError) as exc:
        raise FirmwareStageError("Invalid private firmware stage manifest.") from exc
    if not isinstance(manifest, dict) or any(
        manifest.get(key) != expected
        for key, expected in {
            "schema": "frico.private_firmware.v1",
            "mode": "stage",
            "target": target,
            "version": version,
        }.items()
    ):
        raise FirmwareStageError(
            "Expected a staged phoenix_ovs PICO OS 5.13.8 firmware manifest."
        )
    counts = manifest.get("files_by_subsystem")
    if not isinstance(counts, dict) or any(
        not isinstance(group, str)
        or type(count) is not int
        or not 1 <= count <= _MAX_STAGE_FILES
        for group, count in counts.items()
    ):
        raise FirmwareStageError("Invalid private firmware stage subsystem inventory.")
    return cast(dict[str, int], counts)


def _private_entry(st: os.stat_result, *, directory: bool, device: int) -> bool:
    owned = st.st_uid == os.geteuid() and st.st_dev == device
    if directory:
        return owned and stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o700
    return (
        owned
        and stat.S_ISREG(st.st_mode)
        and stat.S_IMODE(st.st_mode) == 0o600
        and st.st_nlink == 1
    )


def _scan_stage(
    root_fd: int,
    *,
    layout: dict[str, str],
    directories: dict[str, tuple[str, re.Pattern[str]]],
    mdts: tuple[str, ...],
    acdb_dir: str,
    sqe: str,
    board_bin: str,
    target: str,
    version: str,
    max_file: int,
    mdt: Callable[[BinaryIO, int], dict[int, int]],
    compatible: Callable[
        [BinaryIO, os.stat_result, Literal["stage-sqe", "stage-board"]], bool
    ],
    conflicts: Callable[[str, bool], bool],
) -> tuple[dict[str, int], Counter[str], set[bytes], dict[str, int], dict[str, int]]:
    """Read bounded headers from the exact #53 allowlist, anchored to the private root fd."""
    allowed_dirs: set[str] = set()
    for path in (*layout, *directories):
        parts = path.split("/")
        allowed_dirs.update("/".join(parts[:depth]) for depth in range(1, len(parts)))
    allowed_dirs.update(directories)
    device = os.fstat(root_fd).st_dev
    if not _private_entry(os.fstat(root_fd), directory=True, device=device):
        raise FirmwareStageError(
            "Firmware stage root must be an owner-owned mode 0700 directory."
        )

    files: dict[str, int] = {}
    counts: Counter[str] = Counter()
    acdb_tags: set[bytes] = set()
    expected_segments: dict[str, int] = {}
    manifest: dict[str, int] | None = None
    entries = total = 0

    def walk(fd: int, parent: str = "") -> None:
        nonlocal entries, total, manifest
        with os.scandir(fd) as children:
            for child in children:
                entries += 1
                if entries > _MAX_STAGE_ENTRIES:
                    raise FirmwareStageError("Firmware stage exceeds its entry limit.")
                path = f"{parent}/{child.name}" if parent else child.name
                if child.is_dir(follow_symlinks=False):
                    if path not in allowed_dirs:
                        raise FirmwareStageError(
                            "Unexpected directory in firmware stage; restage into a fresh directory."
                        )
                    child_fd = os.open(child.name, _DIRECTORY_FLAGS, dir_fd=fd)
                    try:
                        if not _private_entry(
                            os.fstat(child_fd), directory=True, device=device
                        ):
                            raise FirmwareStageError(
                                "Firmware stage directories must be private and on the stage filesystem."
                            )
                        if conflicts(path, True):
                            raise FirmwareStageError(
                                "Firmware stage directory conflicts with a base or overlay entry."
                            )
                        walk(child_fd, path)
                    finally:
                        os.close(child_fd)
                    continue

                group = layout.get(path)
                if group is None and parent in directories:
                    category, pattern = directories[parent]
                    if pattern.fullmatch(child.name):
                        group = category
                if group is None and path != _MANIFEST:
                    raise FirmwareStageError(
                        "Unexpected or misplaced file in firmware stage; use the original staged layout."
                    )
                if not _private_entry(
                    child.stat(follow_symlinks=False), directory=False, device=device
                ):
                    raise FirmwareStageError(
                        "Firmware stage files must be private regular files without links."
                    )
                file_fd = os.open(child.name, _FILE_FLAGS, dir_fd=fd)
                with os.fdopen(file_fd, "rb") as file:
                    st = os.fstat(file.fileno())
                    if not _private_entry(st, directory=False, device=device):
                        raise FirmwareStageError(
                            "Firmware stage entry changed or is not a private regular file."
                        )
                    if path == _MANIFEST:
                        raw = file.read(_MAX_MANIFEST_BYTES + 1)
                        if len(raw) > _MAX_MANIFEST_BYTES:
                            raise FirmwareStageError(
                                "Firmware stage manifest exceeds its size limit."
                            )
                        manifest = _manifest_counts(raw, target=target, version=version)
                        continue
                    assert group is not None
                    total += st.st_size
                    if (
                        not 0 < st.st_size <= max_file
                        or total > _MAX_STAGE_BYTES
                        or len(files) >= _MAX_STAGE_FILES
                    ):
                        raise FirmwareStageError(
                            f"Empty or oversized file in firmware subsystem {group}."
                        )
                    if conflicts(path, False):
                        raise FirmwareStageError(
                            f"Firmware destination in {group} already exists in the base or overlay."
                        )
                    if path in mdts:
                        try:
                            segments = mdt(file, st.st_size)
                        except ValueError as exc:
                            raise FirmwareStageError(
                                f"Invalid MDT structure at /{path}."
                            ) from exc
                        expected_segments.update(
                            (f"{path[:-4]}.b{index:02d}", size)
                            for index, size in segments.items()
                        )
                    elif path in (sqe, board_bin):
                        try:
                            ok = compatible(
                                file, st, "stage-sqe" if path == sqe else "stage-board"
                            )
                        except ValueError:
                            raise FirmwareStageError(
                                "Could not check staged firmware compatibility."
                            ) from None
                        if not ok:
                            raise FirmwareStageError(
                                "Incompatible staged Adreno 650 SQE microcode."
                                if path == sqe
                                else "QCA6390 requires a stock API 1 ELF payload that fits the board transfer."
                            )
                    elif parent == acdb_dir:
                        header = file.read(32)
                        tag = header[16:20]
                        if (
                            len(header) != 32
                            or not header.startswith(_ACDB_MAGIC)
                            or tag not in (b"GCDB", b"AVDB")
                        ):
                            raise FirmwareStageError(
                                "Invalid staged WSA8810 ACDB header."
                            )
                        acdb_tags.add(tag)
                    elif not file.read(1):
                        raise FirmwareStageError(
                            f"Unreadable file in firmware subsystem {group}."
                        )
                    files[path] = st.st_size
                    counts[group] += 1

    walk(root_fd)
    if manifest is None:
        raise FirmwareStageError(
            "Missing firmware-manifest.json; pass the directory emitted by firmware stage."
        )
    return files, counts, acdb_tags, manifest, expected_segments


def _check_lookup(
    files: dict[str, int],
    board: str,
    release: str,
    base: dict[str, _BaseEntry],
    overlay: dict[str, tuple[str, str | None]],
    aliases: dict[str, str],
) -> None:
    """Model the default post-mount search using only virtual inventory names."""
    root = "usr/lib/firmware/"
    earlier = (f"updates/{release}/", "updates/", f"{release}/")
    # Overlay manifests can omit parent directories. Existing aliases can also
    # become live only after the staged destinations are added.
    parents = {
        path[:i] for path in (*overlay, *files) for i, c in enumerate(path) if c == "/"
    }

    def competes(candidate: str, intended: str | None = None) -> bool:
        pending = candidate.split("/")[::-1]
        resolved: list[str] = []
        hops = 0
        while pending:
            part = pending.pop()
            if part in ("", "."):
                continue
            if part == "..":
                if resolved:
                    resolved.pop()
                continue
            path = "/".join([*resolved, part])
            if path in aliases:
                resolved = aliases[path].split("/")
                continue
            if path in overlay:
                kind, target = overlay[path]
            elif path in base:
                kind, target = base[path].kind, base[path].linkname
            elif path in files:
                return not pending and path != intended
            elif path in parents:
                kind, target = "dir", None
            else:
                return False
            if kind == "symlink":
                hops += 1
                if hops > MAX_SYMLINK_HOPS or not target:
                    raise FirmwareStageError("Cannot resolve firmware search aliases.")
                # Expand in order: an intermediate link can change what '..' means.
                if target.startswith("/"):
                    resolved.clear()
                pending.extend(reversed(target.split("/")))
            elif kind == "dir":
                resolved.append(part)
            else:
                return not pending
        return False

    for path in files:
        if not path.startswith(root) or path.endswith(".jsn"):
            continue
        if any(competes(root + prefix + path[len(root) :], path) for prefix in earlier):
            raise FirmwareStageError(
                "Higher-priority firmware candidate in base or overlay."
            )

    wifi = board[len(root) :].rsplit("/", 1)[0]
    for name in ("firmware-2.bin", "board-2.bin"):
        if any(competes(f"{root}{prefix}{wifi}/{name}") for prefix in (*earlier, "")):
            raise FirmwareStageError(
                "Potential ath11k API 2 firmware selection ambiguity."
            )


def check_firmware_stage(
    stage: Path,
    *,
    base: dict[str, _BaseEntry],
    overlay: dict[str, tuple[str, str | None]],
    aliases: dict[str, str],
    release: str,
) -> dict[str, Any]:
    """Check the known private stage in place, without borrowing required payloads from the base."""

    def conflicts(path: str, directory: bool) -> bool:
        return (path in base and (not directory or base[path].kind != "dir")) or (
            path in overlay and (not directory or overlay[path][0] != "dir")
        )

    try:
        # Only the explicitly selected stage uses the descriptor helpers and paired MDT engine.
        confined = _load_sibling_module(
            "_frico_bringup_firmware_containers", "bringup/firmware/containers.py"
        )
        _ensure_sys_path("src")
        from frico._firmware_image import (
            MAX_FILE,
            TARGET,
            VERSION,
            mdt_segments,
            staged_header_compatible,
        )
    except ImportError:
        return stage_result(
            "Private firmware staging format support is unavailable in this checkout."
        )

    catalog, _, _ = import_frico_target()
    adreno = catalog.ADRENO_650_FIRMWARE_CONTRACT
    network = {
        row["subsystem"]: tuple(path.lstrip("/") for path in row["linux_paths"])
        for row in catalog.FIRMWARE_PREREQUISITES
        if row["subsystem"] in ("wifi-qca6390", "bluetooth-qca6390")
    }
    mdts = (
        adreno["zap_mdt_rel"],
        "usr/lib/firmware/slpi.mdt",
        "usr/lib/firmware/adsp.mdt",
        "usr/lib/firmware/cdsp.mdt",
    )
    required = {
        **dict.fromkeys(
            (mdts[0], adreno["sqe_preferred_rel"], adreno["gmu_preferred_rel"]),
            "adreno650",
        ),
        mdts[1]: "dsp-slpi",
        mdts[2]: "dsp-adsp",
        mdts[3]: "dsp-cdsp",
        f"{_SLPI_SENSORS}/sns_reg.conf": "sensors",
        f"{_ADSP_AUDIO}/acdb/adsp_avs_config.acdb": "audio",
        **dict.fromkeys(network["wifi-qca6390"], "wifi-qca6390"),
    }
    layout = {
        **required,
        **dict.fromkeys(network["bluetooth-qca6390"], "bluetooth-qca6390"),
        **dict.fromkeys(
            ("usr/lib/firmware/slpir.jsn", "usr/lib/firmware/slpius.jsn"), "dsp-slpi"
        ),
        **dict.fromkeys(
            ("usr/lib/firmware/adspr.jsn", "usr/lib/firmware/adspua.jsn"), "dsp-adsp"
        ),
        f"{_ADSP_LIBS}/sami_audio_config.json": "audio",
    }
    layout.update(
        {
            f"{mdt[:-4]}.b{index:02d}": required[mdt]
            for mdt in mdts
            for index in range(100)
        }
    )
    directories = {
        f"{_SLPI_SENSORS}/config": (
            "sensors",
            re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,100}\.json"),
        ),
        _ADSP_LIBS: ("audio", re.compile(r"(?:lib)?capi[a-zA-Z0-9_.-]{1,100}\.so")),
        _ACDB_DIR: ("audio", re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,100}\.acdb")),
    }
    try:
        parent_fd = confined.parent_fd(stage.parts[1:])
        try:
            root_fd = os.open(stage.name, _DIRECTORY_FLAGS, dir_fd=parent_fd)
        finally:
            os.close(parent_fd)
        try:
            confined.require_local(root_fd)
            files, counts, tags, manifest, segments = _scan_stage(
                root_fd,
                layout=layout,
                directories=directories,
                mdts=mdts,
                acdb_dir=_ACDB_DIR,
                sqe=adreno["sqe_preferred_rel"],
                board_bin=network["wifi-qca6390"][2],
                target=TARGET,
                version=VERSION,
                max_file=MAX_FILE,
                mdt=mdt_segments,
                compatible=staged_header_compatible,
                conflicts=conflicts,
            )
        finally:
            os.close(root_fd)

        def probe(path: str) -> tuple[str, str | None, None]:
            return (
                ("present", "/" + path, None)
                if path in files
                else ("missing", None, None)
            )

        gpu = catalog.evaluate_adreno650_firmware_paths(probe)
        if not gpu["all_present"] or gpu["ucode_location_mode"] != "qcom":
            raise FirmwareStageError(
                "; ".join(gpu["errors"])
                or "Expected the staged Adreno qcom firmware layout."
            )
        missing = sorted(required.keys() - files.keys())
        if missing:
            raise FirmwareStageError(
                f"Missing required staged firmware file /{missing[0]}."
            )
        for path, size in segments.items():
            if files.get(path) != size:
                raise FirmwareStageError(f"Missing or wrong-sized MDT sibling /{path}.")
        if any(
            re.search(r"\.b[0-9]{2}$", path) and path not in segments for path in files
        ):
            raise FirmwareStageError(
                "Unexpected MDT sibling not required by its header."
            )
        for directory, (_, pattern) in directories.items():
            if not any(
                Path(path).parent.as_posix() == directory
                and pattern.fullmatch(Path(path).name)
                for path in files
            ):
                raise FirmwareStageError(
                    f"Missing required staged files under /{directory}."
                )
        if tags != {b"GCDB", b"AVDB"}:
            raise FirmwareStageError(
                "Staged WSA8810 ACDB must include global GCDB and device AVDB tables."
            )
        bluetooth = any(path in files for path in network["bluetooth-qca6390"])
        if bluetooth and not all(
            path in files for path in network["bluetooth-qca6390"]
        ):
            raise FirmwareStageError(
                "Optional QCA6390 Bluetooth firmware must contain both UART files."
            )
        if counts != manifest:
            raise FirmwareStageError(
                "Firmware stage file counts do not match its subsystem inventory."
            )
        _check_lookup(
            files, network["wifi-qca6390"][2], release, base, overlay, aliases
        )
        return stage_result(bluetooth=bluetooth)
    except FirmwareStageError as exc:
        return stage_result(str(exc))
    except (confined.Refused, OSError):
        return stage_result(
            "Could not read the confined private firmware stage on a supported local filesystem."
        )
