# SPDX-License-Identifier: MIT
"""Check the single Steam volume assignment against the offline unit layers."""

import hashlib
import os
from pathlib import PurePosixPath

from . import _login_0511
from . import _systemd_env as env
from ._paths import SessionAuditError, TwoLayerRoot
from .handoff import _RECOVERY_INPUTS, check_recovery_steam, check_steam_inputs

NAME = "60-pico4-volume.conf"
KEY = "STEAM_ENABLE_VOLUME_HANDLER"
CONTENT = f"[Service]\nEnvironment={KEY}=1\n".encode()
UNIT = "usr/lib/systemd/user/steam.service"
BOOTSTRAP = UNIT + ".d/disable_bootstrapper.conf"
_INPUTS_0511 = {
    UNIT: _RECOVERY_INPUTS[UNIT],
    "usr/share/deckard/mesavars.sh": _RECOVERY_INPUTS["usr/share/deckard/mesavars.sh"],
    "usr/share/deckard/select_steam.sh": _RECOVERY_INPUTS[
        "usr/share/deckard/select_steam.sh"
    ],
    "usr/share/deckard/RUNSTEAM.sh": "bfa88563b2eab917ba915b3d2434fdd428631b665e68f4d0bb83a179c6a71569",
}
# cp -u may keep the archived launcher. Both copies match on this release.
_ARCHIVE_0511 = (
    706_554_005,
    "835e745be9524f2a21140984ae6c20e5b49d1b0ac34acf3d3544a67e13713df2",
)


def _check_archive(root: TwoLayerRoot) -> None:
    fd, meta, _ = env._open_confined_base_leaf(root, "usr/lib/steam/steam.tar.zst")
    if fd is None:
        raise SessionAuditError("Expected stock Frame Steam archive")
    size, expected = _ARCHIVE_0511
    with os.fdopen(fd, "rb") as stream:
        if meta is None or meta.st_size != size:
            raise SessionAuditError("Unexpected Frame Steam archive size")
        digest = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
        if digest.hexdigest() != expected:
            raise SessionAuditError("Unrecognized Frame Steam archive")


def _reject_aliases(
    root: TwoLayerRoot, directories: list[str], units: set[str]
) -> None:
    # systemd also loads fragments for reverse aliases. Within its unit
    # search path the destination basename matters even for a dangling link.
    seen: set[str] = set()
    suffixes = (
        (".service", ".target")
        if "gamescope-session.target" in units
        else (".service",)
    )
    for directory in directories:
        for name in root.list_merged_dir(directory, limit=4096):
            if not name.endswith(suffixes) or name in seen:
                continue
            seen.add(name)
            try:
                _, target, _ = root.lstat_link_raw(f"{directory}/{name}")
            except ValueError:
                raise SessionAuditError("Unsupported user unit name") from None
            if target and PurePosixPath(target).name in units:
                raise SessionAuditError("Unsupported Steam service alias")


def volume_files(root: TwoLayerRoot, profile: str = "0.3.0") -> list[tuple[str, bytes]]:
    files = []
    units = {"steam.service"}
    if profile == "0.3.0":
        directories = check_recovery_steam(root, NAME)
    elif profile == "0.5.11":
        for path in _INPUTS_0511:
            entry = root.resolve(path)
            if entry.layer != "base_root" or entry.symlink_chain:
                raise SessionAuditError("Expected unshadowed Frame 0.5.11 Steam inputs")
        directories = check_steam_inputs(root, NAME, _INPUTS_0511)
        units.update(_login_0511.UNITS)
        _check_archive(root)
    else:
        raise SessionAuditError("Unsupported Steam volume profile")
    _reject_aliases(root, directories, units)
    # Specific fragments win over service-wide defaults of the same name.
    # Within each scope keep the first directory's copy, then sort by basename.
    fragments: dict[str, str] = {}
    for scope in ("steam.service.d", "service.d"):
        for directory in directories:
            folder = f"{directory}/{scope}"
            entry = root.resolve(folder)
            if entry.status == "missing":
                continue
            if entry.status != "dir" or entry.symlink_chain:
                raise SessionAuditError("Invalid Steam drop-in directory")
            for name in root.list_merged_dir(folder, limit=1024):
                if name.endswith(".conf") and not name.startswith("."):
                    fragments.setdefault(name, f"{folder}/{name}")
    if NAME in fragments:
        raise SessionAuditError("Conflicting Steam volume fragment")

    ops: list[tuple[str, ...]] = []
    vendor_ops: list[tuple[str, ...]] = []
    unsets: list[tuple[str, ...]] = []
    insertion = 0
    for name in ["", *sorted(fragments)]:
        path = fragments[name] if name else UNIT
        data, entry, _ = root.read_bytes(path, max_bytes=16384)
        if data is None or entry.symlink_chain:
            raise SessionAuditError("Invalid Steam unit input")
        try:
            text = data.decode()
        except UnicodeDecodeError:
            raise SessionAuditError("Invalid Steam unit encoding") from None
        if "\ufeff" in text:
            raise SessionAuditError("Unsupported Steam unit byte order mark")
        parsed = env.parse_systemd_env_dropin(
            text,
            allow_packaged_mesavars_env_file=not name,
            reject_exec_start_pre=profile == "0.5.11" and bool(name),
        )
        if parsed["unsupported_features"] or (name and parsed["exec_start"]):
            raise SessionAuditError("Unsupported Steam launch override")
        if path in (UNIT, BOOTSTRAP):
            vendor_ops.extend(parsed["env_ops"])
        ops.extend(parsed["env_ops"])
        unsets.extend(parsed["unset_ops"])
        if name < NAME:
            insertion = len(ops)

    mesa = env.PACKAGED_DECKARD_MESAVARS_ENV
    vendor = env.apply_systemd_env_ops(vendor_ops, [], env_file_vars=mesa)
    control = env.apply_systemd_env_ops(ops, unsets, env_file_vars=mesa)
    # Preserve unrelated owner settings. Also protect graphics and CEF
    # switches that are absent from the vendor environment.
    protected = vendor.keys() | {
        k for k in control if k.startswith(("MESA_", "STEAM_CEF_", "GALLIUM_"))
    }
    if any(control.get(k) != vendor.get(k) for k in protected):
        raise SessionAuditError("Conflicting Steam launch policy")
    ops.insert(insertion, ("set", KEY, "1"))
    selected = env.apply_systemd_env_ops(ops, unsets, env_file_vars=mesa)
    if KEY in control or selected != {**control, KEY: "1"}:
        raise SessionAuditError("Conflicting Steam volume policy")
    if profile == "0.5.11":
        files.append(_login_0511.protected_launcher(root, directories))
    files.append((f"etc/systemd/user/steam.service.d/{NAME}", CONTENT))
    return files
