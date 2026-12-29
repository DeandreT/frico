# SPDX-License-Identifier: MIT
"""Check the single Steam volume assignment against the offline unit layers."""

from pathlib import PurePosixPath

from . import _systemd_env as env
from ._paths import SessionAuditError, TwoLayerRoot
from .handoff import check_recovery_steam

NAME = "60-pico4-volume.conf"
KEY = "STEAM_ENABLE_VOLUME_HANDLER"
CONTENT = f"[Service]\nEnvironment={KEY}=1\n".encode()
UNIT = "usr/lib/systemd/user/steam.service"
BOOTSTRAP = UNIT + ".d/disable_bootstrapper.conf"


def _reject_aliases(root: TwoLayerRoot, directories: list[str]) -> None:
    # systemd also loads fragments for reverse aliases. Within its unit
    # search path the destination basename matters even for a dangling link.
    seen: set[str] = set()
    for directory in directories:
        for name in root.list_merged_dir(directory, limit=4096):
            if not name.endswith(".service") or name in seen:
                continue
            seen.add(name)
            try:
                _, target, _ = root.lstat_link_raw(f"{directory}/{name}")
            except ValueError:
                raise SessionAuditError("Unsupported user unit name") from None
            if target and PurePosixPath(target).name == "steam.service":
                raise SessionAuditError("Unsupported Steam service alias")


def volume_fragment(root: TwoLayerRoot) -> tuple[str, bytes]:
    directories = check_recovery_steam(root, NAME)
    _reject_aliases(root, directories)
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
            text, allow_packaged_mesavars_env_file=not name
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
    return f"etc/systemd/user/steam.service.d/{NAME}", CONTENT
