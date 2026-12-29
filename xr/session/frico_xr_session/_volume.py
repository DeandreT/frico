# SPDX-License-Identifier: MIT
"""Check the single Steam volume assignment against the offline unit layers."""

from . import _systemd_env as env
from ._paths import SessionAuditError, TwoLayerRoot
from .handoff import check_recovery_steam

NAME = "60-pico4-volume.conf"
KEY = "STEAM_ENABLE_VOLUME_HANDLER"
CONTENT = f"[Service]\nEnvironment={KEY}=1\n".encode()
UNIT = "usr/lib/systemd/user/steam.service"


def volume_fragment(root: TwoLayerRoot) -> tuple[str, bytes]:
    directories = check_recovery_steam(root, NAME)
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
    unsets: list[tuple[str, ...]] = []
    insertion = 0
    for name in ["", *sorted(fragments)]:
        path = fragments[name] if name else UNIT
        data, entry, _ = root.read_bytes(path, max_bytes=16384)
        if data is None or entry.symlink_chain:
            raise SessionAuditError("Invalid Steam unit input")
        try:
            parsed = env.parse_systemd_env_dropin(
                data.decode(), allow_packaged_mesavars_env_file=not name
            )
        except UnicodeDecodeError:
            raise SessionAuditError("Invalid Steam unit encoding") from None
        if parsed["unsupported_features"] or (name and parsed["exec_start"]):
            raise SessionAuditError("Unsupported Steam launch override")
        ops.extend(parsed["env_ops"])
        unsets.extend(parsed["unset_ops"])
        if name < NAME:
            insertion = len(ops)

    def policy() -> dict[str, str]:
        return env.apply_systemd_env_ops(
            ops, unsets, env_file_vars=env.PACKAGED_DECKARD_MESAVARS_ENV
        )

    stock = policy()
    ops.insert(insertion, ("set", KEY, "1"))
    if KEY in stock or policy() != {**stock, KEY: "1"}:
        raise SessionAuditError("Conflicting Steam volume policy")
    return f"etc/systemd/user/steam.service.d/{NAME}", CONTENT
