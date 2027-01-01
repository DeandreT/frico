# SPDX-License-Identifier: MIT
"""Stage the PICO login launcher without Frame's low-space library pruning."""

import hashlib
import os

from . import _systemd_env as env
from ._paths import SessionAuditError, TwoLayerRoot

LAUNCHER = "usr/lib/steamos/gamescope-session"
VR = "usr/lib/systemd/user/steamvr.service"
BOARD = "usr/lib/systemd/user/gamescope-session.service.d/50-pico4.conf"
UNITS = {"gamescope-session.service", "gamescope-session.target", "steamvr.service"}
PINS = {
    pin.vpath: pin.sha256
    for pin in (
        env.PACKAGED_GAMESCOPE_SERVICE_PIN,
        env.PACKAGED_GAMESCOPE_TARGET_PIN,
        *env.PACKAGED_GAMESCOPE_SUPPORT_PINS,
    )
}
PINS.update(
    {
        LAUNCHER: "94e1db14c99c71de712d9e15a922b0b96f66e1d0e511bd6c35885f4dea620909",
        VR: "27ae443535018cf37923f116247e3531f3fbead7a9090aa8083626ddcd24f3f0",
    }
)
PROTECTED = "5b624cb2acff54f647f50c17f59bb405f5a212685fb8038a2171ae4aa3ecc81e"


def reject_unprotected(root: TwoLayerRoot) -> None:
    """Don't silently pair the new launcher or VR unit with a legacy layer."""
    for path in (LAUNCHER, VR):
        data, _, _ = root.read_bytes(path, max_bytes=16384)
        if data and hashlib.sha256(data).hexdigest() == PINS[path]:
            raise SessionAuditError("Frame 0.5.11 requires --steam-volume-only 0.5.11")


def _check_units(root: TwoLayerRoot, directories: list[str]) -> None:
    for directory in directories:
        if directory != "usr/lib/systemd/user":
            for name in UNITS:
                if root.resolve(f"{directory}/{name}").status != "missing":
                    raise SessionAuditError("Conflicting Frame login unit")
        for name in (
            *UNITS,
            "gamescope-.service",
            "gamescope-.target",
            "service",
            "target",
        ):
            folder = f"{directory}/{name}.d"
            entry = root.resolve(folder)
            if entry.status == "missing":
                continue
            if entry.status != "dir" or entry.symlink_chain:
                raise SessionAuditError("Invalid Frame login fragment directory")
            for item in root.list_merged_dir(folder, limit=1024):
                if (
                    item.endswith(".conf")
                    and not item.startswith(".")
                    and f"{folder}/{item}" != BOARD
                ):
                    raise SessionAuditError("Conflicting Frame login fragment")

    data, entry, _ = root.read_bytes(BOARD, max_bytes=16384)
    if data is None or entry.symlink_chain or entry.layer != "target_overlay":
        raise SessionAuditError("Missing PICO Gamescope environment")
    try:
        parsed = env.parse_systemd_env_dropin(
            data.decode(), require_inert_env_only=True
        )
    except UnicodeDecodeError:
        raise SessionAuditError("Invalid PICO Gamescope environment") from None
    if (
        not parsed["inert_env_only"]
        or parsed["env"] != env.EXPECTED_GAMESCOPE_DROPIN_ENV
    ):
        raise SessionAuditError("Unexpected PICO Gamescope environment")


def protected_launcher(root: TwoLayerRoot, directories: list[str]) -> tuple[str, bytes]:
    _check_units(root, directories)
    # Restored input trees need not retain package modes. Only the generated
    # launcher is installed from here; the other files stay in the image.
    script = b""
    for path, digest in PINS.items():
        fd, _, _ = env._open_confined_base_leaf(root, path)
        if fd is None:
            raise SessionAuditError(f"Expected base Frame login file: {path}")
        with os.fdopen(fd, "rb") as source:
            data = source.read(16385)
        if hashlib.sha256(data).hexdigest() != digest:
            raise SessionAuditError(f"Unexpected Frame 0.5.11 input: {path}")
        if path == LAUNCHER:
            script = data

    start = script.index(b"# Get free space of our home")
    end = script.index(b"export GAMESCOPE_STATS=", start)
    result = script[:start] + script[end:]
    if hashlib.sha256(result).hexdigest() != PROTECTED:
        raise SessionAuditError("Unexpected protected Gamescope launcher")
    return LAUNCHER, result
