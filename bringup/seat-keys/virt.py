# SPDX-License-Identifier: MIT
"""Offline rules for the disposable machine only. No VM launch or root writes."""

from collections.abc import Iterable
import json
from pathlib import Path
import socket
import subprocess
import time

from qemu_fixture import read_guest

# Disposable virt guest only. Keep the worker's exact one-interface test.
SEAT_CMDLINE = (
    "frico.seat-keys=once systemd.unit=seat-keys-boot.service "
    "systemd.getty_auto=no sch_teql.max_equalizers=0"
)


def masks(basic_wants: Iterable[str]) -> dict[str, str]:
    """Supply the union of installed basic.target.wants basenames."""
    system = {
        "getty.target",
        "getty@tty1.service",
        "serial-getty@ttyAMA0.service",
        "display-manager.service",
        "graphical.target",
        "multi-user.target",
        "NetworkManager.service",
        "systemd-networkd.service",
        "systemd-networkd.socket",
        "systemd-resolved.service",
        "systemd-timesyncd.service",
        "sound.target",
        "alsa-restore.service",
        "alsa-state.service",
        "deckard-charger.service",
        "deckard-power-monitor.service",
        "steamos-powerbuttond.service",
        "seatd.service",
        "seatd.socket",
    }
    for name in basic_wants:
        if not name or "/" in name or "." not in name or name.startswith("."):
            raise ValueError("expected basic.target.wants basenames")
        if name not in {
            "dbus.socket",
            "dbus.service",
            "systemd-logind.service",
            "systemd-udevd.service",
            "systemd-user-sessions.service",
        }:
            system.add(name)
    user = {
        "pipewire.socket",
        "pipewire.service",
        "pipewire-pulse.socket",
        "pipewire-pulse.service",
        "wireplumber.service",
        "pulseaudio.socket",
        "pulseaudio.service",
        "steamos-powerbuttond.service",
        "graphical-session.target",
    }
    return {
        f"/etc/systemd/{scope}/{unit}": "/dev/null"
        for scope, names in (("system", system), ("user", user))
        for unit in names
    }


def isolated_tree(blob: bytes, scratch: Path) -> bytes:
    """Modify only an exclusive disposable copy of the generated virt DT."""
    tree = scratch / "seat-keys.dtb"
    with tree.open("xb") as out:
        out.write(blob)
    try:

        def get(*args: str | Path) -> bytes:
            return subprocess.check_output(["fdtget", *args], timeout=5).strip()

        if get("-t", "s", tree, "/", "compatible") != b"linux,dummy-virt":
            raise ValueError("not a virt DT")
        if b"gpio-keys" in get("-l", tree, "/").splitlines():
            if get("-t", "s", tree, "/gpio-keys", "compatible") != b"gpio-keys":
                raise ValueError("unexpected virtual GPIO node")
            subprocess.run(
                ["fdtput", "-t", "s", tree, "/gpio-keys", "status", "disabled"],
                check=True,
                timeout=5,
            )
            if get("-t", "s", tree, "/gpio-keys", "status") != b"disabled":
                raise ValueError("virtual GPIO still enabled")
        return tree.read_bytes()
    finally:
        tree.unlink()


def shutdown(console: bytes, qmp: bytes) -> None:
    events = [json.loads(line) for line in qmp.splitlines()]
    terminal = [
        e for e in events if e.get("event") in {"SHUTDOWN", "RESET", "GUEST_PANICKED"}
    ]
    if (
        not events
        or "QMP" not in events[0]
        or [e for e in events if "return" in e or "error" in e] != [{"return": {}}]
        or len(terminal) != 1
        or terminal[0].get("event") != "SHUTDOWN"
        or terminal[0].get("data") != {"guest": True, "reason": "guest-shutdown"}
        or events.index(terminal[0]) < events.index({"return": {}})
    ):
        raise ValueError("missing negotiation or unexpected terminal events")
    records = [
        line
        for line in console.splitlines()
        if line.startswith((b"KEYS workers=", b"KEYS retire="))
    ]
    if records != [b"KEYS workers=ok", b"KEYS retire=0 service=success"]:
        raise ValueError("incomplete supervision")


def collect(
    guest: subprocess.Popen[bytes], control: socket.socket, launched_at: float
) -> bytes:
    """One inherited QMP socket; launched_at is monotonic before process creation."""
    deadline = launched_at + 120
    try:
        control.setblocking(False)
        console, qmp = read_guest(guest, control, max(0, deadline - time.monotonic()))
        if time.monotonic() >= deadline:
            raise TimeoutError("boot deadline")
        shutdown(console, qmp)
        return console
    finally:
        if guest.poll() is None:
            guest.kill()
            guest.wait(timeout=5)
