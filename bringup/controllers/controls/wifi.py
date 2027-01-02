# SPDX-License-Identifier: MIT
"""Ordinary-user NetworkManager operations. Only call from the panel worker."""

from __future__ import annotations

from dataclasses import dataclass
from importlib import import_module
import time
from typing import TYPE_CHECKING, Any, cast

if TYPE_CHECKING:
    from threading import Event

NM = "org.freedesktop.NetworkManager"
ROOT = "/org/freedesktop/NetworkManager"
WLAN = "802-11-wireless"
SECURITY = WLAN + "-security"
WPA2_PSK = 0x100
DISCONNECTED = 30
ACTIVATED = 100


@dataclass(frozen=True)
class Saved:
    path: str
    uuid: str
    key: str
    bssid: bytes | None = None

    def supports(self, address: str) -> bool:
        return self.key == "wpa-psk" and (
            self.bssid is None
            or (len(self.bssid) == 6 and self.bssid.hex(":") == address.lower())
        )


@dataclass(frozen=True)
class Network:
    owner: str
    device: str
    path: str
    address: str
    name: str
    security: int
    profile: str
    uuid: str
    unsupported: str


@dataclass(frozen=True)
class Result:
    status: str
    networks: tuple[Network, ...] = ()
    name: str = ""
    uncertain: bool = False


def clear(data: bytearray) -> None:
    data[:] = bytes(len(data))
    data.clear()


def display_name(raw: bytes) -> str:
    # Exact case and punctuation matter. Never substitute, truncate or render
    # control characters, bidi text or an invisible prefix/suffix.
    if 1 <= len(raw) <= 32 and raw.strip() == raw and all(32 <= b <= 126 for b in raw):
        return raw.decode("ascii")
    return ""


class Manager:
    """One private connection to one daemon generation per operation."""

    def __init__(self) -> None:
        # Only the installed Frame root supplies dbus-python.
        self.dbus = import_module("dbus")
        self.bus = self.dbus.SystemBus(private=True)
        self.owner = str(self.bus.get_name_owner(NM))
        self.device = str(self.call(ROOT, "", "GetDeviceByIpIface", "s", "wlan0")[0])

    def call(
        self, path: str, interface: str, method: str, signature: str = "", *args: object
    ) -> tuple[Any, ...]:
        # The high-level Python proxy can log its argument list on marshalling
        # errors. Construct the message directly; never log exceptions or data.
        msg = self.dbus.lowlevel.MethodCallMessage(
            self.owner,
            path,
            NM + interface if interface.startswith(".") else interface or NM,
            method,
        )
        msg.append(*args, signature=signature)
        reply = self.bus.send_message_with_reply_and_block(msg, 5)
        return tuple(reply.get_args_list(byte_arrays=True))

    def props(self, path: str, interface: str) -> dict[str, Any]:
        values = self.call(
            path, "org.freedesktop.DBus.Properties", "GetAll", "s", NM + interface
        )
        return cast("dict[str, Any]", values[0])

    def status(self) -> Result | None:
        device = self.props(self.device, ".Device")
        state = device["State"]
        if state == ACTIVATED:
            path = self.props(self.device, ".Device.Wireless")["ActiveAccessPoint"]
            name = display_name(bytes(self.props(path, ".AccessPoint")["Ssid"]))
            return Result("CONNECTED", name=name)
        if not self.props(ROOT, "")["WirelessEnabled"]:
            return Result("WI-FI IS OFF")
        if state == DISCONNECTED and device["ActiveConnection"] == "/":
            return None
        return Result("WI-FI BUSY" if state >= 40 else "WI-FI UNAVAILABLE")

    def profiles(self) -> dict[bytes, list[Saved]]:
        saved: dict[bytes, list[Saved]] = {}
        for path in self.call(ROOT + "/Settings", ".Settings", "ListConnections")[0]:
            # GetSettings explicitly excludes secrets. Never call GetSecrets.
            settings = self.call(path, ".Settings.Connection", "GetSettings")[0]
            if WLAN in settings:
                wireless = settings[WLAN]
                raw = bytes(wireless["ssid"])
                key = settings.get(SECURITY, {}).get("key-mgmt", "")
                # GetSettings returns ay as bytes. Keep invalid restrictions
                # incompatible rather than treating the SSID as a new network.
                bssid = wireless.get("bssid")
                if "bssid" in wireless and not isinstance(bssid, bytes):
                    bssid = b""
                saved.setdefault(raw, []).append(
                    Saved(path, settings["connection"]["uuid"], key, bssid)
                )
        return saved

    def access_point(self, path: str, saved: dict[bytes, list[Saved]]) -> Network:
        ap = self.props(path, ".AccessPoint")
        raw = bytes(ap["Ssid"])
        name = display_name(raw)
        rsn = int(ap["RsnFlags"])
        matches = saved.get(raw, [])
        reason = profile = uuid = ""
        if not name:
            reason = "UNSUPPORTED NAME"
        elif ap["Mode"] != 2 or not rsn & WPA2_PSK:
            reason = "NEEDS WPA2 PERSONAL"
        elif matches:
            if len(matches) != 1 or not matches[0].supports(ap["HwAddress"]):
                reason = "CHECK SAVED PROFILES"
            else:
                profile, uuid = matches[0].path, matches[0].uuid
        return Network(
            self.owner,
            self.device,
            path,
            ap["HwAddress"],
            name,
            rsn,
            profile,
            uuid,
            reason,
        )

    def browse(self, refresh: bool, cancel: Event) -> Result:
        status = self.status()
        if status:
            return status
        if refresh:
            self.call(self.device, ".Device.Wireless", "RequestScan", "a{sv}", {})
            if cancel.wait(3):
                return Result("CANCELLED")
        saved = self.profiles()
        paths = self.call(self.device, ".Device.Wireless", "GetAllAccessPoints")[0]
        choices: dict[str, Network] = {}
        for path in paths:
            if cancel.is_set():
                return Result("CANCELLED")
            item = self.access_point(path, saved)
            if item.name not in choices or choices[item.name].unsupported:
                choices[item.name] = item
        return self.status() or Result("DISCONNECTED", tuple(choices.values()))

    def connect(self, selected: Network, password: bytearray, cancel: Event) -> Result:
        if (
            selected.unsupported
            or self.access_point(selected.path, self.profiles()) != selected
        ):
            return Result("NETWORK CHANGED")
        if self.status() is not None or cancel.is_set():
            return Result("WI-FI BUSY")
        profile = selected.profile
        try:
            if profile:
                (active,) = self.call(
                    ROOT,
                    "",
                    "ActivateConnection",
                    "ooo",
                    profile,
                    self.device,
                    selected.path,
                )
            else:
                if not 8 <= len(password) <= 63:
                    return Result("CHECK PASSWORD LENGTH")
                try:
                    profile, active, _ = self.call(
                        ROOT,
                        "",
                        "AddAndActivateConnection2",
                        "a{sa{sv}}ooa{sv}",
                        {
                            "connection": {"type": WLAN, "id": selected.name},
                            WLAN: {
                                "ssid": self.dbus.ByteArray(
                                    selected.name.encode("ascii")
                                ),
                                "mode": "infrastructure",
                            },
                            SECURITY: {
                                "key-mgmt": "wpa-psk",
                                "proto": self.dbus.Array(["rsn"], signature="s"),
                                "psk": password.decode("ascii"),
                            },
                            "ipv4": {"method": "auto"},
                        },
                        self.device,
                        selected.path,
                        {"persist": "volatile"},
                    )
                finally:
                    clear(password)
        except Exception as error:  # noqa: BLE001 - never expose binding errors or arguments
            if isinstance(error, self.dbus.DBusException) and error.get_dbus_name() in (
                NM + ".PermissionDenied",
                NM + ".Settings.PermissionDenied",
                "org.freedesktop.DBus.Error.AccessDenied",
            ):
                return Result("CONNECTION DENIED")
            return Result("OUTCOME UNKNOWN", uncertain=True)
        try:
            return self.confirm(selected, profile, active)
        except Exception:  # noqa: BLE001 - dispatch succeeded; readback cannot rule it out
            return Result("OUTCOME UNKNOWN", uncertain=True)

    def confirm(self, selected: Network, profile: str, active: str) -> Result:
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            device = self.props(self.device, ".Device")
            if device["State"] == 120:
                return Result("CONNECTION FAILED")
            if active not in self.props(ROOT, "")["ActiveConnections"]:
                return Result("CONNECTION FAILED")
            connection = self.props(active, ".Connection.Active")
            if connection["State"] == 4:
                return Result("CONNECTION FAILED")
            if device["State"] == ACTIVATED and connection["State"] == 2:
                path = self.props(self.device, ".Device.Wireless")["ActiveAccessPoint"]
                if (
                    device["ActiveConnection"] != active
                    or connection["Connection"] != profile
                    or path != selected.path
                    or self.props(path, ".AccessPoint")["HwAddress"] != selected.address
                ):
                    break
                # Only persist a newly created profile after successful activation.
                if not selected.profile:
                    try:
                        self.call(profile, ".Settings.Connection", "Save")
                    except (OSError, self.dbus.DBusException):
                        return Result(
                            "CONNECTED - SAVE UNCONFIRMED", name=selected.name
                        )
                return Result("CONNECTED", name=selected.name)
            time.sleep(0.5)
        return Result("OUTCOME UNKNOWN", uncertain=True)


def request(
    cancel: Event,
    refresh: bool = False,
    selected: Network | None = None,
    password: bytearray | None = None,
) -> Result:
    """Contain bus errors here: no raw exception or traceback in a Future."""
    try:
        manager = Manager()
        try:
            if selected is None:
                return manager.browse(refresh, cancel)
            assert password is not None
            return manager.connect(selected, password, cancel)
        finally:
            manager.bus.close()
    except Exception:  # noqa: BLE001 - do not retain exception arguments in the Future
        return Result("WI-FI UNAVAILABLE")
    finally:
        if password is not None:
            clear(password)
