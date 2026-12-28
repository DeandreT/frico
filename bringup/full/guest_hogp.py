# SPDX-License-Identifier: MIT
"""Guest-only linked BlueZ controllers and a synthetic GATT gamepad."""

import asyncio
from collections.abc import Awaitable, Callable
from importlib import import_module
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import threading
import time

from dbus_next import BusType, Message, MessageType  # ty: ignore[import-not-found]
from dbus_next import Variant as V  # ty: ignore[import-not-found]
from dbus_next.aio import MessageBus  # ty: ignore[import-not-found]

pad = import_module("pad")
HOST = "/org/bluez/hci0"
PAD = "/org/bluez/hci1"
SERVICE = "/pad/hid"
REPORT = SERVICE + "/input"
CHAR = "org.bluez.GattCharacteristic1"
PROPS = "org.freedesktop.DBus.Properties"
ADAPTER = "org.bluez.Adapter1"
DEVICE = "org.bluez.Device1"


def relay(source: int, dest: int) -> None:
    while data := os.read(source, 4096):
        while data:
            data = data[os.write(dest, data) :]


def attach() -> list[socket.socket]:
    if Path("/sys/class/bluetooth/hci0").exists():
        raise RuntimeError("expected isolated guest")
    # The check service owns all children and its own private /tmp.
    subprocess.Popen(["/usr/libexec/btvirt", "-s"])
    server = Path("/tmp/bt-server-le")
    for _ in range(100):
        if server.is_socket():
            break
        time.sleep(0.1)
    links = []
    for index in range(2):
        link = socket.socket(socket.AF_UNIX)
        link.connect(str(server))
        links.append(link)
        master, slave = os.openpty()
        for pair in ((master, link.fileno()), (link.fileno(), master)):
            threading.Thread(target=relay, args=pair, daemon=True).start()
        subprocess.Popen(["btattach", "-B", os.ttyname(slave), "-P", "h4", "-N"])
        for _ in range(300):
            if (
                subprocess.run(
                    [
                        "busctl",
                        "get-property",
                        "org.bluez",
                        f"/org/bluez/hci{index}",
                        ADAPTER,
                        "Address",
                    ],
                    check=False,
                    capture_output=True,
                ).returncode
                == 0
            ):
                break
            time.sleep(0.1)
        else:
            raise TimeoutError(f"hci{index} unavailable")
    # The relay threads borrow raw descriptors. Keep their sockets alive.
    return links


def transport(phase: str) -> None:
    _links = attach()
    result = subprocess.run(["systemctl", "start", "hogp-user"], check=False)
    output = Path("/run/hogp-result").read_text()
    print(output)
    if result.returncode:
        subprocess.run(
            ["journalctl", "-b", "-u", "bluetooth", "--no-pager", "-n", "40"],
            check=False,
        )
    result.check_returncode()
    if "REMOVED" not in output.splitlines() and "BOND-SEED" not in output.splitlines():
        raise RuntimeError("no evdev removal")
    print(f"HOGP: PASS {phase}")


def uuid(short: str) -> str:
    return f"0000{short}-0000-1000-8000-00805f9b34fb"


async def gamepad(
    phase: str,
    *,
    graphical: bool = False,
    neutral: Callable[[Path, str], Awaitable[None]] | None = None,
) -> None:
    proton = Path("/usr/libexec/gamepad.exe").is_file()
    if neutral and graphical:
        raise RuntimeError("mixed seat modes")
    if (graphical or neutral) and (phase != "first" or proton):
        raise RuntimeError("expected a fresh native seat")
    bus = await MessageBus(bus_type=BusType.SYSTEM).connect()
    peripheral = await MessageBus(bus_type=BusType.SYSTEM).connect()

    async def call(
        path: str,
        interface: str,
        method: str,
        signature: str = "",
        *args: object,
        owner: MessageBus = bus,
    ) -> list[object]:
        reply = await owner.call(
            Message(
                destination="org.bluez",
                path=path,
                interface=interface,
                member=method,
                signature=signature,
                body=list(args),
            )
        )
        if reply.message_type == MessageType.ERROR:
            raise RuntimeError(method, reply.error_name, reply.body)
        return list(reply.body)

    async def properties(path: str, interface: str) -> dict[str, object]:
        (values,) = await call(path, PROPS, "GetAll", "s", interface)
        assert isinstance(values, dict)
        return {key: item.value for key, item in values.items()}

    objects = {
        SERVICE: {
            "org.bluez.GattService1": {
                "UUID": V("s", uuid("1812")),
                "Primary": V("b", True),
            }
        }
    }
    values = {
        SERVICE + "/map": pad.DESCRIPTOR,
        SERVICE + "/info": b"\x11\x01\x00\x02",
        REPORT: bytes(3),
        REPORT + "/ref": b"\x00\x01",
    }
    for name, short, flags in (
        ("info", "2a4a", ["encrypt-read"]),
        ("map", "2a4b", ["encrypt-read"]),
        ("control", "2a4c", ["write-without-response", "encrypt-write"]),
        ("input", "2a4d", ["encrypt-read", "encrypt-notify"]),
    ):
        objects[SERVICE + "/" + name] = {
            CHAR: {
                "UUID": V("s", uuid(short)),
                "Service": V("o", SERVICE),
                "Flags": V("as", flags),
            }
        }
    objects[REPORT + "/ref"] = {
        "org.bluez.GattDescriptor1": {
            "UUID": V("s", uuid("2908")),
            "Characteristic": V("o", REPORT),
            "Flags": V("as", ["encrypt-read"]),
        }
    }
    advertisement = {
        "Type": V("s", "peripheral"),
        "LocalName": V("s", "TestPad"),
        "Appearance": V("q", 0x03C4),
        "ServiceUUIDs": V("as", [uuid("1812")]),
        "Discoverable": V("b", True),
    }
    subscribed = asyncio.Event()
    reads: set[str] = set()
    confirmations: dict[str, Message] = {}
    compared = False

    def serve(msg: Message) -> Message | bool | None:
        nonlocal compared
        if msg.message_type != MessageType.METHOD_CALL:
            return None
        if msg.path == "/agent" and msg.interface == "org.bluez.Agent1":
            if msg.member in ("Release", "Cancel"):
                confirmations.clear()
                return Message.new_method_return(msg)
            if msg.member != "RequestConfirmation" or phase != "first":
                return Message.new_error(
                    msg, "org.bluez.Error.Rejected", "Unexpected prompt"
                )
            path = msg.body[0]
            adapter = path.split("/dev_")[0]
            if (
                adapter not in (HOST, PAD)
                or adapter in confirmations
                or (adapter == HOST and path != device)
            ):
                return Message.new_error(
                    msg, "org.bluez.Error.Rejected", "Unexpected peer"
                )
            confirmations[adapter] = msg
            if len(confirmations) == 2:
                match = confirmations[HOST].body[1] == confirmations[PAD].body[1]
                compared = match
                for side, prompt in confirmations.items():
                    owner = bus if side == HOST else peripheral
                    owner.send(
                        Message.new_method_return(prompt)
                        if match
                        else Message.new_error(
                            prompt, "org.bluez.Error.Rejected", "Mismatch"
                        )
                    )
                confirmations.clear()
                print("numeric comparison", match)
            return True
        if msg.path == "/pad" and msg.member == "GetManagedObjects":
            return Message.new_method_return(msg, "a{oa{sa{sv}}}", [objects])
        if msg.path == "/adv" and msg.member == "GetAll":
            return Message.new_method_return(msg, "a{sv}", [advertisement])
        if msg.member == "ReadValue" and msg.path in values:
            reads.add(msg.path)
            print("read", msg.path)
            offset = msg.body[0].get("offset", V("q", 0)).value
            return Message.new_method_return(msg, "ay", [values[msg.path][offset:]])
        if msg.path == REPORT and msg.member == "StartNotify":
            subscribed.set()
        elif msg.path == REPORT and msg.member == "StopNotify":
            subscribed.clear()
        elif (msg.path, msg.member) not in {
            (SERVICE + "/control", "WriteValue"),
            ("/adv", "Release"),
        }:
            return None
        return Message.new_method_return(msg)

    bus.add_message_handler(serve)
    if phase == "first":
        # BlueZ allows one simultaneous confirmation per agent. Pair uses
        # its caller's agent; incoming pairing uses the default agent.
        peripheral.add_message_handler(serve)
        for owner in (bus, peripheral):
            await call(
                "/org/bluez",
                "org.bluez.AgentManager1",
                "RegisterAgent",
                "os",
                "/agent",
                "DisplayYesNo",
                owner=owner,
            )
        await call(
            "/org/bluez",
            "org.bluez.AgentManager1",
            "RequestDefaultAgent",
            "o",
            "/agent",
            owner=peripheral,
        )
    for adapter in (HOST, PAD):
        await call(adapter, PROPS, "Set", "ssv", ADAPTER, "Powered", V("b", True))

    async def get_peer(adapter: str = HOST) -> str:
        # BlueZ owns the object path; the initial LE address can be private.
        for _ in range(100):
            (managed,) = await call(
                "/", "org.freedesktop.DBus.ObjectManager", "GetManagedObjects"
            )
            assert isinstance(managed, dict)
            peers = [
                path
                for path, items in managed.items()
                if path.startswith(adapter + "/dev_") and DEVICE in items
            ]
            if peers:
                (path,) = peers
                return str(path)
            await asyncio.sleep(0.2)
        raise TimeoutError("no LE device found")

    device = ""
    if phase == "reconnect":
        device = await get_peer()
        if not (await properties(device, DEVICE)).get("Bonded"):
            raise RuntimeError("bond not retained before advertising")
        print("retained bond")
    await call(
        PAD, "org.bluez.GattManager1", "RegisterApplication", "oa{sv}", "/pad", {}
    )
    await call(
        PAD,
        "org.bluez.LEAdvertisingManager1",
        "RegisterAdvertisement",
        "oa{sv}",
        "/adv",
        {},
    )
    print("advertising")
    if phase == "first":
        await call(
            HOST, ADAPTER, "SetDiscoveryFilter", "a{sv}", {"Transport": V("s", "le")}
        )
        await call(HOST, ADAPTER, "StartDiscovery")
        device = await get_peer()
        found = await properties(device, DEVICE)
        print("discovered", found.get("Name"), found.get("AddressType"))
        services = found.get("UUIDs")
        if not isinstance(services, list) or uuid("1812") not in services:
            raise RuntimeError("missing gamepad service advertisement")
        print("pairing")
        await call(device, DEVICE, "Pair")
        await call(HOST, ADAPTER, "StopDiscovery")
        device = await get_peer()
        print("Pair returned")
    if proton and phase == "reconnect":
        print("waiting for automatic reconnect")
    elif not (await properties(device, DEVICE)).get("Connected"):
        print("explicit Connect")
        await call(device, DEVICE, "Connect")
    try:
        await asyncio.wait_for(subscribed.wait(), 30)
    except TimeoutError:
        status = await properties(device, DEVICE)
        print(
            {
                key: status.get(key)
                for key in ("Paired", "Bonded", "Connected", "ServicesResolved")
            }
        )
        raise
    props = await properties(device, DEVICE)
    peer = str(props["Address"])
    if not all(
        props.get(key) for key in ("Paired", "Bonded", "Connected", "ServicesResolved")
    ):
        raise RuntimeError("incomplete bonded service connection")
    if phase == "first" and not {REPORT, SERVICE + "/map", REPORT + "/ref"} <= reads:
        raise RuntimeError("missing HID reads")
    print("bonded and subscribed")

    async def disconnect() -> None:
        try:
            await call(
                PAD,
                "org.bluez.LEAdvertisingManager1",
                "UnregisterAdvertisement",
                "o",
                "/adv",
            )
        finally:
            await call(device, DEVICE, "Disconnect")
            if (await properties(device, DEVICE))["Connected"]:
                raise RuntimeError("still connected")

    if neutral is not None:
        try:
            if not compared or values[REPORT] != bytes(3):
                raise RuntimeError("unverified neutral pairing")
            node = await asyncio.to_thread(pad.device, peer)
            await asyncio.to_thread(
                subprocess.run, ["udevadm", "settle", "--timeout=15"], check=True
            )
            if not subscribed.is_set():
                raise RuntimeError("lost subscription")
            await neutral(node, peer)
            if (
                not subscribed.is_set()
                or not (await properties(device, DEVICE))["Connected"]
            ):
                raise RuntimeError("lost neutral peer")
        finally:
            async with asyncio.timeout(35):
                await disconnect()
        return

    node = await asyncio.to_thread(pad.device, peer)
    await asyncio.to_thread(
        subprocess.run, ["udevadm", "settle", "--timeout=15"], check=True
    )
    loop = asyncio.get_running_loop()
    if proton and phase == "first":
        await call(
            PAD,
            "org.bluez.LEAdvertisingManager1",
            "UnregisterAdvertisement",
            "o",
            "/adv",
        )
        await call(device, DEVICE, "Disconnect")
        print("BOND-SEED")
        return
    home = Path("/home/steamos")
    drive = home / "compat/pfx/drive_c"
    hot = "hogp.hot=1" in Path("/proc/cmdline").read_text().split()
    client = None
    if proton:
        if (
            not home.is_mount()
            or (home / "compat").exists()
            or not Path("/run/frico-proton-guest").exists()
        ):
            raise RuntimeError("expected fresh offline runtime disk")
        os.environ.update(FRICO_EVENT=str(node), FRICO_RDEV=str(node.stat().st_rdev))
        env = {
            key: os.environ[key]
            for key in (
                "PATH",
                "HOME",
                "USER",
                "LOGNAME",
                "XDG_RUNTIME_DIR",
                "FRICO_EVENT",
                "FRICO_RDEV",
            )
        }
        env.update(
            LANG="C.UTF-8",
            FRICO_HOGP="cold",
            LD_LIBRARY_PATH=str(home / "sw"),
            LIBGL_DRIVERS_PATH=str(home / "sw"),
            LP_NUM_THREADS="2",
        )
        if hot:
            env["FRICO_HOT"] = "1"
        # The PAM login owns the seat. Launch the runtime without any
        # inherited or ambient login capabilities, as required by bwrap.
        print(
            [
                line
                for line in Path("/proc/self/status").read_text().splitlines()
                if line.startswith(("CapAmb:", "CapInh:", "CapEff:"))
            ]
        )
        client = await asyncio.create_subprocess_exec(
            "setpriv",
            "--ambient-caps=-all",
            "--inh-caps=-all",
            "dbus-run-session",
            "--",
            "/run/check",
            "gamepad",
            cwd=home,
            env=env,
        )
        while not (home / "container-OPEN").is_file():
            if client.returncode is not None:
                raise RuntimeError("runtime exited before opening controller")
            await asyncio.sleep(0.2)
    markers: asyncio.Queue[str] = asyncio.Queue()

    def signal(marker: str) -> None:
        loop.call_soon_threadsafe(markers.put_nowait, marker)

    async def notify(report: tuple[int, int, int]) -> None:
        values[REPORT] = struct.pack("3b", *report)
        await bus.send(
            Message.new_signal(
                REPORT,
                PROPS,
                "PropertiesChanged",
                "sa{sv}as",
                [CHAR, {"Value": V("ay", values[REPORT])}, []],
            )
        )
        await asyncio.sleep(0.15)

    async def require(path: Path) -> None:
        async with asyncio.timeout(100):
            while not path.is_file():
                if (
                    client is None
                    or client.returncode is not None
                    or (home / "wrapper-done").exists()
                ):
                    raise RuntimeError(f"client ended before {path.name}")
                await asyncio.sleep(0.1)

    if graphical:
        selection = import_module("seat_selection")

        await selection.observe(node, peer, notify, disconnect)
        return

    if hot:
        async with asyncio.TaskGroup() as readers:
            readers.create_task(
                asyncio.to_thread(pad.read_pad, peer, signal, windows=True, held=True)
            )
            if await markers.get() != "OPEN":
                raise RuntimeError("old reader unavailable")
            await require(drive / "idle")
            await notify(pad.REPORTS[0])
            await require(drive / "pressed")
            await require(home / "container-HELD")
            if await markers.get() != "HELD":
                raise RuntimeError("missing native press")
            await call(
                PAD,
                "org.bluez.LEAdvertisingManager1",
                "UnregisterAdvertisement",
                "o",
                "/adv",
            )
            await call(await get_peer(PAD), DEVICE, "Disconnect")
            if await markers.get() != "GONE":
                raise RuntimeError("old reader still connected")
        await require(home / "container-GONE")
        await require(drive / "disconnected")
        await asyncio.to_thread(
            subprocess.run, ["udevadm", "settle", "--timeout=15"], check=True
        )
        status = await properties(device, DEVICE)
        if node.exists() or status["Connected"] or not status["Bonded"]:
            raise RuntimeError("expected removed joystick and retained bond")
        print("HOT disconnected while pressed")
        values[REPORT] = bytes(3)
        # BlueZ can retain the bonded subscription. Only StopNotify clears
        # it; the new input device and real report delivery prove return.
        await call(
            PAD,
            "org.bluez.LEAdvertisingManager1",
            "RegisterAdvertisement",
            "oa{sv}",
            "/adv",
            {},
        )
        new_node = await asyncio.to_thread(pad.device, peer)
        await asyncio.wait_for(subscribed.wait(), 10)
        await asyncio.to_thread(
            subprocess.run, ["udevadm", "settle", "--timeout=15"], check=True
        )
        # Cached HID can register before BlueZ finishes service resolution.
        fields = ("Connected", "Bonded", "Paired", "ServicesResolved")
        for _ in range(100):
            status = await properties(device, DEVICE)
            if status["Address"] != peer:
                raise RuntimeError("unexpected peer")
            if all(status.get(k) for k in fields):
                break
            await asyncio.sleep(0.1)
        else:
            raise RuntimeError("incomplete return", {k: status.get(k) for k in fields})
        print("HOT returned", new_node)
        os.environ.update(
            FRICO_EVENT=str(new_node), FRICO_RDEV=str(new_node.stat().st_rdev)
        )
        tmp = home / "replacement.tmp"
        tmp.write_text(f"{new_node.name} {new_node.stat().st_rdev}")
        tmp.rename(home / "replacement")
        await require(home / "back-OPEN")

    async with asyncio.TaskGroup() as group:
        group.create_task(asyncio.to_thread(pad.read_pad, peer, signal, windows=proton))
        if await markers.get() != "OPEN":
            raise RuntimeError("reader did not open")
        for marker, report in zip(
            ("idle", "pressed", "released"), pad.REPORTS, strict=True
        ):
            if hot:
                marker = "back-" + marker
            if client:
                while not (drive / marker).is_file():
                    if (
                        client.returncode is not None
                        or (home / "wrapper-done").exists()
                    ):
                        print("missing Windows marker", marker)
                        break
                    await asyncio.sleep(0.1)
            await notify(report)
        if await markers.get() != "CENTERED":
            raise RuntimeError("reader did not center")
        if client:
            rc = await client.wait()
            print("RUNTIME STATUS", rc)
        await call(
            PAD,
            "org.bluez.LEAdvertisingManager1",
            "UnregisterAdvertisement",
            "o",
            "/adv",
        )
        await call(device, DEVICE, "Disconnect")
    if (await properties(device, DEVICE))["Connected"]:
        raise RuntimeError("still connected")
    if client and (
        client.returncode
        or not (drive / ("back-centered" if hot else "centered")).is_file()
    ):
        raise RuntimeError("Windows input did not complete")


if __name__ == "__main__":
    phase = next(
        arg.split("=")[1]
        for arg in Path("/proc/cmdline").read_text().split()
        if arg.startswith("hogp.phase=")
    )
    if phase not in ("first", "reconnect"):
        raise SystemExit("guest only")
    if sys.argv[1:] == ["transport"]:
        transport(phase)
    elif sys.argv[1:] == ["user"]:
        asyncio.run(gamepad(phase))
