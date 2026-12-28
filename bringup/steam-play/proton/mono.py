"""Disposable ARM64 guest: drive a virtual source and check WASAPI mute."""

# SPDX-License-Identifier: MIT
from array import array
from contextlib import ExitStack
import json
import os
from pathlib import Path
import select
import struct
import subprocess as sp
import sys
import time

SOURCE = "PICO4_Test_Mono"


def pactl(*args: str) -> str:
    return sp.check_output(["pactl", *args], text=True, timeout=10).strip()


def source() -> int:
    items = json.loads(pactl("-f", "json", "list", "sources"))
    if sorted(s["name"] for s in items) != [SOURCE, "auto_null.monitor"]:
        raise RuntimeError("unexpected source list")
    src = next(s for s in items if s["name"] == SOURCE)
    if (
        src["channel_map"] != "mono"
        or src["mute"] is not False
        or pactl("get-default-source") != SOURCE
        or pactl("get-default-sink") != "auto_null"
    ):
        raise RuntimeError("expected unmuted default virtual mono source")
    return int(src["index"])


def marker(word: int) -> bytes:
    return b"".join(
        struct.pack("<h", 4096 if word >> bit & 1 else -4096) * 8 for bit in range(64)
    )


def trace_route(index: int) -> None:
    """Report only the synthetic source's link endpoints and volume controls."""
    graph = json.loads(sp.check_output(["pw-dump"], timeout=10))
    nodes = {o["id"]: o["info"] for o in graph if o["type"].endswith(":Node")}
    ports = {o["id"]: o["info"]["props"] for o in graph if o["type"].endswith(":Port")}
    (node,) = [key for key, n in nodes.items() if n["props"].get("node.name") == SOURCE]
    props = next(iter(nodes[node].get("params", {}).get("Props", [])), {})
    print(
        f"Pulse index={index} node={node} name={SOURCE} mute={props.get('mute')} "
        f"monitorMute={props.get('monitorMute')} "
        f"monitor.channel-volumes={nodes[node]['props'].get('monitor.channel-volumes')}"
    )
    for obj in graph:
        if not obj["type"].endswith(":Link"):
            continue
        info = obj["info"]
        if node not in (info["output-node-id"], info["input-node-id"]):
            continue
        ends = []
        for side in ("output", "input"):
            port = ports[info[f"{side}-port-id"]]
            name = nodes[info[f"{side}-node-id"]]["props"].get("node.name", "unnamed")
            ends.append(
                f"{name}:{port['port.name']} monitor={port.get('port.monitor', False)}"
            )
        print(info["state"], " -> ".join(ends))


def localize(writer: int, index: int, data: bytes) -> None:
    """After Wine drains, compare the same virtual node via two native clients."""
    pattern = bytes(v > 0 for v in array("h", data))
    with ExitStack() as stack:
        readers: dict[int, str] = {}
        for name, args in (
            ("PipeWire", ["pw-cat", "-r", "--target=" + SOURCE, "--format=s16", "-"]),
            ("Pulse", ["parec", "--device=" + SOURCE, "--format=s16le"]),
        ):
            proc = stack.enter_context(
                sp.Popen(
                    [
                        args[0],
                        "--raw",
                        "--rate=48000",
                        "--channels=1",
                        "--channel-map=mono",
                        *args[1:],
                    ],
                    stdout=sp.PIPE,
                    stdin=sp.DEVNULL,
                )
            )
            stack.callback(proc.terminate)
            assert proc.stdout is not None
            readers[proc.stdout.fileno()] = name
        try:
            for mute in ("0", "1", "0"):
                if mute == "1" or pactl("get-source-mute", str(index)) == "Mute: yes":
                    pactl("set-source-mute", str(index), mute)
                expected = "Mute: yes" if mute == "1" else "Mute: no"
                if pactl("get-source-mute", str(index)) != expected:
                    raise RuntimeError("control mute mismatch")
                # Bound each in-memory window; discard a second of queued input.
                windows = {fd: bytearray() for fd in readers}
                deadline = time.monotonic() + 20
                while any(len(buf) < 288000 for buf in windows.values()):
                    if time.monotonic() > deadline:
                        raise RuntimeError("native control stalled")
                    ready, writable, _ = select.select(list(readers), [writer], [], 0.1)
                    if writable:
                        os.write(writer, data * 4)
                    for fd in ready:
                        chunk = os.read(fd, 16384)
                        if not chunk:
                            raise RuntimeError("native control closed")
                        if len(windows[fd]) < 288000:
                            windows[fd].extend(chunk)
                if (
                    pactl("get-source-mute", str(index)) != expected
                    or pactl("get-default-source") != SOURCE
                ):
                    raise RuntimeError("control source changed")
                for fd, buf in windows.items():
                    values = array("h", buf[96000:288000])
                    matches = bytes(v > 0 for v in values).count(pattern)
                    print(
                        f"{readers[fd]} mute={mute} frames={len(values)} "
                        f"nonzero={len(values) - values.count(0)} peak={max(map(abs, values))} "
                        f"periods={matches}"
                    )
                trace_route(index)
        finally:
            pactl("set-source-mute", str(index), "0")


def drive(writer: int, wrapper: sp.Popen[bytes], index: int) -> None:
    root = Path("compat/pfx/drive_c")
    log = root / "capture.log"
    words = [
        0x536DE20B943AC791,
        0xB451AC970F36DE82,
        0xB451AC970F36DE82,
        0x732905DECB619A4F,
    ]
    stage, sent, stream = -1, 0, None
    supplied = False
    data = marker(words[0])
    os.set_blocking(writer, False)
    while wrapper.poll() is None:
        if log.exists():
            text = log.read_text()
            if stream is None and "Shared PCM channels=1 rate=48000\n" in text:
                routes = json.loads(pactl("-f", "json", "list", "source-outputs"))
                if (
                    len(routes) != 1
                    or int(routes[0]["source"]) != index
                    or source() != index
                ):
                    raise RuntimeError(
                        "default WASAPI stream not on isolated mono source"
                    )
                stream = routes[0]["index"]
                (root / "route-ok").touch(exist_ok=False)
            if stage < 3 and f"REQUEST {stage + 1}\n" in text:
                if stage == 2:
                    supplied = (
                        sent >= 96000
                        and pactl("get-source-mute", str(index)) == "Mute: yes"
                    )
                    print(f"muted producer frames={sent} confirmed={supplied}")
                stage += 1
                streams = json.loads(pactl("-f", "json", "list", "source-outputs"))
                if (
                    len(streams) != 1
                    or int(streams[0]["source"]) != index
                    or streams[0]["index"] != stream
                    or pactl("get-default-source") != SOURCE
                ):
                    raise RuntimeError("capture not attached to the test source")
                if stage >= 2:
                    pactl("set-source-mute", str(index), "1" if stage == 2 else "0")
                expected = "Mute: yes" if stage == 2 else "Mute: no"
                if pactl("get-source-mute", str(index)) != expected:
                    raise RuntimeError("unexpected mute state")
                print(f"phase={stage} default={SOURCE} {expected}")
                sent = 0
                data = marker(words[stage])
                (root / f"phase{stage}").touch(exist_ok=False)
        if select.select([], [writer], [], 0.05)[1]:
            sent += os.write(writer, data * 4) // 2
    if wrapper.returncode or stage != 3 or source() != index:
        raise RuntimeError("capture, restoration or passive exit failed")
    if not supplied or "MUTE PASS " not in log.read_text():
        localize(writer, index, marker(words[1]))
        raise RuntimeError("muted source did not deliver uninterrupted digital silence")


def main() -> None:
    if (
        os.getuid() != 1000
        or not Path("/run/frico-proton-guest").is_file()
        or b"linux,dummy-virt"
        not in Path("/sys/firmware/devicetree/base/compatible")
        .read_bytes()
        .split(b"\0")
        or any(Path("/dev/snd").glob("pcm*"))
        or any(Path("/dev").glob("video*"))
        or any(k.startswith(("PULSE_", "PIPEWIRE_")) for k in os.environ)
    ):
        raise SystemExit(
            "requires isolated ARM64 VM without audio devices or overrides"
        )
    sp.run(["bash", "/run/no-network"], check=True)
    with ExitStack() as stack:

        def start(*args: str, feed: bool = False) -> sp.Popen[bytes]:
            p = stack.enter_context(
                sp.Popen(args, stdin=sp.PIPE if feed else sp.DEVNULL)
            )
            stack.callback(p.terminate)
            return p

        for name in ("pipewire", "wireplumber", "pipewire-pulse"):
            start(name)
        for _ in range(60):
            if (
                sp.run(["pactl", "info"], check=False, capture_output=True).returncode
                == 0
            ):
                break
            time.sleep(0.5)
        if [s["name"] for s in json.loads(pactl("-f", "json", "list", "sources"))] != [
            "auto_null.monitor"
        ]:
            raise RuntimeError("nonempty guest audio inventory")
        sp.run(
            [
                "pw-cli",
                "create-node",
                "adapter",
                (
                    f"{{ factory.name = support.null-audio-sink node.name = {SOURCE} "
                    f"node.description = {SOURCE} media.class = Audio/Source/Virtual "
                    "object.linger = true audio.position = [ MONO ] }"
                ),
            ],
            check=True,
        )
        producer = start(
            "pw-cat",
            "-p",
            "--raw",
            "--target=0",
            "--rate=48000",
            "--channels=1",
            "--channel-map=MONO",
            "--format=s16",
            "--media-role=Test",
            "-P",
            "node.name=frico-marker",
            "-",
            feed=True,
        )
        ports: list[str] = []
        for _ in range(40):
            ports = sp.check_output(["pw-link", "-o"], text=True).splitlines()
            if (
                "frico-marker:output_MONO" in ports
                and pactl("get-default-source") == SOURCE
            ):
                break
            time.sleep(0.25)
        if "frico-marker:output_MONO" not in ports:
            raise RuntimeError("missing synthetic mono output")
        sp.run(
            ["pw-link", "frico-marker:output_MONO", SOURCE + ":input_MONO"], check=True
        )
        index = source()
        assert producer.stdin is not None
        if sys.argv[1:] == ["native"]:
            os.set_blocking(producer.stdin.fileno(), False)
            localize(producer.stdin.fileno(), index, marker(0xB451AC970F36DE82))
            return
        os.environ["FRICO_MONO_VM"] = "isolated"
        with sp.Popen(["/run/check", "mono"]) as wrapper:
            drive(producer.stdin.fileno(), wrapper, index)
    print("MONO-PASS")


if __name__ == "__main__":
    main()
