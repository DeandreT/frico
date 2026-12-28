"""Offline Frame guest only: synthetic Loopback PCM to Windows WASAPI."""

# SPDX-License-Identifier: MIT
from array import array
from contextlib import ExitStack
import ctypes as c
import json
import os
from pathlib import Path
import runpy
import select
import subprocess as sp
import sys
import time

WORDS = (0x536DE20B943AC791, 0xB451AC970F36DE82, 0x1972DEBC864A30F5, 0x732905DECB619A4F)
ROOT = Path("/home/steamos")


def isolated() -> None:
    devices = sorted(p.name for p in Path("/dev/snd").glob("pcm*"))
    if (
        os.getuid() != 1000
        or not Path("/run/frico-proton-guest").is_file()
        or b"linux,dummy-virt"
        not in Path("/sys/firmware/devicetree/base/compatible")
        .read_bytes()
        .split(b"\0")
        or Path("/sys/class/sound/card0/device/driver/module").resolve()
        != Path("/sys/module/snd_aloop")
        or Path("/proc/asound/card0/id").read_text().strip() != "Loopback"
        or Path("/proc/asound/card1").exists()
        or any(Path("/dev").glob("video*"))
        or devices != ["pcmC0D0c", "pcmC0D0p", "pcmC0D1c", "pcmC0D1p"]
        or any(k.startswith(("PULSE_", "PIPEWIRE_")) for k in os.environ)
    ):
        raise SystemExit("requires isolated Frame guest with only snd-aloop")
    sp.run(["bash", "/run/no-network"], check=True)


def check_cable(pcm: str) -> None:
    path = Path(f"/proc/asound/card0/pcm{pcm}/sub0/hw_params")
    params: dict[str, str] = {}
    for _ in range(100):
        params = dict(
            line.split(": ", 1)
            for line in path.read_text().splitlines()
            if ": " in line
        )
        if params:
            break
        time.sleep(0.05)
    if (
        params.get("access"),
        params.get("format"),
        params.get("channels"),
        params.get("rate", "").split(" ")[0],
    ) != ("MMAP_NONINTERLEAVED", "S32_LE", "2", "48000"):
        raise RuntimeError("unexpected Loopback cable format")


def produce() -> None:
    # The default front:0 input captures device 0. Feed only its paired device 1.
    if not select.select([0], [], [], 720)[0]:
        raise RuntimeError("no Windows capture request")
    check_cable("0c")
    alsa = c.CDLL("libasound.so.2")
    pcm = c.c_void_p()
    if alsa.snd_pcm_open(c.byref(pcm), b"hw:Loopback,1,0", 0, 0):
        raise RuntimeError("cannot open synthetic playback cable")
    try:
        if alsa.snd_pcm_set_params(
            pcm, alsa.snd_pcm_format_value(b"S32_LE"), 1, 2, 48000, 0, 400000
        ):
            raise RuntimeError("Loopback playback negotiation failed")
        check_cable("1p")
        phase, count = -1, 0
        plane = array("i")
        while True:
            if phase < 0 or select.select([0], [], [], 0)[0]:
                command = os.read(0, 1)
                if not command:
                    return
                print(phase, count, flush=True)
                phase, count = command[0], 0
                word = WORDS[phase]
                plane = array(
                    "i",
                    (
                        (1 if word >> bit & 1 else -1) << 30
                        for _ in range(2)
                        for bit in range(64)
                        for _ in range(8)
                    ),
                )
            offset = 0
            while offset < len(plane):
                ptr = plane.buffer_info()[0] + offset * 4
                n = alsa.snd_pcm_mmap_writen(
                    pcm, (c.c_void_p * 2)(ptr, ptr), len(plane) - offset
                )
                if n < 0:
                    if alsa.snd_pcm_recover(pcm, n, 1):
                        raise RuntimeError("Loopback playback stopped")
                else:
                    offset += n
                    count += n
    finally:
        alsa.snd_pcm_close(pcm)


def pactl(*args: str) -> str:
    return sp.check_output(["pactl", *args], text=True, timeout=8).strip()


def default(muted: bool) -> tuple[str, int]:
    name = pactl("get-default-source")
    sources = json.loads(pactl("-f", "json", "list", "sources"))
    (src,) = [s for s in sources if not s["name"].endswith(".monitor")]
    props = src["properties"]
    if (
        src["name"] != name
        or not name.startswith("alsa_input.platform-snd_aloop.")
        or src["mute"] is not muted
        or props["alsa.driver_name"] != "snd_aloop"
        or props["alsa.card"] != "0"
        or props["alsa.device"] != "0"
        or props["object.serial"] != str(src["index"])
    ):
        raise RuntimeError("unexpected capture source or mute")
    return name, int(src["index"])


def route(index: int) -> int:
    (stream,) = json.loads(pactl("-f", "json", "list", "source-outputs"))
    if int(stream["source"]) != index:
        raise RuntimeError("Windows stream moved")
    return int(stream["index"])


def ports(name: str) -> None:
    graph = json.loads(sp.check_output(["pw-dump"], timeout=10))
    (node,) = [
        o["id"]
        for o in graph
        if o["type"].endswith(":Node") and o["info"]["props"].get("node.name") == name
    ]
    props = {o["id"]: o["info"]["props"] for o in graph if o["type"].endswith(":Port")}
    links = [
        o["info"]
        for o in graph
        if o["type"].endswith(":Link")
        and o["info"]["output-node-id"] == node
        and o["info"]["state"] == "active"
    ]
    outputs = [props[link["output-port-id"]] for link in links]
    if not outputs or any(
        p.get("port.monitor") or not p["port.name"].startswith("capture_")
        for p in outputs
    ):
        raise RuntimeError("expected active non-monitor ALSA capture")
    print("capture ports", [p["port.name"] for p in outputs])


def drive(
    wrapper: sp.Popen[bytes], cable: sp.Popen[bytes], source: tuple[str, int]
) -> None:
    update = runpy.run_path("/usr/libexec/frico/pico4-micmute")["update"]
    owned = set()
    root = ROOT / "compat/pfx/drive_c"
    log = root / "capture.log"
    name, index = source
    stream = None
    phase = 0
    assert cable.stdin and cable.stdout
    try:
        while wrapper.poll() is None:
            time.sleep(0.05)
            if not log.exists():
                continue
            text = log.read_text()
            if stream is None and "Shared PCM channels=1 rate=48000\n" in text:
                if default(False) != source:
                    raise RuntimeError("default changed during bootstrap")
                stream = route(index)
                (root / "route-ok").touch(exist_ok=False)
            if phase == 4 and "DEFAULT-STABLE\n" in text:
                if default(False) != source or route(index) != stream:
                    raise RuntimeError("restored stream changed")
                ports(name)
                (root / "restored-ok").touch(exist_ok=False)
                phase += 1
            if phase >= 4 or f"REQUEST {phase}\n" not in text:
                continue
            if default(phase == 3) != source or route(index) != stream:
                raise RuntimeError("source or stream changed")
            if phase:
                ports(name)
            update(owned, phase == 2)
            if bool(owned) != (phase == 2) or default(phase == 2) != source:
                raise RuntimeError("wear helper did not apply requested state")
            # Never supply the third word before observing the mute.
            cable.stdin.write(bytes([phase]))
            cable.stdin.flush()
            if not select.select([cable.stdout], [], [], 10)[0]:
                raise RuntimeError("producer stalled")
            prior, frames = map(int, cable.stdout.readline().split())
            print(
                f"source={index} stream={stream} mute={bool(owned)} prior={prior} committed={frames}"
            )
            if prior != phase - 1 or (prior == 2 and frames < 96000):
                raise RuntimeError("insufficient marker delivery")
            (root / f"phase{phase}").touch(exist_ok=False)
            phase += 1
    finally:
        if owned:
            update(owned, False)
    if (
        wrapper.returncode
        or phase != 5
        or default(False) != source
        or cable.poll() is not None
    ):
        raise RuntimeError("Windows capture or restore failed")
    if "MUTE PASS " not in log.read_text() or "DEFAULT-STABLE" not in log.read_text():
        raise RuntimeError("strict mute or default endpoint check failed")


def main() -> None:
    isolated()
    if sys.argv[1:] == ["produce"]:
        produce()
        return
    with ExitStack() as stack:
        for name in ("pipewire", "wireplumber", "pipewire-pulse"):
            server = stack.enter_context(sp.Popen([name], stdin=sp.DEVNULL))
            stack.callback(server.terminate)
        for _ in range(80):
            result = sp.run(
                ["pactl", "get-default-source"], check=False, capture_output=True
            )
            if result.returncode == 0 and result.stdout.startswith(
                b"alsa_input.platform-snd_aloop."
            ):
                break
            time.sleep(0.25)
        source = default(False)
        print("ALSA default", source)
        if json.loads(pactl("-f", "json", "list", "source-outputs")):
            raise RuntimeError("preexisting recording stream")
        with sp.Popen(
            [sys.executable, "-IBu", __file__, "produce"], stdin=sp.PIPE, stdout=sp.PIPE
        ) as cable:
            with sp.Popen(
                ["/run/check", "alsa"], env=dict(os.environ, FRICO_ALSA_VM="loopback")
            ) as wrapper:
                drive(wrapper, cable, source)
            cable.communicate(timeout=10)
            if cable.returncode:
                raise RuntimeError("producer exit failed")
    print("ALSA-WASAPI-PASS")


if __name__ == "__main__":
    main()
