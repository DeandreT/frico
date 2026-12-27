# SPDX-License-Identifier: MIT
"""PID 1's helper inside the diskless ARM64 headset fixture only."""

from collections.abc import Callable
import json
import os
from pathlib import Path
import subprocess
import threading
import time


def checksum(data: bytes) -> int:
    result = 0
    for byte in data:
        result ^= byte
    return result


class Transport:
    position = 6125
    corrupt = False
    reads = 0
    duty = 17

    def __init__(self) -> None:
        self.commands: list[int] = []
        self.master, self.slave = os.openpty()
        os.fchown(self.slave, 0, 1000)
        os.fchmod(self.slave, 0o660)
        os.symlink(os.ttyname(self.slave), "/dev/ttyHS1")

    def serve(self) -> None:
        while True:
            tx = b""
            while len(tx) < 6:
                tx += os.read(self.master, 6 - len(tx))
            assert tx[0] == 160 and not checksum(tx) and tx[2] == tx[4] == 0
            command = tx[1]
            assert command == 14 or tx[3] == 0
            if command == 14:
                self.duty = tx[3]
                self.commands.append(self.duty)
                reply = b"\x79"
            else:
                if command == 8:
                    payload = self.position.to_bytes(2, "little") + b"\0\0"
                    self.reads += 1
                elif command == 6:
                    # Invalid brightness read: never enable brightness control.
                    payload = b"\xff\0"
                elif command in (15, 16):
                    payload = (self.duty if command == 15 else 2317).to_bytes(
                        2, "little"
                    )
                else:
                    raise AssertionError(tx.hex())
                body = b"\x79" + payload
                reply = body + bytes(
                    [checksum(body) ^ int(command == 8 and self.corrupt)]
                )
            assert os.write(self.master, reply) == len(reply)
            print("PTY", tx.hex(), reply.hex())


def main() -> None:
    assert os.getppid() == 1 and Path("/frico-key-guest").is_file()
    assert Path("/proc/1/exe").resolve() == Path("/init")
    uart = Transport()
    worker = threading.Thread(target=uart.serve, daemon=True)
    worker.start()
    host = subprocess.Popen(
        ["/init"],
        user=1000,
        group=1000,
        extra_groups=[],
        stdout=subprocess.PIPE,
        text=True,
    )
    assert host.stdout
    values: list[int] = []
    eyes: list[int] = []
    events: list[str] = []

    def observe() -> None:
        assert host.stdout
        for line in host.stdout:
            print(line, end="")
            if line.startswith("IPD "):
                values.append(round(float(line.split()[1]) * 100000))
            if line.startswith("EYES "):
                left, right = map(float, line.split()[1:])
                assert left < 0 < right and abs(left + right) < 0.00001
                eyes.append(round((right - left) * 100000))
            events.append(line.strip())

    reader = threading.Thread(target=observe)
    reader.start()
    state = Path("/run/pico4-fan/state.json")
    fan = subprocess.Popen(["/usr/bin/pico4-fan", "run"], stderr=subprocess.STDOUT)

    def wait_for(condition: Callable[[], bool]) -> None:
        deadline = time.monotonic() + 8
        while not condition():
            assert worker.is_alive() and reader.is_alive()
            assert fan.poll() is None, ("fan exited", fan.returncode)
            assert time.monotonic() < deadline, (values, eyes, uart.commands)
            time.sleep(0.02)

    def check(asleep: bool) -> None:
        data = json.loads(state.read_text())
        duty = 0 if asleep else 100  # empty thermal tree: packaged failsafe
        assert data["pid"] == fan.pid and data["sleep"] is asleep
        assert data["duty"] == data["target"] == uart.commands[-1] == duty
        assert not data["error"]
        print("FAN", asleep, duty, data["rpm"])

    try:
        wait_for(
            lambda: (
                "ACTIVE" in events
                and state.exists()
                and 6125 in values
                and 6125 in eyes
            )
        )
        check(False)
        assert json.loads(state.read_text())["rpm"] == 2317
        uart.corrupt = True
        uart.position = 7200
        start = uart.reads
        for phase in ("pre", "post"):
            subprocess.run(["/hook", phase, "suspend"], check=True, timeout=8)
            check(phase == "pre")
        wait_for(lambda: uart.reads >= start + 3)
        assert set(values) == set(eyes) == {6125}
        assert uart.commands[:3] == [100, 0, 100]
        uart.position = 6875
        uart.corrupt = False
        wait_for(lambda: 6875 in values and 6875 in eyes)
        assert set(values + eyes) == {6125, 6875}
        check(False)
    finally:
        Path("/run/finish").touch()
        fan.terminate()
        fan_status = fan.wait(timeout=5)
        host_status = host.wait(timeout=8)
        reader.join()
        print("EXIT fan", fan_status, "driver host", host_status)
        assert fan_status == host_status == 0
    assert worker.is_alive() and "CLEAN" in events


if __name__ == "__main__":
    main()
