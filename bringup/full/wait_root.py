# SPDX-License-Identifier: MIT
"""Wait for the direct connector and observe an optional installed setup hold."""

from collections.abc import Callable, Generator
from contextlib import contextmanager
import errno
import json
from pathlib import Path
import time
from types import ModuleType

import root_acm

Sample = dict[str, int]
Previous = tuple[int, Sample] | None


def interface_window(
    slot: int,
    current: Sample,
    previous: Previous,
    totals: tuple[str, ...],
    *,
    setup: bool = False,
) -> dict[str, object]:
    start, end = current["start_us"], current["end_us"]
    result: dict[str, object] = {
        "start_us": start,
        "end_us": end,
        "carrier": current.get("carrier"),
        "carrier_changes": current["carrier_changes"],
        "delta": None,
        "clock_step_us": None,
    }
    if previous is None:
        return {**result, "interval": "baseline"}
    index, old = previous
    low, high = start - old["end_us"], end - old["start_us"]
    if slot != index + 1 or high > (60_000_000 if setup else 10_000_000):
        return {**result, "interval": "gap"}
    if low <= 0:
        return {**result, "interval": "clock"}
    result.update(elapsed_min_us=low, elapsed_max_us=high)
    shift = current["shift_us"] - old["shift_us"]
    # Allow both sequential clock-read brackets and subsecond corrections.
    result["clock_step_us"] = shift if abs(shift) > 1_000_000 + high - low else 0
    delta = {key: current[key] - old[key] for key in totals}
    if current["replaced"] or min(delta.values()) < 0:
        return {**result, "interval": "reset"}
    if delta["carrier_changes"]:
        return {**result, "interval": "carrier-change"}
    if "carrier" not in current or "carrier" not in old:
        return {**result, "interval": "unknown"}
    if current["carrier"] != old["carrier"]:
        return {**result, "interval": "carrier-change"}
    if setup and not current["carrier"]:
        return {**result, "interval": "carrier-down"}
    return {**result, "interval": "adjacent", "delta": delta}


class SetupProgress:
    """One hold, independent of both surrounding startup baselines."""

    def __init__(self, unavailable: Callable[[str, str], None]) -> None:
        self.previous: Previous = None
        self.unavailable = unavailable

    def sample(
        self,
        fd: int,
        client: ModuleType,
        clock: Callable[[], float],
        start: float,
        slot: int,
        check: Callable[[], None],
        finish: Callable[[], bool],
    ) -> None:
        check()
        now = clock()
        if finish():
            return
        label = f"setup-progress {slot}"
        # A late STATUS must not borrow the next grid point's budget.
        deadline = now + client.PSI_SECONDS
        if deadline >= start + (slot + 1) * 30:
            self.previous = None
            print(label, "skipped_budget", flush=True)
            return
        pressure, network = client.psi2(fd)
        if clock() >= deadline:
            raise TimeoutError("installed PSI2 exceeded its deadline")
        check()
        row: dict[str, object] = {
            "host_elapsed_us": int((now - start) * 1_000_000),
            "psi_available": pressure is not None,
            "interval": "unavailable",
            "delta": None,
        }
        if network is None:
            self.previous = None
        else:
            row.update(
                interface_window(
                    slot,
                    network,
                    self.previous,
                    client.observations.INTERFACE_TOTALS,
                    setup=True,
                )
            )
            self.previous = slot, network
        print(label, json.dumps(row, separators=(",", ":")), flush=True)
        if pressure is None or network is None:
            self.unavailable(label, "incomplete PSI2 observation")


class SetupPower:
    """Bracket the optional entry and ordinary terminal POWER reads on one host clock."""

    def __init__(self, client: ModuleType, clock: Callable[[], float]) -> None:
        self.client = client
        self.clock = clock
        self.entry: tuple[int, int] | None = None

    def observe(
        self,
        fd: int,
        check: Callable[[], None],
        *,
        opening: tuple[float, Callable[[], bool]] | None = None,
    ) -> None:
        check()
        start = self.clock()
        deadline = start + 10
        if opening is not None:
            due, finish = opening
            if finish():
                print("setup-power skipped_finish", flush=True)
                return
            if deadline >= due:
                print("setup-power skipped_budget", flush=True)
                return
        reading = self.client.power(fd, timeout=10, strict=True)
        end = self.clock()
        if end >= deadline:
            raise TimeoutError("installed POWER exceeded its deadline")
        check()
        first, last = int(start * 1_000_000), int(end * 1_000_000)
        timing = {"start_us": first, "end_us": last}
        if opening is not None:
            self.entry = first, last
            print("setup-power", json.dumps({**timing, "reading": reading}), flush=True)
            return
        print("power", json.dumps(reading), flush=True)
        interval = None
        if self.entry is not None:
            before, after = self.entry
            interval = {
                "elapsed_min_us": first - after,
                "elapsed_max_us": last - before,
            }
        print(
            "setup-power-timing",
            json.dumps({**timing, "interval": interval}),
            flush=True,
        )


def setup_window(
    fd: int,
    minutes: int,
    check: Callable[[], None],
    finish: Callable[[], bool],
    progress: SetupProgress | None,
    client: ModuleType,
    clock: ModuleType,
    power: SetupPower | None = None,
) -> None:
    """Keep the installed connection until the final scheduled sample."""
    start = clock.monotonic()
    deadline = start + minutes * 60
    print(f"setup-window started minutes={minutes}", flush=True)
    while True:
        slot = int((clock.monotonic() - start) // 30) if progress else 0
        check()
        timeout = 5
        status_deadline = clock.monotonic() + timeout
        state = client.status_once(fd, timeout=timeout)
        if clock.monotonic() >= status_deadline:
            raise TimeoutError("installed status exceeded its deadline")
        check()
        print(f"setup-window systemd state={state}", flush=True)
        now = clock.monotonic()
        if finish() or now >= deadline:
            if power is not None:
                print("setup-power skipped_finish", flush=True)
            reason = "early" if now < deadline else "elapsed"
            print(f"setup-window {reason} seconds={now - start:.1f}", flush=True)
            return
        # Keep checks on the original clock grid. Never replay a missed check.
        due = min(deadline, start + ((now - start) // 30 + 1) * 30)
        if progress is not None:
            progress.sample(fd, client, clock.monotonic, start, slot, check, finish)
        if power is not None:
            power.observe(fd, check, opening=(start + 30, finish))
            power = None  # Entry only, even when the request did not fit.
        while not finish() and (remaining := due - clock.monotonic()) > 0:
            clock.sleep(min(1.0, remaining))


def _attribute(path: Path) -> str:
    value = path.read_text("ascii").strip()
    if not value:
        raise FileNotFoundError("USB attribute pending")
    return value


def _fastboot(device: Path) -> bool:
    config = _attribute(device / "bConfigurationValue")
    if config == "0":
        raise FileNotFoundError("USB configuration pending")
    count = _attribute(device / "bNumInterfaces")
    if config == "1" and count == "2":
        root_acm.root_control(device)
        return False
    interface = device / f"{device.name}:{config}.0"
    if count == "1" and all(
        _attribute(interface / name) == expected
        for name, expected in (
            ("bInterfaceClass", "ff"),
            ("bInterfaceSubClass", "42"),
            ("bInterfaceProtocol", "03"),
        )
    ):
        return True
    raise ValueError("unexpected USB device while waiting for Phoenix root")


@contextmanager
def wait_root(port: str, seconds: int) -> Generator[int, None, None]:
    deadline = time.monotonic() + seconds
    previous = None
    candidate = None
    departed = False
    while (left := deadline - time.monotonic()) > 0:
        try:
            device = root_acm.direct_device(port)
        except FileNotFoundError:
            departed = previous is not None
        else:
            try:
                current = root_acm.connection(device)
                if current != previous:
                    if candidate is not None and candidate != current:
                        raise ValueError("USB connection changed before identification")
                    candidate = current
                fastboot = _fastboot(device)
                if root_acm.connection(device) != current:
                    raise ValueError("USB connection changed during identification")
                if not fastboot:
                    if current == previous:
                        raise ValueError("expected a new Phoenix root connection")
                    break
                if departed or (previous is not None and current != previous):
                    raise ValueError("unexpected Fastboot replacement")
                previous = current
                candidate = None
            except OSError as exc:
                # Attributes can appear late or disappear during Fastboot detach.
                if exc.errno != errno.ENODEV and not isinstance(exc, FileNotFoundError):
                    raise
        time.sleep(min(0.05, left))
    else:
        raise TimeoutError("timed out waiting for Phoenix root transition")

    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Phoenix root transition deadline expired")
    with root_acm.open_root(
        port, min(10, remaining), expected_connection=current
    ) as fd:
        yield fd
