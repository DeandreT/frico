# SPDX-License-Identifier: MIT
"""Compare only private copies of the pinned daemon with invented thermal zones."""

import hashlib
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import ModuleType
from typing import Any

PIN = "a78867170d00cbc4cfc6854eb6968813da10eaf3"
FILES = {
    "pico4-fan": "81899ac36a3ca784da208b1426e6e6f7fe777ebc6ece8c99eda84e97acf892cd",
    "test_fan.py": "2933b30c10a5d20347705f7a7b54bcfc1cf5121dd040bc23815d209ca34479d1",
}
NAMES = [f"cpu{i}-thermal" for i in range(4)] + [
    f"{chip}-{side}-thermal"
    for side in ("top", "bottom")
    for chip in ("cpu4", "cpu5", "cpu6", "cpu7", "gpu")
]


def load(repo: Path, root: Path, *, variant: bool = False) -> ModuleType:
    for name, pin in FILES.items():
        data = subprocess.check_output(
            ["git", "-C", repo, "show", f"{PIN}:phoenix/pico4-power/{name}"]
        )
        if hashlib.sha256(data).hexdigest() != pin:
            raise ValueError(name)
        (root / name).write_bytes(data)
    if variant:
        subprocess.run(
            ["patch", "--batch", "--fuzz=0", "-p1"],
            cwd=root,
            input=Path(__file__).with_name("coverage.patch").read_bytes(),
            check=True,
        )
        if (
            hashlib.sha256((root / "pico4-fan").read_bytes()).hexdigest()
            != "b36d27770b167eacc8cb08b3edf3cf26ffd6e11b6ae8716a85a90f953ba1cf64"
        ):
            raise ValueError("unexpected variant")
    spec = importlib.util.spec_from_file_location("upstream", root / "test_fan.py")
    assert spec and spec.loader
    tests = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tests)
    return tests


class Rig:
    def __init__(
        self,
        tests: ModuleType,
        root: Path,
        temperature: int | None,
        *,
        pair: tuple[int | str, int | str] | None = None,
    ) -> None:
        self.root = Path(tempfile.mkdtemp(dir=root))
        if temperature is not None:
            self.fill(temperature)
        if pair:
            self.zone(0, pair[0])
            self.zone(14, pair[1], "cpu-0-0-usr")
        f = tests.fan
        self.clock = tests.Clock()
        self.mcu = tests.FakeMcu()
        self.shutdown: list[float] = []
        self.zones = f.Zones(self.root)
        options = {"coverage": f.Coverage(self.zones)} if hasattr(f, "Coverage") else {}
        self.daemon = f.Daemon(
            f.Controller(tests.EARLY),
            self.zones.sensors(),
            f.Fan(self.mcu),
            self.zones.read,
            clock=self.clock,
            log=lambda _: None,
            state_path=None,
            profile="early",
            power_off=lambda: self.shutdown.append(self.clock()),
            **options,
        )

    def zone(self, i: int, value: int | str, name: str | None = None) -> Path:
        path = self.root / f"thermal_zone{i}"
        path.mkdir(exist_ok=True)
        (path / "type").write_text(name or NAMES[i])
        (path / "temp").write_text(f"{value}\n")
        return path

    def fill(self, value: int | str) -> None:
        for i in range(len(NAMES)):
            self.zone(i, value)

    def close(self) -> None:
        for fd in self.zones.fds.values():
            os.close(fd)
        self.zones.fds.clear()

    def failsafe(self, cycles: int) -> None:
        for _ in range(cycles):
            state = self.advance()
            assert (
                state["reason"] == "failsafe"
                and state["target"] == self.mcu.duty == 100
            )
            assert state["hottest_mean_c"] is None
            assert all(row["mean_c"] is None for row in state["sensors"].values())

    def advance(self, cycles: int = 1) -> dict[str, Any]:
        for _ in range(cycles):
            self.daemon.cycle()
            self.clock.ticks += 1
        return self.daemon.last


def reproduce(tests: ModuleType, root: Path) -> None:
    for initial, expected in ((40000, 30), (92000, 75), (None, 100)):
        rig = Rig(tests, root, initial)
        assert rig.advance()["duty"] == expected
        rig.fill(40000 if initial is None else "invalid")
        state = rig.advance(150)
        print(
            "original", initial, state["reason"], state["duty"], state["hottest_mean_c"]
        )
        assert state["duty"] == rig.mcu.duty == expected
        assert not rig.shutdown
        rig.close()


def loss(tests: ModuleType, root: Path) -> None:
    for initial in (40000, 92000, 96000):
        rig = Rig(tests, root, initial)
        rig.advance(50)
        rig.fill("invalid")
        rig.failsafe(150)
        rig.fill(52000)
        rig.failsafe(49)
        # Normal hysteresis can hold the previous table step in this band.
        assert rig.advance()["reason"] != "failsafe"
        rig.fill(40000)
        assert rig.advance(50)["duty"] == 30
        assert not rig.shutdown
    rig = Rig(tests, root, None)
    rig.failsafe(5)
    rig.fill(52000)
    rig.failsafe(49)
    assert rig.advance()["duty"] == 30
    print("loss and late registration: full target until 50 complete samples")


def partial(tests: ModuleType, root: Path) -> None:
    rig = Rig(tests, root, 40000)
    hot = rig.zone(13, 92000)
    assert rig.advance(50)["duty"] == 75
    (hot / "temp").unlink()
    rig.failsafe(60)
    # Reuse the old index for an unrelated device, then add a duplicate of a cool channel.
    rig.zone(13, 25000, "battery")
    rig.zone(14, 40000, NAMES[0])
    rig.failsafe(10)
    rig.zone(15, 40000, "gpuss-1-usr")
    rig.failsafe(60)
    rig.zone(14, 40000, "unused")
    rig.failsafe(49)
    assert rig.advance()["duty"] == 30
    for value in ("", "bad", -1, 0, 110001, 274000):
        rig.zone(0, value)
        rig.failsafe(1)
        rig.zone(0, 40000)
        rig.failsafe(49)
    assert rig.advance()["duty"] == 30
    # A short read of 96000 must not appear to be a cool 96 millidegrees.
    (rig.root / "thermal_zone0/temp").write_bytes(b"96")
    rig.failsafe(1)
    rig.zone(0, 40000)
    rig.failsafe(49)
    assert rig.advance()["duty"] == 30
    rig.clock.ticks += 51
    rig.failsafe(49)
    assert rig.advance()["duty"] == 30
    print(
        "hot channel loss, reindex, duplicate aliases, invalid values and clock gap passed"
    )


def parity(original: ModuleType, tests: ModuleType, root: Path) -> None:
    old, new = (Rig(t, root, 40000) for t in (original, tests))
    for temp in (40000, 72000, 87000, 92000, 95000, 91000, 89000, 68000, 52000, 40000):
        for rig in (old, new):
            rig.fill(temp)
        for _ in range(55):
            a, b = old.advance(), new.advance()
            assert {k: v for k, v in a.items() if k != "time"} == {
                k: v for k, v in b.items() if k != "time"
            }
        if temp in (95000, 91000):
            assert b["boost"] and b["duty"] == 100
        if temp == 89000:
            assert not b["boost"]
    assert old.mcu.frames == new.mcu.frames and not old.shutdown and not new.shutdown
    old.close()
    print("complete coverage: identical state and MCU frames across 550 cycles")


def sleep_and_retry(tests: ModuleType, root: Path) -> None:
    rig = Rig(tests, root, 40000)
    rig.advance()
    rig.daemon.wanted = True
    assert rig.advance()["sleep"] and rig.mcu.duty == 0
    rig.fill("bad")
    assert rig.advance(20)["sleep"] and rig.mcu.sets() == [30, 0]
    rig.daemon.wanted = False
    rig.failsafe(1)
    rig.fill(40000)
    rig.failsafe(49)
    assert rig.advance()["duty"] == 30
    rig.mcu.fail = 1
    rig.zone(0, "invalid")
    state = rig.advance()
    assert state["target"] == 100 and state["duty"] == 30 and state["error"]
    rig.advance(6)
    assert rig.mcu.duty == 100
    rig.daemon.wanted = True
    rig.advance(301)
    assert not rig.daemon.asleep and rig.mcu.duty == 100
    stopped = rig.clock.ticks + 2

    def tick(_: float) -> None:
        rig.clock.ticks += 1

    rig.daemon.run(lambda: rig.clock.ticks >= stopped, sleep=tick)
    assert rig.clock.ticks == stopped and rig.mcu.duty == 100
    print("sleep, wake, retry, sleep guard and controlled loop exit passed")


def mixed(tests: ModuleType, root: Path) -> None:
    rig = Rig(tests, root, None)
    for i, name in enumerate(tests.STOCK_SENSORS):
        rig.zone(i, 40000, name)
    assert rig.advance()["duty"] == 30
    # A missing channel must not mask a different channel's boost or clear it early.
    (rig.root / "thermal_zone1/type").write_bytes(b"\xff")
    rig.zone(0, 96000, tests.STOCK_SENSORS[0])
    rig.failsafe(6)
    assert rig.daemon.last["boost"]
    rig.zone(0, 92000, tests.STOCK_SENSORS[0])
    rig.zone(1, 40000, tests.STOCK_SENSORS[1])
    rig.failsafe(52)
    assert rig.advance()["duty"] == 100 and rig.daemon.last["boost"]
    rig.zone(0, 89000, tests.STOCK_SENSORS[0])
    assert rig.advance(50)["duty"] == 75 and not rig.daemon.last["boost"]
    print("stock aliases, unreadable type, concurrent boost and release passed")


def duplicates(original: ModuleType, tests: ModuleType, root: Path) -> None:
    for fault in ("stalled", "silent"):
        for pair in ((40000, 95100), (95100, 40000), ("bad", 95100), (95100, "bad")):
            control, new = (Rig(t, root, 40000, pair=pair) for t in (original, tests))
            for rig in (control, new):
                rig.mcu.stalled = fault == "stalled"
                if fault == "silent":
                    rig.mcu.fail = 10000
                state = rig.advance()
                assert state["boost"] and state["hottest_now_c"] == 95.1
                assert state["target"] == 100 and rig.daemon.hot_since == 0
                if rig is new:
                    assert (
                        state["reason"] == "failsafe"
                        and state["hottest_mean_c"] is None
                    )
                    assert state["sensors"][NAMES[0]]["now_c"] is None
                rig.advance(49)
                if pair[1] == 95100:
                    # Lose the hot duplicate, first as a failed read then as a reused index.
                    rig.zone(14, "lost", "cpu-0-0-usr")
                    state = rig.advance(5)
                    assert state["hottest_now_c"] == 40.0
                    (rig.root / "thermal_zone14/type").write_text("battery")
                state = rig.advance(600 - rig.clock.ticks)
                assert not rig.shutdown and state["target"] == 100 and state["boost"]
                if rig is new:
                    assert (
                        state["reason"] == "failsafe"
                        and state["hottest_mean_c"] is None
                    )
                    if pair[1] == 95100:
                        assert state["hottest_now_c"] == 40.0
                rig.advance()
                assert rig.shutdown == [120.0]
                rig.advance(150)
                assert rig.shutdown == [120.0, 150.0]
                rig.close()
            assert control.shutdown == new.shutdown
    print(
        "duplicate aliases: both orders, cool/unreadable peer and lost hot duplicate matched pinned callbacks"
    )

    # Below boost-on but still above boost-off, a cool peer cannot clear a lost boost.
    rig = Rig(tests, root, 40000, pair=(40000, 95100))
    rig.failsafe(5)
    rig.zone(14, 92000, "cpu-0-0-usr")
    rig.failsafe(50)
    rig.zone(14, 40000, "unused")
    rig.failsafe(60)
    assert rig.daemon.last["boost"] and rig.daemon.last["hottest_now_c"] == 40.0
    assert rig.daemon.hot_since is None

    # A new hot alias must start its own history even after a full cool window.
    rig = Rig(tests, root, 40000)
    assert rig.advance(50)["duty"] == 30
    rig.zone(14, 95100, "cpu-0-0-usr")
    rig.failsafe(5)
    assert rig.daemon.hot_since == 10.0
    rig.zone(14, 40000, "unused")
    rig.failsafe(60)
    assert rig.daemon.hot_since == 10.0 and rig.daemon.last["hottest_now_c"] == 40.0
    # The hot source itself returns cool. It must be unique and refill the window.
    rig.zone(0, 40000, "unused")
    rig.zone(14, 40000, "cpu-0-0-usr")
    rig.failsafe(49)
    assert rig.daemon.hot_since is None
    assert rig.advance()["duty"] == 30 and not rig.daemon.last["boost"]


def safety(tests: ModuleType, root: Path) -> None:
    for fault in ("stalled", "silent", "healthy", "below"):
        rig = Rig(tests, root, 40000)
        rig.zone(13, 95000 if fault == "below" else 95100)
        rig.mcu.stalled = fault == "stalled"
        if fault in ("silent", "below"):
            rig.mcu.fail = 10000
        rig.advance(50)
        rig.zone(13, "lost")
        rig.advance(550)
        assert not rig.shutdown
        rig.advance(1)
        expected = fault in ("stalled", "silent")
        assert rig.shutdown == ([120.0] if expected else [])
        rig.advance(150)
        assert rig.shutdown == ([120.0, 150.0] if expected else [])
    print(
        "hot then missing: stalled/silent callbacks at 120 and 150 s only; healthy and below threshold none"
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    os.umask(0o077)
    repo = Path(sys.argv[1])
    with tempfile.TemporaryDirectory(dir=sys.argv[2]) as scratch:
        base = Path(scratch)
        upstream = load(repo, base)
        reproduce(upstream, base)
        variant = load(repo, Path(tempfile.mkdtemp(dir=base)), variant=True)
        parity(upstream, variant, base)
        loss(variant, base)
        partial(variant, base)
        sleep_and_retry(variant, base)
        mixed(variant, base)
        safety(variant, base)
        duplicates(upstream, variant, base)
