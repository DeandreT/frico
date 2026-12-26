# SPDX-License-Identifier: MIT
"""Synthetic Phoenix thermal declarations for the binary and dtc handoff tests."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
import struct

ERROR = "handoff DTB: required Phoenix thermal declarations are missing or changed"


def cells(*values: int) -> bytes:
    return struct.pack(f">{len(values)}I", *values)


@dataclass
class Node:
    props: dict[str, bytes] = field(default_factory=dict)
    children: dict[str, Node] = field(default_factory=dict)

    def emit(
        self,
        begin: Callable[[bytes], None],
        prop: Callable[[bytes, bytes], None],
        end: Callable[[], None],
    ) -> None:
        for name, child in self.children.items():
            begin(name.encode())
            for key, value in child.props.items():
                prop(key.encode(), value)
            child.emit(begin, prop, end)
            end()

    def dts(self) -> str:
        output = []
        for name, child in self.children.items():
            props = "".join(f"{k} = [{v.hex(' ')}];\n" for k, v in child.props.items())
            output.append(f"{name} {{\n{props}{child.dts()}}};\n")
        return "".join(output)


class Thermal:
    def __init__(self, start: int = 1) -> None:
        self.soc = Node()
        self.zones = Node()
        self.root = Node(children={"thermal-zones": self.zones})
        self.tsens = []
        for i, (unit, count) in enumerate((("c263000", 16), ("c265000", 9))):
            sensor = Node(
                {
                    "compatible": b"qcom,sm8250-tsens\0qcom,tsens-v2\0",
                    "phandle": cells(start + i),
                    "#thermal-sensor-cells": cells(1),
                    "#qcom,sensors": cells(count),
                }
            )
            self.soc.children[f"thermal-sensor@{unit}"] = sensor
            self.tsens.append(sensor)
        for i in range(4):
            self.zone(f"cpu{i}", cells(start, i + 1))
            self.zone(f"cpu{i + 4}-top", cells(start, i + 7))
            self.zone(f"cpu{i + 4}-bottom", cells(start, i + 11))
        self.zone("gpu-top", cells(start, 15))
        self.zone("gpu-bottom", cells(start + 1, 8))
        self.zone("aoss0", cells(start, 0))
        self.spmi = Node()
        self.soc.children["spmi@c440000"] = self.spmi
        self.alarms: list[Node] = []
        self.adcs: list[Node] = []
        for i, name in enumerate(("pm8150", "pm8150b", "pm8150l")):
            handle = cells(start + 2 + i)
            adc_id = start + 5 + i
            alarm = Node(
                {
                    "compatible": b"qcom,spmi-temp-alarm\0",
                    "reg": cells(0x2400),
                    "io-channel-names": b"thermal\0",
                    "io-channels": cells(adc_id, 6),
                    "phandle": handle,
                    "#thermal-sensor-cells": cells(0),
                }
            )
            adc = Node(
                {
                    "compatible": b"qcom,spmi-adc5\0",
                    "reg": cells(0x3100),
                    "phandle": cells(adc_id),
                    "#io-channel-cells": cells(1),
                    "#address-cells": cells(1),
                    "#size-cells": cells(0),
                },
                {"channel@6": Node({"reg": cells(6), "qcom,pre-scaling": cells(1, 1)})},
            )
            self.alarms.append(alarm)
            self.adcs.append(adc)
            self.spmi.children[f"pmic@{2 * i}"] = Node(
                children={"temp-alarm@2400": alarm, "adc@3100": adc}
            )
            self.zone(name, handle, 145000)

    def zone(self, name: str, ref: bytes, limit: int = 110000) -> None:
        trip = Node(
            {"type": b"critical\0", "temperature": cells(limit), "hysteresis": cells(0)}
        )
        self.zones.children[name + "-thermal"] = Node(
            {"thermal-sensors": ref},
            {"trips": Node(children={"cutoff": trip})},
        )

    def claim_first(self, status: bytes) -> None:
        # The second entry is the competing CPU0 claim.
        extra = Node({"status": status, "thermal-sensors": cells(2, 1, 1, 1)})
        self.zones.children = {"zz-extra": extra, **self.zones.children}


def adc_cases(start: int) -> Iterator[tuple[str, Thermal, bool]]:
    t = Thermal(start)
    adc = t.adcs[0]
    adc.props["phandle"] = cells(401)
    t.alarms[0].props["io-channels"] = cells(401, 6)
    adc.children["die@6"] = adc.children.pop("channel@6")
    adc.children["unused"] = Node({"status": b"disabled\0", "reg": cells(6)})
    yield "renamed and renumbered", t, True
    for i in range(3):
        t = Thermal(start)
        del t.alarms[i].props["io-channels"]
        yield f"missing input {i}", t, False
        t = Thermal(start)
        t.alarms[i].props["io-channels"] = t.alarms[(i + 1) % 3].props["io-channels"]
        yield f"cross-linked input {i}", t, False
    t = Thermal(start)
    del t.spmi.children["pmic@2"].children["adc@3100"]
    yield "missing ADC", t, False
    t = Thermal(start)
    t.adcs[0].children.clear()
    yield "missing die", t, False
    t = Thermal(start)
    t.adcs[2].children["other"] = Node({"reg": cells(6, 1)})
    yield "competing first cell", t, False
    t = Thermal(start)
    t.adcs[1].children["channel@6"].props["qcom,pre-scaling"] = cells(1, 3)
    yield "wrong prescale", t, False


def accepted() -> Iterator[Thermal]:
    yield Thermal(100)
    t = Thermal()
    t.adcs[0].props["linux,phandle"] = t.adcs[0].props.pop("phandle")
    t.adcs[1].props["linux,phandle"] = t.adcs[1].props["phandle"]
    yield t
    t = Thermal()
    t.claim_first(b"disabled\0")
    t.zone("later", cells(1, 1))
    t.zones.children["later-thermal"].props["status"] = b"disabled\0"
    yield t
    t = Thermal()
    t.zone("cluster0", cells(1, 5))
    t.zone("wlan", cells(2, 1))
    yield t
    t = Thermal()
    trips = t.zones.children["cpu0-thermal"].children["trips"]
    trips.children["cutoff"].props["temperature"] = cells(105000)
    trips.children["warm"] = Node(
        {"type": b"passive\0", "temperature": cells(90000), "hysteresis": cells(2000)}
    )
    yield t


def refusals() -> Iterator[tuple[str, Thermal]]:
    for key, raw in (
        ("io-channel-names", None),
        ("io-channel-names", b"thermal"),
        ("io-channel-names", b"thermal\0extra\0"),
        ("io-channels", cells(6)),
        ("io-channels", cells(6, 9)),
        ("io-channels", cells(6, 6, 0)),
        ("io-channels", cells(0, 6)),
        ("io-channels", cells(400, 6)),
    ):
        t = Thermal()
        if raw is None:
            del t.alarms[0].props[key]
        else:
            t.alarms[0].props[key] = raw
        yield f"alarm {key} {raw!r}", t
    for key, value in (
        ("status", b"disabled\0"),
        ("compatible", b"qcom,spmi-adc5\0other\0"),
        ("reg", cells(0x3100, 0)),
        ("#io-channel-cells", cells(2)),
        ("phandle", cells(6, 0)),
        ("linux,phandle", cells(42)),
    ):
        t = Thermal()
        t.adcs[0].props[key] = value
        yield f"ADC {key}", t
    for key, value in (
        ("status", b"disabled\0"),
        ("reg", cells(6, 0)),
        ("qcom,pre-scaling", cells(1)),
    ):
        t = Thermal()
        t.adcs[1].children["channel@6"].props[key] = value
        yield f"die {key}", t
    t = Thermal()
    t.root.children["other"] = Node(
        {"linux,phandle": cells(8), "status": b"disabled\0"}
    )
    yield "ambiguous ADC handle", t
    for name, value in (
        ("aoss", cells(1, 0)),
        ("duplicate", cells(1, 2)),
        ("wrong provider", cells(2, 1)),
        ("missing ID", cells(1)),
    ):
        t = Thermal()
        t.zones.children["cpu0-thermal"].props["thermal-sensors"] = value
        yield name, t
    t = Thermal()
    t.claim_first(b"okay\0")
    yield "earlier active claim", t
    t = Thermal()
    t.zone("later", cells(1, 1))
    yield "duplicate after last required zone", t
    t = Thermal()
    last = t.zones.children.pop("pm8150l-thermal")
    t.zone("middle", cells(1, 1))
    t.zones.children["pm8150l-thermal"] = last
    yield "duplicate after CPU0 but before last required zone", t
    t = Thermal()
    t.zone("another-die", cells(3))
    yield "duplicate zero-cell alarm", t
    t = Thermal()
    t.zones.children["pm8150-thermal"].props["thermal-sensors"] = cells(4)
    yield "wrong PMIC", t
    for key, value in (
        ("compatible", b"do-not-echo\0qcom,tsens-v2\0"),
        ("status", b"disabled\0"),
        ("#thermal-sensor-cells", cells(0)),
        ("#qcom,sensors", cells(15)),
        ("phandle", cells(2)),
        ("linux,phandle", cells(42)),
    ):
        t = Thermal()
        t.tsens[0].props[key] = value
        yield key, t
    t = Thermal()
    t.spmi.props["status"] = b"disabled\0"
    yield "disabled ancestor", t
    t = Thermal()
    t.soc.children["other"] = Node({**t.tsens[0].props, "phandle": cells(50)})
    yield "extra thermal provider", t
    t = Thermal()
    t.zones.children["cpu0-thermal"].props["status"] = b"disabled\0"
    yield "disabled zone", t
    t = Thermal()
    t.zones.children["cpu0-thermal"].props["name"] = b"other\0"
    yield "conflicting live zone name", t
    t = Thermal()
    t.root.children = {"thermal-zones@0": Node(), **t.root.children}
    yield "shadow thermal container", t
    t = Thermal()
    t.root.children["other"] = Node({"linux,phandle": cells(1)})
    yield "ambiguous reference", t
    for name, limit in (("cpu0", 110001), ("pm8150l", 145001), ("gpu-bottom", 0)):
        t = Thermal()
        trips = t.zones.children[name + "-thermal"].children["trips"]
        trips.children["cutoff"].props["temperature"] = cells(limit)
        yield name, t
    for case in ("absent", "disabled", "duplicate", "malformed sibling", "shadow"):
        t = Thermal()
        zone = t.zones.children["cpu0-thermal"]
        trips = zone.children["trips"]
        if case == "absent":
            trips.children.clear()
        elif case == "disabled":
            trips.children["cutoff"].props["status"] = b"disabled\0"
        elif case == "duplicate":
            trips.children["other"] = Node(
                {**trips.children["cutoff"].props, "type": b"CRITICAL\0"}
            )
        elif case == "malformed sibling":
            trips.children["other"] = Node({"type": b"passive\0"})
        else:
            zone.children = {"trips@0": Node(), **zone.children}
        yield case, t
