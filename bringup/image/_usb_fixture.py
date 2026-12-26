# SPDX-License-Identifier: MIT
"""Primary Phoenix USB declarations for binary and dtc final-tree controls."""

from collections.abc import Iterator

from _thermal_fixture import Node, cells

COMPAT = b"qcom,sm8250-dwc3\0qcom,dwc3\0"
UTMI = "qcom,select-utmi-as-pipe-clk"
CORE = "usb@a600000"
PHY = "phy@88e3000"


class Usb:
    def __init__(self, handle: int = 200) -> None:
        self.core = Node(
            {
                "compatible": b"snps,dwc3\0",
                "dr_mode": b"peripheral\0",
                "maximum-speed": b"high-speed\0",
                "phy-names": b"usb2-phy\0",
                "phys": cells(handle),
            }
        )
        self.wrapper = Node({"compatible": COMPAT, UTMI: b""}, {CORE: self.core})
        self.phy = Node(
            {
                "compatible": b"qcom,sm8250-usb-hs-phy\0qcom,usb-snps-hs-7nm-phy\0",
                "status": b"okay\0",
                "phandle": cells(handle),
                "#phy-cells": cells(0),
            }
        )
        self.soc = Node(children={"usb@a6f8800": self.wrapper, PHY: self.phy})


def accepted() -> Iterator[Usb]:
    u = Usb(311)
    u.core.props["status"] = b"ok\0"
    del u.phy.props["status"]
    u.phy.props["linux,phandle"] = cells(311)
    yield u
    u = Usb()
    u.phy.props["linux,phandle"] = u.phy.props.pop("phandle")
    yield u


def refusals() -> Iterator[tuple[str, Usb]]:
    u = Usb()
    del u.wrapper.children[CORE]
    del u.soc.children[PHY]
    yield "wrapper only", u
    u = Usb()
    del u.soc.children[PHY]
    yield "missing PHY", u
    u = Usb()
    u.wrapper.children["usb@1"] = u.wrapper.children.pop(CORE)
    yield "wrong address", u
    u = Usb()
    other = Node({"compatible": b"vendor,other\0SNPS,DWC3\0", "status": b"disabled\0"})
    u.wrapper.children = {"other": other, CORE: u.core}
    yield "competing disabled fallback", u
    u = Usb()
    u.core.children["ports"] = Node()
    yield "role graph", u
    for key, value in (
        ("compatible", b"snps,dwc3\0other\0"),
        ("status", b"disabled\0"),
        ("status", b"ok"),
        ("dr_mode", b"host\0"),
        ("maximum-speed", b"super-speed\0"),
        ("usb-role-switch", b""),
        ("phy-names", b"usb2-phy\0usb3-phy\0"),
        ("phys", b""),
        ("phys", cells(200, 0)),
        ("phys", cells(201)),
        ("phys", cells(1)),
    ):
        u = Usb()
        u.core.props[key] = value
        yield f"core {key} {value!r}", u
    for key, value in (
        ("compatible", b"qcom,sm8250-usb-hs-phy\0"),
        ("compatible", b"qcom,usb-snps-hs-7nm-phy\0qcom,sm8250-usb-hs-phy\0"),
        ("status", b"reserved\0"),
        ("#phy-cells", cells(1)),
        ("phandle", cells(200, 0)),
        ("linux,phandle", cells(201)),
    ):
        u = Usb()
        u.phy.props[key] = value
        yield f"PHY {key} {value!r}", u
    for handle in (0, 0xFFFFFFFF):
        yield f"invalid handle {handle}", Usb(handle)
    for key in ("phandle", "linux,phandle"):
        u = Usb()
        u.soc.children["other"] = Node({key: cells(200), "status": b"disabled\0"})
        yield f"duplicate {key}", u


def compiled_cases() -> Iterator[tuple[str, Usb, bool]]:
    yield "renumbered", Usb(311), True
    # dtc itself rejects malformed provider handles and collisions.
    for case, u in refusals():
        if case in {
            "wrapper only",
            "missing PHY",
            "competing disabled fallback",
            "role graph",
        }:
            yield case, u, False
    u = Usb()
    u.core.props["phys"] = cells(20)
    yield "points to TSENS", u, False
    u = Usb()
    u.core.props["phys"] = cells(200, 0)
    yield "extra cell", u, False
    u = Usb()
    u.phy.props["status"] = b"disabled\0"
    yield "disabled provider", u, False
