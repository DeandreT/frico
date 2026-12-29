# SPDX-License-Identifier: MIT
"""One renderer pipe, one swapchain, two ordered captures."""

from dataclasses import dataclass, field
import re

from pixels import score

NAME = "VK_LAYER_FROG_gamescope_wsi_aarch64"
LIB = "libVkLayer_FROG_gamescope_wsi_aarch64.so"
WSI = "[Gamescope WSI] "


class Rejected(ValueError):
    """An explicit evidence predicate failed."""


def require(condition: object, reason: str) -> None:
    if not condition:
        raise Rejected(reason)


@dataclass
class Trace:
    tag: int
    xid: int = 0
    loader: str = ""
    inserted: bool = False
    surface: bool = False
    flip: str = "unknown"
    created: bool = False
    chain: bool = False
    advertised: bool = False
    refresh: bool = False
    frames: int = 0
    acknowledged: int = 0
    timings: set[int] = field(default_factory=set)
    manifests: set[str] = field(default_factory=set)
    phase: str = "runtime"
    manifest_ok: bool = False
    icd_ok: bool = False
    layer_ok: bool = False
    owner_ok: bool = False
    provider: str = "none"

    def feed(self, line: str) -> bool:
        """Consume only this child's merged stream. True holds a fenced frame."""
        if match := re.search(r"Found manifest file (/[^ ]+) \(file version ", line):
            if "/vulkan/implicit_layer.d/" in match[1]:
                self.manifests.add(match[1])
        elif f'Insert instance layer "{NAME}" (' in line:
            require(
                self.xid and not self.inserted and not self.chain, "insertion order"
            )
            self.inserted = True
        elif line.startswith(WSI):
            text = line[len(WSI) :]
            if text.startswith("Swapchain received new refresh cycle:"):
                require(self.created, "orphan refresh")
                self.refresh = True
            elif text.startswith(
                ("Made gamescope surface", "Creating swapchain", "Created swapchain")
            ):
                xid = re.search(r"for xid: (0x[0-9a-f]+)(?: |$)", text)
                require(xid and self.xid and int(xid[1], 16) == self.xid, "layer xid")
                require(self.inserted and not self.chain, "layer order")
                if text.startswith("Made"):
                    require(not self.surface, "duplicate surface")
                    self.surface = True
                elif text.startswith("Creating"):
                    require(self.surface and self.flip == "unknown", "creation order")
                    _, separator, flip = text.rpartition(" - flip: ")
                    require(separator and flip in ("true", "false"), "missing flip")
                    self.flip = flip
                else:
                    require(
                        self.flip != "unknown" and not self.created, "missing decision"
                    )
                    require(
                        re.search(r" - imageCount: [1-9]\d*$", text), "empty swapchain"
                    )
                    self.created = True
            elif text.startswith(("Refusing to make swapchain", "Swapchain retired")):
                raise ValueError("invalidated swapchain")
        elif line.startswith("PROBE "):
            parts = line.split()
            if parts[1] == "xid":
                require(not self.xid and len(parts) == 3, "duplicate xid")
                xid = int(parts[2])
                require(0 < xid < 2**32, "invalid xid")
                self.xid = xid
            elif parts[1] == "loader":
                require(
                    self.xid
                    and not self.loader
                    and not self.chain
                    and len(parts) == 3
                    and re.fullmatch(r"\d+:[1-9]\d*", parts[2]),
                    "loader identity",
                )
                self.loader = parts[2]
            elif parts[1] == "chain":
                require(
                    self.xid
                    and not self.chain
                    and parts[2:4] == [str(self.xid), "llvmpipe"]
                    and parts[4:] in (["0"], ["1"]),
                    "device or chain",
                )
                require(self.inserted == self.created, "incomplete layer evidence")
                self.chain = True
                self.advertised = parts[4] == "1"
            elif parts[1] == "frame":
                require(
                    self.chain and self.frames == self.acknowledged < 2, "frame order"
                )
                require(
                    list(map(int, parts[2:]))
                    == [self.xid, self.frames + 1, self.tag + self.frames, 0],
                    "fence or pixels",
                )
                self.frames += 1
                return True
            elif parts[1] == "timing":
                current = self.tag + self.frames - 1
                require(
                    self.advertised
                    and self.frames
                    and self.acknowledged == self.frames
                    and current not in self.timings
                    and list(map(int, parts[2:])) == [current, current, 1],
                    "stale timing",
                )
                self.timings.add(current)
            else:
                raise ValueError("client error")
        return False

    def route(self) -> str:
        require(self.frames == self.acknowledged == 2, "incomplete pair")
        if not self.inserted:
            return "xcb"
        if self.flip == "false":
            return "fallback"
        return "override-confirmed" if len(self.timings) == 2 else "override-requested"


class Pair:
    def __init__(self, tag: int) -> None:
        self.tag = tag
        self.first: dict[str, bytes] = {}
        self.results: list[dict[str, bool]] = []

    def capture(self, tag: int, xid: int, images: dict[str, bytes]) -> dict[str, bool]:
        phase = len(self.results)
        require(phase < 2 and tag == self.tag + phase and xid > 0, "stale capture")
        result = {}
        for mode in ("window", "pixmap", "full"):
            rgb = images.get(mode, b"")
            if mode != "full":
                header, _, rgb = rgb.partition(b"\n")
                if header != f"{xid} 1".encode():
                    rgb = b""
            result[mode] = False
            if len(rgb) == 800 * 600 * 3:
                match, delta = score(rgb, phase, self.first.get(mode))
                result[mode] = match and (phase == 0 or delta == 120000)
                if not phase:
                    self.first[mode] = rgb
        self.results.append(result)
        return result

    def verdict(self) -> tuple[bool, bool]:
        require(len(self.results) == 2, "missing frame")
        return all(r["full"] for r in self.results), all(
            all(r.values()) for r in self.results
        )
