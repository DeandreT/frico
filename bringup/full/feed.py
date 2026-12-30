# SPDX-License-Identifier: MIT
"""Serve one compressed filesystem and ACM observation helpers for Phoenix."""

import argparse
from collections.abc import Callable
import os
from pathlib import Path
import re
import select
import termios
import time
import tty
from typing import Any


def send(fd: int, data: bytes) -> None:
    # A closed ttyGS can leave the host ACM device present but backpressured.
    view = memoryview(data)
    while view:
        deadline = time.monotonic() + 30
        while True:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([], [fd], [], left)[1]:
                raise TimeoutError("Phoenix stopped accepting root bytes")
            try:
                written = os.write(fd, view)
                break
            except BlockingIOError:
                continue
        if not written:
            raise OSError("short USB write")
        view = view[written:]


def receive(fd: int, expected: bytes, timeout: float) -> None:
    response = bytearray()
    while len(response) < len(expected):
        if not select.select([fd], [], [], timeout)[0]:
            raise TimeoutError("no Phoenix root response")
        part = os.read(fd, len(expected) - len(response))
        if not part or not expected.startswith(response + part):
            raise ValueError("wrong receiver or filesystem")
        response.extend(part)


def feed(fd: int, stream: Path, pin: str) -> None:
    if not re.fullmatch("[0-9a-f]{64}", pin):
        raise ValueError("expected root SHA-256")
    original = termios.tcgetattr(fd)
    blocking = os.get_blocking(fd)
    try:
        tty.setraw(fd)
        os.set_blocking(fd, False)
        send(fd, b"?")
        receive(fd, f"FRICO_ROOT_V1 {pin}\n".encode(), 10)
        with stream.open("rb") as source:
            while data := source.read(256 * 1024):
                send(fd, data)
        # The receiver confirms consumption. A local drain can stall indefinitely.
        receive(fd, b"FRICO_ROOT_VERIFIED\n", 120)
    finally:
        os.set_blocking(fd, blocking)
        termios.tcsetattr(fd, termios.TCSANOW, original)


def prepare_capture(
    directory: Path, host_dir: Path, client: object
) -> Callable[[int], str]:
    """Prepare the optional paced UFS receiver before opening the endpoint."""
    import hashlib
    import sys

    if not directory.is_absolute() or directory.resolve().is_relative_to(
        host_dir.parents[1]
    ):
        raise ValueError(
            "use an absolute private capture directory outside the checkout"
        )
    if not hasattr(client, "status_once"):
        raise ValueError("use the matching root-status/client.py for capture")
    sys.path.insert(0, str(host_dir.parent / "ufs"))
    try:
        from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm  # ty: ignore[import-not-found]
        import receive
    except ImportError as exc:
        raise ValueError(
            "UFS capture requires bringup/ufs/receive.py and cryptography"
        ) from exc
    finally:
        sys.path.pop(0)
    if not hasattr(receive, "load_recipient"):
        raise ValueError("use the matching ufs/receive.py for capture")

    digest_path = directory / "installed.json.sha256"

    def fresh() -> None:
        if not directory.is_dir() or not os.access(directory, os.W_OK | os.X_OK):
            raise ValueError("expected a writable capture directory")
        if any(
            os.path.lexists(p)
            for p in (directory / "images", directory / "inventory-only", digest_path)
        ):
            raise ValueError("capture directory already used; select a fresh recipient")

    fresh()
    try:
        receive.load_recipient(directory)
    except (TypeError, UnsupportedAlgorithm) as exc:
        raise ValueError("invalid UFS recipient") from exc

    def capture(fd: int) -> str:
        fresh()
        try:
            kind = receive.receive(fd, directory, paced=True)
        except (InvalidTag, TypeError, UnsupportedAlgorithm) as exc:
            raise ValueError(
                "UFS recipient or encrypted record verification failed"
            ) from exc
        if kind == "images":
            manifest = (directory / "images/installed.json").read_bytes()
            digest = hashlib.sha256(manifest).hexdigest()
            with os.fdopen(
                os.open(digest_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400), "w"
            ) as out:
                out.write(digest + "\n")
                out.flush()
                os.fsync(out.fileno())
        elif kind != "inventory-only":
            raise ValueError("unexpected UFS result")
        return kind

    return capture


def psi_window(
    slot: int,
    current: dict[str, int],
    previous: tuple[int, dict[str, int]] | None,
    totals: tuple[str, ...],
) -> dict[str, object]:
    result: dict[str, object] = {"sample_us": current, "delta_us": None}
    if previous is None:
        return {**result, "interval": "baseline"}
    index, old = previous
    if slot != index + 1 or current["end_us"] - old["start_us"] > 10_000_000:
        return {**result, "interval": "gap"}
    if current["start_us"] <= old["end_us"]:
        return {**result, "interval": "clock"}
    delta = {key: current[key] - old[key] for key in totals}
    if min(delta.values()) < 0:
        return {**result, "interval": "reset"}
    return {
        **result,
        "interval": "adjacent",
        "elapsed_min_us": current["start_us"] - old["end_us"],
        "elapsed_max_us": current["end_us"] - old["start_us"],
        "delta_us": delta,
    }


def rejections(report: dict[str, Any]) -> set[int]:
    # Only SteamVR service stdout can also be in PLATFORM's selection.
    return {
        event["ms"]
        for key in ("journal_first", "journal_last")
        for event in report.get(key) or []
        if event["source"] == "steamvr" and event["event"] == "platform_rejection"
    }


def early_window(markers: set[int], evidence: dict[str, Any]) -> dict[str, Any]:
    """Compare window bounds only. A shared millisecond cannot identify a row."""
    count = evidence["matches"]
    first = evidence["first"]
    last = evidence["last"]
    if count is None:
        timing = "unavailable"
    elif not count:
        timing = "missed"
    else:
        lo = first["monotonic_us"] // 1000
        hi = last["monotonic_us"] // 1000
        if (
            not any(lo <= ms <= hi for ms in markers)
            or count == 2
            and lo not in markers
            and hi not in markers
        ):
            timing = "unrelated"
        elif len(markers) > 1 or count > 1:
            timing = "ambiguous"
        else:
            timing = "same_ms"
    return {
        "marker_ms": sorted(markers),
        "timing": timing,
        "coverage": evidence["coverage"],
        "rows": evidence["rows"],
        "skipped": evidence["skipped"],
        "matches": count,
        "classes": evidence["classes"],
        "first": first
        and {"monotonic_us": first["monotonic_us"], "class": first["class"]},
        "last": last and {"monotonic_us": last["monotonic_us"], "class": last["class"]},
    }


KMS = (
    "unchecked",
    "verified",
    "unavailable",
    "route",
    "inactive",
    "geometry",
    "timing",
    "no-primary",
    "ambiguous",
    "no-framebuffer",
    "destination",
    "no-mode",
    "refresh",
)


def direct_report(payload: str) -> dict[str, object]:
    state, *parts = payload.split(" ")
    if state in ("pending", "timeout", "unavailable") and not parts:
        return {"state": state}
    stage, reason, vk, hz, ack, kms, release, legacy = parts
    if (
        state not in ("passed", "failed", "pending", "timeout")
        or not re.fullmatch(
            r"(?:[0-9]|10) (?:[0-9]|1[01]) (?:\?|0|-?[1-9][0-9]{0,9}) (?:0|90) [0-3] (?:[0-9]|1[0-2]) [0-3] [0-2]",
            " ".join(parts),
        )
        or (vk != "?" and not -(2**31) <= int(vk) < 2**31)
        or (kms == "0" and legacy != "0")
        or (legacy == "0" and kms not in ("0", "2", "3"))
        or (reason == "9" and (stage != "6" or int(kms) < 2 or ack not in ("1", "3")))
        or (reason == "1" and " ".join(parts[:-1]) != "10 1 ? 90 3 1 2")
        or (state == "passed" and reason != "1")
        or (state == "failed" and int(reason) < 2)
    ):
        raise ValueError("invalid direct reply")
    return {
        "state": state,
        "stage": int(stage),
        "reason": int(reason),
        "vk": None if vk == "?" else int(vk),
        "hz": int(hz),
        "ack": int(ack),
        "kms": int(kms),
        "kms_result": KMS[int(kms)],
        "legacy_fb": (None, False, True)[int(legacy)],
        "release": int(release),
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("acm", type=Path)
    p.add_argument("stream", type=Path)
    p.add_argument("root_sha256", type=Path)
    a = p.parse_args()
    with a.acm.open("r+b", buffering=0) as device:
        feed(device.fileno(), a.stream, a.root_sha256.read_text("ascii").strip())
    print("Root bytes verified in RAM; OS startup is separate.")
