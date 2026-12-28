# SPDX-License-Identifier: MIT
"""Exercise the production plan and feeder on private generated files."""

import json
from pathlib import Path
import re
import sys
from unittest import TestCase

from installer import feed, inspected_plan, plan, sha
from restore import LIMITS, restore_plan

MEDIA = Path.cwd()
IMAGES = MEDIA / "images"
SPEC = MEDIA / "state.spec"
BOOT = MEDIA / "boot.img"
STOCK = IMAGES / "boot.img"
MANIFEST = IMAGES / "installed.json"
GEOMETRY = IMAGES / "geometry.txt"
ROOT = MEDIA / "seed/frame.btrfs"
MARKER = b"FRICO_STATE_V2\n"
LAYOUT = b"67108864 67104768 4096\n" + sha(b"G" * 4096).hex().encode() + b"\n"
check = TestCase()


def canonical(spec: bytes) -> bytes:
    match = re.fullmatch(MARKER + rb"([0-9a-f]{32})\n[0-9a-f]{64}\n" + LAYOUT, spec)
    if not match:
        raise ValueError("noncanonical guarded specification")
    return bytes.fromhex(match[1].decode())


def install(pin: bytes) -> bytes:
    return inspected_plan(MEDIA, ROOT, GEOMETRY, True, state_spec_sha256=pin.hex())


def returning(capture: bytes, pin: bytes, receipt: bytes) -> bytes:
    return restore_plan(
        IMAGES,
        capture.hex(),
        MEDIA,
        receipt.hex(),
        root=ROOT,
        state_spec_sha256=pin.hex(),
    )


def manifest() -> bytes:
    records = {}
    for role in LIMITS:
        data = (IMAGES / f"{role}.img").read_bytes()
        check.assertEqual(len(data), 128 << 10)
        records[role] = {"bytes": len(data), "sha256": sha(data).hex()}
    return json.dumps(records, indent=2).encode()


def generate() -> None:
    from state_spec import parse
    from test_prefix import PREFIX_LAYOUT, pair, wrap_fixture

    MANIFEST.write_bytes(manifest())
    pair(MEDIA, True)
    legacy = SPEC.read_bytes().removesuffix(PREFIX_LAYOUT)
    spec = MARKER + legacy + LAYOUT
    pin = sha(spec)
    SPEC.write_bytes(spec)
    with check.assertRaises(ValueError):
        install(pin)  # still embeds the old third-line fixture
    wrap_fixture(MEDIA, spec)
    raw = install(pin)
    for role in (False, True):
        with check.assertRaises(ValueError):
            inspected_plan(MEDIA, ROOT, GEOMETRY, role)
    stage = inspected_plan(MEDIA, ROOT, GEOMETRY, False, state_spec_sha256=pin.hex())
    Path("stage.plan").write_bytes(stage)
    for wire, payload, boot in (
        (stage, MEDIA / "state.ext4", False),
        (raw, BOOT, True),
    ):
        for bad, supplied in (
            (wire, None),
            (wire, "0" * 64),
            (b"FRICOI01" + wire[8:], pin.hex()),
        ):
            with check.assertRaises(ValueError):
                feed(-1, payload, bad, bytes(32), boot, state_spec_sha256=supplied)
    wrap_fixture(MEDIA, spec)
    check.assertEqual(install(pin), raw)
    for bad in (
        legacy,
        spec[:-1],
        spec + b"\n",
        spec.replace(b"V2", b"V3"),
        spec.replace(b"67104768", b"67104769"),
        spec.replace(b"4096\n", b"04096\n"),
        spec[:-3] + b"zz\n",
    ):
        with check.assertRaises(ValueError):
            canonical(bad)
        if bad != legacy:
            with check.assertRaises(ValueError):
                parse(bad)
    Path("final.plan").write_bytes(raw)


def compare(capture: bytes, pin: bytes, receipt: bytes) -> None:
    from test_prefix import wrap_fixture

    spec = SPEC.read_bytes()
    legacy = spec[len(MARKER) : -len(LAYOUT)]
    old = plan(BOOT, True, GEOMETRY.read_bytes(), canonical(spec))
    with check.assertRaises(ValueError):
        restore_plan(IMAGES, capture.hex(), MEDIA, receipt.hex())
    SPEC.write_bytes(legacy)
    with check.assertRaisesRegex(ValueError, "wrong final boot installation receipt"):
        restore_plan(IMAGES, capture.hex(), MEDIA, receipt.hex())
    with check.assertRaises(ValueError):
        install(pin)
    SPEC.write_bytes(spec)
    for evidence in (
        (b"", pin, receipt),
        (capture, b"", receipt),
        (capture, pin, b""),
        (capture, pin, sha(old)),
    ):
        with check.assertRaises(ValueError):
            returning(*evidence)
    other = spec.replace(legacy[:32], b"0" * 32, 1)
    wrap_fixture(MEDIA, other)
    with check.assertRaises(ValueError):
        returning(capture, pin, receipt)
    SPEC.write_bytes(other)
    with check.assertRaises(ValueError):
        install(pin)
    SPEC.write_bytes(spec)
    wrap_fixture(MEDIA, spec)
    for path in (BOOT, GEOMETRY, MANIFEST, STOCK, ROOT, IMAGES / "dtbo.img"):
        data = path.read_bytes()
        path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        with check.assertRaises(ValueError):
            returning(capture, pin, receipt)
        path.write_bytes(data)
    Path("guarded.plan").write_bytes(returning(capture, pin, receipt))


def session(action: str, pin: str) -> None:
    raw = Path(f"{action}.plan").read_bytes()
    path = {"stage": MEDIA / "state.ext4", "final": BOOT, "guarded": STOCK}[action]
    try:
        feed(
            0,
            path,
            raw,
            bytes([11]) * 32,
            action != "stage",
            restore=action == "guarded",
            state_spec_sha256=pin,
        )
    except ValueError as exc:
        if str(exc) == "wrong installer plan":
            sys.exit(4)
        raise
    if action == "final":
        Path("completed").write_bytes(sha(raw))


if __name__ == "__main__" and Path("fixture-only").is_file():
    action = sys.argv[1]
    if action == "generate":
        generate()
    elif action == "compare":
        compare(*(bytes.fromhex(value) for value in sys.argv[2:]))
    elif action in ("stage", "final", "guarded"):
        try:
            session(action, sys.argv[2])
        except (EOFError, ConnectionResetError, BrokenPipeError):
            sys.exit(3)
