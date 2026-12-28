# SPDX-License-Identifier: MIT
"""Host half of the private one-chunk version comparison."""

import hmac
import json
import os
from pathlib import Path
import re
import sys
from unittest import TestCase

from installer import BLOCK, HEADER, plan, read, send, sha
from provision import embedded
from restore import LIMITS, chunks, restore_plan

MEDIA = Path.cwd()
IMAGES = MEDIA / "images"
SPEC = MEDIA / "state.spec"
BOOT = MEDIA / "boot.img"
STOCK = IMAGES / "boot.img"
MANIFEST = IMAGES / "installed.json"
GEOMETRY = IMAGES / "geometry.txt"
MARKER = b"FRICO_STATE_V2\n"
LAYOUT = b"67108864 67104768 4096\n" + sha(b"G" * 4096).hex().encode() + b"\n"
check = TestCase()


def canonical(spec: bytes) -> bytes:
    match = re.fullmatch(MARKER + rb"([0-9a-f]{32})\n[0-9a-f]{64}\n" + LAYOUT, spec)
    if not match:
        raise ValueError("noncanonical guarded specification")
    return bytes.fromhex(match[1].decode())


def install(pin: bytes) -> bytes:
    spec = SPEC.read_bytes()
    identity = canonical(spec)
    if embedded(MEDIA, "state.spec") != spec or sha(spec) != pin:
        raise ValueError("pair mismatch")
    raw = plan(BOOT, True, GEOMETRY.read_bytes(), identity)
    return b"FRICOI02" + raw[8:] + spec


def returning(capture: bytes, pin: bytes, receipt: bytes) -> bytes:
    final = install(pin)
    if sha(final) != receipt:
        raise ValueError("wrong completed installation")
    if sha(MANIFEST.read_bytes()) != capture or MANIFEST.read_bytes() != manifest():
        raise ValueError("wrong original capture")
    paired, stock = BOOT.read_bytes(), STOCK.read_bytes()
    if not stock.startswith(b"ANDROID!") or not len(paired) < len(stock):
        raise ValueError("wrong generated boot")
    context = sha(paired + stock[len(paired) :]) + b"".join(
        sha((IMAGES / f"{role}.img").read_bytes()) for role in list(LIMITS)[1:]
    )
    header = HEADER.pack(
        b"FRICOR02",
        1,
        len(stock),
        sha(GEOMETRY.read_bytes()),
        canonical(SPEC.read_bytes()),
    )
    return header + chunks(stock) + context + SPEC.read_bytes()


def manifest() -> bytes:
    records = {}
    for role in LIMITS:
        data = (IMAGES / f"{role}.img").read_bytes()
        check.assertEqual(len(data), 128 << 10)
        records[role] = {"bytes": len(data), "sha256": sha(data).hex()}
    return json.dumps(records, indent=2).encode()


def generate() -> None:
    from test_prefix import PREFIX_LAYOUT, pair, wrap_fixture

    MANIFEST.write_bytes(manifest())
    pair(MEDIA, True)
    legacy = SPEC.read_bytes().removesuffix(PREFIX_LAYOUT)
    spec = MARKER + legacy + LAYOUT
    pin = sha(spec)
    SPEC.write_bytes(spec)
    with check.assertRaisesRegex(ValueError, "pair mismatch"):
        install(pin)  # still embeds the old third-line fixture
    wrap_fixture(MEDIA, spec)
    raw = install(pin)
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
    Path("final.plan").write_bytes(raw)


def compare(capture: bytes, pin: bytes, receipt: bytes) -> None:
    from test_prefix import wrap_fixture

    spec = SPEC.read_bytes()
    legacy = spec[len(MARKER) : -len(LAYOUT)]
    old = plan(BOOT, True, GEOMETRY.read_bytes(), canonical(spec))
    with check.assertRaisesRegex(ValueError, "UUID"):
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
    with check.assertRaisesRegex(ValueError, "pair mismatch"):
        returning(capture, pin, receipt)
    SPEC.write_bytes(other)
    with check.assertRaisesRegex(ValueError, "pair mismatch"):
        install(pin)
    SPEC.write_bytes(spec)
    wrap_fixture(MEDIA, spec)
    for path in (BOOT, GEOMETRY, MANIFEST, STOCK, IMAGES / "dtbo.img"):
        data = path.read_bytes()
        path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        with check.assertRaises(ValueError):
            returning(capture, pin, receipt)
        path.write_bytes(data)
    Path("guarded.plan").write_bytes(returning(capture, pin, receipt))


def session(final: bool) -> None:
    # Mirror installer.feed for a single nonzero chunk. Its V1 header and
    # length gate intentionally cannot feed either extended plan.
    raw = Path("final.plan" if final else "guarded.plan").read_bytes()
    data = (BOOT if final else STOCK).read_bytes()
    check.assertEqual(raw[:8], b"FRICOI02" if final else b"FRICOR02")
    check.assertTrue(0 < len(data) < BLOCK)
    check.assertEqual(sha(data), raw[HEADER.size : HEADER.size + 32])
    nonce = os.urandom(32)
    send(0, b"!" + nonce)
    greeting = b"FRICO_INSTALL_V1\n" + sha(raw)
    if read(0, len(greeting)) != greeting:
        sys.exit(4)  # never authorize a different plan
    challenge = read(0, 32)

    def tag(label: bytes) -> bytes:
        return hmac.digest(
            bytes([11]) * 32, label + sha(raw) + nonce + challenge, "sha256"
        )

    check.assertTrue(hmac.compare_digest(read(0, 32), tag(b"hello")))
    send(0, tag(b"write") + data)
    check.assertTrue(hmac.compare_digest(read(0, 32), tag(b"verified")))
    send(0, b".")
    if final:
        Path("completed").write_bytes(sha(raw))


if __name__ == "__main__" and Path("fixture-only").is_file():
    action = sys.argv[1]
    if action == "generate":
        generate()
    elif action == "compare":
        compare(*(bytes.fromhex(value) for value in sys.argv[2:]))
    elif action in ("final", "guarded"):
        try:
            session(action == "final")
        except (EOFError, ConnectionResetError, BrokenPipeError):
            sys.exit(3)
