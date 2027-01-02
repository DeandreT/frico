# SPDX-License-Identifier: MIT
"""Boot-only choices for an existing guarded pair and a published Frame file."""

import argparse
from pathlib import Path

from installer import sha
from provision import Layout
from restore import inspect_selected, measured_media, regular, restore_plan
from state_spec import parse

ORIGINAL = ("original_receipt", "original_mode")
DELIVERED = (
    "original_media",
    "original_root",
    "original_spec_sha256",
    "original_root_sha256",
    "placement",
    "provenance_sha256",
    "root_bytes",
    "root_sha256",
    "root_verity",
    "published_plan_sha256",
    "confirmed_publication",
)


def options(cmd: argparse.ArgumentParser) -> None:
    cmd.add_argument("--selection", choices=("delivered", "original"))
    cmd.add_argument("--original-receipt")
    cmd.add_argument("--original-mode", choices=("canonical", "stock-suffix"))
    cmd.add_argument("--original-media", type=Path)
    cmd.add_argument("--original-root", type=Path)
    cmd.add_argument("--root-bytes", type=int)
    cmd.add_argument("--placement", nargs=6, metavar="DISK:LUN")
    cmd.add_argument(
        "--confirmed-publication",
        action="store_true",
        default=None,
        help="attest separately verified file and writable generation publication",
    )
    for name in (
        "original-spec-sha256",
        "original-root-sha256",
        "provenance-sha256",
        "root-sha256",
        "root-verity",
        "published-plan-sha256",
    ):
        cmd.add_argument("--" + name)


def validate(a: argparse.Namespace) -> None:
    mode = getattr(a, "selection", None)
    if mode is not None and (
        mode not in ("original", "delivered")
        or a.original_mode not in ("canonical", "stock-suffix")
        or (mode == "delivered" and a.confirmed_publication is not True)
    ):
        raise ValueError("invalid selection or missing publication confirmation")
    for group, required in (
        (ORIGINAL, mode is not None),
        (DELIVERED, mode == "delivered"),
    ):
        for name in group:
            if (getattr(a, name, None) is not None) != required:
                raise ValueError(f"missing or conflicting selection input: {name}")


def inspect_pair(
    a: argparse.Namespace, boot: bytes, spec: bytes, target: Layout
) -> None:
    state = parse(spec)
    if (
        sha(spec).hex() != a.state_spec_sha256
        or state.prefix is None
        or state.prefix > target.state_bytes
        or len(boot) % 4096
    ):
        raise ValueError("invalid selected guarded media")
    suffix = a.original_mode == "stock-suffix"
    if a.selection == "original":
        if measured_media(a.media):
            raise ValueError("expected original canonical media")
        restore_plan(
            a.images,
            a.capture_sha256,
            a.media,
            a.original_receipt,
            state_spec_sha256=a.state_spec_sha256,
            root=a.root,
            stock_suffix=suffix,
        )
        return

    import frame_plan
    from frame_wire import Expected

    original = parse(regular(a.original_media / "state.spec", 256))
    if (
        a.selection != "delivered"
        or measured_media(a.original_media)
        or original.identity != state.identity
        or original.prefix != state.prefix
    ):
        raise ValueError("wrong original guarded volume")
    links = tuple((disk, int(lun)) for disk, lun in (s.split(":") for s in a.placement))
    pins = frame_plan.Predecessor(
        a.geometry_sha256,
        a.capture_sha256,
        a.original_spec_sha256,
        a.original_receipt,
        a.original_root_sha256,
        links,
        suffix,
    )
    expected = Expected(
        a.root_bytes, frame_plan._hex(a.root_sha256), frame_plan._hex(a.root_verity)
    )
    candidate = frame_plan.Candidate(frame_plan._hex(a.provenance_sha256), expected)
    # Match the retained publication record to this exact candidate and A.
    # Reconstructing a plan cannot establish that the receiver completed it.
    plan = frame_plan.prepare(
        a.root,
        candidate,
        images=a.images,
        media=a.original_media,
        frame=a.original_root,
        pins=pins,
    )
    if sha(plan).hex() != a.published_plan_sha256:
        raise ValueError("wrong published Frame plan")
    inspect_selected(
        a.media,
        a.root,
        boot,
        spec,
        a.state_spec_sha256,
        expected=(a.root_bytes, a.root_sha256, a.root_verity),
    )
