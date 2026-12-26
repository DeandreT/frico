# SPDX-License-Identifier: MIT
"""Synthetic checks only: no packages, kernel, executable assets or VM."""

import json
from pathlib import Path
import unittest
from unittest.mock import patch

import _standalone_readiness as r


class ReadinessTests(unittest.TestCase):
    def test_evidence_requires_every_ordered_case(self) -> None:
        lines = []
        for case, profile, flags in r.CASES:
            listener = 44 if case == "wrong-peer" else 22
            cause = (
                "battery"
                if case.endswith("-hot")
                else "timeout"
                if case == "timeout"
                else "identity"
            )
            lines.extend(
                [
                    f"FRICO_ARM64_BEGIN {case}",
                    (
                        f"FRICO_ARM64_EVIDENCE supervisor=11 service=22 listener={listener} client=33 "
                        f"uid=1000 loader=1.1.53 profile={profile} flags={flags} "
                        f"ready={int(case == 'ready-hot')} cause={cause} term=1 empty=1"
                    ),
                    f"FRICO_ARM64_CASE {case}",
                ]
            )
        lines.append("FRICO_STANDALONE_GUEST_PASS")
        good = "\n".join(lines)
        r.check_receipts(good)
        for before, after in (
            ("listener=44", "listener=22"),
            ("client=33", "client=22"),
            ("ready=0", "ready=1"),
            ("term=1", "term=0"),
            ("empty=1", "empty=0"),
            ("flags=10", "flags=11"),
            ("loader=1.1.53", "loader=host"),
            ("cause=battery", "cause=identity"),
            ("FRICO_ARM64_CASE missing", ""),
            (
                "FRICO_ARM64_CASE simulated",
                "FRICO_ARM64_CASE simulated\nFRICO_ARM64_CASE simulated",
            ),
        ):
            with self.subTest(before=before), self.assertRaises(ValueError):
                r.check_receipts(good.replace(before, after))

    def test_pinned_stage_snapshot(self) -> None:
        a = r.assets
        wrapper = b'#!/bin/sh\nexec /usr/bin/monado-service "$@"\n'
        supervisor, client = b"supervisor", b"client"
        tree = "1" * 64
        payload: dict[str, bytes] = {
            a.STANDALONE_HELPER_REL: supervisor,
            a.IDENTITY_REL: client,
            r.WRAPPER: wrapper,
        }
        rows = [
            {
                "relative_path": name,
                "source_package": "pico4-session"
                if name == r.WRAPPER
                else "frico_target",
                "kind": "file",
                "mode": "0755",
                "sha256": r.digest(data),
                "size_bytes": len(data),
            }
            for name, data in payload.items()
        ]
        rows.append(
            {"relative_path": a.STANDALONE_UNIT_REL, "sha256": a.STANDALONE_UNIT.sha256}
        )
        doc = json.dumps(
            {
                "upstream_pin": r.UPSTREAM_PIN,
                "packages": [
                    {"pkgname": p, "sha256": r.CURATED_BY_NAME[p].sha256}
                    for p in a.STANDALONE_REQUIRED_PACKAGES
                ],
                "staged_files": rows,
            }
        ).encode()
        result = {
            "verified": True,
            "include_standalone_session": True,
            "manifest_sha256": r.digest(doc),
            "overlay_tree_sha256": tree,
            "xr_contract_validation": {"passed": True},
            "errors": [],
        }

        def read(fd: int, path: str, limit: int) -> bytes:
            return (
                doc
                if path == "manifest.json"
                else payload[path.removeprefix("overlay/")]
            )

        def pin(data: bytes) -> r.assets.AssetIdentity:
            return a.AssetIdentity(r.digest(data), len(data), "aarch64")

        with (
            patch.object(r, "verify_staged_target", return_value=result),
            patch.object(r, "read_confined_regular", side_effect=read),
            patch.object(a, "STANDALONE_RUST", pin(supervisor)),
            patch.object(a, "IDENTITY_CLIENT", pin(client)),
        ):
            args = (
                Path(__file__).parent,
                r.digest(doc),
                tree,
                r.digest(wrapper),
                Path("unused"),
            )
            self.assertEqual(r.read_stage(*args).client, client)
            for path, saved in payload.items():
                payload[path] = saved[:-1] + b"!"
                with self.assertRaises(ValueError):
                    r.read_stage(*args)
                payload[path] = saved
            result["verified"] = False
            with self.assertRaises(ValueError):
                r.read_stage(*args)

    def test_loader_closure_selection(self) -> None:
        with patch.object(
            r, "collect_verified_holo_entries", return_value=([], {})
        ) as extract:
            aliases = r.loader_entries(Path("unused"))
        self.assertEqual(
            {e.path: e.data for e in aliases}, {"lib": b"usr/lib", "bin": b"usr/bin"}
        )
        manifest = extract.call_args.args[0]
        self.assertTrue(extract.call_args.kwargs["enable_xr"])
        self.assertEqual(
            {p.name for p in manifest.packages},
            {"glibc", "bash", "readline", "ncurses"},
        )
        self.assertEqual(
            {p.name for p in manifest.xr_profile.packages},
            {"openxr", "jsoncpp", "gcc-libs"},
        )
        self.assertIn(
            "usr/lib/libdl.so.2", manifest.xr_profile.extra_extract_from_base["glibc"]
        )
