# SPDX-License-Identifier: MIT
"""Offline composition controls; no units, PAM stacks or guest programs run."""

from __future__ import annotations

from contextlib import redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
import unittest
from unittest import mock

from frico_system_gamescope import user_services as users
from frico_system_gamescope.cli import main


class UserServicesTests(unittest.TestCase):
    def test_refuse_unpinned_predecessor_before_collection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            base = work / "base"
            base.mkdir()
            base.chmod(0o755)
            (base / "unexpected").write_bytes(b"extra")
            (work / "inputs").mkdir()
            with (
                mock.patch.object(users, "_collect") as collect,
                self.assertRaises(users.GamescopeVerifyError),
            ):
                users.compose_user_services(base, work / "inputs", work / "out")
            collect.assert_not_called()
            self.assertFalse((work / "out").exists())

    def test_refuse_foreign_layout(self) -> None:
        for frame in (b"", b"[]\nother\n", b"curated_user_service_payload_v1\n"):
            with self.assertRaises(users.GamescopeVerifyError):
                users._decode(frame)


@unittest.skipUnless(
    os.environ.get("FRICO_USER_ARCHIVES"), "requires pinned stock inputs"
)
class StockInputsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.inputs = Path(os.environ["FRICO_USER_ARCHIVES"])
        cls.frame = users._collect(cls.inputs)
        cls.entries, _, _ = users._decode(cls.frame)

    def test_exact_frame_and_refusals(self) -> None:
        self.assertEqual(len(self.entries), 43)
        for frame in (self.frame[:-1], self.frame + b"x", b"x" + self.frame[1:]):
            with self.assertRaises(users.GamescopeVerifyError):
                users._decode(frame)

    def test_missing_and_altered_private_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            inputs = Path(tmp)
            # The fixture directory contains only the five public FOSS originals.
            files = sorted(self.inputs.glob("*.pkg.tar.zst"))
            self.assertEqual(len(files), 5)
            victim = min(files, key=lambda p: p.stat().st_size)
            for path in files:
                if path != victim:
                    shutil.copyfile(path, inputs / path.name)
            with self.assertRaises(users.GamescopeBuildError):
                users._collect(inputs)
            data = bytearray(victim.read_bytes())
            data[-1] ^= 1
            (inputs / victim.name).write_bytes(data)
            with self.assertRaises(users.GamescopeBuildError):
                users._collect(inputs)

    def test_exact_overlap_only(self) -> None:
        records = []
        for path in sorted(users._SHARED):
            record = self.entries[path].to_manifest_record()
            del record["source_pkg"]
            records.append(record)
        for index, record in enumerate(records):
            for key in (
                "mode",
                "linkname" if record["kind"] == "symlink" else "sha256",
            ):
                wrong = records.copy()
                wrong[index] = dict(record, **{key: "wrong"})
                with self.assertRaisesRegex(users.GamescopeVerifyError, "mismatch"):
                    users._plan(wrong, self.entries)
        extra = next(path for path in self.entries if path not in users._SHARED)
        for conflict in (records[1:], [*records, {"path": extra}]):
            with self.assertRaisesRegex(users.GamescopeVerifyError, "exactly"):
                users._plan(conflict, self.entries)

    def test_private_merge_and_readback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            base = work / "source"
            base.mkdir()
            base.chmod(0o755)
            (base / "preserved").write_bytes(b"original")
            fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY)
            try:
                users.client_libraries._stage(
                    fd, {p: self.entries[p] for p in users._SHARED}
                )
            finally:
                os.close(fd)
            before = users._hash_tree_as_composed_base(base)
            out = work / "out"
            inputs = work / "inputs"
            inputs.mkdir()
            with (
                mock.patch.object(users.client_libraries, "_TREE_SHA", before),
                mock.patch.object(users, "_collect", return_value=self.frame),
            ):
                output = io.StringIO()
                with redirect_stdout(output):
                    status = main(
                        [
                            "compose-user-services",
                            "--base-dir",
                            str(base),
                            "--inputs-dir",
                            str(inputs),
                            "--output",
                            str(out),
                            "--format",
                            "json",
                        ]
                    )
                self.assertEqual(status, 0)
                result = json.loads(output.getvalue())
                self.assertEqual(result["added_files_and_links"], 40)
                self.assertEqual(result["source_tree_sha256"], before)
                self.assertEqual(result["base_dir"], str(out / "base"))
                self.assertEqual(list(out.iterdir()), [out / "base"])
                self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE((out / "base").stat().st_mode), 0o755)
                self.assertEqual(
                    users._hash_tree_as_composed_base(out / "base"),
                    result["tree_sha256"],
                )
                self.assertEqual(users._hash_tree_as_composed_base(base), before)
                for rel, entry in self.entries.items():
                    path = out / "base" / rel
                    self.assertEqual(stat.S_IMODE(path.lstat().st_mode), entry.mode)
                    if entry.kind == "symlink":
                        self.assertEqual(os.readlink(path), entry.linkname)
                    else:
                        self.assertEqual(path.read_bytes(), entry.data)
                for bad in (out, base / "out", inputs / "out"):
                    with self.assertRaises(users.safety.GamescopeSafetyError):
                        users.compose_user_services(base, inputs, bad)
                stage = users.client_libraries._stage

                def corrupt(root: int, entries: dict[str, users._LayerEntry]) -> None:
                    stage(root, entries)
                    users.safety.write_confined_new_file(
                        root, "unexpected", b"x", mode=0o644
                    )

                with (
                    mock.patch.object(users.client_libraries, "_stage", corrupt),
                    self.assertRaisesRegex(
                        users.GamescopeVerifyError, "digest mismatch"
                    ),
                ):
                    users.compose_user_services(base, inputs, work / "bad")
                self.assertFalse((work / "bad/base").exists())
                copy = users.safety.copy_merge_no_clobber_confined

                def change_source(source: Path, delta: Path, root: int) -> None:
                    copy(source, delta, root)
                    (source / "preserved").write_bytes(b"modified")

                with (
                    mock.patch.object(
                        users.safety, "copy_merge_no_clobber_confined", change_source
                    ),
                    self.assertRaisesRegex(
                        users.GamescopeVerifyError, "predecessor changed"
                    ),
                ):
                    users.compose_user_services(base, inputs, work / "changed")
                self.assertFalse((work / "changed/base").exists())

    @unittest.skipUnless(
        os.environ.get("FRICO_USER_EXT4_MANIFEST"), "requires verified native assembly"
    )
    def test_verified_native_handoff(self) -> None:
        # Bind this check to the exact manifest read back by verify_native_bundle
        # (check_all_bytes=True), without running a second filesystem verifier.
        raw = Path(os.environ["FRICO_USER_EXT4_MANIFEST"]).read_bytes()
        self.assertEqual(
            hashlib.sha256(raw).hexdigest(),
            os.environ["FRICO_USER_EXT4_MANIFEST_SHA256"],
        )
        manifest = json.loads(raw)
        verification = manifest["verification"]
        for flag in (
            "verified",
            "check_all_bytes",
            "e2fsck_clean",
            "image_sha256_verified",
        ):
            self.assertIs(verification[flag], True)
        self.assertEqual(
            verification["checked_file_bytes"], verification["expected_regular_files"]
        )
        self.assertEqual(
            verification["image_sha256"], manifest["image"]["image_sha256"]
        )
        self.assertEqual(manifest["suid_paths"], [])
        self.assertEqual(
            [item["path"] for item in manifest["overridden_paths"]],
            ["/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so"],
        )
        source = Path(os.environ["FRICO_CLIENT_BASE"])
        base = Path(os.environ["FRICO_USER_BASE"])
        records = users._composed_base_records(source)
        self.assertEqual(
            users._compute_composed_base_tree_sha256(records),
            users.client_libraries._TREE_SHA,
        )
        additions, digest = users._plan(records, self.entries)
        self.assertEqual(len(additions), 40)
        self.assertEqual(users._hash_tree_as_composed_base(base), digest)
        actual = {item["path"]: item for item in manifest["entries"]}
        self.assertEqual(len(actual), len(manifest["entries"]))
        for rel, entry in self.entries.items():
            item = actual["/" + rel]
            self.assertEqual((item["uid"], item["gid"]), (0, 0))
            self.assertEqual(item["kind"], entry.kind)
            self.assertEqual(int(item["mode"], 8), entry.mode)
            if entry.kind == "file":
                self.assertEqual(
                    (item["size"], item["sha256"]), (entry.size, entry.sha256)
                )
            else:
                self.assertEqual(item["linkname"], entry.linkname)
        for path in ("/etc/passwd", "/etc/group"):
            self.assertEqual(
                actual[path]["sha256"],
                hashlib.sha256((source / path[1:]).read_bytes()).hexdigest(),
            )
        self.assertFalse(
            {"/etc/shadow", "/usr/bin/unix_chkpwd", "/etc/pam.d/pico4-session"}
            & actual.keys()
        )
