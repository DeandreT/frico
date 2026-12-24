# SPDX-License-Identifier: MIT
"""Focused offline tests; these fixtures never mount a filesystem or start QEMU."""

from argparse import Namespace
from contextlib import redirect_stderr
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from frico_vm import guest_compose as compose
from frico_vm import guest_compose_btrfs as btrfs


def raw_header():
    """Non-mountable byte pattern just for the bounded superblock gate."""
    data = bytearray(8192)
    struct.pack_into("<I", data, 1024 + 4, 2)
    struct.pack_into("<I", data, 1024 + 24, 2)
    struct.pack_into("<HH", data, 1024 + 56, 0xEF53, 1)
    struct.pack_into("<III", data, 1024 + 92, 0, 0x40, 0)
    return data


def file_record(path, data):
    return {
        "relative_path": path, "kind": "file", "mode": "0644",
        "size_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
    }


class GuestComposeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.disk = self.root / "system.ext4"
        self.data = raw_header()
        self.disk.write_bytes(self.data)

    def args(self, digest=None):
        return Namespace(
            system=self.disk, system_sha256=digest or hashlib.sha256(self.data).hexdigest(),
            work_dir=self.root, bundle_dir=self.root / "bundle", inputs_dir=self.root,
            bundle_manifest_sha256="1" * 64, timeout=5, metadata_fixture=False,
        )

    def test_pin_and_format_fail_before_invoking_any_tool(self):
        with patch.object(compose, "run_bounded") as execute:
            report = compose.run(self.args("0" * 64))
            self.assertEqual(report["error"], "system_pin")
            self.assertTrue(report["system_byte_identical"])
            self.data[1024 + 56:1024 + 58] = b"\0\0"
            self.disk.write_bytes(self.data)
            report = compose.run(self.args())
            self.assertEqual(report["error"], "not_raw_ext4")
            self.assertEqual(report["system_sha256_before"], report["system_sha256_after"])
            self.assertFalse(report["qemu_started"])
            execute.assert_not_called()

    def test_raw_superblock_policy(self):
        with self.disk.open("rb") as stream:
            compose.validate_raw_ext4(stream, len(self.data))
        for offset, raw, reason in (
            (510, b"\x55\xaa", "partitioned_disk"),
            (4096, b"EFI PART", "partitioned_disk"),
            (1024 + 58, b"\0\0", "dirty_ext4"),
            (1024 + 96, struct.pack("<I", 0x44), "dirty_ext4"),
            (1024 + 100, struct.pack("<I", 0x10000), "dirty_ext4"),
            (1024 + 232, struct.pack("<I", 30), "dirty_ext4"),
            (1024 + 96, struct.pack("<I", 0x48), "unsupported_journal"),
            (1024 + 92, struct.pack("<I", 4), "unsupported_journal"),
            (1024 + 4, struct.pack("<I", 1), "unsupported_ext4"),
        ):
            with self.subTest(reason=reason, offset=offset):
                data = self.data.copy()
                data[offset:offset + len(raw)] = raw
                self.disk.write_bytes(data)
                with self.disk.open("rb") as stream, self.assertRaisesRegex(compose.ComposeError, reason):
                    compose.validate_raw_ext4(stream, len(data))

    def test_nonregular_files_and_symlink_ancestors_are_refused(self):
        link = self.root / "link"
        link.symlink_to(self.disk.name)
        args = self.args()
        args.system = link
        self.assertEqual(compose.run(args)["error"], "not_regular_disk")
        alias = self.root / "parent"
        alias.symlink_to(self.root)
        args.system = alias / self.disk.name
        self.assertEqual(compose.run(args)["error"], "disk_open_failed")
        args.system = self.root
        self.assertEqual(compose.run(args)["error"], "not_regular_disk")

    def test_target_snapshot_keeps_directory_order_bytes_mode_and_link(self):
        base = self.root / "overlay"
        folder = base / "usr/bin"
        folder.mkdir(parents=True)
        file = folder / "monado-cli"
        file.write_bytes(b"fixture")
        file.chmod(0o644)
        (folder / "helper").symlink_to("monado-cli")
        records = [
            file_record("usr/bin/monado-cli", b"fixture"),
            {"relative_path": "usr/bin/helper", "kind": "symlink", "mode": "0777", "linkname": "monado-cli"},
        ]
        entries, index, dirs = compose.target_payload(base, records)
        self.assertEqual(dirs, 2)
        self.assertEqual([entry.path for entry in entries],
                         ["target/usr", "target/usr/bin", "target/usr/bin/monado-cli", "target/usr/bin/helper"])
        self.assertEqual((entries[2].data, entries[2].mode), (b"fixture", stat.S_IFREG | 0o644))
        self.assertEqual((entries[3].data, entries[3].mode), (b"monado-cli", stat.S_IFLNK | 0o777))
        self.assertEqual(index.splitlines()[:2], [b"dir\t755\t-\tusr", b"dir\t755\t-\tusr/bin"])
        file.write_bytes(b"changed")
        with self.assertRaisesRegex(compose.ComposeError, "target_changed"):
            compose.target_payload(base, records)
        file.write_bytes(b"fixture")
        file.chmod(0o755)
        with self.assertRaisesRegex(compose.ComposeError, "target_changed"):
            compose.target_payload(base, records)
        file.chmod(0o644)
        (folder / "helper").unlink()
        (folder / "helper").symlink_to("another")
        with self.assertRaisesRegex(compose.ComposeError, "target_changed"):
            compose.target_payload(base, records)
        with self.assertRaisesRegex(compose.ComposeError, "unsupported_target_path"):
            compose.target_payload(base, [file_record("usr/../monado-cli", b"fixture")])

    def test_bundle_requires_independent_pin_and_verified_target_snapshot(self):
        bundle = self.root / "bundle"
        for directory in ("board", "reports", "target/overlay/usr/bin"):
            (bundle / directory).mkdir(parents=True)
        data = b"fixture"
        file = bundle / "target/overlay/usr/bin/monado-cli"
        file.write_bytes(data)
        file.chmod(0o644)
        target = {
            "profile": "default",
            "include_dsp_runtime_helper": True,
            "staged_files": [file_record("usr/bin/monado-cli", data)],
        }
        target_raw = json.dumps(target).encode()
        (bundle / "target/manifest.json").write_bytes(target_raw)
        raw = json.dumps({"target": {"manifest_sha256": hashlib.sha256(target_raw).hexdigest()}}).encode()
        (bundle / "manifest.json").write_bytes(raw)
        expected = hashlib.sha256(raw).hexdigest()
        with patch.object(compose, "_import_frico_native") as native:
            verify = native.return_value.verify_native_bundle
            verified = {
                "verified": True, "board_verified": True, "target_verified": True,
                "manifest_sha256": expected,
            }
            verify.return_value = verified
            with self.assertRaisesRegex(compose.ComposeError, "bundle_pin"):
                compose.checked_bundle(bundle, "0" * 64)
            verify.assert_not_called()
            _, _, leaves, dirs = compose.checked_bundle(bundle, expected)
            self.assertEqual((leaves, dirs), (1, 2))

            def verify_replacement(path):
                self.assertEqual(path, bundle)
                (bundle / "manifest.json").write_bytes(raw + b"\n")
                return verified | {
                    "manifest_sha256": hashlib.sha256(raw + b"\n").hexdigest(),
                }

            verify.side_effect = verify_replacement
            with self.assertRaisesRegex(compose.ComposeError, "^bundle_changed$"):
                compose.checked_bundle(bundle, expected)
            (bundle / "manifest.json").write_bytes(raw)
            verify.side_effect = None
            (bundle / "target/manifest.json").write_bytes(target_raw + b"\n")
            with self.assertRaisesRegex(compose.ComposeError, "target_changed"):
                compose.checked_bundle(bundle, expected)

    def test_btrfs_snapshot_checks_confined_bytes_and_independent_reread(self):
        stage = self.root / "stage"
        overlay = stage / "overlay"
        overlay.mkdir(parents=True)
        leaf = overlay / "fixture"
        leaf.write_bytes(b"contents")
        leaf.chmod(0o644)
        raw = json.dumps({"staged_files": [file_record("fixture", b"contents")]}).encode()
        manifest = stage / "manifest.json"
        manifest.write_bytes(raw)
        expected = hashlib.sha256(raw).hexdigest()
        verify = Mock(return_value={"verified": True, "manifest_sha256": expected})
        verifier = SimpleNamespace(verify_staged_target=verify)
        with patch.object(btrfs, "_import_frico_target", return_value=(None, None, verifier)):
            with self.assertRaisesRegex(compose.ComposeError, "^target_manifest_pin$"):
                btrfs.TargetSnapshot.from_verified_target(stage, "0" * 64)
            with (
                patch.dict(os.environ, {"FRICO_RS_BIN": str(self.root / "absent" / "frico-rs")}),
                self.assertRaisesRegex(compose.ComposeError, "^target_verification$"),
            ):
                btrfs.TargetSnapshot.from_verified_target(stage, expected)
            verify.assert_not_called()
            snapshot = btrfs.TargetSnapshot.from_verified_target(stage, expected)
            self.assertEqual((snapshot.leaves, snapshot.directories), (1, 0))
            self.assertEqual(snapshot.entries[0].data, b"contents")
            verify.assert_called_once_with(stage, expected_manifest_sha256=expected)

            def verify_replacement(path, *, expected_manifest_sha256):
                self.assertEqual((path, expected_manifest_sha256), (stage, expected))
                manifest.write_bytes(raw + b"\n")
                return {
                    "verified": True,
                    "manifest_sha256": hashlib.sha256(raw + b"\n").hexdigest(),
                }

            verify.side_effect = verify_replacement
            with self.assertRaisesRegex(compose.ComposeError, "^target_verification$"):
                btrfs.TargetSnapshot.from_verified_target(stage, expected)
            with manifest.open("r+b") as handle:
                handle.truncate(compose.MAX_RECORD + 1)
            verify.reset_mock()
            with self.assertRaisesRegex(compose.ComposeError, "^input_limit$"):
                btrfs.TargetSnapshot.from_verified_target(stage, expected)
            verify.assert_not_called()

    def test_qemu_uses_the_inherited_read_only_file_not_a_path(self):
        command = compose.qemu_command("qemu-system-aarch64", Path("Image"), Path("initrd"), 8)
        self.assertEqual(command[command.index("-add-fd") + 1], "fd=8,set=1")
        blocks = [json.loads(command[i + 1]) for i, arg in enumerate(command) if arg == "-blockdev"]
        self.assertEqual([node["driver"] for node in blocks], ["file", "raw"])
        self.assertTrue(all(node["read-only"] is True for node in blocks))
        self.assertEqual(blocks[0]["filename"], "/dev/fdset/1")
        self.assertEqual(blocks[1]["file"], blocks[0]["node-name"])
        self.assertEqual(command[command.index("-nic") + 1], "none")
        self.assertNotIn("-virtfs", command)
        self.assertNotIn("systemd", command[command.index("-append") + 1])

    @unittest.skipUnless(shutil.which("awk"), "host awk is required for the script regression")
    def test_guest_mountinfo_awk_accepts_only_read_only_system_first(self):
        script = Path(compose.__file__).with_name("guest_compose_guest.sh").read_text()
        awk = script.split('-v merged="$merged" \'\n', 1)[1].split("\n' /proc/self/mountinfo", 1)[0]
        mountinfo = (
            "10 1 259:0 / /work/system ro,nosuid,nodev,noexec - ext4 /dev/nvme0n1 ro,norecovery\n"
            "11 1 0:1 /target /work/target ro,nosuid,nodev,noexec - rootfs rootfs rw\n"
            "12 1 0:2 / /work/merged ro,nosuid,nodev,noexec - overlay overlay "
            "ro,lowerdir=/work/system:/work/target\n"
        )
        command = ["awk", "-v", "system_mount=/work/system", "-v", "target=/work/target",
                   "-v", "merged=/work/merged", awk]
        for text, expected in (
            (mountinfo, 0),
            (mountinfo.replace("ro,norecovery", "ro"), 1),
            (mountinfo.replace("/work/system:/work/target", "/work/target:/work/system"), 1),
            (mountinfo.replace(":/work/target", ":/work/target,upperdir=/other"), 1),
            (mountinfo.replace("noexec", "exec"), 1),
        ):
            with self.subTest(expected=expected, mountinfo=text):
                result = subprocess.run(command, input=text, text=True, capture_output=True, timeout=3)
                self.assertEqual(result.returncode, expected, result.stderr)

    def test_relative_work_dir_passes_absolute_paths_to_qemu_after_cwd_change(self):
        relative = Path("private-work")
        (self.root / relative).mkdir(mode=0o700)
        args = self.args()
        args.work_dir = relative
        original = Path.cwd()

        def prepare(bundle, pin, inputs, scratch, nonce, metadata):
            self.assertEqual(scratch.parent, self.root / relative)
            return scratch / "Image", scratch / "initrd", 1, 1

        try:
            os.chdir(self.root)
            with (
                patch.object(compose.shutil, "which", side_effect=lambda name: name),
                patch.object(compose, "prepare_bootstrap", side_effect=prepare),
                patch.object(compose, "run_bounded", side_effect=((0, None, b""), (0, None, b""))) as run,
            ):
                result = compose.run(args)
            self.assertTrue(result["qemu_started"])
            qemu = run.call_args_list[1]
            command = qemu.args[0]
            cwd = qemu.kwargs["cwd"]
            self.assertTrue(cwd.is_absolute())
            for flag in ("-kernel", "-initrd"):
                self.assertEqual(Path(command[command.index(flag) + 1]).parent, cwd)
        finally:
            os.chdir(original)

    def test_guest_evidence_requires_expected_counts_nonce_and_poweroff(self):
        nonce = "a" * 32
        mark = f"FRICO_COMPOSE {nonce} ".encode()
        shutdown = mark + b"shutdown\r\n[    1.000000] reboot: Power down\r\n"
        report = compose.guest_evidence(mark + b"pass 12 3 1\n" + shutdown, nonce, 12, 4, True)
        self.assertEqual(report, {
            "guest_result": "pass", "clean_shutdown": True, "target_leaves_checked": 12,
            "system_directories_checked": 3, "lower_and_merge_writes_refused": True,
            "synthetic_metadata_checked": True,
        })
        for failure in ("leaf_overlap", "symlink_ancestor", "structure", "unsupported_lower", "unmount"):
            report = compose.guest_evidence(mark + f"fail {failure}\n".encode() + shutdown, nonce, 12, 4, False)
            self.assertEqual(report["guest_result"], failure)
            self.assertEqual(report["clean_shutdown"], failure != "unmount")
        for invalid in (b"pass 11 3 1", b"pass 12 0 1", b"pass 12 3 0", b"fail untrusted-output"):
            report = compose.guest_evidence(mark + invalid + b"\n" + shutdown, nonce, 12, 4, True)
            self.assertEqual(report["guest_result"], "invalid_evidence")
        self.assertFalse(compose.guest_evidence(mark + b"pass 12 3 1\n", nonce, 12, 4, True)["clean_shutdown"])
        self.assertEqual(compose.guest_evidence(shutdown, "wrong", 12, 4, True)["guest_result"], "incomplete")

    def test_failed_guest_and_timeout_rehash_same_open_disk(self):
        for stop, expected in (("timeout", "qemu_timeout"), (None, "qemu_guest_failed")):
            with (
                self.subTest(stop=stop),
                patch.object(compose.shutil, "which", side_effect=lambda name: name),
                patch.object(compose, "prepare_bootstrap", return_value=(Path("Image"), Path("initrd"), 1, 1)),
                patch.object(compose.secrets, "token_hex", return_value="fake-token"),
                patch.object(compose, "run_bounded", side_effect=(
                    (0, None, b""),
                    (None if stop else 0, stop,
                     b"FRICO_COMPOSE fake-token fail leaf_overlap\nFRICO_COMPOSE fake-token shutdown\nreboot: Power down\n"),
                )) as run,
            ):
                report = compose.run(self.args())
                self.assertEqual(report["error"], expected)
                self.assertTrue(report["system_byte_identical"])
                self.assertEqual(report["clean_shutdown"], stop is None)
                self.assertEqual(report["timed_out"], stop == "timeout")
                e2fsck, qemu = run.call_args_list
                self.assertEqual(e2fsck.kwargs["fd"], qemu.kwargs["fd"])
                self.assertNotIn(str(self.disk), json.dumps(report))

    def test_disk_mutation_after_failed_check_is_reported(self):
        def fail_and_mutate(*args, **kwargs):
            changed = self.data.copy()
            changed[-1] = 42
            self.disk.write_bytes(changed)
            return 4, None, b"untrusted filesystem content and private path"

        with (
            patch.object(compose.shutil, "which", return_value="e2fsck"),
            patch.object(compose, "run_bounded", side_effect=fail_and_mutate),
        ):
            report = compose.run(self.args())
        self.assertFalse(report["system_byte_identical"])
        self.assertEqual(report["error"], "disk_changed")
        self.assertNotEqual(report["system_sha256_before"], report["system_sha256_after"])
        self.assertFalse(report["qemu_started"])
        self.assertNotIn("private path", json.dumps(report))

    def test_cli_has_no_override_for_kernel_loader_or_vm_devices(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            compose.main(["--linkage"])


if __name__ == "__main__":
    unittest.main()
