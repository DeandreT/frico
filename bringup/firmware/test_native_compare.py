# SPDX-License-Identifier: MIT
"""Real staging CLI to native compare-base, using invented firmware and fixture pins."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from functools import partial
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import sys
from typing import Protocol, cast
from unittest import mock

import test_stage

REPO = Path(__file__).resolve().parents[2]
# Only this opt-in firmware suite imports native's fixture builders.
sys.path.insert(0, str(REPO / "native/src"))
try:
    spec = importlib.util.spec_from_file_location(
        "_frico_native_fixture_builders", REPO / "native/tests/fixtures.py"
    )
    assert spec is not None and spec.loader is not None
    _loaded_fixtures = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(_loaded_fixtures)
    from frico_native import build_native_bundle, compare_bundle_to_base
    from frico_native import cli as native_cli
    from frico_native.pins import KernelPinSpec
finally:
    sys.path.remove(str(REPO / "native/src"))


class _NativeFixtures(Protocol):
    def populate_minimal_steamframe_base(self, base_dir: Path) -> Path: ...
    def build_synthetic_kernel_dir(self, kernel_dir: Path) -> KernelPinSpec: ...
    def build_synthetic_target_pkg_dir(
        self, pkg_dir: Path
    ) -> tuple[list[object], Path, str]: ...


fixtures = cast(_NativeFixtures, _loaded_fixtures)

ZAP = "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap"
SQE = "usr/lib/firmware/qcom/a650_sqe.fw"
WIFI_BOARD = "usr/lib/firmware/ath11k/QCA6390/hw2.0/board.bin"
DEVICE_ACDB = "usr/lib/pico4-audio/acdb/device.acdb"


def fingerprint(root: Path) -> dict[Path, tuple[int, int, int, int, str | None]]:
    """Detect changed modes, links, bytes or entries, without following symlinks."""
    state: dict[Path, tuple[int, int, int, int, str | None]] = {}
    for path in (root, *sorted(root.rglob("*"))):
        st = path.lstat()
        material: str | None = None
        if stat.S_ISLNK(st.st_mode):
            material = os.readlink(path)
        elif stat.S_ISREG(st.st_mode):
            material = hashlib.sha256(path.read_bytes()).hexdigest()
        state[path.relative_to(root)] = (
            st.st_mode,
            st.st_uid,
            st.st_gid,
            st.st_mtime_ns,
            material,
        )
    return state


class NativeCompareStageTests(test_stage.StageFixtureCase):
    def native_fixture(self) -> tuple[Path, Path, KernelPinSpec]:
        kernel = self.root / "kernel"
        packages = self.root / "packages"
        bundle = self.root / "native"
        base = fixtures.populate_minimal_steamframe_base(self.root / "offline-base")
        kpin = fixtures.build_synthetic_kernel_dir(kernel)
        selections, sums, sums_sha = fixtures.build_synthetic_target_pkg_dir(packages)
        build_native_bundle(
            kernel_dir=kernel,
            pkg_dir=packages,
            out_dir=bundle,
            sha256sums_path=sums,
            kernel_pin_spec=kpin,
            target_selections_override=selections,
            expected_sha256sums_sha256=sums_sha,
        )
        return base, bundle, kpin

    def compare(
        self,
        base: Path,
        bundle: Path,
        kpin: KernelPinSpec,
        stage: Path | None = None,
        *,
        fmt: str = "json",
    ) -> tuple[int, str, str]:
        args = [
            "compare-base",
            "--bundle",
            str(bundle),
            "--base-dir",
            str(base),
            "--format",
            fmt,
        ]
        if stage is not None:
            args.extend(("--firmware-stage", str(stage)))
        stdout, stderr = io.StringIO(), io.StringIO()
        # The normal command has no such option. The fixture uses the same Python-only
        # kernel pin hook as native's tests and still runs real bundle and target verification.
        with (
            mock.patch.object(
                native_cli,
                "compare_bundle_to_base",
                partial(compare_bundle_to_base, kernel_pin_spec=kpin),
            ),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            rc = native_cli.main(args)
        return rc, stdout.getvalue(), stderr.getvalue()

    def test_real_firmware_stage_to_native_comparison(self) -> None:
        vendor_image = test_stage.vendor_image

        def split_zap(vendor: Path) -> bytes:
            (vendor / "firmware/a650_sqe.fw").write_bytes(
                bytes(4) + (0x095).to_bytes(4, "little")
            )
            (vendor / "firmware/a650_zap.mdt").write_bytes(test_stage.mdt())
            (vendor / "firmware/a650_zap.b00").write_bytes(test_stage.SEGMENT)
            return vendor_image(vendor)

        with mock.patch.object(test_stage, "vendor_image", split_zap):
            ota = self.fixture()
        staged = self.cli(ota, bluetooth=True)
        self.assertEqual(staged.returncode, 0, staged.stderr)
        base, bundle, kpin = self.native_fixture()
        stable = [fingerprint(path) for path in (base, bundle, self.output)]
        ota_before = hashlib.sha256(ota.read_bytes()).digest()
        rc, text, stderr = self.compare(base, bundle, kpin)
        self.assertEqual(rc, 0, stderr)
        self.assertNotIn("firmware_stage", json.loads(text))
        rc, text, stderr = self.compare(base, bundle, kpin, self.output)
        self.assertEqual(rc, 0, stderr + text)
        stage = json.loads(text)["firmware_stage"]
        self.assertTrue(stage["passed"])
        self.assertFalse(stage["hardware_ready"])
        self.assertFalse(stage["authenticity_verified"])
        self.assertEqual(stage["bluetooth"], "included")
        self.assertNotIn(str(self.output), text)
        rc, text, stderr = self.compare(base, bundle, kpin, self.output, fmt="text")
        self.assertEqual(rc, 0, stderr)
        self.assertIn("Private firmware stage: stage_compatible", text)
        self.assertNotIn(str(self.output), text)
        self.assertEqual(
            [fingerprint(path) for path in (base, bundle, self.output)], stable
        )

        optional = self.root / "without-bluetooth"
        staged = self.cli(ota, output=optional)
        self.assertEqual(staged.returncode, 0, staged.stderr)
        rc, text, stderr = self.compare(base, bundle, kpin, optional)
        self.assertEqual(rc, 0, stderr + text)
        self.assertEqual(
            json.loads(text)["firmware_stage"]["bluetooth"], "not_staged_optional"
        )

        def assert_rejected(expected: str) -> None:
            before = [fingerprint(path) for path in (base, bundle, self.output)]
            rc, text, stderr = self.compare(base, bundle, kpin, self.output)
            self.assertEqual(rc, 2, stderr)
            self.assertFalse(json.loads(text)["firmware_stage"]["passed"])
            self.assertIn(expected, text)
            self.assertNotIn(str(self.output), text + stderr)
            self.assertNotIn("private-sentinel", text + stderr)
            self.assertEqual(
                [fingerprint(path) for path in (base, bundle, self.output)], before
            )

        firmware = base / "usr/lib/firmware"
        release = kpin.expected_version_text
        earlier = (f"updates/{release}", "updates", release)
        shadow = "Higher-priority firmware candidate"
        ambiguous = "Potential ath11k API 2 firmware selection ambiguity"
        wifi = "ath11k/QCA6390/hw2.0"

        def candidate(name: str) -> Path:
            path = firmware / name
            path.parent.mkdir(parents=True, exist_ok=True)
            return path

        def accepted(selected: Path | None) -> None:
            rc, text, stderr = self.compare(base, bundle, kpin, selected)
            self.assertEqual(rc, 0, stderr + text)
            if selected is None:
                self.assertNotIn("firmware_stage", json.loads(text))
            else:
                self.assertTrue(json.loads(text)["firmware_stage"]["passed"])

        for prefix in earlier:
            with self.subTest(prefix=prefix):
                override = candidate(f"{prefix}/qcom/a650_sqe.fw")
                override.write_bytes(bytes(4) + (0x096).to_bytes(4, "little"))
                accepted(None)
                assert_rejected(shadow)
                override.unlink()
        for name in (
            "slpi.b00",
            ZAP.removeprefix("usr/lib/firmware/") + ".b00",
            f"{wifi}/amss.bin",
            "qca/htnv20.bin",
        ):
            with self.subTest(name=name):
                override = candidate(f"updates/{name}")
                override.write_bytes(b"private-sentinel")
                assert_rejected(shadow)
                if name.startswith("qca/"):
                    accepted(optional)
                override.unlink()
        for prefix in (*earlier, ""):
            for name in ("firmware-2.bin", "board-2.bin"):
                with self.subTest(prefix=prefix, name=name):
                    alternative = candidate(
                        f"{wifi}/{name}" if not prefix else f"{prefix}/{wifi}/{name}"
                    )
                    alternative.write_bytes(b"private-sentinel")
                    assert_rejected(ambiguous)
                    alternative.unlink()

        # Absolute virtual targets can cross usr-merge into the verified overlay.
        alias = candidate("updates/qcom/a650_sqe.fw")
        alias.symlink_to("/lib/libopenxr_monado.so")
        assert_rejected(shadow)
        alias.unlink()
        # A relative directory alias can select another base file.
        alias = candidate(f"{release}/qca")
        alias.symlink_to("../private-sentinel")
        candidate("private-sentinel/htnv20.bin").write_bytes(b"override")
        assert_rejected(shadow)
        alias.unlink()
        alias = candidate("updates/qcom/a650_sqe.fw")
        alias.symlink_to("/lib/firmware/qcom/a650_gmu.bin")
        assert_rejected(shadow)
        alias.unlink()
        alias.symlink_to("/lib/firmware/qcom/a650_sqe.fw")
        for name in (
            "a650_sqe.fw",
            "updates/a650_gmu.bin",
            "updates/slpir.jsn",
            "updates/qcom/a650_sqe.fw.zst",
            f"{release}/slpi.b00.xz",
            "updates/unrelated.bin",
            "other-release/qcom/a650_sqe.fw",
        ):
            candidate(name).write_bytes(b"unrelated")
        accepted(self.output)
        alias.unlink()

        def check_payload(relative: str, data: bytes, refusal: str | None) -> None:
            path = self.output / relative
            original = path.read_bytes()
            path.write_bytes(data)
            try:
                if refusal is not None:
                    assert_rejected(refusal)
                else:
                    rc, text, stderr = self.compare(base, bundle, kpin, self.output)
                    self.assertEqual(rc, 0, stderr + text)
                    self.assertEqual(json.loads(text)["firmware_stage"], stage)
            finally:
                path.write_bytes(original)

        sqe_error = "Incompatible staged Adreno 650 SQE"
        for word, refusal in (
            (0x094, sqe_error),
            (0x095, None),
            (0x096, None),
            (0xFFFFF094, sqe_error),
            (0x800, None),
        ):
            with self.subTest(word=word):
                check_payload(SQE, bytes(4) + word.to_bytes(4, "little"), refusal)
        # A good word at offset zero or eight cannot rescue a bad second word.
        good = (0x095).to_bytes(4, "little")
        check_payload(SQE, good + bytes(4) + good, sqe_error)
        check_payload(SQE, good + good[:3], sqe_error)
        check_payload(SQE, bytes(4) + good[::-1], sqe_error)
        for length in (262143, 262144, 262145):
            with self.subTest(length=length):
                check_payload(
                    WIFI_BOARD,
                    b"\x7fELF" + bytes(length - 4),
                    "fits the board transfer" if length > 262144 else None,
                )

        for relative, data, expected in (
            (ZAP + ".b00", b"wrong length", "wrong-sized MDT sibling"),
            ("usr/lib/firmware/slpi.b00", None, "Missing or wrong-sized MDT sibling"),
            (DEVICE_ACDB, b"invalid ACDB", "Invalid staged WSA8810 ACDB"),
            (WIFI_BOARD, b"invalid QCA record", "stock API 1 ELF"),
            ("usr/lib/firmware/qca/htnv20.bin", None, "must contain both UART files"),
        ):
            with self.subTest(relative=relative):
                path = self.output / relative
                old = path.read_bytes()
                if data is None:
                    path.unlink()
                else:
                    path.write_bytes(data)
                try:
                    assert_rejected(expected)
                finally:
                    path.write_bytes(old)
                    path.chmod(0o600)

        zap = self.output / (ZAP + ".mdt")
        misplaced = self.output / "usr/lib/firmware/a650_zap.mdt"
        zap.rename(misplaced)
        assert_rejected("Unexpected or misplaced file")
        misplaced.rename(zap)

        conflict = base / WIFI_BOARD
        conflict.parent.mkdir(parents=True, exist_ok=True)
        conflict.write_bytes(b"conflicting base firmware")
        assert_rejected("already exists in the base or overlay")
        conflict.unlink()

        unsafe = self.output / "usr/lib/firmware/slpi.mdt"
        old = unsafe.read_bytes()
        unsafe.unlink()
        unsafe.symlink_to("/private-sentinel")
        assert_rejected("private regular files without links")
        unsafe.unlink()
        unsafe.write_bytes(old)
        unsafe.chmod(0o600)

        self.output.chmod(0o755)
        assert_rejected("mode 0700 directory")
        self.output.chmod(0o700)

        (base / "etc/os-release").write_text(
            "ID=steamos\nVARIANT_ID=steamdeck\n", encoding="ascii"
        )
        assert_rejected("Resolve base or overlay compatibility blockers")
        self.assertEqual(hashlib.sha256(ota.read_bytes()).digest(), ota_before)

        # Without the fixture hook, the CLI must reject the synthetic bundle before stage inspection.
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            rc = native_cli.main(
                [
                    "compare-base",
                    "--bundle",
                    str(bundle),
                    "--base-dir",
                    str(base),
                    "--firmware-stage",
                    str(self.output),
                ]
            )
        self.assertEqual(rc, 2)
        self.assertIn("invalid or unverified bundle", stderr.getvalue())
        self.assertNotIn(str(self.output), stderr.getvalue())
