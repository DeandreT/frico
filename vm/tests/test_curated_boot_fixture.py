# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline unit and stub tests for the curated Btrfs host builder and `foss-compose-boot-v1` driver.

Never executes QEMU, host mounts, or staged guest payloads.
"""

from __future__ import annotations

from contextlib import redirect_stdout
from dataclasses import replace
import fcntl
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import struct
import sys
import tempfile
from time import monotonic
import unittest
from unittest.mock import patch

from frico_vm import curated_boot_driver as driver
from frico_vm import curated_boot_fixture as fixture
from frico_vm.guest_compose import ComposeError
from frico_vm.guest_compose_btrfs import REQUIRED_SEALS, TargetSnapshot, VerifiedVolume
from frico_vm.initramfs import CpioEntry, encode_cpio_newc

from frico._engine import (
    EngineSpec,
    EngineUnavailable,
    _pinned_engine,
    _pinned_installed_system_volume,
    installed_engines,
    require_engine,
    run_engine,
    verify_held_vm_input,
)
from tests.guest_compose_btrfs_fixture import F_ADD_SEALS


def _minimal_static_aarch64_elf(
    tag: bytes = b"stub", *, kind: int = 2, machine: int = 183, dynamic: bool = False
) -> bytes:
    """Construct minimal static ELF64 AArch64 data bytes (never executed)."""
    buf = bytearray(0x400)
    phnum = 2 if dynamic else 1
    buf[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into(
        "<HHIQQQIHHH", buf, 16, kind, machine, 1, 0x40_0100, 64, 0, 0, 64, 56, phnum
    )
    struct.pack_into("<IIQQQQQQ", buf, 64, 1, 5, 0, 0x40_0000, 0, 0x200, 0x200, 0x1000)
    if dynamic:
        struct.pack_into("<IIQQQQQQ", buf, 64 + 56, 3, 4, 0, 0x40_0000, 0, 0x20, 0x20, 1)
    buf[0x300 : 0x300 + len(tag)] = tag
    return bytes(buf)


def _decode_cpio_newc(archive: bytes) -> dict[str, tuple[int, bytes]]:
    entries: dict[str, tuple[int, bytes]] = {}
    offset = 0
    while offset < len(archive):
        header = archive[offset : offset + 110]
        assert header[:6] == b"070701"
        fields = [int(header[i : i + 8], 16) for i in range(6, 110, 8)]
        _, mode, uid, gid, _, _, size, _, _, _, _, namesize, _ = fields
        assert (uid, gid) == (0, 0)
        name = archive[offset + 110 : offset + 110 + namesize - 1].decode("utf-8")
        data_offset = (offset + 110 + namesize + 3) & ~3
        data = archive[data_offset : data_offset + size]
        offset = (data_offset + size + 3) & ~3
        if name == "TRAILER!!!":
            break
        entries[name] = (mode, data)
    return entries


class _StubSealedVolumeMixin(unittest.TestCase):
    """Create a small sealed read-only memfd for offline lease and driver tests."""

    def _make_sealed_memfd(
        self, data: bytes = b"sealed-curated-volume-stub"
    ) -> tuple[int, VerifiedVolume]:
        writer = os.memfd_create("curated-test", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
        self.addCleanup(os.close, writer)
        self.assertEqual(os.write(writer, data), len(data))
        readonly = os.open(f"/proc/self/fd/{writer}", os.O_RDONLY | os.O_CLOEXEC)

        def _close_quiet(fd: int) -> None:
            try:
                os.close(fd)
            except OSError:
                pass

        self.addCleanup(_close_quiet, readonly)
        fcntl.fcntl(writer, F_ADD_SEALS, REQUIRED_SEALS)
        vol = VerifiedVolume(readonly, len(data), hashlib.sha256(data).hexdigest(), 5)
        return writer, vol

    def _mint_test_lease(
        self,
        *,
        volume: VerifiedVolume,
        ttl: float = 60.0,
    ) -> fixture.CuratedFixtureLease:
        target_entries = (
            CpioEntry("target/usr", stat.S_IFDIR | 0o755),
            CpioEntry("target/usr/share", stat.S_IFDIR | 0o755),
            CpioEntry("target/usr/share/pico4", stat.S_IFDIR | 0o755),
            CpioEntry(
                "target/usr/share/pico4/frame-controller-remapping.json",
                stat.S_IFREG | 0o644,
                b"{}",
            ),
        )
        target_index = (
            b"dir\t755\t-\tusr\n"
            b"dir\t755\t-\tusr/share\n"
            b"dir\t755\t-\tusr/share/pico4\n"
            b"file\t644\t44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a\t"
            b"usr/share/pico4/frame-controller-remapping.json\n"
        )
        target_cpio = encode_cpio_newc(list(target_entries))
        foss_root_index = b"frico-system-base-v1\nprofile=pico4-runtime\n"
        snapshot = TargetSnapshot(target_entries, target_index, 1, 3)
        stub_witness = replace(
            fixture.CURATED_BOOT_WITNESS,
            volume_bytes=volume.length,
            foss_root_index_bytes=len(foss_root_index),
            foss_root_index_sha256=hashlib.sha256(foss_root_index).hexdigest(),
            target_index_sha256=hashlib.sha256(target_index).hexdigest(),
            target_cpio_sha256=hashlib.sha256(target_cpio).hexdigest(),
            target_leaves=1,
            target_directories_below_root=3,
        )
        selection = fixture.CuratedFixtureSelection(
            volume=volume,
            target_snapshot=snapshot,
            target_cpio=target_cpio,
            target_index=target_index,
            foss_root_index=foss_root_index,
            witness=stub_witness,
            deadline=monotonic() + ttl,
        )
        with (
            patch.object(fixture, "_VOLUME_BYTES", volume.length),
            patch.object(fixture, "CURATED_BOOT_WITNESS", stub_witness),
        ):
            stamp = fixture._selected_stamp(volume)
        return fixture.CuratedFixtureLease(
            _token=fixture._MINT_TOKEN, selection=selection, stamp=stamp
        )


class EngineTrustAndPinningTests(unittest.TestCase):
    def test_public_engine_spec_preserves_exact_three_members_and_command_limits(
        self,
    ) -> None:
        self.assertEqual(
            [spec.name for spec in EngineSpec],
            ["FRICO_RS", "BOOT_IMAGE", "FIRMWARE_IMAGE"],
        )
        self.assertFalse(hasattr(EngineSpec, "SYSTEM_VOLUME"))
        with self.assertRaises(EngineUnavailable):
            run_engine(
                ["--version"],
                timeout=5.0,
                output_limit=64,
                spec="system-volume",  # type: ignore[arg-type]
            )
        with self.assertRaises(EngineUnavailable):
            run_engine(
                ["artifact", "not-python-v1"],
                timeout=5.0,
                output_limit=64,
                stdout_sink=io.BytesIO(),
            )
        with self.assertRaises(EngineUnavailable):
            verify_held_vm_input(
                "invalid",  # type: ignore[arg-type]
                64,
                "0" * 64,
                iter([b"x" * 64]),
                timeout=5.0,
            )

    def test_poisoned_env_overrides_are_ignored_for_installed_engines_and_selector(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            poisoned_dir = root / "poisoned"
            poisoned_dir.mkdir(mode=0o700)
            for name in (
                "frico-rs",
                "boot-image",
                "firmware-image",
                "system-volume",
                "dsp-runtime",
            ):
                fake = poisoned_dir / name
                fake.write_bytes(b"\x7fELF" + b"\x00" * 60)
                fake.chmod(0o700)

            poisoned_env = {
                "FRICO_RS_BIN": str(poisoned_dir / "frico-rs"),
                "FRICO_BOOT_IMAGE_BIN": str(poisoned_dir / "boot-image"),
                "FRICO_FIRMWARE_IMAGE_BIN": str(poisoned_dir / "firmware-image"),
                "FRICO_SYSTEM_VOLUME_BIN": str(poisoned_dir / "system-volume"),
                "FRICO_DSP_RUNTIME_BIN": str(poisoned_dir / "dsp-runtime"),
            }
            fake_prefix = root / "empty-prefix"
            (fake_prefix / "bin").mkdir(parents=True, mode=0o700)

            with (
                patch.dict(os.environ, poisoned_env),
                patch.object(sys, "prefix", str(fake_prefix)),
            ):
                # Ordinary EngineSpec still honors its override outside installed_engines().
                require_engine(EngineSpec.FRICO_RS)
                require_engine(EngineSpec.BOOT_IMAGE)
                require_engine(EngineSpec.FIRMWARE_IMAGE)

                # Inside installed_engines(), every EngineSpec ignores env overrides.
                with installed_engines():
                    for spec in EngineSpec:
                        with (
                            self.subTest(spec=spec.name),
                            self.assertRaises(EngineUnavailable),
                            _pinned_engine(spec),
                        ):
                            pass

                # Private fixed system-volume binding NEVER honors env overrides even outside installed_engines().
                with (
                    self.assertRaises(EngineUnavailable),
                    _pinned_installed_system_volume(),
                ):
                    pass

    def test_private_system_volume_pinning_checks_executable_trust(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            prefix = Path(tmp)
            bindir = prefix / "bin"
            bindir.mkdir(mode=0o700)
            target = bindir / "system-volume"
            target.write_bytes(b"\x7fELF" + b"\x00" * 60)
            target.chmod(0o500)

            with patch.object(sys, "prefix", str(prefix)):
                with _pinned_installed_system_volume() as fd:
                    self.assertEqual(os.pread(fd, 4, 0), b"\x7fELF")

                # Non-ELF rejected
                target.chmod(0o700)
                target.write_bytes(b"#!/bin/sh\necho bad\n")
                with (
                    self.assertRaises(EngineUnavailable),
                    _pinned_installed_system_volume(),
                ):
                    pass

                # Symlink rejected
                real_elf = prefix / "other-elf"
                real_elf.write_bytes(b"\x7fELF" + b"\x00" * 60)
                real_elf.chmod(0o500)
                target.unlink()
                target.symlink_to(real_elf)
                with (
                    self.assertRaises(EngineUnavailable),
                    _pinned_installed_system_volume(),
                ):
                    pass

                # Group/other writable file or parent directory rejected
                target.unlink()
                target.write_bytes(b"\x7fELF" + b"\x00" * 60)
                target.chmod(0o775)
                with (
                    self.assertRaises(EngineUnavailable),
                    _pinned_installed_system_volume(),
                ):
                    pass
                target.chmod(0o500)
                bindir.chmod(0o777)
                try:
                    with (
                        self.assertRaises(EngineUnavailable),
                        _pinned_installed_system_volume(),
                    ):
                        pass
                finally:
                    bindir.chmod(0o700)


class CuratedFixtureLeaseTests(_StubSealedVolumeMixin):
    def test_distinct_user_facing_error_codes_and_messages(self) -> None:
        codes: tuple[fixture.FixtureCode, ...] = (
            "fixture_invalid",
            "fixture_substituted",
            "fixture_mismatched",
            "fixture_collision",
            "fixture_expired",
            "fixture_inputs",
            "fixture_tool_failed",
        )
        messages = {fixture.FixtureError(code).user_message for code in codes}
        self.assertEqual(len(messages), len(codes))
        for code in codes:
            err = fixture.FixtureError(code)
            self.assertEqual(err.code, code)
            self.assertEqual(str(err), err.user_message)

    def test_stale_outer_manifest_hash_removed_from_trusted_identities(self) -> None:
        stale = "7cb3c029"
        self.assertFalse(hasattr(fixture.CURATED_BOOT_WITNESS, "target_context_manifest_pin_sha256"))
        self.assertEqual(
            fixture.CURATED_BOOT_WITNESS.target_tree_sha256,
            "aa6cb2f533ec53ddc663ff2ccefefe5febefb81d1b0fb975b0f59da015a044d8",
        )
        repo = Path(__file__).resolve().parents[2]
        for rel in (
            "vm/frico_vm/curated_boot_fixture.py",
            "vm/frico_vm/curated_boot_driver.py",
            "rust/artifact-integrity/src/curated_boot.rs",
            "rust/src/curated_boot.rs",
        ):
            self.assertNotIn(stale, (repo / rel).read_text(encoding="utf-8"), rel)

    def test_unminted_forged_lease_and_arbitrary_objects_are_rejected(self) -> None:
        _, volume = self._make_sealed_memfd()
        lease = self._mint_test_lease(volume=volume)
        assert lease._selection is not None
        with self.assertRaises(fixture.FixtureError) as ctx:
            fixture.CuratedFixtureLease(
                _token=object(), selection=lease._selection, stamp=lease._stamp
            )
        self.assertEqual(ctx.exception.code, "fixture_invalid")

        for forged in (
            None,
            volume,
            {"manifest_sha256": "a" * 64, "image_sha256": volume.sha256},
            volume.sha256,
            Path("/tmp/fake.img"),
        ):
            with self.assertRaises(fixture.FixtureError) as ctx:
                fixture.require_curated_fixture_lease(forged)
            self.assertEqual(ctx.exception.code, "fixture_invalid")

            boot_report = driver.boot_curated_fixture(
                lease=forged,  # type: ignore[arg-type]
                kernel_gzip=Path("/nonexistent"),
                work_dir=Path("/nonexistent"),
            )
            self.assertFalse(boot_report["passed"])
            self.assertEqual(boot_report["error"], "fixture_invalid")
            self.assertFalse(boot_report["qemu_started"])

    def test_single_use_and_expiry_and_substitution_distinction(self) -> None:
        _, volume = self._make_sealed_memfd()
        lease = self._mint_test_lease(volume=volume, ttl=60.0)
        assert lease._selection is not None
        stub_witness = lease._selection.witness

        with (
            patch.object(fixture, "_VOLUME_BYTES", volume.length),
            patch.object(fixture, "CURATED_BOOT_WITNESS", stub_witness),
        ):
            with lease.borrow() as borrowed:
                self.assertEqual(borrowed.volume.sha256, volume.sha256)
            with self.assertRaises(fixture.FixtureError) as ctx, lease.borrow():
                pass
            self.assertEqual(ctx.exception.code, "fixture_expired")

            expired = self._mint_test_lease(volume=volume, ttl=-1.0)
            with self.assertRaises(fixture.FixtureError) as ctx:
                fixture.require_curated_fixture_lease(expired)
            self.assertEqual(ctx.exception.code, "fixture_expired")
            with self.assertRaises(fixture.FixtureError) as ctx, expired.borrow():
                pass
            self.assertEqual(ctx.exception.code, "fixture_expired")

            bad_digest = replace(volume, sha256="0" * 64)
            with self.assertRaises(fixture.FixtureError) as ctx:
                fixture._selected_stamp(bad_digest)
            self.assertEqual(ctx.exception.code, "fixture_mismatched")

            unsealed = os.memfd_create("unsealed", os.MFD_CLOEXEC)
            self.addCleanup(os.close, unsealed)
            os.write(unsealed, b"sealed-curated-volume-stub")
            ro_unsealed = os.open(
                f"/proc/self/fd/{unsealed}", os.O_RDONLY | os.O_CLOEXEC
            )
            self.addCleanup(os.close, ro_unsealed)
            with self.assertRaises(fixture.FixtureError) as ctx:
                fixture._selected_stamp(replace(volume, fd=ro_unsealed))
            self.assertEqual(ctx.exception.code, "fixture_substituted")

    def test_prepare_rejects_symlink_packages_and_non_private_work_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_pkgs = root / "pkgs"
            real_pkgs.mkdir(mode=0o700)
            link_pkgs = root / "pkgs-link"
            link_pkgs.symlink_to(real_pkgs)
            work = root / "work"
            work.mkdir(mode=0o700)
            with (
                self.assertRaises(fixture.FixtureError) as ctx,
                fixture.prepare_curated_fixture(packages=link_pkgs, work_dir=work),
            ):
                pass
            self.assertEqual(ctx.exception.code, "fixture_invalid")

            public_work = root / "public-work"
            public_work.mkdir(mode=0o755)
            public_work.chmod(0o755)
            with (
                self.assertRaises(fixture.FixtureError) as ctx,
                fixture.prepare_curated_fixture(
                    packages=real_pkgs, work_dir=public_work
                ),
            ):
                pass
            self.assertEqual(ctx.exception.code, "fixture_invalid")

    def test_guest_source_bundle_pin_accepts_reviewed_tree_and_rejects_tampered(
        self,
    ) -> None:
        driver.verify_guest_source_bundle()
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp)
            (bad / "vm/compose-boot-init").mkdir(parents=True)
            (bad / "vm/compose-boot-init/Cargo.toml").write_text("tampered")
            with self.assertRaises(fixture.FixtureError) as ctx:
                driver.verify_guest_source_bundle(bad)
            self.assertEqual(ctx.exception.code, "fixture_mismatched")


class CuratedBootDriverOfflineStubTests(_StubSealedVolumeMixin):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.work = self.root / "work"
        self.work.mkdir(mode=0o700)
        self.work.chmod(0o700)

        self.init_bytes = _minimal_static_aarch64_elf(b"compose-boot-init")
        self.witness_bytes = _minimal_static_aarch64_elf(b"compose-boot-witness")
        self.init_path = self.root / "compose-boot-init"
        self.witness_path = self.root / "compose-boot-witness"
        self.init_path.write_bytes(self.init_bytes)
        self.witness_path.write_bytes(self.witness_bytes)
        self.init_sha = hashlib.sha256(self.init_bytes).hexdigest()
        self.witness_sha = hashlib.sha256(self.witness_bytes).hexdigest()
        self.artifacts = driver._TrustedBootArtifacts(
            init_elf=self.init_path,
            init_sha256=self.init_sha,
            witness_elf=self.witness_path,
            witness_sha256=self.witness_sha,
            pins_sha256="b" * 64,
        )
        self.kernel_gz = self.root / "phoenix-7.2-15-Image.gz"
        self.kernel_gz.write_bytes(b"stub-kernel-gz")

    @staticmethod
    def _stub_kernel_unpack(_src: Path, dest: Path) -> None:
        dest.write_bytes(b"stub-decompressed-kernel")

    def _run_stub_boot(
        self,
        *,
        console_builder: object,
        rc: int | None = 0,
        stop: str | None = None,
        artifacts: driver._TrustedBootArtifacts | None = None,
        kernel_unpacker: object = None,
        mutate_volume_during_run: bool = False,
        ttl: float = 60.0,
        include_boot_services: bool = False,
    ) -> tuple[driver.CuratedBootReport, list[str], dict[str, tuple[int, bytes]]]:
        _, volume = self._make_sealed_memfd()
        lease = self._mint_test_lease(volume=volume, ttl=ttl)
        assert lease._selection is not None
        stub_witness = lease._selection.witness
        captured_cmd: list[str] = []
        captured_cpio: dict[str, tuple[int, bytes]] = {}
        selected_artifacts = artifacts or self.artifacts

        def fake_runner(
            command: list[str], fd: int, _cwd: Path, _timeout: int
        ) -> tuple[int | None, str | None, bytes]:
            captured_cmd.extend(command)
            initrd_path = Path(command[command.index("-initrd") + 1])
            captured_cpio.update(
                _decode_cpio_newc(gzip.decompress(initrd_path.read_bytes()))
            )
            nonce = captured_cpio["boot-nonce"][1].decode("ascii").strip()
            ctx = driver._expected_boot_context(
                nonce=nonce,
                volume_sha256=volume.sha256,
                witness_sha256=selected_artifacts.witness_sha256,
            )
            if mutate_volume_during_run:
                os.close(volume.fd)
            assert callable(console_builder)
            console = console_builder(nonce, ctx)
            assert isinstance(console, bytes)
            return rc, stop, console

        with (
            patch.object(fixture, "_VOLUME_BYTES", volume.length),
            patch.object(fixture, "CURATED_BOOT_WITNESS", stub_witness),
            patch.object(driver, "CURATED_BOOT_WITNESS", stub_witness),
        ):
            report = driver._run_curated_boot(
                lease=lease,
                kernel_gzip=self.kernel_gz,
                work_dir=self.work,
                artifacts_builder=lambda _sel, _scratch: selected_artifacts,
                runner=fake_runner,
                kernel_unpacker=kernel_unpacker or self._stub_kernel_unpack,  # type: ignore[arg-type]
                include_boot_services=include_boot_services,
            )
        return report, captured_cmd, captured_cpio

    def test_expected_boot_context_uses_path_independent_target_tree_line_7(
        self,
    ) -> None:
        nonce = "0123456789abcdef" * 2
        vol = "a" * 64
        wit = "b" * 64
        observed = driver._expected_boot_context(
            nonce=nonce, volume_sha256=vol, witness_sha256=wit
        )
        expected = hashlib.sha256(
            (
                f"foss-compose-boot-v1\n{nonce}\n1073741824\n5\n{vol}\n"
                f"{fixture.CURATED_BOOT_WITNESS.foss_root_index_sha256}\n"
                f"{fixture.CURATED_BOOT_WITNESS.target_tree_sha256}\n"
                f"{fixture.CURATED_BOOT_WITNESS.target_index_sha256}\n{wit}\n"
            ).encode("ascii")
        ).hexdigest()
        self.assertEqual(observed, expected)

    def test_stub_boot_pass_verifies_initramfs_qemu_argv_evidence_and_before_after_fd(
        self,
    ) -> None:
        report, cmd, cpio = self._run_stub_boot(
            console_builder=lambda n, c: (
                f"FRICO_COMPOSE_BOOT {n} handoff {c}\n"
                f"FRICO_COMPOSE_BOOT {n} pass {c}\n"
                "[    2.500000] reboot: Power down\n"
            ).encode("ascii")
        )
        self.assertTrue(report["passed"], report)
        self.assertTrue(report["effective_systemd_pid1"])
        self.assertTrue(report["qemu_started"])
        self.assertTrue(report["clean_shutdown"])
        self.assertTrue(report["volume_byte_identical"])
        self.assertEqual(report["guest_result"], "pass")
        self.assertEqual(
            report["target_tree_sha256"],
            fixture.CURATED_BOOT_WITNESS.target_tree_sha256,
        )
        self.assertTrue(report["lower_read_only"])
        self.assertEqual(report["writable_layer"], "ram_tmpfs")
        self.assertFalse(report["network_enabled"])
        self.assertFalse(report["target_activation_allowed"])

        self.assertEqual(cmd[cmd.index("-machine") + 1], "virt,gic-version=3")
        self.assertEqual(cmd[cmd.index("-nic") + 1], "none")
        self.assertIn("-nodefaults", cmd)
        self.assertIn("-no-reboot", cmd)
        self.assertEqual(cmd[cmd.index("-append") + 1], driver.KERNEL_CMDLINE)
        self.assertEqual(cmd.count("-add-fd"), 1)

        for required_dir in ("dev", "proc", "sys", "work", "target"):
            self.assertEqual(cpio[required_dir][0], stat.S_IFDIR | 0o755)
        self.assertEqual(cpio["dev/console"][0], stat.S_IFCHR | 0o600)
        self.assertEqual(cpio["init"], (stat.S_IFREG | 0o755, self.init_bytes))
        self.assertEqual(
            cpio["boot-witness"], (stat.S_IFREG | 0o400, self.witness_bytes)
        )
        self.assertEqual(cpio["boot-nonce"][0], stat.S_IFREG | 0o400)
        self.assertEqual(len(cpio["boot-nonce"][1]), 33)
        self.assertEqual(
            cpio["boot-nonce"][1].decode("ascii").strip(), report["nonce"]
        )
        self.assertTrue(
            cpio["foss-root-index"][1].startswith(
                b"frico-system-base-v1\nprofile=pico4-runtime\n"
            )
        )
        self.assertNotIn("boot-services", cpio)
        self.assertNotIn("services_verified", report)
        self.assertNotIn("services_checks", report)
        self.assertIn("target/usr/share/pico4/frame-controller-remapping.json", cpio)

    def test_boot_services_initramfs_digest_evidence_and_verified_reporting(
        self,
    ) -> None:
        def expected_svc_digest(ctx: str) -> str:
            preimage = (
                f"foss-compose-services-v1\n{ctx}\nsysusers\nldconfig\n"
                "dbus-broker\nlogind\nsystemd1-architecture\nlogin1-idle-hint\n"
                "target-loader\n"
            ).encode("ascii")
            return hashlib.sha256(preimage).hexdigest()

        report, cmd, cpio = self._run_stub_boot(
            include_boot_services=True,
            console_builder=lambda n, c: (
                f"FRICO_COMPOSE_BOOT {n} handoff {c}\n"
                f"FRICO_COMPOSE_BOOT {n} services {expected_svc_digest(c)}\n"
                f"FRICO_COMPOSE_BOOT {n} pass {c}\n"
                "[    3.200000] reboot: Power down\n"
            ).encode("ascii"),
        )
        self.assertTrue(report["passed"], report)
        self.assertTrue(report["effective_systemd_pid1"])
        self.assertTrue(report["clean_shutdown"])
        self.assertTrue(report["volume_byte_identical"])
        self.assertEqual(report["guest_result"], "pass")
        self.assertEqual(report["services_protocol"], "foss-compose-services-v1")
        self.assertEqual(
            report["services_digest_sha256"],
            expected_svc_digest(report["context_sha256"]),
        )
        self.assertTrue(report["services_verified"])
        self.assertTrue(report["core_services_verified"])
        self.assertTrue(report["system_bus_properties_verified"])
        self.assertTrue(report["target_loader_verified"])
        self.assertEqual(
            report["services_checks"],
            {
                "sysusers": True,
                "ldconfig": True,
                "dbus_broker": True,
                "logind": True,
                "systemd1_architecture": True,
                "login1_idle_hint": True,
                "target_loader": True,
            },
        )
        # Fixed QEMU argv and exact /boot-services initramfs entry only.
        self.assertEqual(cmd[cmd.index("-append") + 1], driver.KERNEL_CMDLINE)
        self.assertEqual(cmd[cmd.index("-nic") + 1], "none")
        self.assertEqual(
            cpio["boot-services"],
            (stat.S_IFREG | 0o400, b"foss-compose-services-v1\n"),
        )
        self.assertEqual(
            set(cpio.keys()),
            {
                "dev",
                "proc",
                "sys",
                "work",
                "target",
                "dev/console",
                "init",
                "boot-witness",
                "boot-nonce",
                "boot-services",
                "target-index",
                "foss-root-index",
                "target/usr",
                "target/usr/share",
                "target/usr/share/pico4",
                "target/usr/share/pico4/frame-controller-remapping.json",
            },
        )

    def test_boot_services_rejects_downgrade_cross_mode_and_tampering(
        self,
    ) -> None:
        def svc(ctx: str) -> str:
            return driver._expected_boot_services_digest(context_sha256=ctx)

        # Cross-mode confusion: minimal boot rejects a console with a services marker.
        cross_mode, _, cpio_min = self._run_stub_boot(
            include_boot_services=False,
            console_builder=lambda n, c: (
                f"FRICO_COMPOSE_BOOT {n} handoff {c}\n"
                f"FRICO_COMPOSE_BOOT {n} services {svc(c)}\n"
                f"FRICO_COMPOSE_BOOT {n} pass {c}\n"
                "reboot: Power down\n"
            ).encode("ascii"),
        )
        self.assertNotIn("boot-services", cpio_min)
        self.assertFalse(cross_mode["passed"])
        self.assertFalse(cross_mode["effective_systemd_pid1"])
        self.assertEqual(cross_mode["error"], "boot_invalid_evidence")
        self.assertNotIn("services_verified", cross_mode)

        # Downgrade, bad digest, ordering, duplicate, prefix-polluted, incomplete, fail, unclean shutdown.
        cases = (
            (
                "downgrade_missing_services",
                lambda n, c: (
                    f"FRICO_COMPOSE_BOOT {n} handoff {c}\n"
                    f"FRICO_COMPOSE_BOOT {n} pass {c}\n"
                    "reboot: Power down\n"
                ).encode("ascii"),
                "boot_invalid_evidence",
            ),
            (
                "context_used_as_services_digest",
                lambda n, c: (
                    f"FRICO_COMPOSE_BOOT {n} handoff {c}\n"
                    f"FRICO_COMPOSE_BOOT {n} services {c}\n"
                    f"FRICO_COMPOSE_BOOT {n} pass {c}\n"
                    "reboot: Power down\n"
                ).encode("ascii"),
                "boot_context_mismatch",
            ),
            (
                "services_before_handoff",
                lambda n, c: (
                    f"FRICO_COMPOSE_BOOT {n} services {svc(c)}\n"
                    f"FRICO_COMPOSE_BOOT {n} handoff {c}\n"
                    f"FRICO_COMPOSE_BOOT {n} pass {c}\n"
                    "reboot: Power down\n"
                ).encode("ascii"),
                "boot_invalid_evidence",
            ),
            (
                "services_after_pass",
                lambda n, c: (
                    f"FRICO_COMPOSE_BOOT {n} handoff {c}\n"
                    f"FRICO_COMPOSE_BOOT {n} pass {c}\n"
                    f"FRICO_COMPOSE_BOOT {n} services {svc(c)}\n"
                    "reboot: Power down\n"
                ).encode("ascii"),
                "boot_invalid_evidence",
            ),
            (
                "duplicate_services",
                lambda n, c: (
                    f"FRICO_COMPOSE_BOOT {n} handoff {c}\n"
                    f"FRICO_COMPOSE_BOOT {n} services {svc(c)}\n"
                    f"FRICO_COMPOSE_BOOT {n} services {svc(c)}\n"
                    f"FRICO_COMPOSE_BOOT {n} pass {c}\n"
                    "reboot: Power down\n"
                ).encode("ascii"),
                "boot_invalid_evidence",
            ),
            (
                "prefix_polluted_services_line",
                lambda n, c: (
                    f"FRICO_COMPOSE_BOOT {n} handoff {c}\n"
                    f"[  1.0] FRICO_COMPOSE_BOOT {n} services {svc(c)}\n"
                    f"FRICO_COMPOSE_BOOT {n} pass {c}\n"
                    "reboot: Power down\n"
                ).encode("ascii"),
                "boot_invalid_evidence",
            ),
            (
                "missing_pass_after_services",
                lambda n, c: (
                    f"FRICO_COMPOSE_BOOT {n} handoff {c}\n"
                    f"FRICO_COMPOSE_BOOT {n} services {svc(c)}\n"
                    "reboot: Power down\n"
                ).encode("ascii"),
                "boot_incomplete",
            ),
            (
                "unclean_shutdown_after_services",
                lambda n, c: (
                    f"FRICO_COMPOSE_BOOT {n} handoff {c}\n"
                    f"FRICO_COMPOSE_BOOT {n} services {svc(c)}\n"
                    f"FRICO_COMPOSE_BOOT {n} pass {c}\n"
                ).encode("ascii"),
                "boot_unclean_shutdown",
            ),
            (
                "guest_fail_token",
                lambda n, c: (
                    f"FRICO_COMPOSE_BOOT {n} handoff {c}\n"
                    f"FRICO_COMPOSE_BOOT {n} fail logind\n"
                    "reboot: Power down\n"
                ).encode("ascii"),
                "boot_guest_failed",
            ),
        )
        for label, builder, expected in cases:
            with self.subTest(case=label):
                rep, _, _ = self._run_stub_boot(
                    include_boot_services=True, console_builder=builder
                )
                self.assertFalse(rep["passed"])
                self.assertFalse(rep["effective_systemd_pid1"])
                self.assertFalse(rep["services_verified"])
                self.assertFalse(rep["core_services_verified"])
                self.assertFalse(rep["system_bus_properties_verified"])
                self.assertFalse(rep["target_loader_verified"])
                self.assertFalse(any(rep["services_checks"].values()))
                self.assertEqual(rep["error"], expected)
                self.assertTrue(rep["volume_byte_identical"])

        # Volume tampering during a passing boot-services console MUST clear all service flags.
        tampered, _, _ = self._run_stub_boot(
            include_boot_services=True,
            console_builder=lambda n, c: (
                f"FRICO_COMPOSE_BOOT {n} handoff {c}\n"
                f"FRICO_COMPOSE_BOOT {n} services {svc(c)}\n"
                f"FRICO_COMPOSE_BOOT {n} pass {c}\n"
                "reboot: Power down\n"
            ).encode("ascii"),
            mutate_volume_during_run=True,
        )
        self.assertFalse(tampered["passed"])
        self.assertFalse(tampered["volume_byte_identical"])
        self.assertFalse(tampered["services_verified"])
        self.assertFalse(tampered["core_services_verified"])
        self.assertFalse(tampered["system_bus_properties_verified"])
        self.assertFalse(tampered["target_loader_verified"])
        self.assertFalse(any(tampered["services_checks"].values()))
        self.assertEqual(tampered["error"], "fixture_substituted")

        # Reserved /boot-services path cannot be smuggled via target_snapshot.
        _, volume = self._make_sealed_memfd()
        lease = self._mint_test_lease(volume=volume)
        assert lease._selection is not None
        smuggled_entries = (
            *lease._selection.target_snapshot.entries,
            CpioEntry("boot-services", stat.S_IFREG | 0o400, b"foss-compose-services-v1\n"),
        )
        smuggled_cpio = encode_cpio_newc(list(smuggled_entries))
        smuggled_witness = replace(
            lease._selection.witness,
            target_cpio_sha256=hashlib.sha256(smuggled_cpio).hexdigest(),
        )
        smuggled_sel = replace(
            lease._selection,
            target_snapshot=replace(
                lease._selection.target_snapshot, entries=smuggled_entries
            ),
            target_cpio=smuggled_cpio,
            witness=smuggled_witness,
        )
        with (
            patch.object(driver, "CURATED_BOOT_WITNESS", smuggled_witness),
            self.assertRaises(fixture.FixtureError) as ctx,
        ):
            driver.assemble_curated_boot_initramfs(
                smuggled_sel,
                init_elf=self.init_bytes,
                witness_elf=self.witness_bytes,
                nonce="a" * 32,
                output=self.work / "smuggled.cpio.gz",
                include_boot_services=False,
            )
        self.assertEqual(ctx.exception.code, "fixture_invalid")

    def test_stub_boot_rejects_bad_evidence_and_timeouts_and_tampered_inputs(
        self,
    ) -> None:
        cases = (
            (
                "context_mismatch",
                lambda n, _c: (
                    f"FRICO_COMPOSE_BOOT {n} handoff {'0' * 64}\n"
                    f"FRICO_COMPOSE_BOOT {n} pass {'0' * 64}\n"
                    "reboot: Power down\n"
                ).encode(),
                "boot_context_mismatch",
            ),
            (
                "guest_fail",
                lambda n, c: (
                    f"FRICO_COMPOSE_BOOT {n} handoff {c}\n"
                    f"FRICO_COMPOSE_BOOT {n} fail witness_missing\n"
                    "reboot: Power down\n"
                ).encode(),
                "boot_guest_failed",
            ),
            (
                "incomplete",
                lambda n, c: (
                    f"FRICO_COMPOSE_BOOT {n} handoff {c}\nreboot: Power down\n"
                ).encode(),
                "boot_incomplete",
            ),
            (
                "pass_before_handoff",
                lambda n, c: (
                    f"FRICO_COMPOSE_BOOT {n} pass {c}\n"
                    f"FRICO_COMPOSE_BOOT {n} handoff {c}\n"
                    "reboot: Power down\n"
                ).encode(),
                "boot_invalid_evidence",
            ),
            (
                "spoofed_extra_line",
                lambda n, c: (
                    f"FRICO_COMPOSE_BOOT {n} handoff {c}\n"
                    f"FRICO_COMPOSE_BOOT {n} pass {c}\n"
                    f"FRICO_COMPOSE_BOOT {n} pass {c}\n"
                    "reboot: Power down\n"
                ).encode(),
                "boot_invalid_evidence",
            ),
            (
                "unclean_shutdown",
                lambda n, c: (
                    f"FRICO_COMPOSE_BOOT {n} handoff {c}\n"
                    f"FRICO_COMPOSE_BOOT {n} pass {c}\n"
                ).encode(),
                "boot_unclean_shutdown",
            ),
        )
        for label, builder, expected in cases:
            with self.subTest(case=label):
                report, _, _ = self._run_stub_boot(console_builder=builder)
                self.assertFalse(report["passed"])
                self.assertFalse(report["effective_systemd_pid1"])
                self.assertEqual(report["error"], expected)
                self.assertTrue(report["volume_byte_identical"])

        timed_out, _, _ = self._run_stub_boot(
            console_builder=lambda _n, _c: b"", rc=None, stop="timeout"
        )
        self.assertFalse(timed_out["passed"])
        self.assertTrue(timed_out["timed_out"])
        self.assertEqual(timed_out["error"], "boot_timeout")

        bad_init = replace(self.artifacts, init_sha256="0" * 64)
        mismatch, _, _ = self._run_stub_boot(
            console_builder=lambda _n, _c: b"", artifacts=bad_init
        )
        self.assertFalse(mismatch["passed"])
        self.assertFalse(mismatch["qemu_started"])
        self.assertEqual(mismatch["error"], "fixture_mismatched")

        dyn_path = self.root / "dyn-witness"
        dyn_bytes = _minimal_static_aarch64_elf(b"dyn", dynamic=True)
        dyn_path.write_bytes(dyn_bytes)
        dyn_artifacts = replace(
            self.artifacts,
            witness_elf=dyn_path,
            witness_sha256=hashlib.sha256(dyn_bytes).hexdigest(),
        )
        bad_elf, _, _ = self._run_stub_boot(
            console_builder=lambda _n, _c: b"", artifacts=dyn_artifacts
        )
        self.assertFalse(bad_elf["passed"])
        self.assertFalse(bad_elf["qemu_started"])
        self.assertEqual(bad_elf["error"], "fixture_invalid")

        def bad_kernel(_src: Path, _dest: Path) -> None:
            raise ComposeError("kernel_pin")

        bad_kern, _, _ = self._run_stub_boot(
            console_builder=lambda _n, _c: b"", kernel_unpacker=bad_kernel
        )
        self.assertFalse(bad_kern["passed"])
        self.assertFalse(bad_kern["qemu_started"])
        self.assertEqual(bad_kern["error"], "fixture_mismatched")

        tampered, _, _ = self._run_stub_boot(
            console_builder=lambda n, c: (
                f"FRICO_COMPOSE_BOOT {n} handoff {c}\n"
                f"FRICO_COMPOSE_BOOT {n} pass {c}\n"
                "reboot: Power down\n"
            ).encode("ascii"),
            mutate_volume_during_run=True,
        )
        self.assertFalse(tampered["passed"])
        self.assertFalse(tampered["volume_byte_identical"])
        self.assertEqual(tampered["error"], "fixture_substituted")

        expired, _, _ = self._run_stub_boot(
            console_builder=lambda _n, _c: b"", ttl=-1.0
        )
        self.assertFalse(expired["passed"])
        self.assertFalse(expired["qemu_started"])
        self.assertEqual(expired["error"], "fixture_expired")

    def test_write_compose_boot_pins_formats_authoritative_four_lines_via_rust(
        self,
    ) -> None:
        _, volume = self._make_sealed_memfd()
        vol_1gib = replace(volume, length=1024 * 1024 * 1024)
        lease = self._mint_test_lease(volume=volume)
        assert lease._selection is not None
        sel_1gib = replace(lease._selection, volume=vol_1gib)
        pins_file = self.work / "compose-boot.pins"
        out, pins_sha = driver.write_compose_boot_pins(
            sel_1gib, witness_sha256=self.witness_sha, output=pins_file
        )
        self.assertEqual(out, pins_file.absolute())
        self.assertEqual(stat.S_IMODE(pins_file.stat().st_mode), 0o400)
        raw = pins_file.read_bytes()
        self.assertEqual(len(raw), 205)
        self.assertEqual(hashlib.sha256(raw).hexdigest(), pins_sha)
        self.assertEqual(
            raw.decode("ascii"),
            f"foss-compose-boot-v1\nvolume_length={1024**3}\n"
            f"volume_sha256={volume.sha256}\nwitness_sha256={self.witness_sha}\n",
        )
        with self.assertRaises(fixture.FixtureError) as ctx:
            driver.write_compose_boot_pins(
                lease._selection,
                witness_sha256=self.witness_sha,
                output=self.work / "bad.pins",
            )
        self.assertEqual(ctx.exception.code, "fixture_mismatched")

    def test_cli_fixed_arguments_reachability_and_refusal_of_arbitrary_flags(
        self,
    ) -> None:
        # Forbidden caller switches must always be rejected with exit code 2.
        for bad_argv in (
            ["verify", "--packages", str(self.root), "--work-dir", str(self.work), "--profile", "custom"],
            ["verify", "--packages", str(self.root), "--work-dir", str(self.work), "--manifest", "fake.json"],
            ["boot", "--packages", str(self.root), "--kernel-gzip", str(self.kernel_gz), "--work-dir", str(self.work), "--image", "owner.img"],
            ["boot", "--packages", str(self.root), "--kernel-gzip", str(self.kernel_gz), "--work-dir", str(self.work), "--cmdline", "init=/bin/sh"],
            ["boot", "--packages", str(self.root), "--kernel-gzip", str(self.kernel_gz), "--work-dir", str(self.work), "--unit", "owner.target"],
            ["boot", "--packages", str(self.root), "--kernel-gzip", str(self.kernel_gz), "--work-dir", str(self.work), "--init", "/tmp/init"],
            ["boot-services", "--packages", str(self.root), "--kernel-gzip", str(self.kernel_gz), "--work-dir", str(self.work), "--image", "owner.img"],
            ["boot-services", "--packages", str(self.root), "--kernel-gzip", str(self.kernel_gz), "--work-dir", str(self.work), "--cmdline", "init=/bin/sh"],
            ["boot-services", "--packages", str(self.root), "--kernel-gzip", str(self.kernel_gz), "--work-dir", str(self.work), "--unit", "owner.target"],
            ["boot-services", "--packages", str(self.root), "--kernel-gzip", str(self.kernel_gz), "--work-dir", str(self.work), "--services", "custom"],
            ["boot-services", "--packages", str(self.root), "--kernel-gzip", str(self.kernel_gz), "--work-dir", str(self.work), "--profile", "custom"],
            ["exec", "/bin/sh"],
        ):
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = driver.main(bad_argv)
            self.assertEqual(rc, 2, bad_argv)
            data = json.loads(buf.getvalue())
            self.assertFalse(data["passed"])
            self.assertEqual(data["error"], "fixture_invalid")

        fake_receipt = fixture.CuratedFixtureReceipt(
            volume_sha256="c" * 64,
            volume_bytes=1024**3,
            subvolid=5,
            witness=fixture.CURATED_BOOT_WITNESS,
            before_and_after_verified=True,
            guest_booted=False,
            host_mounted=False,
            lower_read_only=True,
            writable_layer="ram_tmpfs",
        )
        buf = io.StringIO()
        with (
            patch.object(driver, "verify_curated_fixture", return_value=fake_receipt),
            redirect_stdout(buf),
        ):
            rc = driver.main(
                ["verify", "--packages", str(self.root), "--work-dir", str(self.work)]
            )
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertTrue(parsed["passed"])
        self.assertEqual(
            parsed["target_tree_sha256"],
            fixture.CURATED_BOOT_WITNESS.target_tree_sha256,
        )
        self.assertNotIn("7cb3c029", buf.getvalue())

        # Verify CLI dispatch reaches boot_curated_services_fixture and preserves boot separately.
        _, volume = self._make_sealed_memfd()
        lease_svc = self._mint_test_lease(volume=volume)
        fake_svc_report = driver._empty_boot_report(include_boot_services=True)
        fake_svc_report.update(
            passed=True,
            qemu_started=True,
            clean_shutdown=True,
            volume_byte_identical=True,
            effective_systemd_pid1=True,
            services_verified=True,
            core_services_verified=True,
            system_bus_properties_verified=True,
            target_loader_verified=True,
            services_checks=driver._services_checks(True),
        )
        buf = io.StringIO()
        with (
            patch.object(driver, "prepare_curated_fixture") as prep,
            patch.object(
                driver, "boot_curated_services_fixture", return_value=fake_svc_report
            ) as run_svc,
            redirect_stdout(buf),
        ):
            prep.return_value.__enter__.return_value = lease_svc
            rc = driver.main(
                [
                    "boot-services",
                    "--packages",
                    str(self.root),
                    "--kernel-gzip",
                    str(self.kernel_gz),
                    "--work-dir",
                    str(self.work),
                    "--timeout",
                    "180",
                ]
            )
        self.assertEqual(rc, 0)
        run_svc.assert_called_once()
        svc_parsed = json.loads(buf.getvalue())
        self.assertTrue(svc_parsed["passed"])
        self.assertTrue(svc_parsed["services_verified"])
        self.assertTrue(svc_parsed["core_services_verified"])
        self.assertTrue(svc_parsed["system_bus_properties_verified"])
        self.assertTrue(svc_parsed["target_loader_verified"])
        self.assertEqual(
            set(svc_parsed["services_checks"].keys()),
            {
                "sysusers",
                "ldconfig",
                "dbus_broker",
                "logind",
                "systemd1_architecture",
                "login1_idle_hint",
                "target_loader",
            },
        )

        # CLI failure path in boot-services must keep every service flag False.
        buf = io.StringIO()
        with (
            patch.object(
                driver,
                "prepare_curated_fixture",
                side_effect=fixture.FixtureError("fixture_inputs"),
            ),
            redirect_stdout(buf),
        ):
            rc = driver.main(
                [
                    "boot-services",
                    "--packages",
                    str(self.root),
                    "--kernel-gzip",
                    str(self.kernel_gz),
                    "--work-dir",
                    str(self.work),
                ]
            )
        self.assertEqual(rc, 2)
        fail_parsed = json.loads(buf.getvalue())
        self.assertFalse(fail_parsed["passed"])
        self.assertEqual(fail_parsed["error"], "fixture_inputs")
        self.assertFalse(fail_parsed["services_verified"])
        self.assertFalse(fail_parsed["core_services_verified"])
        self.assertFalse(fail_parsed["system_bus_properties_verified"])
        self.assertFalse(fail_parsed["target_loader_verified"])
        self.assertFalse(any(fail_parsed["services_checks"].values()))

        # CLI minimal boot remains distinct from boot-services.
        fake_min_report = driver._empty_boot_report(include_boot_services=False)
        fake_min_report.update(
            passed=True,
            qemu_started=True,
            clean_shutdown=True,
            volume_byte_identical=True,
            effective_systemd_pid1=True,
        )
        buf = io.StringIO()
        with (
            patch.object(driver, "prepare_curated_fixture") as prep,
            patch.object(
                driver, "boot_curated_fixture", return_value=fake_min_report
            ) as run_min,
            redirect_stdout(buf),
        ):
            prep.return_value.__enter__.return_value = lease_svc
            rc = driver.main(
                [
                    "boot",
                    "--packages",
                    str(self.root),
                    "--kernel-gzip",
                    str(self.kernel_gz),
                    "--work-dir",
                    str(self.work),
                ]
            )
        self.assertEqual(rc, 0)
        run_min.assert_called_once()
        min_parsed = json.loads(buf.getvalue())
        self.assertTrue(min_parsed["passed"])
        self.assertNotIn("services_verified", min_parsed)
        self.assertNotIn("services_checks", min_parsed)

    def test_existing_inspection_path_remains_noexec(self) -> None:
        mounts_rs = Path(__file__).resolve().parents[1] / "compose-init/src/mounts.rs"
        text = mounts_rs.read_text(encoding="utf-8")
        self.assertIn("MS_NOEXEC", text)
        self.assertIn("MS_RDONLY", text)


if __name__ == "__main__":
    unittest.main()
