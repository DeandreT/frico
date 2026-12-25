# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline tests for the opt-in `foss-compose-user-services-v1` host path (#241)."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import ExitStack, redirect_stdout
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
from typing import Any
import unittest
from unittest.mock import patch

from frico_vm import curated_boot_driver as driver
from frico_vm import curated_boot_fixture as fixture
from frico_vm import curated_boot_user_services as user

from tests.curated_boot_test_stubs import (
    _decode_cpio_newc,
    _fixture_installed_frico_rs,
    _minimal_static_aarch64_elf,
    _StubSealedVolumeMixin,
)

_ARCHIVES_ENV = "FRICO_USER_SERVICE_TEST_ARCHIVES_DIR"
_FAKE_PAYLOAD = b"fixed-user-service-payload-stub\n" * 7
_USER_KEYS = {"boot-services", "boot-user-services", "user-service-payload"}


def _services_digest(ctx: str) -> str:
    return hashlib.sha256(
        (
            f"foss-compose-services-v1\n{ctx}\nsysusers\nldconfig\ndbus-broker\nlogind\n"
            "systemd1-architecture\nlogin1-idle-hint\ntarget-loader\n"
        ).encode("ascii")
    ).hexdigest()


def _user_digest(ctx: str) -> str:
    """Independent Python recomputation of the 12-line user-services preimage."""
    return hashlib.sha256(
        (
            f"foss-compose-user-services-v1\n{ctx}\n{_services_digest(ctx)}\n"
            f"{user.USER_SERVICE_PAYLOAD_SHA256}\n{user.USER_SERVICE_SPEC_SHA256}\n"
            "user-payload\nuser-account\nuser-pam-session\nuser-manager\n"
            "user-cgroup-delegation\nuser-bus\nuser-service\n"
        ).encode("ascii")
    ).hexdigest()


def _console(nonce: str, *lines: tuple[str, str]) -> bytes:
    body = "".join(
        f"FRICO_COMPOSE_BOOT {nonce} {phase} {value}\n" for phase, value in lines
    )
    return f"[    0.1] Booting\n{body}[    9.9] reboot: Power down\n".encode("ascii")


def _good(n: str, c: str) -> bytes:
    return _console(
        n,
        ("handoff", c),
        ("services", _services_digest(c)),
        ("user-services", _user_digest(c)),
        ("pass", c),
    )


def _stub_kernel(_src: Path, dest: Path) -> None:
    dest.write_bytes(b"kernel")


class UserServicesDriverStubTests(_StubSealedVolumeMixin):
    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        stack = ExitStack()
        cls.addClassCleanup(stack.close)
        stack.enter_context(_fixture_installed_frico_rs())

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.work = self.root / "work"
        self.work.mkdir(mode=0o700)
        self.kernel_gz = self.root / "phoenix-7.2-15-Image.gz"
        self.kernel_gz.write_bytes(b"stub-kernel-gz")
        paths = []
        for name in ("compose-boot-init", "compose-boot-witness"):
            raw = _minimal_static_aarch64_elf(name.encode("ascii"))
            path = self.root / name
            path.write_bytes(raw)
            paths.append((path, hashlib.sha256(raw).hexdigest()))
        self.artifacts = driver._TrustedBootArtifacts(
            init_elf=paths[0][0],
            init_sha256=paths[0][1],
            witness_elf=paths[1][0],
            witness_sha256=paths[1][1],
            pins_sha256="b" * 64,
        )
        fake_sha = hashlib.sha256(_FAKE_PAYLOAD).hexdigest()
        for name, value in (
            ("USER_SERVICE_PAYLOAD_BYTES", len(_FAKE_PAYLOAD)),
            ("USER_SERVICE_PAYLOAD_SHA256", fake_sha),
        ):
            patcher = patch.object(driver, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def _boot(
        self,
        console_builder: Callable[[str, str], bytes],
        *,
        payload: bytes | None = _FAKE_PAYLOAD,
        services: bool = True,
    ) -> tuple[driver.CuratedBootReport, dict[str, tuple[int, bytes]], list[bool]]:
        _, volume = self._make_sealed_memfd()
        lease = self._mint_test_lease(volume=volume)
        assert lease._selection is not None
        stub_witness = lease._selection.witness
        cpio: dict[str, tuple[int, bytes]] = {}
        started: list[bool] = []

        def runner(
            command: list[str], _fd: int, _cwd: Path, _timeout: int
        ) -> tuple[int | None, str | None, bytes]:
            started.append(True)
            initrd = Path(command[command.index("-initrd") + 1])
            cpio.update(_decode_cpio_newc(gzip.decompress(initrd.read_bytes())))
            nonce = cpio["boot-nonce"][1].decode("ascii").strip()
            ctx = driver._expected_boot_context(
                nonce=nonce,
                volume_sha256=volume.sha256,
                witness_sha256=self.artifacts.witness_sha256,
            )
            return 0, None, console_builder(nonce, ctx)

        with (
            patch(
                "frico_vm.curated_boot_qemu._check_qemu_binary",
                return_value="/usr/bin/qemu-system-aarch64",
            ),
            patch.object(fixture, "_VOLUME_BYTES", volume.length),
            patch.object(fixture, "CURATED_BOOT_WITNESS", stub_witness),
            patch.object(driver, "CURATED_BOOT_WITNESS", stub_witness),
        ):
            report = driver._run_curated_boot(
                lease=lease,
                kernel_gzip=self.kernel_gz,
                work_dir=self.work,
                artifacts_builder=lambda _sel, _scratch: self.artifacts,
                runner=runner,
                kernel_unpacker=_stub_kernel,
                include_boot_services=services,
                user_service_payload=payload,
            )
        return report, cpio, started

    def test_user_services_pass_stages_fixed_entries_and_binds_digest(self) -> None:
        report, cpio, _ = self._boot(_good)
        self.assertTrue(report["passed"], report)
        self.assertTrue(report["clean_shutdown"])
        self.assertTrue(report["volume_byte_identical"])
        self.assertTrue(report["services_verified"])
        self.assertTrue(report["user_services_verified"])
        self.assertEqual(
            report["user_services_protocol"], "foss-compose-user-services-v1"
        )
        self.assertEqual(
            report["user_services_digest_sha256"],
            _user_digest(report["context_sha256"]),
        )
        self.assertEqual(
            report["user_service_spec_sha256"],
            "582f7de2d20f87ac747f84d70f2c3fc09cbdd070cd2124c6fbbdbc9ff4d9f1cb",
        )
        self.assertTrue(all(report["user_services_checks"].values()))
        self.assertEqual(len(report["user_services_checks"]), 7)
        self.assertEqual(
            cpio["boot-services"], (stat.S_IFREG | 0o400, b"foss-compose-services-v1\n")
        )
        self.assertEqual(
            cpio["boot-user-services"],
            (stat.S_IFREG | 0o400, b"foss-compose-user-services-v1\n"),
        )
        self.assertEqual(
            cpio["user-service-payload"], (stat.S_IFREG | 0o400, _FAKE_PAYLOAD)
        )
        # Report carries identities only, never payload bytes or paths.
        self.assertNotIn(_FAKE_PAYLOAD.decode("ascii")[:20], json.dumps(report))

    def test_user_services_refuses_downgrade_swaps_guest_failure_and_bad_payload(
        self,
    ) -> None:
        def services_only(n: str, c: str) -> bytes:
            return _console(
                n, ("handoff", c), ("services", _services_digest(c)), ("pass", c)
            )

        def swapped(n: str, c: str) -> bytes:
            return _console(
                n,
                ("handoff", c),
                ("user-services", _user_digest(c)),
                ("services", _services_digest(c)),
                ("pass", c),
            )

        def wrong_digest(n: str, c: str) -> bytes:
            return _console(
                n,
                ("handoff", c),
                ("services", _services_digest(c)),
                ("user-services", _services_digest(c)),
                ("pass", c),
            )

        def guest_failed(n: str, c: str) -> bytes:
            return _console(
                n,
                ("handoff", c),
                ("services", _services_digest(c)),
                ("fail", "usr_bus"),
            )

        for builder, code in (
            (services_only, "boot_invalid_evidence"),
            (swapped, "boot_invalid_evidence"),
            (wrong_digest, "boot_context_mismatch"),
            (guest_failed, "boot_guest_failed"),
        ):
            report, _, _ = self._boot(builder)
            self.assertFalse(report["passed"])
            self.assertEqual(report["error"], code)
            self.assertFalse(report["user_services_verified"])
            self.assertFalse(any(report["user_services_checks"].values()))
        self.assertEqual(report["guest_result"], "fail:usr_bus")

        # A user-services console never satisfies the services mode, which
        # never stages the user marker or payload.
        report, cpio, _ = self._boot(_good, payload=None)
        self.assertEqual(report["error"], "boot_invalid_evidence")
        self.assertNotIn("user_services_verified", report)
        self.assertTrue(
            cpio and not ({"boot-user-services", "user-service-payload"} & cpio.keys())
        )
        report, cpio, _ = self._boot(_good, payload=None, services=False)
        self.assertEqual(report["error"], "boot_invalid_evidence")
        self.assertFalse(_USER_KEYS & cpio.keys())

        # Substituted or unpaired payloads fail before QEMU starts.
        for payload, services in (
            (_FAKE_PAYLOAD + b"x", True),
            (_FAKE_PAYLOAD[::-1], True),
            (_FAKE_PAYLOAD, False),
        ):
            report, _, started = self._boot(_good, payload=payload, services=services)
            self.assertEqual(report["error"], "fixture_user_service_inputs")
            self.assertFalse(report["qemu_started"])
            self.assertEqual(started, [])

    def test_user_services_rejects_unexpected_user_mode_markers(self) -> None:
        for extra in (
            b"FRICO_USER_GRAPHICS ",
            b"FRICO_USER_XR ",
            b"FRICO_USER_AUDIO ",
            b"FRICO_USER_AV ",
        ):
            with self.subTest(extra=extra):
                report, _, _ = self._boot(
                    lambda n, c, marker=extra: _good(n, c) + marker + b"x\n"
                )
                self.assertFalse(report["passed"])
                self.assertEqual(report["error"], "boot_invalid_evidence")


class UserServicePayloadAndCliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        stack = ExitStack()
        cls.addClassCleanup(stack.close)
        stack.enter_context(_fixture_installed_frico_rs())

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_payload_collection_refuses_relative_symlink_missing_and_empty_dirs(
        self,
    ) -> None:
        all_codes: tuple[fixture.FixtureCode, ...] = (
            "fixture_invalid",
            "fixture_substituted",
            "fixture_mismatched",
            "fixture_collision",
            "fixture_expired",
            "fixture_inputs",
            "fixture_tool_failed",
            "fixture_user_service_inputs",
        )
        messages = {fixture.FixtureError(c).user_message for c in all_codes}
        self.assertEqual(len(messages), len(all_codes))

        empty = self.root / "empty"
        empty.mkdir(mode=0o700)
        link = self.root / "link"
        link.symlink_to(empty)
        for candidate in (Path("relative"), link, self.root / "missing", empty):
            with self.assertRaises(fixture.FixtureError) as caught:
                user.collect_user_service_payload(candidate)
            self.assertEqual(caught.exception.code, "fixture_user_service_inputs")

    @unittest.skipUnless(os.environ.get(_ARCHIVES_ENV), f"requires {_ARCHIVES_ENV}")
    def test_real_archives_yield_frozen_payload_and_tamper_is_refused(self) -> None:
        source = Path(os.environ[_ARCHIVES_ENV])
        with patch.dict(
            os.environ,
            {
                "FRICO_RS_BIN": "/nonexistent/poison-frico-rs",
                "FRICO_SYSTEM_VOLUME_BIN": "/nonexistent/poison-sysvol",
            },
        ):
            payload = user.collect_user_service_payload(source)
        self.assertEqual(len(payload), user.USER_SERVICE_PAYLOAD_BYTES)
        self.assertEqual(
            hashlib.sha256(payload).hexdigest(), user.USER_SERVICE_PAYLOAD_SHA256
        )
        copy = self.root / "copy"
        copy.mkdir(mode=0o700)
        for item in source.iterdir():
            shutil.copyfile(item, copy / item.name)
        # Group/world-writable archive directory is refused.
        copy.chmod(0o777)
        try:
            with self.assertRaises(fixture.FixtureError) as caught:
                user.collect_user_service_payload(copy)
            self.assertEqual(caught.exception.code, "fixture_user_service_inputs")
        finally:
            copy.chmod(0o700)
        victim = copy / "pambase-20250719-1-any.pkg.tar.zst"
        victim.write_bytes(victim.read_bytes()[:-1] + b"\0")
        with self.assertRaises(fixture.FixtureError) as caught:
            user.collect_user_service_payload(copy)
        self.assertEqual(caught.exception.code, "fixture_user_service_inputs")
        victim.unlink()
        with self.assertRaises(fixture.FixtureError) as caught:
            user.collect_user_service_payload(copy)
        self.assertEqual(caught.exception.code, "fixture_user_service_inputs")

    def _cli(self, argv: list[str]) -> tuple[int, dict[str, Any]]:
        out = io.StringIO()
        with redirect_stdout(out):
            rc = driver.main(argv)
        return rc, json.loads(out.getvalue())

    def test_cli_requires_fixed_user_mode_inputs_and_refuses_them_elsewhere(
        self,
    ) -> None:
        common = [
            "--packages",
            str(self.root),
            "--kernel-gzip",
            str(self.root / "k"),
            "--work-dir",
            str(self.root),
        ]
        rc, body = self._cli(["boot-user-services", *common])
        self.assertEqual((rc, body["error"]), (2, "fixture_invalid"))
        rc, body = self._cli(
            ["boot-services", *common, "--user-service-packages", str(self.root)]
        )
        self.assertEqual((rc, body["error"]), (2, "fixture_invalid"))
        rc, body = self._cli(
            [
                "verify",
                "--packages",
                str(self.root),
                "--work-dir",
                str(self.root),
                "--user-service-packages",
                str(self.root),
            ]
        )
        self.assertEqual((rc, body["error"]), (2, "fixture_invalid"))
        with patch.object(driver, "prepare_curated_fixture") as prepare:
            rc, body = self._cli(
                [
                    "boot-user-services",
                    *common,
                    "--user-service-packages",
                    str(self.root / "missing"),
                ]
            )
        prepare.assert_not_called()
        self.assertEqual((rc, body["error"]), (2, "fixture_user_service_inputs"))
        self.assertFalse(body["passed"])
        self.assertFalse(body["qemu_started"])
        self.assertFalse(body["user_services_verified"])
        self.assertFalse(body["services_verified"])


if __name__ == "__main__":
    unittest.main()
