# SPDX-License-Identifier: MIT
"""Unit tests for the Phoenix PR_SET_COMPAT_INPUT / evdev ABI diagnostic."""

from __future__ import annotations

from dataclasses import replace
import gzip
import hashlib
from pathlib import Path
import struct
import tempfile
import unittest

from frico_vm.compat_input import (
    KERNEL_PROFILE,
    CompatInputError,
    PhaseMeasurement,
    _validate_init_elf,
    build_probe_initramfs,
    classify_phases,
    format_human_summary,
    parse_console_report,
    prepare_pinned_phoenix_image,
)
from frico_vm.manifest import load_manifest

_NONCE = "0123456789abcdef0123456789abcdef"


def _phase_line(
    name: str,
    *,
    set_ret: str = "0",
    set_errno: str = "NONE",
    get_ret: int = 0,
    get_errno: str = "NONE",
    expected: str = "1:304:1,3:0:1234,0:0:0",
    short_read16_ret: int = -1,
    short_read16_errno: str = "EINVAL",
    bulk_read_bytes: int = 72,
    raw_bytes: int = 72,
    event_abi: str = "native24",
    as24_count: int = 3,
    as24_rem: int = 0,
    as24: str = "1:304:1,3:0:1234,0:0:0",
    as16_count: int = 4,
    as16_rem: int = 8,
    as16: str = "12345:1:0,1:304:1,0:0:0,0:0:0",
    write16_ret: int = -1,
    write16_errno: str = "EINVAL",
    write24_ret: int = 24,
    write24_errno: str = "NONE",
    ff44_ret: int = -1,
    ff44_errno: str = "EFAULT",
    ff44_id: int = -1,
    ff48_ret: int = 0,
    ff48_errno: str = "NONE",
    ff48_id: int = 0,
    mask4_ret: int = -1,
    mask4_errno: str = "EINVAL",
    mask8_ret: int = 0,
    mask8_errno: str = "NONE",
) -> str:
    return (
        f"FRICO_COMPAT_INPUT {_NONCE} phase name={name} "
        f"set_ret={set_ret} set_errno={set_errno} "
        f"get_ret={get_ret} get_errno={get_errno} "
        f"expected={expected} "
        f"short_read16_ret={short_read16_ret} short_read16_errno={short_read16_errno} "
        f"bulk_read_bytes={bulk_read_bytes} raw_bytes={raw_bytes} event_abi={event_abi} "
        f"as24_count={as24_count} as24_rem={as24_rem} as24={as24} "
        f"as16_count={as16_count} as16_rem={as16_rem} as16={as16} "
        f"write16_ret={write16_ret} write16_errno={write16_errno} "
        f"write24_ret={write24_ret} write24_errno={write24_errno} "
        f"ff44_ret={ff44_ret} ff44_errno={ff44_errno} ff44_id={ff44_id} "
        f"ff48_ret={ff48_ret} ff48_errno={ff48_errno} ff48_id={ff48_id} "
        f"mask4_ret={mask4_ret} mask4_errno={mask4_errno} "
        f"mask8_ret={mask8_ret} mask8_errno={mask8_errno}"
    )


def _sample_console(
    phases: list[str],
    *,
    verdict: str,
    release: str = "7.2.0-pico4",
    include_poweroff: bool = True,
    extra_lines: list[str] | None = None,
) -> str:
    lines = [
        f"FRICO_COMPAT_INPUT {_NONCE} kernel sys=Linux release={release} machine=aarch64 version=#1_SMP",
        (
            f"FRICO_COMPAT_INPUT {_NONCE} device sysname=input0 event=event0 "
            "name=frico-compat-input-probe id=0006:1234:5678:0001 "
            "clock_mono_ret=0 clock_mono_errno=NONE "
            "eviocgbit0_ret=8 eviocgbit0_errno=NONE "
            "producer_prctl_get=0 producer_prctl_errno=NONE"
        ),
        *phases,
        *(extra_lines or []),
        f"FRICO_COMPAT_INPUT {_NONCE} summary verdict={verdict} uinput_ff_uploads=3 uinput_ff_erases=3 uinput_ff_playbacks=3",
        f"FRICO_COMPAT_INPUT {_NONCE} shutdown",
    ]
    if include_poweroff:
        lines.append("[    1.234567] reboot: Power down")
    return "\n".join(lines) + "\n"


class CompatInputTests(unittest.TestCase):
    def setUp(self) -> None:
        self.kernel_spec = load_manifest().select_kernel(KERNEL_PROFILE)

    def test_parses_accepted_noop_verdict(self) -> None:
        console = _sample_console(
            [
                _phase_line("disabled_initial", set_ret="skip", get_ret=0),
                _phase_line(
                    "enabled",
                    set_ret="0",
                    get_ret=1,
                    expected="1:304:0,3:0:-4321,0:0:0",
                    as24="1:304:0,3:0:-4321,0:0:0",
                ),
                _phase_line(
                    "disabled_restored",
                    set_ret="0",
                    get_ret=0,
                    expected="1:304:1,3:0:2468,0:0:0",
                    as24="1:304:1,3:0:2468,0:0:0",
                ),
            ],
            verdict="accepted_noop",
        )
        report = parse_console_report(
            console,
            nonce=_NONCE,
            kernel_spec=self.kernel_spec,
            qemu_exit_code=0,
            timed_out=False,
            truncated=False,
        )
        self.assertEqual(report.verdict, "accepted_noop")
        self.assertEqual(report.phases[1].set_ret, "0")
        self.assertEqual(report.phases[1].get_ret, 1)
        self.assertEqual(report.phases[1].event_abi, "native24")
        self.assertEqual(report.phases[1].ff44_errno, "EFAULT")
        self.assertEqual(report.phases[1].ff48_ret, 0)
        summary = format_human_summary(report)
        self.assertIn("verdict=accepted_noop", summary)
        self.assertIn("phase=enabled", summary)

    def test_parses_effective_verdict(self) -> None:
        console = _sample_console(
            [
                _phase_line("disabled_initial", set_ret="skip", get_ret=0),
                _phase_line(
                    "enabled",
                    set_ret="0",
                    get_ret=1,
                    expected="1:304:0,3:0:-4321,0:0:0",
                    short_read16_ret=16,
                    short_read16_errno="NONE",
                    bulk_read_bytes=32,
                    raw_bytes=48,
                    event_abi="compat16",
                    as24_count=2,
                    as24_rem=0,
                    as24="0:0:0,0:0:0",
                    as16_count=3,
                    as16_rem=0,
                    as16="1:304:0,3:0:-4321,0:0:0",
                    write16_ret=16,
                    write16_errno="NONE",
                    write24_ret=16,
                    write24_errno="NONE",
                    ff44_ret=0,
                    ff44_errno="NONE",
                    ff44_id=0,
                    ff48_ret=-1,
                    ff48_errno="EFAULT",
                    ff48_id=-1,
                    mask4_ret=0,
                    mask4_errno="NONE",
                ),
                _phase_line("disabled_restored", set_ret="0", get_ret=0),
            ],
            verdict="effective",
        )
        report = parse_console_report(
            console,
            nonce=_NONCE,
            kernel_spec=self.kernel_spec,
            qemu_exit_code=0,
            timed_out=False,
            truncated=False,
        )
        self.assertEqual(report.verdict, "effective")

    def test_parses_unsupported_prctl_separately_from_noop(self) -> None:
        console = _sample_console(
            [
                _phase_line(
                    "disabled_initial",
                    set_ret="skip",
                    get_ret=-1,
                    get_errno="EINVAL",
                ),
                _phase_line(
                    "enabled",
                    set_ret="-1",
                    set_errno="EINVAL",
                    get_ret=-1,
                    get_errno="EINVAL",
                ),
                _phase_line(
                    "disabled_restored",
                    set_ret="-1",
                    set_errno="EINVAL",
                    get_ret=-1,
                    get_errno="EINVAL",
                ),
            ],
            verdict="unsupported",
        )
        report = parse_console_report(
            console,
            nonce=_NONCE,
            kernel_spec=self.kernel_spec,
            qemu_exit_code=0,
            timed_out=False,
            truncated=False,
        )
        self.assertEqual(report.verdict, "unsupported")

    def test_rejects_verdict_disagreement_and_missing_poweroff(self) -> None:
        bad_verdict = _sample_console(
            [
                _phase_line("disabled_initial", set_ret="skip", get_ret=0),
                _phase_line("enabled", set_ret="0", get_ret=1),
                _phase_line("disabled_restored", set_ret="0", get_ret=0),
            ],
            verdict="effective",
        )
        with self.assertRaises(CompatInputError):
            parse_console_report(
                bad_verdict,
                nonce=_NONCE,
                kernel_spec=self.kernel_spec,
                qemu_exit_code=0,
                timed_out=False,
                truncated=False,
            )

        no_poweroff = _sample_console(
            [
                _phase_line("disabled_initial", set_ret="skip", get_ret=0),
                _phase_line("enabled", set_ret="0", get_ret=1),
                _phase_line("disabled_restored", set_ret="0", get_ret=0),
            ],
            verdict="accepted_noop",
            include_poweroff=False,
        )
        with self.assertRaises(CompatInputError):
            parse_console_report(
                no_poweroff,
                nonce=_NONCE,
                kernel_spec=self.kernel_spec,
                qemu_exit_code=0,
                timed_out=False,
                truncated=False,
            )

    def test_rejects_wrong_kernel_release_and_guest_error(self) -> None:
        wrong_rel = _sample_console(
            [
                _phase_line("disabled_initial", set_ret="skip", get_ret=0),
                _phase_line("enabled", set_ret="0", get_ret=1),
                _phase_line("disabled_restored", set_ret="0", get_ret=0),
            ],
            verdict="accepted_noop",
            release="6.12.0-generic",
        )
        with self.assertRaises(CompatInputError):
            parse_console_report(
                wrong_rel,
                nonce=_NONCE,
                kernel_spec=self.kernel_spec,
                qemu_exit_code=0,
                timed_out=False,
                truncated=False,
            )

        with_err = _sample_console(
            [],
            verdict="unexpected",
            extra_lines=[f"FRICO_COMPAT_INPUT {_NONCE} error=not_qemu_virt"],
        )
        with self.assertRaises(CompatInputError):
            parse_console_report(
                with_err,
                nonce=_NONCE,
                kernel_spec=self.kernel_spec,
                qemu_exit_code=0,
                timed_out=False,
                truncated=False,
            )

    def test_prepare_pinned_kernel_verifies_digests_and_rejects_symlinks(self) -> None:
        payload = b"ARM64-IMAGE-FIXTURE" * 64
        gz_bytes = gzip.compress(payload, mtime=0)
        spec = replace(
            self.kernel_spec,
            size=len(gz_bytes),
            sha256=hashlib.sha256(gz_bytes).hexdigest(),
            decompressed_size=len(payload),
            decompressed_sha256=hashlib.sha256(payload).hexdigest(),
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            archive = root / "Image.gz"
            archive.write_bytes(gz_bytes)
            out = prepare_pinned_phoenix_image(archive, root, spec)
            self.assertEqual(out.read_bytes(), payload)

            link = root / "link.gz"
            link.symlink_to(archive)
            with self.assertRaises(CompatInputError):
                prepare_pinned_phoenix_image(link, root, spec)

            bad = root / "bad.gz"
            bad.write_bytes(gzip.compress(b"tampered", mtime=0))
            with self.assertRaises(CompatInputError):
                prepare_pinned_phoenix_image(bad, root, spec)

    def test_build_probe_initramfs_contains_init_and_nonce(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            initrd = build_probe_initramfs(
                b"\x7fELFdummy", _NONCE, Path(td) / "initrd.cpio.gz"
            )
            raw = gzip.decompress(initrd.read_bytes())
            self.assertIn(b"probe-nonce\x00", raw)
            self.assertIn(_NONCE.encode("ascii"), raw)
            self.assertIn(b"init\x00", raw)

    def test_classify_phases_flags_partial_restore_as_unexpected(self) -> None:
        base = PhaseMeasurement(
            name="disabled_initial",
            set_ret="skip",
            set_errno="NONE",
            get_ret=0,
            get_errno="NONE",
            expected="1:304:1,3:0:1234,0:0:0",
            short_read16_ret=-1,
            short_read16_errno="EINVAL",
            bulk_read_bytes=72,
            raw_bytes=72,
            event_abi="native24",
            as24_count=3,
            as24_rem=0,
            as24="1:304:1,3:0:1234,0:0:0",
            as16_count=4,
            as16_rem=8,
            as16="0:0:0",
            write16_ret=-1,
            write16_errno="EINVAL",
            write24_ret=24,
            write24_errno="NONE",
            ff44_ret=-1,
            ff44_errno="EFAULT",
            ff44_id=-1,
            ff48_ret=0,
            ff48_errno="NONE",
            ff48_id=0,
            mask4_ret=-1,
            mask4_errno="EINVAL",
            mask8_ret=0,
            mask8_errno="NONE",
        )
        enabled = replace(base, name="enabled", set_ret="0", get_ret=1)
        stuck = replace(base, name="disabled_restored", set_ret="0", get_ret=1)
        self.assertEqual(classify_phases(base, enabled, stuck), "unexpected")

    def test_validate_init_elf_accepts_static_and_rejects_interp(self) -> None:
        def make_elf(*, extra_phdr_type: int | None = None) -> bytes:
            phnum = 2 if extra_phdr_type is not None else 1
            ehdr = bytearray(64)
            ehdr[0:4] = b"\x7fELF"
            ehdr[4] = 2  # ELFCLASS64
            ehdr[5] = 1  # ELFDATA2LSB
            ehdr[6] = 1
            struct.pack_into(
                "<HHIQQQIHHHHHH",
                ehdr,
                16,
                2,
                183,
                1,
                0x400100,
                64,
                0,
                0,
                64,
                56,
                phnum,
                0,
                0,
                0,
            )
            phdrs = bytearray()
            phdrs.extend(
                struct.pack(
                    "<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 0x200, 0x200, 0x1000
                )
            )
            if extra_phdr_type is not None:
                phdrs.extend(
                    struct.pack("<IIQQQQQQ", extra_phdr_type, 4, 0, 0, 0, 0, 0, 1)
                )
            blob = bytes(ehdr) + bytes(phdrs)
            return blob.ljust(0x200, b"\x00")

        _validate_init_elf(make_elf())
        with self.assertRaises(CompatInputError):
            _validate_init_elf(make_elf(extra_phdr_type=3))


if __name__ == "__main__":
    unittest.main()
