# SPDX-License-Identifier: MIT
"""Unit tests for the Phoenix PR_SET_COMPAT_INPUT / evdev ABI diagnostic."""

from __future__ import annotations

from dataclasses import replace
import gzip
import hashlib
import os
from pathlib import Path
import signal
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from frico_vm._runner_qemu import RunnerError
from frico_vm.compat_input import (
    KERNEL_PROFILE,
    CompatInputError,
    PhaseMeasurement,
    _read_verified_init_bin,
    _run_qemu_capture,
    _validate_init_elf,
    build_probe_initramfs,
    classify_phases,
    format_human_summary,
    parse_console_report,
    prepare_pinned_phoenix_image,
    run_compat_input_diagnostic,
)
from frico_vm.initramfs import InitramfsError
from frico_vm.manifest import ManifestError, load_manifest

_NONCE = "0123456789abcdef0123456789abcdef"
_PHASE_EXPECTED: dict[str, str] = {
    "disabled_initial": "1:304:1,3:0:1234,0:0:0",
    "enabled": "1:304:0,3:0:-4321,0:0:0",
    "disabled_restored": "1:304:1,3:0:2468,0:0:0",
}


def _make_static_aarch64_elf(
    *,
    elf_type: int = 2,
    entry: int = 0x400100,
    size: int = 0x200,
    extra_phdr_type: int | None = None,
) -> bytes:
    phnum = 2 if extra_phdr_type is not None else 1
    total = max(size, 64 + phnum * 56)
    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2  # ELFCLASS64
    ehdr[5] = 1  # ELFDATA2LSB
    ehdr[6] = 1  # EV_CURRENT
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        ehdr,
        16,
        elf_type,
        183,
        1,
        entry,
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
        struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, total, total, 0x1000)
    )
    if extra_phdr_type is not None:
        phdrs.extend(struct.pack("<IIQQQQQQ", extra_phdr_type, 4, 0, 0, 0, 0, 0, 1))
    return (bytes(ehdr) + bytes(phdrs)).ljust(total, b"\x00")


def _phase_line(
    name: str,
    *,
    set_ret: str = "0",
    set_errno: str = "NONE",
    get_ret: int = 0,
    get_errno: str = "NONE",
    producer_get_ret: int = 0,
    producer_get_errno: str = "NONE",
    expected: str | None = None,
    short_read16_ret: int = -1,
    short_read16_errno: str = "EINVAL",
    bulk_read_bytes: int = 72,
    raw_bytes: int = 72,
    event_abi: str = "native24",
    as24_count: int = 3,
    as24_rem: int = 0,
    as24: str | None = None,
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
    ff_rm_ret: str = "0",
    ff_rm_errno: str = "NONE",
    uinput_ff_uploads: int = 1,
    uinput_ff_fields_ok: int = 1,
    uinput_ff_upload_id: int = 0,
    uinput_ff_erases: int = 1,
    uinput_ff_erase_id: int = 0,
    uinput_ff_play_starts: int = 1,
    uinput_ff_play_stops: int = 1,
    uinput_ff_play_other: int = 0,
    mask4_ret: int = -1,
    mask4_errno: str = "EINVAL",
    mask8_ret: int = 0,
    mask8_errno: str = "NONE",
) -> str:
    exp = expected if expected is not None else _PHASE_EXPECTED[name]
    decoded24 = as24 if as24 is not None else exp
    return (
        f"FRICO_COMPAT_INPUT {_NONCE} phase name={name} "
        f"set_ret={set_ret} set_errno={set_errno} "
        f"get_ret={get_ret} get_errno={get_errno} "
        f"producer_get_ret={producer_get_ret} producer_get_errno={producer_get_errno} "
        f"expected={exp} "
        f"short_read16_ret={short_read16_ret} short_read16_errno={short_read16_errno} "
        f"bulk_read_bytes={bulk_read_bytes} raw_bytes={raw_bytes} event_abi={event_abi} "
        f"as24_count={as24_count} as24_rem={as24_rem} as24={decoded24} "
        f"as16_count={as16_count} as16_rem={as16_rem} as16={as16} "
        f"write16_ret={write16_ret} write16_errno={write16_errno} "
        f"write24_ret={write24_ret} write24_errno={write24_errno} "
        f"ff44_ret={ff44_ret} ff44_errno={ff44_errno} ff44_id={ff44_id} "
        f"ff48_ret={ff48_ret} ff48_errno={ff48_errno} ff48_id={ff48_id} "
        f"ff_rm_ret={ff_rm_ret} ff_rm_errno={ff_rm_errno} "
        f"uinput_ff_uploads={uinput_ff_uploads} "
        f"uinput_ff_fields_ok={uinput_ff_fields_ok} "
        f"uinput_ff_upload_id={uinput_ff_upload_id} "
        f"uinput_ff_erases={uinput_ff_erases} "
        f"uinput_ff_erase_id={uinput_ff_erase_id} "
        f"uinput_ff_play_starts={uinput_ff_play_starts} "
        f"uinput_ff_play_stops={uinput_ff_play_stops} "
        f"uinput_ff_play_other={uinput_ff_play_other} "
        f"mask4_ret={mask4_ret} mask4_errno={mask4_errno} "
        f"mask8_ret={mask8_ret} mask8_errno={mask8_errno}"
    )


def _compat16_enabled_line(
    *,
    ff48_errno: str = "EINVAL",
    mask4_ret: int = 0,
    mask4_errno: str = "NONE",
) -> str:
    return _phase_line(
        "enabled",
        set_ret="0",
        get_ret=1,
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
        as16=_PHASE_EXPECTED["enabled"],
        write16_ret=16,
        write16_errno="NONE",
        write24_ret=16,
        write24_errno="NONE",
        ff44_ret=0,
        ff44_errno="NONE",
        ff44_id=0,
        ff48_ret=-1,
        ff48_errno=ff48_errno,
        ff48_id=-1,
        mask4_ret=mask4_ret,
        mask4_errno=mask4_errno,
        mask8_ret=0,
        mask8_errno="NONE",
    )


def _sample_console(
    phases: list[str],
    *,
    verdict: str,
    release: str = "7.2.0-pico4",
    producer_prctl_get: int = 0,
    producer_prctl_errno: str = "NONE",
    uploads: int = 3,
    erases: int = 3,
    playbacks: int = 6,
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
            f"producer_prctl_get={producer_prctl_get} "
            f"producer_prctl_errno={producer_prctl_errno}"
        ),
        *phases,
        *(extra_lines or []),
        (
            f"FRICO_COMPAT_INPUT {_NONCE} summary verdict={verdict} "
            f"uinput_ff_uploads={uploads} uinput_ff_erases={erases} "
            f"uinput_ff_playbacks={playbacks}"
        ),
        f"FRICO_COMPAT_INPUT {_NONCE} shutdown",
    ]
    if include_poweroff:
        lines.append("[    1.234567] reboot: Power down")
    return "\n".join(lines) + "\n"


def _native_measurement(
    name: str = "disabled_initial",
    *,
    set_ret: str = "skip",
    set_errno: str = "NONE",
    get_ret: int = 0,
    get_errno: str = "NONE",
    producer_get_ret: int = 0,
    producer_get_errno: str = "NONE",
    ff44_errno: str = "EFAULT",
) -> PhaseMeasurement:
    exp = _PHASE_EXPECTED[name]
    return PhaseMeasurement(
        name=name,
        set_ret=set_ret,
        set_errno=set_errno,
        get_ret=get_ret,
        get_errno=get_errno,
        producer_get_ret=producer_get_ret,
        producer_get_errno=producer_get_errno,
        expected=exp,
        short_read16_ret=-1,
        short_read16_errno="EINVAL",
        bulk_read_bytes=72,
        raw_bytes=72,
        event_abi="native24",
        as24_count=3,
        as24_rem=0,
        as24=exp,
        as16_count=4,
        as16_rem=8,
        as16="12345:1:0,1:304:1,0:0:0,0:0:0",
        write16_ret=-1,
        write16_errno="EINVAL",
        write24_ret=24,
        write24_errno="NONE",
        ff44_ret=-1,
        ff44_errno=ff44_errno,
        ff44_id=-1,
        ff48_ret=0,
        ff48_errno="NONE",
        ff48_id=0,
        ff_rm_ret="0",
        ff_rm_errno="NONE",
        uinput_ff_uploads=1,
        uinput_ff_fields_ok=True,
        uinput_ff_upload_id=0,
        uinput_ff_erases=1,
        uinput_ff_erase_id=0,
        uinput_ff_play_starts=1,
        uinput_ff_play_stops=1,
        uinput_ff_play_other=0,
        mask4_ret=-1,
        mask4_errno="EINVAL",
        mask8_ret=0,
        mask8_errno="NONE",
    )


def _compat_measurement(*, ff48_errno: str = "EINVAL") -> PhaseMeasurement:
    exp = _PHASE_EXPECTED["enabled"]
    return PhaseMeasurement(
        name="enabled",
        set_ret="0",
        set_errno="NONE",
        get_ret=1,
        get_errno="NONE",
        producer_get_ret=0,
        producer_get_errno="NONE",
        expected=exp,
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
        as16=exp,
        write16_ret=16,
        write16_errno="NONE",
        write24_ret=16,
        write24_errno="NONE",
        ff44_ret=0,
        ff44_errno="NONE",
        ff44_id=0,
        ff48_ret=-1,
        ff48_errno=ff48_errno,
        ff48_id=-1,
        ff_rm_ret="0",
        ff_rm_errno="NONE",
        uinput_ff_uploads=1,
        uinput_ff_fields_ok=True,
        uinput_ff_upload_id=0,
        uinput_ff_erases=1,
        uinput_ff_erase_id=0,
        uinput_ff_play_starts=1,
        uinput_ff_play_stops=1,
        uinput_ff_play_other=0,
        mask4_ret=0,
        mask4_errno="NONE",
        mask8_ret=0,
        mask8_errno="NONE",
    )


class CompatInputTests(unittest.TestCase):
    def setUp(self) -> None:
        self.kernel_spec = load_manifest().select_kernel(KERNEL_PROFILE)

    def test_eviocsff_accepts_efault_and_einval_in_both_layouts(self) -> None:
        for mismatch_errno in ("EFAULT", "EINVAL"):
            with self.subTest(mismatch_errno=mismatch_errno):
                noop_console = _sample_console(
                    [
                        _phase_line(
                            "disabled_initial",
                            set_ret="skip",
                            get_ret=0,
                            ff44_errno=mismatch_errno,
                        ),
                        _phase_line(
                            "enabled",
                            set_ret="0",
                            get_ret=1,
                            ff44_errno=mismatch_errno,
                        ),
                        _phase_line(
                            "disabled_restored",
                            set_ret="0",
                            get_ret=0,
                            ff44_errno=mismatch_errno,
                        ),
                    ],
                    verdict="accepted_noop",
                )
                noop = parse_console_report(
                    noop_console,
                    nonce=_NONCE,
                    kernel_spec=self.kernel_spec,
                    qemu_exit_code=0,
                    timed_out=False,
                    truncated=False,
                )
                self.assertEqual(noop.verdict, "accepted_noop")
                self.assertEqual(noop.phases[1].ff44_errno, mismatch_errno)
                summary = format_human_summary(noop)
                self.assertIn("verdict=accepted_noop", summary)
                self.assertIn("ff_rm=0/NONE", summary)

                eff_console = _sample_console(
                    [
                        _phase_line(
                            "disabled_initial",
                            set_ret="skip",
                            get_ret=0,
                            ff44_errno=mismatch_errno,
                        ),
                        _compat16_enabled_line(ff48_errno=mismatch_errno),
                        _phase_line(
                            "disabled_restored",
                            set_ret="0",
                            get_ret=0,
                            ff44_errno=mismatch_errno,
                        ),
                    ],
                    verdict="effective",
                )
                eff = parse_console_report(
                    eff_console,
                    nonce=_NONCE,
                    kernel_spec=self.kernel_spec,
                    qemu_exit_code=0,
                    timed_out=False,
                    truncated=False,
                )
                self.assertEqual(eff.verdict, "effective")

                unsup_console = _sample_console(
                    [
                        _phase_line(
                            "disabled_initial",
                            set_ret="skip",
                            get_ret=-1,
                            get_errno="EINVAL",
                            producer_get_ret=-1,
                            producer_get_errno="EINVAL",
                            ff44_errno=mismatch_errno,
                        ),
                        _phase_line(
                            "enabled",
                            set_ret="-1",
                            set_errno="EINVAL",
                            get_ret=-1,
                            get_errno="EINVAL",
                            producer_get_ret=-1,
                            producer_get_errno="EINVAL",
                            ff44_errno=mismatch_errno,
                        ),
                        _phase_line(
                            "disabled_restored",
                            set_ret="-1",
                            set_errno="EINVAL",
                            get_ret=-1,
                            get_errno="EINVAL",
                            producer_get_ret=-1,
                            producer_get_errno="EINVAL",
                            ff44_errno=mismatch_errno,
                        ),
                    ],
                    verdict="unsupported",
                    producer_prctl_get=-1,
                    producer_prctl_errno="EINVAL",
                )
                unsup = parse_console_report(
                    unsup_console,
                    nonce=_NONCE,
                    kernel_spec=self.kernel_spec,
                    qemu_exit_code=0,
                    timed_out=False,
                    truncated=False,
                )
                self.assertEqual(unsup.verdict, "unsupported")

        d0 = _native_measurement("disabled_initial")
        d2 = _native_measurement("disabled_restored", set_ret="0")
        self.assertEqual(
            classify_phases(
                d0,
                _native_measurement(
                    "enabled", set_ret="0", get_ret=1, ff44_errno="EIO"
                ),
                d2,
            ),
            "unexpected",
        )
        self.assertEqual(
            classify_phases(d0, _compat_measurement(ff48_errno="ENOSPC"), d2),
            "unexpected",
        )

    def test_compat16_requires_four_byte_mask_success(self) -> None:
        d0 = _native_measurement("disabled_initial", ff44_errno="EINVAL")
        d2 = _native_measurement("disabled_restored", set_ret="0", ff44_errno="EINVAL")

        partial_mask = replace(
            _compat_measurement(ff48_errno="EINVAL"),
            mask4_ret=-1,
            mask4_errno="EINVAL",
        )
        self.assertEqual(classify_phases(d0, partial_mask, d2), "unexpected")

        broken_mask8 = replace(
            _compat_measurement(ff48_errno="EINVAL"),
            mask8_ret=-1,
            mask8_errno="EINVAL",
        )
        self.assertEqual(classify_phases(d0, broken_mask8, d2), "unexpected")

        # Console reporting effective without 4-byte EVIOCSMASK must be rejected.
        bad_console = _sample_console(
            [
                _phase_line(
                    "disabled_initial", set_ret="skip", get_ret=0, ff44_errno="EINVAL"
                ),
                _compat16_enabled_line(mask4_ret=-1, mask4_errno="EINVAL"),
                _phase_line(
                    "disabled_restored", set_ret="0", get_ret=0, ff44_errno="EINVAL"
                ),
            ],
            verdict="effective",
        )
        with self.assertRaises(CompatInputError):
            parse_console_report(
                bad_console,
                nonce=_NONCE,
                kernel_spec=self.kernel_spec,
                qemu_exit_code=0,
                timed_out=False,
                truncated=False,
            )

    def test_event_triples_counts_and_packet_lengths_are_enforced(self) -> None:
        d0 = _native_measurement("disabled_initial")
        d2 = _native_measurement("disabled_restored", set_ret="0")

        empty_expected = replace(
            _native_measurement("enabled", set_ret="0", get_ret=1),
            expected="none",
            as24="none",
            as24_count=0,
            raw_bytes=0,
            bulk_read_bytes=0,
            as16="none",
            as16_count=0,
            as16_rem=0,
        )
        self.assertEqual(classify_phases(d0, empty_expected, d2), "unexpected")

        bad_count = replace(
            _compat_measurement(),
            as16_count=2,
        )
        self.assertEqual(classify_phases(d0, bad_count, d2), "unexpected")

        bad_len = replace(
            _compat_measurement(),
            bulk_read_bytes=48,
        )
        self.assertEqual(classify_phases(d0, bad_len, d2), "unexpected")

        bad_as16_str = replace(
            _native_measurement("enabled", set_ret="0", get_ret=1),
            as16="0:0:0",
        )
        self.assertEqual(classify_phases(d0, bad_as16_str, d2), "unexpected")

    def test_ff_evidence_unsupported_prctl_and_producer_isolation(self) -> None:
        d0 = _native_measurement("disabled_initial")
        d2 = _native_measurement("disabled_restored", set_ret="0")

        for field, val in (
            ("uinput_ff_fields_ok", False),
            ("uinput_ff_upload_id", 1),
            ("uinput_ff_erase_id", 1),
            ("uinput_ff_play_starts", 0),
            ("uinput_ff_play_stops", 0),
            ("uinput_ff_play_other", 1),
            ("ff_rm_ret", "-1"),
            ("ff44_id", -1),
            ("producer_get_ret", 1),
        ):
            with self.subTest(field=field, val=val):
                mutated = replace(_compat_measurement(), **{field: val})
                self.assertEqual(classify_phases(d0, mutated, d2), "unexpected")

        # Device-level producer drift must not classify as effective.
        self.assertEqual(
            classify_phases(
                d0,
                _compat_measurement(),
                d2,
                producer_prctl_get=1,
                producer_prctl_errno="NONE",
            ),
            "unexpected",
        )

        # Inconsistent unsupported prctl across phases or producer must be unexpected.
        u0 = _native_measurement(
            "disabled_initial",
            get_ret=-1,
            get_errno="EINVAL",
            producer_get_ret=-1,
            producer_get_errno="EINVAL",
        )
        u1 = _native_measurement(
            "enabled",
            set_ret="-1",
            set_errno="EINVAL",
            get_ret=-1,
            get_errno="EINVAL",
            producer_get_ret=-1,
            producer_get_errno="EINVAL",
        )
        u2 = _native_measurement(
            "disabled_restored",
            set_ret="-1",
            set_errno="EINVAL",
            get_ret=-1,
            get_errno="EINVAL",
            producer_get_ret=-1,
            producer_get_errno="EINVAL",
        )
        self.assertEqual(
            classify_phases(
                u0,
                replace(u1, get_ret=0, get_errno="NONE"),
                u2,
                producer_prctl_get=-1,
                producer_prctl_errno="EINVAL",
            ),
            "unexpected",
        )
        self.assertEqual(
            classify_phases(
                u0,
                u1,
                replace(u2, set_ret="0", set_errno="NONE"),
                producer_prctl_get=-1,
                producer_prctl_errno="EINVAL",
            ),
            "unexpected",
        )
        self.assertEqual(
            classify_phases(
                u0,
                u1,
                u2,
                producer_prctl_get=0,
                producer_prctl_errno="NONE",
            ),
            "unexpected",
        )

        # Summary FF totals disagreeing with phases must fail parse_console_report.
        bad_totals = _sample_console(
            [
                _phase_line("disabled_initial", set_ret="skip", get_ret=0),
                _phase_line("enabled", set_ret="0", get_ret=1),
                _phase_line("disabled_restored", set_ret="0", get_ret=0),
            ],
            verdict="accepted_noop",
            playbacks=3,
        )
        with self.assertRaises(CompatInputError):
            parse_console_report(
                bad_totals,
                nonce=_NONCE,
                kernel_spec=self.kernel_spec,
                qemu_exit_code=0,
                timed_out=False,
                truncated=False,
            )

    def test_rejects_verdict_disagreement_missing_poweroff_and_guest_error(
        self,
    ) -> None:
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

        with_err = _sample_console(
            [],
            verdict="unexpected",
            uploads=0,
            erases=0,
            playbacks=0,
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

    def test_prepare_kernel_and_init_reject_symlinks_digests_and_fifos_nonblocking(
        self,
    ) -> None:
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

            fifo = root / "pipe"
            os.mkfifo(fifo)
            start = time.monotonic()
            with self.assertRaises(CompatInputError):
                prepare_pinned_phoenix_image(fifo, root, spec)
            with self.assertRaises(CompatInputError):
                _read_verified_init_bin(fifo)
            with self.assertRaises(CompatInputError):
                run_compat_input_diagnostic(
                    kernel_gzip=archive, scratch=fifo, qemu_bin="/bin/true"
                )
            self.assertLess(time.monotonic() - start, 2.0)

    def test_popen_wait_timeout_after_eof_cleans_up_without_hanging(self) -> None:
        # Normal exit preserves output and zero return code.
        ok_text, ok_rc, ok_timed_out, ok_truncated = _run_qemu_capture(
            [sys.executable, "-c", "print('ok')"], timeout_seconds=5.0
        )
        self.assertEqual(ok_rc, 0)
        self.assertFalse(ok_timed_out)
        self.assertFalse(ok_truncated)
        self.assertIn("ok", ok_text)

        # Child closes stdout/stderr immediately (triggering EOF) and then sleeps.
        cmd = [
            sys.executable,
            "-c",
            "import os, time; os.write(1, b'hello\\n'); os.close(1); os.close(2); time.sleep(30)",
        ]
        start = time.monotonic()
        text, rc, timed_out, truncated = _run_qemu_capture(cmd, timeout_seconds=0.35)
        elapsed = time.monotonic() - start
        self.assertTrue(timed_out)
        self.assertFalse(truncated)
        self.assertLess(rc, 0)
        self.assertIn("hello", text)
        self.assertLess(elapsed, 6.0)

        # Timeout branches preserve an explicit zero returncode instead of falling back.
        for label, script in (
            (
                "loop_timeout_zero",
                (
                    "import signal, sys, time; "
                    "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0)); "
                    "sys.stdout.write('ready\\n'); sys.stdout.flush(); time.sleep(30)"
                ),
            ),
            (
                "eof_timeout_zero",
                (
                    "import os, signal, sys, time; "
                    "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0)); "
                    "os.write(1, b'eof\\n'); os.close(1); os.close(2); time.sleep(30)"
                ),
            ),
        ):
            with self.subTest(case=label):
                out, exit_rc, did_timeout, did_trunc = _run_qemu_capture(
                    [sys.executable, "-c", script], timeout_seconds=0.5
                )
                self.assertTrue(did_timeout)
                self.assertFalse(did_trunc)
                self.assertEqual(exit_rc, 0)
                self.assertTrue(out)

        # When returncode remains None after termination, both branches fall back to -SIGKILL.
        class _UnreapedProc:
            def __init__(self, r_fd: int) -> None:
                self.pid = 1
                self.returncode: int | None = None
                self.stdout = os.fdopen(r_fd, "rb")

            def poll(self) -> int | None:
                return self.returncode

            def wait(self, timeout: float | None = None) -> int:
                raise subprocess.TimeoutExpired(["fake"], timeout or 0.0)

        for label, close_writer in (
            ("loop_timeout_none_fallback", False),
            ("eof_timeout_none_fallback", True),
        ):
            with self.subTest(case=label):
                r_fd, w_fd = os.pipe()
                try:
                    os.write(w_fd, b"stub\n")
                    if close_writer:
                        os.close(w_fd)
                        w_fd = -1
                    fake = _UnreapedProc(r_fd)
                    with (
                        patch(
                            "frico_vm.compat_input.subprocess.Popen", return_value=fake
                        ),
                        patch("frico_vm.compat_input._terminate_process_group"),
                    ):
                        out, exit_rc, did_timeout, did_trunc = _run_qemu_capture(
                            ["fake"], timeout_seconds=0.05
                        )
                    self.assertTrue(did_timeout)
                    self.assertFalse(did_trunc)
                    self.assertEqual(exit_rc, -int(signal.SIGKILL))
                    self.assertIn("stub", out)
                finally:
                    if w_fd >= 0:
                        os.close(w_fd)

        with self.assertRaises(CompatInputError):
            _run_qemu_capture(["/nonexistent/frico-qemu-bin"], timeout_seconds=1.0)

    def test_clean_compat_input_errors_for_manifest_runner_initramfs_and_oserror(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            archive = root / "Image.gz"
            archive.write_bytes(b"unused")
            init_path = root / "init.elf"
            init_path.write_bytes(_make_static_aarch64_elf())

            with (
                patch(
                    "frico_vm.compat_input.load_manifest",
                    side_effect=ManifestError("bad manifest"),
                ),
                self.assertRaisesRegex(CompatInputError, "bad manifest"),
            ):
                run_compat_input_diagnostic(
                    kernel_gzip=archive, scratch=root, qemu_bin="/bin/true"
                )

            with (
                patch(
                    "frico_vm.compat_input.prepare_pinned_phoenix_image",
                    return_value=root / "Image",
                ),
                patch(
                    "frico_vm.compat_input.build_qemu_command",
                    side_effect=RunnerError("bad qemu"),
                ),
                self.assertRaisesRegex(CompatInputError, "bad qemu"),
            ):
                run_compat_input_diagnostic(
                    kernel_gzip=archive,
                    scratch=root,
                    init_bin=init_path,
                    qemu_bin="/bin/true",
                )

            with (
                patch(
                    "frico_vm.compat_input.encode_cpio_newc",
                    side_effect=InitramfsError("bad cpio"),
                ),
                self.assertRaisesRegex(CompatInputError, "bad cpio"),
            ):
                build_probe_initramfs(b"\x7fELF", _NONCE, root / "out.cpio.gz")

            with self.assertRaises(CompatInputError):
                run_compat_input_diagnostic(
                    kernel_gzip=archive,
                    scratch=root / "missing-dir",
                    qemu_bin="/bin/true",
                )

    def test_validate_init_elf_delegates_to_standard_static_elf_verifier(self) -> None:
        valid = _make_static_aarch64_elf()
        _validate_init_elf(valid)

        for label, blob in (
            ("pt_interp", _make_static_aarch64_elf(extra_phdr_type=3)),
            ("pt_dynamic", _make_static_aarch64_elf(extra_phdr_type=2)),
            ("et_dyn", _make_static_aarch64_elf(elf_type=3)),
            ("unaligned_entry", _make_static_aarch64_elf(entry=0x400101)),
            ("oversized", _make_static_aarch64_elf(size=2 * 1024 * 1024) + b"\x00"),
            ("non_elf", b"#!/bin/sh\n"),
        ):
            with self.subTest(case=label), self.assertRaises(CompatInputError):
                _validate_init_elf(blob)

        with (
            patch.dict(os.environ, {"FRICO_RS_BIN": "/nonexistent/frico-rs"}),
            self.assertRaises(CompatInputError),
        ):
            _validate_init_elf(valid)


if __name__ == "__main__":
    unittest.main()
