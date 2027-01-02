#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Candidate-only ARM64 QEMU guest evaluation for compat_input_candidate bundles.

Audits an opt-in full-board ``compat_input_candidate`` bundle, runs the merged
``frico_vm.compat_input`` diagnostic against that candidate ``Image`` (without
touching released ``phoenix/7.2-15`` pins or stock measurements), and runs the
freestanding AArch64 ``guest_lifecycle_probe.c`` check covering ``fork()`` /
``clone()`` inheritance, failed/successful ``execve()`` reset, ``EVIOCGBIT``
sizing, and ``input_bits_to_string()`` sysfs invariance.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, replace
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
from typing import Any

HERE = Path(__file__).resolve().parent
_REPO_ROOT = HERE.parents[1]
for _extra in (str(_REPO_ROOT / "board"), str(_REPO_ROOT / "vm")):
    if _extra not in sys.path:
        sys.path.insert(0, _extra)

import compat_input_candidate as candidate
from frico_vm._compat_input_report import (
    ANSI_ESCAPE_RE,
    POWEROFF_PATTERN,
    CompatInputError,
    CompatInputReport,
    parse_console_report,
)
from frico_vm._runner_qemu import RunnerError, build_qemu_command
from frico_vm._static_elf import (
    StaticElfRefusal,
    StaticElfUnavailable,
    static_elf_refusal_message,
    verify_static_aarch64_elf,
)
from frico_vm.compat_input import (
    _run_qemu_capture,
    build_compat_input_init,
    build_probe_initramfs,
)
from frico_vm.manifest import KernelSpec
from phoenix_kernel import LLVM, AuditError

LIFECYCLE_PROBE_SRC = HERE / "compat-input-check" / "guest_lifecycle_probe.c"
_DEFAULT_TIMEOUT_SECONDS = 60.0
# BTN_SOUTH (0x130) is bit 48 of word 4. Sysfs prints high words first.
_NATIVE_KEY_BITMAP = "1000000000000 0 0 0 0"
_LIFECYCLE_REQUIRED_SUMMARY: dict[str, int] = {
    "initial_get": 0,
    "set_on": 0,
    "enabled_get": 1,
    "gbit_native": 8,
    "gbit_compat": 4,
    "gbit_restored": 8,
    "fork_status": 0,
    "thread_tid_ok": 1,
    "thread_inherited": 1,
    "thread_after_disable": 0,
    "parent_after_thread": 1,
    "failed_exec_rc": -2,
    "after_failed_exec": 1,
    "exec_status": 0,
    "set_off": 0,
    "restored_get": 0,
}


class CandidateEvalError(ValueError):
    """Candidate guest evaluation failed verification or execution."""


@dataclass(frozen=True)
class LifecycleReport:
    verified: bool
    key_native: str
    key_compat: str
    fork_child_get: int
    post_exec_get: int
    summary: dict[str, int]
    probe_elf_sha256: str
    probe_elf_size: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "key_native": self.key_native,
            "key_compat": self.key_compat,
            "fork_child_get": self.fork_child_get,
            "post_exec_get": self.post_exec_get,
            "summary": dict(self.summary),
            "probe_elf_sha256": self.probe_elf_sha256,
            "probe_elf_size": self.probe_elf_size,
        }


def build_lifecycle_probe_elf(scratch: Path, *, llvm_dir: Path = LLVM) -> bytes:
    """Compile the freestanding static AArch64 lifecycle probe into scratch."""
    clang = llvm_dir / "bin" / "clang"
    if not clang.is_file() or not os.access(clang, os.X_OK):
        raise CandidateEvalError(f"Pinned clang not found at {clang}")
    with tempfile.TemporaryDirectory(prefix="compat-lifecycle-cc-", dir=scratch) as tmp:
        out_path = Path(tmp) / "guest-lifecycle-probe"
        res = subprocess.run(
            [
                str(clang),
                "--target=aarch64-linux-gnu",
                "-ffreestanding",
                "-fno-stack-protector",
                "-fno-builtin",
                "-nostdlib",
                "-static",
                "-fuse-ld=lld",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                str(LIFECYCLE_PROBE_SRC),
                "-o",
                str(out_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            raise CandidateEvalError(
                f"guest_lifecycle_probe compilation failed: {(res.stderr or res.stdout).strip()}"
            )
        data = out_path.read_bytes()
    try:
        verify_static_aarch64_elf("exec_2m", data)
    except StaticElfRefusal as exc:
        raise CandidateEvalError(
            static_elf_refusal_message(exc.code, "compat-input lifecycle probe")
        ) from None
    except StaticElfUnavailable as exc:
        raise CandidateEvalError(str(exc)) from None
    return data


def _parse_kv_ints(tokens: list[str], *, context: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for tok in tokens:
        if "=" not in tok:
            raise CandidateEvalError(f"Malformed {context} token: {tok!r}")
        key, raw = tok.split("=", 1)
        if key in out:
            raise CandidateEvalError(f"Duplicate {context} key: {key!r}")
        try:
            out[key] = int(raw, 10)
        except ValueError as exc:
            raise CandidateEvalError(
                f"Non-integer {context} field {key}={raw!r}"
            ) from exc
    return out


def parse_lifecycle_console(
    console_text: str,
    *,
    nonce: str,
    qemu_exit_code: int,
    timed_out: bool,
    truncated: bool,
    probe_elf_sha256: str,
    probe_elf_size: int,
) -> LifecycleReport:
    """Strictly parse and validate nonce-bound lifecycle probe guest output."""
    if timed_out:
        raise CandidateEvalError("Lifecycle guest timed out before poweroff")
    if truncated:
        raise CandidateEvalError("Lifecycle guest console exceeded byte cap")
    if qemu_exit_code != 0:
        raise CandidateEvalError(f"Lifecycle QEMU exited with status {qemu_exit_code}")

    prefix = f"FRICO_COMPAT_LIFECYCLE {nonce} "
    keys: dict[str, str] = {}
    fork_child_get: int | None = None
    post_exec_get: int | None = None
    summary: dict[str, int] | None = None
    errors: list[str] = []
    shutdown_seen = False
    poweroff_seen = False

    for raw in console_text.splitlines():
        line = ANSI_ESCAPE_RE.sub("", raw).rstrip("\r")
        if POWEROFF_PATTERN.search(line):
            poweroff_seen = True
        if not line.startswith(prefix):
            continue
        body = line[len(prefix) :]
        if body == "shutdown":
            shutdown_seen = True
            continue
        if body.startswith("error="):
            errors.append(body.removeprefix("error="))
            continue
        parts = body.split()
        if not parts:
            continue
        kind, rest = parts[0], parts[1:]
        if kind in ("key_native", "key_compat"):
            if kind in keys or body != f"{kind} {_NATIVE_KEY_BITMAP}":
                raise CandidateEvalError(f"Invalid {kind} bitmap: {body!r}")
            keys[kind] = body.partition(" ")[2]
        elif kind == "fork_child":
            kv = _parse_kv_ints(rest, context="fork_child")
            if set(kv) != {"get"} or fork_child_get is not None:
                raise CandidateEvalError(f"Invalid fork_child record: {kv!r}")
            fork_child_get = kv["get"]
        elif kind == "post_exec":
            kv = _parse_kv_ints(rest, context="post_exec")
            if set(kv) != {"get"} or post_exec_get is not None:
                raise CandidateEvalError(f"Invalid post_exec record: {kv!r}")
            post_exec_get = kv["get"]
        elif kind == "summary":
            if summary is not None:
                raise CandidateEvalError("Duplicate lifecycle summary line")
            summary = _parse_kv_ints(rest, context="summary")
        else:
            raise CandidateEvalError(f"Unknown lifecycle record kind: {kind!r}")

    if errors:
        raise CandidateEvalError(f"Lifecycle guest error(s): {', '.join(errors)}")
    if not (shutdown_seen and poweroff_seen):
        raise CandidateEvalError("Lifecycle guest did not complete clean poweroff")
    if set(keys) != {"key_native", "key_compat"}:
        raise CandidateEvalError("Missing lifecycle key bitmap evidence")
    if fork_child_get is None or post_exec_get is None or summary is None:
        raise CandidateEvalError(
            "Lifecycle guest missing fork_child, post_exec, or summary evidence"
        )
    if set(summary) != set(_LIFECYCLE_REQUIRED_SUMMARY):
        raise CandidateEvalError(
            f"Unexpected lifecycle summary keys: {sorted(summary)}"
        )

    verified = (
        fork_child_get == 1
        and post_exec_get == 0
        and summary == _LIFECYCLE_REQUIRED_SUMMARY
    )
    return LifecycleReport(
        verified=verified,
        key_native=keys["key_native"],
        key_compat=keys["key_compat"],
        fork_child_get=fork_child_get,
        post_exec_get=post_exec_get,
        summary=summary,
        probe_elf_sha256=probe_elf_sha256,
        probe_elf_size=probe_elf_size,
    )


def _candidate_kernel_spec(report: candidate.CandidateAuditReport) -> KernelSpec:
    return KernelSpec(
        id=report["profile"],
        filename="Image.gz",
        description="Opt-in offline full-board Phoenix compat-input candidate kernel",
        url="",
        license="GPL-2.0-only",
        size=report["sizes"]["Image.gz"],
        sha256=report["sha256"]["Image.gz"],
        upstream_index_entry=report["source_commit"],
        expected_uname_r_prefix=report["kernel_release"],
        compressed="gzip",
        decompressed_size=report["sizes"]["Image"],
        decompressed_sha256=report["sha256"]["Image"],
    )


def _bind_candidate_report(
    report: CompatInputReport, spec: KernelSpec
) -> CompatInputReport:
    # The shared stock parser labels every result with its fixed stock profile.
    if (
        spec.id != candidate.PROFILE
        or report.kernel_release != spec.expected_uname_r_prefix
        or report.kernel_image_sha256 != spec.decompressed_sha256
        or report.kernel_gzip_sha256 != spec.sha256
    ):
        raise CandidateEvalError("ABI report does not match audited candidate")
    return replace(report, kernel_profile=spec.id)


def evaluate_candidate_bundle(
    *,
    bundle: Path,
    scratch: Path,
    qemu_bin: str | None = None,
    timeout_seconds: float = _DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Audit a candidate bundle and evaluate both ABI and lifecycle probes in QEMU."""
    if not (10.0 <= timeout_seconds <= 300.0):
        raise CandidateEvalError(f"timeout_seconds out of range: {timeout_seconds}")
    resolved_qemu = qemu_bin or shutil.which("qemu-system-aarch64")
    if resolved_qemu is None:
        raise CandidateEvalError("qemu-system-aarch64 not found in PATH")

    try:
        scratch_fd = os.open(
            scratch,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
        )
        os.close(scratch_fd)
        resolved_scratch = scratch.resolve(strict=True)
    except OSError as exc:
        raise CandidateEvalError(f"Invalid scratch dir {scratch}: {exc}") from exc

    audit_report = candidate.audit_bundle(bundle)
    kernel_spec = _candidate_kernel_spec(audit_report)
    image_path = (bundle / "Image").resolve(strict=True)

    with tempfile.TemporaryDirectory(
        prefix="frico-compat-eval-", dir=resolved_scratch
    ) as work:
        work_path = Path(work)

        # Phase 1: exact merged #1398 diagnostic init + parser against candidate Image.
        abi_init = build_compat_input_init(work_path)
        abi_init_sha = hashlib.sha256(abi_init).hexdigest()
        abi_nonce = secrets.token_hex(16)
        abi_initrd = build_probe_initramfs(
            abi_init, abi_nonce, work_path / "abi-initramfs.cpio.gz"
        )
        abi_cmd = build_qemu_command(
            qemu_bin=resolved_qemu,
            kernel_path=image_path,
            initramfs_path=abi_initrd,
            cpu="cortex-a76",
            memory_mb=512,
            smp=1,
            init_path="/init",
        )
        abi_console, abi_rc, abi_timeout, abi_trunc = _run_qemu_capture(
            abi_cmd, timeout_seconds=timeout_seconds
        )
        abi_report: CompatInputReport = parse_console_report(
            abi_console,
            nonce=abi_nonce,
            kernel_spec=kernel_spec,
            qemu_exit_code=abi_rc,
            timed_out=abi_timeout,
            truncated=abi_trunc,
        )
        abi_report = _bind_candidate_report(abi_report, kernel_spec)

        # Phase 2: fork/clone inheritance, execve reset, EVIOCGBIT, and sysfs invariance.
        life_init = build_lifecycle_probe_elf(work_path)
        life_sha = hashlib.sha256(life_init).hexdigest()
        life_nonce = secrets.token_hex(16)
        life_initrd = build_probe_initramfs(
            life_init, life_nonce, work_path / "lifecycle-initramfs.cpio.gz"
        )
        life_cmd = build_qemu_command(
            qemu_bin=resolved_qemu,
            kernel_path=image_path,
            initramfs_path=life_initrd,
            cpu="cortex-a76",
            memory_mb=512,
            smp=1,
            init_path="/init",
        )
        life_console, life_rc, life_timeout, life_trunc = _run_qemu_capture(
            life_cmd, timeout_seconds=timeout_seconds
        )
        life_report = parse_lifecycle_console(
            life_console,
            nonce=life_nonce,
            qemu_exit_code=life_rc,
            timed_out=life_timeout,
            truncated=life_trunc,
            probe_elf_sha256=life_sha,
            probe_elf_size=len(life_init),
        )

    phases_by_name = {p.name: p for p in abi_report.phases}
    ff_einval_propagated = (
        phases_by_name["disabled_initial"].ff44_errno == "EINVAL"
        and phases_by_name["enabled"].ff48_errno == "EINVAL"
        and phases_by_name["disabled_restored"].ff44_errno == "EINVAL"
    )
    return {
        "candidate_bundle": audit_report,
        "abi_init_sha256": abi_init_sha,
        "abi_init_size": len(abi_init),
        "abi_report": abi_report.to_dict(),
        "ff_einval_propagated": ff_einval_propagated,
        "lifecycle_report": life_report.to_dict(),
        "all_verified": (
            abi_report.verdict == "effective"
            and ff_einval_propagated
            and life_report.verified
        ),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run isolated ARM64 QEMU guest evaluation on a verified compat-input candidate bundle."
    )
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--qemu-bin", default=None)
    parser.add_argument("--timeout", type=float, default=_DEFAULT_TIMEOUT_SECONDS)
    args = parser.parse_args(argv)
    try:
        result = evaluate_candidate_bundle(
            bundle=args.bundle,
            scratch=args.scratch,
            qemu_bin=args.qemu_bin,
            timeout_seconds=args.timeout,
        )
    except (
        AuditError,
        CandidateEvalError,
        CompatInputError,
        RunnerError,
        OSError,
        ValueError,
    ) as exc:
        print(f"compat-input-eval: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["all_verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
