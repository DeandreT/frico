# SPDX-License-Identifier: MIT
"""Isolated ARM64 QEMU guest diagnostic for Phoenix PR_SET_COMPAT_INPUT / evdev ABI.

Boots the pinned unmodified ``phoenix-7.2-15`` kernel in a headless, network-free,
diskless QEMU ``virt`` VM with a static Rust PID 1 probe that creates a task-owned
virtual ``uinput`` gamepad and measures real ``prctl`` state, ``evdev`` event sizes
and payloads, short read/write controls, ``EVIOCSFF`` 44-vs-48-byte sizing, and
``EVIOCSMASK`` alignment across ``disabled_initial -> enabled -> disabled_restored``.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import secrets
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

from ._compat_input_report import (
    _MAX_CONSOLE_BYTES,
    KERNEL_PROFILE,
    CompatInputError,
    CompatInputReport,
    PhaseMeasurement,
    classify_phases,
    format_human_summary,
    parse_console_report,
)
from ._runner_qemu import RunnerError, build_qemu_command
from ._static_elf import (
    StaticElfRefusal,
    StaticElfUnavailable,
    static_elf_refusal_message,
    verify_static_aarch64_elf,
)
from .initramfs import CpioEntry, InitramfsError, encode_cpio_newc
from .manifest import KernelSpec, ManifestError, load_manifest

__all__ = [
    "KERNEL_PROFILE",
    "CompatInputError",
    "CompatInputReport",
    "PhaseMeasurement",
    "build_compat_input_init",
    "build_probe_initramfs",
    "classify_phases",
    "format_human_summary",
    "main",
    "parse_console_report",
    "prepare_pinned_phoenix_image",
    "run_compat_input_diagnostic",
]

_CRATE = Path(__file__).resolve().parents[1] / "compat-input-init"
_TRIPLE = "aarch64-unknown-linux-musl"
_MAX_INIT_BYTES = 2 * 1024 * 1024
_MAX_DECOMPRESSED_KERNEL_BYTES = 160 * 1024 * 1024
_BUILD_TIMEOUT_SECONDS = 90.0
_DEFAULT_GUEST_TIMEOUT_SECONDS = 60.0


def _terminate_process_group(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        proc.terminate()
    try:
        proc.wait(timeout=3.0)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        proc.kill()
    try:
        proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        pass


def _validate_init_elf(data: bytes) -> None:
    try:
        verify_static_aarch64_elf("exec_2m", data)
    except StaticElfRefusal as exc:
        raise CompatInputError(
            static_elf_refusal_message(exc.code, "compat-input guest init")
        ) from None
    except StaticElfUnavailable as exc:
        raise CompatInputError(str(exc)) from None


def build_compat_input_init(scratch: Path) -> bytes:
    """Build the locked static ARM64 musl PID 1 probe offline into scratch."""
    cargo = shutil.which("cargo")
    if cargo is None:
        raise CompatInputError("Nightly Cargo is required to build compat-input-init")
    build_env = os.environ.copy()
    for name in (
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_BUILD_DIR",
        "CARGO_TARGET_DIR",
    ):
        build_env.pop(name, None)
    try:
        resolved_scratch = scratch.resolve(strict=True)
        with tempfile.TemporaryDirectory(
            prefix="compat-input-init-", dir=resolved_scratch
        ) as temp:
            target = Path(temp) / "target"
            build_env.update(
                RUSTUP_AUTO_INSTALL="0",
                CARGO_NET_OFFLINE="true",
                LC_ALL="C",
                TMPDIR=temp,
                CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="rust-lld",
                RUSTFLAGS=(
                    "-Zthreads=4 -Clinker-flavor=ld.lld "
                    "-Ctarget-feature=+crt-static -Crelocation-model=static "
                    f"--remap-path-prefix={_CRATE}=/src "
                    f"--remap-path-prefix={temp}=/tmp"
                ),
            )
            proc = subprocess.Popen(
                [
                    cargo,
                    "+nightly",
                    "build",
                    "--release",
                    "--locked",
                    "--offline",
                    "--manifest-path",
                    str(_CRATE / "Cargo.toml"),
                    "--target-dir",
                    str(target),
                    "--target",
                    _TRIPLE,
                    "--bin",
                    "compat-input-init",
                    "-j",
                    "4",
                ],
                cwd=temp,
                env=build_env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
            try:
                output, _ = proc.communicate(timeout=_BUILD_TIMEOUT_SECONDS)
            except (KeyboardInterrupt, subprocess.TimeoutExpired) as exc:
                _terminate_process_group(proc)
                if isinstance(exc, KeyboardInterrupt):
                    raise
                raise CompatInputError(
                    "compat-input-init compilation timed out"
                ) from exc
            except BaseException:
                _terminate_process_group(proc)
                raise
            finally:
                if proc.stdout is not None and not proc.stdout.closed:
                    proc.stdout.close()
                if proc.poll() is None:
                    _terminate_process_group(proc)
            if proc.returncode != 0:
                detail = output.decode("utf-8", "replace").strip()[-1000:]
                raise CompatInputError(
                    f"compat-input-init compilation failed: {detail}"
                )
            binary = target / _TRIPLE / "release" / "compat-input-init"
            fd = os.open(
                binary,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            )
            with os.fdopen(fd, "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise CompatInputError(
                        "Built compat-input-init is not a regular file"
                    )
                data = stream.read(_MAX_INIT_BYTES + 1)
    except OSError as exc:
        raise CompatInputError(f"compat-input-init build failed: {exc}") from exc
    _validate_init_elf(data)
    return data


def _read_verified_init_bin(init_bin: Path) -> bytes:
    if str(init_bin).startswith("/dev/"):
        raise CompatInputError(f"Refusing device path as init binary: {init_bin}")
    try:
        if init_bin.is_symlink():
            raise CompatInputError(f"Refusing symlink init binary: {init_bin}")
        fd = os.open(
            init_bin, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        )
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise CompatInputError(f"Init binary is not a regular file: {init_bin}")
            data = stream.read(_MAX_INIT_BYTES + 1)
    except OSError as exc:
        raise CompatInputError(f"Failed reading init binary {init_bin}: {exc}") from exc
    _validate_init_elf(data)
    return data


def prepare_pinned_phoenix_image(
    kernel_gzip: Path,
    scratch: Path,
    kernel_spec: KernelSpec,
) -> Path:
    """Verify pinned phoenix-7.2-15 Image.gz and decompress into scratch/Image."""
    if str(kernel_gzip).startswith("/dev/"):
        raise CompatInputError(f"Refusing device path as kernel archive: {kernel_gzip}")
    if kernel_spec.decompressed_sha256 is None or kernel_spec.decompressed_size is None:
        raise CompatInputError(
            f"Manifest kernel profile {KERNEL_PROFILE!r} lacks decompressed pin"
        )

    try:
        if kernel_gzip.is_symlink():
            raise CompatInputError(f"Refusing symlink kernel archive: {kernel_gzip}")
        fd = os.open(
            kernel_gzip, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        )
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise CompatInputError(
                    f"Kernel archive is not a regular file: {kernel_gzip}"
                )
            compressed = stream.read(kernel_spec.size + 1)
    except OSError as exc:
        raise CompatInputError(
            f"Failed reading kernel archive {kernel_gzip}: {exc}"
        ) from exc

    gz_sha = hashlib.sha256(compressed).hexdigest()
    if len(compressed) != kernel_spec.size or gz_sha != kernel_spec.sha256:
        raise CompatInputError(
            f"Kernel archive pin mismatch: got size={len(compressed)} sha256={gz_sha}, "
            f"expected size={kernel_spec.size} sha256={kernel_spec.sha256}"
        )

    image_path = scratch / "Image"
    hasher = hashlib.sha256()
    total = 0
    try:
        with gzip.GzipFile(
            filename="", mode="rb", fileobj=io.BytesIO(compressed)
        ) as gz:
            out_fd = os.open(
                image_path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                0o600,
            )
            with os.fdopen(out_fd, "wb") as out:
                while True:
                    chunk = gz.read(256 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > _MAX_DECOMPRESSED_KERNEL_BYTES:
                        raise CompatInputError("Decompressed kernel exceeded size cap")
                    hasher.update(chunk)
                    out.write(chunk)
    except (OSError, EOFError, gzip.BadGzipFile) as exc:
        raise CompatInputError(f"Failed decompressing kernel archive: {exc}") from exc

    img_sha = hasher.hexdigest()
    if (
        total != kernel_spec.decompressed_size
        or img_sha != kernel_spec.decompressed_sha256
    ):
        raise CompatInputError(
            f"Decompressed kernel pin mismatch: got size={total} sha256={img_sha}, "
            f"expected size={kernel_spec.decompressed_size} sha256={kernel_spec.decompressed_sha256}"
        )
    return image_path


def build_probe_initramfs(init_bytes: bytes, nonce: str, output_path: Path) -> Path:
    """Create a minimal deterministic cpio.gz initramfs holding only PID 1 and nonce."""
    entries = [
        CpioEntry("dev", stat.S_IFDIR | 0o755),
        CpioEntry("proc", stat.S_IFDIR | 0o755),
        CpioEntry("sys", stat.S_IFDIR | 0o755),
        CpioEntry("dev/console", stat.S_IFCHR | 0o600, rdev_major=5, rdev_minor=1),
        CpioEntry("init", stat.S_IFREG | 0o755, init_bytes),
        CpioEntry("probe-nonce", stat.S_IFREG | 0o400, nonce.encode("ascii")),
    ]
    try:
        cpio_bytes = encode_cpio_newc(entries)
        out_fd = os.open(
            output_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
        )
        with (
            os.fdopen(out_fd, "wb") as raw_out,
            gzip.GzipFile(
                filename="", mode="wb", fileobj=raw_out, compresslevel=6, mtime=0
            ) as gz,
        ):
            gz.write(cpio_bytes)
    except (InitramfsError, OSError) as exc:
        raise CompatInputError(f"Failed building probe initramfs: {exc}") from exc
    return output_path


def _run_qemu_capture(
    cmd: list[str], *, timeout_seconds: float
) -> tuple[str, int, bool, bool]:
    buf = bytearray()
    truncated = False
    timed_out = False
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    except OSError as exc:
        raise CompatInputError(f"Failed launching QEMU: {exc}") from exc

    assert proc.stdout is not None
    sel = selectors.DefaultSelector()
    try:
        fd = proc.stdout.fileno()
        os.set_blocking(fd, False)
        sel.register(fd, selectors.EVENT_READ)
        deadline = time.monotonic() + timeout_seconds
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                _terminate_process_group(proc)
                break
            events = sel.select(timeout=min(0.25, remaining))
            eof = False
            for _key, _mask in events:
                try:
                    chunk = os.read(fd, 8192)
                except BlockingIOError:
                    continue
                if not chunk:
                    eof = True
                    break
                room = _MAX_CONSOLE_BYTES - len(buf)
                if room > 0:
                    buf.extend(chunk[:room])
                if len(chunk) > room:
                    truncated = True
            if eof:
                break
            if proc.poll() is not None and not events:
                break
        if timed_out:
            rc = (
                proc.returncode
                if isinstance(proc.returncode, int)
                else -int(signal.SIGKILL)
            )
        else:
            wait_timeout = max(0.0, min(5.0, deadline - time.monotonic()))
            try:
                rc = proc.wait(timeout=wait_timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                _terminate_process_group(proc)
                rc = (
                    proc.returncode
                    if isinstance(proc.returncode, int)
                    else -int(signal.SIGKILL)
                )
    except OSError as exc:
        _terminate_process_group(proc)
        raise CompatInputError(f"Failed reading QEMU console output: {exc}") from exc
    except BaseException:
        _terminate_process_group(proc)
        raise
    finally:
        sel.close()
        if not proc.stdout.closed:
            proc.stdout.close()
        if proc.poll() is None:
            _terminate_process_group(proc)
    return buf.decode("utf-8", errors="replace"), rc, timed_out, truncated


def run_compat_input_diagnostic(
    *,
    kernel_gzip: Path,
    scratch: Path,
    init_bin: Path | None = None,
    qemu_bin: str | None = None,
    timeout_seconds: float = _DEFAULT_GUEST_TIMEOUT_SECONDS,
) -> CompatInputReport:
    """Run the isolated ARM64 Phoenix 7.2-15 PR_SET_COMPAT_INPUT/evdev diagnostic."""
    if not (10.0 <= timeout_seconds <= 300.0):
        raise CompatInputError(
            f"timeout_seconds must be in [10, 300], got {timeout_seconds}"
        )
    try:
        scratch_fd = os.open(
            scratch,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
        )
        os.close(scratch_fd)
        resolved_scratch = scratch.resolve(strict=True)
    except OSError as exc:
        raise CompatInputError(
            f"Scratch must be an existing non-symlink dir: {scratch}: {exc}"
        ) from exc
    resolved_qemu = qemu_bin or shutil.which("qemu-system-aarch64")
    if resolved_qemu is None:
        raise CompatInputError("qemu-system-aarch64 not found in PATH")

    try:
        manifest = load_manifest()
        kernel_spec = manifest.select_kernel(KERNEL_PROFILE)
    except (ManifestError, OSError) as exc:
        raise CompatInputError(f"Failed loading pinned kernel manifest: {exc}") from exc

    try:
        temp_ctx = tempfile.TemporaryDirectory(
            prefix="frico-compat-input-", dir=resolved_scratch
        )
    except OSError as exc:
        raise CompatInputError(
            f"Failed creating scratch directory under {resolved_scratch}: {exc}"
        ) from exc

    with temp_ctx as work:
        work_path = Path(work)
        image_path = prepare_pinned_phoenix_image(kernel_gzip, work_path, kernel_spec)
        init_bytes = (
            _read_verified_init_bin(init_bin)
            if init_bin is not None
            else build_compat_input_init(work_path)
        )
        nonce = secrets.token_hex(16)
        initrd_path = build_probe_initramfs(
            init_bytes, nonce, work_path / "initramfs.cpio.gz"
        )
        try:
            cmd = build_qemu_command(
                qemu_bin=resolved_qemu,
                kernel_path=image_path,
                initramfs_path=initrd_path,
                cpu="cortex-a76",
                memory_mb=512,
                smp=1,
                init_path="/init",
            )
        except RunnerError as exc:
            raise CompatInputError(str(exc)) from exc
        console_text, exit_code, timed_out, truncated = _run_qemu_capture(
            cmd, timeout_seconds=timeout_seconds
        )

    return parse_console_report(
        console_text,
        nonce=nonce,
        kernel_spec=kernel_spec,
        qemu_exit_code=exit_code,
        timed_out=timed_out,
        truncated=truncated,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the isolated ARM64 Phoenix 7.2-15 PR_SET_COMPAT_INPUT / evdev ABI diagnostic."
    )
    parser.add_argument(
        "--kernel-gzip",
        required=True,
        type=Path,
        help="Path to pinned phoenix-7.2-15-Image.gz.",
    )
    parser.add_argument(
        "--scratch",
        required=True,
        type=Path,
        help="Existing private scratch directory outside the checkout.",
    )
    parser.add_argument(
        "--init-bin",
        type=Path,
        default=None,
        help="Optional prebuilt static aarch64 compat-input-init ELF.",
    )
    parser.add_argument(
        "--qemu-bin",
        default=None,
        help="Optional path to qemu-system-aarch64.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=_DEFAULT_GUEST_TIMEOUT_SECONDS,
        help="Guest wall-clock timeout in seconds (default: 60).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON report.",
    )
    args = parser.parse_args(argv)
    try:
        report = run_compat_input_diagnostic(
            kernel_gzip=args.kernel_gzip,
            scratch=args.scratch,
            init_bin=args.init_bin,
            qemu_bin=args.qemu_bin,
            timeout_seconds=args.timeout,
        )
    except CompatInputError as exc:
        print(f"compat-input error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    else:
        print(format_human_summary(report))
    return 0 if report.verdict != "unexpected" else 1


if __name__ == "__main__":
    raise SystemExit(main())
