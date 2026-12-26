# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Explicit opt-in transport for the pinned, simulated OpenVR driver lifecycle."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import selectors
import stat
import subprocess
import tempfile
import time
from typing import Literal, TypedDict

from frico_xr_driver._smoke_launch import (
    _resolve_qemu_host_libs,
    build_isolated_qemu_command,
    compile_probe,
)
from frico_xr_driver._smoke_manifest import (
    DEFAULT_MANIFEST_PATH,
    DriverSmokeError,
    load_manifest,
)
from frico_xr_driver._smoke_sysroot import _extract_elf_build_id_bytes
from frico_xr_driver.smoke import (
    _import_vm_helpers,
    _validate_work_dir,
    stage_verified_sysroot,
    verify_package_inputs,
)

SDK_BYTES = 176_606
SDK_SHA256 = "3356bc35d1ee535b0df51a77d43323c8a9ecf978541f39e2cbee98e025cffae4"

STOCK_41_DRIVER_BYTES = 1_958_544
STOCK_41_DRIVER_SHA256 = (
    "7087f20389855e2d1f7cefde119acef7c74ea3f0389f3a9c61a9076248029906"
)
STOCK_41_DRIVER_BUILD_ID = "a03a939d251374efaa83c4d38a0db0bde83af851"

REPAIRED_SIMULATED_DRIVER_BYTES = 1_678_472
REPAIRED_SIMULATED_DRIVER_SHA256 = (
    "dd9b4f8c990561749892d0797c8fa91b35a9053f12c2c9f0bc383b53a167be64"
)
REPAIRED_SIMULATED_DRIVER_BUILD_ID = "fbefe6ddb38fb007feb3071ef2ea10bdf3f8f4e7"

DRIVER_GUEST_REL = "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so"

MODE_REGISTRATION_ONLY: Literal["registration-only"] = "registration-only"
MODE_FULL: Literal["full"] = "full"
LifecycleMode = Literal["registration-only", "full"]
DriverVariant = Literal[
    "stock", "repaired", "pico-only", "frame-pico", "controller-fixture"
]

GUEST_BIN = "/usr/bin/frico-openvr-lifecycle"
GUEST_ENV = {
    "FRICO_OPENVR_LIFECYCLE": "1",
    "SIMULATED_ENABLE": "1",
    "SIMULATED_LEFT": "wmr",
    "SIMULATED_RIGHT": "wmr",
}
CASE_TIMEOUT = 20
OUTPUT_LIMIT = 65_536

_STOCK_41_REFUSAL = (
    "Refused full mode for stock pico4-monado-25.1.0-41 "
    f"({STOCK_41_DRIVER_SHA256[:12]}...): "
    "monado-steamvr-battery.patch invokes xrt_device_get_battery_status after "
    "the first HMD pose callback while Monado v25.1.0 simulated_hmd_create leaves "
    "get_battery_status NULL (SIGSEGV). Use --mode registration-only for stock "
    "verification, or pass the exact pinned repaired simulation driver via "
    "--repaired-simulated-driver."
)
_REGISTRATION_ACTIVATION_NOTE = (
    "registration-only mode verifies stock pico4-monado-25.1.0-41 Init, device "
    "registration, synchronous GetPose, RunFrame, Cleanup, unload, and "
    "missing-interface refusal without calling Activate()."
)


class RunResult(TypedDict):
    case: str
    exit_code: int | None
    probe: dict[str, object]
    stderr: str


PinnedVariant = (
    DriverVariant | Literal["frame-controller-fixture", "frame-action-fixture"]
)


def _driver_pin(variant: PinnedVariant) -> tuple[int, str, str]:
    if variant == "frame-action-fixture":
        return (
            1_678_360,
            "fb442973c3c97fa4ac9a7a4aaa781231fd0a18252d0fb0bafdabb0451f6a606a",
            "db89b1c39e4fe18a9855c6d7a64f5557f35f13c1",
        )
    if variant == "frame-controller-fixture":
        return (
            1_678_296,
            "238192365ff172041fca1edee75612438bef648947ed47a9e55fa816215532e8",
            "b66195c6d38d02334f233aaf512d9b00142ea537",
        )
    if variant == "frame-pico":
        return (
            1_670_744,
            "77a401432c8a0f2d176b2259b3d65113593f24ff140abc0dc825d53cf3716f1a",
            "82bc68950b2a08c2a3b2e483016da9b49a187abd",
        )
    if variant == "pico-only":
        return (
            1_671_032,
            "41dac80eacef7ad94ab0af02e8f03cca438de3fa304f42ef124ccde0d51bed98",
            "6ae2c947bb28056ace106b9ff46355d706d292f3",
        )
    if variant == "controller-fixture":
        return (
            1_678_584,
            "680da4004d83ffb94a0ae449e45bc7ccc436f67181bd5e05804d2eb3cdbe2b0b",
            "031601161240df1259a192d40fcf48feb456b600",
        )
    if variant == "stock":
        return (
            STOCK_41_DRIVER_BYTES,
            STOCK_41_DRIVER_SHA256,
            STOCK_41_DRIVER_BUILD_ID,
        )
    if variant != "repaired":
        raise DriverSmokeError("Unsupported driver variant")
    return (
        REPAIRED_SIMULATED_DRIVER_BYTES,
        REPAIRED_SIMULATED_DRIVER_SHA256,
        REPAIRED_SIMULATED_DRIVER_BUILD_ID,
    )


def _verified_sdk(header: Path) -> bytes:
    # A bad input must fail before staging or starting the guest, including a FIFO or symlink.
    fd = os.open(header, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size != SDK_BYTES:
            raise DriverSmokeError("OpenVR header is not the pinned regular SDK file")
        data = stream.read(SDK_BYTES + 1)
    if len(data) != SDK_BYTES or hashlib.sha256(data).hexdigest() != SDK_SHA256:
        raise DriverSmokeError("OpenVR SDK header SHA-256 mismatch")
    return data


def _verify_pinned_driver_file(
    path: Path, variant: PinnedVariant, *, label: str
) -> bytes:
    expected_bytes, expected_sha, expected_build_id = _driver_pin(variant)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise DriverSmokeError(f"{label} is not a regular file")
        if info.st_size != expected_bytes:
            raise DriverSmokeError(
                f"{label} size mismatch for pinned {variant} driver: "
                f"expected {expected_bytes} B, got {info.st_size} B"
            )
        data = stream.read(expected_bytes + 1)
    if len(data) != expected_bytes:
        raise DriverSmokeError(
            f"{label} size changed while reading: expected {expected_bytes} B, got {len(data)} B"
        )
    if (
        len(data) < 64
        or data[:4] != b"\x7fELF"
        or data[4] != 2  # ELFCLASS64
        or data[5] != 1  # ELFDATA2LSB
        or int.from_bytes(data[16:18], "little") != 3  # ET_DYN
        or int.from_bytes(data[18:20], "little") != 183  # EM_AARCH64
    ):
        raise DriverSmokeError(f"{label} must be an ELF64 AArch64 shared object")
    actual_sha = hashlib.sha256(data).hexdigest()
    if actual_sha != expected_sha:
        raise DriverSmokeError(
            f"{label} SHA-256 mismatch for pinned {variant} driver: "
            f"expected {expected_sha}, got {actual_sha}"
        )
    actual_build_id = _extract_elf_build_id_bytes(data)
    if actual_build_id != expected_build_id:
        raise DriverSmokeError(
            f"{label} ELF Build ID mismatch for pinned {variant} driver: "
            f"expected {expected_build_id}, got {actual_build_id}"
        )
    return data


def _execute(argv: list[str]) -> tuple[int, str, str]:
    deadline = time.monotonic() + CASE_TIMEOUT
    with (
        subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        ) as process,
        selectors.DefaultSelector() as selector,
    ):
        assert process.stdout is not None and process.stderr is not None
        stdout, stderr = bytearray(), bytearray()
        selector.register(process.stdout, selectors.EVENT_READ, stdout)
        selector.register(process.stderr, selectors.EVENT_READ, stderr)
        try:
            while selector.get_map():
                remaining = deadline - time.monotonic()
                ready = selector.select(remaining) if remaining > 0 else []
                if not ready:
                    raise DriverSmokeError(
                        f"Isolated OpenVR run exceeded {CASE_TIMEOUT}s"
                    )
                for key, _ in ready:
                    data = os.read(key.fd, 4096)
                    if not data:
                        selector.unregister(key.fileobj)
                        continue
                    output: bytearray = key.data
                    output.extend(data)
                    if len(output) > OUTPUT_LIMIT:
                        raise DriverSmokeError(
                            "Isolated OpenVR output exceeded the fixed limit"
                        )
            try:
                code = process.wait(timeout=max(0.0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired as exc:
                raise DriverSmokeError(
                    f"Isolated OpenVR run exceeded {CASE_TIMEOUT}s"
                ) from exc
        finally:
            if process.poll() is None:
                # The shared bwrap launcher uses --die-with-parent.
                process.kill()
    return code, stdout.decode("utf-8", "replace"), stderr.decode("utf-8", "replace")


def _run_case(sysroot: Path, case: str, variant: DriverVariant) -> RunResult:
    if case == "simulated" and variant == "stock":
        raise DriverSmokeError(_STOCK_41_REFUSAL)
    allowed = {
        "stock": ("missing-settings", "registration"),
        "repaired": ("missing-settings", "registration", "simulated"),
        "pico-only": ("missing-settings", "no-hardware"),
        "frame-pico": ("missing-settings", "no-hardware"),
        "controller-fixture": (
            "missing-settings",
            "hmd-only",
            "left-only",
            "right-only",
            "simulated",
        ),
    }
    if case not in allowed[variant]:
        raise DriverSmokeError(f"Unsupported lifecycle case: {case!r}")
    guest_env = GUEST_ENV.copy()
    if case in ("hmd-only", "left-only"):
        del guest_env["SIMULATED_RIGHT"]
    if case in ("hmd-only", "right-only"):
        del guest_env["SIMULATED_LEFT"]
    # Authenticate the exact staged driver bytes before every guest invocation so
    # no direct helper call can pass an unauthenticated shared object to QEMU.
    _verify_pinned_driver_file(
        sysroot / DRIVER_GUEST_REL,
        variant,
        label="Staged guest driver_monado.so",
    )
    try:
        argv = build_isolated_qemu_command(
            sysroot,
            [GUEST_BIN, case, variant],
            resolve_qemu_host_libs=_resolve_qemu_host_libs,
            guest_env=guest_env,
        )
        code, stdout, stderr = _execute(argv)
    except (DriverSmokeError, OSError) as exc:
        return {
            "case": case,
            "exit_code": None,
            "probe": {"error": str(exc)},
            "stderr": "",
        }
    try:
        payload: object = json.loads(stdout)
    except json.JSONDecodeError:
        payload = {"error": "guest did not emit a lifecycle result"}
    probe: dict[str, object] = (
        {key: value for key, value in payload.items() if isinstance(key, str)}
        if isinstance(payload, dict)
        else {"error": "invalid guest lifecycle result"}
    )
    return {
        "case": case,
        "exit_code": code,
        "probe": probe,
        "stderr": stderr.replace(str(sysroot), "<guest-root>")[-4096:]
        if code != 0
        else "",
    }


def _case_passed(result: RunResult, expected_case: str, variant: DriverVariant) -> bool:
    expected_bytes, expected_sha, _ = _driver_pin(variant)
    probe = result["probe"]
    return (
        result["case"] == expected_case
        and result["exit_code"] == 0
        and probe.get("case") == expected_case
        and probe.get("passed") is True
        and probe.get("executed_driver_variant") == variant
        and probe.get("executed_driver_sha256") == expected_sha
        and probe.get("executed_driver_bytes") == expected_bytes
    )


def _int_triple(value: object) -> tuple[int, int, int] | None:
    if isinstance(value, list) and len(value) == 3:
        a, b, c = value
        if (
            isinstance(a, int)
            and not isinstance(a, bool)
            and isinstance(b, int)
            and not isinstance(b, bool)
            and isinstance(c, int)
            and not isinstance(c, bool)
        ):
            return (a, b, c)
    return None


def _evaluate_results(
    mode: LifecycleMode, variant: DriverVariant, results: list[RunResult]
) -> tuple[bool, bool]:
    """Return ``(passed, repaired_activation_verified)``; never green on partials."""
    by_case = {result["case"]: result for result in results}
    if mode == MODE_REGISTRATION_ONLY:
        if variant != "stock":
            return False, False
        expected = ("missing-settings", "registration")
        if len(results) != len(expected) or tuple(by_case) != expected:
            return False, False
        missing = by_case["missing-settings"]
        reg = by_case["registration"]
        passed = (
            _case_passed(missing, "missing-settings", "stock")
            and missing["probe"].get("init_result") == 105
            and missing["probe"].get("devices") == []
            and _case_passed(reg, "registration", "stock")
            and reg["probe"].get("init_result") == 0
            and reg["probe"].get("synchronous_hmd_moved") is True
            and reg["probe"].get("cleanup_returned") is True
            and reg["probe"].get("dlclose_returned") is True
        )
        return passed, False

    if variant != "repaired":
        return False, False
    expected_full = ("missing-settings", "registration", "simulated")
    if len(results) != len(expected_full) or tuple(by_case) != expected_full:
        return False, False
    missing = by_case["missing-settings"]
    reg = by_case["registration"]
    sim = by_case["simulated"]
    poses = _int_triple(sim["probe"].get("pose_callbacks"))
    sim_ok = (
        _case_passed(sim, "simulated", "repaired")
        and sim["probe"].get("activation_verified") is True
        and sim["probe"].get("init_result") == 0
        and sim["probe"].get("activated") == [True, True, True]
        and sim["probe"].get("deactivated") == [True, True, True]
        and sim["probe"].get("hmd_moved") is True
        and poses is not None
        and poses[0] >= 3
        and poses[1] >= 1
        and poses[2] >= 1
        and sim["probe"].get("driver_input_003_requested") is True
        and sim["probe"].get("eye_transform") is True
        and sim["probe"].get("cleanup_returned") is True
        and sim["probe"].get("dlclose_returned") is True
    )
    reg_ok = (
        _case_passed(missing, "missing-settings", "repaired")
        and missing["probe"].get("init_result") == 105
        and missing["probe"].get("devices") == []
        and _case_passed(reg, "registration", "repaired")
        and reg["probe"].get("init_result") == 0
        and reg["probe"].get("synchronous_hmd_moved") is True
    )
    full_passed = reg_ok and sim_ok
    return full_passed, full_passed


def _prepare_guest(stage: Path, pkg_dir: Path, sdk: bytes) -> tuple[Path, int]:
    """Compile one lifecycle host beside the intact verified stock closure."""
    include = stage / "sdk"
    include.mkdir()
    (include / "openvr_driver.h").write_bytes(sdk)
    sysroot = stage / "sysroot"
    staged = stage_verified_sysroot(
        load_manifest(DEFAULT_MANIFEST_PATH), pkg_dir, sysroot
    )
    _verify_pinned_driver_file(
        sysroot / DRIVER_GUEST_REL, "stock", label="Staged stock driver"
    )
    compile_probe(
        sysroot / GUEST_BIN.removeprefix("/"),
        openvr_include_dir=include,
        work_dir=stage,
        import_vm_helpers=_import_vm_helpers,
        lifecycle=True,
    )
    return sysroot, int(staged["verified_elf_members_count"])


def run_openvr_lifecycle(
    *,
    mode: LifecycleMode,
    pkg_dir: Path,
    work_dir: Path,
    openvr_header: Path,
    repaired_simulated_driver: Path | None = None,
) -> tuple[int, dict[str, object]]:
    """Run the authenticated stock registration-only or pinned repaired full diagnostic."""
    if mode == MODE_REGISTRATION_ONLY and repaired_simulated_driver is not None:
        raise DriverSmokeError(
            "--repaired-simulated-driver is only permitted with --mode full; "
            "registration-only mode verifies stock pico4-monado-25.1.0-41 only"
        )
    sdk = _verified_sdk(openvr_header)
    repaired_bytes: bytes | None = None
    if repaired_simulated_driver is not None:
        repaired_bytes = _verify_pinned_driver_file(
            repaired_simulated_driver,
            "repaired",
            label="--repaired-simulated-driver",
        )
    manifest = load_manifest(DEFAULT_MANIFEST_PATH)
    driver_rel = str(manifest.driver_target["path"]).lstrip("/")
    if driver_rel != DRIVER_GUEST_REL:
        raise DriverSmokeError(f"Unexpected manifest driver path: {driver_rel}")
    stock_spec = manifest.expected_member_digests[driver_rel]
    if (
        stock_spec.sha256 != STOCK_41_DRIVER_SHA256
        or stock_spec.size != STOCK_41_DRIVER_BYTES
        or stock_spec.elf_build_id != STOCK_41_DRIVER_BUILD_ID
    ):
        raise DriverSmokeError("Manifest stock driver pin does not match hardened pin")

    protected = [pkg_dir, openvr_header]
    if repaired_simulated_driver is not None:
        protected.append(repaired_simulated_driver)
    work = _validate_work_dir(work_dir, protected)

    pkg_check = verify_package_inputs(manifest, pkg_dir)
    if not pkg_check["passed"]:
        errors = "; ".join(str(err) for err in pkg_check["errors"])
        raise DriverSmokeError(f"Package verification failed: {errors}")

    if mode == MODE_FULL and repaired_bytes is None:
        return (
            1,
            {
                "passed": False,
                "mode": mode,
                "driver_variant": "pinned-stock-41",
                "stock_driver_sha256": STOCK_41_DRIVER_SHA256,
                "stock_driver_bytes": STOCK_41_DRIVER_BYTES,
                "stock_driver_passed_full": False,
                "stock_activation_verified": False,
                "repaired_activation_verified": False,
                "activation_verified": False,
                "refused_before_guest": True,
                "manifest_name": manifest.name,
                "sdk_sha256": SDK_SHA256,
                "error": _STOCK_41_REFUSAL,
                "cases": [],
            },
        )

    variant: DriverVariant = "repaired" if repaired_bytes is not None else "stock"
    work.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="openvr-lifecycle-", dir=work) as temporary:
        sysroot, total_stock_elfs = _prepare_guest(Path(temporary), pkg_dir, sdk)
        if repaired_bytes is not None:
            target_so = sysroot / driver_rel
            target_so.write_bytes(repaired_bytes)
            target_so.chmod(0o755)
        # Re-verify actual bytes on disk inside sysroot before compiling or launching.
        _verify_pinned_driver_file(
            sysroot / driver_rel, variant, label="Staged guest driver_monado.so"
        )
        selected_cases = (
            ("missing-settings", "registration")
            if mode == MODE_REGISTRATION_ONLY
            else ("missing-settings", "registration", "simulated")
        )
        results = [_run_case(sysroot, case, variant) for case in selected_cases]

    passed, repaired_activation_verified = _evaluate_results(mode, variant, results)
    if variant == "stock":
        payload: dict[str, object] = {
            "passed": passed,
            "mode": mode,
            "driver_variant": "pinned-stock-41",
            "stock_driver_sha256": STOCK_41_DRIVER_SHA256,
            "stock_driver_bytes": STOCK_41_DRIVER_BYTES,
            "executed_driver_sha256": STOCK_41_DRIVER_SHA256,
            "executed_driver_bytes": STOCK_41_DRIVER_BYTES,
            "stock_closure_verified_elf_members": total_stock_elfs,
            "substituted_driver": None,
            "stock_activation_verified": False,
            "repaired_activation_verified": False,
            "activation_verified": False,
            "refused_before_guest": False,
            "manifest_name": manifest.name,
            "sdk_sha256": SDK_SHA256,
            "activation_note": _REGISTRATION_ACTIVATION_NOTE,
            "cases": results,
        }
    else:
        payload = {
            "passed": passed,
            "mode": mode,
            "driver_variant": "pinned-repaired-simulated-hmd",
            "stock_driver_sha256": STOCK_41_DRIVER_SHA256,
            "stock_driver_bytes": STOCK_41_DRIVER_BYTES,
            "stock_driver_passed_full": False,
            "stock_closure_unchanged_elf_members": total_stock_elfs - 1,
            "substituted_driver": {
                "guest_path": f"/{driver_rel}",
                "variant": "repaired-simulated-hmd",
                "sha256": REPAIRED_SIMULATED_DRIVER_SHA256,
                "bytes": REPAIRED_SIMULATED_DRIVER_BYTES,
                "elf_build_id": REPAIRED_SIMULATED_DRIVER_BUILD_ID,
                "replaced_stock_sha256": STOCK_41_DRIVER_SHA256,
            },
            "executed_driver_sha256": REPAIRED_SIMULATED_DRIVER_SHA256,
            "executed_driver_bytes": REPAIRED_SIMULATED_DRIVER_BYTES,
            "stock_activation_verified": False,
            "repaired_activation_verified": repaired_activation_verified,
            "activation_verified": repaired_activation_verified,
            "refused_before_guest": False,
            "manifest_name": manifest.name,
            "sdk_sha256": SDK_SHA256,
            "cases": results,
        }
    return (0 if passed else 1), payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--mode",
        choices=(MODE_REGISTRATION_ONLY, MODE_FULL),
        default=MODE_REGISTRATION_ONLY,
        help=(
            "registration-only (default for stock -41, no Activate()) or full "
            "(refuses stock -41; accepts only the exact pinned repaired simulation "
            "driver via --repaired-simulated-driver)."
        ),
    )
    parser.add_argument("--pkg-dir", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--openvr-header", type=Path, required=True)
    parser.add_argument(
        "--repaired-simulated-driver",
        type=Path,
        default=None,
        help=(
            "Exact pinned repaired ARM64 driver_monado.so built from the "
            "reproducible upstream Monado simulated_hmd repair recipe "
            "(--mode full only; hardcoded fixed size, SHA-256, and ELF Build ID)."
        ),
    )
    args = parser.parse_args(argv)
    mode: LifecycleMode = args.mode
    try:
        code, payload = run_openvr_lifecycle(
            mode=mode,
            pkg_dir=args.pkg_dir,
            work_dir=args.work_dir,
            openvr_header=args.openvr_header,
            repaired_simulated_driver=args.repaired_simulated_driver,
        )
        print(json.dumps(payload))
        return code
    except (DriverSmokeError, OSError) as exc:
        print(
            json.dumps(
                {
                    "passed": False,
                    "mode": mode,
                    "stock_activation_verified": False,
                    "repaired_activation_verified": False,
                    "activation_verified": False,
                    "error": str(exc),
                }
            )
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
