# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Isolated ARM64 OpenXR PICO 4 controller action pipeline verifier.

Reuses the pinned FOSS Monado + OpenXR loader + Mesa Lavapipe closure and
closed ``bwrap --unshare-all --clearenv`` + ``qemu-aarch64`` sandbox helpers
read-only from ``xr/tools/real_monado_service_diag.py`` without duplicating
package manifests or downloading anything at verification time.

Emulation & privacy boundaries:
  - Genuine ARM64 ``/usr/bin/monado-service`` (``pico4-monado-25.1.0-41``)
    supports only simulated ``simple``, ``wmr``, and ``ml2`` controllers (no
    simulated PICO 4 controller).
  - Suggesting only ``/interaction_profiles/bytedance/pico4_controller``
    verifies schema acceptance, attach, focused ``xrSyncActions``, and honest
    inactive/absent controller state (``current_interaction_profile=null``,
    ``is_active=false``).
  - An explicit opt-in ``--allow-simulated-fallback-profile`` control against
    ``SIMULATED_LEFT=wmr`` / ``SIMULATED_RIGHT=wmr`` verifies active end-to-end
    left/right button, float trigger, and grip/aim pose action queries while
    explicitly classifying input as emulated fallback (never physical PICO 4).
  - Never activates haptics, never retains private service logs, and never
    emits raw pose coordinates, serials, device/system IDs, raw runtime/system
    names, or host filesystem paths.
"""

from __future__ import annotations

import argparse
from contextlib import AbstractContextManager, ExitStack
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import ModuleType
from typing import BinaryIO, Protocol, TypedDict, cast

from ._outcome_eval import (
    EXPECTED_PICO4_PROFILE,
    EXPECTED_SIMPLE_PROFILE,
    EXPECTED_SIMULATED_FALLBACK_PROFILE,
    FORBIDDEN_REPORT_TOKENS,
    JsonObject,
    _object,
    evaluate_controller_actions_outcome,
)
from .build import (
    CONTROLLERS_DIR,
    DEFAULT_GLIBC_TARGET,
    DEFAULT_OPENXR_INCLUDE_DIR,
    DEFAULT_SRC_PATH,
    ControllerActionsError,
    compile_controller_actions_client,
)

REPO_ROOT = CONTROLLERS_DIR.parent.parent
DEFAULT_QEMU_CPU = "cortex-a76"

__all__ = [
    "CONTROLLERS_DIR",
    "DEFAULT_GLIBC_TARGET",
    "DEFAULT_OPENXR_INCLUDE_DIR",
    "DEFAULT_QEMU_CPU",
    "DEFAULT_SRC_PATH",
    "EXPECTED_PICO4_PROFILE",
    "EXPECTED_SIMPLE_PROFILE",
    "EXPECTED_SIMULATED_FALLBACK_PROFILE",
    "REPO_ROOT",
    "ControllerActionsError",
    "JsonObject",
    "compile_controller_actions_client",
    "controller_actions_contract",
    "evaluate_controller_actions_outcome",
    "main",
    "run_controller_actions_diagnostic",
]


class _PackagePin(TypedDict):
    name: str
    filename: str
    size: int
    sha256: str


class _ServicePins(TypedDict):
    icd_manifest_path: str
    packages: list[_PackagePin]


class _StageResult(TypedDict, total=False):
    verified_package_count: int


class _ServiceResult(TypedDict, total=False):
    client_stdout: str
    client_rc: int
    socket_ready: bool
    service_rc: int
    supervisor_rc: int
    client_timed_out: bool


class _ServiceDiag(Protocol):
    def resolve_service_closure_pins(self, repo_root: Path) -> _ServicePins: ...

    def verify_and_stage_service_inputs(
        self, inputs_dir: Path, base_root: Path, icd_root: Path, *, repo_root: Path
    ) -> _StageResult: ...

    def _build_hardlinked_usr_with_icd(
        self, base_usr: Path, icd_usr: Path, out_usr: Path
    ) -> None: ...

    def _compile_sandbox_supervisor(self, out_path: Path) -> None: ...

    def _run_service_case_in_bwrap(
        self,
        *,
        usr_root: Path,
        etc_root: Path,
        supervisor_bin: Path,
        ldso_host: str,
        emu_binds: list[str],
        qemu_cpu: str,
        client_argv: list[str],
        extra_env: dict[str, str],
        socket_timeout_s: int,
        client_timeout_s: int,
    ) -> _ServiceResult: ...


class _ClientDiag(Protocol):
    DiagError: type[RuntimeError]

    def _collect_host_qemu_emu_binds(self) -> tuple[str, list[str]]: ...

    def _package_snapshot(
        self, path: Path, digest: tuple[str, int], directory: Path
    ) -> AbstractContextManager[tuple[BinaryIO, tuple[str, int]]]: ...

    def _extract_allowlisted_from_pkg(
        self, pkg_path: Path, allow_files: set[str], verified: BinaryIO
    ) -> tuple[list[str], dict[str, tuple[str, bytes | str]]]: ...


def _validate_existing_dir(path: Path, *, label: str) -> Path:
    try:
        if path.is_symlink():
            raise ControllerActionsError(f"{label} must not be a symlink")
        if not path.is_dir():
            raise ControllerActionsError(
                f"{label} does not exist or is not a directory"
            )
        return path.resolve()
    except ControllerActionsError:
        raise
    except OSError:
        raise ControllerActionsError(f"{label} is not accessible") from None


def _load_module_readonly(module_name: str, file_path: Path) -> ModuleType:
    """Import a sibling repo Python module read-only without creating __pycache__."""
    try:
        if not file_path.is_file() or file_path.is_symlink():
            raise ControllerActionsError("required helper module missing or symlinked")
    except OSError:
        raise ControllerActionsError(
            "required helper module is not accessible"
        ) from None

    prev = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        parent_str = str(file_path.parent)
        if parent_str not in sys.path:
            sys.path.insert(0, parent_str)
        spec = importlib.util.spec_from_file_location(module_name, file_path)
        if spec is None or spec.loader is None:
            raise ControllerActionsError("failed loading required helper module spec")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = mod
        spec.loader.exec_module(mod)
        return mod
    except ControllerActionsError:
        raise
    except Exception:  # noqa: BLE001 -- Imported helpers may raise path-bearing errors.
        raise ControllerActionsError(
            "failed importing required helper module"
        ) from None
    finally:
        sys.dont_write_bytecode = prev


def _load_service_and_client_diag(
    repo_root: Path = REPO_ROOT,
) -> tuple[_ServiceDiag, _ClientDiag]:
    cli_path = repo_root / "xr/tools/real_monado_openxr_diag.py"
    svc_path = repo_root / "xr/tools/real_monado_service_diag.py"
    client_mod = _load_module_readonly("_frico_ctrl_oxr_client_diag_ro", cli_path)
    svc_mod = _load_module_readonly("_frico_ctrl_oxr_svc_diag_ro", svc_path)
    return cast(_ServiceDiag, svc_mod), cast(_ClientDiag, client_mod)


def _stage_guest_pthread(
    inputs_dir: Path,
    base_root: Path,
    pins: _ServicePins,
    client: _ClientDiag,
    *,
    scratch_dir: Path,
) -> None:
    # GNU Rust std linked against the same glibc 2.31 ABI also needs the
    # pthread SONAME. Stage it from the existing verified glibc archive.
    member = "usr/lib/libpthread.so.0"
    dest = base_root / member
    glibc = next(pin for pin in pins["packages"] if pin["name"] == "glibc")
    archive = inputs_dir / glibc["filename"]
    with ExitStack() as stack:
        try:
            verified, _ = stack.enter_context(
                client._package_snapshot(
                    archive, (glibc["sha256"], glibc["size"]), scratch_dir
                )
            )
        except client.DiagError:
            raise ControllerActionsError(
                "pinned glibc archive failed controller dependency verification"
            ) from None
        _, files = client._extract_allowlisted_from_pkg(archive, {member}, verified)
    kind, payload = files[member]
    if (
        kind != "file"
        or not isinstance(payload, bytes)
        or len(payload) < 64
        or (payload[:6] != b"\x7fELF\x02\x01" or payload[16:20] != b"\x03\x00\xb7\x00")
    ):
        raise ControllerActionsError(
            "controller pthread dependency is not an ARM64 ELF shared object"
        )
    if dest.is_symlink() or (dest.exists() and dest.read_bytes() != payload):
        raise ControllerActionsError(
            "controller pthread dependency conflicts with guest staging"
        )
    if not dest.exists():
        with dest.open("xb") as output:
            output.write(payload)


def controller_actions_contract() -> JsonObject:
    """Return machine-readable contract for isolated ARM64 PICO 4 controller verification."""
    return {
        "schema_version": 1,
        "component": "frico-xr-controller-actions",
        "target_profile": EXPECTED_PICO4_PROFILE,
        "simulated_fallback_control_profile": EXPECTED_SIMULATED_FALLBACK_PROFILE,
        "exercised_actions": {
            "left_hand": [
                "/user/hand/left/input/x/click",
                "/user/hand/left/input/y/click",
                "/user/hand/left/input/menu/click",
                "/user/hand/left/input/trigger/click",
                "/user/hand/left/input/trigger/value",
                "/user/hand/left/input/grip/pose",
                "/user/hand/left/input/aim/pose",
            ],
            "right_hand": [
                "/user/hand/right/input/a/click",
                "/user/hand/right/input/b/click",
                "/user/hand/right/input/menu/click",
                "/user/hand/right/input/trigger/click",
                "/user/hand/right/input/trigger/value",
                "/user/hand/right/input/grip/pose",
                "/user/hand/right/input/aim/pose",
            ],
            "unbound_control_action": "unbound_control_btn",
            "haptics_bound_or_invoked": False,
        },
        "cases": [
            "pico4_profile_only",
            "pico4_with_simulated_wmr_control",
            "negative_missing_bd_extension",
            "negative_wrong_profile_or_component",
            "negative_unfocused_and_invalid_sequences",
            "negative_no_service",
        ],
        "simulation_limits": {
            "pinned_monado_simulated_controllers": ["simple", "wmr", "ml2"],
            "simulated_pico4_controller_available": False,
            "pico4_only_expected_classification": "accepted_bindings_no_active_controllers",
            "wmr_fallback_expected_classification": "emulated_simulated_fallback_active",
            "physical_pico4_controllers_verified": False,
        },
        "privacy_and_safety": {
            "read_only_openxr_client": True,
            "haptics_invoked": False,
            "raw_pose_values_omitted": True,
            "raw_runtime_and_system_names_omitted": True,
            "serials_and_paths_omitted": True,
            "service_logs_retained": False,
        },
    }


def _run_no_service_client_in_bwrap(
    *,
    usr_root: Path,
    etc_root: Path,
    ldso_host: str,
    emu_binds: list[str],
    qemu_cpu: str,
    client_argv: list[str],
    extra_env: dict[str, str],
    timeout_s: int,
) -> tuple[int, str]:
    bwrap = shutil.which("bwrap")
    if not bwrap:
        raise ControllerActionsError("bwrap not found")
    cmd = [
        bwrap,
        "--unshare-all",
        "--die-with-parent",
        "--clearenv",
        "--ro-bind",
        str(usr_root),
        "/usr",
        "--ro-bind",
        str(etc_root),
        "/etc",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/bin",
        "/bin",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/run",
        "--dir",
        "/home/guest",
        "--dir",
        "/host-emu",
        "--dir",
        "/host-emu/lib",
        "--setenv",
        "PATH",
        "/usr/bin:/bin",
        "--setenv",
        "HOME",
        "/home/guest",
        "--setenv",
        "XDG_RUNTIME_DIR",
        "/run",
        "--setenv",
        "XR_RUNTIME_JSON",
        "/usr/share/openxr/1/openxr_monado.json",
    ]
    cmd.extend(emu_binds)
    for k, v in extra_env.items():
        cmd.extend(["--setenv", k, v])
    cmd.extend(
        [
            ldso_host,
            "--library-path",
            "/host-emu/lib",
            "/host-emu/qemu-aarch64",
            "-cpu",
            qemu_cpu,
            *client_argv,
        ]
    )
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, check=False, timeout=timeout_s
        )
    except subprocess.TimeoutExpired:
        raise ControllerActionsError(
            "isolated no-service client execution timed out"
        ) from None
    except OSError:
        raise ControllerActionsError(
            "failed invoking isolated no-service client"
        ) from None
    return proc.returncode, proc.stdout


def run_controller_actions_diagnostic(
    inputs_dir: Path,
    *,
    work_dir: Path | None = None,
    qemu_cpu: str = DEFAULT_QEMU_CPU,
    socket_timeout_s: int = 20,
    client_timeout_s: int = 45,
    repo_root: Path = REPO_ROOT,
) -> JsonObject:
    """Run all 6 isolated ARM64 Monado PICO 4 controller action cases."""
    verified_inputs = _validate_existing_dir(inputs_dir, label="inputs_dir")
    base_tmp: str | None = None
    verified_work_dir: Path | None = None
    if work_dir is not None:
        verified_work_dir = _validate_existing_dir(work_dir, label="work_dir")
        base_tmp = str(verified_work_dir)

    svc_mod, client_mod = _load_service_and_client_diag(repo_root)
    try:
        ldso_host, emu_binds = client_mod._collect_host_qemu_emu_binds()
        pins = svc_mod.resolve_service_closure_pins(repo_root)
        icd_path = pins["icd_manifest_path"]
    except ControllerActionsError:
        raise
    except Exception:  # noqa: BLE001 -- Do not serialize helper exception details.
        raise ControllerActionsError(
            "emulation runtime discovery or pin resolution failed"
        ) from None

    all_errors: list[str] = []
    cases: dict[str, JsonObject] = {}

    try:
        temp_ctx = tempfile.TemporaryDirectory(prefix="frico-xr-ctrl-", dir=base_tmp)
    except OSError:
        raise ControllerActionsError(
            "failed creating disposable scratch directory"
        ) from None

    with temp_ctx as td:
        td_path = Path(td)
        forbidden_paths = tuple(
            p
            for p in (
                str(inputs_dir),
                str(verified_inputs),
                str(work_dir) if work_dir is not None else "",
                str(verified_work_dir) if verified_work_dir is not None else "",
                str(td_path),
            )
            if p
        )

        client_bin = compile_controller_actions_client(
            td_path / "frico-xr-controller-actions-aarch64",
            work_dir=td_path,
            arch="aarch64",
        )

        base_root = td_path / "base_root"
        icd_root = td_path / "icd_root"
        icd_root.mkdir(parents=True, exist_ok=True)
        try:
            staging = svc_mod.verify_and_stage_service_inputs(
                verified_inputs, base_root, icd_root, repo_root=repo_root
            )
            _stage_guest_pthread(
                verified_inputs, base_root, pins, client_mod, scratch_dir=td_path
            )
        except ControllerActionsError:
            raise
        except Exception:  # noqa: BLE001 -- Staging may expose paths in helper errors.
            raise ControllerActionsError(
                "inputs verification or staging failed"
            ) from None

        try:
            (base_root / "usr/bin").mkdir(parents=True, exist_ok=True)
            (base_root / "etc/openxr/1").mkdir(parents=True, exist_ok=True)
            dst_bin = base_root / "usr/bin/frico-xr-controller-actions"
            dst_bin.write_bytes(client_bin.read_bytes())
            os.chmod(dst_bin, 0o755)
            usr_with_icd = td_path / "usr_with_icd"
            svc_mod._build_hardlinked_usr_with_icd(
                base_root / "usr", icd_root / "usr", usr_with_icd
            )
            etc_root = base_root / "etc"
        except Exception:  # noqa: BLE001 -- Do not serialize overlay exception details.
            raise ControllerActionsError("sysroot overlay assembly failed") from None

        supervisor_bin = td_path / "supervisor"
        try:
            svc_mod._compile_sandbox_supervisor(supervisor_bin)
        except subprocess.TimeoutExpired:
            raise ControllerActionsError(
                "sandbox supervisor compilation timed out"
            ) from None
        except Exception:  # noqa: BLE001 -- Compiler diagnostics may contain paths.
            raise ControllerActionsError(
                "sandbox supervisor compilation failed"
            ) from None

        base_lavapipe_env = {
            "XRT_NO_STDIN": "1",
            "IPC_EXIT_ON_DISCONNECT": "1",
            "XRT_COMPOSITOR_NULL": "1",
            "SIMULATED_ENABLE": "1",
            "VK_DRIVER_FILES": icd_path,
            "VK_ICD_FILENAMES": icd_path,
            "LP_NUM_THREADS": "2",
        }

        def _parse_json(text: str) -> JsonObject | None:
            try:
                return _object(json.loads(text))
            except json.JSONDecodeError:
                return None

        service_cases = [
            (
                "pico4_profile_only",
                {
                    **base_lavapipe_env,
                    "SIMULATED_LEFT": "simple",
                    "SIMULATED_RIGHT": "simple",
                },
                ["/usr/bin/frico-xr-controller-actions", "--mode", "pico4-only"],
            ),
            (
                "pico4_with_simulated_wmr_control",
                {
                    **base_lavapipe_env,
                    "SIMULATED_LEFT": "wmr",
                    "SIMULATED_RIGHT": "wmr",
                },
                [
                    "/usr/bin/frico-xr-controller-actions",
                    "--mode",
                    "pico4-simulated-fallback",
                    "--allow-simulated-fallback-profile",
                ],
            ),
            (
                "negative_missing_bd_extension",
                {
                    **base_lavapipe_env,
                    "SIMULATED_LEFT": "simple",
                    "SIMULATED_RIGHT": "simple",
                },
                [
                    "/usr/bin/frico-xr-controller-actions",
                    "--mode",
                    "negative-no-bd-ext",
                ],
            ),
            (
                "negative_wrong_profile_or_component",
                {
                    **base_lavapipe_env,
                    "SIMULATED_LEFT": "simple",
                    "SIMULATED_RIGHT": "simple",
                },
                ["/usr/bin/frico-xr-controller-actions", "--mode", "negative-profiles"],
            ),
            (
                "negative_unfocused_and_invalid_sequences",
                {
                    **base_lavapipe_env,
                    "SIMULATED_LEFT": "simple",
                    "SIMULATED_RIGHT": "simple",
                },
                [
                    "/usr/bin/frico-xr-controller-actions",
                    "--mode",
                    "negative-sequences",
                ],
            ),
        ]

        for name, env_map, argv in service_cases:
            try:
                res = svc_mod._run_service_case_in_bwrap(
                    usr_root=usr_with_icd,
                    etc_root=etc_root,
                    supervisor_bin=supervisor_bin,
                    ldso_host=ldso_host,
                    emu_binds=emu_binds,
                    qemu_cpu=qemu_cpu,
                    client_argv=argv,
                    extra_env=env_map,
                    socket_timeout_s=socket_timeout_s,
                    client_timeout_s=client_timeout_s,
                )
            except subprocess.TimeoutExpired:
                raise ControllerActionsError(
                    f"{name}: isolated service execution timed out"
                ) from None
            except Exception:  # noqa: BLE001 -- Service output may contain identifiers.
                raise ControllerActionsError(
                    f"{name}: isolated service execution failed"
                ) from None

            rep = _parse_json(res.get("client_stdout", ""))
            ok, errs, summ = evaluate_controller_actions_outcome(
                name,
                int(res.get("client_rc", 1)),
                rep,
                socket_ready=bool(res.get("socket_ready", False)),
                extra_forbidden=forbidden_paths,
            )
            supervisor_rc = res.get("supervisor_rc", 0)
            if supervisor_rc != 0:
                errs.append(f"{name}: sandbox supervisor exited {supervisor_rc}")
            if res.get("client_timed_out"):
                errs.append(f"{name}: client timed out")
            all_errors.extend(errs)
            redacted = bool(summ.get("report_redacted"))
            # Privacy: never retain service logs, and omit unsafe client reports completely.
            cases[name] = {
                "passed": ok and not errs,
                "errors": errs,
                "socket_ready": bool(res.get("socket_ready", False)),
                "service_rc": res.get("service_rc"),
                "supervisor_rc": res.get("supervisor_rc"),
                **summ,
                "report_omitted_due_to_privacy": redacted,
                "report": None if redacted else rep,
            }

        # Case 6: Genuine ARM64 loader + libopenxr_monado.so without monado-service running
        rc_ns, out_ns = _run_no_service_client_in_bwrap(
            usr_root=usr_with_icd,
            etc_root=etc_root,
            ldso_host=ldso_host,
            emu_binds=emu_binds,
            qemu_cpu=qemu_cpu,
            client_argv=[
                "/usr/bin/frico-xr-controller-actions",
                "--mode",
                "pico4-only",
            ],
            extra_env={"VK_DRIVER_FILES": icd_path, "VK_ICD_FILENAMES": icd_path},
            timeout_s=client_timeout_s,
        )
        rep_ns = _parse_json(out_ns)
        ok_ns, errs_ns, summ_ns = evaluate_controller_actions_outcome(
            "negative_no_service",
            rc_ns,
            rep_ns,
            socket_ready=False,
            extra_forbidden=forbidden_paths,
        )
        all_errors.extend(errs_ns)
        redacted_ns = bool(summ_ns.get("report_redacted"))
        cases["negative_no_service"] = {
            "passed": ok_ns,
            "errors": errs_ns,
            "socket_ready": False,
            **summ_ns,
            "report_omitted_due_to_privacy": redacted_ns,
            "report": None if redacted_ns else rep_ns,
        }

        result = {
            "schema_version": 1,
            "diagnostic": "frico-arm64-monado-pico4-controller-actions",
            "passed": not all_errors,
            "status": "pass" if not all_errors else "fail",
            "emulation_boundaries": {
                "runner": f"bwrap --unshare-all --clearenv + qemu-aarch64 -cpu {qemu_cpu}",
                "network_access": False,
                "hardware_devices_mounted": False,
                "simulated_hmd_only": True,
                "null_compositor_only": True,
                "lavapipe_emulation_only": True,
                "physical_pico4_controllers_verified": False,
                "haptics_invoked": False,
                "raw_pose_values_omitted": True,
                "service_logs_retained": False,
            },
            "staging_package_count": staging.get("verified_package_count"),
            "cases": cases,
            "errors": all_errors,
        }

        # Defense-in-depth serialization privacy barrier before returning.
        serialized = json.dumps(result, sort_keys=True)
        for token in (*FORBIDDEN_REPORT_TOKENS, *forbidden_paths):
            if token and token in serialized:
                raise ControllerActionsError(
                    "serialized output failed privacy redaction check"
                )
        return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="frico-xr-controllers",
        description="Isolated ARM64 OpenXR PICO 4 controller action pipeline verifier.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser(
        "contract",
        help="Print machine-readable controller action verification contract",
    )
    run_p = sub.add_parser(
        "run", help="Run isolated ARM64 Monado controller action checks"
    )
    run_p.add_argument(
        "--inputs-dir",
        required=True,
        type=Path,
        help="Read-only verified FOSS inputs dir",
    )
    run_p.add_argument(
        "--work-dir",
        type=Path,
        default=None,
        help="Optional disposable scratch parent dir",
    )
    run_p.add_argument("--qemu-cpu", default=DEFAULT_QEMU_CPU)
    run_p.add_argument("--socket-timeout", type=int, default=20)
    run_p.add_argument("--client-timeout", type=int, default=45)

    args = parser.parse_args(argv)
    if args.command == "contract":
        print(json.dumps(controller_actions_contract(), indent=2))
        return 0

    try:
        result = run_controller_actions_diagnostic(
            args.inputs_dir,
            work_dir=args.work_dir,
            qemu_cpu=args.qemu_cpu,
            socket_timeout_s=args.socket_timeout,
            client_timeout_s=args.client_timeout,
        )
    except ControllerActionsError as exc:
        print(
            json.dumps(
                {"passed": False, "status": "error", "error": str(exc)}, indent=2
            )
        )
        return 2
    except Exception:  # noqa: BLE001 -- The CLI fails closed without private diagnostics.
        print(
            json.dumps(
                {
                    "passed": False,
                    "status": "error",
                    "error": "unexpected controller verification error",
                },
                indent=2,
            )
        )
        return 2

    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1
