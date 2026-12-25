# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Opt-in isolated ARM64 PipeWire 1:1.6.8 client-to-client stereo IPC diagnostic."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import suppress
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
from typing import Any, Protocol

from _frico_audio_contract import DEFAULT_QEMU_CPU, AudioDiagError
from _frico_audio_probe import ProbeBuildInfo, _parse_kv_stdout

from frico_system.ext4 import Ext4Error, reject_symlink_ancestry
from frico_system.integrity import IntegrityError, sha256_file_bounded
from frico_system.vfs import parse_elf_header

IPC_AUDIO_PACKAGES: tuple[str, ...] = (
    "glibc",
    "gcc-libs",
    "systemd-libs",
    "libcap",
    "libpipewire",
    "pipewire",
    "pipewire-audio",
    "pico4-audio",
)

# Reused read-only from system/network/network_pins.json so unmodified PipeWire 1:1.6.8
# loads stock pipewire.conf with mandatory libpipewire-module-access (links libglib -> libpcre2).
IPC_NETWORK_REUSE_PACKAGES: tuple[str, ...] = (
    "glib2",
    "pcre2",
)

IPC_REQUIRED_PACKAGES: tuple[str, ...] = (
    *IPC_AUDIO_PACKAGES,
    *IPC_NETWORK_REUSE_PACKAGES,
)

# Strictly excludes SPA-ALSA, overpressure-spa-alsa, and WirePlumber plugins so
# Stage 1 runs unmodified PipeWire with zero emulated sound sink devices.
IPC_KEEP_PREFIXES: tuple[str, ...] = (
    "usr/lib/ld-linux-aarch64",
    "usr/lib/libc.so",
    "usr/lib/libm.so",
    "usr/lib/libdl.so",
    "usr/lib/libpthread.so",
    "usr/lib/librt.so",
    "usr/lib/libgcc_s.so",
    "usr/lib/libcap.so",
    "usr/lib/libsystemd.so",
    "usr/lib/libglib-2.0.so",
    "usr/lib/libpcre2-8.so",
    "usr/lib/libpipewire-0.3.so",
    "usr/lib/pipewire-0.3/",
    "usr/lib/spa-0.2/support/",
    "usr/lib/spa-0.2/audioconvert/",
    "usr/lib/spa-0.2/audiomixer/",
    "usr/share/pipewire/",
    "etc/pipewire/",
)

IPC_KEEP_EXACT: frozenset[str] = frozenset(
    {
        "usr/bin/pipewire",
        "usr/bin/pw-link",
    }
)

IPC_READBACK_BINARIES: tuple[str, ...] = (
    "usr/bin/pipewire",
    "usr/bin/pw-link",
    "usr/lib/libpipewire-0.3.so.0.1608.0",
    "usr/lib/pipewire-0.3/libpipewire-module-access.so",
)

IPC_QUANTUM_CONF_REL = "etc/pipewire/pipewire.conf.d/51-pico4-quantum.conf"
IPC_NETWORK_PINS_REL = (
    Path(__file__).resolve().parents[1] / "network" / "network_pins.json"
)
IPC_SCENARIO_TIMEOUT_S = 35
IPC_MIN_TARGET_FRAMES = 4096
IPC_MAX_TARGET_FRAMES = 65536
IPC_CLIENT_ERROR_EXIT = 31


def _validate_target_frames(target_frames: int) -> int:
    if (
        isinstance(target_frames, bool)
        or not isinstance(target_frames, int)
        or target_frames < IPC_MIN_TARGET_FRAMES
        or target_frames > IPC_MAX_TARGET_FRAMES
    ):
        raise AudioDiagError(
            f"target_frames must be an integer in "
            f"[{IPC_MIN_TARGET_FRAMES}, {IPC_MAX_TARGET_FRAMES}], got {target_frames!r}"
        )
    return target_frames


class ExtractPinnedMembers(Protocol):
    def __call__(
        self,
        pkg_path: Path,
        expected_sha256: str,
        root: Path,
        /,
        *,
        only_prefixes: tuple[str, ...] = (),
        only_exact: frozenset[str] = frozenset(),
        expected_member_digests: dict[str, dict[str, Any]] | None = None,
    ) -> dict[str, str]: ...


class ScenarioRunner(Protocol):
    def __call__(
        self, cmd: list[str], /, *, timeout_s: int
    ) -> tuple[int, str, str]: ...


def build_ipc_sandbox_command(
    arm64_root: Path,
    scenario: str,
    *,
    qemu_bin: Path = Path("/usr/bin/qemu-aarch64"),
    bwrap_bin: Path = Path("/usr/bin/bwrap"),
    host_binds: list[str],
    qemu_cpu: str = DEFAULT_QEMU_CPU,
    target_frames: int = IPC_MIN_TARGET_FRAMES,
) -> list[str]:
    """Construct a network-free, device-free bwrap + qemu-aarch64 command for PipeWire IPC."""
    validated_frames = _validate_target_frames(target_frames)
    cmd: list[str] = [
        str(bwrap_bin),
        "--unshare-all",
        "--die-with-parent",
        "--clearenv",
        "--setenv",
        "HOME",
        "/tmp",
        "--setenv",
        "XDG_CONFIG_HOME",
        "/tmp/empty-xdg",
        "--setenv",
        "XDG_RUNTIME_DIR",
        "/run",
        "--setenv",
        "LC_ALL",
        "C",
    ]
    for p in host_binds:
        cmd.extend(["--ro-bind", p, p])
    cmd.extend(
        [
            "--ro-bind",
            str(arm64_root),
            "/arm64root",
            "--ro-bind",
            str(arm64_root / "etc/pipewire"),
            "/etc/pipewire",
            "--ro-bind",
            str(arm64_root / "usr/share/pipewire"),
            "/usr/share/pipewire",
            "--ro-bind",
            str(arm64_root / "usr/lib/pipewire-0.3"),
            "/usr/lib/pipewire-0.3",
            "--ro-bind",
            str(arm64_root / "usr/lib/spa-0.2"),
            "/usr/lib/spa-0.2",
            "--dev",
            "/dev",
            "--tmpfs",
            "/dev/shm",
            "--proc",
            "/proc",
            "--tmpfs",
            "/tmp",
            "--tmpfs",
            "/run",
            "--",
            str(qemu_bin),
            "-cpu",
            qemu_cpu,
            "-L",
            "/arm64root",
            "/arm64root/usr/bin/frico-audio-probe",
            "--ipc-supervisor",
            scenario,
            "--cpu",
            qemu_cpu,
            "--target-frames",
            str(validated_frames),
        ]
    )
    return cmd


def _run_bounded_scenario(cmd: list[str], *, timeout_s: int) -> tuple[int, str, str]:
    try:
        with subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            encoding="utf-8",
            errors="replace",
            start_new_session=True,
        ) as proc:
            try:
                stdout, stderr = proc.communicate(timeout=timeout_s)
            except BaseException:
                with suppress(ProcessLookupError, PermissionError, OSError):
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.communicate()
                raise
    except subprocess.TimeoutExpired as exc:
        raise AudioDiagError("PipeWire IPC sandbox scenario timed out") from exc
    except OSError as exc:
        raise AudioDiagError("Failed to execute PipeWire IPC sandbox scenario") from exc
    return int(proc.returncode), stdout, stderr


def _readback_staged_runtime(
    arm64_root: Path, expected_digests: dict[str, dict[str, Any]]
) -> dict[str, str]:
    """Re-read staged ARM64 ELF binaries and PICO 4 quantum config via paired Rust SHA-256."""
    readback: dict[str, str] = {}
    for rel in (*IPC_READBACK_BINARIES, IPC_QUANTUM_CONF_REL):
        path = arm64_root / rel
        if path.is_symlink() or not path.is_file():
            raise AudioDiagError(f"Missing staged runtime member: /{rel}")
        try:
            digest, _ = sha256_file_bounded(path)
        except IntegrityError as exc:
            raise AudioDiagError(f"Runtime readback hash failed for /{rel}") from exc
        if rel in expected_digests and digest != expected_digests[rel]["sha256"]:
            raise AudioDiagError(f"Runtime readback pin mismatch for /{rel}")
        if rel in IPC_READBACK_BINARIES:
            with path.open("rb") as fh:
                elf = parse_elf_header(fh.read(64))
            if (
                not elf
                or elf.get("arch") != "aarch64"
                or elf.get("bits") != 64
                or elf.get("endian") != "little"
            ):
                raise AudioDiagError(f"Staged member /{rel} is not ARM64 ELF64")
        readback[rel] = digest
    return readback


def _require_int(kv: dict[str, str], key: str, scenario: str) -> int:
    raw = kv.get(key)
    if raw is None:
        raise AudioDiagError(f"IPC scenario {scenario} missing field {key}")
    try:
        return int(raw)
    except ValueError as exc:
        raise AudioDiagError(f"IPC scenario {scenario} invalid integer {key}") from exc


def _require_bool(kv: dict[str, str], key: str, expected: bool, scenario: str) -> bool:
    raw = kv.get(key)
    if raw not in ("true", "false"):
        raise AudioDiagError(f"IPC scenario {scenario} invalid boolean {key}")
    val = raw == "true"
    if val is not expected:
        raise AudioDiagError(f"IPC scenario {scenario} rejected: {key}={raw}")
    return val


def _parse_positive_receipt(
    rc: int,
    stdout: str,
    expected_pw_ver: str,
    requested_target_frames: int,
) -> dict[str, Any]:
    kv = _parse_kv_stdout(stdout)
    if (
        rc != 0
        or kv.get("verdict") != "pass"
        or kv.get("scenario") != "stereo-transfer"
    ):
        code = kv.get("error", f"exit_{rc}")
        raise AudioDiagError(f"PipeWire IPC stereo-transfer failed: {code}")
    if kv.get("pipewire_library_version") != expected_pw_ver:
        raise AudioDiagError("Unexpected libpipewire runtime version in IPC transfer")
    if (
        kv.get("format") != "F32LE"
        or _require_int(kv, "rate", "stereo-transfer") != 48000
        or _require_int(kv, "channels", "stereo-transfer") != 2
        or kv.get("positions") != "FL,FR"
    ):
        raise AudioDiagError("PipeWire IPC negotiated format mismatch")
    reported_target = _require_int(kv, "requested_target_frames", "stereo-transfer")
    verified_frames = _require_int(kv, "verified_frames", "stereo-transfer")
    left_samples = _require_int(kv, "left_samples", "stereo-transfer")
    right_samples = _require_int(kv, "right_samples", "stereo-transfer")
    producer_frames_sent = _require_int(kv, "producer_frames_sent", "stereo-transfer")
    obs_min_q = _require_int(kv, "observed_min_quantum", "stereo-transfer")
    obs_max_q = _require_int(kv, "observed_max_quantum", "stereo-transfer")
    prod_min_q = _require_int(kv, "producer_min_quantum", "stereo-transfer")
    req_latency = _require_int(kv, "requested_latency_frames", "stereo-transfer")
    default_sinks = _require_int(kv, "default_sink_ports", "stereo-transfer")
    cons_exit = _require_int(kv, "consumer_exit_code", "stereo-transfer")
    prod_exit = _require_int(kv, "producer_exit_code", "stereo-transfer")
    daemon_exit = _require_int(kv, "daemon_exit_code", "stereo-transfer")
    left_sha = kv.get("left_sha256", "")
    right_sha = kv.get("right_sha256", "")
    if (
        reported_target != requested_target_frames
        or verified_frames != requested_target_frames
        or left_samples != requested_target_frames
        or right_samples != requested_target_frames
        or producer_frames_sent < requested_target_frames
        or cons_exit != 0
        or prod_exit != 0
        or daemon_exit != 0
        or default_sinks != 0
        or obs_min_q < 1024
        or prod_min_q < 1024
        or len(left_sha) != 64
        or len(right_sha) != 64
        or left_sha == right_sha
    ):
        raise AudioDiagError("PipeWire IPC stereo-transfer evidence failed Rust bounds")
    _require_bool(kv, "pico4_min_quantum_enforced", True, "stereo-transfer")
    _require_bool(kv, "independent_digests_verified", True, "stereo-transfer")
    _require_bool(kv, "daemon_clean_exit", True, "stereo-transfer")
    _require_bool(kv, "producer_clean_exit", True, "stereo-transfer")
    _require_bool(kv, "socket_cleaned", True, "stereo-transfer")
    _require_bool(kv, "clean_teardown", True, "stereo-transfer")
    return {
        "pipewire_library_version": expected_pw_ver,
        "format": "F32LE",
        "rate": 48000,
        "channels": 2,
        "positions": ["FL", "FR"],
        "default_sink_ports": default_sinks,
        "requested_latency_frames": req_latency,
        "requested_target_frames": reported_target,
        "observed_min_quantum": obs_min_q,
        "observed_max_quantum": obs_max_q,
        "producer_min_quantum": prod_min_q,
        "pico4_min_quantum_enforced": True,
        "start_frame": _require_int(kv, "start_frame", "stereo-transfer"),
        "priming_frames": _require_int(kv, "priming_frames", "stereo-transfer"),
        "verified_frames": verified_frames,
        "left_samples": left_samples,
        "right_samples": right_samples,
        "producer_frames_sent": producer_frames_sent,
        "left_sha256": left_sha,
        "right_sha256": right_sha,
        "independent_digests_verified": True,
        "consumer_exit_code": cons_exit,
        "producer_exit_code": prod_exit,
        "daemon_exit_code": daemon_exit,
        "daemon_clean_exit": True,
        "producer_clean_exit": True,
        "socket_cleaned": True,
        "clean_teardown": True,
    }


def _parse_control_receipt(
    rc: int, stdout: str, scenario: str, expected_consumer_err: str
) -> dict[str, Any]:
    kv = _parse_kv_stdout(stdout)
    if rc != 0 or kv.get("verdict") != "pass" or kv.get("scenario") != scenario:
        code = kv.get("error", f"exit_{rc}")
        raise AudioDiagError(f"PipeWire IPC control {scenario} failed: {code}")
    _require_bool(kv, "control_refused", True, scenario)
    _require_bool(kv, "clean_teardown", True, scenario)
    if _require_int(kv, "verified_frames", scenario) != 0:
        raise AudioDiagError(f"IPC control {scenario} unexpectedly verified frames")
    cons_err = kv.get("consumer_error", "")
    if cons_err != expected_consumer_err:
        raise AudioDiagError(
            f"IPC control {scenario} unexpected consumer_error={cons_err!r}"
        )
    cons_exit = _require_int(kv, "consumer_exit_code", scenario)
    if cons_exit != IPC_CLIENT_ERROR_EXIT:
        raise AudioDiagError(
            f"IPC control {scenario} unexpected consumer_exit_code={cons_exit}"
        )
    out: dict[str, Any] = {
        "refused": True,
        "consumer_error": cons_err,
        "consumer_exit_code": cons_exit,
        "verified_frames": 0,
        "clean_teardown": True,
    }
    if scenario == "missing-server":
        prod_err = kv.get("producer_error", "")
        if prod_err != "missing_server":
            raise AudioDiagError(
                f"IPC control missing-server unexpected producer_error={prod_err!r}"
            )
        prod_exit = _require_int(kv, "producer_exit_code", scenario)
        if prod_exit != IPC_CLIENT_ERROR_EXIT:
            raise AudioDiagError(
                f"IPC control missing-server unexpected producer_exit_code={prod_exit}"
            )
        out["producer_error"] = prod_err
        out["producer_exit_code"] = prod_exit
    else:
        prod_exit = _require_int(kv, "producer_exit_code", scenario)
        daemon_exit = _require_int(kv, "daemon_exit_code", scenario)
        if prod_exit != 0 or daemon_exit != 0:
            raise AudioDiagError(
                f"IPC control {scenario} unclean shutdown exit codes "
                f"(producer={prod_exit}, daemon={daemon_exit})"
            )
        _require_bool(kv, "daemon_clean_exit", True, scenario)
        _require_bool(kv, "producer_clean_exit", True, scenario)
        _require_bool(kv, "socket_cleaned", True, scenario)
        out["producer_exit_code"] = prod_exit
        out["daemon_exit_code"] = daemon_exit
        out["daemon_clean_exit"] = True
        out["producer_clean_exit"] = True
        out["socket_cleaned"] = True
    return out


def _load_reused_network_pins(
    network_pins_path: Path,
) -> dict[str, dict[str, Any]]:
    """Read already-pinned glib2/pcre2 entries read-only from system/network/network_pins.json."""
    try:
        doc = json.loads(network_pins_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise AudioDiagError(
            "Unable to read sibling network_pins.json for glib2/pcre2 reuse"
        ) from exc
    if doc.get("schema_version") != 1 or not isinstance(
        doc.get("network_packages"), list
    ):
        raise AudioDiagError(
            "Unsupported network_pins.json schema for glib2/pcre2 reuse"
        )
    reused: dict[str, dict[str, Any]] = {}
    for entry in doc["network_packages"]:
        name = entry.get("pkgname") if isinstance(entry, dict) else None
        if name in IPC_NETWORK_REUSE_PACKAGES:
            reused[name] = entry
    return reused


def verify_pipewire_ipc(
    pkg_dir: Path,
    work_dir: Path,
    *,
    target_frames: int = IPC_MIN_TARGET_FRAMES,
    load_resolved_pins: Callable[[], dict[str, Any]],
    discover_qemu_host_binds: Callable[[Path], list[str]],
    extract_pinned_members: ExtractPinnedMembers,
    compile_arm64_probe: Callable[[Path, Path], ProbeBuildInfo],
    run_scenario: ScenarioRunner = _run_bounded_scenario,
    bwrap_bin: Path = Path("/usr/bin/bwrap"),
    qemu_bin: Path = Path("/usr/bin/qemu-aarch64"),
    network_pins_path: Path = IPC_NETWORK_PINS_REL,
) -> dict[str, Any]:
    """Run isolated ARM64 PipeWire 1:1.6.8 daemon + two-client stereo IPC verification."""
    validated_frames = _validate_target_frames(target_frames)
    try:
        reject_symlink_ancestry(work_dir, label="work_dir")
    except Ext4Error as exc:
        raise AudioDiagError(str(exc)) from exc
    if os.path.islink(pkg_dir) or not pkg_dir.is_dir():
        raise AudioDiagError(
            "Invalid --pkg-dir: must be an existing non-symlink directory"
        )
    for req_bin in (bwrap_bin, qemu_bin):
        if not req_bin.is_file() or not os.access(req_bin, os.X_OK):
            raise AudioDiagError(
                f"Required host sandbox binary missing: {req_bin.name}"
            )

    pins = load_resolved_pins()
    contract = pins["abi_contract"]
    expected_pw_ver = str(contract["required_pipewire_library_version"])
    pins_by_name = {p["pkgname"]: p for p in pins["packages"]}
    missing_reused = [
        name for name in IPC_NETWORK_REUSE_PACKAGES if name not in pins_by_name
    ]
    if missing_reused:
        reused = _load_reused_network_pins(network_pins_path)
        for name in missing_reused:
            if name in reused:
                pins_by_name[name] = reused[name]
    selected_pkgs: list[dict[str, Any]] = []
    for pkgname in IPC_REQUIRED_PACKAGES:
        if pkgname not in pins_by_name:
            raise AudioDiagError(
                f"Required IPC package pin missing from catalog: {pkgname}"
            )
        entry = pins_by_name[pkgname]
        pkg_path = pkg_dir / entry["filename"]
        if os.path.islink(pkg_path) or not pkg_path.is_file():
            raise AudioDiagError(
                f"Required pinned FOSS package missing in pkg-dir: {entry['filename']}"
            )
        selected_pkgs.append(entry)

    host_binds = discover_qemu_host_binds(qemu_bin)
    work_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    scratch = Path(tempfile.mkdtemp(prefix="frico-audio-ipc-", dir=str(work_dir)))
    os.chmod(scratch, 0o700)
    try:
        arm64_root = scratch / "arm64root"
        for sub in ("usr/bin", "usr/lib", "usr/share/pipewire", "etc/pipewire"):
            (arm64_root / sub).mkdir(parents=True, exist_ok=True)
        for link, target in (
            ("bin", "usr/bin"),
            ("lib", "usr/lib"),
            ("lib64", "usr/lib"),
            ("sbin", "usr/bin"),
        ):
            os.symlink(target, arm64_root / link)

        expected_digests = pins["expected_member_digests"]
        for entry in selected_pkgs:
            extract_pinned_members(
                pkg_dir / entry["filename"],
                entry["sha256"],
                arm64_root,
                only_prefixes=IPC_KEEP_PREFIXES,
                only_exact=IPC_KEEP_EXACT,
                expected_member_digests=expected_digests,
            )

        if (arm64_root / "usr/lib/spa-0.2/alsa").exists() or (
            arm64_root / "usr/lib/overpressure-spa-alsa"
        ).exists():
            raise AudioDiagError(
                "Stage 1 IPC root unexpectedly contains SPA-ALSA plugins"
            )

        readback = _readback_staged_runtime(arm64_root, expected_digests)
        probe_bin = arm64_root / "usr/bin/frico-audio-probe"
        compile_arm64_probe(probe_bin, scratch / "cc-cache")

        def execute(scenario: str) -> tuple[int, str, str]:
            cmd = build_ipc_sandbox_command(
                arm64_root,
                scenario,
                qemu_bin=qemu_bin,
                bwrap_bin=bwrap_bin,
                host_binds=host_binds,
                target_frames=validated_frames,
            )
            return run_scenario(cmd, timeout_s=IPC_SCENARIO_TIMEOUT_S)

        pos_rc, pos_out, _ = execute("stereo-transfer")
        positive = _parse_positive_receipt(
            pos_rc, pos_out, expected_pw_ver, validated_frames
        )

        ms_rc, ms_out, _ = execute("missing-server")
        missing_server = _parse_control_receipt(
            ms_rc, ms_out, "missing-server", "missing_server"
        )

        cs_rc, cs_out, _ = execute("channel-swap")
        channel_swap = _parse_control_receipt(
            cs_rc, cs_out, "channel-swap", "channel_swap"
        )

        mc_rc, mc_out, _ = execute("missing-channel")
        missing_channel = _parse_control_receipt(
            mc_rc, mc_out, "missing-channel", "missing_right_channel"
        )

        return {
            "schema_version": 1,
            "passed": True,
            "scope": "stage1-pipewire-ipc-only",
            "wireplumber_tested": False,
            "hardware_audio_tested": False,
            "media_files_generated": False,
            "isolation": {
                "sandbox": "bwrap --unshare-all --clearenv",
                "emulator": "qemu-aarch64",
                "cpu": DEFAULT_QEMU_CPU,
                "network": "none",
                "audio_devices": "none",
                "host_sockets": "none",
                "user_config": "empty",
            },
            "runtime_pins": {
                "packages": {p["filename"]: p["sha256"] for p in selected_pkgs},
                "staged_readback_sha256": readback,
            },
            "positive_transfer": positive,
            "negative_controls": {
                "missing_server": missing_server,
                "channel_swap": channel_swap,
                "missing_channel": missing_channel,
            },
        }
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
