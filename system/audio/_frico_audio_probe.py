# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Build isolated ARM64 audio commands, compile the probe, and validate its inputs."""

from __future__ import annotations

from contextlib import suppress
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
from typing import Any, TypedDict

from _frico_audio_contract import (
    DEFAULT_QEMU_CPU,
    PROBE_MANIFEST_PATH,
    AudioDiagError,
)

from frico_system.vfs import (
    parse_elf_header,
)


def _discover_qemu_host_binds(qemu_bin: Path) -> list[str]:
    """Return ONLY the minimal host x86_64 binaries/libraries required to execute qemu-aarch64."""
    ldd_bin = Path("/usr/bin/ldd")
    if not ldd_bin.is_file():
        raise AudioDiagError("/usr/bin/ldd not found")
    proc = subprocess.run(
        [str(ldd_bin), str(qemu_bin)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    binds: set[str] = {str(qemu_bin)}
    for interp in ("/lib64/ld-linux-x86-64.so.2",):
        if os.path.exists(interp):
            binds.add(interp)
            binds.add(os.path.realpath(interp))
    for line in proc.stdout.splitlines():
        for m in re.finditer(r"(/\S+\.so(?:\.\S*)?)", line):
            p = m.group(1)
            if os.path.exists(p):
                binds.add(p)
                binds.add(os.path.realpath(p))
    return sorted(binds)


def build_audio_sandbox_command(
    arm64_root: Path,
    guest_argv: list[str],
    *,
    qemu_bin: Path = Path("/usr/bin/qemu-aarch64"),
    bwrap_bin: Path = Path("/usr/bin/bwrap"),
    host_binds: list[str],
    wireplumber_config_mode: bool = False,
    extra_ro_binds: list[tuple[Path, str]] | None = None,
    extra_env: dict[str, str] | None = None,
    qemu_cpu: str = DEFAULT_QEMU_CPU,
) -> list[str]:
    """Construct a network-free ``bwrap --unshare-all`` command with zero host audio/camera/config mounts."""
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
    if extra_env:
        for k, v in sorted(extra_env.items()):
            cmd.extend(["--setenv", k, v])

    for p in host_binds:
        cmd.extend(["--ro-bind", p, p])

    cmd.extend(["--ro-bind", str(arm64_root), "/arm64root"])
    if wireplumber_config_mode:
        # WirePlumber uses libpipewire's pw_conf loader against wireplumber dirs;
        # binding private wireplumber dirs into /usr/share/pipewire & /etc/pipewire
        # lets authentic ARM64 pw-config/libpipewire load wireplumber.conf + PICO 4 drop-ins.
        cmd.extend(
            [
                "--ro-bind",
                str(arm64_root / "usr/share/wireplumber"),
                "/usr/share/pipewire",
                "--ro-bind",
                str(arm64_root / "etc/wireplumber"),
                "/etc/pipewire",
            ]
        )
    else:
        cmd.extend(
            [
                "--ro-bind",
                str(arm64_root / "etc"),
                "/etc",
                "--ro-bind",
                str(arm64_root / "usr/share"),
                "/usr/share",
                "--ro-bind",
                str(arm64_root / "usr/lib/spa-0.2"),
                "/usr/lib/spa-0.2",
                "--ro-bind",
                str(arm64_root / "usr/lib/overpressure-spa-alsa"),
                "/usr/lib/overpressure-spa-alsa",
            ]
        )

    if extra_ro_binds:
        for src, dst in extra_ro_binds:
            cmd.extend(["--ro-bind", str(src), dst])

    cmd.extend(
        [
            "--dev",
            "/dev",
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
            *guest_argv,
        ]
    )
    return cmd


def _find_pico4_sound_card_props(wp_alsa_rules: list[Any]) -> dict[str, Any] | None:
    """Return the update-props dict for PICO 4's platform-sound rule from merged ALSA rules."""
    for rule in wp_alsa_rules:
        if not isinstance(rule, dict):
            continue
        matches = rule.get("matches", [])
        if not isinstance(matches, list):
            continue
        match_names = {m.get("node.name") for m in matches if isinstance(m, dict)}
        if (
            "~alsa_output.platform-sound.*" in match_names
            and "~alsa_input.platform-sound.*" in match_names
        ):
            props = rule.get("actions", {}).get("update-props", {})
            return props if isinstance(props, dict) else {}
    return None


def validate_pico4_parsed_configs(
    pipewire_ctx_props: dict[str, Any],
    wp_alsa_rules: list[Any],
    wp_profiles: dict[str, Any],
    expected: dict[str, Any],
) -> list[str]:
    """Validate authentic parsed PICO 4 PipeWire/WirePlumber JSON configs against contract."""
    errors: list[str] = []

    min_q = pipewire_ctx_props.get("default.clock.min-quantum")
    if min_q != expected["pipewire_min_quantum"]:
        errors.append(
            f"PipeWire default.clock.min-quantum={min_q!r}, expected {expected['pipewire_min_quantum']!r}"
        )

    # Locate PICO 4 platform-sound rule in merged WirePlumber monitor.alsa.rules
    props = _find_pico4_sound_card_props(wp_alsa_rules)
    if props is None:
        errors.append(
            "Merged monitor.alsa.rules missing PICO 4 platform-sound match rule"
        )
    else:
        if props.get("api.alsa.period-size") != expected["alsa_period_size"]:
            errors.append(
                f"PICO 4 api.alsa.period-size={props.get('api.alsa.period-size')!r}, expected {expected['alsa_period_size']!r}"
            )
        if props.get("api.alsa.headroom") != expected["alsa_headroom"]:
            errors.append(
                f"PICO 4 api.alsa.headroom={props.get('api.alsa.headroom')!r}, expected {expected['alsa_headroom']!r}"
            )
        if props.get("api.alsa.disable-batch") is not expected["alsa_disable_batch"]:
            errors.append(
                f"PICO 4 api.alsa.disable-batch={props.get('api.alsa.disable-batch')!r}, expected {expected['alsa_disable_batch']!r}"
            )

    main_prof = wp_profiles.get("main") if isinstance(wp_profiles, dict) else None
    if not isinstance(main_prof, dict):
        errors.append("Merged wireplumber.profiles missing 'main' profile")
    else:
        if main_prof.get("monitor.v4l2") != expected["wireplumber_monitor_v4l2"]:
            errors.append(
                f"WirePlumber main monitor.v4l2={main_prof.get('monitor.v4l2')!r}, expected {expected['wireplumber_monitor_v4l2']!r}"
            )
        if (
            main_prof.get("monitor.libcamera")
            != expected["wireplumber_monitor_libcamera"]
        ):
            errors.append(
                f"WirePlumber main monitor.libcamera={main_prof.get('monitor.libcamera')!r}, expected {expected['wireplumber_monitor_libcamera']!r}"
            )

    return errors


ARM64_TARGET = "aarch64-unknown-linux-gnu"
GLIBC_TARGET = "aarch64-linux-gnu.2.38"
PROBE_BINARY = "spa-alsa-probe"
PROBE_COMPILER = f"cargo +nightly ({ARM64_TARGET}, Zig glibc 2.38)"


class ProbeBuildInfo(TypedDict):
    compiler: str
    elf: dict[str, Any]


def _run_build(
    cmd: list[str], cache_dir: Path, env: dict[str, str], step: str, timeout: int
) -> str:
    try:
        with subprocess.Popen(
            cmd,
            cwd=cache_dir,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            encoding="utf-8",
            errors="replace",
            start_new_session=True,
        ) as proc:
            try:
                stdout, _ = proc.communicate(timeout=timeout)
            except BaseException:
                with suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
                raise
    except subprocess.TimeoutExpired:
        raise AudioDiagError(f"ARM64 probe {step} timed out") from None
    except OSError:
        raise AudioDiagError(f"Could not launch ARM64 probe {step}") from None
    if proc.returncode != 0:
        raise AudioDiagError(f"ARM64 probe {step} failed (exit {proc.returncode})")
    return stdout


def compile_arm64_probe(out_bin: Path, cache_dir: Path) -> ProbeBuildInfo:
    """Build the locked ARM64 GNU probe offline, using Zig's guest glibc ABI."""
    cargo, rustc, zig = (shutil.which(tool) for tool in ("cargo", "rustc", "zig"))
    if not cargo or not rustc or not zig:
        raise AudioDiagError("Building the ARM64 probe requires nightly Rust and Zig")
    cache_dir = cache_dir.absolute()
    try:
        cache_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        linker = cache_dir / "aarch64-link"
        # Rust's GNU target specifies GNU ld's Cortex-A53 workaround and may
        # select LLD explicitly. Zig uses its own linker and the pinned ABI.
        linker.write_text(
            "#!/bin/sh\n"
            "for arg do\n"
            "    shift\n"
            '    case "$arg" in\n'
            "        -fuse-ld=lld|-Wl,--fix-cortex-a53-843419) ;;\n"
            '        *) set -- "$@" "$arg" ;;\n'
            "    esac\n"
            "done\n"
            f'exec {shlex.quote(zig)} cc -target {GLIBC_TARGET} "$@"\n',
            encoding="utf-8",
        )
        linker.chmod(0o700)
    except OSError:
        raise AudioDiagError("Could not prepare private ARM64 probe build") from None
    env = {
        **os.environ,
        "RUSTUP_AUTO_INSTALL": "0",
        "CARGO_NET_OFFLINE": "true",
        "CARGO_BUILD_BUILD_DIR": str(cache_dir / "build"),
        # Prevent host compiler flags and the default sccache daemon from
        # controlling the guest ABI or owning any part of this scratch build.
        "CARGO_ENCODED_RUSTFLAGS": "-Zthreads=4\x1f-Dwarnings",
        "RUSTC": rustc,
        "RUSTC_WRAPPER": "",
        "RUSTC_WORKSPACE_WRAPPER": "",
        "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER": str(linker),
        "ZIG_GLOBAL_CACHE_DIR": str(cache_dir / "zig-global"),
        "ZIG_LOCAL_CACHE_DIR": str(cache_dir / "zig-local"),
    }
    # rustc must go through the same +nightly selection as Cargo, even with a
    # different default toolchain. Cargo's rustup proxy inherits this selection.
    sysroot = Path(
        _run_build(
            [rustc, "+nightly", "--print", "sysroot"],
            cache_dir,
            env,
            "toolchain discovery",
            15,
        ).strip()
    )
    vendor = sysroot / "lib/rustlib/src/rust/library/vendor"
    if not vendor.is_dir():
        raise AudioDiagError(
            "The ARM64 probe requires installed vendored nightly rust-src"
        )
    target_dir = cache_dir / "target"
    _run_build(
        [
            cargo,
            "+nightly",
            "build",
            "--locked",
            "--offline",
            "--release",
            "--manifest-path",
            str(PROBE_MANIFEST_PATH),
            "--target",
            ARM64_TARGET,
            "--target-dir",
            str(target_dir),
            "--jobs",
            "4",
            "-Z",
            "build-std=std,panic_abort",
            "--config",
            'source.crates-io.replace-with="frico-rust-src"',
            "--config",
            f"source.frico-rust-src.directory={json.dumps(str(vendor))}",
        ],
        cache_dir,
        env,
        "compilation",
        240,
    )
    artifact = target_dir / ARM64_TARGET / "release" / PROBE_BINARY
    try:
        with artifact.open("rb") as binary:
            elf = parse_elf_header(binary.read(64))
        if (
            not elf
            or elf.get("arch") != "aarch64"
            or elf.get("bits") != 64
            or elf.get("endian") != "little"
        ):
            raise AudioDiagError(
                "Compiled probe is not a little-endian aarch64 ELF64 binary"
            )
        shutil.copyfile(artifact, out_bin)
        out_bin.chmod(0o755)
    except OSError:
        raise AudioDiagError("Could not stage compiled ARM64 probe") from None
    return {"compiler": PROBE_COMPILER, "elf": elf}


def _parse_kv_stdout(stdout: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out
