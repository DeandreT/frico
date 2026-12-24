# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Build isolated ARM64 audio commands, compile the probe, and validate its inputs."""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
from typing import Any

from _frico_audio_contract import (
    DEFAULT_QEMU_CPU,
    PROBE_C_PATH,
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


def compile_arm64_probe(out_bin: Path, cache_dir: Path) -> dict[str, Any]:
    """Cross-compile ``spa_alsa_probe.c`` to an ARM64 ELF binary in private scratch."""
    zig_bin = shutil.which("zig")
    aarch64_gcc = shutil.which("aarch64-linux-gnu-gcc")
    env = os.environ.copy()

    if zig_bin:
        cache_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        env["ZIG_GLOBAL_CACHE_DIR"] = str(cache_dir / "global")
        env["ZIG_LOCAL_CACHE_DIR"] = str(cache_dir / "local")
        cmd = [
            zig_bin,
            "cc",
            "-target",
            "aarch64-linux-gnu.2.38",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            str(PROBE_C_PATH),
            "-ldl",
            "-o",
            str(out_bin),
        ]
        compiler = "zig cc -target aarch64-linux-gnu.2.38"
    elif aarch64_gcc:
        cmd = [
            aarch64_gcc,
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            str(PROBE_C_PATH),
            "-ldl",
            "-o",
            str(out_bin),
        ]
        compiler = aarch64_gcc
    else:
        raise AudioDiagError(
            "No ARM64 C cross-compiler found (need 'zig' or 'aarch64-linux-gnu-gcc')"
        )

    proc = subprocess.run(
        cmd,
        check=False,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=120,
    )
    if proc.returncode != 0:
        raise AudioDiagError(
            f"ARM64 probe compilation failed ({compiler}): {(proc.stderr or proc.stdout).strip()}"
        )
    header = out_bin.read_bytes()[:64]
    elf = parse_elf_header(header)
    if not elf or elf.get("arch") != "aarch64":
        raise AudioDiagError(f"Compiled probe is not an aarch64 ELF binary: {elf}")
    os.chmod(out_bin, 0o755)
    return {"compiler": compiler, "elf": elf}


def _parse_kv_stdout(stdout: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out
