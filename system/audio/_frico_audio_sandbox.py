# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Explicit opt-in execution of the pinned ARM64 audio sandbox."""

from __future__ import annotations

from collections.abc import Callable
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from typing import Any, Protocol

from _frico_audio_contract import (
    DEFAULT_QEMU_CPU,
    OPTIN_SPA_ALSA_REL,
    OPTIN_SPA_PLUGIN_DIR_VALUE,
    OPTIN_SPA_PLUGIN_PREFIX,
    OPTIN_UNIT_DROPIN_RELS,
    STOCK_SPA_ALSA_REL,
    STOCK_SPA_SUPPORT_REL,
    AudioDiagError,
)
from _frico_audio_probe import (
    ProbeBuildInfo,
    _find_pico4_sound_card_props,
    _parse_kv_stdout,
    validate_pico4_parsed_configs,
)

from frico_system.ext4 import Ext4Error, reject_symlink_ancestry
from frico_system.integrity import (
    IntegrityError,
    sha256_file_bounded,
)
from frico_system.vfs import (
    VfsError,
)


class InspectIntegration(Protocol):
    def __call__(
        self, base_root: Path, pico4_overlay: Path, *, optin_overlay: Path | None = None
    ) -> dict[str, Any]: ...


class StageOptIn(Protocol):
    def __call__(
        self, base_root: Path, pico4_overlay: Path, out_dir: Path
    ) -> dict[str, Any]: ...


class BuildSandboxCommand(Protocol):
    def __call__(
        self,
        arm64_root: Path,
        guest_argv: list[str],
        /,
        *,
        qemu_bin: Path,
        bwrap_bin: Path,
        host_binds: list[str],
        wireplumber_config_mode: bool = False,
        extra_ro_binds: list[tuple[Path, str]] | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> list[str]: ...


class CheckPackageAbi(Protocol):
    def __call__(
        self,
        overpressure_spa_alsa_pkg: Path,
        pipewire_audio_pkg: Path,
        /,
        *,
        libpipewire_pkg: Path | None = None,
        expected_pins: dict[str, str] | None = None,
    ) -> dict[str, Any]: ...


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


def verify_audio_sandbox(
    pkg_dir: Path,
    work_dir: Path,
    *,
    mismatch_pkg_dir: Path | None = None,
    skip_probe_compile: bool = False,
    load_resolved_pins: Callable[[], dict[str, Any]],
    discover_qemu_host_binds: Callable[[Path], list[str]],
    check_package_abi_compat: CheckPackageAbi,
    extract_pinned_members: ExtractPinnedMembers,
    build_bwrap_qemu_cmd: BuildSandboxCommand,
    compile_arm64_probe: Callable[[Path, Path], ProbeBuildInfo],
    inspect_audio_integration_state: InspectIntegration,
    stage_optin_spa_alsa_overlay: StageOptIn,
    parse_spa_plugin_dir_dropin: Callable[[Path], tuple[str | None, list[str]]],
) -> dict[str, Any]:
    """Run full isolated bwrap + qemu-aarch64 verification of the PICO 4 audio stack."""
    try:
        reject_symlink_ancestry(work_dir, label="work_dir")
    except Ext4Error as exc:
        raise AudioDiagError(str(exc)) from exc

    if os.path.islink(pkg_dir) or not pkg_dir.is_dir():
        raise AudioDiagError(f"Invalid --pkg-dir: {pkg_dir}")

    bwrap_bin = Path("/usr/bin/bwrap")
    qemu_bin = Path("/usr/bin/qemu-aarch64")
    for req_bin in (bwrap_bin, qemu_bin):
        if not req_bin.is_file() or not os.access(req_bin, os.X_OK):
            raise AudioDiagError(f"Required host sandbox binary missing: {req_bin}")

    pins = load_resolved_pins()
    contract = pins["abi_contract"]
    host_binds = discover_qemu_host_binds(qemu_bin)

    # Confirm all required local packages are staged BEFORE creating scratch
    pkg_paths: dict[str, Path] = {}
    pin_map: dict[str, str] = {}
    for p in pins["packages"]:
        p_path = pkg_dir / p["filename"]
        if not os.path.lexists(p_path):
            raise AudioDiagError(
                f"Required pinned FOSS package not staged in {pkg_dir}: {p['filename']} ({p['url']})"
            )
        pkg_paths[p["pkgname"]] = p_path
        pin_map[p["filename"]] = p["sha256"]

    # 1. Static ABI compatibility check on matching 1:1.6.8 packages
    static_match = check_package_abi_compat(
        pkg_paths["overpressure-spa-alsa"],
        pkg_paths["pipewire-audio"],
        libpipewire_pkg=pkg_paths["libpipewire"],
        expected_pins=pin_map,
    )
    if not static_match["compatible"]:
        raise AudioDiagError(
            "Static ABI check failed on pinned matching packages: "
            + "; ".join(static_match["errors"])
        )

    work_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    scratch = Path(tempfile.mkdtemp(prefix="frico-audio-sbx-", dir=str(work_dir)))
    os.chmod(scratch, 0o700)

    try:
        arm64_root = scratch / "arm64root"
        for sub in (
            "usr/bin",
            "usr/lib",
            "usr/share",
            "etc/pipewire/pipewire.conf.d",
            "etc/wireplumber/wireplumber.conf.d",
        ):
            (arm64_root / sub).mkdir(parents=True, exist_ok=True)
        for link, target in (
            ("bin", "usr/bin"),
            ("lib", "usr/lib"),
            ("lib64", "usr/lib"),
            ("sbin", "usr/bin"),
        ):
            os.symlink(target, arm64_root / link)

        verified_members: dict[str, str] = {}
        for p in pins["packages"]:
            digests = extract_pinned_members(
                pkg_paths[p["pkgname"]],
                p["sha256"],
                arm64_root,
                expected_member_digests=pins["expected_member_digests"],
            )
            verified_members.update(digests)

        missing_pinned_members = [
            k for k in pins["expected_member_digests"] if k not in verified_members
        ]
        if missing_pinned_members:
            raise AudioDiagError(
                f"Expected pinned members missing after extraction: {missing_pinned_members}"
            )

        # 2. Authentic ARM64 spa-inspect inside bwrap --unshare-all
        si_cmd = build_bwrap_qemu_cmd(
            arm64_root,
            [
                "/arm64root/usr/bin/spa-inspect",
                "/usr/lib/overpressure-spa-alsa/libspa-alsa.so",
            ],
            qemu_bin=qemu_bin,
            bwrap_bin=bwrap_bin,
            host_binds=host_binds,
        )
        si_proc = subprocess.run(
            si_cmd,
            check=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if si_proc.returncode != 0:
            raise AudioDiagError(
                f"spa-inspect failed (rc={si_proc.returncode}): {si_proc.stderr.strip()}"
            )
        enumerated_factories = re.findall(r"factory name:\s+'([^']+)'", si_proc.stdout)
        expected_factories = list(contract["expected_spa_alsa_factories"])
        if enumerated_factories != expected_factories:
            raise AudioDiagError(
                f"spa-inspect factory list mismatch: got {enumerated_factories}, expected {expected_factories}"
            )

        # 3. Authentic ARM64 pw-config parsing & merging of PICO 4 PipeWire + WirePlumber configs
        pw_q_cmd = build_bwrap_qemu_cmd(
            arm64_root,
            ["/arm64root/usr/bin/pw-config", "-N", "-r", "merge", "context.properties"],
            qemu_bin=qemu_bin,
            bwrap_bin=bwrap_bin,
            host_binds=host_binds,
        )
        pw_q_proc = subprocess.run(
            pw_q_cmd,
            check=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if pw_q_proc.returncode != 0:
            raise AudioDiagError(
                f"pw-config pipewire merge failed: {pw_q_proc.stderr.strip()}"
            )
        pw_ctx_props = json.loads(pw_q_proc.stdout)

        wp_rules_cmd = build_bwrap_qemu_cmd(
            arm64_root,
            [
                "/arm64root/usr/bin/pw-config",
                "-N",
                "-r",
                "-n",
                "wireplumber.conf",
                "merge",
                "monitor.alsa.rules",
            ],
            qemu_bin=qemu_bin,
            bwrap_bin=bwrap_bin,
            host_binds=host_binds,
            wireplumber_config_mode=True,
        )
        wp_rules_proc = subprocess.run(
            wp_rules_cmd,
            check=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if wp_rules_proc.returncode != 0:
            raise AudioDiagError(
                f"pw-config wireplumber alsa rules merge failed: {wp_rules_proc.stderr.strip()}"
            )
        wp_alsa_rules = json.loads(wp_rules_proc.stdout)

        wp_prof_cmd = build_bwrap_qemu_cmd(
            arm64_root,
            [
                "/arm64root/usr/bin/pw-config",
                "-N",
                "-r",
                "-n",
                "wireplumber.conf",
                "merge",
                "wireplumber.profiles",
            ],
            qemu_bin=qemu_bin,
            bwrap_bin=bwrap_bin,
            host_binds=host_binds,
            wireplumber_config_mode=True,
        )
        wp_prof_proc = subprocess.run(
            wp_prof_cmd,
            check=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if wp_prof_proc.returncode != 0:
            raise AudioDiagError(
                f"pw-config wireplumber profiles merge failed: {wp_prof_proc.stderr.strip()}"
            )
        wp_profiles = json.loads(wp_prof_proc.stdout)

        cfg_errors = validate_pico4_parsed_configs(
            pw_ctx_props, wp_alsa_rules, wp_profiles, contract["expected_pico4_config"]
        )
        if cfg_errors:
            raise AudioDiagError(
                "PICO 4 config validation failed: " + "; ".join(cfg_errors)
            )

        # 4. Compiled MIT ARM64 spa_alsa_probe runtime checks (ALSA null sink/source + silence + UCM2)
        probe_result: dict[str, Any] = {"executed": False}
        mismatch_result: dict[str, Any] = {
            "static_1_4_9_refused": None,
            "runtime_1_4_9_refused": None,
            "runtime_synthetic_refused": None,
        }

        if not skip_probe_compile:
            probe_bin = arm64_root / "usr/bin/frico-audio-probe"
            build_info = compile_arm64_probe(probe_bin, scratch / "cc-cache")
            pr_cmd = build_bwrap_qemu_cmd(
                arm64_root,
                [
                    "/arm64root/usr/bin/frico-audio-probe",
                    contract["required_pipewire_library_version"],
                    "/usr/lib/overpressure-spa-alsa/libspa-alsa.so",
                ],
                qemu_bin=qemu_bin,
                bwrap_bin=bwrap_bin,
                host_binds=host_binds,
            )
            pr_proc = subprocess.run(
                pr_cmd,
                check=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=30,
            )
            if pr_proc.returncode != 0:
                raise AudioDiagError(
                    f"ARM64 spa_alsa_probe failed (rc={pr_proc.returncode}): {pr_proc.stderr.strip()}"
                )
            kv = _parse_kv_stdout(pr_proc.stdout)
            if (
                kv.get("pipewire_library_version")
                != contract["required_pipewire_library_version"]
                or kv.get("spa_null_sink_init") != "ok"
                or kv.get("spa_null_source_init") != "ok"
                or kv.get("alsa_null_silence_frames") != "1024"
                or kv.get("alsa_ucm2_pico4_parsed") != "ok"
            ):
                raise AudioDiagError(
                    f"ARM64 spa_alsa_probe returned unexpected output: {kv}"
                )
            probe_result = {
                "executed": True,
                "compiler": build_info["compiler"],
                "pipewire_library_version": kv["pipewire_library_version"],
                "spa_alsa_factory_count": int(kv["spa_alsa_factory_count"]),
                "spa_null_sink_init": kv["spa_null_sink_init"],
                "spa_null_source_init": kv["spa_null_source_init"],
                "alsa_null_silence_frames": int(kv["alsa_null_silence_frames"]),
                "alsa_ucm2_pico4_parsed": kv["alsa_ucm2_pico4_parsed"],
            }

            # 5A. Synthetic mismatch refusal (requesting 1.6.9 against real 1.6.8 libpipewire -> rc=20)
            syn_cmd = build_bwrap_qemu_cmd(
                arm64_root,
                [
                    "/arm64root/usr/bin/frico-audio-probe",
                    "1.6.9",
                    "/usr/lib/overpressure-spa-alsa/libspa-alsa.so",
                ],
                qemu_bin=qemu_bin,
                bwrap_bin=bwrap_bin,
                host_binds=host_binds,
            )
            syn_proc = subprocess.run(
                syn_cmd,
                check=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=30,
            )
            mismatch_result["runtime_synthetic_refused"] = (
                syn_proc.returncode == 20 and "VERSION_MISMATCH" in syn_proc.stderr
            )
            if not mismatch_result["runtime_synthetic_refused"]:
                raise AudioDiagError(
                    f"Expected synthetic version mismatch refusal (rc=20), got rc={syn_proc.returncode}"
                )

            # 5B. Real Holo Core 1:1.4.9-1 mismatch refusal if staged in mismatch_pkg_dir or pkg_dir
            mm_dir = mismatch_pkg_dir or pkg_dir
            mm_by_name = {p["pkgname"]: p for p in pins["mismatch_fixture_packages"]}
            lpw_149_path = mm_dir / mm_by_name["libpipewire"]["filename"]
            pwa_149_path = mm_dir / mm_by_name["pipewire-audio"]["filename"]
            if os.path.lexists(pwa_149_path) and os.path.lexists(lpw_149_path):
                mm_pins = {
                    pkg_paths["overpressure-spa-alsa"].name: pin_map[
                        pkg_paths["overpressure-spa-alsa"].name
                    ],
                    pwa_149_path.name: mm_by_name["pipewire-audio"]["sha256"],
                    lpw_149_path.name: mm_by_name["libpipewire"]["sha256"],
                }
                static_mm = check_package_abi_compat(
                    pkg_paths["overpressure-spa-alsa"],
                    pwa_149_path,
                    libpipewire_pkg=lpw_149_path,
                    expected_pins=mm_pins,
                )
                mismatch_result["static_1_4_9_refused"] = not static_mm["compatible"]
                mismatch_result["static_1_4_9_errors"] = static_mm["errors"]
                if static_mm["compatible"]:
                    raise AudioDiagError(
                        "Expected static ABI refusal for Holo Core 1:1.4.9-1!"
                    )

                # Swap only libpipewire-0.3.so* in an isolated copy of arm64_root
                mm_root = scratch / "arm64root-1.4.9"
                shutil.copytree(arm64_root, mm_root, symlinks=True)
                for old_lpw in (mm_root / "usr/lib").glob("libpipewire-0.3.so*"):
                    old_lpw.unlink()
                extract_pinned_members(
                    lpw_149_path,
                    mm_by_name["libpipewire"]["sha256"],
                    mm_root,
                    only_prefixes=("usr/lib/libpipewire-0.3.so",),
                    only_exact=frozenset(),
                )
                mm_cmd = build_bwrap_qemu_cmd(
                    mm_root,
                    [
                        "/arm64root/usr/bin/frico-audio-probe",
                        contract["required_pipewire_library_version"],
                        "/usr/lib/overpressure-spa-alsa/libspa-alsa.so",
                    ],
                    qemu_bin=qemu_bin,
                    bwrap_bin=bwrap_bin,
                    host_binds=host_binds,
                )
                mm_proc = subprocess.run(
                    mm_cmd,
                    check=False,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                mm_kv = _parse_kv_stdout(mm_proc.stdout)
                mismatch_result["runtime_1_4_9_refused"] = (
                    mm_proc.returncode == 20
                    and mm_kv.get("pipewire_library_version") == "1.4.9"
                    and "VERSION_MISMATCH" in mm_proc.stderr
                )
                mismatch_result["runtime_1_4_9_observed_version"] = mm_kv.get(
                    "pipewire_library_version"
                )
                if not mismatch_result["runtime_1_4_9_refused"]:
                    raise AudioDiagError(
                        f"Expected runtime 1.4.9 mismatch refusal (rc=20), got rc={mm_proc.returncode} {mm_proc.stderr}"
                    )

        # 5C. End-to-end opt-in SPA-ALSA integration proof via genuine pw_context_load_spa_handle()
        optin_proof: dict[str, Any] = {"executed": False}
        if not skip_probe_compile:
            pico_pkg_names = {"overpressure-spa-alsa", "pico4-audio", "pico4-xr"}
            base_root = scratch / "pristine-base-1.6.8"
            pico4_ov = scratch / "verified-pico4-overlay"
            optin_ov = scratch / "staged-optin-overlay"

            base_root.mkdir(mode=0o700)
            for p in pins["packages"]:
                if p["pkgname"] in pico_pkg_names:
                    continue
                extract_pinned_members(
                    pkg_paths[p["pkgname"]],
                    p["sha256"],
                    base_root,
                    expected_member_digests=pins["expected_member_digests"],
                )

            pico4_ov.mkdir(mode=0o700)
            ov_digests: dict[str, str] = {}
            for p in pins["packages"]:
                if p["pkgname"] not in pico_pkg_names:
                    continue
                ov_digests.update(
                    extract_pinned_members(
                        pkg_paths[p["pkgname"]],
                        p["sha256"],
                        pico4_ov,
                        only_prefixes=(
                            "usr/lib/overpressure-spa-alsa/",
                            "etc/pipewire/",
                            "etc/wireplumber/",
                            "usr/share/alsa/ucm2/conf.d/sm8250/",
                        ),
                        only_exact=frozenset(),
                        expected_member_digests=pins["expected_member_digests"],
                    )
                )
            ov_staged_entries = [
                {
                    "relative_path": rel,
                    "sha256": sha,
                    "size_bytes": (pico4_ov / rel).stat().st_size,
                }
                for rel, sha in sorted(ov_digests.items())
            ]
            (pico4_ov / "manifest.json").write_text(
                json.dumps(
                    {"schema_version": 1, "staged_files": ov_staged_entries}, indent=2
                )
                + "\n",
                encoding="utf-8",
            )

            pre_state = inspect_audio_integration_state(base_root, pico4_ov)
            if pre_state["selection_status"] != "staged-only":
                raise AudioDiagError(
                    f"Expected pristine base + verified PICO 4 overlay to be 'staged-only', got {pre_state}"
                )

            stock_sha_before, _ = sha256_file_bounded(base_root / STOCK_SPA_ALSA_REL)
            stage_res = stage_optin_spa_alsa_overlay(base_root, pico4_ov, optin_ov)
            stock_sha_after, _ = sha256_file_bounded(base_root / STOCK_SPA_ALSA_REL)
            if stock_sha_before != stock_sha_after:
                raise AudioDiagError(
                    "Base stock libspa-alsa.so changed after stage_optin_spa_alsa_overlay!"
                )

            post_state = inspect_audio_integration_state(
                base_root, pico4_ov, optin_overlay=optin_ov
            )
            if post_state["selection_status"] != "selected":
                raise AudioDiagError(
                    f"Expected opt-in state 'selected', got {post_state}"
                )

            # Parse SPA_PLUGIN_DIR directly from the staged WirePlumber systemd drop-in
            wp_dropin_path = (
                optin_ov
                / OPTIN_UNIT_DROPIN_RELS["usr/lib/systemd/user/wireplumber.service"]
            )
            parsed_spa_dir, dropin_errs = parse_spa_plugin_dir_dropin(wp_dropin_path)
            if dropin_errs or parsed_spa_dir != OPTIN_SPA_PLUGIN_DIR_VALUE:
                raise AudioDiagError(
                    f"Staged drop-in SPA_PLUGIN_DIR parse error: val={parsed_spa_dir!r}, errs={dropin_errs}"
                )

            # Confirm real ARM64 pw_context_load_spa_handle() resolution inside bwrap --unshare-all:
            # (A) Baseline without SPA_PLUGIN_DIR -> loads stock /usr/lib/spa-0.2/alsa/libspa-alsa.so
            # (B) With staged drop-in's SPA_PLUGIN_DIR -> loads /usr/lib/overpressure-spa-0.2/alsa/libspa-alsa.so
            #     while support.cpu and audio.convert still load from stock /usr/lib/spa-0.2/
            ctx_ro_binds = [
                (arm64_root / "usr/share/alsa", "/usr/share/alsa"),
                (arm64_root / "usr/lib/pipewire-0.3", "/usr/lib/pipewire-0.3"),
                (arm64_root / "usr/lib/spa-0.2", "/usr/lib/spa-0.2"),
                (
                    arm64_root / "usr/lib/overpressure-spa-alsa",
                    "/usr/lib/overpressure-spa-alsa",
                ),
                (optin_ov / OPTIN_SPA_PLUGIN_PREFIX, f"/{OPTIN_SPA_PLUGIN_PREFIX}"),
            ]
            ctx_base_cmd = build_bwrap_qemu_cmd(
                arm64_root,
                [
                    "/arm64root/usr/bin/frico-audio-probe",
                    "--context-resolve",
                    contract["required_pipewire_library_version"],
                    "wireplumber.conf",
                ],
                qemu_bin=qemu_bin,
                bwrap_bin=bwrap_bin,
                host_binds=host_binds,
                wireplumber_config_mode=True,
                extra_ro_binds=ctx_ro_binds,
            )
            ctx_base_proc = subprocess.run(
                ctx_base_cmd,
                check=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=30,
            )
            if ctx_base_proc.returncode != 0:
                raise AudioDiagError(
                    f"Baseline pw_context_load_spa_handle failed (rc={ctx_base_proc.returncode}): {ctx_base_proc.stderr.strip()}"
                )
            base_kv = _parse_kv_stdout(ctx_base_proc.stdout)

            ctx_optin_cmd = build_bwrap_qemu_cmd(
                arm64_root,
                [
                    "/arm64root/usr/bin/frico-audio-probe",
                    "--context-resolve",
                    contract["required_pipewire_library_version"],
                    "wireplumber.conf",
                ],
                qemu_bin=qemu_bin,
                bwrap_bin=bwrap_bin,
                host_binds=host_binds,
                wireplumber_config_mode=True,
                extra_ro_binds=ctx_ro_binds,
                extra_env={"SPA_PLUGIN_DIR": parsed_spa_dir},
            )
            ctx_optin_proc = subprocess.run(
                ctx_optin_cmd,
                check=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=30,
            )
            if ctx_optin_proc.returncode != 0:
                raise AudioDiagError(
                    f"Opt-in pw_context_load_spa_handle failed (rc={ctx_optin_proc.returncode}): {ctx_optin_proc.stderr.strip()}"
                )
            optin_kv = _parse_kv_stdout(ctx_optin_proc.stdout)

            expected_base_loads = {
                "ctx_load_api_alsa_pcm_sink": f"/{STOCK_SPA_ALSA_REL}",
                "ctx_load_api_alsa_pcm_source": f"/{STOCK_SPA_ALSA_REL}",
                "ctx_load_support_cpu": f"/{STOCK_SPA_SUPPORT_REL}",
                "ctx_load_audio_convert": "/usr/lib/spa-0.2/audioconvert/libspa-audioconvert.so",
            }
            for k, want in expected_base_loads.items():
                if base_kv.get(k) != want:
                    raise AudioDiagError(
                        f"Baseline pw_context_load_spa_handle mismatch for {k}: got {base_kv.get(k)!r}, expected {want!r}"
                    )

            expected_optin_loads = {
                "ctx_load_api_alsa_pcm_sink": f"/{OPTIN_SPA_ALSA_REL}",
                "ctx_load_api_alsa_pcm_source": f"/{OPTIN_SPA_ALSA_REL}",
                "ctx_load_support_cpu": f"/{STOCK_SPA_SUPPORT_REL}",
                "ctx_load_audio_convert": "/usr/lib/spa-0.2/audioconvert/libspa-audioconvert.so",
            }
            for k, want in expected_optin_loads.items():
                if optin_kv.get(k) != want:
                    raise AudioDiagError(
                        f"Opt-in pw_context_load_spa_handle mismatch for {k}: got {optin_kv.get(k)!r}, expected {want!r}"
                    )

            # Confirm strict refusal of stage_optin_spa_alsa_overlay on a real Holo Core 1.4.9 base
            refused_149_optin: bool | None = None
            mm_dir = mismatch_pkg_dir or pkg_dir
            mm_by_name = {p["pkgname"]: p for p in pins["mismatch_fixture_packages"]}
            lpw_149_path = mm_dir / mm_by_name["libpipewire"]["filename"]
            if os.path.lexists(lpw_149_path):
                base_149 = scratch / "base-1.4.9"
                shutil.copytree(base_root, base_149, symlinks=True)
                for old_lpw in (base_149 / "usr/lib").glob("libpipewire-0.3.so*"):
                    old_lpw.unlink()
                extract_pinned_members(
                    lpw_149_path,
                    mm_by_name["libpipewire"]["sha256"],
                    base_149,
                    only_prefixes=("usr/lib/libpipewire-0.3.so",),
                    only_exact=frozenset(),
                )
                bad_out = scratch / "optin-refused-1.4.9"
                try:
                    stage_optin_spa_alsa_overlay(base_149, pico4_ov, bad_out)
                except AudioDiagError:
                    refused_149_optin = not os.path.lexists(bad_out)
                else:
                    raise AudioDiagError(
                        "stage_optin_spa_alsa_overlay unexpectedly succeeded on 1.4.9 base!"
                    )
                if not refused_149_optin:
                    raise AudioDiagError(
                        "Refused 1.4.9 stage_optin left behind an output directory!"
                    )

            optin_proof = {
                "executed": True,
                "mechanism": "SPA_PLUGIN_DIR",
                "spa_plugin_dir": parsed_spa_dir,
                "pre_stage_status": pre_state["selection_status"],
                "post_stage_status": post_state["selection_status"],
                "optin_staged_files": stage_res["staged_files"],
                "stock_spa_alsa_unchanged": stock_sha_before == stock_sha_after,
                "baseline_pw_context_loads": {
                    "api.alsa.pcm.sink": base_kv["ctx_load_api_alsa_pcm_sink"],
                    "api.alsa.pcm.source": base_kv["ctx_load_api_alsa_pcm_source"],
                    "support.cpu": base_kv["ctx_load_support_cpu"],
                    "audio.convert": base_kv["ctx_load_audio_convert"],
                },
                "optin_pw_context_loads": {
                    "api.alsa.pcm.sink": optin_kv["ctx_load_api_alsa_pcm_sink"],
                    "api.alsa.pcm.source": optin_kv["ctx_load_api_alsa_pcm_source"],
                    "support.cpu": optin_kv["ctx_load_support_cpu"],
                    "audio.convert": optin_kv["ctx_load_audio_convert"],
                },
                "incompatible_1_4_9_base_refused": refused_149_optin,
            }

        pico_alsa_props = _find_pico4_sound_card_props(wp_alsa_rules) or {}

        return {
            "verified": True,
            "isolation": {
                "sandbox": "bwrap --unshare-all --die-with-parent --clearenv",
                "emulator": str(qemu_bin),
                "qemu_cpu": DEFAULT_QEMU_CPU,
                "network_isolated": True,
                "real_audio_or_camera_devices": False,
                "host_configs_or_sockets_mounted": False,
            },
            "static_abi_compat": static_match,
            "spa_inspect_factories": enumerated_factories,
            "pico4_configs_verified": {
                "default_clock_min_quantum": pw_ctx_props.get(
                    "default.clock.min-quantum"
                ),
                "alsa_period_size": pico_alsa_props.get("api.alsa.period-size"),
                "alsa_headroom": pico_alsa_props.get("api.alsa.headroom"),
                "alsa_disable_batch": pico_alsa_props.get("api.alsa.disable-batch"),
                "monitor_v4l2": wp_profiles["main"]["monitor.v4l2"],
                "monitor_libcamera": wp_profiles["main"]["monitor.libcamera"],
            },
            "arm64_runtime_probe": probe_result,
            "optin_context_selection_proof": optin_proof,
            "version_mismatch_refusal": mismatch_result,
            "verified_member_count": len(verified_members),
            "scope_limits": [
                "Verifies ARM64 ELF loading, SPA factory enumeration, PipeWire 1.6.8 ABI version gating, authentic PipeWire/WirePlumber/ALSA UCM2 config parsing, ALSA software 'null' PCM silence writes, and non-destructive SPA_PLUGIN_DIR selection via pw_context_load_spa_handle() only.",
                "Does not touch physical /dev/snd, /dev/video*, PICO 4 ADSP firmware, ACDB calibration blobs, SAMI speaker chain, or host audio services.",
            ],
        }
    except (IntegrityError, VfsError, Ext4Error, OSError, json.JSONDecodeError) as exc:
        raise AudioDiagError(str(exc)) from exc
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
