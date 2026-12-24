# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Read-only OS credibility, VM contamination and PipeWire ABI checks."""

from __future__ import annotations

import re
from types import ModuleType
from typing import Any

from ._base_inventory import (
    MAX_CONFLICT_HASH_BYTES,
    MAX_TOML_BYTES,
    MAX_UNIT_BYTES,
    _BaseEntry,
    _load_repo_json,
    _read_regular_text_nofollow,
    _resolve_entry_in_base,
    _verify_confined_aarch64_elf,
)

_LIBPIPEWIRE_VER_RE = re.compile(r"^libpipewire-0\.3\.so\.0\.(\d+)\.(\d+)$")
_POWEROFF_ACTION_RE = re.compile(
    r"^\s*(?:SuccessAction|FailureAction)\s*=\s*poweroff\b", re.IGNORECASE
)
_DECK_EXPLICIT_VARIANTS = frozenset({"steamdeck", "jupiter", "galileo"})


def _detect_vm_and_smoke_contamination(
    entries: dict[str, _BaseEntry],
    sys_vfs: ModuleType,
    sf_systemd_vm: ModuleType,
) -> list[dict[str, Any]]:
    """Detect Frico VM/QEMU mock XR, synthetic machine-id, smoke units, auto-poweroff, and joint probe."""
    hits: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()

    def _add(category: str, path: str, reason: str) -> None:
        key = (category, path)
        if key not in seen_keys:
            seen_keys.add(key)
            hits.append({"category": category, "path": path, "reason": reason})

    synthetic_machine_ids = {
        sf_systemd_vm.DETERMINISTIC_TEST_MACHINE_ID.strip().lower(),
        "0" * 32,
    }

    for rel, ent in sorted(entries.items()):
        base_name = rel.rsplit("/", 1)[-1]

        # 1. Frico VM mock OpenXR manifest/library, CPU Lavapipe ICD, & VM probe binaries
        if rel == "etc/openxr/frico_mock_runtime.json" or (
            rel.startswith(("etc/openxr/", "usr/share/openxr/"))
            and "frico_mock_runtime" in base_name
        ):
            _add(
                "vm_mock_openxr",
                "/" + rel,
                "Frico VM/QEMU mock OpenXR runtime manifest must not appear on a native PICO 4 rootfs.",
            )
        if (
            rel.startswith("usr/lib/")
            and "libfrico_mock_openxr_runtime.so" in base_name
        ):
            _add(
                "vm_mock_openxr",
                "/" + rel,
                "Frico VM/QEMU mock OpenXR shared library must not appear on a native PICO 4 rootfs.",
            )
        if (
            rel.startswith(("usr/share/vulkan/icd.d/", "etc/vulkan/icd.d/"))
            and base_name.startswith("lvp_icd")
            and base_name.endswith(".json")
        ):
            _add(
                "emulation_lavapipe",
                "/" + rel,
                "CPU software Vulkan Lavapipe ICD must not appear on a native PICO 4 rootfs (requires Mesa Turnip).",
            )
        if rel.startswith("usr/lib/") and (
            base_name == "libvulkan_lvp.so" or base_name.startswith("libvulkan_lvp.so.")
        ):
            _add(
                "emulation_lavapipe",
                "/" + rel,
                "CPU software Vulkan Lavapipe library must not appear on a native PICO 4 rootfs (requires Mesa Turnip).",
            )
        if rel in ("usr/bin/frico-xr-probe", "usr/local/bin/frico-xr-probe"):
            _add(
                "vm_joint_probe",
                "/" + rel,
                "Frico VM/QEMU test probe binary must not be baked into a native PICO 4 rootfs.",
            )

        # 2. QEMU smoke targets/services & joint probe units/scripts
        if rel.startswith(("etc/systemd/system/", "usr/lib/systemd/system/")):
            sub_parts = rel.split("/")[3:]
            if any(
                part.startswith(("frico-steamframe-", "frico-vm-"))
                for part in sub_parts
            ):
                category = (
                    "vm_joint_probe"
                    if any("joint-probe" in part for part in sub_parts)
                    else "qemu_smoke_unit"
                )
                _add(
                    category,
                    "/" + rel,
                    "Frico QEMU verification smoke/joint-probe systemd artifact is non-deployment test config.",
                )

            if (
                rel
                in (
                    "etc/systemd/system/default.target",
                    "usr/lib/systemd/system/default.target",
                )
                and ent.kind == "symlink"
                and ent.linkname
            ):
                low_tgt = ent.linkname.lower()
                if (
                    "frico-steamframe-smoke.target" in low_tgt
                    or "poweroff.target" in low_tgt
                ):
                    _add(
                        "qemu_auto_poweroff",
                        "/" + rel,
                        f"default.target points to non-deployment smoke/poweroff target ({ent.linkname!r}).",
                    )

            # Scan custom units under /etc/systemd/system/ for QEMU auto-poweroff actions
            if (
                rel.startswith("etc/systemd/system/")
                and ent.kind == "file"
                and base_name.endswith((".service", ".target"))
            ):
                txt = _read_regular_text_nofollow(ent.host_path, MAX_UNIT_BYTES)
                if txt:
                    for raw_line in txt.splitlines():
                        line = raw_line.strip()
                        if not line or line.startswith(("#", ";")):
                            continue
                        if _POWEROFF_ACTION_RE.match(line):
                            _add(
                                "qemu_auto_poweroff",
                                "/" + rel,
                                f"Custom systemd unit declares auto-poweroff directive ({line!r}); unsafe for native rootfs.",
                            )
                            break

        if rel.startswith("usr/libexec/frico/") and base_name.startswith(
            ("frico-steamframe-", "frico-vm-")
        ):
            category = (
                "vm_joint_probe" if "joint-probe" in base_name else "qemu_smoke_unit"
            )
            _add(
                category,
                "/" + rel,
                "Frico QEMU verification smoke/joint-probe helper script is non-deployment test code.",
            )

    # 3. Synthetic Frico test /etc/machine-id and VM test /etc/hostname
    mid_ent, mid_resolved, _ = _resolve_entry_in_base(
        entries, "etc/machine-id", sys_vfs
    )
    if mid_ent is not None and mid_ent.kind == "file":
        txt = _read_regular_text_nofollow(mid_ent.host_path, 512)
        if txt is not None:
            val = txt.strip().lower()
            if val in synthetic_machine_ids or val.startswith("f1c057ea"):
                _add(
                    "synthetic_machine_id",
                    "/" + (mid_resolved or "etc/machine-id"),
                    f"Synthetic Frico QEMU test machine-id ({val!r}) is forbidden on a native rootfs.",
                )

    host_ent, host_resolved, _ = _resolve_entry_in_base(
        entries, "etc/hostname", sys_vfs
    )
    if host_ent is not None and host_ent.kind == "file":
        txt = _read_regular_text_nofollow(host_ent.host_path, 256)
        if txt is not None and txt.strip().lower() == "frico-steamframe-vm":
            _add(
                "qemu_smoke_unit",
                "/" + (host_resolved or "etc/hostname"),
                "Frico QEMU test hostname 'frico-steamframe-vm' detected in base rootfs.",
            )

    # 4. Active OpenXR manifests pointing at Frico mock runtime
    for oxr_rel in (
        "etc/openxr/1/active_runtime.json",
        "etc/openxr/1/active_runtime.aarch64.json",
        "etc/xdg/openxr/1/active_runtime.json",
        "etc/xdg/openxr/1/active_runtime.aarch64.json",
    ):
        raw_ent = entries.get(oxr_rel)
        if (
            raw_ent is not None
            and raw_ent.kind == "symlink"
            and raw_ent.linkname
            and "frico_mock_runtime" in raw_ent.linkname
        ):
            _add(
                "vm_mock_openxr",
                "/" + oxr_rel,
                f"Active OpenXR runtime symlink points to Frico mock runtime ({raw_ent.linkname!r}).",
            )
        res_ent, _, _ = _resolve_entry_in_base(entries, oxr_rel, sys_vfs)
        if res_ent is not None and res_ent.kind == "file":
            txt = _read_regular_text_nofollow(res_ent.host_path, MAX_UNIT_BYTES)
            if txt and "libfrico_mock_openxr_runtime" in txt:
                _add(
                    "vm_mock_openxr",
                    "/" + oxr_rel,
                    "Active OpenXR runtime manifest references libfrico_mock_openxr_runtime.",
                )

    return hits


def _parse_pacman_desc(text: str) -> dict[str, str]:
    """Parse %KEY% single-value sections from a pacman local DB ``desc`` file."""
    out: dict[str, str] = {}
    cur_key: str | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            cur_key = None
            continue
        if line.startswith("%") and line.endswith("%") and len(line) > 2:
            cur_key = line[1:-1]
            continue
        if cur_key is not None and cur_key not in out:
            out[cur_key] = line
    return out


def _check_pipewire_abi(
    entries: dict[str, _BaseEntry],
    sys_vfs: ModuleType,
    sys_integrity: ModuleType,
    sf_elf: ModuleType,
) -> dict[str, Any]:
    """Verify PipeWire 1:1.6.8 ABI against ``system/audio/audio_abi_pins.json`` and pacman desc."""
    audio_pins = _load_repo_json("system/audio/audio_abi_pins.json")
    abi_contract = audio_pins.get("abi_contract") or {}
    expected_digests = audio_pins.get("expected_member_digests") or {}

    req_libpw_rel = str(
        abi_contract.get(
            "required_libpipewire_soname_file", "usr/lib/libpipewire-0.3.so.0.1608.0"
        )
    )
    pinned_libpw_sha = (expected_digests.get(req_libpw_rel) or {}).get("sha256")
    pinned_spa_sha = (
        expected_digests.get("usr/lib/spa-0.2/alsa/libspa-alsa.so") or {}
    ).get("sha256")

    # 1. Inspect actual pacman local desc files (never infer from directory name alone)
    pw_local_dirs = sorted(
        path[len("var/lib/pacman/local/") :]
        for path, ent in entries.items()
        if ent.kind == "dir"
        and path.startswith("var/lib/pacman/local/pipewire-audio-")
        and "/" not in path[len("var/lib/pacman/local/") :]
    )
    pacman_desc_versions: list[dict[str, Any]] = []
    pacman_epoch_1_6_8_confirmed = False
    pacman_version_mismatch = False
    for dname in pw_local_dirs:
        desc_rel = f"var/lib/pacman/local/{dname}/desc"
        desc_ent, _, _ = _resolve_entry_in_base(entries, desc_rel, sys_vfs)
        if desc_ent is None or desc_ent.kind != "file":
            pacman_desc_versions.append(
                {
                    "dir": dname,
                    "desc_present": False,
                    "name": None,
                    "version": None,
                    "epoch_1_6_8_match": None,
                }
            )
            continue
        desc_txt = _read_regular_text_nofollow(desc_ent.host_path, MAX_UNIT_BYTES)
        parsed = _parse_pacman_desc(desc_txt or "")
        pkg_name = parsed.get("NAME")
        pkg_ver = parsed.get("VERSION")
        if pkg_name == "pipewire-audio" and isinstance(pkg_ver, str) and pkg_ver:
            is_exact_168 = pkg_ver == "1:1.6.8" or pkg_ver.startswith("1:1.6.8-")
            if is_exact_168:
                pacman_epoch_1_6_8_confirmed = True
            else:
                pacman_version_mismatch = True
            pacman_desc_versions.append(
                {
                    "dir": dname,
                    "desc_present": True,
                    "name": pkg_name,
                    "version": pkg_ver,
                    "epoch_1_6_8_match": is_exact_168,
                }
            )
        else:
            pacman_desc_versions.append(
                {
                    "dir": dname,
                    "desc_present": True,
                    "name": pkg_name,
                    "version": pkg_ver,
                    "epoch_1_6_8_match": None,
                }
            )

    # 2. Check actual runtime AArch64 ELF files under root
    libpw_ok, libpw_resolved, libpw_detail = _verify_confined_aarch64_elf(
        entries, req_libpw_rel, sys_vfs, sf_elf
    )
    libpw_pin_match = False
    if libpw_ok and libpw_resolved and pinned_libpw_sha:
        ent = entries.get(libpw_resolved.lstrip("/"))
        if ent is not None and ent.kind == "file":
            try:
                sha, _ = sys_integrity.sha256_file_bounded(
                    ent.host_path,
                    max_bytes=MAX_CONFLICT_HASH_BYTES,
                    follow_symlinks=False,
                )
                libpw_pin_match = sha == pinned_libpw_sha
            # A failed bounded read cannot establish pinned ABI evidence.
            except Exception:  # noqa: BLE001
                libpw_pin_match = False

    spa_ok, spa_resolved, spa_detail = _verify_confined_aarch64_elf(
        entries, "usr/lib/spa-0.2/alsa/libspa-alsa.so", sys_vfs, sf_elf
    )
    spa_pin_match = False
    if spa_ok and spa_resolved and pinned_spa_sha:
        ent = entries.get(spa_resolved.lstrip("/"))
        if ent is not None and ent.kind == "file":
            try:
                sha, _ = sys_integrity.sha256_file_bounded(
                    ent.host_path,
                    max_bytes=MAX_CONFLICT_HASH_BYTES,
                    follow_symlinks=False,
                )
                spa_pin_match = sha == pinned_spa_sha
            # A failed bounded read cannot establish pinned ABI evidence.
            except Exception:  # noqa: BLE001
                spa_pin_match = False

    # Detect other libpipewire-0.3.so.0.<minor>.<patch> versions indicating ABI mismatch
    other_libpw_versions: list[str] = []
    for path in sorted(entries):
        if not path.startswith("usr/lib/") or "/" in path[len("usr/lib/") :]:
            continue
        fname = path[len("usr/lib/") :]
        m = _LIBPIPEWIRE_VER_RE.match(fname)
        if m and path != req_libpw_rel:
            other_libpw_versions.append("/" + path)

    if pacman_version_mismatch or (other_libpw_versions and not libpw_ok):
        abi_status = "mismatch"
        matches_168: bool | None = False
    elif (libpw_pin_match or spa_pin_match) and not pacman_version_mismatch:
        abi_status = "verified_pin_match"
        matches_168 = True
    elif pacman_epoch_1_6_8_confirmed and libpw_ok and spa_ok:
        abi_status = "compatible_version_unpinned_binary"
        matches_168 = True
    else:
        abi_status = "unknown"
        matches_168 = None

    return {
        "abi_status": abi_status,
        "matches_overpressure_abi_1_6_8": matches_168,
        "required_depend": abi_contract.get(
            "required_pipewire_audio_depend", "pipewire-audio=1:1.6.8"
        ),
        "required_libpipewire_path": "/" + req_libpw_rel,
        "libpipewire_1608_aarch64_verified": libpw_ok,
        "libpipewire_1608_pin_match": libpw_pin_match,
        "libpipewire_detail": libpw_detail,
        "base_spa_alsa_aarch64_verified": spa_ok,
        "base_spa_alsa_pin_match": spa_pin_match,
        "base_spa_alsa_detail": spa_detail,
        "other_libpipewire_versions": other_libpw_versions,
        "pacman_pipewire_audio_desc": pacman_desc_versions,
        "staged_non_destructively": True,
        "abi_pins_source": "system/audio/audio_abi_pins.json",
        "note": (
            "/usr/lib/overpressure-spa-alsa/libspa-alsa.so is staged non-destructively and is ABI-locked "
            "to pipewire-audio=1:1.6.8; only replace /usr/lib/spa-0.2/alsa/libspa-alsa.so when exact "
            "PipeWire epoch 1:1.6.8 runtime ELF/desc evidence is verified."
        ),
    }


def _check_base_credibility_and_os(
    entries: dict[str, _BaseEntry],
    total_scanned: int,
    rootfs_audit: dict[str, Any],
    sys_vfs: ModuleType,
    sys_integrity: ModuleType,
    sf_elf: ModuleType,
    *,
    truncated: bool = False,
) -> dict[str, Any]:
    """Verify minimum credible ARM64 Linux base rootfs and resolve shared SteamOS 3.x branding."""
    sf_manifest = _load_repo_json(
        "steamframe/manifests/steamframe_systemd_257_foss.json"
    )
    pinned_os_rel_sha = (
        (sf_manifest.get("expected_member_digests") or {}).get("usr/lib/os-release")
        or {}
    ).get("sha256")
    expected_sf_facts = sf_manifest.get("expected_guest_facts") or {}

    os_release = rootfs_audit.get("os_release") or {}
    has_os_release = bool(os_release.get("ID", "").strip())

    # Hash actual os-release file (prefer /usr/lib/os-release, fall back to /etc/os-release)
    os_rel_sha: str | None = None
    os_rel_source: str | None = None
    for cand in ("usr/lib/os-release", "etc/os-release"):
        ent, resolved, _ = _resolve_entry_in_base(entries, cand, sys_vfs)
        if ent is not None and ent.kind == "file" and resolved is not None:
            try:
                os_rel_sha, _ = sys_integrity.sha256_file_bounded(
                    ent.host_path, max_bytes=MAX_UNIT_BYTES, follow_symlinks=False
                )
                os_rel_source = "/" + resolved
                break
            except Exception:  # noqa: BLE001, S112 - Try the next confined os-release candidate without reporting host paths.
                continue

    os_release_matches_pinned_steamframe = bool(
        pinned_os_rel_sha and os_rel_sha and os_rel_sha == pinned_os_rel_sha
    )

    ld_ok, ld_res, ld_det = _verify_confined_aarch64_elf(
        entries, "usr/lib/ld-linux-aarch64.so.1", sys_vfs, sf_elf
    )
    libc_ok, libc_res, libc_det = _verify_confined_aarch64_elf(
        entries, "usr/lib/libc.so.6", sys_vfs, sf_elf
    )

    init_ok, init_res, init_det = _verify_confined_aarch64_elf(
        entries, "usr/lib/systemd/systemd", sys_vfs, sf_elf, require_executable=True
    )
    if not init_ok:
        alt_ok, alt_res, alt_det = _verify_confined_aarch64_elf(
            entries, "usr/bin/init", sys_vfs, sf_elf, require_executable=True
        )
        if alt_ok:
            init_ok, init_res, init_det = alt_ok, alt_res, alt_det

    credible_arm64_core = bool(
        not truncated
        and total_scanned > 0
        and has_os_release
        and ld_ok
        and libc_ok
        and init_ok
    )

    # Check explicit Steam Deck hardware variant or x86_64 Steam Deck mirror in pacman configs
    variant = os_release.get("VARIANT_ID", "").strip().lower()
    os_id = os_release.get("ID", "").strip().lower()
    codename = os_release.get("VERSION_CODENAME", "").strip().lower()
    ver_id = os_release.get("VERSION_ID", "").strip().lower()

    pacman_servers_text = ""
    for pconf in ("etc/pacman.conf", "etc/pacman.d/mirrorlist"):
        ent, _, _ = _resolve_entry_in_base(entries, pconf, sys_vfs)
        if ent is not None and ent.kind == "file":
            txt = _read_regular_text_nofollow(ent.host_path, MAX_TOML_BYTES) or ""
            for line in txt.splitlines():
                active = line.split("#", 1)[0].strip().lower()
                if active.startswith("server") and "=" in active:
                    pacman_servers_text += " " + active

    explicit_steam_deck_variant = any(tok in variant for tok in _DECK_EXPLICIT_VARIANTS)
    explicit_steam_deck_mirror = (
        "steamdeck-packages.steamos.cloud/archlinux-mirror" in pacman_servers_text
    )

    elf_summary = rootfs_audit.get("elf_summary") or {}
    verdict_counts = elf_summary.get("verdict_counts") or {}
    has_disqualifying_elf_sample = (
        verdict_counts.get("incompatible", 0) > 0
        or verdict_counts.get("compatible", 0) == 0
    )
    has_mixed_sampled_x86 = (
        verdict_counts.get("fex_x86_shard", 0) > 0
        and verdict_counts.get("compatible", 0) > 0
    )

    raw_os_class = rootfs_audit.get("os_classification", "unknown")
    effective_os_class = raw_os_class
    os_class_note: str | None = None
    confirmed_steam_deck_block = False

    if explicit_steam_deck_variant or explicit_steam_deck_mirror:
        confirmed_steam_deck_block = True
        effective_os_class = "steam_deck_os"
        os_class_note = (
            "Base declares an explicit Steam Deck variant and/or x86_64 Steam Deck Pacman mirror; "
            "refusing as Steam Deck OS (incompatible with ARM64 PICO 4)."
        )
    elif raw_os_class == "steam_deck_os":
        shared_steamos3_frame_compatible = (
            not truncated
            and os_id == str(expected_sf_facts.get("os_release_id", "steamos")).lower()
            and credible_arm64_core
            and not has_disqualifying_elf_sample
            and (
                os_release_matches_pinned_steamframe
                or codename
                == str(expected_sf_facts.get("os_release_codename", "holo")).lower()
                or ver_id.startswith("3.")
            )
        )
        if shared_steamos3_frame_compatible:
            effective_os_class = "steam_frame_os"
            if has_mixed_sampled_x86:
                os_class_note = (
                    "Base /usr/lib/os-release carries shared SteamOS 3.x / holo branding "
                    f"(pinned_frame_os_release_sha256_match={os_release_matches_pinned_steamframe}) "
                    "with verified AArch64 ELF init/loader/libc and zero Steam Deck variant or x86_64 mirror; "
                    "accepted for ARM64 Steam Frame separate overlay review despite sampled mixed x86/x86_64 "
                    "binaries (which still block frico_system rootless subset ext4 assembly)."
                )
            else:
                os_class_note = (
                    "Base /usr/lib/os-release carries shared SteamOS 3.x / holo branding "
                    f"(pinned_frame_os_release_sha256_match={os_release_matches_pinned_steamframe}) "
                    "with verified AArch64 ELF init/loader/libc and zero Steam Deck variant, x86_64 mirror, "
                    "or foreign-arch ELFs; accepted as ARM64 Steam Frame OS rather than x86_64 Steam Deck OS."
                )
        elif truncated:
            os_class_note = (
                "Base rootfs scan was capped/truncated before completion; SteamOS 3.x classification "
                "cannot be confirmed as ARM64 Steam Frame OS and remains inconclusive."
            )
        else:
            confirmed_steam_deck_block = True
    elif truncated:
        os_class_note = "Base rootfs scan was capped/truncated before completion; base credibility is inconclusive."

    return {
        "is_empty": total_scanned == 0,
        "scan_complete": not truncated,
        "tree_scan_truncated": truncated,
        "has_os_release": has_os_release,
        "os_release_path": os_rel_source,
        "os_release_sha256": os_rel_sha,
        "os_release_matches_pinned_steamframe_filesystem": os_release_matches_pinned_steamframe,
        "aarch64_loader": {
            "verified": ld_ok,
            "resolved_path": ld_res,
            "detail": ld_det,
        },
        "aarch64_libc": {
            "verified": libc_ok,
            "resolved_path": libc_res,
            "detail": libc_det,
        },
        "aarch64_init": {
            "verified": init_ok,
            "resolved_path": init_res,
            "detail": init_det,
        },
        "credible_arm64_base": credible_arm64_core,
        "raw_os_classification": raw_os_class,
        "effective_os_classification": effective_os_class,
        "os_classification_note": os_class_note,
        "confirmed_steam_deck_block": confirmed_steam_deck_block,
        "explicit_steam_deck_variant": explicit_steam_deck_variant,
        "explicit_steam_deck_mirror": explicit_steam_deck_mirror,
    }
