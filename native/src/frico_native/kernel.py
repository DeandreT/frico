# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline verification of pinned PICO 4 kernel/DTB release files and driver/module status.

Reuses ``frico_board`` (FDT, Kconfig, board audit, ARM64 Image header constants),
``frico_steamframe`` (kernel prerequisites and offline steamos-manager DTB matching),
and ``frico_system.integrity`` (bounded O_NOFOLLOW SHA-256 verification) read-only.
Never copies kernel modules or firmware from the host system and never runs target
or manager binaries.
"""

from __future__ import annotations

import gzip
import hashlib
import os
from pathlib import Path
import stat
import struct
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING, Any

from ._bundle_files import BundleVerifyError
from ._imports import import_frico_board, import_frico_steamframe, import_frico_system
from ._materialized import read_admitted_bytes, write_snapshot
from .pins import (
    COMMUNITY_PICO4_DRIVER_SYMBOLS,
    CORE_NATIVE_RUNTIME_KERNEL_SYMBOLS,
    KERNEL_PIN,
    KernelFilePin,
    KernelPinSpec,
)

if TYPE_CHECKING:
    from frico_board.kconfig import KernelConfig


class KernelVerifyError(ValueError):
    """Raised when pinned kernel/DTB/config/version verification or audits fail."""


def resolve_kernel_input_files(
    kernel_dir: Path,
    pin_spec: KernelPinSpec = KERNEL_PIN,
) -> dict[str, tuple[KernelFilePin, Path, list[Path]]]:
    """Locate the four pinned kernel release files in ``kernel_dir`` without following symlinks.

    Returns mapping ``canonical_name -> (KernelFilePin, chosen_path, all_present_alias_paths)``.
    """
    if os.path.islink(kernel_dir) or not kernel_dir.is_dir():
        raise KernelVerifyError(
            f"Kernel directory is missing, not a directory, or a symlink: {kernel_dir}"
        )

    resolved: dict[str, tuple[KernelFilePin, Path, list[Path]]] = {}
    for fpin in pin_spec.files:
        present: list[Path] = []
        for candidate_name in fpin.accepted_input_names:
            cand = kernel_dir / candidate_name
            if os.path.lexists(cand):
                present.append(cand)
        if not present:
            accepted = " or ".join(repr(n) for n in fpin.accepted_input_names)
            raise KernelVerifyError(
                f"Missing required kernel release file {fpin.canonical_name!r} in {kernel_dir} "
                f"(accepted names: {accepted})"
            )
        resolved[fpin.canonical_name] = (fpin, present[0], present)
    return resolved


def inspect_gzip_arm64_image(
    image_gz_path: Path,
    pin_spec: KernelPinSpec = KERNEL_PIN,
) -> dict[str, Any]:
    """Stream-decompress ``Image.gz`` within strict bounds and verify ARM64 LE 4K header + banner."""
    _, _, board_kbuild, _ = import_frico_board()
    arm64_magic = board_kbuild.ARM64_IMAGE_MAGIC
    hdr_size = board_kbuild.ARM64_IMAGE_HEADER_SIZE

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(image_gz_path, flags)
    except OSError as exc:
        raise KernelVerifyError(f"Cannot safely open {image_gz_path}: {exc}") from exc

    hasher = hashlib.sha256()
    total_out = 0
    header_buf = bytearray()
    banner: str | None = None
    banner_marker = b"Linux version "
    tail = b""

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise KernelVerifyError(
                f"Kernel Image.gz is not a regular file: {image_gz_path}"
            )
        with os.fdopen(fd, "rb", closefd=False) as raw_fh:
            try:
                with gzip.GzipFile(fileobj=raw_fh, mode="rb") as gz:
                    while True:
                        chunk = gz.read(65536)
                        if not chunk:
                            break
                        total_out += len(chunk)
                        if total_out > pin_spec.max_decompressed_image_bytes:
                            raise KernelVerifyError(
                                f"Decompressed Image.gz exceeds safety bound "
                                f"({pin_spec.max_decompressed_image_bytes} bytes): {image_gz_path}"
                            )
                        hasher.update(chunk)
                        if len(header_buf) < hdr_size:
                            need = hdr_size - len(header_buf)
                            header_buf.extend(chunk[:need])
                        if banner is None:
                            window = tail + chunk
                            idx = window.find(banner_marker)
                            if idx != -1:
                                nul = window.find(b"\x00", idx)
                                if nul != -1:
                                    raw_banner = window[idx:nul]
                                    banner = raw_banner.decode(
                                        "ascii", errors="replace"
                                    ).strip()
                                else:
                                    # Hold up to 384 bytes from banner start so next chunk finishes it
                                    tail = window[idx : idx + 384]
                                    continue
                            tail = window[-64:]
            except (OSError, EOFError, gzip.BadGzipFile) as exc:
                raise KernelVerifyError(
                    f"Failed to decompress gzip kernel image {image_gz_path}: {exc}"
                ) from exc
    finally:
        os.close(fd)

    if banner is None and banner_marker in tail:
        idx = tail.find(banner_marker)
        banner = (
            tail[idx : idx + 256]
            .split(b"\x00", 1)[0]
            .decode("ascii", errors="replace")
            .strip()
        )

    if len(header_buf) < hdr_size:
        raise KernelVerifyError(
            f"Truncated decompressed ARM64 Image ({len(header_buf)} bytes < {hdr_size}): {image_gz_path}"
        )

    (
        _code0,
        _code1,
        text_offset,
        image_size,
        img_flags,
        _res2,
        _res3,
        _res4,
        magic,
        _pe_off,
    ) = struct.unpack("<IIQQQQQQII", bytes(header_buf))

    if magic != arm64_magic:
        raise KernelVerifyError(
            f"Invalid ARM64 Image magic 0x{magic:08x} (expected 0x{arm64_magic:08x}): {image_gz_path}"
        )

    endian = "big-endian" if (img_flags & 1) else "little-endian"
    page_code = (img_flags >> 1) & 0x3
    page_size = {0: "unspecified", 1: "4K", 2: "16K", 3: "64K"}[page_code]
    phys_placement = (img_flags >> 3) & 0x1

    if endian != "little-endian":
        raise KernelVerifyError(
            f"ARM64 Image endianness mismatch: expected little-endian, got {endian}"
        )
    if page_size != "4K":
        raise KernelVerifyError(
            f"ARM64 Image page size mismatch: expected 4K, got {page_size}"
        )
    if image_size <= 0:
        raise KernelVerifyError(
            f"ARM64 Image reports non-positive image_size: {image_size}"
        )

    decomp_sha = hasher.hexdigest()
    if (
        pin_spec.decompressed_image_size is not None
        and total_out != pin_spec.decompressed_image_size
    ):
        raise KernelVerifyError(
            f"Decompressed Image size mismatch: expected {pin_spec.decompressed_image_size}, got {total_out}"
        )
    if (
        pin_spec.decompressed_image_sha256 is not None
        and decomp_sha != pin_spec.decompressed_image_sha256
    ):
        raise KernelVerifyError(
            f"Decompressed Image SHA-256 mismatch: expected {pin_spec.decompressed_image_sha256}, "
            f"got {decomp_sha}"
        )

    for required_sub in pin_spec.expected_banner_substrings:
        if not banner or required_sub not in banner:
            raise KernelVerifyError(
                f"Decompressed kernel banner missing expected substring {required_sub!r}: {banner!r}"
            )

    return {
        "decompressed_size_bytes": total_out,
        "decompressed_sha256": decomp_sha,
        "magic": f"0x{magic:08x}",
        "text_offset": f"0x{text_offset:x}",
        "image_size_bytes": image_size,
        "image_size_hex": f"0x{image_size:x}",
        "flags": f"0x{img_flags:x}",
        "endianness": endian,
        "page_size": page_size,
        "phys_placement": phys_placement,
        "banner": banner,
    }


def analyze_kernel_drivers_and_modules(
    kcfg: KernelConfig,
    board_audit_res: dict[str, Any],
    pin_spec: KernelPinSpec = KERNEL_PIN,
) -> dict[str, Any]:
    """Audit whether all required PICO 4 drivers are built-in (=y) vs modular (=m) or missing.

    Precisely separates required PICO 4 board/runtime drivers from optional non-PICO-4
    ``=m`` symbols when the pinned release ships no ``/usr/lib/modules/<ver>/`` archive.
    """
    required_builtin: list[str] = []
    required_module: list[str] = []
    required_missing: list[str] = []
    required_conflicts: list[str] = []
    subsystem_driver_summary: list[dict[str, Any]] = []
    required_symbol_set: set[str] = set()

    for sub in board_audit_res.get("subsystems", []):
        kc = sub.get("kconfig") or {}
        b_syms = list(kc.get("builtin", []))
        m_syms = list(kc.get("module", []))
        miss_syms = list(kc.get("missing", []))
        conf_syms = list(kc.get("conflicts", []))
        required_symbol_set.update(b_syms)
        required_symbol_set.update(m_syms)
        required_symbol_set.update(miss_syms)
        for s in b_syms:
            if s not in required_builtin:
                required_builtin.append(s)
        for s in m_syms:
            if s not in required_module:
                required_module.append(s)
        for s in miss_syms:
            if s not in required_missing:
                required_missing.append(s)
        for s in conf_syms:
            if s not in required_conflicts:
                required_conflicts.append(s)

        subsystem_driver_summary.append(
            {
                "id": sub["id"],
                "name": sub["name"],
                "dt_status": sub["dt_status"],
                "kconfig_status": kc.get("status"),
                "builtin_count": len(b_syms),
                "module_symbols": m_syms,
                "missing_symbols": miss_syms,
                "conflicting_symbols": conf_syms,
            }
        )

    community_drivers: list[dict[str, Any]] = []
    for sym, desc in COMMUNITY_PICO4_DRIVER_SYMBOLS:
        val = kcfg.get(sym)
        state = (
            "builtin"
            if val == "y"
            else "module"
            if val == "m"
            else "disabled_or_missing"
        )
        community_drivers.append(
            {"symbol": sym, "description": desc, "value": val, "state": state}
        )

    core_runtime_drivers: list[dict[str, Any]] = []
    core_runtime_modules: list[str] = []
    core_runtime_missing: list[str] = []
    for sym, desc in CORE_NATIVE_RUNTIME_KERNEL_SYMBOLS:
        required_symbol_set.add(sym)
        val = kcfg.get(sym)
        if val == "y":
            state = "builtin"
        elif val == "m":
            state = "module"
            core_runtime_modules.append(sym)
        else:
            state = "disabled_or_missing"
            core_runtime_missing.append(sym)
        core_runtime_drivers.append(
            {"symbol": sym, "description": desc, "value": val, "state": state}
        )

    all_module_symbols = sorted(
        sym for sym, entry in kcfg.entries.items() if entry.value == "m"
    )
    optional_unshipped_modules = [
        sym for sym in all_module_symbols if sym not in required_symbol_set
    ]

    unsatisfied_required_modules = sorted(
        set(required_module) | set(core_runtime_modules)
    )
    all_required_pico4_builtin = (
        len(required_module) == 0
        and len(required_missing) == 0
        and len(required_conflicts) == 0
        and len(core_runtime_modules) == 0
        and len(core_runtime_missing) == 0
        and all(item["state"] == "builtin" for item in community_drivers)
    )

    modules_enabled = kcfg.is_builtin("CONFIG_MODULES")
    module_sig = kcfg.is_builtin("CONFIG_MODULE_SIG")
    module_sig_all = kcfg.is_builtin("CONFIG_MODULE_SIG_ALL")
    module_sig_force = kcfg.is_builtin("CONFIG_MODULE_SIG_FORCE")

    if unsatisfied_required_modules and not pin_spec.ships_loadable_modules_archive:
        module_verdict = (
            "MISSING_REQUIRED_LOADABLE_MODULES: One or more required PICO 4/runtime drivers are "
            "configured as '=m' but this kernel release publishes no /usr/lib/modules tree."
        )
    elif all_required_pico4_builtin and not pin_spec.ships_loadable_modules_archive:
        module_verdict = (
            f"All required PICO 4 board drivers across {len(subsystem_driver_summary)} catalog subsystems "
            f"({len(required_builtin)} required symbols, including all 5 community PICO 4 drivers and "
            f"{len(core_runtime_drivers)} core runtime drivers) are compiled built-in (=y). "
            f"Zero loadable .ko modules are required for core PICO 4 bring-up. "
            f"Note: CONFIG_MODULES={'y' if modules_enabled else 'n'} also marks "
            f"{len(optional_unshipped_modules)} optional/non-PICO-4 features as '=m', and "
            f"{pin_spec.repository} {pin_spec.tag} ships NO /usr/lib/modules/{pin_spec.expected_version_text}/ "
            f"archive; those optional modular features are unavailable unless matching .ko modules are "
            f"separately built from commit {pin_spec.commit[:12]}. Zero host modules are copied."
        )
    else:
        module_verdict = (
            "Required PICO 4 driver coverage is incomplete or has Kconfig conflicts; inspect "
            "missing_symbols, conflicting_symbols, and unsatisfied_required_modules."
        )

    rust_status = (board_audit_res.get("rust_readiness") or {}).get("status")
    return {
        "all_required_pico4_drivers_builtin": all_required_pico4_builtin,
        "required_loadable_modules_needed": len(unsatisfied_required_modules) > 0,
        "ships_loadable_modules_archive": pin_spec.ships_loadable_modules_archive,
        "host_modules_copied": False,
        "required_builtin_count": len(required_builtin),
        "required_module_symbols": sorted(required_module),
        "required_missing_symbols": sorted(required_missing),
        "required_conflicting_symbols": sorted(required_conflicts),
        "core_runtime_drivers": core_runtime_drivers,
        "core_runtime_module_symbols": sorted(core_runtime_modules),
        "core_runtime_missing_symbols": sorted(core_runtime_missing),
        "unsatisfied_required_modules": unsatisfied_required_modules,
        "community_pico4_drivers": community_drivers,
        "subsystems": subsystem_driver_summary,
        "config_modules_enabled": modules_enabled,
        "config_module_sig": module_sig,
        "config_module_sig_all": module_sig_all,
        "config_module_sig_force": module_sig_force,
        "total_modular_symbols_in_config": len(all_module_symbols),
        "optional_unshipped_modules_count": len(optional_unshipped_modules),
        "optional_unshipped_modules": optional_unshipped_modules,
        "config_rust_status": rust_status,
        "rust_policy_note": (
            "No new Frico kernel modules are authored or required; existing mainline and community "
            "GPL-2.0 drivers are built into this kernel. Any NEW Frico kernel module must be Rust "
            "(CONFIG_RUST=y, LLVM=1, ARM64 LE, GPL-2.0-compatible subtree)."
        ),
        "summary": module_verdict,
    }


def plan_kernel_inputs(
    kernel_dir: Path | None,
    *,
    pin_spec: KernelPinSpec = KERNEL_PIN,
) -> dict[str, Any]:
    """Read-only readiness check of the four pinned ``kernel.json`` files without full audits."""
    _, _, sys_integrity, _ = import_frico_system()
    file_statuses: list[dict[str, Any]] = []
    all_ready = kernel_dir is not None

    for fpin in pin_spec.files:
        rec = fpin.to_dict()
        if kernel_dir is None:
            rec["present"] = None
            rec["matched_input_name"] = None
            rec["pin_verified"] = None
            rec["error"] = None
            file_statuses.append(rec)
            continue

        present = [
            kernel_dir / name
            for name in fpin.accepted_input_names
            if os.path.lexists(kernel_dir / name)
        ]
        if not present:
            rec["present"] = False
            rec["matched_input_name"] = None
            rec["pin_verified"] = False
            rec["error"] = (
                f"Not found in {kernel_dir} (accepted: {', '.join(fpin.accepted_input_names)})"
            )
            all_ready = False
            file_statuses.append(rec)
            continue

        chosen = present[0]
        rec["present"] = True
        rec["matched_input_name"] = chosen.name
        verified_all = True
        err_msg: str | None = None
        for cand in present:
            try:
                _, actual_size = sys_integrity.verify_file_sha256(
                    cand,
                    fpin.sha256,
                    max_bytes=fpin.max_bytes,
                    label=f"kernel file {cand.name}",
                    follow_symlinks=False,
                )
                if fpin.expected_size is not None and actual_size != fpin.expected_size:
                    raise KernelVerifyError(
                        f"Size mismatch for {cand.name}: expected {fpin.expected_size}, got {actual_size}"
                    )
            except (
                KernelVerifyError,
                sys_integrity.IntegrityError,
                OSError,
                ValueError,
            ) as exc:
                verified_all = False
                err_msg = str(exc)
                break
        rec["pin_verified"] = verified_all
        rec["error"] = err_msg
        if not verified_all:
            all_ready = False
        file_statuses.append(rec)

    return {
        "pin": pin_spec.to_dict(),
        "kernel_dir": str(kernel_dir) if kernel_dir is not None else None,
        "all_inputs_ready": all_ready if kernel_dir is not None else None,
        "files": file_statuses,
    }


def verify_kernel_inputs(
    kernel_dir: Path,
    *,
    pin_spec: KernelPinSpec = KERNEL_PIN,
    metadata_dir: Path | None = None,
) -> dict[str, Any]:
    """Strictly verify all four pinned kernel release files and run board/Steam Frame/DTB audits."""
    if metadata_dir is not None:
        return _verify_kernel_inputs(kernel_dir, pin_spec, metadata_dir)
    with TemporaryDirectory(prefix="frico-native-board-") as work:
        return _verify_kernel_inputs(kernel_dir, pin_spec, Path(work))


def _verify_kernel_inputs(
    kernel_dir: Path, pin_spec: KernelPinSpec, metadata_dir: Path
) -> dict[str, Any]:
    board_audit_mod, board_fdt_mod, _, board_kconfig_mod = import_frico_board()
    sf_kernel_mod, _, sf_manager_mod = import_frico_steamframe()
    _, _, sys_integrity, _ = import_frico_system()

    resolved = resolve_kernel_input_files(kernel_dir, pin_spec=pin_spec)
    verified_files: dict[str, dict[str, Any]] = {}
    admitted: dict[str, tuple[str, int]] = {}

    for canonical_name, (fpin, chosen_path, present_aliases) in resolved.items():
        # Verify every present alias fail-closed so a mismatched duplicate cannot hide.
        for cand in present_aliases:
            try:
                actual_sha, actual_size = sys_integrity.verify_file_sha256(
                    cand,
                    fpin.sha256,
                    max_bytes=fpin.max_bytes,
                    label=f"kernel release file {cand.name}",
                    follow_symlinks=False,
                )
            except Exception as exc:
                raise KernelVerifyError(str(exc)) from exc
            if fpin.expected_size is not None and actual_size != fpin.expected_size:
                raise KernelVerifyError(
                    f"Size mismatch for {cand.name}: expected {fpin.expected_size}, got {actual_size}"
                )
            if cand == chosen_path:
                admitted[canonical_name] = actual_sha, actual_size

        verified_files[canonical_name] = {
            "canonical_name": canonical_name,
            "input_filename": chosen_path.name,
            "input_path": str(chosen_path),
            "sha256": fpin.sha256,
            "size_bytes": admitted[canonical_name][1],
            "upstream_license": fpin.upstream_license,
            "role": fpin.role,
            "url": fpin.url,
        }

    def metadata_bytes(name: str, *, cap: int | None = None) -> bytes:
        pin, path, _ = resolved[name]
        try:
            return read_admitted_bytes(
                path,
                admitted[name],
                max_bytes=min(pin.max_bytes, cap) if cap is not None else pin.max_bytes,
                label=f"kernel release file {name}",
            )
        except (BundleVerifyError, OSError) as exc:
            raise KernelVerifyError(str(exc)) from exc

    try:
        version_text = metadata_bytes("version", cap=4096).decode("utf-8").strip()
    except UnicodeDecodeError as exc:
        raise KernelVerifyError(f"kernel version is not valid UTF-8: {exc}") from exc
    if version_text != pin_spec.expected_version_text:
        raise KernelVerifyError(
            f"Kernel version file mismatch: expected {pin_spec.expected_version_text!r}, got {version_text!r}"
        )

    image_gz_path = Path(verified_files["Image.gz"]["input_path"])
    image_info = inspect_gzip_arm64_image(image_gz_path, pin_spec=pin_spec)

    dtb_path = Path(verified_files["sm8250-pico4-phoenix.dtb"]["input_path"])
    config_path = Path(verified_files["config"]["input_path"])
    dtb_data = metadata_bytes("sm8250-pico4-phoenix.dtb")
    config_data = metadata_bytes("config")

    try:
        dt_doc = board_fdt_mod.parse_dtb_bytes(dtb_data, source_path=str(dtb_path))
    except Exception as exc:
        raise KernelVerifyError(f"FDT parse failed for {dtb_path.name}: {exc}") from exc
    if dt_doc.source_kind != "dtb":
        raise KernelVerifyError(
            f"Expected compiled FDT binary (.dtb), got {dt_doc.source_kind!r}"
        )

    try:
        kcfg = board_kconfig_mod.parse_kconfig_text(
            config_data.decode("utf-8", errors="replace"), source=str(config_path)
        )
    except Exception as exc:
        raise KernelVerifyError(
            f"Kconfig parse failed for {config_path.name}: {exc}"
        ) from exc

    board_res = board_audit_mod.audit_board(dt_doc, config=kcfg)
    dtb_snapshot = metadata_dir / "sm8250-pico4-phoenix.dtb"
    config_snapshot = metadata_dir / "config"
    try:
        write_snapshot(dtb_snapshot, dtb_data)
        write_snapshot(config_snapshot, config_data)
        sf_kernel_res = sf_kernel_mod.audit_kernel_config(config_snapshot).to_dict()
    except (OSError, ValueError) as exc:
        raise KernelVerifyError(
            str(exc).replace(str(metadata_dir), str(kernel_dir))
        ) from None
    sf_kernel_res["source"] = str(config_path)

    try:
        manager_dtb_match = sf_manager_mod.evaluate_profiles_against_dtb(dtb_snapshot)
    except (OSError, ValueError, sf_manager_mod.SteamosManagerError) as exc:
        detail = str(exc).replace(str(dtb_snapshot), str(dtb_path))
        raise KernelVerifyError(
            f"Offline steamos-manager DTB match failed: {detail}"
        ) from None

    manager_dtb_match["dtb_path"] = str(dtb_path)
    manager_dtb_match["offline_match_scope"] = (
        "Offline FDT property evaluation replicating steamos-manager 26.4.1-2 "
        "DeviceConfig::device_match() against the compiled .dtb only; does NOT "
        "execute the steamos-manager binary, D-Bus daemon, or any systemd service."
    )
    manager_dtb_match["manager_binary_executed"] = False
    manager_dtb_match["manager_service_running"] = False

    driver_module_report = analyze_kernel_drivers_and_modules(
        kcfg, board_res, pin_spec=pin_spec
    )

    # Fail closed on board, Steam Frame kernel, DTB identity, or missing required module errors.
    audit_failures: list[str] = []
    if (
        board_res.get("overall_status")
        != "board-artifacts-aligned-pending-hardware-gates"
    ):
        audit_failures.append(
            f"frico_board audit status is {board_res.get('overall_status')!r}, expected "
            "'board-artifacts-aligned-pending-hardware-gates'"
        )
    if not sf_kernel_res.get("userspace_prereqs_met"):
        failed_ids = [
            c["id"]
            for c in sf_kernel_res.get("checks", [])
            if c.get("status") == "fail"
        ]
        audit_failures.append(
            f"frico_steamframe kernel prerequisites failed ({sf_kernel_res.get('hard_failures')}): "
            + ", ".join(failed_ids)
        )
    if (
        not manager_dtb_match.get("matched")
        or manager_dtb_match.get("ambiguous_shadowing")
        or manager_dtb_match.get("device_model") != ["pico_4", "phoenix"]
    ):
        audit_failures.append(
            "frico_steamframe steamos-manager offline DTB check did not uniquely match "
            f"['pico_4', 'phoenix'] (got matched={manager_dtb_match.get('matched')}, "
            f"ambiguous={manager_dtb_match.get('ambiguous_shadowing')}, "
            f"device_model={manager_dtb_match.get('device_model')})"
        )
    if (
        driver_module_report["unsatisfied_required_modules"]
        and not pin_spec.ships_loadable_modules_archive
    ):
        audit_failures.append(
            "Required PICO 4/runtime drivers configured as '=m' without shipped module tree: "
            + ", ".join(driver_module_report["unsatisfied_required_modules"])
        )
    if driver_module_report["core_runtime_missing_symbols"]:
        audit_failures.append(
            "Missing core native runtime kernel config symbols: "
            + ", ".join(driver_module_report["core_runtime_missing_symbols"])
        )

    if audit_failures:
        raise KernelVerifyError(
            "Kernel/DTB/config verification failed: " + "; ".join(audit_failures)
        )

    return {
        "pin": pin_spec.to_dict(),
        "version_text": version_text,
        "files": verified_files,
        "decompressed_image": image_info,
        "driver_module_analysis": driver_module_report,
        "board_audit": board_res,
        "steamframe_kernel_audit": sf_kernel_res,
        "steamos_manager_dtb_match": manager_dtb_match,
    }
