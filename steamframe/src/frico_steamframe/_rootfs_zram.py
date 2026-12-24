# SPDX-License-Identifier: MIT
"""Read-only evaluation of zram configuration and generator files."""

from __future__ import annotations

import os
from pathlib import Path
import stat
from typing import Any

from ._rootfs_paths import (
    MAX_TEXT_FILE_BYTES,
    _read_bounded_text,
    _resolve_in_root_status,
)
from .elf_audit import EM_AARCH64, ET_DYN, ET_EXEC, ET_REL, ELFParseError, analyze_elf


def _has_non_comment_config_line(text: str) -> bool:
    for line in text.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith(("#", ";")):
            return True
    return False


def _inspect_zram_dir(
    root_real: Path,
    rel_dir: str,
    rejected: list[str],
) -> tuple[str, set[str]]:
    """Inspect a root-confined zram drop-in directory once without repeating child probes on failure."""
    status, base = _resolve_in_root_status(
        root_real,
        rel_dir,
        rejected,
        expect_dir=True,
        detect_devnull_mask=True,
    )
    if status != "ok" or base is None:
        return status, set()
    try:
        names = {
            entry.name for entry in os.scandir(base) if entry.name.endswith(".conf")
        }
    except OSError:
        return "unreadable", set()
    return "ok", names


def _path_entry_exists_nofollow(path: Path) -> bool:
    try:
        os.lstat(path)
        return True
    except OSError:
        return False


def _inspect_generator_regular_file(path: Path, display: str) -> tuple[str, str]:
    """Open a resolved regular generator file with O_NOFOLLOW to classify unreadability, empty mask, or ELF."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        return "unreadable", f"Cannot open {display}: {exc}"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return "wrong_kind", f"{display} is not a regular file"
        if st.st_size == 0:
            return "masked_empty", f"{display} is a 0-byte empty mask"
        if os.read(fd, 4) != b"\x7fELF":
            return "non_elf", f"{display} is not an ELF binary"
        return "elf_candidate", ""
    except OSError as exc:
        return "unreadable", f"Cannot read {display}: {exc}"
    finally:
        os.close(fd)


def _evaluate_zram_generator_binary(
    root_real: Path,
    rel_path: str,
    resolved: Path,
    rejected: list[str],
) -> tuple[bool, str, str, str | None, str | None]:
    """Verify a root-confined zram-generator candidate is an executable AArch64 ELF (never executes it).

    Rejects ET_REL, plain ET_DYN shared objects without an executable entry/PIE marker, wrong
    architectures, and non-executable files. When PT_INTERP is present, verifies the interpreter
    resolves strictly inside ``root_real`` to an ABI-compatible AArch64 ELF; static binaries need
    no external interpreter. DT_NEEDED library resolution and runtime execution remain unverified.
    """
    display = "/" + rel_path.lstrip("/")
    try:
        st = os.lstat(resolved)
    except OSError as exc:
        return False, "unreadable", f"Cannot stat {display}: {exc}", None, None
    if not stat.S_ISREG(st.st_mode):
        return False, "wrong_kind", f"{display} is not a regular file", None, None

    try:
        elf = analyze_elf(resolved, display_path=display, follow_symlinks=False)
    except ELFParseError as exc:
        return (
            False,
            "invalid_elf",
            f"{display} is not a valid ELF binary ({exc})",
            None,
            None,
        )

    if elf.machine_id != EM_AARCH64 or elf.abi_verdict != "compatible":
        return (
            False,
            "incompatible_elf",
            (
                f"{display} is incompatible with native PICO 4 aarch64 userspace "
                f"(machine={elf.machine_name}, verdict={elf.abi_verdict})"
            ),
            elf.interp,
            None,
        )
    if elf.elf_type == ET_REL:
        return (
            False,
            "non_executable_elf",
            f"{display} is a relocatable ELF object (ET_REL), not an executable",
            None,
            None,
        )
    if elf.elf_type not in (ET_EXEC, ET_DYN):
        return (
            False,
            "non_executable_elf",
            f"{display} has non-executable ELF type {elf.elf_type_name}",
            elf.interp,
            None,
        )
    if not elf.has_pt_load or elf.entry_point == 0:
        return (
            False,
            "non_executable_elf",
            f"{display} lacks executable PT_LOAD/entry point ({elf.elf_type_name}, e_entry=0x{elf.entry_point:x})",
            elf.interp,
            None,
        )
    if elf.elf_type == ET_DYN and not elf.interp and not elf.is_pie:
        return (
            False,
            "non_executable_elf",
            f"{display} is a plain ET_DYN shared object without PT_INTERP or DF_1_PIE, not an executable",
            None,
            None,
        )
    if not elf.interp and elf.has_dynamic_deps:
        return (
            False,
            "non_executable_elf",
            f"{display} declares DT_NEEDED dependencies without a PT_INTERP interpreter",
            None,
            None,
        )
    if (stat.S_IMODE(st.st_mode) & 0o111) == 0:
        return (
            False,
            "non_executable",
            f"{display} lacks execute permission bits",
            elf.interp,
            None,
        )

    if elf.interp is None:
        return (
            True,
            "available_aarch64_elf",
            (
                f"Verified executable static AArch64 ELF candidate ({elf.elf_type_name}) at {display}; "
                "no external PT_INTERP required (runtime execution and swap activation are not verified)"
            ),
            None,
            "not_required_static",
        )

    if not elf.interp.startswith("/"):
        return (
            False,
            "invalid_interpreter",
            f"{display} declares non-absolute PT_INTERP {elf.interp!r}",
            elf.interp,
            "invalid",
        )

    interp_st, interp_path = _resolve_in_root_status(
        root_real,
        elf.interp,
        rejected,
        expect_dir=False,
        detect_devnull_mask=False,
    )
    if interp_st == "blocked":
        return (
            False,
            "interpreter_blocked",
            f"{display} PT_INTERP {elf.interp} escapes target rootfs or exceeds symlink depth",
            elf.interp,
            "blocked",
        )
    if interp_st != "ok" or interp_path is None:
        return (
            False,
            "missing_interpreter",
            f"{display} requires PT_INTERP {elf.interp} which is unavailable inside target rootfs ({interp_st})",
            elf.interp,
            interp_st,
        )

    interp_disp = "/" + interp_path.relative_to(root_real).as_posix()
    try:
        interp_elf = analyze_elf(
            interp_path, display_path=interp_disp, follow_symlinks=False
        )
    except ELFParseError as exc:
        return (
            False,
            "invalid_interpreter",
            f"{display} PT_INTERP {elf.interp} ({interp_disp}) is not a valid ELF ({exc})",
            elf.interp,
            "invalid_elf",
        )
    if (
        interp_elf.machine_id != EM_AARCH64
        or interp_elf.abi_verdict != "compatible"
        or interp_elf.elf_type not in (ET_DYN, ET_EXEC)
    ):
        return (
            False,
            "incompatible_interpreter",
            (
                f"{display} PT_INTERP {elf.interp} ({interp_disp}) is incompatible with native PICO 4 aarch64 "
                f"userspace (type={interp_elf.elf_type_name}, machine={interp_elf.machine_name}, verdict={interp_elf.abi_verdict})"
            ),
            elf.interp,
            "incompatible_elf",
        )

    return (
        True,
        "available_aarch64_elf",
        (
            f"Verified executable AArch64 ELF candidate ({elf.elf_type_name}) at {display} with in-root PT_INTERP "
            f"{elf.interp} (DT_NEEDED shared libraries and runtime execution/swap activation are not verified)"
        ),
        elf.interp,
        "verified_in_root",
    )


def _audit_zram_generator(
    root_real: Path,
    rejected: list[str],
    warnings: list[str],
) -> tuple[bool, dict[str, Any]]:
    """Audit static zram-generator config files, admin overrides/masks, and generator ELF availability.

    Strictly static and root-confined: never executes scanned binaries, never resolves host paths,
    refuses to treat vendor entries as effective when an admin override or parent directory is
    malformed/unreadable/blocked, and never infers kernel zram support or active swap at runtime.
    """
    admin_config_paths: list[str] = []
    vendor_config_paths: list[str] = []
    shadowed_vendor_paths: list[str] = []
    masked_paths: list[str] = []
    config_masked_paths: list[str] = []
    empty_config_paths: list[str] = []
    invalid_paths: list[dict[str, str]] = []

    def _record_invalid(path: str, status: str, scope: str, detail: str) -> None:
        invalid_paths.append(
            {"path": path, "status": status, "scope": scope, "detail": detail}
        )
        if status == "masked_devnull":
            masked_paths.append(path)

    # Check top-level systemd directories once to avoid repeated symlink/escape diagnostics across children.
    etc_systemd_status, _ = _resolve_in_root_status(
        root_real, "etc/systemd", rejected, expect_dir=True, detect_devnull_mask=True
    )
    usr_systemd_status, usr_systemd_path = _resolve_in_root_status(
        root_real,
        "usr/lib/systemd",
        rejected,
        expect_dir=True,
        detect_devnull_mask=True,
    )
    admin_root_ok = etc_systemd_status in ("ok", "absent")
    vendor_root_ok = usr_systemd_status in ("ok", "absent")
    if not admin_root_ok:
        _record_invalid(
            "/etc/systemd",
            etc_systemd_status,
            "parent",
            f"Admin directory /etc/systemd is invalid/inconclusive ({etc_systemd_status}).",
        )
    if not vendor_root_ok:
        _record_invalid(
            "/usr/lib/systemd",
            usr_systemd_status,
            "parent",
            f"Vendor directory /usr/lib/systemd is invalid/inconclusive ({usr_systemd_status}).",
        )

    def _classify_config_entry(
        disp: str,
        status: str,
        resolved: Path | None,
        *,
        target_list: list[str],
        role_label: str,
    ) -> None:
        if status == "masked_devnull":
            masked_paths.append(disp)
            config_masked_paths.append(disp)
            return
        if status == "ok" and resolved is not None:
            txt, err = _read_bounded_text(resolved, MAX_TEXT_FILE_BYTES)
            if err is not None or txt is None:
                _record_invalid(
                    disp,
                    "unreadable",
                    "config",
                    err or f"Unreadable {role_label} at {disp}.",
                )
                return
            if txt == "":
                masked_paths.append(disp)
                config_masked_paths.append(disp)
            elif _has_non_comment_config_line(txt):
                target_list.append(disp)
            else:
                empty_config_paths.append(disp)
            return
        _record_invalid(
            disp, status, "config", f"Malformed {role_label} at {disp} ({status})."
        )

    def _evaluate_config_pair(
        admin_rel: str,
        vendor_rel: str,
        *,
        check_admin: bool,
        check_vendor: bool,
        vendor_exists_hint: bool,
    ) -> None:
        admin_disp = "/" + admin_rel.lstrip("/")
        vendor_disp = "/" + vendor_rel.lstrip("/")

        a_status, a_path = (
            _resolve_in_root_status(
                root_real,
                admin_rel,
                rejected,
                expect_dir=False,
                detect_devnull_mask=True,
            )
            if check_admin
            else ("absent", None)
        )
        if a_status != "absent":
            if vendor_exists_hint:
                shadowed_vendor_paths.append(vendor_disp)
            _classify_config_entry(
                admin_disp,
                a_status,
                a_path,
                target_list=admin_config_paths,
                role_label="admin override",
            )
            return

        if not check_vendor:
            return
        v_status, v_path = _resolve_in_root_status(
            root_real, vendor_rel, rejected, expect_dir=False, detect_devnull_mask=True
        )
        if v_status != "absent":
            _classify_config_entry(
                vendor_disp,
                v_status,
                v_path,
                target_list=vendor_config_paths,
                role_label="vendor zram config",
            )

    # 1. Main configuration file (/etc overrides/masks /usr/lib)
    vendor_main_exists = (
        usr_systemd_status == "ok"
        and usr_systemd_path is not None
        and _path_entry_exists_nofollow(usr_systemd_path / "zram-generator.conf")
    )
    if admin_root_ok:
        _evaluate_config_pair(
            "etc/systemd/zram-generator.conf",
            "usr/lib/systemd/zram-generator.conf",
            check_admin=(etc_systemd_status == "ok"),
            check_vendor=(usr_systemd_status == "ok" and vendor_main_exists),
            vendor_exists_hint=vendor_main_exists,
        )
    elif vendor_main_exists:
        shadowed_vendor_paths.append("/usr/lib/systemd/zram-generator.conf")

    # 2. Drop-in configuration directories (/etc overrides/masks /usr/lib)
    if etc_systemd_status == "ok":
        admin_dropin_status, admin_dropins = _inspect_zram_dir(
            root_real, "etc/systemd/zram-generator.conf.d", rejected
        )
    else:
        admin_dropin_status, admin_dropins = etc_systemd_status, set()

    if usr_systemd_status == "ok":
        vendor_dropin_status, vendor_dropins = _inspect_zram_dir(
            root_real, "usr/lib/systemd/zram-generator.conf.d", rejected
        )
    else:
        vendor_dropin_status, vendor_dropins = usr_systemd_status, set()

    admin_dropin_dir_ok = admin_root_ok and admin_dropin_status in ("ok", "absent")
    if admin_root_ok and not admin_dropin_dir_ok:
        _record_invalid(
            "/etc/systemd/zram-generator.conf.d",
            admin_dropin_status,
            "config",
            f"Admin drop-in directory /etc/systemd/zram-generator.conf.d is invalid/inconclusive ({admin_dropin_status}).",
        )
    if vendor_root_ok and vendor_dropin_status not in ("ok", "absent"):
        _record_invalid(
            "/usr/lib/systemd/zram-generator.conf.d",
            vendor_dropin_status,
            "config",
            f"Vendor drop-in directory /usr/lib/systemd/zram-generator.conf.d is invalid/inconclusive ({vendor_dropin_status}).",
        )

    if admin_dropin_dir_ok:
        for name in sorted(admin_dropins | vendor_dropins):
            _evaluate_config_pair(
                f"etc/systemd/zram-generator.conf.d/{name}",
                f"usr/lib/systemd/zram-generator.conf.d/{name}",
                check_admin=(name in admin_dropins),
                check_vendor=(vendor_dropin_status == "ok" and name in vendor_dropins),
                vendor_exists_hint=(name in vendor_dropins),
            )
    else:
        for name in sorted(vendor_dropins):
            shadowed_vendor_paths.append(
                f"/usr/lib/systemd/zram-generator.conf.d/{name}"
            )

    config_invalids = [e for e in invalid_paths if e["scope"] in ("parent", "config")]
    if config_invalids:
        effective_config_paths: list[str] = []
        config_status = "invalid_or_inconclusive"
        config_present = False
    else:
        effective_config_paths = sorted(admin_config_paths + vendor_config_paths)
        if effective_config_paths:
            config_status = "present"
            config_present = True
        elif config_masked_paths or empty_config_paths:
            config_status = "masked_or_empty"
            config_present = False
        else:
            config_status = "absent"
            config_present = False

    # 3. Generator executable availability (/etc/systemd/system-generators/zram-generator overrides/masks /usr/lib)
    admin_gen_dir_rel = "etc/systemd/system-generators"
    vendor_gen_dir_rel = "usr/lib/systemd/system-generators"
    admin_gen_rel = f"{admin_gen_dir_rel}/zram-generator"
    vendor_gen_rel = f"{vendor_gen_dir_rel}/zram-generator"

    generator_path: str | None = None
    generator_present = False
    generator_masked = False
    generator_available = False
    generator_status = "missing"
    generator_detail = "No zram-generator executable found at /usr/lib/systemd/system-generators/zram-generator."
    generator_interpreter: str | None = None
    generator_interpreter_status: str | None = None

    admin_gen_dir_status = (
        _resolve_in_root_status(
            root_real,
            admin_gen_dir_rel,
            rejected,
            expect_dir=True,
            detect_devnull_mask=True,
        )[0]
        if etc_systemd_status == "ok"
        else etc_systemd_status
    )
    vendor_gen_dir_status, vendor_gen_dir_path = (
        _resolve_in_root_status(
            root_real,
            vendor_gen_dir_rel,
            rejected,
            expect_dir=True,
            detect_devnull_mask=True,
        )
        if usr_systemd_status == "ok"
        else (usr_systemd_status, None)
    )
    vendor_gen_entry_exists = (
        vendor_gen_dir_status == "ok"
        and vendor_gen_dir_path is not None
        and _path_entry_exists_nofollow(vendor_gen_dir_path / "zram-generator")
    )

    def _classify_generator_entry(
        rel_path: str, status: str, resolved: Path | None, *, is_admin: bool
    ) -> None:
        nonlocal \
            generator_path, \
            generator_present, \
            generator_masked, \
            generator_available
        nonlocal \
            generator_status, \
            generator_detail, \
            generator_interpreter, \
            generator_interpreter_status
        disp = "/" + rel_path.lstrip("/")
        role = "admin override" if is_admin else "vendor generator entry"

        if status == "masked_devnull":
            masked_paths.append(disp)
            generator_masked = True
            generator_present = vendor_gen_entry_exists if is_admin else False
            generator_path = ("/" + vendor_gen_rel) if generator_present else None
            generator_status = "masked"
            generator_detail = f"zram-generator is masked by {disp}" + (
                f" (vendor entry present at /{vendor_gen_rel})."
                if (is_admin and generator_present)
                else "."
            )
            return

        if status == "ok" and resolved is not None:
            file_kind, file_detail = _inspect_generator_regular_file(resolved, disp)
            if file_kind == "masked_empty":
                masked_paths.append(disp)
                generator_masked = True
                generator_present = vendor_gen_entry_exists if is_admin else False
                generator_path = ("/" + vendor_gen_rel) if generator_present else None
                generator_status = "masked"
                generator_detail = f"zram-generator is masked by empty {disp}" + (
                    f" (vendor entry present at /{vendor_gen_rel})."
                    if (is_admin and generator_present)
                    else "."
                )
                return
            if file_kind in ("unreadable", "wrong_kind"):
                _record_invalid(disp, file_kind, "generator", file_detail)
                generator_status = "invalid_or_inconclusive"
                generator_detail = (
                    f"Malformed {role} at {disp} ({file_kind}: {file_detail})"
                    + (
                        "; refusing to treat vendor zram-generator as available."
                        if is_admin
                        else "."
                    )
                )
                return
            generator_present = True
            generator_path = disp
            if file_kind == "non_elf":
                generator_status = "non_elf"
                generator_detail = file_detail
                return
            (
                generator_available,
                generator_status,
                generator_detail,
                generator_interpreter,
                generator_interpreter_status,
            ) = _evaluate_zram_generator_binary(root_real, rel_path, resolved, rejected)
            return

        _record_invalid(
            disp, status, "generator", f"Malformed {role} at {disp} ({status})."
        )
        generator_status = "invalid_or_inconclusive"
        generator_detail = f"Malformed {role} at {disp} ({status})" + (
            "; refusing to treat vendor zram-generator as available."
            if is_admin
            else "."
        )

    if not admin_root_ok:
        generator_status = "invalid_or_inconclusive"
        generator_detail = (
            f"Admin directory /etc/systemd is invalid/inconclusive ({etc_systemd_status}); "
            "refusing to treat vendor zram-generator as available."
        )
    elif admin_gen_dir_status not in ("ok", "absent"):
        _record_invalid(
            "/" + admin_gen_dir_rel,
            admin_gen_dir_status,
            "generator",
            f"Admin directory /{admin_gen_dir_rel} is invalid/inconclusive ({admin_gen_dir_status}).",
        )
        generator_status = "invalid_or_inconclusive"
        generator_detail = (
            f"Admin directory /{admin_gen_dir_rel} is invalid/inconclusive ({admin_gen_dir_status}); "
            "refusing to treat vendor zram-generator as available."
        )
    else:
        ag_status, ag_path = (
            _resolve_in_root_status(
                root_real,
                admin_gen_rel,
                rejected,
                expect_dir=False,
                detect_devnull_mask=True,
            )
            if admin_gen_dir_status == "ok"
            else ("absent", None)
        )
        if ag_status != "absent":
            _classify_generator_entry(admin_gen_rel, ag_status, ag_path, is_admin=True)
        elif not vendor_root_ok:
            generator_status = "invalid_or_inconclusive"
            generator_detail = f"Vendor directory /usr/lib/systemd is invalid/inconclusive ({usr_systemd_status})."
        elif vendor_gen_dir_status not in ("ok", "absent"):
            _record_invalid(
                "/" + vendor_gen_dir_rel,
                vendor_gen_dir_status,
                "generator",
                f"Vendor directory /{vendor_gen_dir_rel} is invalid/inconclusive ({vendor_gen_dir_status}).",
            )
            generator_status = "invalid_or_inconclusive"
            generator_detail = f"Vendor directory /{vendor_gen_dir_rel} is invalid/inconclusive ({vendor_gen_dir_status})."
        elif vendor_gen_dir_status == "ok":
            vg_status, vg_path = _resolve_in_root_status(
                root_real,
                vendor_gen_rel,
                rejected,
                expect_dir=False,
                detect_devnull_mask=True,
            )
            if vg_status != "absent":
                _classify_generator_entry(
                    vendor_gen_rel, vg_status, vg_path, is_admin=False
                )

    # 4. Emit clear, non-redundant warnings
    if config_status == "invalid_or_inconclusive":
        bad_desc = ", ".join(f"{e['path']} ({e['status']})" for e in config_invalids)
        warnings.append(
            f"Static zram-generator configuration is invalid or inconclusive ({bad_desc}); "
            "refusing to treat vendor zram configuration as effective."
        )
    elif config_status == "masked_or_empty":
        suppressed_configs = sorted(set(config_masked_paths + empty_config_paths))
        warnings.append(
            f"No effective static zram-generator configuration found (masked or empty: {', '.join(suppressed_configs)}; "
            "recommended for documented 8 GB RAM PICO 4)."
        )
    elif config_status == "absent":
        warnings.append(
            "No static zram-generator configuration found under /etc/systemd/ or /usr/lib/systemd/ "
            "(recommended for documented 8 GB RAM PICO 4)."
        )

    if config_status == "present" and not generator_available:
        cfg_desc = ", ".join(effective_config_paths)
        if generator_status == "missing":
            warnings.append(
                f"Static zram-generator configuration is present ({cfg_desc}), but "
                "/usr/lib/systemd/system-generators/zram-generator is absent; static configuration alone does not activate zram swap."
            )
        else:
            warnings.append(
                f"Static zram-generator configuration is present ({cfg_desc}), but {generator_detail.rstrip('.')}; "
                "static configuration alone does not activate zram swap."
            )
    elif generator_status == "invalid_or_inconclusive" and any(
        e["scope"] == "generator" for e in invalid_paths
    ):
        warnings.append(
            f"zram-generator override or binary is invalid or inconclusive: {generator_detail.rstrip('.')}."
        )

    zram_audit: dict[str, Any] = {
        "config_present": config_present,
        "config_status": config_status,
        "effective_config_paths": effective_config_paths,
        "admin_config_paths": sorted(admin_config_paths),
        "vendor_config_paths": sorted(vendor_config_paths),
        "shadowed_vendor_paths": sorted(set(shadowed_vendor_paths)),
        "masked_paths": sorted(set(masked_paths)),
        "empty_config_paths": sorted(empty_config_paths),
        "invalid_paths": invalid_paths,
        "generator_path": generator_path,
        "generator_present": generator_present,
        "generator_masked": generator_masked,
        "generator_available": generator_available,
        "generator_status": generator_status,
        "generator_detail": generator_detail,
        "generator_interpreter": generator_interpreter,
        "generator_interpreter_status": generator_interpreter_status,
        "generator_dt_needed_verified": False,
        "runtime_swap_activation_verified": False,
        "runtime_note": (
            "Offline rootfs audit checks static zram-generator configuration and executable AArch64 ELF "
            "candidate/PT_INTERP availability only; DT_NEEDED shared-library resolution, runtime execution, "
            "kernel zram/zstd support, and active swap are never verified or inferred."
        ),
    }
    return config_present, zram_audit
