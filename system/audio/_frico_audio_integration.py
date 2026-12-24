# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Inspect the offline base and verified overlays for SPA-ALSA selection."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import re
import stat
from typing import Any

from _frico_audio_contract import (
    _LIBPW_BASENAME_RE,
    MAX_CONFIG_READ_BYTES,
    MAX_OPTIN_PLUGIN_BYTES,
    MAX_PKG_COMPRESSED_BYTES,
    OPTIN_OPTIONAL_BASE_UNITS,
    OPTIN_REQUIRED_BASE_UNITS,
    OPTIN_SPA_ALSA_REL,
    OPTIN_SPA_PLUGIN_DIR_VALUE,
    OPTIN_SPA_PLUGIN_PREFIX,
    OPTIN_UNIT_DROPIN_RELS,
    PATCHED_SPA_ALSA_STAGED_REL,
    STOCK_SPA_ALSA_REL,
    STOCK_SPA_SUPPORT_REL,
    AudioDiagError,
)
from _frico_audio_materialized import (
    MaterializedFile,
    open_materialized,
    validated_overlay_plugin,
)
from _frico_audio_packages import _decode_libpw_soname_version, _is_valid_aarch64_elf

from frico_system.ext4 import Ext4Error, reject_symlink_ancestry
from frico_system.integrity import IntegrityError, verify_overlay_manifest
from frico_system.native_boundary import ArtifactEngineUnavailable
from frico_system.vfs import parse_elf_header


def _read_rel_regular_nofol(
    root: Path,
    rel: str,
    *,
    max_bytes: int,
) -> tuple[bytes | None, str | None, str | None]:
    """Return bytes, digest and diagnostic for callers that need all three."""
    data, error = _read_rel_contents(root, rel, max_bytes=max_bytes)
    return data, hashlib.sha256(data).hexdigest() if data is not None else None, error


def _read_rel_contents(
    root: Path, rel: str, *, max_bytes: int
) -> tuple[bytes | None, str | None]:
    """Bound a no-follow read without computing an unused digest."""
    parts = [p for p in rel.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        return None, f"Unsafe relative path: {rel!r}"
    cur = root
    for part in parts[:-1]:
        cur = cur / part
        if not os.path.lexists(cur):
            return None, None
        if os.path.islink(cur):
            return None, f"Refusing symlink directory component at /{rel}"
        if not cur.is_dir():
            return None, f"Non-directory component on path /{rel}"
    leaf = cur / parts[-1]
    if not os.path.lexists(leaf):
        return None, None
    if os.path.islink(leaf):
        return None, f"Refusing symlink at /{rel}"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(leaf, flags)
    except OSError as exc:
        return None, f"Cannot safely open /{rel}: {exc}"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, f"Non-regular file at /{rel}"
        if st.st_size > max_bytes:
            return (
                None,
                f"File /{rel} exceeds size limit ({st.st_size} > {max_bytes} bytes)",
            )
        with os.fdopen(fd, "rb", closefd=False) as fh:
            data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            return None, f"File /{rel} exceeded size limit while reading"
        return data, None
    finally:
        os.close(fd)


def _check_rel_dir_nofol(root: Path, rel: str) -> tuple[Path | None, str | None]:
    """Safely descend to directory ``rel`` under ``root`` without traversing symlinks."""
    parts = [p for p in rel.split("/") if p]
    cur = root
    for part in parts:
        cur = cur / part
        if not os.path.lexists(cur):
            return None, None
        if os.path.islink(cur):
            return None, f"Refusing symlink directory at /{rel}"
        if not cur.is_dir():
            return None, f"Non-directory at /{rel}"
    return cur, None


def render_spa_plugin_dir_dropin() -> str:
    """Render the scoped systemd user drop-in selecting overpressure-spa-alsa via SPA_PLUGIN_DIR."""
    return (
        "# SPDX-License-Identifier: MIT\n"
        "# Frico opt-in PICO 4 audio integration (ABI-locked to pipewire-audio=1:1.6.8).\n"
        "# Prepends /usr/lib/overpressure-spa-0.2 ahead of /usr/lib/spa-0.2 in SPA_PLUGIN_DIR\n"
        "# so api.alsa.* resolves to overpressure-spa-alsa while keeping stock /usr/lib/spa-0.2/\n"
        "# untouched and without creating or enabling any new services or pacman hooks.\n"
        "[Service]\n"
        f"Environment=SPA_PLUGIN_DIR={OPTIN_SPA_PLUGIN_DIR_VALUE}\n"
    )


def parse_spa_plugin_dir_dropin(dropin_path: Path) -> tuple[str | None, list[str]]:
    """Strictly parse a scoped ``52-pico4-overpressure-spa-alsa.conf`` systemd drop-in."""
    errors: list[str] = []
    if os.path.islink(dropin_path) or not dropin_path.is_file():
        return None, [f"Missing or non-regular drop-in: {dropin_path.name}"]
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(dropin_path, flags)
    except OSError as exc:
        return None, [f"Cannot safely open drop-in {dropin_path.name}: {exc}"]
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 16384:
            return None, [
                f"Invalid drop-in {dropin_path.name}: not a small regular file"
            ]
        with os.fdopen(fd, "rb", closefd=False) as fh:
            text = fh.read(16385).decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return None, [f"Cannot read drop-in {dropin_path.name}: {exc}"]
    finally:
        os.close(fd)

    section: str | None = None
    found_values: list[str] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            if section != "Service":
                errors.append(
                    f"{dropin_path.name}:{lineno}: disallowed systemd section [{section}] (only [Service] permitted)"
                )
            continue
        if section != "Service":
            errors.append(
                f"{dropin_path.name}:{lineno}: directive outside [Service] section"
            )
            continue
        if not line.startswith("Environment="):
            errors.append(
                f"{dropin_path.name}:{lineno}: disallowed directive {line!r} (only Environment=SPA_PLUGIN_DIR=... permitted)"
            )
            continue
        env_spec = line.split("=", 1)[1].strip()
        if (
            len(env_spec) >= 2
            and env_spec[0] == env_spec[-1]
            and env_spec[0] in ('"', "'")
        ):
            env_spec = env_spec[1:-1]
        if not env_spec.startswith("SPA_PLUGIN_DIR="):
            errors.append(
                f"{dropin_path.name}:{lineno}: disallowed Environment key {env_spec!r} (only SPA_PLUGIN_DIR permitted)"
            )
            continue
        found_values.append(env_spec.split("=", 1)[1])

    if len(found_values) != 1:
        errors.append(
            f"{dropin_path.name}: expected exactly one Environment=SPA_PLUGIN_DIR=... entry, found {len(found_values)}"
        )
        return None, errors
    return found_values[0], errors


def _conf_maps_alsa_to_stock(conf_text: str) -> bool:
    """Return True if a PipeWire/WirePlumber config maps ``api.alsa.*`` to ``alsa/libspa-alsa``."""
    return bool(re.search(r"api\.alsa\.\*\s*=\s*\"?alsa/libspa-alsa\"?", conf_text))


def _scan_dir_for_spa_plugin_dir(
    root: Path, rel_dir: str
) -> tuple[list[str], list[str]]:
    """Return ``(matches, errors)`` for any ``.conf`` file mentioning ``SPA_PLUGIN_DIR``."""
    matches: list[str] = []
    errors: list[str] = []
    d, err = _check_rel_dir_nofol(root, rel_dir)
    if err:
        errors.append(err)
        return matches, errors
    if d is None:
        return matches, errors
    try:
        entries = sorted(os.scandir(d), key=lambda e: e.name)
    except OSError as exc:
        errors.append(f"Cannot scan /{rel_dir}: {exc}")
        return matches, errors
    for dirent in entries:
        if not dirent.name.endswith(".conf"):
            continue
        rel_file = f"{rel_dir}/{dirent.name}"
        data, rerr = _read_rel_contents(root, rel_file, max_bytes=MAX_CONFIG_READ_BYTES)
        if rerr:
            errors.append(rerr)
            continue
        if data is not None and b"SPA_PLUGIN_DIR" in data:
            matches.append(f"/{rel_file}")
    return matches, errors


def _pico4_layout(stage: Path) -> tuple[Path, str]:
    overlay = stage / "overlay"
    if (
        os.path.lexists(overlay)
        and not os.path.islink(overlay)
        and overlay.is_dir()
        and os.path.lexists(stage / "manifest.json")
    ):
        return overlay, "frico_target"
    return stage, "frico_system_flat"


def _pin_overlay_plugin(
    stack: ExitStack, root: Path, rel: str
) -> tuple[MaterializedFile | None, str | None]:
    try:
        return open_materialized(
            stack, root, rel, max_bytes=MAX_OPTIN_PLUGIN_BYTES
        ), None
    except AudioDiagError as exc:
        # Report leaf diagnostics only after the overlay verifier has had its turn.
        return None, str(exc)


def _verify_pico4_overlay_readonly(
    pico4_overlay: Path,
    *,
    expected_manifest_sha256: str | None = None,
) -> tuple[Path | None, str, dict[str, Any], list[str]]:
    """Verify a PICO 4 overlay read-only (supports both frico_target and frico_system flat layouts)."""
    try:
        reject_symlink_ancestry(pico4_overlay, label="pico4_overlay")
    except Ext4Error as exc:
        return None, "invalid", {}, [str(exc)]
    if os.path.islink(pico4_overlay) or not pico4_overlay.is_dir():
        return (
            None,
            "invalid",
            {},
            [
                f"PICO 4 overlay directory does not exist or is a symlink: {pico4_overlay}"
            ],
        )

    overlay_root, layout = _pico4_layout(pico4_overlay)
    if layout == "frico_target":
        # Layout A: frico_target staged output (<dir>/manifest.json + <dir>/overlay/...)
        from frico_target.verifier import VerifyError, verify_staged_target

        try:
            res = verify_staged_target(
                pico4_overlay,
                validate_xr=True,
                expected_manifest_sha256=expected_manifest_sha256,
            )
        except (VerifyError, ArtifactEngineUnavailable) as exc:
            return (
                None,
                "frico_target",
                {},
                [f"frico_target overlay verification failed: {exc}"],
            )
        if not res.get("verified"):
            errs = list(res.get("errors", [])) or [
                "frico_target overlay failed verification"
            ]
            return None, "frico_target", res, errs
        return overlay_root, layout, res, []

    # Layout B: flat frico_system verified overlay (<dir>/manifest.json + files directly under <dir>)
    try:
        res = verify_overlay_manifest(
            pico4_overlay, expected_manifest_sha256=expected_manifest_sha256
        )
    except IntegrityError as exc:
        return (
            None,
            "frico_system_flat",
            {},
            [f"PICO 4 overlay manifest verification failed: {exc}"],
        )
    return pico4_overlay, "frico_system_flat", res, []


def inspect_integration(
    base_root: Path,
    pico4_overlay: Path,
    *,
    optin_overlay: Path | None = None,
    expected_pico4_manifest_sha256: str | None = None,
    expected_optin_manifest_sha256: str | None = None,
    require_pinned_plugin: bool = True,
    load_resolved_pins: Callable[[], dict[str, Any]],
    parse_spa_plugin_dir_dropin: Callable[[Path], tuple[str | None, list[str]]],
    capture_patched_plugin: bool = False,
) -> tuple[dict[str, Any], tuple[bytes, str] | None]:
    """Strictly read-only check of an offline ARM64 base root, PICO 4 overlay, and optional opt-in overlay.

    Tells callers (such as ``native/``) without modifying any supplied directory whether
    ``overpressure-spa-alsa`` can be safely used, and whether it is ``staged-only``,
    ``selected``, ``incompatible``, or ``unknown``.
    """
    pins = load_resolved_pins()
    contract = pins["abi_contract"]
    expected_pw_ver = str(contract["required_pipewire_library_version"])
    pinned_patched_sha = pins["expected_member_digests"][PATCHED_SPA_ALSA_STAGED_REL][
        "sha256"
    ]
    pinned_stock_sha = pins["expected_member_digests"][STOCK_SPA_ALSA_REL]["sha256"]

    errors: list[str] = []
    warnings: list[str] = []
    base_compat_errors: list[str] = []
    base_pristine_issues: list[str] = []
    overlay_errors: list[str] = []
    optin_errors: list[str] = []

    base_checks: dict[str, Any] = {
        "pipewire_versions_found": [],
        "pipewire_version_match": False,
        "stock_spa_alsa_sha256": None,
        "stock_spa_alsa_matches_pinned": False,
        "stock_spa_support_ok": False,
        "libasound_ok": False,
        "pipewire_conf_ok": False,
        "wireplumber_conf_ok": False,
        "required_user_units_present": [],
        "optional_user_units_present": [],
        "existing_spa_plugin_dir_refs": [],
        "existing_optin_plugin_dir_present": False,
        "existing_alpm_hook_present": False,
    }

    # 1. Inspect offline ARM64 base_root strictly read-only
    base_accessible = True
    try:
        reject_symlink_ancestry(base_root, label="base_root")
        if os.path.islink(base_root) or not base_root.is_dir():
            base_compat_errors.append(
                f"Base root does not exist or is a symlink: {base_root}"
            )
            base_accessible = False
    except Ext4Error as exc:
        base_compat_errors.append(str(exc))
        base_accessible = False

    if base_accessible:
        usr_lib_dir, uerr = _check_rel_dir_nofol(base_root, "usr/lib")
        if uerr:
            base_compat_errors.append(uerr)
        elif usr_lib_dir is None:
            base_compat_errors.append("Base root missing /usr/lib directory")
        else:
            pw_versions: list[str] = []
            pw_files: list[str] = []
            asound_candidates: list[str] = []
            for dirent in sorted(os.scandir(usr_lib_dir), key=lambda e: e.name):
                st = os.lstat(dirent.path)
                if not stat.S_ISREG(st.st_mode):
                    continue
                bm = _LIBPW_BASENAME_RE.match(dirent.name)
                if bm:
                    rel = f"usr/lib/{dirent.name}"
                    data, rerr = _read_rel_contents(
                        base_root, rel, max_bytes=MAX_PKG_COMPRESSED_BYTES
                    )
                    if rerr or data is None:
                        base_compat_errors.append(rerr or f"Unreadable /{rel}")
                    elif not _is_valid_aarch64_elf(parse_elf_header(data[:64])):
                        base_compat_errors.append(
                            f"Base /{rel} is not a valid little-endian aarch64 ELF64 binary"
                        )
                    else:
                        pw_versions.append(_decode_libpw_soname_version(bm))
                        pw_files.append(dirent.name)
                elif dirent.name.startswith("libasound.so.2."):
                    asound_candidates.append(f"usr/lib/{dirent.name}")

            base_checks["pipewire_versions_found"] = pw_versions
            if len(pw_versions) == 0:
                base_compat_errors.append(
                    f"Base root missing versioned ARM64 /usr/lib/libpipewire-0.3.so.0.*.0 (requires {expected_pw_ver})"
                )
            elif len(pw_versions) > 1:
                base_compat_errors.append(
                    f"Base root contains multiple libpipewire versions ({pw_versions}); refusing ambiguous base"
                )
            elif pw_versions[0] != expected_pw_ver:
                base_compat_errors.append(
                    f"Base root PipeWire ABI mismatch: found libpipewire {pw_versions[0]}, "
                    f"but overpressure-spa-alsa is ABI-locked to {expected_pw_ver}"
                )
            else:
                base_checks["pipewire_version_match"] = True
                # If usr/lib/libpipewire-0.3.so.0 symlink exists, verify it points to the matching 1.6.8 library
                soname_link = usr_lib_dir / "libpipewire-0.3.so.0"
                if os.path.islink(soname_link):
                    target_name = os.readlink(soname_link)
                    if target_name != pw_files[0]:
                        base_compat_errors.append(
                            f"Base /usr/lib/libpipewire-0.3.so.0 points to {target_name!r}, expected {pw_files[0]!r}"
                        )

            # Check libasound
            asound_ok = False
            for rel in asound_candidates:
                data, rerr = _read_rel_contents(
                    base_root, rel, max_bytes=MAX_PKG_COMPRESSED_BYTES
                )
                if (
                    not rerr
                    and data is not None
                    and _is_valid_aarch64_elf(parse_elf_header(data[:64]))
                ):
                    asound_ok = True
                    break
            base_checks["libasound_ok"] = asound_ok
            if not asound_ok:
                base_compat_errors.append(
                    "Base root missing valid ARM64 ELF /usr/lib/libasound.so.2.*"
                )

        # Check stock SPA-ALSA plugin
        try:
            with ExitStack() as stack:
                stock = open_materialized(
                    stack,
                    base_root,
                    STOCK_SPA_ALSA_REL,
                    max_bytes=MAX_OPTIN_PLUGIN_BYTES * 2,
                )
                if stock is None:
                    base_compat_errors.append(
                        f"Base root missing stock /{STOCK_SPA_ALSA_REL}"
                    )
                elif not _is_valid_aarch64_elf(
                    parse_elf_header(stock.read(header_only=True))
                ):
                    base_compat_errors.append(
                        f"Base /{STOCK_SPA_ALSA_REL} is not a valid little-endian aarch64 ELF64 binary"
                    )
                else:
                    stock_sha = stock.sha256()
                    base_checks["stock_spa_alsa_sha256"] = stock_sha
                    base_checks["stock_spa_alsa_matches_pinned"] = (
                        stock_sha == pinned_stock_sha
                    )
        except AudioDiagError as exc:
            base_compat_errors.append(str(exc))

        # Check stock SPA support plugin
        sup_data, superr = _read_rel_contents(
            base_root, STOCK_SPA_SUPPORT_REL, max_bytes=MAX_OPTIN_PLUGIN_BYTES * 2
        )
        if superr:
            base_compat_errors.append(superr)
        elif sup_data is None or not _is_valid_aarch64_elf(
            parse_elf_header(sup_data[:64])
        ):
            base_compat_errors.append(
                f"Base root missing valid ARM64 ELF /{STOCK_SPA_SUPPORT_REL}"
            )
        else:
            base_checks["stock_spa_support_ok"] = True

        # Check PipeWire & WirePlumber base configs map api.alsa.* -> alsa/libspa-alsa
        for key, rel in (
            ("pipewire_conf_ok", "usr/share/pipewire/pipewire.conf"),
            ("wireplumber_conf_ok", "usr/share/wireplumber/wireplumber.conf"),
        ):
            cdata, cerr = _read_rel_contents(
                base_root, rel, max_bytes=MAX_CONFIG_READ_BYTES
            )
            if cerr:
                base_compat_errors.append(cerr)
            elif cdata is None:
                base_compat_errors.append(f"Base root missing /{rel}")
            else:
                txt = cdata.decode("utf-8", errors="replace")
                if not _conf_maps_alsa_to_stock(txt):
                    base_pristine_issues.append(
                        f"Base /{rel} does not contain stock 'api.alsa.* = alsa/libspa-alsa' mapping"
                    )
                else:
                    base_checks[key] = True

        # Check existing systemd user units (we NEVER create or enable new services)
        for urel in OPTIN_REQUIRED_BASE_UNITS:
            udata, uerr = _read_rel_contents(
                base_root, urel, max_bytes=MAX_CONFIG_READ_BYTES
            )
            if uerr:
                base_compat_errors.append(uerr)
            elif udata is None:
                base_compat_errors.append(
                    f"Base root missing required existing user unit /{urel}"
                )
            else:
                base_checks["required_user_units_present"].append(f"/{urel}")
        for urel in OPTIN_OPTIONAL_BASE_UNITS:
            udata, uerr = _read_rel_contents(
                base_root, urel, max_bytes=MAX_CONFIG_READ_BYTES
            )
            if uerr:
                base_pristine_issues.append(uerr)
            elif udata is not None:
                base_checks["optional_user_units_present"].append(f"/{urel}")

        # Pristine checks on base_root (must not already contain opt-in dir, ALPM hook, or SPA_PLUGIN_DIR overrides)
        opt_dir, oerr = _check_rel_dir_nofol(base_root, OPTIN_SPA_PLUGIN_PREFIX)
        if oerr or opt_dir is not None:
            base_checks["existing_optin_plugin_dir_present"] = True
            base_pristine_issues.append(
                oerr
                or f"Base root already contains /{OPTIN_SPA_PLUGIN_PREFIX} (not pristine)"
            )
        hook_data, herr = _read_rel_contents(
            base_root,
            "usr/share/libalpm/hooks/overpressure-spa-alsa.hook",
            max_bytes=MAX_CONFIG_READ_BYTES,
        )
        if herr or hook_data is not None:
            base_checks["existing_alpm_hook_present"] = True
            base_pristine_issues.append(
                herr
                or "Base root contains destructive /usr/share/libalpm/hooks/overpressure-spa-alsa.hook"
            )
        for scan_rel in (
            "etc/systemd/user/pipewire.service.d",
            "etc/systemd/user/wireplumber.service.d",
            "etc/systemd/user/wireplumber@.service.d",
            "usr/lib/systemd/user/pipewire.service.d",
            "usr/lib/systemd/user/wireplumber.service.d",
            "usr/lib/systemd/user/wireplumber@.service.d",
            "etc/environment.d",
        ):
            refs, serr = _scan_dir_for_spa_plugin_dir(base_root, scan_rel)
            base_pristine_issues.extend(serr)
            if refs:
                base_checks["existing_spa_plugin_dir_refs"].extend(refs)
                base_pristine_issues.append(
                    f"Base root already sets SPA_PLUGIN_DIR in {refs} (not pristine)"
                )

    # 2. Verify PICO 4 overlay read-only (frico_target or flat frico_system manifest)
    patched = None
    with ExitStack() as stack:
        candidate_root, _ = _pico4_layout(pico4_overlay)
        pinned, perr = _pin_overlay_plugin(
            stack, candidate_root, PATCHED_SPA_ALSA_STAGED_REL
        )
        overlay_root, overlay_layout, overlay_proof, ov_errs = (
            _verify_pico4_overlay_readonly(
                pico4_overlay, expected_manifest_sha256=expected_pico4_manifest_sha256
            )
        )
        if overlay_root is not None and overlay_root != candidate_root:
            perr = "PICO 4 overlay layout changed during verification"
        elif overlay_root is not None and pinned is not None:
            try:
                patched = validated_overlay_plugin(
                    pinned, pico4_overlay, overlay_proof, capture=capture_patched_plugin
                )
            except AudioDiagError as exc:
                perr = str(exc)

    overlay_errors.extend(ov_errs)
    overlay_checks: dict[str, Any] = {
        "layout": overlay_layout,
        "manifest_verified": len(ov_errs) == 0,
        "patched_spa_alsa_sha256": None,
        "patched_spa_alsa_matches_pinned": False,
        "pico4_configs_present": [],
        "pico4_configs_missing": [],
    }
    patched_sha: str | None = None
    captured_plugin: tuple[bytes, str] | None = None
    if overlay_root is not None:
        if perr:
            overlay_errors.append(perr)
        elif patched is None:
            overlay_errors.append(
                f"Verified PICO 4 overlay missing /{PATCHED_SPA_ALSA_STAGED_REL}"
            )
        elif not patched[0]:
            overlay_errors.append(
                f"PICO 4 overlay /{PATCHED_SPA_ALSA_STAGED_REL} is not a valid little-endian aarch64 ELF64 binary"
            )
        else:
            _, psha, pdata = patched
            patched_sha = psha
            if capture_patched_plugin:
                captured_plugin = pdata, psha
            overlay_checks["patched_spa_alsa_sha256"] = psha
            overlay_checks["patched_spa_alsa_matches_pinned"] = (
                psha == pinned_patched_sha
            )
            if require_pinned_plugin and psha != pinned_patched_sha:
                overlay_errors.append(
                    f"PICO 4 overlay /{PATCHED_SPA_ALSA_STAGED_REL} SHA-256 ({psha}) does not match "
                    f"pinned overpressure-spa-alsa 1.6.8-1 digest ({pinned_patched_sha})"
                )

        # Check whether stock plugin in base_root was already overwritten in-place with patched bytes
        if (
            patched_sha is not None
            and base_checks["stock_spa_alsa_sha256"] == patched_sha
        ):
            base_pristine_issues.append(
                f"Base /{STOCK_SPA_ALSA_REL} already matches patched overpressure-spa-alsa digest (stock overwritten in-place)"
            )

        # Check PICO 4 audio config presence in overlay (warn if camera exclusion omitted, error if core audio configs missing)
        for crel in (
            "etc/pipewire/pipewire.conf.d/51-pico4-quantum.conf",
            "etc/wireplumber/wireplumber.conf.d/51-pico4-sound-card.conf",
            "usr/share/alsa/ucm2/conf.d/sm8250/PICO4.conf",
            "usr/share/alsa/ucm2/conf.d/sm8250/PICO4-HiFi.conf",
        ):
            cdata, cerr = _read_rel_contents(
                overlay_root, crel, max_bytes=MAX_CONFIG_READ_BYTES
            )
            if cerr:
                overlay_errors.append(cerr)
            elif cdata is None:
                overlay_checks["pico4_configs_missing"].append(f"/{crel}")
            else:
                overlay_checks["pico4_configs_present"].append(f"/{crel}")
        cam_data, _ = _read_rel_contents(
            overlay_root,
            "etc/wireplumber/wireplumber.conf.d/50-pico4-no-cameras.conf",
            max_bytes=MAX_CONFIG_READ_BYTES,
        )
        if cam_data is not None:
            overlay_checks["pico4_configs_present"].append(
                "/etc/wireplumber/wireplumber.conf.d/50-pico4-no-cameras.conf"
            )
        else:
            warnings.append(
                "Overlay does not include /etc/wireplumber/wireplumber.conf.d/50-pico4-no-cameras.conf (from pico4-xr)"
            )

    # 3. Optionally inspect separate opt-in overlay read-only
    optin_checks: dict[str, Any] | None = None
    if optin_overlay is not None:
        optin_checks = {
            "manifest_verified": False,
            "optin_spa_alsa_sha256": None,
            "matches_pico4_overlay_plugin": False,
            "dropins_verified": [],
            "spa_plugin_dir_values": {},
            "non_destructive": True,
        }
        inspected_optin = None
        with ExitStack() as stack:
            pinned, oerr = _pin_overlay_plugin(stack, optin_overlay, OPTIN_SPA_ALSA_REL)
            try:
                reject_symlink_ancestry(optin_overlay, label="optin_overlay")
                ov_res = verify_overlay_manifest(
                    optin_overlay,
                    expected_manifest_sha256=expected_optin_manifest_sha256,
                )
                optin_checks["manifest_verified"] = True
                listed = set(ov_res["verified_files"])
            except (Ext4Error, IntegrityError) as exc:
                optin_errors.append(f"Opt-in overlay verification failed: {exc}")
                listed = set()
            else:
                if pinned is not None:
                    try:
                        inspected_optin = validated_overlay_plugin(
                            pinned, optin_overlay, ov_res
                        )
                    except AudioDiagError as exc:
                        oerr = str(exc)

        if optin_checks["manifest_verified"]:
            expected_dropin_rels = [
                OPTIN_UNIT_DROPIN_RELS[u] for u in OPTIN_REQUIRED_BASE_UNITS
            ]
            for opt_u in OPTIN_OPTIONAL_BASE_UNITS:
                if f"/{opt_u}" in base_checks["optional_user_units_present"]:
                    expected_dropin_rels.append(OPTIN_UNIT_DROPIN_RELS[opt_u])
            allowed_optin_files = {OPTIN_SPA_ALSA_REL, *expected_dropin_rels}

            # Reject any destructive/out-of-scope file inside optin_overlay
            unexpected = sorted(listed - allowed_optin_files)
            if unexpected:
                optin_checks["non_destructive"] = False
                optin_errors.append(
                    f"Opt-in overlay contains unexpected or out-of-scope files: {unexpected}"
                )
            missing_optin = sorted(allowed_optin_files - listed)
            if missing_optin:
                optin_errors.append(
                    f"Opt-in overlay missing required files: {missing_optin}"
                )

            # Compare the two verified file identities without rehashing either plugin.
            if oerr or inspected_optin is None:
                optin_errors.append(
                    oerr or f"Opt-in overlay missing /{OPTIN_SPA_ALSA_REL}"
                )
            elif not inspected_optin[0]:
                optin_errors.append(
                    f"Opt-in /{OPTIN_SPA_ALSA_REL} is not a valid aarch64 ELF64 binary"
                )
            else:
                _, osha, _ = inspected_optin
                optin_checks["optin_spa_alsa_sha256"] = osha
                if patched_sha is not None and osha == patched_sha:
                    optin_checks["matches_pico4_overlay_plugin"] = True
                else:
                    optin_errors.append(
                        f"Opt-in /{OPTIN_SPA_ALSA_REL} SHA-256 ({osha}) does not match verified PICO 4 overlay plugin ({patched_sha})"
                    )

            # Parse every required drop-in strictly
            for drel in expected_dropin_rels:
                if drel not in listed:
                    continue
                val, derrs = parse_spa_plugin_dir_dropin(optin_overlay / drel)
                optin_errors.extend(derrs)
                if val is not None:
                    optin_checks["spa_plugin_dir_values"][f"/{drel}"] = val
                    if val != OPTIN_SPA_PLUGIN_DIR_VALUE:
                        optin_errors.append(
                            f"Drop-in /{drel} sets SPA_PLUGIN_DIR={val!r}, expected {OPTIN_SPA_PLUGIN_DIR_VALUE!r}"
                        )
                    elif not derrs:
                        optin_checks["dropins_verified"].append(f"/{drel}")

    errors.extend(base_compat_errors)
    errors.extend(overlay_errors)
    errors.extend(base_pristine_issues)
    errors.extend(optin_errors)

    base_compatible = len(base_compat_errors) == 0
    overlay_compatible = len(overlay_errors) == 0
    base_pristine = base_compatible and len(base_pristine_issues) == 0
    can_use_patched_plugin = base_compatible and overlay_compatible

    if not can_use_patched_plugin:
        selection_status = "incompatible"
    elif not base_pristine:
        selection_status = "unknown"
    elif optin_overlay is None:
        selection_status = "staged-only"
    elif len(optin_errors) == 0:
        selection_status = "selected"
    else:
        selection_status = "unknown"

    return {
        "can_use_patched_plugin": can_use_patched_plugin,
        "base_pristine": base_pristine,
        "selection_status": selection_status,
        "mechanism": "SPA_PLUGIN_DIR",
        "spa_plugin_dir": OPTIN_SPA_PLUGIN_DIR_VALUE,
        "required_pipewire_version": expected_pw_ver,
        "base_checks": base_checks,
        "overlay_checks": overlay_checks,
        "optin_checks": optin_checks,
        "errors": errors,
        "warnings": warnings,
    }, captured_plugin
