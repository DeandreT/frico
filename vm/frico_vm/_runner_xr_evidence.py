# SPDX-License-Identifier: MIT
"""Check mock OpenXR, real Monado client ABI, and driver smoke evidence."""

from __future__ import annotations

from collections.abc import Callable
from types import ModuleType
from typing import Any

from ._runner_console import (
    MAX_MONADO_STDERR_CHARS,
    ParsedConsole,
    _try_parse_json_object,
)
from .manifest import RuntimeManifest


def _json_object(value: object) -> dict[str, object]:
    if isinstance(value, dict):
        # All callers pass values decoded from JSON, whose object keys are strings.
        result: dict[str, object] = value
        return result
    return {}


def _evaluate_xr_console(
    manifest: RuntimeManifest,
    parsed: ParsedConsole,
    record: Callable[[str, bool, str], None],
    *,
    expected_xr_fixture_digests: dict[str, str] | None = None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Evaluate Holo Core OpenXR loader, explicit simulated mock runtime, no-runtime negative, and canaries."""
    fields = parsed.fields
    xr_pos_report: dict[str, Any] | None = None
    xr_neg_report: dict[str, Any] | None = None

    xr_profile = manifest.xr_profile
    if xr_profile is None:
        record("xr_profile_defined", False, "manifest does not define xr_profile")
        return None, None

    xf = xr_profile.expected_guest_xr_facts
    record(
        "xr_enabled_marker",
        fields.get("FRICO_VM_XR_ENABLED") == "1",
        f"expected FRICO_VM_XR_ENABLED='1', got {fields.get('FRICO_VM_XR_ENABLED')!r}",
    )

    xr_digest_pairs = [
        ("usr/lib/libopenxr_loader.so.1.1.53", "FRICO_VM_XR_LOADER_SHA256"),
        ("usr/lib/libjsoncpp.so.26", "FRICO_VM_XR_JSONCPP_SHA256"),
        ("usr/lib/libstdc++.so.6.0.34", "FRICO_VM_XR_LIBSTDCXX_SHA256"),
        ("usr/lib/libgcc_s.so.1", "FRICO_VM_XR_LIBGCC_SHA256"),
        ("usr/lib/libm.so.6", "FRICO_VM_XR_LIBM_SHA256"),
        ("usr/lib/libdl.so.2", "FRICO_VM_XR_LIBDL_SHA256"),
    ]
    xr_mismatches: list[str] = []
    for member_path, field_name in xr_digest_pairs:
        spec = xr_profile.expected_member_digests.get(member_path)
        if spec is None:
            continue
        got_sha = fields.get(field_name, "")
        if got_sha != spec.sha256:
            xr_mismatches.append(f"{member_path}({got_sha!r}!={spec.sha256!r})")
    if expected_xr_fixture_digests:
        for guest_path, field_name in (
            ("usr/bin/frico-xr-probe", "FRICO_VM_XR_PROBE_SHA256"),
            ("usr/lib/libfrico_mock_openxr_runtime.so", "FRICO_VM_XR_MOCK_SHA256"),
        ):
            exp = expected_xr_fixture_digests.get(guest_path)
            got = fields.get(field_name, "")
            if exp and got != exp:
                xr_mismatches.append(f"{guest_path}({got!r}!={exp!r})")
    record(
        "xr_loader_digests",
        len(xr_mismatches) == 0,
        f"in-guest Holo Core OpenXR loader/dependency digest mismatch: {', '.join(xr_mismatches)}",
    )

    loader_ldd_joined = "\n".join(parsed.xr_ldd_loader_lines)
    probe_ldd_joined = "\n".join(parsed.xr_ldd_probe_lines)
    missing_xr_libs = [
        lib
        for lib in xf.get("required_loader_linked_libs", ())
        if lib not in loader_ldd_joined
    ]
    probe_ldd_ok = (
        "libc.so.6" in probe_ldd_joined and "ld-linux-aarch64.so.1" in probe_ldd_joined
    )
    record(
        "xr_loader_dynamic_linking",
        len(missing_xr_libs) == 0 and probe_ldd_ok,
        f"missing loader libs={missing_xr_libs}, probe_ldd_ok={probe_ldd_ok}",
    )

    xr_pos_report, pos_err = _try_parse_json_object(parsed.xr_pos_json_raw)
    pos_issues: list[str] = []
    if fields.get("FRICO_VM_XR_POS_RC") != "0":
        pos_issues.append(f"rc={fields.get('FRICO_VM_XR_POS_RC')!r} (expected '0')")
    if pos_err is not None or xr_pos_report is None:
        pos_issues.append(pos_err or "unparseable JSON")
    else:
        loader_obj = _json_object(xr_pos_report.get("loader"))
        rt_obj = _json_object(xr_pos_report.get("runtime"))
        hmd_obj = _json_object(xr_pos_report.get("hmd"))
        trk_obj = _json_object(hmd_obj.get("tracking_capabilities"))
        stereo_obj = _json_object(xr_pos_report.get("stereo_view_configuration"))
        view_list = stereo_obj.get("views")
        views = view_list if isinstance(view_list, list) else []
        rr_obj = _json_object(xr_pos_report.get("display_refresh_rate"))
        ip_obj = _json_object(xr_pos_report.get("interaction_profile_checks"))
        profiles = ip_obj.get("profiles")
        ip_list = profiles if isinstance(profiles, list) else []
        ip_map = {
            p.get("profile"): p.get("status")
            for p in ip_list
            if isinstance(p, dict) and isinstance(p.get("profile"), str)
        }
        vs_obj = _json_object(xr_pos_report.get("validation_scope"))
        priv_obj = _json_object(vs_obj.get("privacy_and_safety"))

        if loader_obj.get("available") is not True:
            pos_issues.append("loader.available != true")
        if loader_obj.get("mode") not in ("dlopen", "direct"):
            pos_issues.append(f"unexpected loader.mode={loader_obj.get('mode')!r}")
        if rt_obj.get("available") is not True:
            pos_issues.append("runtime.available != true")
        if rt_obj.get("name") != xf.get("expected_runtime_name"):
            pos_issues.append(f"runtime.name={rt_obj.get('name')!r}")
        if rt_obj.get("version") != xf.get("expected_runtime_version"):
            pos_issues.append(f"runtime.version={rt_obj.get('version')!r}")
        if rt_obj.get("negotiated_api_version") != xf.get(
            "expected_negotiated_api_version"
        ):
            pos_issues.append(
                f"negotiated_api_version={rt_obj.get('negotiated_api_version')!r}"
            )
        if hmd_obj.get("available") is not True:
            pos_issues.append("hmd.available != true")
        for flag in (
            "orientation_tracking",
            "position_tracking",
            "hand_tracking_supported",
            "eye_gaze_interaction_supported",
        ):
            if trk_obj.get(flag) is not True:
                pos_issues.append(f"tracking_capabilities.{flag} != true")
        if stereo_obj.get("available") is not True or stereo_obj.get(
            "view_count"
        ) != xf.get("expected_view_count"):
            pos_issues.append(
                f"stereo_view_configuration available={stereo_obj.get('available')!r} view_count={stereo_obj.get('view_count')!r}"
            )
        if not views or not isinstance(views[0], dict):
            pos_issues.append("stereo_view_configuration.views missing")
        else:
            if views[0].get("recommended_image_rect_width") != xf.get(
                "expected_recommended_width"
            ):
                pos_issues.append(
                    f"view0 width={views[0].get('recommended_image_rect_width')!r}"
                )
            if views[0].get("recommended_image_rect_height") != xf.get(
                "expected_recommended_height"
            ):
                pos_issues.append(
                    f"view0 height={views[0].get('recommended_image_rect_height')!r}"
                )
        if rr_obj.get("query_status") != "enumerated_headless":
            pos_issues.append(
                f"display_refresh_rate.query_status={rr_obj.get('query_status')!r}"
            )
        if rr_obj.get("supported_rates_hz") != xf.get("expected_refresh_rates_hz"):
            pos_issues.append(
                f"supported_rates_hz={rr_obj.get('supported_rates_hz')!r}"
            )
        for prof in xf.get("expected_accepted_profiles", ()):
            if ip_map.get(prof) != "accepted":
                pos_issues.append(f"profile {prof} status={ip_map.get(prof)!r}")
        if priv_obj.get("read_only_no_settings_changes") is not True:
            pos_issues.append("read_only_no_settings_changes != true")

    record(
        "xr_probe_positive_json",
        len(pos_issues) == 0,
        "; ".join(pos_issues) if pos_issues else "ok",
    )

    xr_neg_report, neg_err = _try_parse_json_object(parsed.xr_neg_json_raw)
    neg_issues: list[str] = []
    expected_neg_rc = str(xf.get("expected_no_runtime_rc", 1))
    if fields.get("FRICO_VM_XR_NEG_RC") != expected_neg_rc:
        neg_issues.append(
            f"rc={fields.get('FRICO_VM_XR_NEG_RC')!r} (expected {expected_neg_rc!r})"
        )
    if neg_err is not None or xr_neg_report is None:
        neg_issues.append(neg_err or "unparseable JSON")
    else:
        n_loader = _json_object(xr_neg_report.get("loader"))
        n_rt = _json_object(xr_neg_report.get("runtime"))
        n_hmd = _json_object(xr_neg_report.get("hmd"))
        n_rr = _json_object(xr_neg_report.get("display_refresh_rate"))
        if n_loader.get("available") is not True:
            neg_issues.append("no-runtime loader.available != true")
        if n_rt.get("available") is not False:
            neg_issues.append("no-runtime runtime.available != false")
        allowed_results = tuple(xf.get("expected_no_runtime_results", ()))
        if (
            allowed_results
            and n_rt.get("enumerate_extensions_result") not in allowed_results
        ):
            neg_issues.append(
                f"unexpected enumerate_extensions_result={n_rt.get('enumerate_extensions_result')!r}"
            )
        if n_hmd.get("available") is not False:
            neg_issues.append("no-runtime hmd.available != false")
        if n_rr.get("query_status") != "skipped_no_runtime":
            neg_issues.append(f"no-runtime query_status={n_rr.get('query_status')!r}")

    record(
        "xr_probe_negative_no_runtime",
        len(neg_issues) == 0,
        "; ".join(neg_issues) if neg_issues else "ok",
    )

    combined_xr_json = (
        (parsed.xr_pos_json_raw or "") + "\n" + (parsed.xr_neg_json_raw or "")
    ).lower()
    leaked_canaries = [
        tok
        for tok in xf.get("forbidden_canary_tokens", ())
        if str(tok).lower() in combined_xr_json
    ]
    record(
        "xr_probe_privacy_canaries",
        len(leaked_canaries) == 0
        and bool(parsed.xr_pos_json_raw)
        and bool(parsed.xr_neg_json_raw),
        f"privacy canary leaked or missing XR JSON: {leaked_canaries}",
    )

    return xr_pos_report, xr_neg_report


def evaluate_real_monado_client_abi(
    manifest: RuntimeManifest,
    parsed: ParsedConsole,
    record: Callable[[str, bool, str], None],
    *,
    xr_diag: ModuleType,
) -> dict[str, Any] | None:
    """Evaluate the real PICO 4 Monado OpenXR client-ABI check via xr/tools/real_monado_openxr_diag.py.

    Strictly validates client ABI only (no monado-service, no devices/GPU/firmware, independent of mock):
      - active_runtime.json symlink -> /usr/share/openxr/1/openxr_monado.json
      - pinned libvulkan.so.1.4.328 digest & libopenxr_monado.so dynamic linking
      - exact guest_contract()['expected_outcomes']['monado_active_runtime'] fields:
        46 extensions, XR_SUCCESS enumeration, XR_ERROR_RUNTIME_FAILURE instance creation,
        absent IPC stderr, runtime.available=False, hmd.available=False.
    """
    contract = xr_diag.guest_contract()
    expected_monado = contract["expected_outcomes"]["monado_active_runtime"]
    fields = parsed.fields

    expected_symlink = "/usr/share/openxr/1/openxr_monado.json"
    expected_vulkan_sha = ""
    for gf in contract.get("required_guest_files", ()):
        if not isinstance(gf, dict):
            continue
        if gf.get("guest_path") == "/etc/openxr/1/active_runtime.json" and isinstance(
            gf.get("expected_symlink_target"), str
        ):
            expected_symlink = gf["expected_symlink_target"]
        if gf.get("guest_path") == "/usr/lib/libvulkan.so.1.4.328" and isinstance(
            gf.get("expected_digest"), dict
        ):
            expected_vulkan_sha = str(gf["expected_digest"].get("sha256", ""))

    got_link = fields.get("FRICO_VM_XR_MONADO_ACTIVE_LINK", "")
    record(
        "xr_monado_active_symlink",
        got_link == expected_symlink,
        f"expected /etc/openxr/1/active_runtime.json -> {expected_symlink!r}, got {got_link!r}",
    )

    got_vk_sha = fields.get("FRICO_VM_XR_LIBVULKAN_SHA256", "")
    record(
        "xr_monado_libvulkan_digest",
        bool(expected_vulkan_sha) and got_vk_sha == expected_vulkan_sha,
        f"expected libvulkan.so.1 SHA-256 {expected_vulkan_sha!r}, got {got_vk_sha!r}",
    )

    monado_ldd_joined = "\n".join(parsed.xr_ldd_monado_lines)
    required_monado_libs = contract.get("required_linked_libs", {}).get(
        "libopenxr_monado.so", ()
    )
    missing_monado_libs = [
        lib for lib in required_monado_libs if lib not in monado_ldd_joined
    ]
    has_not_found = "not found" in monado_ldd_joined.lower()
    record(
        "xr_monado_dynamic_linking",
        bool(parsed.xr_ldd_monado_lines)
        and len(missing_monado_libs) == 0
        and not has_not_found,
        f"missing libopenxr_monado.so libs={missing_monado_libs}, has_not_found={has_not_found}",
    )

    monado_report, parse_err = _try_parse_json_object(parsed.xr_monado_json_raw)
    raw_rc = fields.get("FRICO_VM_XR_MONADO_RC", "")
    monado_rc = int(raw_rc) if raw_rc.lstrip("-").isdigit() else -1
    monado_stderr = (parsed.xr_monado_stderr_raw or "")[:MAX_MONADO_STDERR_CHARS]

    issues: list[str] = []
    if (
        fields.get("FRICO_VM_XR_MONADO_SCOPE")
        != "client_abi_only_no_service_or_hardware"
    ):
        issues.append(
            f"unexpected scope label FRICO_VM_XR_MONADO_SCOPE={fields.get('FRICO_VM_XR_MONADO_SCOPE')!r}"
        )

    outcome_summary: dict[str, Any] = {}
    if parse_err is not None or monado_report is None:
        issues.append(f"real Monado JSON invalid: {parse_err or 'missing'}")
    else:
        # Delegate strict schema, contradiction, exact field, extension, and stderr checks to xr/tools/real_monado_openxr_diag.py.
        eval_ok, eval_errors, outcome_summary = xr_diag.evaluate_probe_outcome(
            "monado_active_runtime",
            monado_rc,
            monado_report,
            monado_stderr,
        )
        if not eval_ok:
            issues.extend(eval_errors)

        # VM-specific guards: independence from mock simulation & zero privacy canary leakage
        raw_lower = (parsed.xr_monado_json_raw or "").lower()
        if "frico mock" in raw_lower or "mock_openxr" in raw_lower:
            issues.append(
                "real Monado probe unexpectedly referenced mock OpenXR runtime"
            )
        if manifest.xr_profile is not None:
            for tok in manifest.xr_profile.expected_guest_xr_facts.get(
                "forbidden_canary_tokens", ()
            ):
                if str(tok).lower() in raw_lower:
                    issues.append(f"privacy canary leaked in real Monado JSON: {tok}")

    dedup_issues = list(dict.fromkeys(issues))
    record(
        "xr_monado_client_abi",
        len(dedup_issues) == 0,
        "; ".join(dedup_issues) if dedup_issues else "ok",
    )

    if monado_report is None:
        return None
    return {
        "scope": "client_abi_only_no_service_or_hardware",
        "independent_of_mock": True,
        "monado_service_started": False,
        "live_instance_created": bool(
            outcome_summary.get("live_instance_created", False)
        ),
        "live_hmd_reported": bool(outcome_summary.get("live_hmd_reported", False)),
        "active_runtime_symlink": got_link,
        "classification": outcome_summary.get("classification"),
        "exit_code": monado_rc,
        "enumerate_extensions_result": outcome_summary.get(
            "enumerate_extensions_result"
        ),
        "extension_count": outcome_summary.get("extension_count"),
        "create_instance_result": outcome_summary.get("create_instance_result"),
        "ipc_absence_detected": bool(expected_monado.get("expected_stderr_substrings"))
        and all(
            sub in monado_stderr
            for sub in expected_monado.get("expected_stderr_substrings", ())
        ),
    }


def evaluate_driver_smoke(
    parsed: ParsedConsole,
    record: Callable[[str, bool, str], None],
    *,
    expected_xr_fixture_digests: dict[str, str] | None = None,
    expected_target_digests: dict[str, str] | None = None,
    driver_smoke_mod: ModuleType,
) -> dict[str, Any]:
    """Evaluate opt-in OpenVR driver_monado.so ABI, Basalt VIT 2.0.1, and monado-service ld.so --list checks."""
    drv_manifest = driver_smoke_mod.load_manifest()
    delta = driver_smoke_mod.load_service_basalt_delta()
    fields = parsed.fields

    record(
        "xr_driver_enabled_marker",
        fields.get("FRICO_VM_XR_DRIVER_ENABLED") == "1",
        f"expected FRICO_VM_XR_DRIVER_ENABLED='1', got {fields.get('FRICO_VM_XR_DRIVER_ENABLED')!r}",
    )

    # Verify in-guest SHA-256 for caller frico-driver-smoke, monado-service, and libbasalt.so.2.0.1
    digest_issues: list[str] = []
    exp_probe_sha = (expected_xr_fixture_digests or {}).get(
        "usr/bin/frico-driver-smoke", ""
    )
    got_probe_sha = fields.get("FRICO_VM_XR_DRIVER_PROBE_SHA256", "")
    if not exp_probe_sha:
        digest_issues.append(
            "/usr/bin/frico-driver-smoke(missing host expected digest)"
        )
    elif got_probe_sha != exp_probe_sha:
        digest_issues.append(
            f"/usr/bin/frico-driver-smoke({got_probe_sha!r}!={exp_probe_sha!r})"
        )

    for rel, fld in (
        ("usr/bin/monado-service", "FRICO_VM_XR_MONADO_SERVICE_SHA256"),
        ("usr/lib/libbasalt.so.2.0.1", "FRICO_VM_XR_BASALT_SHA256"),
    ):
        delta_spec = delta.expected_member_digests.get(rel)
        exp_sha = delta_spec.sha256 if delta_spec is not None else ""
        tgt_sha = (expected_target_digests or {}).get(rel)
        got_sha = fields.get(fld, "")
        if not exp_sha:
            digest_issues.append(f"/{rel}(missing delta digest)")
        elif got_sha != exp_sha:
            digest_issues.append(f"/{rel}({got_sha!r}!={exp_sha!r})")
        if tgt_sha and got_sha != tgt_sha:
            digest_issues.append(f"/{rel}(target mismatch {got_sha!r}!={tgt_sha!r})")

    record(
        "xr_driver_binary_digests",
        len(digest_issues) == 0,
        "; ".join(digest_issues) if digest_issues else "ok",
    )

    # 1. OpenVR driver_monado.so HmdDriverFactory ABI smoke (no Init())
    driver_json, drv_err = _try_parse_json_object(parsed.xr_driver_json_raw)
    drv_issues: list[str] = []
    if fields.get("FRICO_VM_XR_DRIVER_RC") != "0":
        drv_issues.append(f"rc={fields.get('FRICO_VM_XR_DRIVER_RC')!r} (expected '0')")
    if drv_err is not None or driver_json is None:
        drv_issues.append(f"driver smoke JSON invalid: {drv_err or 'missing'}")
    else:
        drv_issues.extend(
            driver_smoke_mod.validate_smoke_output(
                drv_manifest, driver_json, allow_empty_mnt=True
            )
        )
        exp_ifaces = drv_manifest.expected_smoke_facts.get(
            "expected_interface_versions", []
        )
        got_ifaces = driver_json.get("reported_interface_versions")
        if not isinstance(got_ifaces, list) or len(got_ifaces) != len(exp_ifaces):
            drv_issues.append(
                f"expected exactly {len(exp_ifaces)} OpenVR interface versions, got {len(got_ifaces) if isinstance(got_ifaces, list) else got_ifaces!r}"
            )
    record(
        "xr_driver_monado_abi_smoke",
        len(drv_issues) == 0,
        "; ".join(drv_issues) if drv_issues else "ok",
    )

    # 2. Basalt --vit libbasalt.so.2.0.1 RTLD_NOW + VIT 2.0.1 & 9 exports smoke (no tracking calls)
    vit_json, vit_err = _try_parse_json_object(parsed.xr_vit_json_raw)
    vit_issues: list[str] = []
    if fields.get("FRICO_VM_XR_VIT_RC") != "0":
        vit_issues.append(f"rc={fields.get('FRICO_VM_XR_VIT_RC')!r} (expected '0')")
    if vit_err is not None or vit_json is None:
        vit_issues.append(f"Basalt VIT JSON invalid: {vit_err or 'missing'}")
    else:
        vit_issues.extend(
            driver_smoke_mod.validate_vit_smoke_output(
                delta, vit_json, allow_empty_mnt=True
            )
        )
        exp_exports = delta.expected_linkage_facts.get("basalt", {}).get(
            "required_vit_exports", []
        )
        got_exports = vit_json.get("found_vit_exports")
        if not isinstance(got_exports, list) or len(got_exports) != len(exp_exports):
            vit_issues.append(
                f"expected exactly {len(exp_exports)} Basalt VIT exports, got {len(got_exports) if isinstance(got_exports, list) else got_exports!r}"
            )
    record(
        "xr_basalt_vit_smoke",
        len(vit_issues) == 0,
        "; ".join(vit_issues) if vit_issues else "ok",
    )

    # 3. /usr/bin/monado-service dynamic loader --list only (LD_WARN=yes LD_BIND_NOW=yes; no daemon activation)
    ld_stdout = "\n".join(parsed.xr_ldd_monado_service_lines)
    ld_stderr = (parsed.xr_ldd_monado_service_stderr_raw or "")[
        :MAX_MONADO_STDERR_CHARS
    ]
    ld_parsed = driver_smoke_mod.parse_ld_list_output(ld_stdout, ld_stderr)
    ld_issues: list[str] = []
    if fields.get("FRICO_VM_XR_LDD_MONADO_SERVICE_RC") != "0":
        ld_issues.append(
            f"rc={fields.get('FRICO_VM_XR_LDD_MONADO_SERVICE_RC')!r} (expected '0')"
        )
    if ld_parsed["resolved_count"] <= 0:
        ld_issues.append(
            "ld.so --list resolved 0 libraries for /usr/bin/monado-service"
        )
    if ld_parsed["not_found"]:
        ld_issues.append(f"missing libraries: {ld_parsed['not_found']}")
    if ld_parsed["undefined_symbols"]:
        ld_issues.append(
            f"undefined symbols/errors: {ld_parsed['undefined_symbols'][:5]}"
        )
    if ld_parsed["non_sysroot_paths"]:
        ld_issues.append(f"non-sysroot paths: {ld_parsed['non_sysroot_paths']}")
    req_sonames = delta.expected_linkage_facts.get("monado_service", {}).get(
        "required_resolved_sonames", []
    )
    missing_sonames = [so for so in req_sonames if so not in ld_parsed["resolved"]]
    if missing_sonames:
        ld_issues.append(f"required SONAMEs absent: {missing_sonames}")
    record(
        "xr_monado_service_ld_list",
        len(ld_issues) == 0,
        "; ".join(ld_issues) if ld_issues else "ok",
    )

    return {
        "scope": "abi_and_dynamic_linkage_only_no_init_tracking_or_daemon",
        "driver_monado_abi": {
            "ok": bool(driver_json.get("ok"))
            if isinstance(driver_json, dict)
            else False,
            "init_called": driver_json.get("init_called")
            if isinstance(driver_json, dict)
            else None,
            "server_interface": driver_json.get("server_interface")
            if isinstance(driver_json, dict)
            else None,
            "watchdog_interface": driver_json.get("watchdog_interface")
            if isinstance(driver_json, dict)
            else None,
            "unsupported_rc": driver_json.get("unsupported_rc")
            if isinstance(driver_json, dict)
            else None,
            "reported_interface_count": (
                len(driver_json.get("reported_interface_versions") or [])
                if isinstance(driver_json, dict)
                else 0
            ),
            "loaded_object_count": (
                len(driver_json.get("loaded_objects") or [])
                if isinstance(driver_json, dict)
                else 0
            ),
        },
        "basalt_vit": {
            "ok": bool(vit_json.get("ok")) if isinstance(vit_json, dict) else False,
            "tracking_api_called": (
                vit_json.get("tracking_api_called")
                if isinstance(vit_json, dict)
                else None
            ),
            "vit_version": vit_json.get("vit_version")
            if isinstance(vit_json, dict)
            else None,
            "found_vit_export_count": (
                len(vit_json.get("found_vit_exports") or [])
                if isinstance(vit_json, dict)
                else 0
            ),
            "loaded_object_count": (
                len(vit_json.get("loaded_objects") or [])
                if isinstance(vit_json, dict)
                else 0
            ),
        },
        "monado_service_ld_list": {
            "service_launched": False,
            "returncode": fields.get("FRICO_VM_XR_LDD_MONADO_SERVICE_RC"),
            "resolved_count": ld_parsed["resolved_count"],
            "not_found_count": len(ld_parsed["not_found"]),
            "undefined_symbol_count": len(ld_parsed["undefined_symbols"]),
        },
    }
