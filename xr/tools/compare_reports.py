#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Compare two Frico OpenXR capability probe JSON reports (reference vs target)."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import stat
import sys
from typing import Any

_MAX_REPORT_BYTES = 16 * 1024 * 1024


def _load_report(path: Path) -> dict[str, Any]:
    fd = -1
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{path} is not a regular file")
        if st.st_size > _MAX_REPORT_BYTES:
            raise ValueError(f"{path} exceeds report size limit ({st.st_size} bytes)")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, _MAX_REPORT_BYTES - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_REPORT_BYTES:
                raise ValueError(f"{path} exceeds report size limit")
            chunks.append(chunk)
        raw = b"".join(chunks).decode("utf-8")
    except OSError as exc:
        raise ValueError(f"unable to read {path}: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)
    data = json.loads(raw)
    if not isinstance(data, dict) or data.get("tool") != "frico-xr-probe":
        raise ValueError(f"{path} is not a valid frico-xr-probe JSON report")
    return data


def _ext_map(report: dict[str, Any]) -> dict[str, int]:
    entries = report.get("extensions", {}).get("all", [])
    return {
        str(e["name"]): int(e["version"])
        for e in entries
        if isinstance(e, dict) and "name" in e and "version" in e
    }


def _profile_map(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    entries = report.get("interaction_profile_checks", {}).get("profiles", [])
    return {
        str(e["profile"]): e for e in entries if isinstance(e, dict) and "profile" in e
    }


def _stereo_summary(report: dict[str, Any]) -> dict[str, Any]:
    svc = report.get("stereo_view_configuration", {})
    views = svc.get("views", [])
    return {
        "available": svc.get("available"),
        "view_count": svc.get("view_count"),
        "fov_mutable": svc.get("fov_mutable"),
        "environment_blend_modes": svc.get("environment_blend_modes", []),
        "recommended_sizes": [
            f"{v.get('recommended_image_rect_width')}x{v.get('recommended_image_rect_height')}"
            for v in views
        ],
        "max_sizes": [
            f"{v.get('max_image_rect_width')}x{v.get('max_image_rect_height')}"
            for v in views
        ],
    }


def compare_reports(ref: dict[str, Any], target: dict[str, Any]) -> dict[str, Any]:
    ref_exts = _ext_map(ref)
    tgt_exts = _ext_map(target)
    ref_names = set(ref_exts)
    tgt_names = set(tgt_exts)

    ref_profiles = _profile_map(ref)
    tgt_profiles = _profile_map(target)
    all_profile_names = sorted(set(ref_profiles) | set(tgt_profiles))
    profile_diffs: list[dict[str, Any]] = []
    for name in all_profile_names:
        rs = ref_profiles.get(name, {}).get("status")
        ts = tgt_profiles.get(name, {}).get("status")
        profile_diffs.append(
            {
                "profile": name,
                "reference_status": rs,
                "target_status": ts,
                "match": rs == ts,
            }
        )

    ref_track = ref.get("hmd", {}).get("tracking_capabilities", {})
    tgt_track = target.get("hmd", {}).get("tracking_capabilities", {})
    tracking_keys = [
        "orientation_tracking",
        "position_tracking",
        "hand_tracking_supported",
        "eye_gaze_interaction_supported",
        "user_presence_supported",
    ]
    tracking_comparison = {
        key: {
            "reference": ref_track.get(key),
            "target": tgt_track.get(key),
            "match": ref_track.get(key) == tgt_track.get(key),
        }
        for key in tracking_keys
    }

    ref_refresh = ref.get("display_refresh_rate", {})
    tgt_refresh = target.get("display_refresh_rate", {})

    ref_stereo = _stereo_summary(ref)
    tgt_stereo = _stereo_summary(target)

    # Highlight-level differences
    highlight_diffs: list[dict[str, Any]] = []
    ref_hl = ref.get("extensions", {}).get("highlights", {})
    tgt_hl = target.get("extensions", {}).get("highlights", {})
    for group in sorted(set(ref_hl) | set(tgt_hl)):
        rg = ref_hl.get(group, {})
        tg = tgt_hl.get(group, {})
        for ext_name in sorted(set(rg) | set(tg)):
            r_sup = bool(rg.get(ext_name, {}).get("supported", False))
            t_sup = bool(tg.get(ext_name, {}).get("supported", False))
            if r_sup != t_sup:
                highlight_diffs.append(
                    {
                        "group": group,
                        "extension": ext_name,
                        "reference_supported": r_sup,
                        "target_supported": t_sup,
                    }
                )

    return {
        "schema_version": "1.0",
        "scope_note": (
            "Compares runtime-reported OpenXR API capabilities only; does not verify "
            "live tracking, physical controller input, rendering, or physical panel scanout."
        ),
        "reference": {
            "target_platform": ref.get("target_platform"),
            "runtime_available": ref.get("runtime", {}).get("available"),
            "runtime_name": ref.get("runtime", {}).get("name"),
            "runtime_version": ref.get("runtime", {}).get("version"),
            "negotiated_api_version": ref.get("runtime", {}).get(
                "negotiated_api_version"
            ),
            "hmd_available": ref.get("hmd", {}).get("available"),
        },
        "target": {
            "target_platform": target.get("target_platform"),
            "runtime_available": target.get("runtime", {}).get("available"),
            "runtime_name": target.get("runtime", {}).get("name"),
            "runtime_version": target.get("runtime", {}).get("version"),
            "negotiated_api_version": target.get("runtime", {}).get(
                "negotiated_api_version"
            ),
            "hmd_available": target.get("hmd", {}).get("available"),
        },
        "tracking_capabilities": tracking_comparison,
        "stereo_view_configuration": {
            "reference": ref_stereo,
            "target": tgt_stereo,
            "recommended_sizes_match": (
                ref_stereo["recommended_sizes"] == tgt_stereo["recommended_sizes"]
            ),
        },
        "display_refresh_rate": {
            "reference_extension": ref_refresh.get("extension_advertised"),
            "target_extension": tgt_refresh.get("extension_advertised"),
            "reference_query_status": ref_refresh.get("query_status"),
            "target_query_status": tgt_refresh.get("query_status"),
            "reference_rates_hz": ref_refresh.get("supported_rates_hz", []),
            "target_rates_hz": tgt_refresh.get("supported_rates_hz", []),
            "shared_rates_hz": sorted(
                set(ref_refresh.get("supported_rates_hz", []))
                & set(tgt_refresh.get("supported_rates_hz", []))
            ),
        },
        "extensions": {
            "reference_count": len(ref_exts),
            "target_count": len(tgt_exts),
            "shared_count": len(ref_names & tgt_names),
            "only_in_reference": sorted(ref_names - tgt_names),
            "only_in_target": sorted(tgt_names - ref_names),
            "highlight_differences": highlight_diffs,
        },
        "interaction_profiles": profile_diffs,
    }


def format_text(diff: dict[str, Any]) -> str:
    lines: list[str] = []
    ref = diff["reference"]
    tgt = diff["target"]
    lines.append("Frico OpenXR Capability Comparison (API Capabilities Only)")
    lines.append("==========================================================")
    lines.append(
        f"Reference: platform={ref['target_platform']} runtime={ref['runtime_name']!r} "
        f"v{ref['runtime_version']} api={ref['negotiated_api_version']} hmd={ref['hmd_available']}"
    )
    lines.append(
        f"Target:    platform={tgt['target_platform']} runtime={tgt['runtime_name']!r} "
        f"v{tgt['runtime_version']} api={tgt['negotiated_api_version']} hmd={tgt['hmd_available']}"
    )

    lines.append("\nReported Tracking Capability Flags (NOT live tracking):")
    for key, val in diff["tracking_capabilities"].items():
        tag = "MATCH" if val["match"] else "DIFF "
        lines.append(
            f"  [{tag}] {key}: ref={val['reference']} | target={val['target']}"
        )

    st = diff["stereo_view_configuration"]
    lines.append("\nStereo View Recommended Sizes (NOT physical panel validation):")
    lines.append(
        f"  reference: available={st['reference']['available']} views={st['reference']['view_count']} "
        f"rec={st['reference']['recommended_sizes']} blend={st['reference']['environment_blend_modes']}"
    )
    lines.append(
        f"  target:    available={st['target']['available']} views={st['target']['view_count']} "
        f"rec={st['target']['recommended_sizes']} blend={st['target']['environment_blend_modes']}"
    )

    dr = diff["display_refresh_rate"]
    lines.append("\nDisplay Refresh Rate (API-reported only, NOT physical scanout):")
    lines.append(
        f"  reference: ext={dr['reference_extension']} status={dr['reference_query_status']} "
        f"rates_hz={dr['reference_rates_hz']}"
    )
    lines.append(
        f"  target:    ext={dr['target_extension']} status={dr['target_query_status']} "
        f"rates_hz={dr['target_rates_hz']}"
    )
    lines.append(f"  shared_rates_hz: {dr['shared_rates_hz']}")

    ex = diff["extensions"]
    lines.append(
        f"\nExtensions: ref={ex['reference_count']} target={ex['target_count']} "
        f"shared={ex['shared_count']}"
    )
    if ex["highlight_differences"]:
        lines.append("  Curated highlight differences:")
        for item in ex["highlight_differences"]:
            lines.append(
                f"    [{item['group']}] {item['extension']}: "
                f"ref={item['reference_supported']} | target={item['target_supported']}"
            )
    else:
        lines.append("  Curated highlights: identical")

    lines.append(
        "\nInteraction Profile Schema Checks (API schema only, NOT live input):"
    )
    for item in diff["interaction_profiles"]:
        tag = "MATCH" if item["match"] else "DIFF "
        lines.append(
            f"  [{tag}] {item['profile']}: "
            f"ref={item['reference_status']} | target={item['target_status']}"
        )

    lines.append(f"\nNote: {diff['scope_note']}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compare two frico-xr-probe JSON reports (known-good reference vs port)."
    )
    parser.add_argument(
        "reference", type=Path, help="Known-good reference or baseline JSON report"
    )
    parser.add_argument("target", type=Path, help="Port/target JSON report to compare")
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text)",
    )
    args = parser.parse_args(argv)

    try:
        ref = _load_report(args.reference)
        target = _load_report(args.target)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    diff = compare_reports(ref, target)
    if args.format == "json":
        print(json.dumps(diff, indent=2, sort_keys=False))
    else:
        sys.stdout.write(format_text(diff))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
