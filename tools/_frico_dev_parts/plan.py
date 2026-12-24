# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Manifest mode validation and staging-plan orchestration."""

from __future__ import annotations

from pathlib import Path

from .plan_base import (
    add_native_kernel_release,
    add_system_subset,
    add_target_curated_and_checksums,
    add_vm_base,
)
from .plan_runtime import add_gamescope, add_network, add_pico4_runtime
from .plan_state import StagingPlan
from .plan_xr import add_audio, add_turnip, add_xr_closure_manifest, add_xr_service
from .policy import (
    ALLOWED_INITIAL_HOSTS,
    MAX_TOTAL_FETCH_BYTES,
    REPO_ROOT,
    XR_DRIVER_MANIFEST_REL,
    XR_MONADO_BASALT_DELTA_REL,
    DevToolError,
    PinnedInput,
    _normalize_includes,
)


def load_staging_plan(
    *,
    repo_root: Path = REPO_ROOT,
    kernel_profile: str = "phoenix-7.2-15",
    include_xr: bool = True,
    include_system_subset: bool = False,
    include_steamframe: bool = False,
    include_native: bool = False,
    include_network_delta: bool = False,
    include_pico4_runtime_delta: bool = False,
    includes: list[str] | tuple[str, ...] | None = None,
    allowed_hosts: frozenset[str] = ALLOWED_INITIAL_HOSTS,
    allowed_schemes: frozenset[str] = frozenset({"https"}),
) -> list[PinnedInput]:
    """Load and validate the fixed shipped manifest pin list (no network I/O)."""
    norm_includes = _normalize_includes(includes)
    if include_network_delta and include_pico4_runtime_delta:
        raise DevToolError(
            "Do not combine --network-delta and --pico4-runtime-delta; stage each delta into its own "
            "fresh directory or use --steamframe --include pico4-runtime for one combined directory"
        )
    if include_network_delta:
        if (
            include_steamframe
            or include_native
            or norm_includes
            or include_system_subset
        ):
            raise DevToolError(
                "--network-delta stages only the network delta files for pairing with an existing "
                "shared directory; use --steamframe --include network for combined staging"
            )
        if not include_xr:
            raise DevToolError(
                "--network-delta omits VM OpenXR packages; do not combine with --no-xr"
            )
        if kernel_profile != "phoenix-7.2-15":
            raise DevToolError(
                "--network-delta omits kernel files; do not override --kernel-profile"
            )
    if include_pico4_runtime_delta:
        if (
            include_steamframe
            or include_native
            or norm_includes
            or include_system_subset
        ):
            raise DevToolError(
                "--pico4-runtime-delta stages only the 25 pico4-runtime delta files for pairing with "
                "existing shared/network directories; use --steamframe --include pico4-runtime for combined staging"
            )
        if not include_xr:
            raise DevToolError(
                "--pico4-runtime-delta omits VM OpenXR packages; do not combine with --no-xr"
            )
        if kernel_profile != "phoenix-7.2-15":
            raise DevToolError(
                "--pico4-runtime-delta omits kernel files; do not override --kernel-profile"
            )
    if include_steamframe:
        if kernel_profile != "phoenix-7.2-15":
            raise DevToolError(
                "--steamframe requires --kernel-profile phoenix-7.2-15 (Debian kernel is omitted)"
            )
        if not include_xr:
            raise DevToolError(
                "--steamframe includes the OpenXR packages and cannot be combined with --no-xr"
            )
    if include_native:
        if kernel_profile != "phoenix-7.2-15":
            raise DevToolError(
                "--native requires --kernel-profile phoenix-7.2-15 (pins overpressure/linux phoenix/7.2-15)"
            )
        if not include_steamframe:
            if not include_xr:
                raise DevToolError(
                    "--native alone omits VM OpenXR packages; do not combine with --no-xr"
                )
            if include_system_subset:
                raise DevToolError(
                    "--native alone excludes Holo/system test subsets; add --steamframe to combine"
                )
    if norm_includes:
        if not include_steamframe:
            raise DevToolError(
                f"--include ({', '.join(norm_includes)}) requires --steamframe "
                "because optional component verifiers reuse the Steam Frame base closure"
            )
        if "audio-mismatch-fixtures" in norm_includes and "audio" not in norm_includes:
            raise DevToolError(
                "--include audio-mismatch-fixtures requires --include audio"
            )

    plan = StagingPlan(repo_root, allowed_hosts, allowed_schemes)
    include_vm_layer = (
        not include_native
        and not include_network_delta
        and not include_pico4_runtime_delta
    ) or include_steamframe
    if include_vm_layer:
        add_vm_base(
            plan,
            kernel_profile=kernel_profile,
            include_steamframe=include_steamframe,
            include_xr=include_xr,
        )
    if include_native:
        add_native_kernel_release(plan)
        add_target_curated_and_checksums(plan)

    want_xr_runtime = "xr-runtime" in norm_includes or "xr-service" in norm_includes
    want_xr_driver = "xr-driver" in norm_includes or want_xr_runtime

    if want_xr_driver:
        add_xr_closure_manifest(
            plan,
            XR_DRIVER_MANIFEST_REL,
            role="xr-driver",
            label_prefix="xr_driver",
            required_false_scope_keys=(
                "proprietary_or_eula_artifacts",
                "steamvr_included",
                "firmware_or_keys_included",
            ),
        )

    if want_xr_runtime:
        add_xr_closure_manifest(
            plan,
            XR_MONADO_BASALT_DELTA_REL,
            role="xr-runtime",
            label_prefix="xr_runtime",
            required_false_scope_keys=(
                "proprietary_or_eula_artifacts",
                "firmware_or_keys_included",
                "monado_service_launched",
                "basalt_tracking_api_called",
            ),
        )
    if "xr-service" in norm_includes:
        add_xr_service(plan)
    if "turnip" in norm_includes:
        add_turnip(plan)
    if "audio" in norm_includes:
        add_audio(plan, norm_includes)
    if include_network_delta or "network" in norm_includes:
        add_network(plan, norm_includes)
    want_gamescope = "gamescope" in norm_includes
    want_pico4_runtime = "pico4-runtime" in norm_includes or want_gamescope

    if include_pico4_runtime_delta or want_pico4_runtime:
        add_pico4_runtime(plan, include_pico4_runtime_delta=include_pico4_runtime_delta)
    if want_gamescope:
        add_gamescope(plan)
    if include_system_subset:
        add_system_subset(plan)

    planned = list(plan.items_by_key.values())
    known_total = sum(
        item.expected_size for item in planned if item.expected_size is not None
    )
    if known_total > MAX_TOTAL_FETCH_BYTES:
        raise DevToolError(
            f"Planned pinned download total ({known_total} B) exceeds cap ({MAX_TOTAL_FETCH_BYTES} B)"
        )
    return planned
