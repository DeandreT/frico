# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""One pinned OpenVR substitution in the combined filesystem only."""

from __future__ import annotations

from importlib import import_module
from pathlib import Path
from types import ModuleType
from typing import TYPE_CHECKING, Any

from . import safety
from ._bundle_files import BundleBuildError, BundleVerifyError
from ._imports import _ensure_sys_path, import_frico_system

if TYPE_CHECKING:
    from frico_system.assembler import InjectFileSpec

_PATH = "/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so"


def validate_driver_input(path: Path, assemble: bool, replace: bool) -> Path:
    if not assemble or replace:
        raise BundleBuildError(
            "--pico-only-driver requires --assemble-rootfs without --allow-overlay-replace"
        )
    label = "PICO-only OpenVR driver"
    source = safety._basic_path_checks(path, label)
    safety._assert_not_host_or_home_path(source, label)
    safety._check_no_symlink_components(source, label, require_existing=True)
    if not source.is_file() or source.stat().st_nlink != 1:
        raise BundleBuildError(f"{label} must be a single-link regular file")
    return source


def _driver_api() -> ModuleType:
    _ensure_sys_path("xr/driver")
    return import_module("frico_xr_driver.openvr_lifecycle")


def stage_injection(stock_root: Path, source: Path, scratch: Path) -> InjectFileSpec:
    """Snapshot the reviewed replacement under a deterministic layer name."""
    _ensure_sys_path("system/src")
    from frico_system.assembler import InjectFileSpec

    api = _driver_api()
    layer = scratch / "pico-only"
    try:
        import_module("frico_xr_driver.pico_driver").stage_driver(
            stock_root, source, layer
        )
    except (OSError, ValueError, RuntimeError) as exc:
        raise BundleBuildError(f"PICO-only OpenVR staging failed: {exc}") from exc
    return InjectFileSpec(
        src=layer / api.DRIVER_GUEST_REL,
        dest="/" + api.DRIVER_GUEST_REL,
        mode=0o755,
        uid=0,
        gid=0,
        sha256=api._driver_pin("pico-only")[1],
    )


def driver_record() -> dict[str, Any]:
    api = _driver_api()
    size, digest, _ = api._driver_pin("pico-only")
    return {
        "path": "/" + api.DRIVER_GUEST_REL,
        "stock_sha256": api.STOCK_41_DRIVER_SHA256,
        "sha256": digest,
        "size_bytes": size,
        "mode": "0755",
    }


def check_selection(
    stock_root: Path, rootfs: dict[str, Any], image: dict[str, Any]
) -> None:
    """Bind the declared variant to the target and the actual all-byte ext4 check."""
    path = _PATH
    entries = [item for item in image["entries"] if item["path"] == path]
    stock = stock_root / path.lstrip("/")
    if not entries and "pico_only_driver" not in rootfs and not stock.exists():
        return
    safety._check_no_symlink_components(
        stock, "OpenVR stock predecessor", require_existing=True
    )
    if "pico_only_driver" not in rootfs:
        # Older bundles have no variant marker. Do not infer an opt-in, even
        # if someone removed the declaration and re-pinned the image manifest.
        if len(entries) != 1 or entries[0].get("source_layer") != "overlay:overlay":
            raise BundleVerifyError("Undeclared or missing OpenVR driver replacement")
        _, _, integrity, _ = import_frico_system()
        digest, _ = integrity.sha256_file_bounded(
            stock, max_bytes=128 * 1024 * 1024, follow_symlinks=False
        )
        if entries[0].get("sha256") != digest:
            raise BundleVerifyError("Undeclared OpenVR driver replacement")
        return
    api = _driver_api()
    expected = driver_record()
    if (
        expected["path"] != path
        or rootfs["pico_only_driver"] != expected
        or rootfs.get("allow_overlay_replace_used") is not False
        or rootfs.get("overridden_paths_count") != 1
    ):
        raise BundleVerifyError("Invalid PICO-only OpenVR selection")
    api._verify_pinned_driver_file(stock, "stock", label="Stock predecessor")
    layer = "inject:driver_monado.so"
    required = {
        "kind": "file",
        "source_layer": layer,
        "mode": expected["mode"],
        "size": expected["size_bytes"],
        "sha256": expected["sha256"],
        "uid": 0,
        "gid": 0,
    }
    if len(entries) != 1 or any(entries[0].get(k) != v for k, v in required.items()):
        raise BundleVerifyError(
            "Combined rootfs does not select the pinned PICO-only OpenVR driver"
        )
    if image["overridden_paths"] != [
        {"path": path, "previous_layer": "overlay:overlay", "new_layer": layer}
    ]:
        raise BundleVerifyError("Expected only the stock-to-PICO OpenVR replacement")
    injections = [item for item in image["layers_applied"] if item.get("dest") == path]
    if injections != [
        {
            "kind": "inject_file",
            "source_name": "driver_monado.so",
            "dest": path,
            "mode": "0755",
            "sha256": expected["sha256"],
            "size": expected["size_bytes"],
        }
    ]:
        raise BundleVerifyError("Incorrect PICO-only driver injection record")
