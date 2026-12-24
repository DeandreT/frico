# SPDX-License-Identifier: MIT
"""Production bundle verification must reject substituted parser inputs."""

from collections.abc import Callable
from pathlib import Path
import shutil
import tempfile
from typing import cast
import unittest
from unittest.mock import patch

from fixtures import (
    build_complete_integration_kernel_dir,
    build_full_integration_target_pkg_dir,
    populate_full_pico4_runtime_base,
)
from frico_native import build_native_bundle, verify_native_bundle
from frico_native._imports import (
    import_frico_board,
    import_frico_steamframe,
    import_frico_steamframe_extras,
    import_frico_system,
    import_system_audio,
    import_system_network,
)


def _swap_after_admission(
    path: Path, selected: Path, original_check: Callable[..., object], saved: bytes
) -> Callable[..., object]:
    swapped = False

    def admit(source: Path, *args: object, **kwargs: object) -> object:
        nonlocal swapped
        identity = original_check(source, *args, **kwargs)
        if source == selected and not swapped:
            swap = path.with_name(path.name + ".synthetic-swap")
            swap.write_bytes(saved[:-1] + bytes([saved[-1] ^ 1]))
            swap.chmod(path.stat().st_mode & 0o777)
            swap.replace(path)
            swapped = True
        return identity

    return admit


@unittest.skipUnless(shutil.which("dtc"), "dtc is required")
class MaterializedInputTests(unittest.TestCase):
    def test_bundle_refuses_same_size_swaps_between_rust_admission_and_parse(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-native-parser-test-") as work:
            root = Path(work)
            kernel = root / "kernel"
            packages = root / "packages"
            bundle = root / "bundle"
            pin = build_complete_integration_kernel_dir(kernel)
            selections, sums, sums_sha, _ = build_full_integration_target_pkg_dir(
                packages
            )
            offline_base, _ = populate_full_pico4_runtime_base(root / "base")
            build_native_bundle(
                kernel_dir=kernel,
                pkg_dir=packages,
                out_dir=bundle,
                sha256sums_path=sums,
                base_dir=offline_base,
                include_manager_profile=True,
                include_wifi=True,
                include_audio=True,
                kernel_pin_spec=pin,
                target_selections_override=selections,
                expected_sha256sums_sha256=sums_sha,
                verify_integration_pins=False,
            )

            def verify() -> None:
                result = verify_native_bundle(
                    bundle, kernel_pin_spec=pin, verify_integration_pins=False
                )
                self.assertTrue(result["verified"], result["errors"])

            verify()
            _, _, integrity, _ = import_frico_system()
            _, _, manager = import_frico_steamframe()
            _, fdt, _, kconfig = import_frico_board()
            elf, _ = import_frico_steamframe_extras()
            audio = import_system_audio()
            network = import_system_network()
            checks = (
                (
                    bundle / "board/sm8250-pico4-phoenix.dtb",
                    "verify_file_sha256",
                    fdt,
                    "parse_dtb_bytes",
                    "board_verified",
                    None,
                ),
                (
                    bundle / "board/config",
                    "verify_file_sha256",
                    kconfig,
                    "parse_kconfig_text",
                    "board_verified",
                    None,
                ),
                (
                    bundle / "manager-profile/overlay" / manager.PICO4_PROFILE_RELPATH,
                    "sha256_file_bounded",
                    manager,
                    "validate_device_config_toml",
                    "manager_profile_verified",
                    None,
                ),
                (
                    bundle / "wifi-overlay/overlay" / network.DROPIN_REL_PATH,
                    "sha256_file_bounded",
                    network,
                    "audit_checked_in_dropin",
                    "wifi_overlay_verified",
                    None,
                ),
                (
                    bundle / "audio-overlay" / audio.OPTIN_SPA_ALSA_REL,
                    "verify_overlay_manifest",
                    elf,
                    "analyze_elf",
                    "audio_overlay_verified",
                    bundle / "audio-overlay",
                ),
            )

            for path, check_name, parser, parse_name, result_key, overlay in checks:
                with self.subTest(path=path.relative_to(bundle)):
                    saved = path.read_bytes()
                    original_check = cast(
                        Callable[..., object], getattr(integrity, check_name)
                    )
                    original_parser = getattr(parser, parse_name)

                    try:
                        with (
                            patch.object(
                                integrity,
                                check_name,
                                side_effect=_swap_after_admission(
                                    path, overlay or path, original_check, saved
                                ),
                            ),
                            patch.object(
                                parser, parse_name, wraps=original_parser
                            ) as parse,
                        ):
                            result = verify_native_bundle(
                                bundle,
                                kernel_pin_spec=pin,
                                verify_integration_pins=False,
                            )
                        self.assertNotEqual(path.read_bytes(), saved)
                        self.assertFalse(result["verified"], result["errors"])
                        self.assertFalse(result[result_key], result["errors"])
                        reason = (
                            "!= manifest"
                            if overlay is not None
                            else "changed after verification"
                        )
                        self.assertTrue(
                            any(reason in error for error in result["errors"]),
                            result["errors"],
                        )
                        if parser is elf:
                            self.assertFalse(
                                any(
                                    call.kwargs.get("display_path")
                                    == "/" + audio.OPTIN_SPA_ALSA_REL
                                    for call in parse.call_args_list
                                )
                            )
                        else:
                            parse.assert_not_called()
                    finally:
                        path.write_bytes(saved)
            verify()
