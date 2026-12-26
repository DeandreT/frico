# SPDX-License-Identifier: MIT
"""Exercise the native export path using synthetic driver pins and real ext4."""

from __future__ import annotations

from contextlib import redirect_stdout
from functools import partial
import hashlib
import io
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from _board_layer_fixtures import (
    debugfs_mutate,
    helper_pin_env,
    require_dtc,
    require_e2fsprogs,
    rewrite_manifest_image_pin,
    synthetic_default_catalog,
)
from fixtures import (
    build_complete_integration_kernel_dir,
    make_minimal_elf64,
    populate_full_pico4_runtime_base,
)
from frico_native import BundleVerifyError, build_native_bundle, cli
from frico_native._imports import import_frico_system
from frico_native._pico_driver import _driver_api
from frico_native.board_layer import (
    BOARD_LAYER_IMAGE,
    BOARD_LAYER_INDEX,
    export_board_layer,
    parse_board_layer_index,
    verify_board_layer,
)


class BoardDriverTests(unittest.TestCase):
    def test_selected_combined_driver(self) -> None:
        require_dtc()
        require_e2fsprogs()
        api = _driver_api()
        rel = "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so"
        stock = make_minimal_elf64(extra=rel.encode())
        pico = make_minimal_elf64(extra=b"PICO-only")
        pins = {
            name: (len(data), hashlib.sha256(data).hexdigest(), "test-build")
            for name, data in (("stock", stock), ("pico-only", pico))
        }
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle, selected, default = (
                root / "bundle",
                root / "selected",
                root / "stock",
            )
            driver = root / "pico-only.so"
            driver.write_bytes(pico)
            kernel = root / "kernel"
            kpin = build_complete_integration_kernel_dir(kernel)
            base, _ = populate_full_pico4_runtime_base(root / "base")
            packages = root / "pkgs"
            with (
                helper_pin_env(root),
                synthetic_default_catalog(packages) as (sums, digest),
                patch.object(api, "STOCK_41_DRIVER_SHA256", pins["stock"][1]),
                patch.object(api, "_driver_pin", side_effect=pins.__getitem__),
                patch.object(
                    api, "_extract_elf_build_id_bytes", return_value="test-build"
                ),
            ):
                build_native_bundle(
                    kernel_dir=kernel,
                    pkg_dir=packages,
                    out_dir=bundle,
                    base_dir=base,
                    assemble_rootfs=True,
                    pico_only_driver=driver,
                    kernel_pin_spec=kpin,
                    verify_integration_pins=False,
                    sha256sums_path=sums,
                    expected_sha256sums_sha256=digest,
                )
                driver.unlink()
                export = partial(
                    export_board_layer,
                    kernel_pin_spec=kpin,
                    verify_integration_pins=False,
                )
                verify = partial(
                    verify_board_layer,
                    kernel_pin_spec=kpin,
                    verify_integration_pins=False,
                )
                export(bundle, default)
                with (
                    patch.object(cli, "export_board_layer", export),
                    patch.object(cli, "verify_board_layer", verify),
                    redirect_stdout(io.StringIO()) as output,
                ):
                    args = ["--bundle", str(bundle), "--pico-only", "--format", "json"]
                    self.assertEqual(
                        cli.main(
                            ["export-board-layer", "--output", str(selected), *args]
                        ),
                        0,
                    )
                    receipt = json.loads(output.getvalue())
                    self.assertEqual(
                        cli.main(["verify-board-layer", str(selected), *args]), 0
                    )
                self.assertEqual(
                    verify(
                        selected,
                        bundle=bundle,
                        expected_manifest_sha256=receipt["manifest_sha256"],
                    ),
                    receipt,
                )
                for directory, want in ((default, True), (selected, False)):
                    with self.assertRaisesRegex(BundleVerifyError, "board-layer.index"):
                        verify(directory, bundle=bundle, pico_only=want)

                before, after = [
                    {
                        e.rel_path: e
                        for e in parse_board_layer_index(
                            (folder / BOARD_LAYER_INDEX).read_bytes()
                        ).entries
                    }
                    for folder in (default, selected)
                ]
                self.assertEqual(before.pop(rel).digest_or_target, pins["stock"][1])
                self.assertEqual(after.pop(rel).digest_or_target, pins["pico-only"][1])
                self.assertEqual(before, after)
                self.assertEqual((bundle / "target/overlay" / rel).read_bytes(), stock)
                _, ext4, _, _ = import_frico_system()
                debugfs = str(ext4.discover_e2fs_tools().debugfs)
                image = selected / BOARD_LAYER_IMAGE
                path = f"/overlay/{rel}"

                def read(command: str) -> bytes:
                    return subprocess.check_output(
                        [debugfs, "-R", f"{command} {path}", str(image)],
                        stderr=subprocess.PIPE,
                        timeout=15,
                    )

                self.assertEqual(read("cat"), pico)
                info = read("stat")
                self.assertRegex(info, rb"Type:\s+regular\s+Mode:\s+0755")
                self.assertRegex(info, rb"User:\s+0\s+Group:\s+0\b")
                debugfs_mutate(image, [f"set_inode_field {path} uid 123"])
                rewrite_manifest_image_pin(selected)
                with self.assertRaises(BundleVerifyError):
                    verify(selected, bundle=bundle, pico_only=True)
                debugfs_mutate(
                    image,
                    [
                        f"set_inode_field {path} uid 0",
                        f"set_inode_field {path} mode 0100644",
                    ],
                )
                rewrite_manifest_image_pin(selected)
                with self.assertRaises(BundleVerifyError):
                    verify(selected, bundle=bundle, pico_only=True)
                debugfs_mutate(
                    image,
                    [
                        f"rm {path}",
                        f"write {bundle / 'target/overlay' / rel} {path}",
                        f"set_inode_field {path} mode 0100755",
                    ],
                )
                rewrite_manifest_image_pin(selected)
                with self.assertRaises(BundleVerifyError):
                    verify(selected, bundle=bundle, pico_only=True)
                manifest = bundle / "manifest.json"
                doc = json.loads(manifest.read_bytes())
                doc["combined_rootfs"]["pico_only_driver"]["sha256"] = pins["stock"][1]
                manifest.write_text(json.dumps(doc))
                with self.assertRaisesRegex(BundleVerifyError, "Invalid PICO-only"):
                    export(bundle, root / "stale", pico_only=True)
                del doc["combined_rootfs"]["pico_only_driver"]
                manifest.write_text(json.dumps(doc))
                with self.assertRaisesRegex(BundleVerifyError, "Undeclared"):
                    export(bundle, root / "undeclared", pico_only=True)
