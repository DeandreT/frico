# SPDX-License-Identifier: MIT
"""Offline tests for materialized audio plugin evidence and staging."""

from __future__ import annotations

from collections.abc import Callable
import contextlib
import hashlib
from importlib import import_module
import io
import json
import os
from pathlib import Path
import tempfile
from typing import Any, ParamSpec, TypeVar
import unittest
from unittest.mock import patch

import check_audio_stack as audio
from frico_target.stager import IN_OVERLAY_MANIFEST_REL, compute_overlay_tree_sha256
import test_audio_stack as fixtures

from frico_system import native_boundary

integration = import_module("_frico_audio_integration")
materialized = import_module("_frico_audio_materialized")
_Args = ParamSpec("_Args")
_Result = TypeVar("_Result")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_target_layout(flat: Path) -> Path:
    """Convert the audio suite's flat fixture to a valid custom target stage."""
    stage = flat.with_name("target")
    stage.mkdir(mode=0o700)
    flat_manifest = flat / "manifest.json"
    records = json.loads(flat_manifest.read_bytes())["staged_files"]
    flat_manifest.unlink()
    overlay = flat.rename(stage / "overlay")
    for record in records:
        record.update(
            kind="file", mode="0644", source_package="synthetic", license="MIT"
        )
        (overlay / record["relative_path"]).chmod(0o644)
    for directory, _, _ in os.walk(overlay):
        Path(directory).chmod(0o755)
    manifest = {
        "schema_version": 1,
        "generator": "frico_target",
        "frico_license": "MIT",
        "boot_ready": False,
        "flashable_image": False,
        "profile": "custom",
        "upstream_pin": {
            "repository": "fixture",
            "tag": "fixture",
            "commit": "fixture",
            "sha256sums_sha256": "a" * 64,
        },
        "packages": [
            {
                "pkgname": "synthetic",
                "pkgver": "1-1",
                "filename": "synthetic.pkg.tar",
                "sha256": "b" * 64,
                "arch": "aarch64",
                "licenses": ["MIT"],
                "staged_entry_count": len(records),
            }
        ],
    }
    embedded = overlay / IN_OVERLAY_MANIFEST_REL
    embedded.parent.mkdir(mode=0o755, parents=True)
    embedded.parent.chmod(0o755)
    raw = json.dumps(manifest).encode()
    embedded.write_bytes(raw)
    embedded.chmod(0o644)
    records.append(
        {
            "relative_path": IN_OVERLAY_MANIFEST_REL,
            "kind": "file",
            "mode": "0644",
            "source_package": "frico_target",
            "license": "MIT",
            "sha256": _sha(raw),
            "size_bytes": len(raw),
        }
    )
    records.sort(key=lambda record: record["relative_path"])
    manifest.update(
        staged_files=records,
        staged_entry_count=len(records),
        overlay_tree_sha256=compute_overlay_tree_sha256(records),
    )
    (stage / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return stage


def _replace(path: Path, data: bytes) -> None:
    replacement = path.with_name("replacement")
    replacement.write_bytes(data)
    replacement.chmod(path.stat().st_mode & 0o777)
    replacement.replace(path)


def _replace_after(
    operation: Callable[..., object],
    destination: Path,
    data: bytes,
    *,
    only_input: Path | None = None,
) -> Callable[..., object]:
    def run(path: Path, **kwargs: object) -> object:
        result = operation(path, **kwargs)
        if only_input is None or path == only_input:
            _replace(destination, data)
        return result

    return run


def _after(
    operation: Callable[_Args, _Result], callback: Callable[[_Result], None]
) -> Callable[_Args, _Result]:
    def run(*args: _Args.args, **kwargs: _Args.kwargs) -> _Result:
        result = operation(*args, **kwargs)
        callback(result)
        return result

    return run


class TestAudioMaterialized(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory(prefix="frico-audio-materialized-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)

    def _inspect(
        self,
        base: Path,
        patched: Path,
        optin: Path | None = None,
        *,
        pinned: bool = False,
    ) -> tuple[int, dict[str, Any]]:
        args = [
            "inspect-integration",
            "--base-root",
            str(base),
            "--pico4-overlay",
            str(patched),
            "--format",
            "json",
        ]
        if not pinned:
            args.append("--allow-unpinned-plugin")
        if optin is not None:
            args.extend(("--optin-overlay", str(optin)))
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = audio.main(args)
        self.assertEqual(stderr.getvalue(), "")
        return status, json.loads(stdout.getvalue())

    def test_matching_cli_reuses_verified_digests_for_both_layouts_and_optin(
        self,
    ) -> None:
        for layout in ("flat", "target"):
            with self.subTest(layout=layout):
                work = self.root / layout
                base, flat, stock, patched = (
                    fixtures.TestAudioStackDiagnostics._build_synthetic_pristine_base_and_overlay(
                        work
                    )
                )
                overlay = flat if layout == "flat" else _make_target_layout(flat)
                optin = work / "optin"
                pins = audio.load_resolved_pins()
                pins["expected_member_digests"][audio.STOCK_SPA_ALSA_REL]["sha256"] = (
                    _sha(stock)
                )
                pins["expected_member_digests"][audio.PATCHED_SPA_ALSA_STAGED_REL][
                    "sha256"
                ] = _sha(patched)
                with patch.object(audio, "load_resolved_pins", return_value=pins):
                    staged = audio.stage_optin_spa_alsa_overlay(base, overlay, optin)
                    self.assertEqual(staged["selection_status"], "selected")
                    reader = materialized.MaterializedFile.read
                    with (
                        patch.object(
                            native_boundary,
                            "_run_request",
                            wraps=native_boundary._run_request,
                        ) as bridge,
                        patch.object(
                            materialized.MaterializedFile,
                            "read",
                            autospec=True,
                            side_effect=reader,
                        ) as reads,
                    ):
                        status, result = self._inspect(
                            base, overlay, optin, pinned=True
                        )
                self.assertEqual(status, 0, result["errors"])
                self.assertEqual(result["selection_status"], "selected")
                self.assertTrue(result["base_checks"]["stock_spa_alsa_matches_pinned"])
                self.assertTrue(
                    result["overlay_checks"]["patched_spa_alsa_matches_pinned"]
                )
                self.assertEqual(
                    result["optin_checks"]["optin_spa_alsa_sha256"], _sha(patched)
                )
                operations = [
                    json.loads(call.args[0]) for call in bridge.call_args_list
                ]
                self.assertEqual(
                    [request["operation"] for request in operations],
                    [
                        "hash_files",
                        "verify_overlay_manifest"
                        if layout == "flat"
                        else "verify_staged_tree",
                        "verify_overlay_manifest",
                    ],
                )
                self.assertEqual(len(operations[0]["files"]), 1)
                self.assertEqual(
                    [
                        call.args[0].relative_path
                        for call in reads.call_args_list
                        if call.kwargs["header_only"]
                    ],
                    [
                        audio.STOCK_SPA_ALSA_REL,
                        audio.PATCHED_SPA_ALSA_STAGED_REL,
                        audio.OPTIN_SPA_ALSA_REL,
                    ],
                )
                self.assertEqual(
                    [
                        call.args[0].relative_path
                        for call in reads.call_args_list
                        if not call.kwargs["header_only"]
                    ],
                    ["manifest.json", "manifest.json"],
                )

    def test_missing_symlink_cap_and_mismatched_stock_keep_their_verdicts(self) -> None:
        base, overlay, stock, _ = (
            fixtures.TestAudioStackDiagnostics._build_synthetic_pristine_base_and_overlay(
                self.root
            )
        )
        plugin = base / audio.STOCK_SPA_ALSA_REL
        status, state = self._inspect(base, overlay)
        self.assertEqual(status, 0)
        self.assertFalse(state["base_checks"]["stock_spa_alsa_matches_pinned"])
        self.assertEqual(state["base_checks"]["stock_spa_alsa_sha256"], _sha(stock))
        with patch.object(integration, "MAX_OPTIN_PLUGIN_BYTES", (len(stock) - 1) // 2):
            status, state = self._inspect(base, overlay)
        self.assertEqual(status, 2)
        self.assertTrue(
            any(
                f"File /{audio.STOCK_SPA_ALSA_REL} exceeds size limit" in e
                for e in state["errors"]
            )
        )
        plugin.unlink()
        status, state = self._inspect(base, overlay)
        self.assertEqual(status, 2)
        self.assertIn(
            f"Base root missing stock /{audio.STOCK_SPA_ALSA_REL}", state["errors"]
        )
        outside = self.root / "different-name"
        outside.write_bytes(stock)
        plugin.symlink_to(outside)
        status, state = self._inspect(base, overlay)
        self.assertEqual(status, 2)
        self.assertIn(
            f"Refusing symlink at /{audio.STOCK_SPA_ALSA_REL}", state["errors"]
        )

    def test_overlay_caps_missing_and_mismatched_optin_evidence(self) -> None:
        base, overlay, _, patched = (
            fixtures.TestAudioStackDiagnostics._build_synthetic_pristine_base_and_overlay(
                self.root
            )
        )
        optin = self.root / "optin"
        audio.stage_optin_spa_alsa_overlay(
            base, overlay, optin, require_pinned_plugin=False
        )
        with patch.object(integration, "MAX_OPTIN_PLUGIN_BYTES", len(patched) - 1):
            status, state = self._inspect(base, overlay, optin)
        self.assertEqual(status, 2)
        for rel in (audio.PATCHED_SPA_ALSA_STAGED_REL, audio.OPTIN_SPA_ALSA_REL):
            self.assertTrue(
                any(f"File /{rel} exceeds size limit" in e for e in state["errors"])
            )

        plugin = optin / audio.OPTIN_SPA_ALSA_REL
        plugin.unlink()
        status, state = self._inspect(base, overlay, optin)
        self.assertEqual(status, 2)
        self.assertFalse(state["optin_checks"]["manifest_verified"])
        plugin.symlink_to(overlay / audio.PATCHED_SPA_ALSA_STAGED_REL)
        status, state = self._inspect(base, overlay, optin)
        self.assertEqual(status, 2)
        self.assertFalse(state["optin_checks"]["manifest_verified"])
        plugin.unlink()
        different = patched[:-1] + bytes([patched[-1] ^ 1])
        plugin.write_bytes(different)
        path = optin / "manifest.json"
        manifest = json.loads(path.read_bytes())
        for entry in manifest["staged_files"]:
            if entry["relative_path"] == audio.OPTIN_SPA_ALSA_REL:
                entry["sha256"] = _sha(different)
        path.write_text(json.dumps(manifest), encoding="utf-8")
        status, state = self._inspect(base, overlay, optin)
        self.assertEqual(status, 2)
        self.assertTrue(state["optin_checks"]["manifest_verified"])
        self.assertTrue(
            any(
                "does not match verified PICO 4 overlay plugin" in e
                for e in state["errors"]
            )
        )

    def test_replacements_are_refused_even_with_identical_bytes(self) -> None:
        for which in ("stock", "flat", "target", "optin"):
            with self.subTest(which=which):
                work = self.root / which
                base, flat, stock, patched = (
                    fixtures.TestAudioStackDiagnostics._build_synthetic_pristine_base_and_overlay(
                        work
                    )
                )
                overlay = _make_target_layout(flat) if which == "target" else flat
                optin = work / "optin"
                if which == "optin":
                    audio.stage_optin_spa_alsa_overlay(
                        base, overlay, optin, require_pinned_plugin=False
                    )
                    rel = audio.OPTIN_SPA_ALSA_REL
                    operation = integration.verify_overlay_manifest
                    owner = integration
                    after = _replace_after(
                        operation, optin / rel, patched, only_input=optin
                    )
                elif which == "stock":
                    rel = audio.STOCK_SPA_ALSA_REL
                    operation = materialized.sha256_file_bounded
                    owner = materialized
                    after = _replace_after(operation, base / rel, stock)
                else:
                    rel = audio.PATCHED_SPA_ALSA_STAGED_REL
                    operation = integration._verify_pico4_overlay_readonly
                    owner = integration
                    material = overlay / "overlay" if which == "target" else overlay
                    after = _replace_after(operation, material / rel, patched)

                with patch.object(owner, operation.__name__, side_effect=after):
                    status, state = self._inspect(
                        base, overlay, optin if which == "optin" else None
                    )
                self.assertEqual(status, 2)
                self.assertIn(
                    f"File /{rel} changed during verification", state["errors"]
                )

    def test_unpaired_cli_refuses_and_stage_rolls_back_on_source_change(self) -> None:
        base, overlay, _, patched = (
            fixtures.TestAudioStackDiagnostics._build_synthetic_pristine_base_and_overlay(
                self.root
            )
        )
        with patch.dict(os.environ, {"FRICO_RS_BIN": str(self.root / "absent-engine")}):
            status, report = self._inspect(base, _make_target_layout(overlay))
        self.assertEqual(status, 2)
        self.assertTrue(
            any(
                "offline Rust artifact engine is unavailable" in e
                for e in report["errors"]
            )
        )

        stage = self.root / "target"
        plugin = stage / "overlay" / audio.PATCHED_SPA_ALSA_STAGED_REL
        out = self.root / "stage-optin"
        inspect = audio.inspect_integration

        def change_after_capture(
            result: tuple[dict[str, Any], tuple[bytes, str] | None],
        ) -> None:
            _, captured = result
            if captured is not None:
                self.assertEqual(captured, (patched, _sha(patched)))
                _replace(plugin, patched[:-1] + bytes([patched[-1] ^ 1]))

        with (
            patch.object(
                audio,
                "inspect_integration",
                side_effect=_after(inspect, change_after_capture),
            ),
            self.assertRaisesRegex(
                audio.AudioDiagError, "Post-stage verification failed"
            ),
        ):
            audio.stage_optin_spa_alsa_overlay(
                base, stage, out, require_pinned_plugin=False
            )
        self.assertFalse(out.exists())
