# SPDX-License-Identifier: MIT
"""Golden contracts for the installed offline leaves and the direct Rust CLI."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

from tests.test_compat_and_cli import _sample_probe_report

ROOT = Path(__file__).resolve().parents[1]
GOLDENS = ROOT / "tests" / "fixtures" / "offline-device-cli"
MATRIX_RESOURCE = ROOT / "rust" / "data" / "compatibility-matrix-v1.json"
PRIVATE_TOKEN = "fixture-private-selector-or-path"


def _inputs(directory: Path) -> dict[str, Path]:
    paths = {
        name: directory / f"{PRIVATE_TOKEN}-{name}.json"
        for name in (
            "candidate",
            "sibling",
            "bad",
            "invalid",
            "backup",
            "recovery",
            "mismatch",
            "missing",
        )
    }
    report = _sample_probe_report(
        flash_locked="0",
        vbmeta_state="unlocked",
        vboot_state="orange",
        kernel_release=f"4.19.81-{PRIVATE_TOKEN}",
    )
    paths["candidate"].write_text(json.dumps(report), encoding="utf-8")
    report["properties"]["identity"]["ro.product.model"] = (
        f"PICO 4 Ultra {PRIVATE_TOKEN}"
    )
    paths["sibling"].write_text(json.dumps(report), encoding="utf-8")
    paths["bad"].write_text(f'{{"{PRIVATE_TOKEN}":', encoding="utf-8")
    paths["invalid"].write_text(
        json.dumps({"schema_version": PRIVATE_TOKEN}), encoding="utf-8"
    )
    paths["backup"].write_text("[]", encoding="utf-8")
    sample = directory / f"{PRIVATE_TOKEN}-layout"
    sample.write_bytes(b"synthetic layout\n")
    sample.chmod(0o600)
    manifest = {
        "schema_version": "frico.recovery.manifest.v2",
        "requested_partition_roles": ["boot_a", "dtbo_a"],
        "files": [
            {
                "role": "gpt_layout",
                "path": sample.name,
                "size": sample.stat().st_size,
                "sha256": hashlib.sha256(sample.read_bytes()).hexdigest(),
            }
        ],
    }
    for name in ("recovery", "mismatch"):
        paths[name].write_text(json.dumps(manifest), encoding="utf-8")
        paths[name].chmod(0o600)
        manifest["files"][0]["size"] += 1
    return paths


def _console_entry() -> tuple[str, ...]:
    with (ROOT / "pyproject.toml").open("rb") as source:
        entry = tomllib.load(source)["project"]["scripts"]["frico"]
    module, function = entry.split(":")
    return (
        sys.executable,
        "-B",
        "-c",
        f"from {module} import {function}; raise SystemExit({function}())",
    )


def _run(
    prefix: tuple[str, ...],
    arguments: tuple[str, ...],
    directory: Path,
    pair: Path,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        (*prefix, *arguments),
        cwd=directory,
        env={
            "FRICO_RS_BIN": str(pair),
            "LC_ALL": "C.UTF-8",
            "PATH": "/nonexistent",
            "PYTHONPATH": str(ROOT / "src"),
        },
        text=True,
        encoding="utf-8",
        capture_output=True,
        timeout=10,
        check=False,
    )


def _cases(paths: dict[str, Path]) -> dict[str, tuple[str, tuple[str, ...], int]]:
    candidate = (str(paths["candidate"]), "--recovery-manifest", str(paths["recovery"]))
    sibling = (str(paths["sibling"]),)
    result = {}
    for name, profile, args, rc in (
        ("python-matrix-help", "unpaired", ("matrix", "--help"), 0),
        ("python-assess-help", "unpaired", ("assess", "--help"), 0),
        ("rust-assess-help", "rust", ("device", "assess", "--help"), 0),
        ("rust-matrix-help", "rust", ("device", "matrix", "--help"), 0),
        (
            "python-matrix-invalid",
            "unpaired",
            ("matrix", "--format=json", f"--{PRIVATE_TOKEN}"),
            2,
        ),
        (
            "python-assess-invalid",
            "unpaired",
            ("assess", "--format=json", f"--{PRIVATE_TOKEN}"),
            2,
        ),
        (
            "rust-matrix-invalid",
            "rust",
            ("device", "matrix", "--format=json", f"--{PRIVATE_TOKEN}"),
            2,
        ),
        ("python-assess-invalid-text", "python", ("assess", f"--{PRIVATE_TOKEN}"), 2),
        (
            "rust-assess-invalid",
            "rust",
            ("device", "assess", "--format=json", f"--{PRIVATE_TOKEN}"),
            2,
        ),
        (
            "rust-assess-invalid-text",
            "rust",
            ("device", "assess", f"--{PRIVATE_TOKEN}"),
            2,
        ),
        (
            "python-assess-unpaired",
            "unpaired",
            ("assess", *candidate, "--format=json"),
            2,
        ),
    ):
        result[name] = profile, args, rc
    for profile, command in (("python", ("assess",)), ("rust", ("device", "assess"))):
        for name, args, rc in (
            ("candidate", candidate, 0),
            ("sibling", sibling, 0 if profile == "python" else 2),
            ("bad-json", (str(paths["bad"]),), 2),
            ("invalid-schema", (str(paths["invalid"]),), 2),
            ("missing-input", (str(paths["missing"]),), 2),
            (
                "backup-schema",
                (str(paths["candidate"]), "--backup-verify-json", str(paths["backup"])),
                2,
            ),
            (
                "recovery-mismatch",
                (
                    str(paths["candidate"]),
                    "--recovery-manifest",
                    str(paths["mismatch"]),
                ),
                2,
            ),
        ):
            for fmt in ("text", "json"):
                result[f"{profile}-{name}-{fmt}"] = (
                    profile,
                    (*command, *args, f"--format={fmt}"),
                    rc,
                )
    return result


class OfflineDeviceCliTests(unittest.TestCase):
    def test_offline_leaves_match_public_contract(self) -> None:
        pair = Path(os.environ["FRICO_RS_BIN"])
        console = _console_entry()
        profiles = {"python": console, "unpaired": console, "rust": (str(pair),)}
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            paths = _inputs(directory)
            snapshots = json.loads(
                (GOLDENS / "contract.json").read_text(encoding="utf-8")
            )
            for name, (profile, args, rc) in _cases(paths).items():
                with self.subTest(case=name):
                    selected_pair = (
                        directory / "frico-rs" if profile == "unpaired" else pair
                    )
                    result = _run(profiles[profile], args, directory, selected_pair)
                    self.assertEqual(result.returncode, rc)
                    self.assertNotIn(PRIVATE_TOKEN, result.stdout + result.stderr)
                    self.assertNotIn(tmp, result.stdout + result.stderr)
                    if name in snapshots:
                        self.assertEqual(
                            [result.stdout, result.stderr], snapshots[name]
                        )
                    else:
                        expected = (GOLDENS / name).read_text(encoding="utf-8")
                        self.assertEqual(result.stdout, expected)
                        self.assertEqual(result.stderr, "")

    def test_saved_assessment_api_keeps_legacy_projection(self) -> None:
        from frico.compat import assess_saved_probe

        with tempfile.TemporaryDirectory() as tmp:
            paths = _inputs(Path(tmp))
            for example in ("candidate", "sibling"):
                with self.subTest(example=example):
                    report = assess_saved_probe(
                        str(paths[example]),
                        recovery_manifest=paths["recovery"]
                        if example == "candidate"
                        else None,
                    )
                    expected = (GOLDENS / f"python-{example}-json").read_text(
                        encoding="utf-8"
                    )
                    self.assertEqual(report, json.loads(expected))

    def test_matrix_paired_unpaired_and_direct(self) -> None:
        from frico._assessment import invoke
        from frico.compat import COMPATIBILITY_MATRIX

        pair = Path(os.environ["FRICO_RS_BIN"])
        console = _console_entry()
        reference = json.loads(MATRIX_RESOURCE.read_text(encoding="utf-8"))
        self.assertEqual(COMPATIBILITY_MATRIX, tuple(reference["entries"]))
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            for fmt in ("json", "text"):
                with self.subTest(format=fmt):
                    args = ("matrix", f"--format={fmt}")
                    paired = _run(console, args, directory, pair)
                    unpaired = _run(console, args, directory, directory / "frico-rs")
                    self.assertEqual((paired.returncode, paired.stderr), (0, ""))
                    self.assertEqual((unpaired.returncode, unpaired.stderr), (0, ""))
                    self.assertEqual(unpaired.stdout, paired.stdout)
                    direct = _run(
                        (str(pair),),
                        ("device", "matrix", f"--format={fmt}"),
                        directory,
                        pair,
                    )
                    self.assertEqual((direct.returncode, direct.stderr), (0, ""))
                    bridge = invoke({"operation": "matrix", "format": fmt})
                    if fmt == "json":
                        self.assertEqual(
                            paired.stdout, json.dumps(reference, indent=2) + "\n"
                        )
                        self.assertEqual(json.loads(direct.stdout), reference)
                        self.assertEqual(bridge, reference)
                    else:
                        self.assertIn(
                            "\n[PROBE_READY] Target Identification\n", paired.stdout
                        )
                        self.assertEqual(
                            paired.stdout.count("\n["), len(reference["entries"])
                        )
                        self.assertEqual(direct.stdout, paired.stdout)
                        self.assertEqual(bridge, paired.stdout.removesuffix("\n"))

    def test_paired_matrix_failures_do_not_fall_back_to_static_output(self) -> None:
        from frico._engine import EngineResult
        from frico.cli import main

        replies = (
            EngineResult(0, b'{"protocol":"unexpected","result":{}}'),
            EngineResult(0, b'{"protocol":"frico.assessment.bridge.v1","result":{}}'),
            EngineResult(
                2,
                json.dumps(
                    {
                        "status": "SAFETY_STOP",
                        "stop_code": "INVALID_ASSESSMENT_REQUEST",
                        "stop_reason": PRIVATE_TOKEN,
                    }
                ).encode(),
            ),
        )
        for reply in replies:
            for fmt in ("json", "text"):
                with (
                    self.subTest(reply=reply, format=fmt),
                    patch("frico._assessment.run_engine", return_value=reply) as engine,
                    redirect_stdout(io.StringIO()) as stdout,
                    redirect_stderr(io.StringIO()) as stderr,
                ):
                    self.assertEqual(main(["matrix", "--format", fmt]), 2)
                    engine.assert_called_once()
                    output = stdout.getvalue() + stderr.getvalue()
                    self.assertIn("ASSESSMENT_ENGINE_UNAVAILABLE", output)
                    self.assertNotIn(PRIVATE_TOKEN, output)
                    self.assertNotIn("Target Identification", output)
