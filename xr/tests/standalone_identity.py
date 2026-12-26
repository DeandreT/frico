# SPDX-License-Identifier: MIT
"""Check the host identity client with Khronos and an isolated mock runtime."""

from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile


def main(client: Path, runtime: Path, diagnostic: Path) -> None:
    with (
        tempfile.TemporaryDirectory() as tmp,
        socket.socket(socket.AF_UNIX) as listener,
    ):
        root = Path(tmp)
        manifest = root / "runtime.json"
        manifest.write_text(
            json.dumps(
                {
                    "file_format_version": "1.0.0",
                    "runtime": {"library_path": str(runtime.resolve(strict=True))},
                }
            )
        )
        listener.bind(str(root / "monado_comp_ipc"))
        listener.listen()
        listener.settimeout(2)
        positive = "pico4_monado_identity"
        partial = {
            "pico4_orientation_only": (True, False),
            "pico4_position_only": (False, True),
            "pico4_neither": (False, False),
        }
        for profile, expected_pid, code in (
            (positive, os.getpid(), 0),
            (positive, os.getpid() + 1, 1),
            *((name, os.getpid(), 1) for name in partial),
            ("pico4_unavailable", os.getpid(), 1),
            ("monado_simulated_hmd", os.getpid(), 1),
            ("monado_pico4_pro", os.getpid(), 1),
            ("monado_sys_props_error", os.getpid(), 1),
            ("monado_inst_props_error", os.getpid(), 1),
            ("monado_empty_system_name", os.getpid(), 1),
        ):
            result = subprocess.run(
                [client],
                env={
                    "XDG_RUNTIME_DIR": tmp,
                    "XR_RUNTIME_JSON": str(manifest),
                    "FRICO_SERVICE_PID": str(expected_pid),
                    "FRICO_MOCK_PROFILE": profile,
                },
                timeout=5,
                capture_output=True,
                check=False,
            )
            if result.returncode != code:
                raise RuntimeError(
                    f"{profile}: {result.returncode}, expected {code}: {result.stderr!r}"
                )
            with listener.accept()[0] as connection:
                connection.settimeout(2)
                if connection.recv(1):
                    raise RuntimeError("unexpected IPC payload")
            print(f"{profile}: peer_match={expected_pid == os.getpid()} exit={code}")
        for profile, flags in partial.items():
            result = subprocess.run(
                [diagnostic, "--format", "json", "--require-pico4"],
                env={
                    "XDG_RUNTIME_DIR": tmp,
                    "XR_RUNTIME_JSON": str(manifest),
                    "FRICO_MOCK_PROFILE": profile,
                },
                timeout=5,
                capture_output=True,
                check=True,
            )
            caps = json.loads(result.stdout)["hmd"]["tracking_capabilities"]
            if (caps["orientation_tracking"], caps["position_tracking"]) != flags:
                raise RuntimeError(f"{profile}: incorrect diagnostic flags")
            listener.accept()[0].close()
            print(f"{profile}: identity-only CLI accepted {flags}")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]))
