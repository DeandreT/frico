# SPDX-License-Identifier: MIT
"""Select only the audited Phoenix compat-input release for measured Frame."""

from pathlib import Path
import sys
import tempfile

from frico_board.audit import audit_board
from frico_board.fdt import parse_dtb_bytes
from frico_native.kernel import analyze_kernel_drivers_and_modules

from frico_steamframe.kernel_audit import audit_kernel_config

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "kernel"))
try:
    import compat_input_candidate as candidate
finally:
    sys.path.pop(0)


def verified_kernel(bundle: Path, pin: str, stock_dtb: bytes) -> tuple[bytes, bytes]:
    files = candidate.pinned_payloads(bundle, pin)
    dtb = files[candidate.DT_NAME]
    if dtb != stock_dtb:
        raise ValueError("compat-input DTB differs from the verified board release")
    config = candidate.audit_config(files["config"])
    board = audit_board(
        parse_dtb_bytes(dtb, source_path=candidate.DT_NAME), config=config
    )
    drivers = analyze_kernel_drivers_and_modules(config, board)
    if not drivers["all_required_pico4_drivers_builtin"]:
        raise ValueError("compat-input missing built-in native runtime drivers")
    # The Steam Frame auditor takes a path. Give it only our verified snapshot.
    with tempfile.TemporaryDirectory() as tmp:
        snapshot = Path(tmp) / "config"
        snapshot.write_bytes(files["config"])
        if not audit_kernel_config(snapshot).userspace_prereqs_met:
            raise ValueError("compat-input fails Steam Frame kernel prerequisites")
    return files["Image.gz"], dtb
