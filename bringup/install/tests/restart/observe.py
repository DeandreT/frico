# SPDX-License-Identifier: MIT
"""Compare the earlier fixture manifest with the five pre-install files."""

from hashlib import sha256
import json
from pathlib import Path


def extent(role: str) -> dict[str, int | str]:
    data = Path(role).read_bytes()
    return {"bytes": len(data), "sha256": sha256(data).hexdigest()}


if __name__ == "__main__" and Path("fixture-only").is_file():
    roles = ("boot", "recovery", "dtbo", "vbmeta")
    installed = json.dumps({role: extent(role) for role in roles}, indent=2).encode()
    if installed != Path("images/installed.json").read_bytes() or (
        sha256(installed).hexdigest() != Path("capture.pin").read_text()
    ):
        raise ValueError("different original references")

    # Same sorted representation as preserve.py. The planner's "full" file
    # serves as userdata.img; Rust independently rereads that copy and geometry.
    geometry = Path("images/geometry.txt").read_bytes()
    result = {
        "role": "userdata",
        **extent("userdata"),
        "geometry_sha256": sha256(geometry).hexdigest(),
    }
    out = Path("preserved")
    out.mkdir()
    (out / "geometry.txt").write_bytes(geometry)
    (out / "manifest.json").write_bytes(json.dumps(result, sort_keys=True).encode())

    # Valid alternate records without generating another installation.
    alternate = json.loads(installed)
    alternate["boot"]["sha256"] = extent("recovery")["sha256"]
    Path("other-installed.json").write_text(json.dumps(alternate, indent=2))
    result["geometry_sha256"] = sha256(geometry.replace(b"sda ", b"sdb ")).hexdigest()
    Path("other-manifest.json").write_text(json.dumps(result, sort_keys=True))
