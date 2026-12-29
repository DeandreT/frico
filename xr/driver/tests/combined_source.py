# SPDX-License-Identifier: MIT
"""Compose the two pinned changes in both orders in the disposable tree."""

import hashlib
from pathlib import Path
import subprocess
import sys

here = Path(__file__).resolve().parent
source = Path("pico4_ctrack_imu.cpp")
header = Path("pico4_ctrack_imu.hpp")


def verify(path: Path, expected: str) -> None:
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if actual != expected:
        raise ValueError(f"{path}: {actual}")


def forward(text: str, name: str) -> str:
    call = f"sample_output(s, c, {name}, six);"
    if text.count(call) != 1:
        raise ValueError(name)
    return text.replace(call, f"sample_output(s, c, {name}, six, prior);")


verify(source, "487342ede018e3deac1f210e6c9ec0a88d1c1d4c1354a163546e5e78f5a7db39")
stock = source.read_bytes(), header.read_bytes()
subprocess.run(
    ["git", "apply", "--unidiff-zero", str(here / "quiet_handover.patch")], check=True
)
verify(source, "b7359c7a4677fc2e72f9462de589f7a3f3b4660de476c800fb62af026b465a25")
# #823 recognizes the ordinary call. Supply the same prior to the quiet copy too.
subprocess.run([sys.executable, "-IB", "transition.py"], check=True)
quiet_first = forward(source.read_text(), "published")
combined_header = header.read_bytes()

source.write_bytes(stock[0])
header.write_bytes(stock[1])
subprocess.run([sys.executable, "-IB", "transition.py"], check=True)
verify(header, "b8faee2d10cdfce984adf2a99a444578b0cabf4d7d984859ba8e7d60a21b4775")
verify(source, "83d2f04fbd4fc79d265fb215887f0e2f51b3aee8a7f02611af397514f18a9c7b")
elapsed_first = source.read_text()
for block in (here / "quiet_handover.patch").read_text().split("\n@@ ")[1:]:
    _, removed, *added = block.splitlines()
    if not removed.startswith("-") or not all(line.startswith("+") for line in added):
        raise ValueError("unexpected handover hunk")
    old = removed[1:]
    new = "\n".join(line[1:] for line in added)
    if "sample_output(" in old:
        old = forward(old, "out")
        new = forward(forward(new, "out"), "published")
    if elapsed_first.count(old) != 1:
        raise ValueError(old)
    elapsed_first = elapsed_first.replace(old, new)
if (
    elapsed_first != quiet_first
    or header.read_bytes() != combined_header
    or "::timing" in elapsed_first
):
    raise ValueError("source composition mismatch")
source.write_text(elapsed_first)
verify(source, "5261cf5532e1dbf9d2ec88ab2f09e1858622cda0d541796140562028ee74c8c3")
print("both source orders identical; elapsed, quiet and combined digests verified")
