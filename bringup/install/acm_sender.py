# SPDX-License-Identifier: MIT
"""Guest-only installer sender for the diskless dummy_hcd fixture."""

from contextlib import redirect_stdout
import io
import os
from pathlib import Path

from acm.sender import configured, guest_mode
from installer import BLOCK, plan, sha, transfer


def main() -> None:
    mode = guest_mode()
    directory = Path("/")
    path = directory / "state.ext4"
    pattern = bytes(range(256)) * (BLOCK // 256)
    path.write_bytes(pattern + bytes(BLOCK) + pattern[::-1] + pattern[:4096])
    raw = plan(path, False, b"sda 1 2048 32768 userdata\n", bytes(16))
    (directory / "install.plan").write_bytes(raw)
    (directory / "install.key").write_bytes(os.urandom(32))
    (directory / "case").write_text(mode)
    if mode == "cut":
        # Sender stops before the second transmitted chunk and closes the port.
        with path.open("r+b") as data:
            data.seek(2 * BLOCK)
            data.write(b"\0")
    pid, monitor, _ = configured()
    os.close(monitor)
    output = io.StringIO()
    with redirect_stdout(output):
        try:
            transfer(Path("/dev/ttyACM0"), directory, path, False)
        except ValueError as exc:
            expected = {
                "cut": f"payload changed at {2 * BLOCK}",
                "receipt": "invalid readback receipt",
            }
            if str(exc) != expected.get(mode):
                raise
        else:
            assert mode == "install"
    assert os.waitpid(pid, 0) == (pid, 0)
    if mode == "install":
        assert output.getvalue() == f"Verified on target: userdata {sha(raw).hex()}\n"
    else:
        assert not output.getvalue()
    print("installer host verified", mode)


if __name__ == "__main__":
    main()
