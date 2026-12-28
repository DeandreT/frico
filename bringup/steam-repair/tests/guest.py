# SPDX-License-Identifier: MIT
"""Run only inside the offline test image, as a transient user unit."""

import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import time

HOME = Path("/home/steamos")
CLIENT = HOME / ".local/share/Steam"
MARKER = CLIENT / ".install-complete"
SCRIPTS = Path("/usr/share/deckard")
TEMP = Path("/run/user/1000/repair-test")
CANARIES = {
    "registry": HOME / ".steam/registry.vdf",
    "settings": HOME / ".steam/test-settings",
    "library": CLIENT / "steamapps/common/test-library/probe",
    "save": CLIENT / "userdata/test-save/probe",
}


def emit(*values: object) -> None:
    print("REPAIR725", json.dumps(values, separators=(",", ":")), flush=True)


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def inspect(label: str, members: list[list[str]]) -> list[int]:
    errors = []
    for index, (name, kind, value) in enumerate(members):
        p = CLIENT / name
        if kind == "file":
            ok = not p.is_symlink() and p.is_file() and digest(p) == value
        elif kind == "dir":
            ok = not p.is_symlink() and p.is_dir()
        elif kind == "link":
            ok = p.is_symlink() and os.readlink(p) == value
        else:
            ok = p.exists() and p.samefile(CLIENT / value)
        if not ok:
            errors.append(index)
    intact = [
        k for k, p in CANARIES.items() if p.is_file() and p.read_bytes() == k.encode()
    ]
    backups = sum(p.read_bytes() == b"registry" for p in TEMP.glob("*/registry.vdf"))
    selected = subprocess.run(
        [SCRIPTS / "select_steam.sh", "--print"], capture_output=True, check=False
    )
    eligible = selected.returncode == 0 and selected.stdout.strip() == bytes(CLIENT)
    emit(label, MARKER.is_file(), len(errors), errors[:5], intact, backups, eligible)
    return errors


def health(arg: str, target: Path | None = None) -> None:
    with (TEMP / "output").open("w+b") as out:
        with subprocess.Popen(
            [SCRIPTS / "steam-health-check", arg],
            stdout=out,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        ) as proc:
            if target:
                size = target.stat().st_size
                deadline = time.monotonic() + 480
                while proc.poll() is None and time.monotonic() < deadline:
                    try:
                        current = target.stat().st_size
                    except FileNotFoundError:
                        continue
                    if 0 < current < size:
                        os.killpg(proc.pid, signal.SIGKILL)
                        emit("break", size, current)
                        break
                    time.sleep(0.01)
            code = proc.wait(timeout=720)
        out.seek(0)
        output = out.read()
    emit(
        arg,
        code,
        b"Attempting to reset unpacked" in output,
        b"Failed to reset" in output,
    )
    assert code == (-signal.SIGKILL if target else 0)
    if target:
        assert 0 < target.stat().st_size < size


def main() -> None:
    assert os.getuid() == 1000 and Path.home() == HOME
    assert (
        b"linux,dummy-virt"
        in Path("/sys/firmware/devicetree/base/compatible").read_bytes()
    )
    assert HOME.stat().st_dev == Path("/dev/vdb").stat().st_rdev
    assert "user@1000.service" in Path("/proc/self/cgroup").read_text()
    assert not (HOME / "devkit-game").exists()
    TEMP.mkdir(mode=0o700)
    os.environ["TMPDIR"] = str(TEMP)
    phase, members, index, pins = json.loads(Path("/run/manifest").read_text())
    emit("start", phase)
    for path, expected in pins.items():
        assert digest(Path(path)) == expected
    target = CLIENT / members[index][0]
    if phase == "seed":
        assert not MARKER.exists() and not target.exists()
        health("--track-started")
        for key, p in CANARIES.items():
            p.parent.mkdir(parents=True, exist_ok=True)
            with p.open("xb") as f:
                f.write(key.encode())
        assert MARKER.is_file() and not inspect("seed", members)
    elif phase in ("interrupt", "complete"):
        assert MARKER.is_file() and not inspect("before", members)
        health("--repair-now", target if phase == "interrupt" else None)
        errors = inspect("after", members)
        assert (index in errors) if phase == "interrupt" else not errors
    else:
        assert phase in ("resume", "missing")
        assert index in inspect("cold", members)
        if phase == "missing":
            MARKER.unlink()
        health("--track-started")
        errors = inspect("started", members)
        if phase == "missing":
            assert not errors and MARKER.is_file()
    os.sync()
    emit("done", phase)


if __name__ == "__main__":
    main()
