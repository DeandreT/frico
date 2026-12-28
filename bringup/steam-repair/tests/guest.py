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
PENDING = CLIENT.parent / ".frico-steam-repair/pending"
HELPER = Path("/usr/libexec/frico/steam-repair")
RUNTIME = Path("/run/user/1000/frico-steam-repair")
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


def inspect(
    label: str, members: list[list[str]], *, adapted: bool = False
) -> list[int]:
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
    emit(
        label,
        MARKER.is_file(),
        len(errors),
        errors[:20],
        intact,
        backups,
        eligible,
        PENDING.is_file(),
    )
    if adapted:
        assert intact == list(CANARIES) and not backups and eligible
    return errors


def health(arg: str, target: Path | None = None) -> None:
    with (TEMP / "output").open("w+b") as out:
        with subprocess.Popen(
            [HELPER if arg == "prepare" else SCRIPTS / "steam-health-check", arg],
            stdout=out,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        ) as proc:
            size = target.stat().st_size if target else 0
            if target:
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
        b"Attempting to reset unpacked" in output
        or b"Frico: unpacking Steam repair" in output,
        b"Failed to reset" in output,
    )
    assert code == (-signal.SIGKILL if target else 0)
    if arg == "prepare":
        assert output.count(b"Frico: unpacking Steam repair") == 1
        assert output.count(b"Frico: Steam repair complete") == int(target is None)
    elif HELPER.exists():
        assert (
            b"Attempting to reset unpacked" not in output
            and b"Frico: unpacking" not in output
        )
    if target:
        assert 0 < target.stat().st_size < size


def state(marker: bool, pending: bool) -> None:
    for path, expected in ((MARKER, marker), (PENDING, pending)):
        assert not path.is_symlink()
        assert path.is_file() if expected else not path.exists()
    for name, path in CANARIES.items():
        assert not path.is_symlink() and path.read_bytes() == name.encode()


def unit_control(blocked: bool, target: Path) -> None:
    # Never dispatch the launcher unless the whole disposable home is noexec.
    for path in (CLIENT / "RUNSTEAM.sh", CLIENT / "steamrtarm64/steam"):
        assert os.statvfs(path).f_flag & os.ST_NOEXEC and not os.access(path, os.X_OK)
    command = ["systemctl", "--user"]

    def show(prop: str) -> str:
        return subprocess.check_output(
            [*command, "show", "steam.service", "--value", "-p", prop], text=True
        ).strip()

    pre = show("ExecStartPre")
    assert pre.index("steam-health-check --track-started") < pre.index(
        "steam-repair prepare"
    )
    assert "steam-repair launch /usr/share/deckard/select_steam.sh RUNSTEAM.sh" in show(
        "ExecStart"
    )
    assert show("Restart") == "no" and show("TimeoutStopUSec") == "20s"
    emit("effective", show("TimeoutStartUSec"), show("TimeoutStopUSec"))
    assert not list(RUNTIME.glob("pid-*"))
    before = target.stat()
    comm = Path("/proc/self/comm")
    if blocked:
        comm.write_text("steam")
    try:
        result = subprocess.run(
            [*command, "start", "steam.service"], check=False, capture_output=True
        )
        deadline = time.monotonic() + 60
        while (
            show("ActiveState") not in ("failed", "inactive")
            and time.monotonic() < deadline
        ):
            time.sleep(0.5)
        output = (TEMP / "unit-output").read_bytes()
        pid = show("ExecMainPID")
        registered = bool(list(RUNTIME.glob(f"pid-{pid}-*")))
        refused = (
            b"select_steam.sh" in output
            and b"RUNSTEAM.sh" in output
            and b"Permission denied" in output
        )
        deferred = b"Steam still running; repair deferred" in output
        emit(
            "unit",
            result.returncode,
            show("ActiveState"),
            show("ExecMainStatus"),
            registered,
            refused,
            deferred,
            output.count(b"Frico: unpacking"),
        )
        assert show("ActiveState") == "failed" and b"Frico: unpacking" not in output
        if blocked:
            assert (
                result.returncode
                and deferred
                and pid == "0"
                and not list(RUNTIME.glob("pid-*"))
            )
        else:
            assert (
                not result.returncode
                and registered
                and refused
                and show("ExecMainStatus") == "126"
            )
            assert b"Frico: Steam repair requested" not in output
        assert before.st_ctime_ns == target.stat().st_ctime_ns
    finally:
        if blocked:
            comm.write_text("python3")


def replay(phase: str, members: list[list[str]], index: int) -> None:
    target = CLIENT / members[index][0]
    partial = phase in ("recover", "blocked")
    expected = [*range(1242, 1251), 1272]
    assert index == 1272 and all(members[i][1] == "link" for i in expected[:-1])
    assert inspect("cold", members, adapted=True) == (expected if partial else [])
    state(not partial, partial)
    if phase in ("admit", "blocked"):
        unit_control(partial, target)
        state(not partial, partial)
        assert inspect("post-unit", members, adapted=True) == (
            expected if partial else []
        )
        return
    assert not os.statvfs(CLIENT).f_flag & os.ST_NOEXEC
    for name in ("config", "logs"):
        (CLIENT / name).mkdir(exist_ok=True)
    subprocess.run([SCRIPTS / "steamvr_first_init.sh"], check=True, capture_output=True)
    assert (HOME / ".config/openvr/openvrpaths.vrpath").is_file()
    if phase == "lost-marker":
        MARKER.unlink()
        state(False, False)
    elif not partial:
        health("--repair-now")
        state(True, True)
        health("--repair-now")
        state(True, True)
    health("--track-started")
    state(not partial and phase != "lost-marker", True)
    if phase == "break-replay":
        health("prepare", target)
        state(False, True)
        assert inspect("interrupted", members, adapted=True) == expected
    else:
        health("prepare")
        state(True, False)
        assert not inspect("recovered", members, adapted=True)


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
    if str(HELPER) in pins:
        replay(phase, members, index)
    elif phase == "seed":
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
