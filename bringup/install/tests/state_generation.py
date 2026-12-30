# SPDX-License-Identifier: MIT
"""Generated-only Linux OverlayFS migration and rollback exercise."""

from collections.abc import Generator
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import resource
import shutil
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory

from state_spec import StateSpec
from storage import verity_digest

PROFILE = Path("etc/NetworkManager/system-connections/example.nmconnection")
VAR = Path("var/lib/frico-recovery")
HOME = Path("home/frico-recovery")
USER = Path("home/steamos")
STEAM = USER / ".local/share/Steam/marker"
PAIR = USER / ".local/share/pico4/paired-controllers"
LINK = USER / ".steam/root"
UNIT = Path("etc/systemd/system/home.mount")


def write(path: Path, data: bytes, uid: int = 0) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    os.chown(path, uid, uid)
    path.chmod(0o600)


@contextmanager
def boot(base: Path, state: Path, version: str) -> Generator[Path, None, None]:
    root = base / "merged"
    bridge = base / "bridge"
    lower = base / version
    opts = (
        f"lowerdir={lower}/private:{lower}/board:{lower}/system,"
        f"upperdir={state}/upper,workdir={state}/work,index=off,metacopy=off,userxattr"
    )
    subprocess.run(["mount", "-t", "overlay", "-o", opts, "overlay", root], check=True)
    try:
        subprocess.run(["mount", "--bind", state / "home", bridge], check=True)
        try:
            subprocess.run(["mount", "--bind", bridge, root / "home"], check=True)
            try:
                yield root
            finally:
                subprocess.run(["umount", root / "home"], check=True)
        finally:
            subprocess.run(["umount", bridge], check=True)
    finally:
        subprocess.run(["umount", root], check=True)


def interrupt() -> None:
    signal.signal(signal.SIGXFSZ, signal.SIG_DFL)
    resource.setrlimit(resource.RLIMIT_FSIZE, (4096, 4096))


def exercise(exe: Path, base: Path) -> None:
    volume = base / "volume"
    for name in ("merged", "bridge", "volume/upper", "volume/work", "volume/home"):
        (base / name).mkdir(parents=True)
    for version in ("old", "new"):
        lower = base / version
        (lower / "board").mkdir(parents=True)
        (lower / "system/home").mkdir(parents=True)
        write(lower / "private" / UNIT, version.encode())
        write(lower / "system/usr/bin/helper", version.encode())
        write(lower / "system/etc/removed", version.encode())
    old = volume / "frame.btrfs"
    write(old, b"A" * 8192)
    payload = base / "payload"
    write(payload, b"B" * 8192)
    digest = verity_digest(payload)
    assert digest != hashlib.sha256(payload.read_bytes()).hexdigest()
    spec = StateSpec("a" * 32, digest, 32 << 20).encode()
    frame = volume / f"frame-{digest}.btrfs"
    fresh = volume / f"state-{digest}"
    partial = volume / f".state-{digest}.partial"
    with boot(base, volume, "old") as root:
        write(root / HOME, b"home:generated", 1000)
        write(root / VAR, b"var:generated")
        write(root / PROFILE, b"[connection]\nid=example\n")
        write(root / STEAM, b"client", 1000)
        write(root / PAIR, b"controllers", 1000)
        (root / LINK).parent.mkdir()
        (root / LINK).symlink_to("../.local/share/Steam")
        for entry in [root / USER, *(root / USER).rglob("*")]:
            os.lchown(entry, 1000, 1000)
        os.setxattr(root / STEAM, "user.fixture", b"generated")
        (root / UNIT).chmod(0o644)
        (root / "usr/bin/helper").chmod(0o755)
        (root / "etc/removed").unlink()
        write(root / "var/lib/obsolete", b"v1")
    write(volume / "work/unused", b"old work")

    def run(
        raw: bytes = spec, *, kill: bool = False
    ) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            [exe],
            cwd=volume,
            input=raw,
            capture_output=True,
            timeout=15,
            preexec_fn=interrupt if kill else None,
            check=False,
        )

    def refused(raw: bytes = spec) -> None:
        assert run(raw).returncode == 1
        assert not fresh.exists() and not partial.exists()

    refused()  # missing measured root
    frame.symlink_to("frame.btrfs")
    refused()
    frame.unlink()
    payload.rename(frame)
    refused(spec.replace(digest.encode(), digest.upper().encode()))
    refused(StateSpec("a" * 32, digest).encode())
    wifi = volume / "upper" / PROFILE
    wifi.chmod(0o644)
    refused()
    wifi.chmod(0o600)
    os.chown(wifi, 1000, 1000)
    refused()
    os.chown(wifi, 0, 0)
    network = wifi.parent.parent
    network.rename(volume / "saved")
    network.symlink_to(volume / "saved")
    refused()
    network.unlink()
    (volume / "saved").rename(network)
    bad = volume / "home/unsafe"
    bad.symlink_to("../upper")
    refused()
    bad.unlink()
    bad.hardlink_to(old)
    refused()
    bad.unlink()
    os.mkfifo(bad)
    refused()
    bad.unlink()
    fresh.mkdir()
    inode = fresh.stat().st_ino
    assert run().returncode == 1 and fresh.stat().st_ino == inode
    fresh.rmdir()
    large = volume / USER / "large"
    write(large, bytes(2 << 20), 1000)

    def originals() -> dict[Path, tuple[int, int, int, int, int, int]]:
        return {
            path: (s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_size, s.st_ctime_ns)
            for name in ("upper", "work", "home", "frame.btrfs", frame.name)
            for path in [volume / name, *(volume / name).rglob("*")]
            for s in [path.lstat()]
        }

    before = originals()
    assert run(kill=True).returncode == -signal.SIGXFSZ
    assert partial.is_dir() and not fresh.exists()
    assert run().returncode == 1 and partial.is_dir() and not fresh.exists()
    shutil.rmtree(partial)  # only this fixture's stopped child owned it
    filler = base / "fill"
    with filler.open("xb") as f:
        os.posix_fallocate(f.fileno(), 0, shutil.disk_usage(base).free - (256 << 10))
        failure = run()
        assert failure.returncode == 1 and b"StorageFull" in failure.stderr, (
            failure.stderr
        )
        assert not fresh.exists() and not partial.exists()
    filler.unlink()
    result = run()
    assert result.returncode == 0, result.stderr
    assert not any((fresh / "work").iterdir())
    assert (volume / "work/unused").read_bytes() == b"old work"
    assert run().returncode == 1 and not partial.exists()
    assert originals() == before
    for path in [HOME, STEAM, PAIR, LINK, USER, "upper" / PROFILE, "upper" / VAR]:
        a, b = (volume / path).lstat(), (fresh / path).lstat()
        assert a.st_ino != b.st_ino
        assert (a.st_mode, a.st_uid, a.st_gid, a.st_mtime_ns) == (
            b.st_mode,
            b.st_uid,
            b.st_gid,
            b.st_mtime_ns,
        )
    assert (fresh / LINK).readlink() == Path("../.local/share/Steam")
    assert os.getxattr(fresh / STEAM, "user.fixture") == b"generated"
    with boot(base, fresh, "new") as root:
        for path in (UNIT, Path("usr/bin/helper"), Path("etc/removed")):
            assert (root / path).read_bytes() == b"new"
        assert not (root / "var/lib/obsolete").exists()
        assert (root / PROFILE).read_bytes() == wifi.read_bytes()
        assert (root / HOME).read_bytes() == b"home:generated"
        assert (root / VAR).read_bytes() == b"var:generated"
        assert (root / LINK / "marker").read_bytes() == b"client"
        assert (root / PAIR).read_bytes() == b"controllers"
        for path in (PROFILE, HOME, VAR, PAIR, LINK / "marker"):
            (root / path).write_bytes(b"changed")
    assert originals() == before
    with boot(base, volume, "old") as root:
        assert (root / HOME).read_bytes() == b"home:generated"
        assert (root / VAR).read_bytes() == b"var:generated"
        assert (root / STEAM).read_bytes() == b"client"
        assert (root / PAIR).read_bytes() == b"controllers"
        assert (root / PROFILE).read_bytes() == b"[connection]\nid=example\n"
        assert (root / UNIT).read_bytes() == b"old"
        assert not (root / "etc/removed").exists()
    assert old.read_bytes() == b"A" * 8192 and frame.read_bytes() == b"B" * 8192


if __name__ == "__main__":
    if (
        not __debug__
        or os.getuid() != 0
        or Path("/proc/self/uid_map").read_text().split()[1] == "0"
    ):
        raise RuntimeError("requires assertions and isolated user namespace")
    with TemporaryDirectory() as tmp:
        subprocess.run(
            ["mount", "-t", "tmpfs", "-o", "noatime,size=16m", "tmpfs", tmp], check=True
        )
        try:
            exercise(Path(sys.argv[1]).resolve(strict=True), Path(tmp))
        finally:
            subprocess.run(["umount", tmp], check=True)
    print("Generated state migration and rollback passed")
