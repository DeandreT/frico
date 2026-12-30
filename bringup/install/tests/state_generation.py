# SPDX-License-Identifier: MIT
"""Generated-only Linux OverlayFS migration and rollback exercise."""

from collections.abc import Generator
from contextlib import chdir, contextmanager
import hashlib
import os
from pathlib import Path
import resource
import shutil
import signal
import socket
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
FIFO = USER / ".steam/steam.pipe"
CACHE = STEAM.parent / "config/htmlcache"
RUNTIME = USER / ".config/openxr/1/active_runtime.json"
SELECTION = "/opt/steamvr/steamxr_linuxarm64.json"
SDK_LINKS = {"sdkarm64": "linuxarm64", "binarm64": "steamrtarm64"}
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
        # No reader or writer: a blocking pipe open would hit run's timeout.
        os.mkfifo(root / FIFO, 0o600)
        (root / FIFO).chmod(0o640)
        os.utime(root / FIFO, ns=(1234567890, 2345678901))
        for name, target in SDK_LINKS.items():
            write(root / STEAM.parent / target / "marker", b"original", 1000)
            (root / LINK.parent / name).symlink_to(Path("/") / STEAM.parent / target)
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
    # Installed-trial records bind the original guarded spec. Neither half
    # may be moved, consumed or silently discarded by the migration.
    marker = ".frico-trial-persistence-v1"
    home_trial = volume / "home" / marker
    var_trial = volume / "upper/var" / marker
    prior = StateSpec("a" * 32, verity_digest(old), 32 << 20).encode()
    evidence = f"FRICO_TRIAL_V1 {'b' * 32} {hashlib.sha256(prior).hexdigest()} {'c' * 32}\n".encode()
    for markers in [(home_trial,), (var_trial,), (home_trial, var_trial)]:
        for path in markers:
            write(path, evidence, 1000 if path == home_trial else 0)
        saved = [path.lstat() for path in markers]
        refused()
        for path, info in zip(markers, saved, strict=True):
            assert path.lstat() == info and path.read_bytes() == evidence
            path.unlink()
    var_trial.symlink_to("missing")
    refused()
    assert var_trial.is_symlink()
    var_trial.unlink()
    wifi = volume / "upper" / PROFILE
    wifi.chmod(0o644)
    refused()
    wifi.chmod(0o600)
    os.chown(wifi, 1000, 1000)
    refused()
    os.chown(wifi, 0, 0)
    pipe_profile = wifi.with_name("pipe.nmconnection")
    os.mkfifo(pipe_profile, 0o600)
    refused()
    pipe_profile.unlink()
    network = wifi.parent.parent
    network.rename(volume / "saved")
    network.symlink_to(volume / "saved")
    refused()
    network.unlink()
    (volume / "saved").rename(network)
    bad = volume / "home/unsafe"
    for target in ("../upper", "/tmp/generated-client-socket"):
        bad.symlink_to(target)
        refused()
        bad.unlink()
    # The guest covers the exact exceptions. Similar names and normalized
    # spellings must not admit other external links.
    (volume / RUNTIME.parent).mkdir(parents=True)
    (volume / CACHE).mkdir(parents=True)
    for name, target in (
        (RUNTIME.with_suffix(".bak"), SELECTION),
        (RUNTIME, "/opt/steamvr/steamxr_linux64.json"),
        (RUNTIME, "/opt//steamvr/steamxr_linuxarm64.json"),
        (CACHE / "SingletonSocket.old", "/tmp/generated/SingletonSocket"),
        (CACHE.parent / "SingletonSocket", "/tmp/generated/SingletonSocket"),
        (CACHE / "SingletonSocket", "/tmp/../SingletonSocket"),
        (CACHE / "SingletonSocket", "/tmp/generated/other/SingletonSocket"),
    ):
        link = volume / name
        link.symlink_to(target)
        refused()
        assert os.readlink(link) == target
        link.unlink()
    write(volume / CACHE / "SingletonLock", b"regular", 1000)
    (volume / CACHE.parent / "SingletonCookie").symlink_to("relative")
    bad.hardlink_to(old)
    refused()
    bad.unlink()
    bad.hardlink_to(volume / FIFO)
    refused()
    bad.unlink()
    with chdir(bad.parent), socket.socket(socket.AF_UNIX) as sock:
        sock.bind(bad.name)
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
    assert (fresh / CACHE / "SingletonLock").read_bytes() == b"regular"
    assert os.readlink(fresh / CACHE.parent / "SingletonCookie") == "relative"
    for path in [HOME, STEAM, PAIR, LINK, FIFO, USER, "upper" / PROFILE, "upper" / VAR]:
        a, b = (volume / path).lstat(), (fresh / path).lstat()
        assert a.st_ino != b.st_ino
        assert (a.st_mode, a.st_uid, a.st_gid, a.st_mtime_ns) == (
            b.st_mode,
            b.st_uid,
            b.st_gid,
            b.st_mtime_ns,
        )
    pipe = (fresh / FIFO).lstat()
    assert (fresh / FIFO).is_fifo() and pipe.st_nlink == 1
    assert pipe.st_atime_ns == (volume / FIFO).lstat().st_atime_ns
    assert (fresh / LINK).readlink() == Path("../.local/share/Steam")
    for name, target in SDK_LINKS.items():
        link = fresh / LINK.parent / name
        assert link.readlink() == Path("../../steamos/.local/share/Steam") / target
        assert (link / "marker").samefile(fresh / STEAM.parent / target / "marker")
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
        assert (root / FIFO).is_fifo()
        (root / FIFO).unlink()
        for name in SDK_LINKS:
            (root / LINK.parent / name / "marker").write_bytes(b"updated")
        for path in (PROFILE, HOME, VAR, PAIR, LINK / "marker"):
            (root / path).write_bytes(b"changed")
    assert originals() == before
    with boot(base, volume, "old") as root:
        assert (root / FIFO).is_fifo() and (root / FIFO).lstat().st_nlink == 1
        assert (root / HOME).read_bytes() == b"home:generated"
        assert (root / VAR).read_bytes() == b"var:generated"
        assert (root / STEAM).read_bytes() == b"client"
        for name, target in SDK_LINKS.items():
            assert (root / LINK.parent / name).readlink() == Path(
                "/"
            ) / STEAM.parent / target
            assert (root / STEAM.parent / target / "marker").read_bytes() == b"original"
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
