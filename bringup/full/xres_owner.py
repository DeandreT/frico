# SPDX-License-Identifier: MIT
"""Linux-only private Xvfb control. Never use the caller's display."""

from collections.abc import Generator
from contextlib import chdir, contextmanager
from dataclasses import dataclass, replace
import os
from pathlib import Path
import re
import select
import struct
import subprocess as sp
import tempfile
import time


def require(condition: object, reason: str) -> None:
    if not condition:
        raise RuntimeError(reason)


@dataclass(frozen=True)
class Lifetime:
    child: sp.Popen[bytes]
    start: int


def live(child: sp.Popen[bytes]) -> Lifetime:
    # Only inspect children we launched. A new Popen is a new generation
    # even if Linux recycles the PID within one start-time tick.
    require(child.poll() is None, "child exited")
    stat = Path(f"/proc/{child.pid}/stat").read_bytes().rsplit(b") ", 1)[1].split()
    require(stat[0] not in (b"Z", b"X") and child.poll() is None, "lost child")
    return Lifetime(child, int(stat[19]))


@dataclass(frozen=True)
class Resource:
    server: Lifetime
    client: Lifetime
    xid: int
    slot: int


def attributed(before: Resource, after: Resource | None, pid: int | None) -> bool:
    return before == after and pid == before.client.child.pid


def line(fd: int, pattern: bytes, *, one_shot: bool = False) -> bytes:
    deadline = time.monotonic() + 10
    data = b""
    while True:
        left = deadline - time.monotonic()
        require(left > 0 and select.select([fd], [], [], left)[0], "response timeout")
        chunk = os.read(fd, 129 - len(data))
        if not chunk:
            require(one_shot and data.endswith(b"\n"), "incomplete response")
            return data
        data += chunk
        require(len(data) <= 128, "excess response")
        if b"\n" in data:
            require(re.fullmatch(pattern + rb"\n", data), "malformed response")
            if not one_shot:
                return data
            # Xvfb closes displayfd after writing the number and newline.


def display_number(fd: int) -> int:
    assigned = int(line(fd, rb"(?:0|[1-9][0-9]{0,4})", one_shot=True))
    require(assigned <= 65535, "invalid display number")
    return assigned


def send(child: sp.Popen[bytes], *args: int) -> None:
    if child.stdin is None:
        raise RuntimeError("missing actor pipe")
    child.stdin.write((" ".join(map(str, args)) + "\n").encode())
    child.stdin.flush()


@contextmanager
def process(
    argv: list[str], env: dict[str, str], fds: tuple[int, ...] = ()
) -> Generator[sp.Popen[bytes], None, None]:
    with sp.Popen(argv, stdin=sp.PIPE, stdout=sp.PIPE, env=env, pass_fds=fds) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except sp.TimeoutExpired:
                    child.kill()
                    child.wait()
                    raise


@contextmanager
def server(
    env: dict[str, str], number: int | None
) -> Generator[tuple[sp.Popen[bytes], int], None, None]:
    # Xvfb selects the first free number. Require that exact number on reuse.
    read, write = os.pipe()
    with os.fdopen(read, "rb") as ready, os.fdopen(write, "wb") as notify:
        argv = [
            "Xvfb",
            "-displayfd",
            str(write),
            "-auth",
            str(Path.cwd() / "authority"),
            "-noreset",
            "-nolisten",
            "tcp",
            "-screen",
            "0",
            "160x120x24",
        ]
        if number is not None:
            argv.append(f":{number}")
        with process(argv, env, (write,)) as child:
            notify.close()
            assigned = display_number(ready.fileno())
            require(number is None or assigned == number, "display changed")
            yield child, assigned


def exercise(env: dict[str, str]) -> None:
    with process(["./actor"], env) as client:
        if client.stdout is None:
            raise RuntimeError("missing client output")
        output = client.stdout.fileno()
        original = live(client)
        number = None
        previous = None
        for epoch in (0, 1):
            with server(env, number) as (x, number):
                before = live(x)
                require(live(client) == original, "client changed")
                send(client, number, x.pid, 0, 0)
                xid, slot = map(
                    int, line(output, rb"[1-9][0-9]{0,9} [0-9]{1,10}").split()
                )
                resource = Resource(before, original, xid, slot)
                with process(["./actor"], env) as observer:
                    reply, _ = observer.communicate(
                        f"{number} {x.pid} {xid} {slot}\n".encode(), timeout=10
                    )
                    require(observer.returncode == 0, "observer failed")
                    owner = int(reply)
                    require(owner != observer.pid, "observer mistaken for client")
                after = Resource(live(x), live(client), xid, slot)
                require(attributed(resource, after, owner), "missing owner proof")
                for gap in (
                    None,
                    replace(after, xid=xid + 1),
                    replace(after, slot=slot + 1),
                    replace(after, client=replace(original, start=original.start + 1)),
                ):
                    require(
                        not attributed(resource, gap, owner), "accepted stale identity"
                    )
                require(not attributed(resource, after, None), "accepted missing PID")
                if previous is not None:
                    # Even identical client, XID and slot cannot bridge servers.
                    stale = replace(after, server=previous.server)
                    require(not attributed(stale, after, owner), "accepted old server")
                    print(
                        "same number; fresh owner; XID reused:",
                        previous.xid == xid,
                        "slot reused:",
                        previous.slot == slot,
                    )
                previous = resource
                if epoch == 1:
                    send(client, 0)
                    require(client.wait(timeout=5) == 0, "final client check failed")
            require(x.returncode == 0, "unclean Xvfb exit")
            if epoch == 0:
                send(client, 1)
                require(
                    line(output, b"hangup") == b"hangup\n" and live(client) == original,
                    "missing original transport hangup",
                )
        print(
            "XRes 1.2: both owners verified; observer distinct; destroyed windows absent; "
            "client survived original hangup; incomplete and stale joins rejected"
        )


def isolation() -> tuple[int, int, int]:
    return (
        os.stat("/proc/self/ns/mnt").st_ino,
        os.stat("/proc/self/ns/net").st_ino,
        os.stat("/tmp").st_dev,
    )


def isolated(parent: tuple[int, int, int]) -> None:
    require(
        all(a != b for a, b in zip(parent, isolation(), strict=True))
        and not os.listdir("/tmp"),
        "missing private display namespaces",
    )
    exercise(dict(os.environ))


def main() -> None:
    source = Path(__file__).with_suffix(".c").resolve()
    with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as tmp:
        env = {"PATH": "/usr/bin", "HOME": tmp, "TMPDIR": tmp, "LC_ALL": "C"}
        with chdir(tmp):
            sp.run(
                [
                    "cc",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    str(source),
                    "-o",
                    "actor",
                    "-lxcb-res",
                    "-lxcb",
                ],
                check=True,
                env=env,
                timeout=30,
            )
            cookie = os.urandom(16)
            Path("cookie").write_bytes(cookie)
            # FamilyWild, empty address/number, fresh fixture-only cookie.
            Path("authority").write_bytes(
                struct.pack(
                    ">HHHH18sH16s", 65535, 0, 0, 18, b"MIT-MAGIC-COOKIE-1", 16, cookie
                )
            )
            # Keep both generations in the same private filesystem and
            # abstract socket namespaces. No direct host-display fallback.
            sp.run(
                [
                    "bwrap",
                    "--unshare-user",
                    "--unshare-net",
                    "--unshare-pid",
                    "--ro-bind",
                    "/",
                    "/",
                    "--dev",
                    "/dev",
                    "--proc",
                    "/proc",
                    "--tmpfs",
                    "/tmp",
                    "--chdir",
                    tmp,
                    "--",
                    "python3",
                    "-IB",
                    "-c",
                    "import runpy,sys; runpy.run_path(sys.argv[1])['isolated'](tuple(map(int,sys.argv[2:])))",
                    str(source.with_suffix(".py")),
                    *map(str, isolation()),
                ],
                check=True,
                env={**env, "TMPDIR": "/tmp", "HOME": "/tmp"},
                timeout=90,
            )


if __name__ == "__main__":
    main()
