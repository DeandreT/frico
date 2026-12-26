# SPDX-License-Identifier: MIT
"""Pure guest namespace and ELF closure. Never resolve a guest name on the host."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
import gzip
import hashlib
import io
import re
import stat
import subprocess

from .initramfs import CpioEntry, encode_cpio_newc

MAX_GZIP = 16_416_768
MAX_FILES = 64 << 20
SYSTEMD = "usr/lib/systemd/systemd"
EXECUTOR = "usr/lib/systemd/systemd-executor"
LOADER = "/lib/ld-linux-aarch64.so.1"
LD = "usr/lib/ld-linux-aarch64.so.1"
LD_PIN = "a814ebde7a77b799144a08d790de3d9e7defdaf6df3396131d06e89214d0c3e1"
EXEC_LIBS = {
    "usr/lib/libc.so.6": ("libc.so.6", "/" + LD),
    "usr/lib/libcap.so.2.77": ("libcap.so.2", LOADER),
}
PROGRAMS = {SYSTEMD, EXECUTOR, SYSTEMD + "-shutdown"} | {
    "usr/bin/" + name
    for name in (
        "bash",
        "cat",
        "getconf",
        "head",
        "readlink",
        "sha256sum",
        "sleep",
        "systemctl",
        "uname",
    )
}
BASE = "5e6d5a847fcc8dede8cadf1f3673316a7b56065ecd26dc1dc2ec1293bd43f1ca"
Inspect = Callable[[bytes], str]


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def page(n: int) -> int:
    return (n + 4095) & -4096


def require(ok: bool, why: str) -> None:
    if not ok:
        raise ValueError(why)


def component(s: str) -> bool:
    return (
        s not in (".", "..") and re.fullmatch(r"[a-zA-Z0-9_.+@-]{1,255}", s) is not None
    )


class Guest:
    def __init__(self, entries: Sequence[CpioEntry]) -> None:
        self.nodes: dict[str, CpioEntry] = {}
        self.resident = 0
        require(0 < len(entries) <= 256, "entry count")
        for e in entries:
            parts = e.path.split("/")
            require(
                len(e.path) <= 512
                and all(map(component, parts))
                and e.path not in self.nodes,
                "guest path",
            )
            if len(parts) > 1:
                parent = self.nodes.get(e.path.rpartition("/")[0])
                require(
                    parent is not None and stat.S_ISDIR(parent.mode),
                    "non-directory parent",
                )
            if stat.S_ISREG(e.mode):
                require(not e.mode & 0o6000, "privileged file")
                self.resident += page(len(e.data))
            elif stat.S_ISLNK(e.mode):
                require(0 < len(e.data) <= 512, "link length")
            elif stat.S_ISDIR(e.mode):
                require(not e.data, "directory payload")
            else:
                require(
                    (e.path, e.mode, e.rdev_major, e.rdev_minor, e.data)
                    == ("dev/console", stat.S_IFCHR | 0o600, 5, 1, b""),
                    "unexpected node",
                )
            self.nodes[e.path] = e
        require(self.resident <= MAX_FILES, "resident file limit")
        for e in entries:
            if stat.S_ISLNK(e.mode):
                require(self.resolve(e.path) is not None, f"dangling link {e.path}")

    def resolve(self, path: str) -> str | None:
        # Consume components in order, including '..' AFTER link expansion.
        pending = path.split("/")
        require(all(map(component, pending)), "noncanonical lookup")
        stack: list[str] = []
        hops = 0
        while pending:
            part = pending.pop(0)
            if part == "..":
                require(bool(stack), "guest escape")
                stack.pop()
                continue
            require(component(part), "invalid link component")
            node = self.nodes.get("/".join([*stack, part]))
            if node is None:
                return None
            if stat.S_ISLNK(node.mode):
                hops += 1
                require(hops <= 40, "link cycle")
                target = node.data.decode("ascii")
                if target.startswith("/"):
                    stack.clear()
                    target = target[1:]
                pending = target.split("/") + pending
                require(len(pending) <= 512, "link expansion")
            else:
                require(not pending or stat.S_ISDIR(node.mode), "non-directory lookup")
                stack.append(part)
        return "/".join(stack) or None


@dataclass(frozen=True)
class Elf:
    interp: str | None
    search: tuple[str, ...]
    needed: tuple[str, ...]
    static: bool
    soname: str | None = None
    entry: bool = False
    pie: bool = False


def decode(path: str, data: bytes, inspect: Inspect) -> Elf:
    lines = inspect(data).splitlines()
    require(bool(lines) and lines[0] == sha(data), "ELF digest")
    interp = None
    soname = None
    entry = None
    pie = False
    search: list[str] = []
    needs: list[str] = []
    if lines[1:] == ["static"]:
        return Elf(None, (), (), True)
    for line in lines[1:]:
        tag, _, value = line.partition(" ")
        if tag == "interp":
            require(
                interp is None and value in (LOADER, "/" + LD),
                f"interpreter {value[:96]!r}",
            )
            interp = value
        elif tag == "entry":
            require(entry is None and value in ("yes", "no"), "entry")
            entry = value == "yes"
        elif tag == "pie":
            require(not pie and value == "yes", "PIE")
            pie = True
        elif tag == "soname":
            require(soname is None and component(value), "SONAME")
            soname = value
        elif tag == "need":
            require(component(value), "DT_NEEDED name")
            needs.append(value)
        else:
            require(tag == "run" and not search, "dynamic search")
            for directory in value.split(":"):
                origin = "/" + path.rpartition("/")[0]
                expanded = directory.replace("${ORIGIN}", origin).replace(
                    "$ORIGIN", origin
                )
                require(
                    expanded in ("/usr/lib/systemd", "/usr/lib", "/lib"),
                    "untrusted search path",
                )
                search.append(expanded[1:])
    require(entry is not None, "missing entry metadata")
    assert entry is not None
    return Elf(
        interp, (*search, "lib", "usr/lib"), tuple(needs), False, soname, entry, pie
    )


@dataclass(frozen=True)
class Report:
    archive_sha256: str
    resident: int
    required: tuple[str, ...]
    optional: tuple[str, ...]
    optional_missing: tuple[str, ...]


def closure(root: Guest, elfs: dict[str, Elf], archive_pin: str) -> Report:
    names: dict[str, str] = {}
    for p, elf in elfs.items():
        program = p in PROGRAMS
        executable = program or p in EXEC_LIBS or p == LD
        require(elf.static == (p == "init"), f"static role {p}")
        if executable or elf.static:
            require(root.nodes[p].mode == stat.S_IFREG | 0o755, f"executable mode {p}")
        if elf.static:
            continue
        require(elf.entry == executable and elf.pie == program, f"entry role {p}")
        if program:
            require(bool(elf.interp and elf.needed) and not elf.soname, f"program {p}")
        else:
            require(
                elf.soname is not None and elf.soname not in names,
                f"library SONAME {p}",
            )
            assert elf.soname is not None
            names[elf.soname] = p
            if p in EXEC_LIBS:
                require(
                    (elf.soname, elf.interp) == EXEC_LIBS[p], f"executable library {p}"
                )
            else:
                require(elf.interp is None, f"unexpected interpreter {p}")
        for directory in elf.search:
            target = root.resolve(directory)
            require(
                target is not None
                and target == ("usr/lib" if directory == "lib" else directory)
                and stat.S_ISDIR(root.nodes[target].mode),
                f"search directory {p}",
            )
    require(names.get("ld-linux-aarch64.so.1") == LD, "loader SONAME")
    missing: set[str] = set()

    def process(start: str, mandatory: bool) -> set[str]:
        role = "required" if mandatory else "other"
        require(start in elfs, f"{role} executable {start}")
        loaded: dict[str, str] = {}
        queue = [start]
        if elfs[start].interp:
            queue.append(LD)
            loaded["ld-linux-aarch64.so.1"] = LD
        # List iteration visits all siblings before any of their children.
        for path in queue:
            obj = elfs[path]
            for name in obj.needed:
                if name in loaded:
                    continue
                detail = f"{role} {start}: {path} needs {name}"
                for directory in obj.search:
                    dep = root.resolve(f"{directory}/{name}")
                    if dep is not None:
                        require(names.get(name) == dep, f"wrong SONAME: {detail}")
                        loaded[name] = dep
                        if dep != start:
                            queue.append(dep)
                        break
                else:
                    require(not mandatory, f"missing dependency: {detail}")
                    missing.add(f"{path}: {name}")
        return set(queue)

    required: set[str] = set()
    for start in ("init", SYSTEMD, EXECUTOR):
        required.update(process(start, True))
    visited = required.copy()
    for start in sorted((elfs.keys() & PROGRAMS) - required):
        visited.update(process(start, False))
    for start in sorted(elfs.keys() - visited):
        process(start, False)
    return Report(
        archive_pin,
        root.resident,
        tuple(sorted(required)),
        tuple(sorted(elfs.keys() - required)),
        tuple(sorted(missing)),
    )


def audit(root: Guest, inspect: Inspect, archive_pin: str) -> Report:
    for spelling in (LOADER, "/" + LD):
        require(root.resolve(spelling[1:]) == LD, f"loader alias {spelling}")
    loader = root.nodes[LD]
    require(
        loader.mode == stat.S_IFREG | 0o755 and sha(loader.data) == LD_PIN,
        "loader identity",
    )
    elfs = {}
    for p, e in root.nodes.items():
        if not stat.S_ISREG(e.mode):
            continue
        if not e.data.startswith(b"\x7fELF"):
            require(not e.mode & 0o111, f"unexpected executable {p}")
            continue
        try:
            elfs[p] = decode(p, e.data, inspect)
        except (ValueError, subprocess.SubprocessError) as exc:
            role = (
                "program"
                if p in PROGRAMS
                else "bootstrap"
                if p == "init"
                else "library"
            )
            raise ValueError(f"{role} {p}: {str(exc)[:160]}") from exc
    return closure(root, elfs, archive_pin)


ACCOUNTS = {
    "etc/passwd": (
        b"root:x:0:0::/root:/bin/bash\n",
        b"frico-user:!*:1000:1000:Frico user service proof:/run/frico-user:/usr/bin/false\n",
    ),
    "etc/group": (b"root:x:0:root\n", b"frico-user:!*:1000:\n"),
}


def accounts(base: list[CpioEntry]) -> list[CpioEntry]:
    entries = base.copy()
    for path, (original, addition) in ACCOUNTS.items():
        indexes = [i for i, e in enumerate(entries) if e.path == path]
        require(len(indexes) == 1, f"account count {path}")
        i = indexes[0]
        e = entries[i]
        require(
            e == CpioEntry(path, stat.S_IFREG | 0o644, original),
            f"account identity {path}",
        )
        entries[i] = replace(e, data=original + addition)
    return entries


def assemble(
    base: list[CpioEntry], init: bytes, inspect: Inspect
) -> tuple[bytes, Report]:
    require(sha(encode_cpio_newc(base)) == BASE, "unexpected selected root")
    require(0 < len(init) <= 4 << 20, "bootstrap size")
    entries = [
        *accounts(base),
        CpioEntry("dev/console", stat.S_IFCHR | 0o600, rdev_major=5, rdev_minor=1),
        CpioEntry("init", stat.S_IFREG | 0o755, init),
    ]
    for name in ("etc/systemd", "etc/systemd/system"):
        if not any(e.path == name for e in entries):
            entries.append(CpioEntry(name, stat.S_IFDIR | 0o755))
    for name, data in UNITS.items():
        entries.append(
            CpioEntry("etc/systemd/system/" + name, stat.S_IFREG | 0o644, data.encode())
        )
    root = Guest(entries)
    raw = encode_cpio_newc(entries)
    report = audit(root, inspect, sha(raw))
    buf = io.BytesIO()
    with gzip.GzipFile(
        filename="", mode="wb", fileobj=buf, mtime=0, compresslevel=6
    ) as out:
        out.write(raw)
    result = buf.getvalue()
    require(page(len(result)) <= MAX_GZIP, "ramdisk exceeds XIP envelope")
    return result, report


UNITS = {
    "ram-proof.target": """[Unit]
DefaultDependencies=no
Requires=ram-service.service
After=ram-service.service
""",
    "ram-manager.service": """[Unit]
DefaultDependencies=no
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/init manager
StandardOutput=tty
StandardError=tty
TTYPath=/dev/ttyAMA0
""",
    "ram-service.service": """[Unit]
DefaultDependencies=no
Requires=ram-manager.service
After=ram-manager.service
SuccessAction=poweroff-immediate
[Service]
Type=oneshot
User=1000
Group=1000
NoNewPrivileges=yes
CapabilityBoundingSet=
ExecStart=/init service
StandardInput=tty-force
StandardOutput=tty
StandardError=tty
TTYPath=/dev/ttyAMA0
TimeoutStartSec=30s
""",
}
