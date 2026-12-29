# SPDX-License-Identifier: MIT
"""Generated six-LUN observations only. No external storage or recovery action."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from unittest.mock import patch
import uuid

from guard_guest import ARMED
from installed_guest import require, vm
from installer import BLOCK, inspected_plan, sha
from interrupted_guest import PAGE, SIZE, disks
from lun_guest import MIB, ROLES, archive
import preserve
from provision import file_hash
import receive
from restore import restore_plan
from state_spec import GUARD, StateSpec, parse
from storage import verity_digest
from test_prefix import pair, wrap_fixture
import verify_backup

END = SIZE - PAGE
CUT = 2 * BLOCK
TOTAL = SIZE + 1_908_736
IMAGES = Path("images")
SAVED = Path("preserved")
DATA = SAVED / "userdata.img"
FRAME = Path("seed/frame.btrfs")
SCRIPT = Path(__file__).resolve()
NAMES = (*ROLES[:-1], "other")


def digest(data: bytes) -> str:
    return sha256(data).hexdigest()


def save(name: str, fields: dict[str, str]) -> None:
    with Path(name).open("x") as out:
        json.dump(fields, out, sort_keys=True)


def load(name: str) -> dict[str, str]:
    fields = json.loads(Path(name).read_bytes())
    if not isinstance(fields, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in fields.items()
    ):
        raise ValueError("invalid generated record")
    return {str(k): str(v) for k, v in fields.items()}


def capture(geometry: bytes, original: bytes) -> None:
    # Feed decoded generated records through the ordinary capture writers.
    frames = [geometry, b"images"]
    for role in receive.LIMITS:
        data = bytes([160 + ROLES.index(role)]) * (2 * MIB)
        if role == "boot":
            data = b"ANDROID!" + data[8:]
        frames.extend((data[:MIB], data[MIB:], sha(data)))
    frames.append(b"complete")
    reader, writer = os.pipe()
    try:
        with (
            patch.object(receive, "load_recipient", return_value=None),
            patch.object(receive, "_records", return_value=iter(frames).__next__),
        ):
            receive.receive(writer, Path.cwd())
    finally:
        os.close(reader)
        os.close(writer)
    chunks = (original[i : i + MIB] for i in range(0, TOTAL, MIB))
    records = iter((geometry, b"userdata", *chunks, sha(original), b"complete"))
    preserve.preserve(Path.cwd(), geometry, records.__next__)
    save(
        "capture",
        {
            "installed": digest((IMAGES / "installed.json").read_bytes()),
            "manifest": digest((SAVED / "manifest.json").read_bytes()),
            "geometry": digest(geometry),
        },
    )


def prepare_pair() -> bytes:
    geometry = "".join(
        f"sd{chr(97 + i)} 1 2048 {(TOTAL if not i else 2 * MIB) // 512} {role}\n"
        for i, role in enumerate(NAMES)
    ).encode()
    original = b"A" * BLOCK + bytes(BLOCK) + b"B" * (SIZE - CUT) + b"T" * (TOTAL - SIZE)
    capture(geometry, original)
    pair(Path.cwd(), True)
    identity = Path("state.spec").read_text().splitlines()[0]
    spec = StateSpec(identity, verity_digest(FRAME), SIZE).encode()
    Path("state.spec").write_bytes(spec)
    wrap_fixture(Path.cwd(), spec)
    return spec


def setup() -> None:
    spec = prepare_pair()
    geometry = (IMAGES / "geometry.txt").read_bytes()
    identity = parse(spec).identity
    final = inspected_plan(
        Path.cwd(), FRAME, IMAGES / "geometry.txt", True, state_spec_sha256=digest(spec)
    )
    # Model a retained installation record, never a data delivery receipt.
    save("install", {"spec": digest(spec), "final": digest(final)})
    Path("used").write_bytes(Path("state.ext4").read_bytes())
    Path("witness").write_bytes(os.urandom(PAGE))
    subprocess.run(["debugfs", "-w", "-R", "write witness /used", "used"], check=True)
    require(
        subprocess.check_output(["debugfs", "-R", "cat /used", "used"])
        == Path("witness").read_bytes(),
        "used ext4 witness",
    )
    used = Path("used").read_bytes()
    require(
        used[END:] == GUARD and used[1128:1144] == bytes.fromhex(identity), "used state"
    )
    # Fictional independent target witness on the unrelated sixth LUN.
    marker = os.urandom(2 * MIB)
    Path("marker").write_bytes(marker)
    save("target", {"other": digest(marker), "geometry": digest(geometry)})
    save(
        "operation",
        {
            "id": uuid.uuid4().hex,
            "survivor": digest(used[CUT:END]),
            "cut": str(CUT),
            **{
                name: digest(Path(name).read_bytes())
                for name in ("install", "capture", "target")
            },
        },
    )
    Path("retained.pin").write_text(digest(Path("operation").read_bytes()))
    for p in Path.cwd().rglob("*"):
        if p.is_file():
            p.chmod(0o400)
            with p.open("rb") as f:
                os.fsync(f.fileno())
    for directory in (IMAGES, SAVED, FRAME.parent, Path.cwd()):
        fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def paired() -> bytes:
    image = Path("boot.img").read_bytes()
    return image + (IMAGES / "boot.img").read_bytes()[len(image) :]


def generate(case: str) -> None:
    original = DATA.read_bytes()
    used = Path("used").read_bytes()
    data = original
    if case in ("cut", "displaced", "drift"):
        page = GUARD if case == "displaced" else ARMED
        data = original[:CUT] + used[CUT:END] + page + original[SIZE:]
        if case == "drift":
            data = data[:CUT] + bytes([data[CUT] ^ 1]) + data[CUT + 1 :]
    elif case == "lost-arm":
        data = original[:512] + used[512:] + original[SIZE:]
    elif case == "torn":
        data = original[:END] + ARMED[:512] + original[END + 512 :]
    elif case == "last":
        data = original[:-1] + b"?"
    # disks() appends a nonzero MiB. Preserve the exact fractional remainder.
    paths = disks(Path.cwd(), data[:-MIB])
    for i, path in enumerate(paths):
        with path.open("r+b") as disk:
            disk.seek(MIB)
            if i == 0:
                disk.write(data)
            elif ROLES[i] == "boot":
                boot = paired()
                if case == "mixed":
                    boot = (IMAGES / "boot.img").read_bytes()[:PAGE] + boot[PAGE:]
                elif case == "padding":
                    boot = boot[:-1] + b"?"
                disk.write(boot)
            elif ROLES[i] == "bootbak":
                disk.write(
                    Path("marker").read_bytes() if case != "target" else bytes(2 * MIB)
                )
            elif case == "companion" and ROLES[i] == "dtbo":
                disk.write(b"?")
            disk.flush()
            os.fsync(disk.fileno())
        path.chmod(0o400)


def evidence(observed: dict[str, str]) -> dict[str, str]:
    op = load("operation")
    require(
        digest(Path("operation").read_bytes()) == Path("retained.pin").read_text(),
        "operation",
    )
    for name in ("install", "capture", "target"):
        require(digest(Path(name).read_bytes()) == op[name], name)
    pins = load("capture")
    install = load("install")
    with patch.object(preserve, "CAPACITY", TOTAL):
        verify_backup.verify(
            IMAGES,
            SAVED,
            installed_sha256=pins["installed"],
            manifest_sha256=pins["manifest"],
            geometry_sha256=pins["geometry"],
        )
    restore_plan(
        IMAGES,
        pins["installed"],
        Path.cwd(),
        install["final"],
        state_spec_sha256=install["spec"],
        root=FRAME,
    )
    target = load("target")
    require(observed["geometry"] == pins["geometry"] == target["geometry"], "layout")
    require(observed["other"] == target["other"], "target witness")
    require(observed["boot"] == digest(paired()), "paired boot")
    for role in ("recovery", "dtbo", "vbmeta"):
        require(observed[role] == digest((IMAGES / f"{role}.img").read_bytes()), role)
    return op


def classify(observed: dict[str, str]) -> str:
    op = evidence(observed)
    require(not Path("data.receipt").exists(), "unexpected receipt")
    original = DATA.read_bytes()
    identity = parse(Path("state.spec").read_bytes()).identity
    require(
        original[1080:1082] != b"\x53\xef"
        and original[1128:1144] != bytes.fromhex(identity),
        "ambiguous original",
    )
    if observed["header"] != digest(original[1024:1144]):
        if observed["identity"] == digest(bytes.fromhex(identity)) and observed[
            "page"
        ] == digest(GUARD):
            return "unknown:surviving header"
        return "unknown:header"
    if observed["tail"] != digest(original[SIZE:]):
        return "unknown:tail"
    if observed["userdata"] == digest(original):
        require(observed["page"] == digest(original[END:SIZE]), "page conflict")
        return "complete bytes; no receipt"
    if observed["page"] == digest(GUARD):
        return "unknown:lost exclusion"
    if observed["page"] != digest(ARMED):
        return "unknown:torn page"
    if (
        op["cut"] == str(CUT)
        and observed["restored"] == digest(original[:CUT])
        and observed["survivor"] == op["survivor"]
    ):
        return "exact interrupted"
    return "unknown:body"


def observe(kernel: Path, helper: Path) -> None:
    paths = [Path(f"lun{i}.raw") for i in range(6)]

    def hashes() -> list[str]:
        return [file_hash(path) for path in paths]

    before = hashes()
    init = Path.cwd() / "reader.gz"
    init.write_bytes(archive(kernel, helper))
    args = vm(kernel, paths, init, "")
    args = [arg + ",readonly=on" if arg.startswith("if=none,") else arg for arg in args]
    args[args.index("-serial") + 1] = "file:console"
    result = subprocess.run(
        [*args, "-qmp", "stdio"],
        check=False,
        input=b'{"execute":"qmp_capabilities"}\n',
        stdout=subprocess.PIPE,
        timeout=120,
    )
    require(hashes() == before, "closed backing changed")
    result.check_returncode()
    stops = [
        e["data"]
        for line in result.stdout.splitlines()
        if (e := json.loads(line)).get("event") == "SHUTDOWN"
    ]
    log = Path("console").read_text(errors="replace")
    require(
        stops == [{"guest": True, "reason": "guest-shutdown"}]
        and log.count("MULTILUN_PASS") == 1
        and log.count("READ_ONLY 6") == 1,
        log[-1200:],
    )
    (boot_id,) = re.findall(r"^READ_BOOT ([a-f0-9-]+)$", log, re.MULTILINE)
    records = re.findall(r"^READ_HASH (\w+) ([a-f0-9]{64})$", log, re.MULTILINE)
    require(len(records) == len(dict(records)) == 13, "measurement set")
    save("observation", dict(records))
    print(uuid.UUID(boot_id))


def child(phase: str, *args: str) -> str:
    return subprocess.check_output(
        [sys.executable, "-B", str(SCRIPT), phase, *args], text=True, close_fds=True
    ).strip()


def exercise(kernel: Path, helper: Path) -> None:
    require(
        TOTAL % BLOCK == preserve.CAPACITY % BLOCK == 1_908_736
        and TOTAL % MIB == preserve.CAPACITY % MIB == 860_160,
        "scaled remainder",
    )
    child("setup")
    boots: set[str] = set()
    for case, expected in {
        "complete": "complete bytes; no receipt",
        "cut": "exact interrupted",
        "lost-arm": "unknown:surviving header",
        "displaced": "unknown:lost exclusion",
        "drift": "unknown:body",
        "mixed": "unknown:paired boot",
        "padding": "unknown:paired boot",
        "target": "unknown:target witness",
        "companion": "unknown:dtbo",
        "torn": "unknown:torn page",
        "last": "unknown:tail",
    }.items():
        child("generate", case)
        boot = child("observe", str(kernel), str(helper))
        require(boot not in boots, "reused guest")
        boots.add(boot)
        actual = child("classify")
        require(actual == expected, f"{case}: {actual}")
        print(case, actual, flush=True)
        if case == "complete":
            for path, reason in [
                (Path("operation"), "operation"),
                (Path("install"), "install"),
                (DATA, "capture metadata mismatch"),
            ]:
                retained = Path("withheld")
                path.rename(retained)
                if path == DATA:
                    path.write_bytes(retained.read_bytes()[:-1] + b"?")
                else:
                    fields = load("withheld")
                    if path.name == "operation":
                        fields["id"] = uuid.uuid4().hex
                    else:
                        fields["final"] = "0" * 64
                    save(path.name, fields)
                path.chmod(0o400)
                actual = child("classify")
                require(actual == "unknown:" + reason, actual)
                print(path.name, actual, flush=True)
                retained.replace(path)
            require(child("classify") == expected, "original evidence")
        for path in [
            *Path.cwd().glob("lun*.raw"),
            Path("console"),
            Path("reader.gz"),
            Path("observation"),
        ]:
            path.unlink()
        require(not Path("data.receipt").exists(), "unexpected receipt")


def main() -> None:
    os.umask(0o077)
    if sys.argv[1:2] in (["setup"], ["generate"], ["observe"], ["classify"]):
        require(
            Path(".generated-reader").is_file()
            and not Path.cwd().stat().st_mode & 0o077,
            "private fixture",
        )
        for fd in Path("/proc/self/fd").iterdir():
            if fd.exists():
                require(
                    not fd.resolve().is_relative_to(Path.cwd()),
                    "inherited fixture descriptor",
                )
        match sys.argv[1]:
            case "setup":
                setup()
            case "generate":
                generate(sys.argv[2])
            case "observe":
                observe(Path(sys.argv[2]), Path(sys.argv[3]))
            case "classify":
                try:
                    print(classify(load("observation")))
                except (ValueError, RuntimeError) as exc:
                    print("unknown:" + str(exc))
        return
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("work", "kernel", "helper"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    kernel, helper = args.kernel.resolve(), args.helper.resolve()
    with tempfile.TemporaryDirectory(dir=args.work.resolve()) as tmp:
        os.chdir(tmp)
        Path(".generated-reader").touch()
        exercise(kernel, helper)


if __name__ == "__main__":
    main()
