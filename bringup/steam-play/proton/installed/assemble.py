# SPDX-License-Identifier: MIT
"""Private preparation: standard installed packer plus a single comparison layer."""

from collections.abc import Iterable
import gzip
import hashlib
import os
from pathlib import Path
import stat
import subprocess as sp
import sys
import tempfile
from uuid import UUID, uuid4

from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from frico_xr_session import _systemd_env as env
import pack
from placement import (
    COUNT,
    ROOTS,
    SCRIPTS,
    TOOL,
    digest,
    fingerprint,
    inventory,
    require,
)
from sources import BRINGUP, HERE
import stage
import storage

USER = "etc/systemd/user/"
STATUS = BRINGUP / "root-status"
SERVICE = "frico-root-status.service"
GUEST_STATUS = b"""[Unit]
ConditionPathExists=
[Service]
ExecStart=
ExecStart=/usr/lib/frico/root-status --guest-tty /dev/ttyAMA1
"""
STEAM = USER + "steam.service.d/"
LATE = "zz-seat-client.conf"
EXTRA = "-skipinitialbootstrap -cef-disable-gpu -cef-disable-gpu-compositing"
GRAPHICS = """[Service]
Environment=VK_DRIVER_FILES=/usr/share/vulkan/icd.d/seat-lvp.json
Environment=LIBGL_ALWAYS_SOFTWARE=true GALLIUM_DRIVER=zink LP_NUM_THREADS=2
Environment=LIBGL_DRIVERS_PATH=/usr/lib/dri MESA_LOADER_DRIVER_OVERRIDE=zink
"""
OVERRIDE = f"""[Service]
UnsetEnvironment=GALLIUM_DRIVER MESA_LOADER_DRIVER_OVERRIDE
Environment="STEAM_EXTRA_ARGS={EXTRA}"
"""


def effective(unit: str, fragments: dict[str, str]) -> dict[str, str]:
    ops, unset, files = [], [], []
    for text in [unit, *(fragments[k] for k in sorted(fragments))]:
        parsed = env.parse_systemd_env_dropin(
            text, allow_packaged_mesavars_env_file=True
        )
        require(not parsed["unsupported_features"], "unsupported unit environment")
        ops.extend(parsed["env_ops"])
        unset.extend(parsed["unset_ops"])
        if parsed["packaged_env_file"]:
            files.extend(env.PACKAGED_DECKARD_MESAVARS_ENV)
    return env.apply_systemd_env_ops(ops, unset, env_file_vars=tuple(files))


def controls(unit: str, fragments: dict[str, str]) -> None:
    require(
        "disable_bootstrapper.conf" in fragments and fragments[LATE] == OVERRIDE,
        "missing precedence control",
    )
    early = dict(fragments)
    early["99-seat.conf"] += early.pop(LATE)
    require(
        effective(unit, early).get("STEAM_EXTRA_ARGS") == "-skipinitialbootstrap",
        "early override unexpectedly effective",
    )
    final = effective(unit, fragments)
    require(
        final.get("STEAM_EXTRA_ARGS") == EXTRA
        and not {"GALLIUM_DRIVER", "MESA_LOADER_DRIVER_OVERRIDE"} & final.keys(),
        "late override",
    )


def precedence(root: Path, layer: dict[str, bytes]) -> None:
    # /etc wins over the same basename in /usr. Distinct names sort across roots.
    for service in ("steam", "steamvr", "gamescope-session"):
        parts = {}
        for parent in ("usr/lib", "usr/local/lib", "run", "etc"):
            prefix = f"{parent}/systemd/user/{service}.service.d/"
            for path in (root / prefix).glob("*.conf"):
                require(not path.is_symlink(), "unresolved drop-in")
                parts[path.name] = path.read_text()
            for key, data in layer.items():
                if key.startswith(prefix) and key.endswith(".conf"):
                    parts[Path(key).name] = data.decode()
        unit = f"usr/lib/systemd/user/{service}.service"
        original = (root / unit).read_text()
        if service == "steam":
            controls(original, parts)
            controls(layer[unit].decode(), parts)
        else:
            final = effective(original, parts)
            require(
                final.get("GALLIUM_DRIVER")
                == final.get("MESA_LOADER_DRIVER_OVERRIDE")
                == "zink",
                "unsets escaped Steam",
            )


def put(root: Path, key: str, data: str | bytes, mode: int = 0o644) -> None:
    dest = root / key
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("xb") as stream:
        stream.write(data.encode() if isinstance(data, str) else data)
    dest.chmod(mode)


def check_responder(work: Path, binary: bytes) -> None:
    require(
        hashlib.sha256(binary).hexdigest()
        == (work / "root-status.sha256").read_text().strip(),
        "root-status build pin",
    )
    require(
        binary.startswith(b"\x7fELF\x02\x01")
        and binary[18:20] == b"\xb7\x00"
        and b"FRICO_OS_V1 " in binary
        and b"FRICO_LOGIN_V1 " in binary,
        "ARM64 status/login responder",
    )
    pack.verify_static_aarch64_elf("exec_4m", binary)


def stage_responder(work: Path) -> None:
    binary = work / "frico-root-status"
    require(stat.S_ISREG(binary.lstat().st_mode), "root-status input")
    check_responder(work, binary.read_bytes())
    sp.run(["sh", STATUS / "stage.sh", binary, work / "status-overlay"], check=True)


def check_status_archive(work: Path, archive: dict[str, tuple[int, bytes]]) -> None:
    # Verify independently of the staging directory and the chosen pack arguments.
    units = "private/etc/systemd/system/"
    drop = units + SERVICE + ".d/zz-swap.conf"
    exe = "private/usr/lib/frico/root-status"
    mode, binary = archive.get(exe, (0, b""))
    require(mode == 0o100755, "packed root-status executable")
    check_responder(work, binary)
    expected = {
        units + SERVICE: (0o100644, (STATUS / SERVICE).read_bytes()),
        units + "sysinit.target.wants/" + SERVICE: (
            0o120777,
            b"../frico-root-status.service",
        ),
        drop: (0o100644, GUEST_STATUS),
    }
    for name, entry in expected.items():
        require(archive.get(name) == entry, "packed root-status unit")
    for name, (mode, _) in archive.items():
        if f"/{SERVICE}.d/" in name and name != drop:
            raise ValueError("conflicting root-status override")
        if any(path.startswith(name + "/") for path in (exe, *expected)):
            require(stat.S_ISDIR(mode), "root-status ancestor")


def overlay(output: Path, deps: Path, client: Path, expected: str) -> None:
    for name in (
        "welcome_observer.py",
        "seat_memory.py",
        "seat_foreground.py",
        "state_refs.py",
        "seat_identity.py",
        "seat_capture.py",
        "seat_swap.py",
        "seat_pixels.py",
        "d3d12.py",
    ):
        put(output, "usr/libexec/" + name, (deps / name).read_bytes())
    for name in ("placement.py", "system_observer.py", "evidence.py", "wsi.py"):
        put(output, "usr/libexec/" + name, (HERE / name).read_bytes())
    put(output, "usr/libexec/seat-capture", client.read_bytes(), 0o755)
    put(output, "usr/libexec/swap.inventory", expected)
    put(
        output,
        "usr/libexec/seat-login-gate",
        (deps / "seat-login-gate.sh").read_bytes(),
    )
    put(output, STEAM + "99-seat.conf", GRAPHICS + "TimeoutStartSec=760\n")
    put(output, STEAM + LATE, OVERRIDE)
    put(
        output,
        STEAM + "90-stop-witness.conf",
        """[Service]
ExecStopPost=/usr/bin/echo SWAP_STOP ${SERVICE_RESULT} ${EXIT_CODE} ${EXIT_STATUS}
""",
    )
    put(output, USER + "steamvr.service.d/99-seat.conf", GRAPHICS + "Restart=no\n")
    put(
        output,
        USER + "gamescope-session.service.d/99-seat.conf",
        GRAPHICS + "TimeoutStartSec=540\n",
    )
    system = "etc/systemd/system/"
    put(output, system + SERVICE + ".d/zz-swap.conf", GUEST_STATUS)
    put(
        output,
        system + "user@1000.service.d/99-guest-log.conf",
        "[Service]\nEnvironment=SYSTEMD_LOG_TARGET=journal\n",
    )
    put(
        output,
        system + "swap-place.service",
        """[Unit]
Requires=home.mount steamos-create-homedir.service
After=home.mount steamos-create-homedir.service
Before=systemd-user-sessions.service sddm.service
[Service]
Type=oneshot
TimeoutStartSec=300
ExecStart=/usr/bin/setpriv --reuid=1000 --regid=1000 --clear-groups /usr/bin/python3 -B /usr/libexec/placement.py
RemainAfterExit=yes
""",
    )
    for name in ("systemd-user-sessions", "sddm"):
        put(
            output,
            system + name + ".service.d/90-placement.conf",
            "[Unit]\nRequires=swap-place.service\nAfter=swap-place.service\n",
        )
    put(
        output,
        system + "seat-login-failed.service",
        (deps / "seat-login-failed.service").read_bytes(),
    )
    put(
        output,
        system + "seat-login-failed.service.d/installed.conf",
        "[Unit]\nConditionKernelCommandLine=frico.swap=once\n",
    )
    put(
        output,
        system + "seat-journal.service",
        """[Unit]
After=sddm.service swap-place.service
OnFailure=seat-login-failed.service
[Service]
Type=simple
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
ExecStart=/usr/bin/bash /usr/libexec/compare-seat
""",
    )
    put(
        output,
        "usr/libexec/compare-seat",
        """set -u
source /usr/libexec/seat-login-gate || exit 1
python3 -Bu /usr/libexec/system_observer.py
rc=$?
echo "SWAP_RESULT $rc"
echo SEAT_FINISH
# Only an explicit gate failure may trigger the disposable shutdown handler.
if (( rc == 78 )); then exit 1; fi
exit "$rc"
""",
    )


def image(content: Path, disk: Path, identity: UUID, size: int) -> None:
    with disk.open("xb") as out:
        out.truncate(size)
    sp.run(
        [
            "/usr/bin/mkfs.ext4",
            "-q",
            "-b",
            "4096",
            "-O",
            "verity",
            "-E",
            "root_owner=0:0",
            "-U",
            str(identity),
            "-L",
            "frico-state",
            "-d",
            content,
            disk,
        ],
        check=True,
    )
    # Only the fresh, offline image. Keep the private sibling owned by UID 1000.
    commands = "".join(
        f"set_inode_field {p} {field} 0\n"
        for p in ("/home", "/frame.btrfs")
        for field in ("uid", "gid")
    )
    sp.run(
        ["debugfs", "-w", "-f", "-", disk],
        input=commands.encode(),
        check=True,
        stdout=sp.DEVNULL,
        stderr=sp.DEVNULL,
    )


def readback(
    disk: Path, directory: Path, roots: tuple[str, ...] = ROOTS
) -> dict[str, tuple[int, str]]:
    directory.mkdir()
    sp.run(
        ["debugfs", "-R", "rdump /home/.swap-payload .", disk.absolute()],
        cwd=directory,
        stdout=sp.DEVNULL,
        stderr=sp.DEVNULL,
        check=True,
    )
    copy = directory / ".swap-payload"
    require({p.name for p in copy.iterdir()} == set(roots), "readback roots")
    return inventory(copy, roots)


def prepare(work: Path) -> None:
    deps, root, payload = work / "deps", work / "base", work / "payload"
    require(
        os.getuid() == 1000 and {p.name for p in payload.iterdir()} == set(ROOTS),
        "input",
    )
    for name in SCRIPTS:
        require(
            (payload / name).read_bytes() == (deps / name).read_bytes(), "caller pin"
        )
    require(
        digest(payload / TOOL / "proton")
        == "196712088843f8b29e8d5c73f68df509aa414213d5cc030590613ba1b381674e",
        "Proton pin",
    )
    for name, receipt in (("swap12.exe", "pe"), ("sw/libvulkan_lvp.so", "lavapipe")):
        require(
            digest(payload / name)
            == (work / (receipt + ".sha256")).read_text().strip(),
            "verified input pin",
        )
    with (work / "seat-capture").open("rb") as client:
        header = client.read(20)
        require(
            header.startswith(b"\x7fELF\x02\x01") and header[18:20] == b"\xb7\x00",
            "ARM64 capture client",
        )
    original = inventory(payload)
    require(len(original) == COUNT, "payload count")
    stage.stage(root, work / "repair")
    launcher = (root / "usr/share/deckard/RUNSTEAM.sh").read_text()
    require("STEAM_EXTRA_ARGS" in launcher, "launcher expansion")
    pin = env.PACKAGED_MESAVARS_PIN
    require(digest(root / pin.vpath) == pin.sha256, "packaged environment")
    stage_responder(work)
    overlay(work / "comparison", deps, work / "seat-capture", fingerprint(original))
    identity = uuid4()
    frame = work / "frame.btrfs"
    require(digest(frame) == (work / "frame.sha256").read_text().strip(), "root pin")
    spec = f"{identity.hex}\n{storage.verity_digest(frame)}\n"
    put(work, "state.spec", spec, 0o600)
    with tempfile.TemporaryDirectory(dir=work) as temp:
        tree = Path(temp) / "content"
        (tree / "home").mkdir(parents=True)
        (tree / "home").chmod(0o755)
        sp.run(["cp", "--reflink=auto", frame, tree / "frame.btrfs"], check=True)
        (tree / "frame.btrfs").chmod(0o400)
        sp.run(
            ["cp", "-a", "--reflink=auto", payload, tree / "home/.swap-payload"],
            check=True,
        )
        disk = work / "state.ext4"
        image(tree, disk, identity, 16 << 30)
        require(
            readback(disk, Path(temp) / "copy") == original,
            "independent payload readback",
        )
    precedence(root, layer_files(pack.entries(None, layers(work))))


def layers(work: Path) -> list[Path]:
    return [
        work / name for name in ("status-overlay", "repair", "graphics", "comparison")
    ]


def layer_files(entries: Iterable[CpioEntry]) -> dict[str, bytes]:
    return {
        e.path.removeprefix("private/"): e.data for e in entries if stat.S_ISREG(e.mode)
    }


def packed(data: bytes) -> dict[str, tuple[int, bytes]]:
    files = {}
    offset = 0
    while offset < len(data):
        h = data[offset : offset + 110]
        require(h[:6] == b"070701", "newc")
        length, size, mode = (int(h[i : i + 8], 16) for i in (94, 54, 14))
        name = data[offset + 110 : offset + 109 + length].decode()
        pos = (offset + 110 + length + 3) & ~3
        if name == "TRAILER!!!":
            return files
        require(name not in files and pos + size <= len(data), "archive entry")
        files[name] = (mode, data[pos : pos + size])
        offset = (pos + size + 3) & ~3
    raise ValueError("missing trailer")


def finish(work: Path) -> None:
    data = gzip.decompress((work / "local/initramfs.gz").read_bytes())
    archive = packed(data)
    check_status_archive(work, archive)
    require(
        archive["state.spec"][1] == (work / "state.spec").read_bytes(), "state spec"
    )
    for entry in pack.entries(None, layers(work)):
        if entry.path.startswith("private/"):
            require(
                archive[entry.path] == (entry.mode, entry.data), "packed comparison"
            )
    precedence(
        work / "base",
        {
            k[8:]: v
            for k, (m, v) in archive.items()
            if k.startswith("private/") and stat.S_ISREG(m)
        },
    )
    # Keep the normal init and add only the early kernel modules and loader.
    early = [
        CpioEntry(e.path[8:], e.mode, e.data)
        for e in pack.entries(None, [work / "early"])
        if e.path.startswith("private/")
    ]
    require(
        {e.path.split("/")[0] for e in early} == {"busybox", "guest-start", "early"},
        "unexpected early overlay",
    )
    put(work, "ram", data + bytes(-len(data) % 512) + encode_cpio_newc(early), 0o600)


if __name__ == "__main__":
    os.umask(0o077)
    {"prepare": prepare, "finish": finish}[sys.argv[1]](Path.cwd())
