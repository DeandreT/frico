# SPDX-License-Identifier: MIT
"""Boot one disposable Frame manager fixture with the virtual seat's BusyBox."""

import hashlib
import lzma
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import tempfile

HERE = Path(__file__).resolve().parent
PINS = {
    "rootfs-A": "668da2b1d32e9b779a1ee27ed570961ceaaf83a5dfeadd8129b62603223c319d",
    "busybox": "7d93682be37cf6ed46699f6fff546b80bf133cf8ec342c2d04bc23387f78bc34",
    "Image": "0c57da85c644612106cba32d3528151c73b752ad72eb0f20b898f677406e5e65",
}


def boot(d: Path) -> None:
    for name, digest in PINS.items():
        h = hashlib.sha256()
        with Path(name).open("rb") as f:
            for block in iter(lambda: f.read(1024 * 1024), b""):
                h.update(block)
        assert h.hexdigest() == digest, f"input pin: {name}"
    for name in ("dev", "sys", "proc", "root", "base", "run"):
        (d / name).mkdir()
    for name in ("init", "check.service", "phase.service", "phase", "guest.py"):
        shutil.copy(HERE / name, d)
    shutil.copy("busybox", d)
    (d / "busybox").chmod(0o755)
    (d / "init").chmod(0o755)
    for module in sorted(Path.cwd().glob("*.ko.xz")):
        (d / module.stem).write_bytes(lzma.decompress(module.read_bytes()))
    with (d / "boot.cpio").open("xb") as out:
        sp.run(
            ["cpio", "-o", "-H", "newc", "--owner=0:0"],
            cwd=d,
            input="".join(
                p.name + "\n" for p in d.iterdir() if p.name != "boot.cpio"
            ).encode(),
            stdout=out,
            check=True,
        )
    cmd = [
        "timeout",
        "-k",
        "5",
        "320",
        "qemu-system-aarch64",
        "-machine",
        "virt,gic-version=3",
        "-cpu",
        "max,cntfrq=19200000",
        "-accel",
        "tcg,thread=multi",
        "-smp",
        "2",
        "-m",
        "2048",
        "-no-user-config",
        "-nodefaults",
        "-no-reboot",
        "-monitor",
        "none",
        "-display",
        "none",
        "-serial",
        "stdio",
        "-nic",
        "none",
        "-kernel",
        "Image",
        "-initrd",
        str(d / "boot.cpio"),
        "-append",
        "console=ttyAMA0 panic=-1 fstab=no systemd.gpt_auto=no systemd.log_color=no systemd.unit=check.service systemd.mask=serial-getty@ttyAMA0.service",
        "-drive",
        "if=none,id=os,file=rootfs-A,format=raw,readonly=on",
        "-device",
        "virtio-blk-pci,drive=os",
    ]
    allowed = {
        "malformed ambiguous unknown",
        "pre-main distinct",
        "stop complete",
        "restart reset",
        "failed-pre skipped-stop post-complete",
        "generation coverage unknown",
        "missing unknown",
        "absent unknown",
        "silent watchdog",
        "silent unknown",
        "done",
    }
    seen = []
    with sp.Popen(cmd, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.STDOUT) as vm:
        assert vm.stdout is not None
        for raw in vm.stdout:
            _, marker, line = raw.decode(errors="replace").strip().partition("PHASE ")
            if marker and (
                line in allowed
                or line in {"fixture", "unknown transport", "unknown structure"}
                or re.fullmatch(r"sample-ms [0-9]{1,4}", line)
            ):
                seen.append(line)
                print(line, flush=True)
    assert vm.returncode == 0 and seen and seen[-1] == "done"
    assert len([s for s in seen if s.startswith("sample-ms ")]) == 4
    assert allowed - set(seen) in ({"silent unknown"}, {"silent watchdog"})


if __name__ == "__main__":
    assert __debug__ and os.getuid() != 0 and Path.cwd().stat().st_mode & 0o077 == 0
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
        boot(Path(tmp))
