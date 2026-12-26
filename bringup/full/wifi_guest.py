# SPDX-License-Identifier: MIT
"""Boot a separate, NIC-less Frame guest twice with synthetic Wi-Fi."""

import argparse
import lzma
import os
from pathlib import Path
import subprocess

from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from pack import entries, frame_jobs, persistent_home

RELEASE = "6.12.117+deb13-arm64"
BRINGUP = Path(__file__).resolve().parents[1]
FIXTURE = BRINGUP / "radios/fixture"


def ramdisk(kernel: Path, pico: Path, radios: Path) -> bytes:
    files = entries(None, [radios, BRINGUP / "tracking/overlay"])
    files.extend(frame_jobs({item.path for item in files}))
    files.append(persistent_home(files))
    for unit in (
        "etc.mount",
        "esp.mount",
        "efi.mount",
        "steamos-offload.target",
        "var-log.mount",
        "var-tmp.mount",
        "usb-gadget.target",
    ):
        files.append(
            CpioEntry(f"private/etc/systemd/system/{unit}", 0o120777, b"/dev/null")
        )
    for folder in ("base", "state", "root", "early"):
        files.append(CpioEntry(folder, 0o40755))
    for item in (
        "etc/NetworkManager/conf.d/50-pico4-wifi-address.conf",
        "etc/NetworkManager/conf.d/50-pico4-wifi-autoconnect.conf",
        "etc/iwd/main.conf",
        "usr/lib/systemd/network/10-pico4-wlan.link",
        "usr/libexec/pico4/wlan-address",
    ):
        mode = 0o100755 if item.endswith("wlan-address") else 0o100644
        files.append(CpioEntry(f"private/{item}", mode, (pico / item).read_bytes()))
    for unit_path in sorted(FIXTURE.glob("*.service")):
        files.append(
            CpioEntry(
                f"private/etc/systemd/system/{unit_path.name}",
                0o100644,
                unit_path.read_bytes(),
            )
        )
    for script in ("ap", "station", "probe"):
        files.append(
            CpioEntry(
                f"private/usr/libexec/{script}",
                0o100755,
                (FIXTURE / script).read_bytes(),
            )
        )
    files.append(CpioEntry("init", 0o100755, (FIXTURE / "init").read_bytes()))
    files.append(
        CpioEntry("busybox", 0o100755, (kernel / "usr/bin/busybox").read_bytes())
    )
    files.append(CpioEntry("lib", 0o120777, b"private/usr/lib"))
    modules: dict[str, Path] = {}
    for mod in (
        "virtio_blk",
        "virtio_rng",
        "btrfs",
        "ext4",
        "overlay",
        "zram",
        "evdev",
        "ccm",
        "cmac",
        "gcm",
        "mac80211_hwsim",
    ):
        output = subprocess.check_output(
            [
                "modprobe",
                "-C",
                "/dev/null",
                "-d",
                kernel / "usr",
                "-S",
                RELEASE,
                "--show-depends",
                mod,
            ],
            text=True,
        )
        for line in output.splitlines():
            if line.startswith("insmod "):
                path = Path(line.split()[1])
                modules[f"early/{path.stem}"] = path
    for name, path in modules.items():
        files.append(CpioEntry(name, 0o100644, lzma.decompress(path.read_bytes())))
    order = "".join(f"/{name}\n" for name in modules)
    files.append(CpioEntry("order", 0o100644, order.encode()))
    paths = {entry.path for entry in files}
    for parent in sorted(
        {p for name in paths for p in Path(name).parents if str(p) != "."}
    ):
        if str(parent) not in paths:
            files.append(CpioEntry(str(parent), 0o40755))
    return encode_cpio_newc(sorted(files, key=lambda entry: entry.path))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("frame", "kernel", "pico", "radios", "work"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    work: Path = args.work.resolve()
    os.umask(0o077)
    work.mkdir(mode=0o700)
    (work / "initrd").write_bytes(
        ramdisk(args.kernel.resolve(), args.pico, args.radios)
    )
    with (work / "state").open("xb") as disk:
        disk.truncate(1 << 30)
    subprocess.run(["mkfs.ext4", "-q", "state"], cwd=work, check=True)
    frame = str(args.frame.resolve()).replace(",", ",,")
    for phase in ("first", "reconnect"):
        log = work / f"{phase}.log"
        with log.open("xb") as console:
            subprocess.run(
                [
                    "qemu-system-aarch64",
                    "-no-user-config",
                    "-nodefaults",
                    "-no-reboot",
                    "-machine",
                    "virt,gic-version=3",
                    "-accel",
                    "tcg,thread=multi",
                    "-cpu",
                    "max",
                    "-smp",
                    "4",
                    "-m",
                    "4096",
                    "-display",
                    "none",
                    "-nic",
                    "none",
                    "-serial",
                    "stdio",
                    "-device",
                    "virtio-rng-pci",
                    "-kernel",
                    args.kernel.resolve() / f"boot/vmlinuz-{RELEASE}",
                    "-initrd",
                    "initrd",
                    "-append",
                    (
                        "console=ttyAMA0 loglevel=4 panic=-1 fstab=no systemd.gpt_auto=no "
                        "systemd.unit=multi-user.target systemd.wants=wifi-probe.service "
                        f"systemd.log_color=no wifi.phase={phase}"
                    ),
                    "-drive",
                    f"if=none,id=frame,file={frame},format=raw,readonly=on",
                    "-device",
                    "virtio-blk-pci,drive=frame",
                    "-drive",
                    "if=none,id=state,file=state,format=raw",
                    "-device",
                    "virtio-blk-pci,drive=state",
                ],
                cwd=work,
                stdin=subprocess.DEVNULL,
                stdout=console,
                stderr=subprocess.STDOUT,
                timeout=900,
                check=True,
            )
        lines = log.read_text(errors="replace").splitlines()
        if not any(line.endswith(f"WIFI: PASS {phase}") for line in lines) or not any(
            "reboot: Restarting system" in line for line in lines
        ):
            raise SystemExit(f"{phase} failed; inspect the private guest console")
        print(f"Wi-Fi {phase} passed", flush=True)


if __name__ == "__main__":
    main()
