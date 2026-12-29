# SPDX-License-Identifier: MIT
"""Boot an offline Frame guest with synthetic Wi-Fi, Bluetooth or UHID."""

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


def ramdisk(
    kernel: Path,
    pico: Path,
    radios: Path,
    *,
    bluetooth: bool = False,
    uhid: bool = False,
    btvirt: Path | None = None,
    proton: Path | None = None,
) -> bytes:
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
    board_files = (
        ("usr/libexec/pico4/bt-address",)
        if bluetooth
        else (
            "etc/NetworkManager/conf.d/50-pico4-wifi-address.conf",
            "etc/NetworkManager/conf.d/50-pico4-wifi-autoconnect.conf",
            "etc/iwd/main.conf",
            "usr/lib/systemd/network/10-pico4-wlan.link",
            "usr/libexec/pico4/wlan-address",
        )
    )
    for item in () if uhid or btvirt else board_files:
        mode = 0o100755 if item.startswith("usr/libexec/") else 0o100644
        files.append(CpioEntry(f"private/{item}", mode, (pico / item).read_bytes()))
    if uhid or btvirt:
        fixture = FIXTURE.parent / "uhid"
        scripts = ()
        drivers = ("hid_generic", "uhid")
        files.append(
            CpioEntry(
                "private/usr/libexec/pad.py",
                0o100644,
                Path(__file__).with_name("guest_uhid.py").read_bytes(),
            )
        )
        if btvirt:
            fixture = FIXTURE.parent / "hogp"
            drivers += ("hci_uart", "algif_hash", "algif_skcipher")
            files.append(
                CpioEntry("private/usr/libexec/btvirt", 0o100755, btvirt.read_bytes())
            )
            files.append(
                CpioEntry(
                    "private/usr/libexec/hogp.py",
                    0o100644,
                    Path(__file__).with_name("guest_hogp.py").read_bytes(),
                )
            )
    elif bluetooth:
        fixture = FIXTURE.parent / "bluetooth"
        scripts = ("bt-check", "bt-user")
        drivers = ("hci_uart", "uhid", "algif_hash", "algif_skcipher")
    else:
        fixture = FIXTURE
        scripts = ("ap", "station", "probe")
        drivers = tuple((FIXTURE / "wifi-drivers").read_text().split())
    if proton:
        src = BRINGUP / "steam-play/proton"
        files.extend(
            [
                CpioEntry(
                    "private/usr/libexec/check",
                    0o100755,
                    (src / "check.sh").read_bytes(),
                ),
                CpioEntry(
                    "private/usr/libexec/gamepad.exe",
                    0o100644,
                    (proton / "gamepad.exe").read_bytes(),
                ),
            ]
        )
    for unit_path in sorted(fixture.glob("*.service")):
        files.append(
            CpioEntry(
                f"private/etc/systemd/system/{unit_path.name}",
                0o100644,
                unit_path.read_bytes(),
            )
        )
    for script in scripts:
        files.append(
            CpioEntry(
                f"private/usr/libexec/{script}",
                0o100755,
                (fixture / script).read_bytes(),
            )
        )
    if bluetooth:
        files.append(
            CpioEntry(
                "private/usr/libexec/h4.py",
                0o100644,
                Path(__file__).with_name("guest_h4.py").read_bytes(),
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
        *drivers,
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


def check_h4(lines: list[str], phase: str) -> None:
    # Generic H4 has a preset address and no vendor set_bdaddr callback.
    if not any("bt-address: hci0 refused it (status 11)" in line for line in lines):
        raise SystemExit("Unexpected address helper result; inspect private console")
    if any("Failed to open crypto" in line for line in lines):
        raise SystemExit("Guest BlueZ crypto interface unavailable")
    print(f"BT {phase}: explicit connection passed; address write unsupported (H4)")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--hot-return",
        action="store_true",
        help="Disconnect and return during the same Proton client",
    )
    parser.add_argument(
        "--proton", type=Path, help="Private HOGP gamepad.exe and fresh home.ext4"
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--btvirt", type=Path, help="Use an ARM64 BlueZ test emulator for HOGP"
    )
    mode.add_argument(
        "--uhid",
        action="store_true",
        help="One independent HID report and removal check",
    )
    mode.add_argument(
        "--bluetooth",
        action="store_true",
        help="Use the isolated H4 fixture instead of Wi-Fi",
    )
    for name in ("frame", "kernel", "pico", "radios", "work"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    if args.hot_return and not args.proton:
        parser.error("--hot-return requires --proton")
    if args.proton and not args.btvirt:
        parser.error("--proton requires --btvirt")
    work: Path = args.work.resolve()
    os.umask(0o077)
    work.mkdir(mode=0o700)
    (work / "initrd").write_bytes(
        ramdisk(
            args.kernel.resolve(),
            args.pico,
            args.radios,
            bluetooth=args.bluetooth,
            uhid=args.uhid,
            btvirt=args.btvirt,
            proton=args.proton,
        )
    )
    with (work / "state").open("xb") as disk:
        disk.truncate(1 << 30)
    subprocess.run(["mkfs.ext4", "-q", "state"], cwd=work, check=True)
    frame = str(args.frame.resolve()).replace(",", ",,")
    target = "bt-check" if args.bluetooth else "wifi-probe"
    prefix = "BT" if args.bluetooth else "WIFI"
    if args.uhid:
        target, prefix = "uhid-check", "UHID"
    if args.btvirt:
        target, prefix = "hogp-check", "HOGP"
    for phase in ("first",) if args.uhid else ("first", "reconnect"):
        extra = []
        if args.proton and phase == "reconnect":
            disk_path = str((args.proton / "home.ext4").resolve(strict=True)).replace(
                ",", ",,"
            )
            extra = [
                "-drive",
                f"if=none,id=runtime,file={disk_path},format=raw",
                "-device",
                "virtio-blk-pci,drive=runtime",
            ]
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
                    "6144" if extra else "4096",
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
                        f"systemd.unit=multi-user.target systemd.wants={target}.service "
                        f"systemd.log_color=no {prefix.lower()}.phase={phase}"
                        + (" hogp.hot=1" if args.hot_return and extra else "")
                    ),
                    "-drive",
                    f"if=none,id=frame,file={frame},format=raw,readonly=on",
                    "-device",
                    "virtio-blk-pci,drive=frame",
                    "-drive",
                    "if=none,id=state,file=state,format=raw",
                    "-device",
                    "virtio-blk-pci,drive=state",
                    *extra,
                ],
                cwd=work,
                stdin=subprocess.DEVNULL,
                stdout=console,
                stderr=subprocess.STDOUT,
                timeout=1080 if extra else 900,
                check=True,
            )
        lines = log.read_text(errors="replace").splitlines()
        if not any(
            line.endswith(f"{prefix}: PASS {phase}") for line in lines
        ) or not any("reboot: Restarting system" in line for line in lines):
            raise SystemExit(f"{phase} failed; inspect the private guest console")
        if args.bluetooth:
            check_h4(lines, phase)
        elif args.btvirt:
            print(f"HOGP {phase} passed", flush=True)
        elif args.uhid:
            print("UHID report, active-seat evdev and removal passed")
        else:
            print(f"Wi-Fi {phase} passed", flush=True)


if __name__ == "__main__":
    main()
