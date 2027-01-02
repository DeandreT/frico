# SPDX-License-Identifier: MIT
"""Build private Phoenix v2 boot media. Stream a temporary root or pair a local state image."""

import argparse
import gzip
import hashlib
import os
from pathlib import Path
import stat
import struct
import subprocess
import tempfile

from cv_guest import DEFAULT, FRAME_0511
import cv_root
from frico_native.pins import KERNEL_PIN
from frico_vm._board_layer import open_verified_board_layer
from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from state_spec import MAX_SPEC
from storage import prepare, require_guarded_init, reuse

from frico_system.native_boundary import verify_static_aarch64_elf

TRIAL_MARKER = b"FRICO_INSTALLED_TRIAL_V1\n"
PERMANENT_MARKER = b"FRICO_PERMANENT_RETURN_V1\n"
EPOCH_MARKER = b"FRICO_RELEASE_EPOCH_V1\n"
EPOCH_PATH = "private/usr/lib/clock-epoch"
TRIAL_DROP_IN = (
    b"[Service]\nExecStart=\nExecStart=/usr/lib/frico/root-status --allow-bootloader\n"
)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def entries(firmware: Path | None, overlays: list[Path]) -> list[CpioEntry]:
    result = [
        CpioEntry(p, stat.S_IFDIR | 0o755)
        for p in (
            "dev",
            "proc",
            "sys",
            "run",
            "ram",
            "system",
            "board",
            "sysroot",
            "private",
        )
    ]
    result.append(
        CpioEntry("dev/console", stat.S_IFCHR | 0o600, rdev_major=5, rdev_minor=1)
    )
    if firmware is not None:
        # Early request_firmware() uses /lib/firmware. Keep one copy in the
        # highest-priority lower directory after the switch to the Frame root.
        result.append(CpioEntry("lib", stat.S_IFLNK | 0o777, b"private/usr/lib"))
        usr = firmware / "usr"
        if not (usr / "lib/firmware").is_dir() or usr.is_symlink():
            raise ValueError("expected a verified firmware stage")
        for path in [usr, *sorted(usr.rglob("*"))]:
            name = "private/" + path.relative_to(firmware).as_posix()
            mode = path.lstat().st_mode
            if stat.S_ISDIR(mode):
                result.append(CpioEntry(name, stat.S_IFDIR | 0o755))
            elif stat.S_ISREG(mode):
                result.append(CpioEntry(name, stat.S_IFREG | 0o644, path.read_bytes()))
            else:
                raise ValueError("unexpected firmware entry")
    seen = {item.path: item for item in result}
    for directory in overlays:
        if not directory.is_dir() or directory.is_symlink():
            raise ValueError("expected an overlay directory")
        for path in sorted(directory.rglob("*")):
            name = "private/" + path.relative_to(directory).as_posix()
            mode = path.lstat().st_mode
            if stat.S_ISDIR(mode):
                item = CpioEntry(name, stat.S_IFDIR | 0o755)
            elif stat.S_ISLNK(mode):
                item = CpioEntry(
                    name, stat.S_IFLNK | 0o777, os.fsencode(os.readlink(path))
                )
            elif stat.S_ISREG(mode):
                item = CpioEntry(
                    name,
                    stat.S_IFREG | (0o755 if mode & 0o111 else 0o644),
                    path.read_bytes(),
                )
            else:
                raise ValueError("unexpected overlay file type")
            if name in seen and seen[name] != item:
                raise ValueError(f"overlay conflict: {name}")
            seen[name] = item
    return list(seen.values())


def display_profile(
    archive: list[CpioEntry], helper: Path | None, init: bytes, volatile_frame: bool
) -> None:
    units = "private/etc/systemd/system/"
    exe = "private/usr/lib/frico/display-test"
    tree = {e.path: e for e in archive}
    enabled = b"FRICO_DISPLAY_RAM_V1\n" in init
    if (
        enabled != (helper is not None)
        or exe in tree
        or any("/frico-display-test." in p for p in tree)
    ):
        raise ValueError("use matching display-test init and explicit helper only")
    if helper is None:
        return
    if not volatile_frame or not stat.S_ISREG(helper.lstat().st_mode):
        raise ValueError(
            "display-test requires a regular helper and volatile Frame root"
        )
    for path in (
        "private/usr/lib/frico/root-status",
        units + "frico-root-status.service",
        "private/usr/lib/systemd/system/frico-pico4-panel.service",
        *(
            units + "multi-user.target.wants/pico4-" + name + ".service"
            for name in ("fan", "battery-guard", "powerkey")
        ),
    ):
        if path not in tree:
            raise ValueError(f"display-test needs {path}")
    responder = tree["private/usr/lib/frico/root-status"].data
    if b"--display-supervisor" not in responder or b"FRICO_DIRECT2_V1" not in responder:
        raise ValueError("display-test requires the matching responder")
    binary = helper.read_bytes()
    if b"FRICO_PRESENT_V2" not in binary:
        raise ValueError("display-test requires the matching helper")
    additions = [
        CpioEntry("display-test.spec", stat.S_IFREG | 0o400, b"FRICO_DISPLAY_RAM_V1\n"),
        CpioEntry(exe, stat.S_IFREG | 0o755, binary),
        CpioEntry(
            units + "default.target", stat.S_IFLNK | 0o777, b"frico-display-test.target"
        ),
    ]
    for name in ("frico-display-test.target", "frico-display-test.service"):
        additions.append(
            CpioEntry(
                units + name,
                stat.S_IFREG | 0o644,
                Path(__file__).with_name(name).read_bytes(),
            )
        )
    for unit in (
        "graphical.target",
        "display-manager.service",
        "sddm.service",
        "user@.service",
        "user@1000.service",
        "getty.target",
        "systemd-user-sessions.service",
    ):
        additions.append(CpioEntry(units + unit, stat.S_IFLNK | 0o777, b"/dev/null"))
    if any(e.path in tree for e in additions):
        raise ValueError("conflicting display-test profile")
    archive.extend(additions)


def release_epoch(archive: list[CpioEntry], binary: bytes, seconds: str | None) -> None:
    """Reserve stock PID 1's time inputs on measured permanent boots."""
    modes = {item.path: item.mode for item in archive}
    for path in (EPOCH_PATH, "private/var/lib/systemd/timesync/clock"):
        if path in modes:
            raise ValueError(f"conflicting clock input: {path}")
        for ancestor in Path(path).parents:
            mode = modes.get(ancestor.as_posix())
            if mode is not None and not stat.S_ISDIR(mode):
                raise ValueError(f"conflicting clock ancestor: {ancestor}")
    if seconds is None:
        return
    if EPOCH_MARKER not in binary:
        raise ValueError("release epoch requires a compatible measured init")
    if not (
        len(seconds) == 10
        and seconds.isascii()
        and seconds.isdecimal()
        and seconds[0] != "0"
    ):
        raise ValueError(
            "expected UTC Unix seconds as ten digits without a leading zero"
        )
    for parent in ("private/usr", "private/usr/lib"):
        if parent not in modes:
            archive.append(CpioEntry(parent, stat.S_IFDIR | 0o755))
    archive.append(CpioEntry(EPOCH_PATH, stat.S_IFREG | 0o644, f"{seconds}\n".encode()))


def permanent_profile(archive: list[CpioEntry], binary: bytes, selected: bool) -> None:
    if selected != (PERMANENT_MARKER in binary):
        raise ValueError("use matching --permanent-return and permanent-return init")
    paths = {entry.path for entry in archive}
    if "private/usr/lib/systemd/user/frico-steam-update.service" in paths and (
        not selected or "private/usr/local/bin/frico-steam-update" not in paths
    ):
        raise ValueError("client update service requires permanent return and helper")
    if selected:
        if TRIAL_MARKER in binary or any(
            e.path.endswith("/root-status") or "frico-root-status.service" in e.path
            for e in archive
        ):
            raise ValueError("permanent return excludes trial status")
        archive.append(
            CpioEntry("permanent-return.spec", stat.S_IFREG | 0o400, PERMANENT_MARKER)
        )


def installed_trial_profile(
    archive: list[CpioEntry], binary: bytes, selected: bool
) -> None:
    if selected != (TRIAL_MARKER in binary):
        raise ValueError("use matching --installed-trial and installed-trial init")
    if not selected:
        return
    tree = {e.path: e for e in archive}
    units = "private/etc/systemd/system/"
    service = "frico-root-status.service"
    drop = units + service + ".d/trial.conf"
    exe = "private/usr/lib/frico/root-status"
    expected = [
        CpioEntry(
            units + service,
            stat.S_IFREG | 0o644,
            (
                Path(__file__).resolve().parents[1] / "root-status" / service
            ).read_bytes(),
        ),
        CpioEntry(
            units + "sysinit.target.wants/" + service,
            stat.S_IFLNK | 0o777,
            b"../frico-root-status.service",
        ),
        CpioEntry(drop, stat.S_IFREG | 0o644, TRIAL_DROP_IN),
    ]
    if any(tree.get(item.path) != item for item in expected):
        raise ValueError("installed trial needs staged status service and trial.conf")
    for name, item in tree.items():
        if any(
            path.startswith(name + "/") for path in [exe, *(e.path for e in expected)]
        ) and not stat.S_ISDIR(item.mode):
            raise ValueError("invalid installed trial overlay ancestor")
        if (
            f"/{service}.d/" in name and name != drop
        ) or name == units + "default.target":
            raise ValueError("conflicting installed trial override")
    responder = tree.get(exe)
    if (
        responder is None
        or responder.mode != stat.S_IFREG | 0o755
        # Optimized argument comparisons need not retain the flag as data.
        # Check the exact flag in trial.conf above and the physical paths here.
        or b"/sys/class/reboot-mode/qcom-pon/reboot_modes" not in responder.data
        or b"/sys/kernel/config/usb_gadget/frico-root/functions/acm.root/port_num"
        not in responder.data
        or b"FRICO_OS_BOOTLOADER_V1" not in responder.data
    ):
        raise ValueError("installed trial needs the physical trial responder")
    verify_static_aarch64_elf("exec_4m", responder.data)
    archive.append(
        CpioEntry("installed-trial.spec", stat.S_IFREG | 0o400, TRIAL_MARKER)
    )


def verify_cv_layers(archive: list[CpioEntry]) -> None:
    # The verified board export permits only etc/ and usr/. Check the higher layer.
    cv = "private/opt/steamvr/drivers/cv"
    mask = "private/etc/systemd/system/dsp_service.service"
    for entry in archive:
        if mask.startswith(entry.path + "/") and not stat.S_ISDIR(entry.mode):
            raise ValueError(f"non-directory DSP mask ancestor: {entry.path}")
        if entry.path.startswith(cv + "/") or (
            (entry.path == cv or cv.startswith(entry.path + "/"))
            and not stat.S_ISDIR(entry.mode)
        ):
            raise ValueError(f"overlay conflicts with CV exclusion: {entry.path}")


def mask_unit(paths: set[str], unit: str) -> CpioEntry:
    name = f"private/etc/systemd/system/{unit}"
    if name in paths:
        raise ValueError(f"conflicting system unit {unit}")
    return CpioEntry(name, stat.S_IFLNK | 0o777, b"/dev/null")


def verified_cv_masks(
    archive: list[CpioEntry],
    root: Path,
    kernel: Path,
    pin: str,
    *,
    persistent: bool,
    profile: str = DEFAULT.version,
) -> list[CpioEntry]:
    """Verify the selected tree and return its additions to the common CV policy."""
    verify_cv_layers(archive)
    if profile == DEFAULT.version:
        cv_root.verify(root, kernel, pin)
        return []
    if profile != FRAME_0511.version or not persistent:
        raise ValueError("expected a supported persistent Frame profile")
    cv_root.verify(root, kernel, pin, profile=FRAME_0511)
    paths = {entry.path for entry in archive}
    return [
        mask_unit(paths, unit)
        for unit in (
            # swap.target wants both, even on a fresh bind-mounted home.
            "swapfile.service",
            "home-swapfile.swap",
            # Hibernation independently provisions temporary disk swap.
            "hibernate-prepare.service",
            # Device activation must leave FastRPC to pico4-sensorspd.
            "iio-sensor-proxy.service",
        )
    ]


def frame_jobs(paths: set[str], *, cv_excluded: bool = False) -> list[CpioEntry]:
    """Keep incompatible Frame jobs out of the Phoenix boot transaction."""
    guards = []
    units = [
        # Even the programmer's pre-start step changes SPI bindings.
        "steamvr-program-ble.service",
        "deckard-fpga.service",
        "deckard-fpga-resume.service",
        # The Frame calibration and EFI boot partition are absent.
        "deckard-boot-images.service",
    ]
    if cv_excluded:
        # The Frame DSP manager lives under the omitted drivers/cv tree.
        units.append("dsp_service.service")
    for unit in units:
        guards.append(mask_unit(paths, unit))

    # During startup the perf probe can swallow an interrupted shutdown.
    # Wait for a live status reply (idle or recording), then let systemd
    # send SIGINT outside the RPC dispatcher. Bound even a hung client.
    trace = "private/etc/systemd/system/gpu-trace.service.d"
    if trace not in paths:
        guards.append(CpioEntry(trace, stat.S_IFDIR | 0o755))
    name = f"{trace}/70-phoenix-stop.conf"
    if name in paths:
        raise ValueError("conflicting GPU trace stop policy")
    guards.append(
        CpioEntry(
            name,
            stat.S_IFREG | 0o644,
            b"[Service]\nExecStop=\n"
            b"ExecStop=:/usr/bin/timeout -k 1 15 /usr/bin/bash -c '"
            b"until state=$(/usr/bin/gpu-trace --get-tracing-status --logfile /dev/null "
            b"2>/dev/null) && [[ $state == [01] ]]; do /usr/bin/sleep 0.25 || exit 1; done'\n"
            b"KillSignal=SIGINT\nKillMode=mixed\n",
        )
    )

    # Check the running kernel, not the Frame recovery kernel. Keep the
    # stock modprobe and its errors even for an unindexed module file.
    loader = "private/etc/systemd/system/steamvr-v4l2loopback.service.d"
    if loader not in paths:
        guards.append(CpioEntry(loader, stat.S_IFDIR | 0o755))
    name = f"{loader}/70-phoenix-provider.conf"
    if name in paths:
        raise ValueError("conflicting loopback provider condition")
    guards.append(
        CpioEntry(
            name,
            stat.S_IFREG | 0o644,
            b"[Service]\n"
            b"ExecCondition=/usr/bin/bash -O globstar -O extglob -c '"
            b"[[ -d /sys/module/v4l2loopback ]] || "
            b"/usr/bin/modinfo -F filename v4l2loopback >/dev/null 2>&1 || "
            b'compgen -G "/usr/lib/modules/%v/**/v4l2loopback.ko?(.gz|.xz|.zst)"'
            b"'\n",
        )
    )

    # The stock forwarder restarts unconditionally and opens video99 by
    # number. Only start it with the loopback module and a virtual output.
    user = "private/etc/systemd/user"
    dropin = f"{user}/steamvr-v4l2cam.service.d"
    for directory in (user, dropin):
        if directory not in paths:
            guards.append(CpioEntry(directory, stat.S_IFDIR | 0o755))
    name = f"{dropin}/70-phoenix-loopback.conf"
    if name in paths:
        raise ValueError("conflicting SteamVR camera condition")
    guards.append(
        CpioEntry(
            name,
            stat.S_IFREG | 0o644,
            b"[Unit]\nConditionPathExists=/sys/module/v4l2loopback\n"
            b"ConditionPathExists=/sys/devices/virtual/video4linux/video99\n"
            b"ConditionPathExists=/dev/video99\n",
        )
    )
    # Gamescope waits for a PipeWire stream before notifying SteamVR's
    # prerequisite. Shadow only the vendor server ordering drop-in.
    # WirePlumber still waits for SteamVR to prepare its files.
    server = f"{user}/pipewire.service.d"
    if server not in paths:
        guards.append(CpioEntry(server, stat.S_IFDIR | 0o755))
    name = f"{server}/pipewire-steamvr.conf"
    if name in paths:
        raise ValueError("conflicting PipeWire startup ordering")
    guards.append(
        CpioEntry(
            name,
            stat.S_IFREG | 0o644,
            b"[Unit]\n# Keep socket activation independent of the SteamVR launcher.\n",
        )
    )
    return guards


def home_mount() -> CpioEntry:
    # PID 1 already mounted /home. Keep the unit loadable for services with
    # RequiresMountsFor=/home, without inheriting Frame's disk or fsck jobs.
    return CpioEntry(
        "private/etc/systemd/system/home.mount",
        stat.S_IFREG | 0o644,
        b"[Mount]\nWhat=tmpfs\nWhere=/home\nType=tmpfs\nOptions=nodev,mode=0755,size=3G\n",
    )


def persistent_home(archive: list[CpioEntry]) -> CpioEntry:
    if any(item.path.endswith("/frico-compressed-home.service") for item in archive):
        raise ValueError("compressed home would hide persistent state")
    return CpioEntry(
        "private/etc/systemd/system/home.mount",
        stat.S_IFREG | 0o644,
        b"[Mount]\nWhat=/run/frico-home\nWhere=/home\nType=none\nOptions=bind\n",
    )


def kernel_inputs(board: Path, raw: bool) -> tuple[bytes, bytes]:
    release = {}
    for f in KERNEL_PIN.files:
        data = (board / f.canonical_name).read_bytes()
        if digest(data) != f.sha256:
            raise ValueError("kernel release mismatch")
        release[f.canonical_name] = data
    kernel = release["Image.gz"]
    if raw:
        kernel = gzip.decompress(kernel)
    dtb = release["sm8250-pico4-phoenix.dtb"]
    return kernel, dtb


def _read_state_spec(state_spec: Path) -> bytes:
    info = state_spec.lstat()
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_SPEC:
        raise ValueError("expected bounded regular state specification")
    with state_spec.open("rb") as stream:
        return stream.read(MAX_SPEC + 1)


def pack(
    bundle: Path,
    layer: Path,
    manifest: str,
    init: Path,
    firmware: Path | None,
    root: Path,
    kind: str,
    output: Path,
    raw: bool,
    overlays: list[Path],
    state_gib: int | None = None,
    state_spec: Path | None = None,
    wine_desktop: Path | None = None,
    wine_d3d9: Path | None = None,
    wine_d3d11: Path | None = None,
    wine_openvr: Path | None = None,
    display_test: Path | None = None,
    *,
    cv_excluded: bool = False,
    cv_kernel: Path | None = None,
    guarded_state: bool = False,
    state_spec_sha256: str | None = None,
    stock_ram_trial: bool = False,
    installed_trial: bool = False,
    permanent_return: bool = False,
    measured_root_bytes: int | None = None,
    measured_root_sha256: str | None = None,
    measured_root_verity: str | None = None,
    measured_init_sha256: str | None = None,
    release_epoch_utc: str | None = None,
    compat_input_bundle: Path | None = None,
    compat_input_manifest_sha256: str | None = None,
) -> None:
    selection = None
    if any(
        value is not None
        for value in (
            measured_root_bytes,
            measured_root_sha256,
            measured_root_verity,
            measured_init_sha256,
        )
    ):
        from measured_root import from_cli

        if (
            not permanent_return
            or not measured_init_sha256
            or measured_root_bytes != FRAME_0511.size
        ):
            raise ValueError(
                "measured Frame 0.5.11 requires permanent return, exact size and init pin"
            )
        selection = from_cli(
            measured_root_bytes, measured_root_sha256, measured_root_verity
        )
        if selection is None:
            raise ValueError("missing measured root selection")
    if release_epoch_utc is not None and selection is None:
        raise ValueError("release epoch requires measured permanent Frame 0.5.11")
    if compat_input_bundle is not None or compat_input_manifest_sha256 is not None:
        if compat_input_bundle is None or not compat_input_manifest_sha256:
            raise ValueError(
                "compat-input requires both bundle and trusted manifest SHA-256"
            )
        if selection is None or raw:
            raise ValueError(
                "compat-input requires compressed measured permanent Frame 0.5.11"
            )
    if permanent_return and (
        installed_trial
        or stock_ram_trial
        or display_test is not None
        or state_spec is None
        or state_spec_sha256 is None
        or cv_kernel is None
    ):
        raise ValueError("permanent return requires a guarded CV repack without trials")
    if installed_trial and (
        state_spec is None or state_spec_sha256 is None or cv_kernel is None
    ):
        raise ValueError(
            "installed trial requires a guarded matching repack and --cv-kernel"
        )
    if guarded_state and state_gib is None:
        raise ValueError("--guarded-state requires fresh --state-gib media")
    if state_spec_sha256 is not None and state_spec is None:
        raise ValueError("--state-spec-sha256 requires --state-spec")
    if state_gib is not None and state_spec is not None:
        raise ValueError("choose fresh or reused state")
    if wine_openvr is not None and wine_desktop is None:
        raise ValueError("OpenVR dependencies require --wine-desktop")
    if (wine_d3d9 is not None or wine_d3d11 is not None) and wine_desktop is None:
        raise ValueError("DXVK supplements require --wine-desktop")
    if wine_desktop is not None and state_gib is None:
        raise ValueError("Wine desktop requires fresh --state-gib media")
    persistent = state_gib is not None or state_spec is not None
    if stock_ram_trial and (persistent or cv_kernel is None):
        raise ValueError("--stock-ram-trial requires streamed media and --cv-kernel")
    if cv_kernel is not None and (
        kind != "btrfs" or display_test is not None or cv_excluded
    ):
        raise ValueError(
            "verified CV selection needs a graphical Frame root without --cv-excluded"
        )
    if cv_excluded and (kind != "btrfs" or persistent or display_test is not None):
        raise ValueError("--cv-excluded requires a graphical Frame RAM root")
    if persistent and kind != "btrfs":
        raise ValueError("persistent mode needs a Frame Btrfs root")
    if selection is not None:
        info = root.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size != measured_root_bytes:
            raise ValueError(
                "expected regular Frame 0.5.11 root of the approved length"
            )
        init_info = init.lstat()
        if not stat.S_ISREG(init_info.st_mode) or not 0 < init_info.st_size <= 4 << 20:
            raise ValueError("expected bounded regular permanent init")
    output.mkdir(mode=0o700)
    board = bundle / "board"
    with (
        tempfile.TemporaryDirectory(dir=output) as temp,
        open_verified_board_layer(
            layer, bundle=bundle, expected_manifest_sha256=manifest, scratch=Path(temp)
        ) as sealed,
    ):
        image = os.pread(sealed.image_fd, sealed.image_bytes, 0)
        if digest(image) != sealed.image_sha256:
            raise ValueError("incomplete board image")
    kernel, dtb = kernel_inputs(board, raw)
    if compat_input_bundle is not None:
        from compat_kernel import candidate, verified_kernel

        assert compat_input_manifest_sha256 is not None
        kernel, dtb = verified_kernel(
            compat_input_bundle, compat_input_manifest_sha256, dtb
        )
        print(
            f"stock board manifest {manifest}; kernel {candidate.KERNEL_RELEASE} "
            f"artifacts.json {compat_input_manifest_sha256} Image.gz {digest(kernel)} "
            f"DTB {digest(dtb)}"
        )
    binary = init.read_bytes()
    if selection is not None and digest(binary) != measured_init_sha256:
        raise ValueError("wrong permanent measured init digest")
    verify_static_aarch64_elf("exec_4m", binary)
    if guarded_state or state_spec_sha256 is not None:
        require_guarded_init(binary)
    archive = entries(firmware, overlays)
    permanent_profile(archive, binary, permanent_return)
    installed_trial_profile(archive, binary, installed_trial)
    display_profile(archive, display_test, binary, kind == "btrfs" and not persistent)
    bound = None
    cv_masks = []
    if selection is not None:
        import measured_root

        assert state_spec is not None and state_spec_sha256 is not None
        measured_root.require_measured_root_init(binary)
        release_epoch(archive, binary, release_epoch_utc)
        bound = measured_root.bind(
            _read_state_spec(state_spec), state_spec_sha256, selection
        )
        if measured_root.measure_file(root) != selection:
            raise ValueError("Frame root differs from the approved measured selection")
        pin = selection.sha256
        spec = bound.root_spec
        assert cv_kernel is not None
        cv_masks = verified_cv_masks(
            archive, root, cv_kernel, pin, persistent=True, profile="0.5.11"
        )
    else:
        with root.open("rb") as stream:
            size = os.fstat(stream.fileno()).st_size
            if not 0 < size <= 6 << 30 or size % 4096:
                raise ValueError("expected aligned whole filesystem")
            pin = hashlib.file_digest(stream, "sha256").hexdigest()
        spec = f"{kind}\n{size}\n{pin}\n5\n".encode()
        if cv_kernel is not None:
            cv_masks = verified_cv_masks(
                archive, root, cv_kernel, pin, persistent=persistent
            )
    if stock_ram_trial:
        import stock_trial

        stock_trial.add(archive)
    if kind == "btrfs":
        # Init supplies writable /etc and /home. The recovery image
        # expects Frame partition sets that aren't part of this machine.
        paths = {item.path for item in archive}
        for directory in (
            "private/etc",
            "private/etc/systemd",
            "private/etc/systemd/system",
        ):
            if directory not in paths:
                archive.append(CpioEntry(directory, stat.S_IFDIR | 0o755))
        home = persistent_home(archive) if persistent else home_mount()
        if home.path in paths:
            raise ValueError("conflicting system unit home.mount")
        archive.append(home)
        archive.extend(
            frame_jobs(paths, cv_excluded=cv_excluded or cv_kernel is not None)
        )
        archive.extend(cv_masks)
        for unit in (
            "etc.mount",
            "esp.mount",
            "efi.mount",
            "steamos-offload.target",
            # Journald and other services can pull these in independently of
            # the target. Their bind sources populate /home before compression.
            "var-log.mount",
            "var-tmp.mount",
            # Stock udev requests this on every UDC add, including coldplug.
            # The initramfs ACM function already owns the controller.
            "usb-gadget.target",
        ):
            archive.append(mask_unit(paths, unit))
    if persistent:
        if bound is not None:
            state = bound.state_spec
            (output / "measured-root.spec").write_bytes(bound.measured_spec)
            archive.append(
                CpioEntry(
                    "measured-root.spec", stat.S_IFREG | 0o400, bound.measured_spec
                )
            )
        elif state_gib is not None:
            state = prepare(
                root,
                output,
                state_gib,
                pin,
                wine_desktop,
                wine_d3d9,
                wine_d3d11,
                wine_openvr,
                guarded=guarded_state,
            )
        else:
            assert state_spec is not None
            state = reuse(root, state_spec, state_spec_sha256)
        (output / "state.spec").write_bytes(state)
        if guarded_state or state_spec_sha256 is not None:
            (output / "state.spec.sha256").write_text(
                digest(state) + "\n", encoding="ascii"
            )
        archive.append(CpioEntry("state.spec", stat.S_IFREG | 0o400, state))
    archive += [
        CpioEntry("init", stat.S_IFREG | 0o755, binary),
        CpioEntry("board.ext4", stat.S_IFREG | 0o400, image),
        CpioEntry("root.spec", stat.S_IFREG | 0o400, spec),
    ]
    ramdisk = gzip.compress(encode_cpio_newc(archive), compresslevel=6, mtime=0)
    (output / "initramfs.gz").write_bytes(ramdisk)
    (output / "root.sha256").write_text(pin + "\n", encoding="ascii")
    wrap_boot(output, kernel, dtb, ramdisk)


def wrap_boot(output: Path, kernel: bytes, dtb: bytes, ramdisk: bytes) -> None:
    with tempfile.TemporaryDirectory(dir=output) as tmp:
        scratch = Path(tmp)
        (scratch / "Image").write_bytes(kernel)
        (scratch / "phoenix.dtb").write_bytes(dtb)
        boot = output / "boot.img"
        subprocess.run(
            [
                "mkbootimg",
                "--header_version",
                "2",
                "--pagesize",
                "4096",
                "--base",
                "0",
                "--kernel_offset",
                "0x8000",
                "--ramdisk_offset",
                "0x1000000",
                "--tags_offset",
                "0x100",
                "--dtb_offset",
                "0x1f00000",
                "--cmdline",
                "rdinit=/init rootfstype=tmpfs fstab=no systemd.gpt_auto=no",
                "--kernel",
                scratch / "Image",
                "--ramdisk",
                output / "initramfs.gz",
                "--dtb",
                scratch / "phoenix.dtb",
                "--output",
                boot,
            ],
            check=True,
        )
        subprocess.run(
            ["unpack_bootimg", "--boot_img", boot, "--out", scratch], check=True
        )
        media = boot.read_bytes()
        if struct.unpack_from("<8s9I", media) != (
            b"ANDROID!",
            len(kernel),
            0x8000,
            len(ramdisk),
            0x1000000,
            0,
            0,
            0x100,
            4096,
            2,
        ) or struct.unpack_from("<IQIIQ", media, 1632) != (
            0,
            0,
            1660,
            len(dtb),
            0x1F00000,
        ):
            raise ValueError("unexpected Phoenix v2 header")
        for name, data in (("kernel", kernel), ("dtb", dtb), ("ramdisk", ramdisk)):
            if (scratch / name).read_bytes() != data:
                raise ValueError(f"v2 {name} readback mismatch")
        print(f"boot.img {len(media)} bytes {digest(media)}")


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("bundle", "layer", "init", "root", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--firmware", type=Path)
    parser.add_argument("--overlay", action="append", type=Path, default=[])
    parser.add_argument(
        "--display-test", type=Path, help="isolated RAM-only display helper"
    )
    parser.add_argument("--kind", choices=["ext4", "btrfs"], required=True)
    parser.add_argument(
        "--cv-kernel",
        type=Path,
        help="verify the CV-excluded root with this x86_64 maintenance kernel and mask the Frame DSP service",
    )
    parser.add_argument(
        "--cv-excluded",
        action="store_true",
        help="mask the Frame DSP service for a RAM root already built without drivers/cv payloads",
    )
    parser.add_argument("--raw", action="store_true")
    parser.add_argument(
        "--compat-input-bundle",
        type=Path,
        help="audited Phoenix compat-input directory for measured permanent Frame 0.5.11",
    )
    parser.add_argument(
        "--compat-input-manifest-sha256",
        help="independent SHA-256 of compat-input artifacts.json",
    )
    parser.add_argument(
        "--stock-ram-trial",
        action="store_true",
        help="activate the separately staged tracker only in a CV-selected RAM trial",
    )
    parser.add_argument(
        "--permanent-return",
        action="store_true",
        help="confirmed early bootloader return for permanent guarded CV repacks only",
    )
    measured_options = parser.add_argument_group(
        "measured permanent Frame 0.5.11 (supply all with --permanent-return)"
    )
    measured_options.add_argument(
        "--measured-root-bytes", type=int, help="approved exact file length"
    )
    measured_options.add_argument(
        "--measured-root-sha256", help="approved whole file SHA-256"
    )
    measured_options.add_argument(
        "--measured-root-verity", help="approved Linux fs-verity measurement"
    )
    measured_options.add_argument(
        "--measured-init-sha256", help="approved permanent measured loader SHA-256"
    )
    parser.add_argument(
        "--release-epoch-utc",
        help="optional reviewed UTC Unix second for measured permanent 0.5.11",
    )
    parser.add_argument(
        "--installed-trial",
        action="store_true",
        help="temporary physical root ACM for a guarded verified CV repack only",
    )
    parser.add_argument(
        "--wine-desktop",
        type=Path,
        help="seed fresh state with the pinned Wine desktop export and Steam Play tools",
    )
    state_options = parser.add_mutually_exclusive_group()
    parser.add_argument(
        "--wine-openvr",
        type=Path,
        help="add the pinned Linux x86-64 OpenVR dependencies to fresh desktop state",
    )
    parser.add_argument(
        "--wine-d3d11",
        type=Path,
        help="add the pinned x64 DXVK D3D11 and DXGI supplement",
    )
    parser.add_argument(
        "--wine-d3d9",
        type=Path,
        help="add the pinned x64 DXVK supplement and a separate Steam Play tool",
    )
    state_options.add_argument(
        "--state-gib",
        type=int,
        help="create paired persistent state.ext4 of this size in GiB",
    )
    state_options.add_argument(
        "--state-spec",
        type=Path,
        help="reuse a previous state.spec without creating a disk",
    )
    parser.add_argument(
        "--guarded-state",
        action="store_true",
        help="reserve the final state page for pre-mount admission",
    )
    parser.add_argument(
        "--state-spec-sha256",
        help="independently retained spec digest for guarded repack",
    )
    args = parser.parse_args()
    pack(
        args.bundle,
        args.layer,
        args.manifest_sha256,
        args.init,
        args.firmware,
        args.root,
        args.kind,
        args.output,
        args.raw,
        args.overlay,
        args.state_gib,
        args.state_spec,
        args.wine_desktop,
        args.wine_d3d9,
        args.wine_d3d11,
        args.wine_openvr,
        args.display_test,
        cv_excluded=args.cv_excluded,
        cv_kernel=args.cv_kernel,
        guarded_state=args.guarded_state,
        state_spec_sha256=args.state_spec_sha256,
        stock_ram_trial=args.stock_ram_trial,
        installed_trial=args.installed_trial,
        permanent_return=args.permanent_return,
        measured_root_bytes=args.measured_root_bytes,
        measured_root_sha256=args.measured_root_sha256,
        measured_root_verity=args.measured_root_verity,
        measured_init_sha256=args.measured_init_sha256,
        release_epoch_utc=args.release_epoch_utc,
        compat_input_bundle=args.compat_input_bundle,
        compat_input_manifest_sha256=args.compat_input_manifest_sha256,
    )
