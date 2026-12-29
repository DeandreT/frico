# SPDX-License-Identifier: MIT
"""Extra CPIO entries only for the streamed, CV-selected tracking experiment."""

from pathlib import Path
import stat

from frico_vm.initramfs import CpioEntry
import stock_ready

SYSTEM = "private/etc/systemd/system/"
USER = "private/etc/systemd/user/"
VENDOR = "private/usr/lib/systemd/"
ROOT = "private/usr/lib/pico4-stock-slam/"
CHECK = "/usr/bin/python3 -ISB /usr/libexec/frico/stock-ready"
STATE = "frico-stock-state.service"
GATE = "frico-stock-ready.service"
TRIAL = ".service.d/90-frico-stock-trial.conf"

# The launchers each unshare their own mount namespace. Both need the same
# private state, but neither should own its lifetime across daemon restarts.
PREPARE = """[Unit]
Description=Prepare volatile PICO tracking state
BindsTo=frico-pico4-persist.service pico4-cdsp.service pico4-imu-ready.service
After=frico-pico4-persist.service pico4-cdsp.service pico4-imu-ready.service
RequiresMountsFor=/var
AssertPathIsMountPoint=/var/mnt/vendor/persist
AssertPathIsReadWrite=!/var/mnt/vendor/persist
AssertPathIsDirectory=/usr/share/qcom/pico4/calibration/pvr/mav0

[Service]
Type=oneshot
RemainAfterExit=yes
RuntimeDirectory=frico-stock-trial
RuntimeDirectoryMode=0700
ExecStart=/usr/bin/udevadm wait --timeout=10 /dev/fastrpc-cdsp /dev/dma_heap/system
ExecStart=/usr/bin/mkdir -m 0700 /run/frico-stock-trial/maps /run/frico-stock-trial/boundary /run/frico-stock-trial/stationservice
TimeoutStartSec=15
"""

LAUNCH = """[Unit]
BindsTo=frico-stock-state.service
After=frico-stock-state.service
StartLimitIntervalSec=30
StartLimitBurst=5

[Service]
BindPaths=/run/frico-stock-trial:/var/lib/pico4-stock-slam
ReadOnlyPaths=/usr/lib/pico4-stock-slam /var/mnt/vendor/persist
TimeoutStopSec=10
"""

# A failed prerequisite prevents an ExecStart job (and hence a SteamVR
# restart loop). Do not retain success across subsequent start requests.
READY = f"""[Unit]
Description=Wait for the PICO tracker before SteamVR
After=gamescope-session.service

[Service]
Type=oneshot
ExecStart={CHECK}
TimeoutStartSec=40
Restart=no
"""


def steamvr() -> str:
    return (
        f"""[Unit]
Requires={GATE}
After={GATE}

[Service]
ExecCondition={CHECK} --environment
"""
        + "".join(f"Environment={k}={v}\n" for k, v in stock_ready.STOCK.items())
        + "UnsetEnvironment="
        + " ".join(stock_ready.REMOVE)
        + "\n"
    )


def add(archive: list[CpioEntry]) -> None:
    tree = {item.path: item for item in archive}

    def file(path: str, mode: int = 0o644) -> bytes:
        entry = tree.get(path)
        if not entry or entry.mode != stat.S_IFREG | mode or not entry.data:
            raise ValueError(f"missing or invalid stock trial input: {path}")
        return entry.data

    # The authenticated overlay producer owns the full inventory check.
    for name in (
        "system/bin/bootstrap/linker64",
        "vendor/bin/cdsprpcd",
        "pico4/pico4-slamd",
    ):
        file(ROOT + name, 0o755)
    if file(ROOT + "system/lib64/libandroid.so") != file(ROOT + "pico4/libandroid.so"):
        raise ValueError("stock Android shim mismatch")
    for name in ("pico4/stock-slam", "sm8250/remoteproc-boot"):
        file("private/usr/libexec/" + name, 0o755)
    file(ROOT + "pico4/libpico4-fastrpc-bridge.so")
    file(ROOT + "pico4/libpico4-slam-stubs.so")
    file("private/usr/libexec/overpressure/lib.sh")
    calibration = tree.get("private/usr/share/qcom/pico4/calibration/pvr")
    if (
        not calibration
        or not stat.S_ISLNK(calibration.mode)
        or calibration.data != b"../../../../../mnt/vendor/persist/pvr"
    ):
        raise ValueError("expected same-headset calibration link")
    for unit in (
        "pico4-cdsp",
        "pico4-cdsprpcd",
        "pico4-slamd",
        "pico4-imu-ready",
        "frico-pico4-persist",
        "frico-compressed-home",
    ):
        file(VENDOR + "system/" + unit + ".service")
    file("private/usr/lib/frico/root-status", 0o755)
    file(SYSTEM + "frico-root-status.service")
    trial = file(SYSTEM + "frico-root-status.service.d/trial.conf")
    if [
        line.strip()
        for line in trial.splitlines()
        if line.strip() and not line.lstrip().startswith(b"#")
    ] != [
        b"[Service]",
        b"ExecStart=",
        b"ExecStart=/usr/lib/frico/root-status --allow-bootloader",
    ]:
        raise ValueError("stock RAM trial needs independent bootloader return")
    link = tree.get(SYSTEM + "sysinit.target.wants/frico-root-status.service")
    if (
        not link
        or not stat.S_ISLNK(link.mode)
        or link.data != b"../frico-root-status.service"
    ):
        raise ValueError("stock RAM trial needs early status")
    seed = VENDOR + "user/steamvr.service.d/60-pico4-env.conf"
    lines = file(seed).splitlines()
    for key, value in (stock_ready.PACING | {"PICO4_SLAM_BACKEND": "basalt"}).items():
        if f"Environment={key}={value}".encode() not in lines:
            raise ValueError("unexpected Frame SteamVR seed")
    for path in tree:
        if path == seed or "/systemd/" not in path:
            continue
        relative = path.split("/systemd/", 1)[1]
        unit, dropin, _ = relative.partition(".d/")
        packaged = {
            "system/pico4-cdsp.service",
            "system/pico4-cdsprpcd.service",
            "system/pico4-slamd.service",
        }
        if unit in packaged and path == VENDOR + unit:
            continue
        if unit in packaged | {
            "user/steamvr.service",
            "user/" + GATE,
            "system/" + STATE,
        } and (not dropin or path.endswith(".conf")):
            raise ValueError(f"conflicting trial override: {path}")
    additions = {
        SYSTEM + STATE: PREPARE,
        SYSTEM + "pico4-cdsprpcd" + TRIAL: LAUNCH,
        # Reverse on joint shutdown without pulling in or restarting the user manager.
        SYSTEM + "pico4-slamd" + TRIAL: LAUNCH.replace(
            "[Unit]\n",
            "[Unit]\nBefore=user@1000.service\nBindsTo=pico4-cdsprpcd.service\n",
        ),
        USER + GATE: READY,
        USER + "steamvr" + TRIAL: steamvr(),
    }
    items = [
        CpioEntry(name, stat.S_IFREG | 0o644, text.encode())
        for name, text in additions.items()
    ]
    items += [
        CpioEntry(
            SYSTEM + "multi-user.target.wants/pico4-slamd.service",
            stat.S_IFLNK | 0o777,
            b"/usr/lib/systemd/system/pico4-slamd.service",
        ),
        CpioEntry(
            "private/usr/libexec/frico/stock-ready",
            stat.S_IFREG | 0o644,
            Path(stock_ready.__file__).read_bytes(),
        ),
    ]
    for item in items:
        if item.path in tree or any(p.startswith(item.path + "/") for p in tree):
            raise ValueError(f"stock trial collision: {item.path}")
        for parent in reversed(Path(item.path).parents):
            if parent == Path("."):
                continue
            name = str(parent)
            if name not in tree:
                tree[name] = CpioEntry(name, stat.S_IFDIR | 0o755)
            elif not stat.S_ISDIR(tree[name].mode):
                raise ValueError(f"redirected trial directory: {name}")
        tree[item.path] = item
    archive[:] = tree.values()
