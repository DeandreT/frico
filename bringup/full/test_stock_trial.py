# SPDX-License-Identifier: MIT
"""Only generated units and sparse, synthetic feed headers. No service manager."""

import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import mock_open, patch

from frico_vm.initramfs import CpioEntry
import pack
import stock_ready as ready
import stock_trial as trial


class Feed(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "fixture"
        self.identity = (os.getuid(), os.getgid(), self.path.parent.stat().st_dev)
        self.clock = 10.0
        clock_patch = patch.object(
            ready.time, "monotonic_ns", lambda: int(self.clock * 1e9)
        )
        clock_patch.start()
        self.addCleanup(clock_patch.stop)

    def publish(
        self, magic: bytes = b"PCO4FED7", version: int = 1, age: float = 0
    ) -> None:
        with self.path.open("wb") as f:
            f.write(magic.ljust(8, b"\0") + version.to_bytes(4, "little") + bytes(28))
            f.write(int((self.clock - age) * 1e9).to_bytes(8, "little"))
            f.truncate(11_883_208)
        self.path.chmod(0o660)

    def test_header_only(self) -> None:
        self.publish()
        before = self.path.stat()
        self.assertEqual(
            ready.sample(self.path, *self.identity), (before.st_ino, 10_000_000_000)
        )
        self.assertEqual(self.path.stat().st_mtime_ns, before.st_mtime_ns)
        self.assertIsNone(
            ready.sample(self.path, self.identity[0] + 1, *self.identity[1:])
        )
        self.assertIsNone(
            ready.sample(
                self.path, self.identity[0], self.identity[1] + 1, self.identity[2]
            )
        )
        self.assertIsNone(ready.sample(self.path, *self.identity[:2], -1))
        self.path.chmod(0o640)
        self.assertIsNone(ready.sample(self.path, *self.identity))
        self.publish()
        os.truncate(self.path, 48)
        self.assertIsNone(ready.sample(self.path, *self.identity))
        self.publish()
        with patch.object(ready.os, "pread", return_value=b"short"):
            self.assertIsNone(ready.sample(self.path, *self.identity))
        alias = self.path.with_name("alias")
        alias.symlink_to(self.path)
        self.assertIsNone(ready.sample(alias, *self.identity))
        alias.unlink()
        os.link(self.path, alias)
        self.assertIsNone(ready.sample(self.path, *self.identity))

    def test_invalid(self) -> None:
        for magic, version, age in (
            (b"bad", 1, 0),
            (b"PCO4FED7", 2, 0),
            (b"PCO4FED7", 1, 1),
            (b"PCO4FED7", 1, -1),
        ):
            self.publish(magic, version, age)
            self.assertIsNone(ready.sample(self.path, *self.identity))

    def test_service_context(self) -> None:
        device = self.identity[2]
        mount = f"1 2 {os.major(device)}:{os.minor(device)} / /dev/shm rw - tmpfs tmpfs rw\n".encode()
        with (
            patch.object(ready, "FEED", self.path),
            patch.object(ready.os, "geteuid", return_value=1000),
            patch.object(
                ready.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=42)
            ),
            patch.object(Path, "open", mock_open(read_data=mount)),
            patch.object(sys, "argv", ["stock-ready", "--environment"]),
            patch.dict(os.environ, ready.PACING | ready.STOCK, clear=True),
            patch.object(ready, "sample", return_value=(1, 2)) as sample,
        ):
            self.assertTrue(ready.main())
            sample.assert_called_once_with(self.path, 0, 42, device)
            with patch.object(
                Path, "open", mock_open(read_data=mount.replace(b"tmpfs", b"ext4"))
            ):
                self.assertFalse(ready.main())
            with patch.dict(os.environ, {"VIT_SYSTEM_LIBRARY_PATH": "unexpected"}):
                self.assertFalse(ready.main())
            sample.return_value = None
            self.assertFalse(ready.main())

    def test_delayed_and_replaced(self) -> None:
        def advance(delay: float) -> None:
            self.clock += delay
            if self.clock >= 10.2:
                if self.path.exists() and self.clock < 10.4:
                    self.path.rename(self.path.with_suffix(".old"))
                self.publish()

        with (
            patch.object(ready.time, "monotonic", lambda: self.clock),
            patch.object(ready.time, "sleep", advance),
        ):
            self.assertTrue(ready.wait(self.path, *self.identity))
            self.assertGreaterEqual(self.clock, 10.4)

    def test_bounded_when_skipped_or_stalled(self) -> None:
        def advance(delay: float) -> None:
            self.clock += delay

        with (
            patch.object(ready.time, "monotonic", lambda: self.clock),
            patch.object(ready.time, "sleep", advance),
        ):
            for kind in ("missing", "frozen", "denied"):
                if kind != "missing":
                    self.publish()
                start = self.clock
                with patch.object(
                    ready.os,
                    "open",
                    side_effect=PermissionError if kind == "denied" else os.open,
                ):
                    self.assertFalse(ready.wait(self.path, *self.identity))
                self.assertTrue(35 <= self.clock - start < 35.2)


def fixture() -> list[CpioEntry]:
    system, vendor = trial.SYSTEM, trial.VENDOR + "system/"
    files = [
        CpioEntry(trial.ROOT + name, 0o100755, b"program")
        for name in (
            "system/bin/bootstrap/linker64",
            "vendor/bin/cdsprpcd",
            "pico4/pico4-slamd",
        )
    ]
    for name in (
        "pico4/libandroid.so",
        "system/lib64/libandroid.so",
        "pico4/libpico4-fastrpc-bridge.so",
        "pico4/libpico4-slam-stubs.so",
    ):
        files.append(CpioEntry(trial.ROOT + name, 0o100644, b"library"))
    for name in ("pico4/stock-slam", "sm8250/remoteproc-boot"):
        files.append(CpioEntry("private/usr/libexec/" + name, 0o100755, b"launcher"))
    for name in (
        "pico4-cdsp",
        "pico4-cdsprpcd",
        "pico4-slamd",
        "pico4-imu-ready",
        "frico-pico4-persist",
        "frico-compressed-home",
    ):
        files.append(
            CpioEntry(
                vendor + name + ".service",
                0o100644,
                b"[Service]\nExecStart=/usr/bin/true\n",
            )
        )
    seed = "[Service]\n" + "".join(
        f"Environment={k}={v}\n"
        for k, v in (
            ready.PACING
            | {
                "PICO4_SLAM": "1",
                "PICO4_SLAM_BACKEND": "basalt",
                "VIT_SYSTEM_LIBRARY_PATH": "lib",
                "PICO4_SLAM_VIO_CONFIG": "config",
            }
        ).items()
    )
    return files + [
        CpioEntry("private/usr/libexec/overpressure/lib.sh", 0o100644, b"library"),
        CpioEntry(
            "private/usr/share/qcom/pico4/calibration/pvr",
            0o120777,
            b"../../../../../mnt/vendor/persist/pvr",
        ),
        CpioEntry("private/usr/lib/frico/root-status", 0o100755, b"responder"),
        CpioEntry(
            system + "frico-root-status.service",
            0o100644,
            b"[Unit]\nDefaultDependencies=no\n",
        ),
        CpioEntry(
            system + "sysinit.target.wants/frico-root-status.service",
            0o120777,
            b"../frico-root-status.service",
        ),
        CpioEntry(
            system + "frico-root-status.service.d/trial.conf",
            0o100644,
            b"[Service]\nExecStart=\nExecStart=/usr/lib/frico/root-status --allow-bootloader\n",
        ),
        CpioEntry(
            trial.VENDOR + "user/steamvr.service.d/60-pico4-env.conf",
            0o100644,
            seed.encode(),
        ),
        CpioEntry(
            trial.USER + "steamvr.service.wants/pipewire.service",
            0o120777,
            b"../pipewire.service",
        ),
    ]


class Profile(unittest.TestCase):
    def test_joint_shutdown_orders_only(self) -> None:
        archive = fixture()
        trial.add(archive)
        references = [
            (entry.path, line)
            for entry in archive
            if entry.path.startswith((trial.SYSTEM, trial.USER))
            for line in entry.data.splitlines()
            if b"user@1000.service" in line
        ]
        self.assertEqual(
            references,
            [(trial.SYSTEM + "pico4-slamd" + trial.TRIAL, b"Before=user@1000.service")],
        )
        # Skipped or failed system prerequisites cannot be replaced by login.
        tree = {entry.path: entry.data.splitlines() for entry in archive}
        for child, parent in (
            (
                trial.STATE,
                "frico-pico4-persist.service pico4-cdsp.service pico4-imu-ready.service",
            ),
            ("pico4-cdsprpcd" + trial.TRIAL, trial.STATE),
            ("pico4-slamd" + trial.TRIAL, trial.STATE),
        ):
            for key in ("BindsTo=", "After="):
                self.assertIn((key + parent).encode(), tree[trial.SYSTEM + child])
        self.assertIn(
            b"BindsTo=pico4-cdsprpcd.service",
            tree[trial.SYSTEM + "pico4-slamd" + trial.TRIAL],
        )

    def test_effective(self) -> None:
        archive = fixture()
        old = archive.copy()
        trial.add(archive)
        tree = {e.path: e for e in archive}
        for e in old:
            self.assertEqual(tree[e.path], e)
        self.assertEqual(
            tree[trial.SYSTEM + "multi-user.target.wants/pico4-slamd.service"].data,
            b"/usr/lib/systemd/system/pico4-slamd.service",
        )
        prep = tree[trial.SYSTEM + trial.STATE].data.decode()
        self.assertIn(
            "BindsTo=frico-pico4-persist.service pico4-cdsp.service pico4-imu-ready.service",
            prep,
        )
        self.assertIn("RuntimeDirectoryMode=0700", prep)
        for service in ("pico4-slamd", "pico4-cdsprpcd"):
            conf = tree[trial.SYSTEM + service + trial.TRIAL].data.decode()
            self.assertIn("After=frico-stock-state.service", conf)
            self.assertIn(
                "BindPaths=/run/frico-stock-trial:/var/lib/pico4-stock-slam", conf
            )
            self.assertIn(
                "ReadOnlyPaths=/usr/lib/pico4-stock-slam /var/mnt/vendor/persist", conf
            )
            self.assertNotIn("ExecStart=", conf)
        gate = tree[trial.USER + trial.GATE].data.decode()
        self.assertIn("TimeoutStartSec=40", gate)
        self.assertNotIn("RemainAfterExit", gate)
        stock = tree[trial.USER + "steamvr" + trial.TRIAL].data.decode()
        self.assertIn("Requires=" + trial.GATE, stock)
        self.assertIn("After=" + trial.GATE, stock)
        self.assertNotIn("Restart=", stock)
        seed = tree[
            trial.VENDOR + "user/steamvr.service.d/60-pico4-env.conf"
        ].data.decode()
        env = {}
        for line in (seed + stock).splitlines():
            if line.startswith("Environment="):
                _, key, value = line.split("=", 2)
                env[key] = value
            if line.startswith("UnsetEnvironment="):
                for key in line.split("=")[1].split():
                    env.pop(key)
        self.assertEqual(env, ready.PACING | ready.STOCK)
        with patch.dict(os.environ, env, clear=True):
            self.assertTrue(ready.environment())
            os.environ["PICO4_SLAM_BACKEND"] = "typo"
            self.assertFalse(ready.environment())
        jobs = {e.path for e in pack.frame_jobs(set(tree), cv_excluded=True)}
        self.assertIn(trial.SYSTEM + "dsp_service.service", jobs)
        self.assertFalse(jobs & tree.keys())

    def test_conflicts(self) -> None:
        for path in (
            trial.USER + "steamvr.service.d/99-other.conf",
            trial.SYSTEM + "pico4-slamd.service",
            trial.USER + trial.GATE,
            trial.SYSTEM + "pico4-cdsp.service.d/skip.conf",
        ):
            with self.assertRaises(ValueError):
                trial.add([*fixture(), CpioEntry(path, 0o100644, b"other")])
        for suffix in (
            "trial.conf",
            "/pvr",
            "/system/lib64/libandroid.so",
            "/60-pico4-env.conf",
        ):
            with self.assertRaises(ValueError):
                trial.add([e for e in fixture() if not e.path.endswith(suffix)])

    def test_volatile_only(self) -> None:
        path = Path("unused")
        for kernel, state in ((None, None), (path, path)):
            with self.assertRaisesRegex(ValueError, "stock-ram-trial"):
                pack.pack(
                    path,
                    path,
                    "",
                    path,
                    None,
                    path,
                    "btrfs",
                    path,
                    False,
                    [],
                    stock_ram_trial=True,
                    cv_kernel=kernel,
                    state_spec=state,
                )
