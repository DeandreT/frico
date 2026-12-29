# SPDX-License-Identifier: MIT
import ctypes as c
import errno
from pathlib import Path
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

import login
import supervisor


def status(**values: int) -> bytes:
    fields = {
        "CapInh": 0,
        "CapPrm": 0,
        "CapEff": 0,
        "CapBnd": 0x1FFFFFFFFFF,
        "CapAmb": 0,
    }
    fields.update(values)
    return "".join(f"{k}:\t{v:016x}\n" for k, v in fields.items()).encode()


class Session(unittest.TestCase):
    def setUp(self) -> None:
        self.env = {}
        self.fields = {
            "is_active": 1,
            "is_remote": 0,
            "get_uid": 1000,
            "get_vt": 1,
            "get_tty": b"tty1",
            "get_class": b"user",
            "get_type": b"tty",
            "get_seat": b"seat0",
        }
        self.ids = [b"c3", b"c3"]
        self.buffers = []
        self.api = Mock()
        self.enterContext(patch.object(login.c, "CDLL", return_value=self.api))
        self.sd = login.Login()
        self.api.sd_pid_get_session.side_effect = self.caller
        for name in self.fields:
            getattr(self.api, "sd_session_" + name).side_effect = (
                lambda sid, *out, name=name: self.field(name, sid, *out)
            )
        self.enterContext(patch.object(login.os, "getuid", return_value=1000))
        self.enterContext(patch.object(login.os, "geteuid", return_value=1000))
        self.ttyname = self.enterContext(
            patch.object(login.os, "ttyname", return_value="/dev/tty1")
        )
        self.access = self.enterContext(
            patch.object(login.os, "access", return_value=True)
        )
        self.paths = self.enterContext(patch.object(login, "Path"))
        self.node = self.paths.return_value
        self.node.resolve.return_value = self.node
        self.node.lstat.return_value = SimpleNamespace(st_uid=1000, st_mode=0o40700)
        self.node.read_text.return_value = "tty1\n"
        self.node.read_bytes.return_value = status()
        self.report = Mock()

    def assign(self, out: "c._CArgObject", value: int | bytes | None) -> int:
        if isinstance(value, int) and value < 0:
            return value
        if isinstance(value, bytes):
            buf = c.create_string_buffer(value)
            self.buffers.append(buf)
            c.cast(out, c.POINTER(c.c_char_p))[0] = c.cast(buf, c.c_char_p)
        elif value is not None:
            c.cast(out, c.POINTER(c.c_uint))[0] = value
        return 0

    def caller(self, pid: int, out: "c._CArgObject") -> int:
        self.assertEqual(pid, 0)
        return self.assign(out, self.ids.pop(0))

    def field(self, name: str, sid: bytes, *out: "c._CArgObject") -> int:
        self.assertEqual(sid, b"c3")
        value = self.fields[name]
        if out:
            return self.assign(out[0], value)
        assert isinstance(value, int)
        return value

    def refuse(self, original: str | None = None) -> None:
        before = self.env.copy()
        with self.assertRaises((ValueError, OSError)):
            login.validate(self.sd, self.env, original, report=self.report)
        self.assertEqual(before, self.env)

    def test_missing_or_matching_id(self) -> None:
        for initial in (
            {},
            {"XDG_SESSION_ID": "c3", "XDG_RUNTIME_DIR": "/run/user/1000"},
        ):
            self.ids = [b"c3", b"c3"]
            self.assertEqual(login.validate(self.sd, initial, report=self.report), "c3")
            self.assertEqual(initial["XDG_SESSION_ID"], "c3")
            self.assertEqual(initial["XDG_RUNTIME_DIR"], "/run/user/1000")
            self.assertEqual(initial["XDG_SEAT"], "seat0")
        self.assertEqual(self.api.free.call_count, 12)

    def test_absent_or_changed_caller(self) -> None:
        self.env["XDG_SESSION_ID"] = "c3"
        for ids in (
            [-errno.ENODATA],
            [-errno.EACCES],
            [None],
            [b""],
            [b"../other"],
            [b"c3", b"c4"],
        ):
            self.ids = ids
            self.refuse()
        self.ids = [b"c3"]
        self.refuse("c4")

    def test_conflict(self) -> None:
        for key, value in (
            ("SESSION_ID", ""),
            ("SESSION_ID", "c4"),
            ("RUNTIME_DIR", "/tmp"),
            ("VTNR", "2"),
            ("SESSION_TYPE", "x11"),
            ("SEAT", "seat1"),
            ("SESSION_CLASS", "manager"),
        ):
            self.env = {"XDG_" + key: value}
            self.ids = [b"c3"]
            self.refuse()

    def test_session_properties(self) -> None:
        for key, old in self.fields.items():
            for bad in (-errno.EIO, int(not old) if isinstance(old, int) else b"wrong"):
                with self.subTest(key=key, bad=bad):
                    self.ids = [b"c3"]
                    self.fields[key] = bad
                    self.refuse()
            self.fields[key] = old

    def test_local_and_runtime(self) -> None:
        for uid, mode in ((0, 0o40700), (1000, 0o40755), (1000, 0o120700)):
            self.node.lstat.return_value = SimpleNamespace(st_uid=uid, st_mode=mode)
            self.refuse()
        self.node.lstat.return_value = SimpleNamespace(st_uid=1000, st_mode=0o40700)
        self.node.resolve.return_value = Path("/elsewhere")
        self.refuse()
        self.node.resolve.return_value = self.node
        self.access.return_value = False
        self.refuse()
        self.access.return_value = True
        self.node.read_text.side_effect = ["tty2\n", "tty1\n"]
        self.refuse()
        self.node.read_bytes.return_value = b"CapEff: 1\n"
        self.refuse()
        self.api.sd_pid_get_session.assert_not_called()

    def test_snapshot_rejects_missing_malformed_and_duplicate(self) -> None:
        row = b"CapEff:\t0000000000000000\n"
        for replacement, reason in (
            (b"", "missing"),
            (row * 2, "malformed"),
            (b"CapEff: private\xff\n", "malformed"),
            (b"CapEff:\t0\n", "malformed"),
        ):
            with self.subTest(reason=reason):
                self.node.read_bytes.return_value = status(CapAmb=4).replace(
                    row, replacement
                )
                with self.assertRaisesRegex(
                    login.Failure, rf"^local\.CapEff\.{reason}$"
                ):
                    login.validate(self.sd, self.env, report=self.report)
                self.report.assert_called_with(
                    "capabilities",
                    "entry",
                    "CapEff=" + reason,
                    "CapPrm=0000000000000000",
                    "CapAmb=0000000000000004",
                    "CapInh=0000000000000000",
                    "CapBnd=000001ffffffffff",
                )
        self.api.cap_init.assert_not_called()
        self.node.lstat.assert_not_called()

    def test_drop_order(self) -> None:
        events = Mock()
        for name, method in (
            ("read", self.node.read_bytes),
            ("report", self.report),
            ("apply", self.api.cap_set_proc),
            ("runtime", self.node.lstat),
            ("caller", self.api.sd_pid_get_session),
        ):
            events.attach_mock(method, name)
        self.api.cap_init.return_value = 123
        self.api.cap_set_proc.return_value = 0
        self.node.read_bytes.side_effect = [
            status(CapEff=1 << 35, CapPrm=1 << 35, CapInh=1 << 35, CapAmb=1 << 35),
            status(),
            status(),
        ]
        self.assertEqual(login.validate(self.sd, self.env, report=self.report), "c3")
        self.assertEqual(
            [c[0] for c in events.mock_calls][:7],
            ["read", "report", "apply", "read", "report", "runtime", "caller"],
        )
        self.assertEqual(
            self.report.call_args_list[0].args[2], "CapEff=0000000800000000"
        )
        self.assertEqual(
            self.report.call_args_list[1].args[1:3],
            ("after-drop", "CapEff=0000000000000000"),
        )
        self.ids = [b"c3", b"c3"]
        login.validate(self.sd, self.env, "c3", report=self.report)
        self.api.cap_set_proc.assert_called_once_with(123)
        self.api.cap_free.assert_called_once_with(123)

    def test_drop_errors(self) -> None:
        self.node.read_bytes.return_value = status(CapPrm=1)
        self.api.cap_set_proc.return_value = -1
        for handle, op, err in (
            (None, "cap_init", errno.ENOMEM),
            (42, "cap_set_proc", errno.EPERM),
        ):
            self.api.cap_init.return_value = handle
            with (
                patch.object(login.c, "get_errno", return_value=err),
                self.assertRaises(login.Failure) as caught,
            ):
                login.validate(self.sd, self.env, report=self.report)
            self.assertEqual(
                (caught.exception.operation, caught.exception.number),
                ("local." + op, err),
            )
        self.api.cap_free.assert_called_once_with(42)
        self.node.lstat.assert_not_called()

    def test_residual_and_reappearing_caps(self) -> None:
        self.api.cap_set_proc.return_value = 0
        for field in ("CapEff", "CapPrm", "CapAmb", "CapInh"):
            data = status(**{field: 2})
            for original in (None, "c3"):
                self.api.cap_set_proc.reset_mock()
                self.node.read_bytes.return_value = data
                with self.assertRaises(login.Failure) as caught:
                    login.validate(self.sd, self.env, original, report=self.report)
                self.assertEqual(caught.exception.operation, f"local.{field}.nonzero")
                self.assertEqual(
                    self.api.cap_set_proc.call_count, int(original is None)
                )
        self.node.lstat.assert_not_called()
        self.assertFalse(self.env)

    def test_missing_runtime(self) -> None:
        self.node.lstat.side_effect = FileNotFoundError(errno.ENOENT, "private")
        with self.assertRaises(login.Failure) as caught:
            login.validate(self.sd, self.env, report=self.report)
        self.assertEqual(
            (caught.exception.operation, caught.exception.number),
            ("local.runtime_lstat", errno.ENOENT),
        )
        self.assertFalse(self.env)
        self.api.sd_pid_get_session.assert_not_called()

    def test_local_diagnostics(self) -> None:
        for op, method, values in (
            ("local.ttyname", self.ttyname, []),
            ("local.foreground", self.node.read_text, []),
            ("local.proc_status", self.node.read_bytes, []),
            ("local.runtime_resolve", self.node.resolve, []),
        ):
            with self.subTest(op=op):
                method.side_effect = [*values, PermissionError(errno.EACCES, "private")]
                with self.assertRaises(login.Failure) as caught:
                    login.validate(self.sd, self.env, report=self.report)
                self.assertEqual(
                    (caught.exception.operation, caught.exception.number),
                    (op, errno.EACCES),
                )
                self.assertNotIn("private", str(caught.exception))
                method.side_effect = None
                self.assertFalse(self.env)

    def test_session_errno(self) -> None:
        for field, old in self.fields.items():
            with self.subTest(field=field):
                self.ids = [b"c3"]
                self.fields[field] = -errno.ENOENT
                with self.assertRaises(login.Failure) as caught:
                    login.validate(self.sd, self.env, report=self.report)
                self.assertEqual(
                    (caught.exception.operation, caught.exception.number),
                    ("sd_session_" + field, errno.ENOENT),
                )
                self.assertFalse(self.env)
                self.fields[field] = old

    def test_worker_exports_only_verified_session(self) -> None:
        def access() -> None:
            settle.assert_called_once_with(
                ["/usr/bin/udevadm", "settle", "--timeout=10"], timeout=15, check=True
            )
            self.assertEqual(supervisor.os.environ["XDG_SESSION_ID"], "c3")
            self.assertEqual(supervisor.os.environ["XDG_RUNTIME_DIR"], "/run/user/1000")
            raise PermissionError(errno.EACCES, "generated")

        with (
            patch.object(supervisor.os, "environ", {}),
            patch.object(supervisor.signal, "signal"),
            patch.object(supervisor.signal, "alarm"),
            patch.object(supervisor.time, "sleep"),
            patch.object(supervisor, "processes", return_value={}),
            patch.object(supervisor, "Path") as path,
            patch.object(supervisor, "log") as log,
            patch.object(supervisor, "preflight", side_effect=access),
            patch.object(supervisor.sp, "run") as settle,
            patch.object(supervisor.sp, "Popen") as spawn,
        ):
            path.return_value.read_text.return_value = ""
            self.assertEqual(supervisor.main(), 1)
            log.assert_any_call("incomplete", "access", "PermissionError", errno.EACCES)
            spawn.assert_not_called()

    def test_settlement_order_and_failures(self) -> None:
        command = ["/usr/bin/udevadm", "settle", "--timeout=10"]
        expected = call(command, timeout=15, check=True)
        for results, stage, detail in (
            ([subprocess.TimeoutExpired(command, 15)], "coldplug-settle", "-"),
            ([subprocess.CalledProcessError(1, command)], "coldplug-settle", "exit=1"),
            (
                [FileNotFoundError(errno.ENOENT, "generated")],
                "coldplug-settle",
                errno.ENOENT,
            ),
            (
                [None, subprocess.CalledProcessError(2, command)],
                "producer-settle",
                "exit=2",
            ),
            ([None, None], "producer", errno.EACCES),
        ):
            self.ids = [b"c3", b"c3"]
            with (
                self.subTest(stage=stage, detail=detail),
                patch.object(supervisor.os, "environ", {}),
                patch.object(supervisor.signal, "signal"),
                patch.object(supervisor.signal, "alarm") as alarm,
                patch.object(supervisor.time, "sleep"),
                patch.object(supervisor, "processes", return_value={}),
                patch.object(supervisor, "Path") as path,
                patch.object(supervisor, "ROOT") as root,
                patch.object(supervisor, "log") as log,
                patch.object(supervisor, "preflight") as access,
                patch.object(supervisor.sp, "run", side_effect=results) as settle,
                patch.object(supervisor, "helper") as helper,
                patch.object(supervisor, "stop", return_value=True),
                patch.object(
                    supervisor.route,
                    "bind",
                    side_effect=PermissionError(errno.EACCES, "generated"),
                ) as bind,
                patch.object(supervisor.sp, "Popen") as spawn,
            ):
                path.return_value.read_text.return_value = ""
                root.__truediv__.return_value.read_text.return_value = "3855"
                helper.return_value.stdout.readline.return_value = (
                    b"NODES input0 input1\n"
                )
                events = Mock()
                for name, child in (
                    ("settle", settle),
                    ("access", access),
                    ("helper", helper),
                    ("bind", bind),
                ):
                    events.attach_mock(child, name)
                self.assertEqual(supervisor.main(), 1)
                order = [c[0] for c in events.mock_calls if "." not in c[0]]
                wanted = ["settle"]
                if len(results) == 2:
                    wanted.extend(["access", "helper", "settle"])
                if stage == "producer":
                    wanted.append("bind")
                self.assertEqual(order, wanted)
                self.assertEqual(settle.call_args_list, [expected] * len(results))
                self.assertEqual(alarm.call_args_list, [call(540), call(0)])
                (failure,) = [
                    c.args for c in log.call_args_list if c.args[0] == "incomplete"
                ]
                self.assertEqual((failure[1], failure[3]), (stage, detail))
                spawn.assert_not_called()

    def test_worker_stops_before_access(self) -> None:
        self.ids = [-errno.ENODATA]
        with (
            patch.object(supervisor.signal, "signal"),
            patch.object(supervisor.signal, "alarm"),
            patch.object(supervisor.time, "sleep"),
            patch.object(supervisor, "processes", return_value={}),
            patch.object(supervisor, "Path") as path,
            patch.object(supervisor, "log") as log,
            patch.object(supervisor, "preflight") as access,
            patch.object(supervisor.sp, "run") as settle,
            patch.object(supervisor.sp, "Popen") as spawn,
        ):
            path.return_value.read_text.return_value = ""
            self.assertEqual(supervisor.main(), 1)
            log.assert_any_call(
                "incomplete",
                "session",
                "operation=sd_pid_get_session",
                f"errno={errno.ENODATA}",
            )
            access.assert_not_called()
            settle.assert_not_called()
            spawn.assert_not_called()
            self.api.cap_init.assert_not_called()
            self.node.read_bytes.return_value = status(CapEff=1)
            self.api.cap_set_proc.return_value = 0
            self.assertEqual(supervisor.main(), 1)
            log.assert_any_call(
                "incomplete", "session", "operation=local.CapEff.nonzero", "errno=-"
            )
            access.assert_not_called()
            settle.assert_not_called()
            spawn.assert_not_called()
