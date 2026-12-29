# SPDX-License-Identifier: MIT
"""Generated replies only. Replace the library loader before any request."""

from collections.abc import Callable
from threading import Event
import unittest
from unittest.mock import Mock, patch

import maintenance as m


class Maintenance(unittest.TestCase):
    def setUp(self) -> None:
        self.cancel = Event()
        self.sd = Mock()
        self.sd.sd_bus_open_system.return_value = 0
        self.sd.sd_bus_get_allow_interactive_authorization.return_value = 0
        self.sd.sd_bus_set_method_call_timeout.return_value = 0
        self.sd.sd_bus_message_at_end.return_value = 1
        self.sd.sd_bus_call_method.return_value = 1
        self.fields: dict[bytes, tuple[bytes | int, ...]] = {
            b"CanRebootParameter": (b"yes",),
            b"CanReboot": (b"yes",),
            b"RebootToFirmwareSetup": (0,),
            b"RebootToBootLoaderEntry": (b"",),
            b"RebootToBootLoaderMenu": (m._INFINITY,),
            b"BlockInhibited": (b"sleep:idle",),
            b"BlockWeakInhibited": (b"",),
            b"PreparingForSleep": (0,),
            b"PreparingForShutdown": (0,),
            b"ScheduledShutdown": (b"", 0),
        }
        self.values: list[bytes | OSError] = [b"", b"", b"bootloader"]
        for p in (
            patch.object(m.c, "CDLL", return_value=self.sd),
            patch.object(m, "_controls_context", return_value=True),
            patch.object(m._Login1, "_read", side_effect=self.read),
        ):
            p.start()
            self.addCleanup(p.stop)

    def read(self, name: bytes, signature: bytes = b"s") -> tuple[bytes | int, ...]:
        if name != b"RebootParameter":
            return self.fields[name]
        value = self.values.pop(0)
        if isinstance(value, OSError):
            raise value
        return (value,)

    def request(self, confirm: Callable[[], bool] = lambda: True) -> m.Result:
        return m.request_bootloader(confirm=confirm, cancelled=self.cancel)

    def writes(self) -> list[tuple[bytes, bytes, bytes | int]]:
        return [
            (call.args[4], call.args[7], call.args[8])
            for call in self.sd.sd_bus_call_method.call_args_list
        ]

    def test_only_fixed_noninteractive_pair(self) -> None:
        self.assertEqual(self.request(), m.Result("accepted", "bootloader"))
        self.assertEqual(
            self.writes(),
            [(b"SetRebootParameter", b"s", b"bootloader"), (b"Reboot", b"b", 0)],
        )

    def test_cancel_and_reentry(self) -> None:
        def confirm() -> bool:
            self.assertEqual(self.request().request, "busy")
            self.cancel.set()
            return True

        self.assertEqual(self.request(lambda: False).request, "cancelled")
        self.assertEqual(self.request(confirm).request, "cancelled")
        self.assertEqual(self.request().request, "cancelled")
        self.assertFalse(self.writes())

    def test_live_conflicts(self) -> None:
        for key, value in (
            (b"CanRebootParameter", (b"challenge",)),
            (b"CanReboot", (b"no",)),
            (b"CanReboot", (b"na",)),
            (b"BlockInhibited", (b"shutdown:sleep",)),
            (b"BlockWeakInhibited", (b"idle:shutdown",)),
            (b"PreparingForSleep", (1,)),
            (b"PreparingForShutdown", (1,)),
            (b"ScheduledShutdown", (b"poweroff", 42)),
            (b"RebootToBootLoaderMenu", (0,)),
            (b"RebootToBootLoaderEntry", (b"other",)),
            (b"RebootToFirmwareSetup", (1,)),
        ):
            with patch.dict(self.fields, {key: value}):
                self.assertEqual(self.request().request, "blocked")
        for selection in ([b"bootloader"], [b"", b"other"]):
            self.values = list(selection)
            self.assertEqual(self.request().request, "blocked")
        self.assertFalse(self.writes())

    def test_confirmation_does_not_reserve_state(self) -> None:
        def changed() -> bool:
            self.fields[b"PreparingForShutdown"] = (1,)
            return True

        self.assertEqual(self.request(changed).request, "blocked")
        self.assertFalse(self.writes())

    def test_setter_failure_and_changed_readback(self) -> None:
        for failure, expected in (
            (m._Refused(), "setter-refused"),
            (TimeoutError(), "setter-uncertain"),
        ):
            self.values = [b"", b"", b""]
            with patch.object(m._Login1, "_send", side_effect=failure) as send:
                self.assertEqual(self.request(), m.Result(expected, "empty"))
                send.assert_called_once_with(reboot=False)
        for value in (b"", b"other", OSError()):
            self.values = [b"", b"", value]
            self.sd.sd_bus_call_method.reset_mock()
            self.assertEqual(self.request().request, "stopped")
            self.assertEqual(
                self.writes(), [(b"SetRebootParameter", b"s", b"bootloader")]
            )

    def test_no_blind_clear_or_retry(self) -> None:
        for failure, expected in (
            (m._Refused(), "reboot-refused"),
            (TimeoutError(), "reboot-uncertain"),
        ):
            for value, label in (
                (b"", "empty"),
                (b"other", "other"),
                (b"bootloader", "bootloader"),
                (OSError(), "unknown"),
            ):
                self.values = [b"", b"", b"bootloader", value]
                with patch.object(
                    m._Login1, "_send", side_effect=[None, failure]
                ) as send:
                    result = self.request()
                    self.assertEqual(
                        (result.request, result.selection), (expected, label)
                    )
                    self.assertEqual(
                        [c.kwargs["reboot"] for c in send.call_args_list], [False, True]
                    )

    def test_inhibitor_after_set(self) -> None:
        def inhibit(*args: object) -> int:
            self.fields[b"BlockInhibited"] = (b"shutdown",)
            return 1

        self.sd.sd_bus_call_method.side_effect = inhibit
        self.assertEqual(self.request(), m.Result("stopped", "bootloader"))
        self.assertEqual(len(self.writes()), 1)

    def test_wrong_context_or_interactive(self) -> None:
        with patch.object(m, "_controls_context", return_value=False):
            self.assertEqual(self.request().request, "unavailable")
        self.sd.sd_bus_open_system.assert_not_called()
        self.sd.sd_bus_get_allow_interactive_authorization.return_value = 1
        self.assertEqual(self.request().request, "blocked")
        self.assertFalse(self.writes())
