# SPDX-License-Identifier: MIT
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from string import punctuation
from threading import Event
import unittest
from unittest.mock import Mock, patch

import dashboard
import wifi
from wifi_panel import WifiPanel

HOME = wifi.Network("owner", "device", "ap", "address", "Home", 256, "", "", "")


class Dashboard(unittest.TestCase):
    def setUp(self) -> None:
        pool = ThreadPoolExecutor(1)
        self.addCleanup(pool.shutdown)
        self.ui = WifiPanel(pool)
        worker = patch(
            "wifi.request", return_value=wifi.Result("DISCONNECTED", (HOME,))
        )
        guard = patch("wifi_panel.protect_entry", return_value=True)
        self.worker = worker.start()
        self.addCleanup(worker.stop)
        guard.start()
        self.addCleanup(guard.stop)

    def finish(self) -> None:
        assert self.ui.pending
        self.ui.pending.result(timeout=2)
        self.assertTrue(self.ui.tick())
        dashboard.frame(self.ui)

    def enter(self) -> None:
        self.ui.click("WI-FI")
        self.finish()
        self.ui.click("ROW 0")

    def test_keyboard(self) -> None:
        self.enter()
        keys = set(self.ui.buttons)
        for action in ("ABC", "#+="):
            self.ui.click(action)
            keys.update(self.ui.buttons)
            dashboard.frame(self.ui)
        self.assertTrue(set(map(chr, range(33, 127))) <= keys)
        for key in punctuation:
            self.ui.click(key)
        self.ui.click("SPACE")
        self.ui.click("DELETE")
        self.assertTrue(self.ui.password == punctuation.encode())
        self.assertNotIn(punctuation, str(self.ui.lines))
        for _ in range(64):
            self.ui.click("!")
        self.assertEqual(len(self.ui.password), 63)
        dashboard.frame(self.ui)
        self.ui.click("REVIEW")
        self.ui.click("CANCEL")
        self.assertFalse(self.ui.password)
        self.worker.assert_called_once()

    def test_pointer_and_hide_event(self) -> None:
        self.enter()
        vr = Mock()
        vr.visible.return_value = vr.active.return_value = True
        down = (301, 0, 0, 75, 450, 1, 0)
        up = (302, 0, 0, 75, 450, 1, 0)
        vr.events.side_effect = [[], [down, up], [(501, *down[1:])], [(700, *down[1:])]]
        lengths = []

        def paint(_panel: object = None) -> None:
            lengths.append(len(self.ui.password))

        vr.paint.side_effect = paint
        with (
            patch.object(dashboard.time, "sleep"),
            patch.object(dashboard.time, "monotonic", side_effect=range(100)),
        ):
            dashboard.interact(vr, self.ui, lambda: False)
        self.assertEqual(lengths[-2:], [1, 0])
        self.assertFalse(self.ui.mode)

    def test_hidden_and_short(self) -> None:
        self.enter()
        self.ui.click("a")
        self.ui.click("REVIEW")
        self.ui.click("CONNECT")
        self.assertEqual(self.ui.mode, "entry")
        self.ui.hide()
        self.assertFalse(self.ui.password)
        self.assertIsNone(self.ui.selected)
        self.worker.assert_called_once()

    def test_saved_and_lost_reply(self) -> None:
        saved = replace(HOME, profile="saved")
        self.worker.return_value = wifi.Result("DISCONNECTED", (saved,))
        self.enter()
        self.assertEqual(self.ui.mode, "review")
        self.ui.click("REFRESH")
        self.worker.assert_called_once()
        self.worker.return_value = wifi.Result("OUTCOME UNKNOWN", uncertain=True)
        self.ui.click("CONNECT")
        self.ui.click("CONNECT")
        self.finish()
        self.assertEqual(self.worker.call_count, 2)
        self.assertEqual(self.worker.call_args.args[2], saved)
        self.worker.return_value = wifi.Result("DISCONNECTED", (saved,))
        self.ui.click("REFRESH")
        self.finish()
        self.assertEqual(self.ui.buttons, ("BACK", "REFRESH"))

    def test_confirmed_request_survives_back_and_reopen(self) -> None:
        saved = replace(HOME, profile="saved")
        available = wifi.Result("DISCONNECTED", (saved,))
        self.worker.return_value = available
        self.enter()
        release = Event()

        def activate(cancel: Event, *_args: object) -> wifi.Result:
            self.assertTrue(release.wait(2))
            self.assertFalse(cancel.is_set())
            return wifi.Result("CONNECTION DENIED")

        self.worker.side_effect = activate
        self.ui.click("CONNECT")
        self.ui.click("BACK")
        self.ui.click("WI-FI")
        self.ui.hide()
        self.ui.click("WI-FI")
        self.ui.click("CONNECT")
        release.set()
        self.finish()
        self.assertEqual(self.worker.call_count, 2)
        self.assertEqual(self.ui.title, "CONNECTION DENIED")
        self.worker.side_effect = None
        self.ui.click("REFRESH")
        self.finish()
        self.ui.click("ROW 0")
        self.assertIn("CONNECT", self.ui.buttons)
        self.assertEqual(self.worker.call_count, 3)

    def test_hide_cancels_browsing(self) -> None:
        self.ui.click("WI-FI")
        self.ui.hide()
        assert self.ui.pending
        self.ui.pending.result(timeout=2)
        self.assertFalse(self.ui.tick())
        self.assertTrue(self.worker.call_args.args[0].is_set())
        self.assertFalse(self.ui.mode)

    def test_untrusted_names(self) -> None:
        for raw in (b"", b"\0", b"\n", b" Home", b"Home ", b"\xff", b"x" * 33):
            self.assertFalse(wifi.display_name(raw))
        self.worker.return_value = wifi.Result(
            "DISCONNECTED",
            (replace(HOME, name=punctuation, unsupported="CHECK SAVED PROFILES"),),
        )
        self.enter()
        self.assertEqual(self.ui.mode, "list")
        self.assertIsNone(self.ui.selected)


class Backend(unittest.TestCase):
    def test_security_and_saved_profile_conflicts(self) -> None:
        manager = Mock(spec=wifi.Manager)
        manager.device = HOME.device
        manager.owner = HOME.owner
        ap = {"Mode": 2, "Ssid": b"Home", "HwAddress": HOME.address, "RsnFlags": 0}
        manager.props.return_value = ap
        for flags in (0, 512, 1024):
            ap["RsnFlags"] = flags
            self.assertTrue(wifi.Manager.access_point(manager, "ap", {}).unsupported)
        ap["RsnFlags"] = 256
        profile = wifi.Saved("profile", "id", "wpa-psk")
        for matches in ([profile, profile], [wifi.Saved("other", "id", "sae")]):
            self.assertTrue(
                wifi.Manager.access_point(manager, "ap", {b"Home": matches}).unsupported
            )

    def test_saved_bssid_before_same_name_collapse(self) -> None:
        manager = Mock(spec=wifi.Manager, device=HOME.device, owner=HOME.owner)
        manager.status.return_value = None
        manager.profiles.side_effect = lambda: wifi.Manager.profiles(manager)
        manager.access_point.side_effect = lambda path, saved: (
            wifi.Manager.access_point(manager, path, saved)
        )
        ap = {"Mode": 2, "Ssid": b"Home", "RsnFlags": 256}
        manager.props.side_effect = lambda path, _: {
            **ap,
            "HwAddress": "02:00:00:00:00:" + path,
        }
        for restriction in (
            b"\x02\0\0\0\0\xab",
            b"\x02\0\0\0\0\xac",
            b"",
            b"short",
            "invalid",
        ):
            settings = {
                wifi.WLAN: {"ssid": b"Home", "bssid": restriction},
                wifi.SECURITY: {"key-mgmt": "wpa-psk"},
                "connection": {"uuid": "id"},
            }
            manager.call.side_effect = [(["saved"],), (settings,), (["01", "AB"],)]
            (item,) = wifi.Manager.browse(manager, False, Event()).networks
            if restriction == b"\x02\0\0\0\0\xab":
                self.assertEqual((item.path, item.profile), ("AB", "saved"))
                self.assertFalse(item.unsupported)
            else:
                self.assertEqual(item.unsupported, "CHECK SAVED PROFILES")

    def test_refusal_only_at_activation(self) -> None:
        class BusError(Exception):
            def get_dbus_name(self) -> str:
                return str(self.args[0])

        saved = replace(HOME, profile="saved")
        manager = Mock(spec=wifi.Manager, device=HOME.device)
        manager.dbus = Mock(DBusException=BusError)
        manager.access_point.return_value = saved
        manager.status.return_value = None
        denied = BusError(wifi.NM + ".PermissionDenied", punctuation)
        manager.call.side_effect = denied
        result = wifi.Manager.connect(manager, saved, bytearray(), Event())
        self.assertEqual(result, wifi.Result("CONNECTION DENIED"))
        manager.call.side_effect = BusError("org.freedesktop.DBus.Error.NoReply")
        self.assertTrue(
            wifi.Manager.connect(manager, saved, bytearray(), Event()).uncertain
        )
        manager.call.side_effect = None
        manager.call.return_value = ("active",)
        manager.confirm.side_effect = denied
        self.assertTrue(
            wifi.Manager.connect(manager, saved, bytearray(), Event()).uncertain
        )
        self.assertEqual(manager.call.call_count, 3)
        manager.access_point.return_value = HOME
        manager.call.side_effect = BusError(
            "org.freedesktop.DBus.Error.AccessDenied", punctuation
        )
        secret = bytearray(punctuation.encode())
        self.assertEqual(wifi.Manager.connect(manager, HOME, secret, Event()), result)
        self.assertFalse(secret)

    def test_changed_or_busy(self) -> None:
        manager = Mock(spec=wifi.Manager)
        manager.access_point.return_value = replace(HOME, address="other")
        self.assertEqual(
            wifi.Manager.connect(manager, HOME, bytearray(), Event()).status,
            "NETWORK CHANGED",
        )
        manager.access_point.return_value = HOME
        manager.status.return_value = wifi.Result("CONNECTED")
        self.assertEqual(
            wifi.Manager.connect(manager, HOME, bytearray(), Event()).status,
            "WI-FI BUSY",
        )
        manager.call.assert_not_called()

    def test_handoff_and_error_redaction(self) -> None:
        manager = Mock(spec=wifi.Manager)
        manager.access_point.return_value = HOME
        manager.status.return_value = None
        manager.dbus = Mock(DBusException=OSError)
        manager.device = HOME.device
        secret = bytearray(punctuation.encode())
        manager.call.side_effect = RuntimeError(punctuation)
        with patch("sys.stdout") as out, patch("sys.stderr") as err:
            result = wifi.Manager.connect(manager, HOME, secret, Event())
        self.assertFalse(secret)
        self.assertTrue(result.uncertain)
        self.assertNotIn(punctuation, repr(result))
        manager.call.assert_called_once()
        out.write.assert_not_called()
        err.write.assert_not_called()

    def test_unavailable(self) -> None:
        with patch("wifi.Manager", side_effect=ImportError):
            self.assertEqual(wifi.request(Event()).status, "WI-FI UNAVAILABLE")
