"""check_local_session() against a fake system bus speaking the logind object model."""

import sys
import types
import unittest
from unittest import mock

from asudo import prompt_auth

MANAGER = "/org/freedesktop/login1"
USER = "/org/freedesktop/login1/user/_1000"
PID_SESSION = "/org/freedesktop/login1/session/_32"
DISPLAY_SESSION = "/org/freedesktop/login1/session/_31"

GOOD = {"LockedHint": False, "State": "active", "Remote": False}


class _DBusException(Exception):
    def __init__(self, name: str = "org.freedesktop.DBus.Error.Failed") -> None:
        super().__init__(name)
        self._name = name

    def get_dbus_name(self) -> str:
        return self._name


class _Obj:
    def __init__(self, bus: "_Bus", path: str) -> None:
        self.bus, self.path = bus, path

    # org.freedesktop.login1.Manager
    def GetSessionByPID(self, pid):
        if self.bus.fail == "GetSessionByPID":
            raise _DBusException("org.freedesktop.DBus.Error.NoReply")
        if self.bus.pid_session is None:
            raise _DBusException("org.freedesktop.login1.NoSessionForPID")
        return self.bus.pid_session

    def GetUser(self, uid):
        if self.bus.fail == "GetUser":
            raise _DBusException("org.freedesktop.DBus.Error.AccessDenied")
        return USER

    # org.freedesktop.DBus.Properties
    def Get(self, iface, prop):
        assert (self.path, iface, prop) == (USER, "org.freedesktop.login1.User", "Display")
        if self.bus.fail == "Get":
            raise _DBusException("org.freedesktop.DBus.Error.Timeout")
        # logind reports ("", "/") when the user has no graphical session.
        if self.bus.display_session is None:
            return ("", "/")
        return ("31", self.bus.display_session)

    def GetAll(self, iface):
        assert iface == "org.freedesktop.login1.Session"
        return dict(self.bus.sessions[self.path])


class _Bus:
    def __init__(self, pid_session, display_session, sessions) -> None:
        self.pid_session = pid_session
        self.display_session = display_session
        self.sessions = sessions
        self.closed = False
        self.fail: str | None = None

    def get_object(self, name, path):
        assert name == "org.freedesktop.login1"
        return _Obj(self, path)

    def close(self):
        self.closed = True


def _fake_dbus(bus: _Bus | None) -> types.ModuleType:
    mod = types.ModuleType("dbus")
    mod.DBusException = _DBusException
    mod.UInt32 = int

    def system_bus(private=False):
        if bus is None:
            raise _DBusException("no system bus")
        return bus

    mod.SystemBus = system_bus
    mod.Interface = lambda obj, iface: obj
    return mod


class TestCheckLocalSession(unittest.TestCase):
    def _check(self, bus: _Bus | None) -> bool:
        with mock.patch.dict(sys.modules, {"dbus": _fake_dbus(bus)}):
            return prompt_auth.check_local_session(1000, 4242)

    def _bus(self, pid=GOOD, display=GOOD) -> _Bus:
        sessions = {}
        if pid is not None:
            sessions[PID_SESSION] = pid
        if display is not None:
            sessions[DISPLAY_SESSION] = display
        return _Bus(
            PID_SESSION if pid is not None else None,
            DISPLAY_SESSION if display is not None else None,
            sessions,
        )

    def test_local_active_unlocked_session_allows_hud(self) -> None:
        self.assertTrue(self._check(self._bus()))

    def test_any_ineligible_property_refuses(self) -> None:
        bad_values = {"LockedHint": True, "State": "online", "Remote": True}
        for prop, bad in bad_values.items():
            for which in ("pid", "display"):
                with self.subTest(prop=prop, session=which):
                    props = dict(GOOD, **{prop: bad})
                    bus = self._bus(**{which: props})
                    self.assertFalse(self._check(bus))

    def test_other_inactive_states_refuse(self) -> None:
        for state in ("closing", "", "lingering"):
            with self.subTest(state=state):
                self.assertFalse(self._check(self._bus(display=dict(GOOD, State=state))))

    def test_missing_properties_fail_closed(self) -> None:
        for prop in GOOD:
            with self.subTest(missing=prop):
                props = {k: v for k, v in GOOD.items() if k != prop}
                self.assertFalse(self._check(self._bus(display=props)))

    def test_display_session_alone_is_enough_when_caller_has_no_session(self) -> None:
        # Agents typically run under user@.service, outside any logind session.
        self.assertTrue(self._check(self._bus(pid=None)))
        self.assertFalse(self._check(self._bus(pid=None, display=dict(GOOD, LockedHint=True))))

    def test_no_session_at_all_refuses(self) -> None:
        self.assertFalse(self._check(self._bus(pid=None, display=None)))

    def test_unexpected_dbus_errors_fail_closed(self) -> None:
        # Only NoSessionForPID is an expected answer; other errors must not leave partial info.
        for method in ("GetSessionByPID", "GetUser", "Get"):
            with self.subTest(method=method):
                bus = self._bus()
                bus.fail = method
                self.assertFalse(self._check(bus))
                self.assertTrue(bus.closed)

    def test_logind_unreachable_refuses(self) -> None:
        self.assertFalse(self._check(None))

    def test_bus_closed_after_query(self) -> None:
        bus = self._bus()
        self._check(bus)
        self.assertTrue(bus.closed)


if __name__ == "__main__":
    unittest.main()
