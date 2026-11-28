"""Stand-in for the `dbus` module so PolkitAuthorizer runs without a system bus.

Only the system bus (a process boundary) is faked; PolkitAuthorizer and
build_polkit_message run for real. Every CheckAuthorization call records the
`polkit.message` detail that polkitd would show the user.
"""

from __future__ import annotations

import sys
import types
from contextlib import contextmanager
from unittest import mock


class PolkitRecorder:
    def __init__(self, allow: bool = True) -> None:
        self.allow = allow
        self.messages: list[str] = []

    def module(self) -> types.ModuleType:
        recorder = self
        mod = types.ModuleType("dbus")

        class _Authority:
            def CheckAuthorization(self, subject, action_id, details, flags, cancel_id, timeout=None):
                recorder.messages.append(details["polkit.message"])
                return (recorder.allow, False, {})

            def CancelCheckAuthorization(self, cancel_id, timeout=None):
                pass

        class _Bus:
            def get_object(self, name, path):
                return object()

            def close(self):
                pass

        mod.SystemBus = lambda private=False: _Bus()
        mod.Interface = lambda proxy, iface: _Authority()
        mod.Dictionary = lambda d, signature=None: dict(d)
        mod.UInt32 = mod.UInt64 = mod.Int32 = int
        return mod


@contextmanager
def fake_system_bus(allow: bool = True):
    recorder = PolkitRecorder(allow=allow)
    with mock.patch.dict(sys.modules, {"dbus": recorder.module()}):
        yield recorder
