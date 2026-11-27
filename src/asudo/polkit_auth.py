"""Polkit D-Bus authorization client."""

from __future__ import annotations

import uuid
from typing import Protocol

from . import DEFAULT_AUTH_TIMEOUT, POLKIT_ACTION_ID
from .protocol import sanitize_display
from .scope import CallerScope


class Authorizer(Protocol):
    def authorize(
        self,
        scope: CallerScope,
        command_display: str,
        cwd: str,
        reason: str,
        cancellation_id: str | None = None,
    ) -> bool: ...

    def cancel(self, cancellation_id: str) -> None: ...


class PolkitAuthorizer:
    """Requests interactive admin authorization via org.freedesktop.PolicyKit1."""

    BUS_NAME = "org.freedesktop.PolicyKit1"
    OBJ_PATH = "/org/freedesktop/PolicyKit1/Authority"
    IFACE = "org.freedesktop.PolicyKit1.Authority"
    FLAG_ALLOW_USER_INTERACTION = 0x1

    def __init__(
        self,
        action_id: str = POLKIT_ACTION_ID,
        timeout: int = DEFAULT_AUTH_TIMEOUT,
    ) -> None:
        self.action_id = action_id
        self.timeout = timeout

    def new_cancellation_id(self) -> str:
        return f"asudo-{uuid.uuid4().hex}"

    def authorize(
        self,
        scope: CallerScope,
        command_display: str,
        cwd: str,
        reason: str,
        cancellation_id: str | None = None,
    ) -> bool:
        import dbus  # Imported lazily so unit tests work without system D-Bus

        bus = dbus.SystemBus(private=True)
        try:
            proxy = bus.get_object(self.BUS_NAME, self.OBJ_PATH)
            authority = dbus.Interface(proxy, self.IFACE)

            subject = (
                "unix-process",
                dbus.Dictionary(
                    {
                        "pid": dbus.UInt32(scope.creds.pid),
                        "start-time": dbus.UInt64(scope.caller_starttime),
                        "uid": dbus.Int32(scope.creds.uid),
                    },
                    signature="sv",
                ),
            )

            details = dbus.Dictionary(
                {
                    "agent": sanitize_display(scope.label, max_len=80),
                    "command": sanitize_display(command_display, max_len=240),
                    "cwd": sanitize_display(cwd or "/", max_len=160),
                    "reason": sanitize_display(reason or "(none provided)", max_len=160),
                },
                signature="ss",
            )

            result = authority.CheckAuthorization(
                subject,
                self.action_id,
                details,
                dbus.UInt32(self.FLAG_ALLOW_USER_INTERACTION),
                cancellation_id or "",
                timeout=self.timeout,
            )
            is_authorized = bool(result[0])
            return is_authorized
        finally:
            bus.close()

    def cancel(self, cancellation_id: str) -> None:
        if not cancellation_id:
            return
        try:
            import dbus

            bus = dbus.SystemBus(private=True)
            try:
                proxy = bus.get_object(self.BUS_NAME, self.OBJ_PATH)
                authority = dbus.Interface(proxy, self.IFACE)
                authority.CancelCheckAuthorization(cancellation_id, timeout=5)
            finally:
                bus.close()
        except Exception:
            pass
