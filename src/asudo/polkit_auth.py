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
        stdin_preview: dict[str, object] | None = None,
    ) -> bool: ...

    def cancel(self, cancellation_id: str) -> None: ...


def build_polkit_message(agent_label: str, command_display: str, reason: str) -> str:
    """Format a compact, scannable Polkit prompt message."""
    lines = [
        sanitize_display(agent_label, max_len=100),
        f"Command: {sanitize_display(command_display, max_len=240)}",
    ]
    clean_reason = sanitize_display(reason, max_len=160)
    if clean_reason:
        lines.append(f"Reason: {clean_reason}")
    return "\n".join(lines)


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
        stdin_preview: dict[str, object] | None = None,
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

            message = build_polkit_message(scope.label, command_display, reason)
            # Use polkit.message so polkitd passes the full multi-line prompt verbatim
            # without XML multi-line truncation or extra detail-key noise in the agent UI.
            details = dbus.Dictionary(
                {"polkit.message": message},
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
            return bool(result[0])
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
