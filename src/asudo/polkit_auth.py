"""Polkit D-Bus authorization client."""

from __future__ import annotations

import uuid
from typing import Protocol

from . import DEFAULT_AUTH_TIMEOUT, POLKIT_ACTION_ID
from .protocol import MAX_COMMAND_DISPLAY, MAX_CWD_DISPLAY, MAX_LABEL_DISPLAY, sanitize_display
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
        grant_scope: str = "",
    ) -> bool: ...

    def cancel(self, cancellation_id: str) -> None: ...


POLKIT_STDIN_EXCERPT_LINES = 8
POLKIT_STDIN_LINE_CHARS = 120


def _stdin_summary_lines(stdin_preview: dict[str, object]) -> list[str]:
    """Describe the prefetched stdin: a text excerpt with line count, or a binary byte count."""
    text = stdin_preview.get("text")
    if isinstance(text, str) and text:
        all_lines = text.split("\n")
        count = len(all_lines)
        out = [f"Stdin: {count} line{'s' if count != 1 else ''}"]
        out.extend(
            "  " + sanitize_display(line, max_len=POLKIT_STDIN_LINE_CHARS)
            for line in all_lines[:POLKIT_STDIN_EXCERPT_LINES]
        )
        hidden = count - POLKIT_STDIN_EXCERPT_LINES
        if hidden > 0:
            out.append(f"  … +{hidden} more line{'s' if hidden != 1 else ''} not shown")
        if stdin_preview.get("truncated"):
            out.append("Stdin preview truncated at 16,384 chars — remaining stdin is not shown")
        return out
    if stdin_preview.get("binary"):
        size = stdin_preview.get("bytes")
        size_text = f"{size} bytes" if isinstance(size, int) else "unknown size"
        return [f"Stdin: binary data, {size_text} — content not shown"]
    return []


def build_polkit_message(
    agent_label: str,
    command_display: str,
    reason: str,
    cwd: str = "",
    grant_scope: str = "",
    stdin_preview: dict[str, object] | None = None,
) -> str:
    """Format a compact, scannable Polkit prompt message."""
    lines = [
        sanitize_display(agent_label, max_len=MAX_LABEL_DISPLAY),
        f"Command: {sanitize_display(command_display, max_len=MAX_COMMAND_DISPLAY)}",
    ]
    clean_cwd = sanitize_display(cwd, max_len=MAX_CWD_DISPLAY)
    if clean_cwd:
        lines.append(f"Directory: {clean_cwd}")
    clean_reason = sanitize_display(reason, max_len=160)
    if clean_reason:
        lines.append(f"Reason: {clean_reason}")
    if stdin_preview:
        lines.extend(_stdin_summary_lines(stdin_preview))
    if stdin_preview and stdin_preview.get("streaming"):
        lines.append("Stdin: live stream — more stdin arrives after approval")
    clean_grant = sanitize_display(grant_scope, max_len=100)
    if clean_grant:
        lines.append(f"Approval: {clean_grant}")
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
        grant_scope: str = "",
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

            message = build_polkit_message(
                scope.label, command_display, reason, cwd=cwd, grant_scope=grant_scope, stdin_preview=stdin_preview
            )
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
