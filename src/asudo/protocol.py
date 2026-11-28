"""Newline-delimited JSON protocol and display formatting helpers."""

from __future__ import annotations

import json
import re
import shlex
import socket
import unicodedata
from typing import Any, IO

MAX_LINE_BYTES = 1024 * 1024  # 1 MiB per protocol frame
MAX_COMMAND_DISPLAY = 8192  # UI cap for commands shown in the HUD / Polkit prompt
MAX_CWD_DISPLAY = 4096
# Caller label: kernel provenance (~46) + cwd base (40) + advisory T3 title (85) + separators.
MAX_LABEL_DISPLAY = 200


class ProtocolError(Exception):
    """Raised when a protocol frame is malformed or oversized."""


def encode_message(msg: dict[str, Any]) -> bytes:
    return (json.dumps(msg, separators=(",", ":")) + "\n").encode("utf-8")


def send_message(sock: socket.socket, msg: dict[str, Any]) -> None:
    sock.sendall(encode_message(msg))


def recv_message(stream: IO[bytes], max_bytes: int = MAX_LINE_BYTES) -> dict[str, Any] | None:
    """Read one newline-delimited JSON object. Returns None on clean EOF."""
    line = stream.readline(max_bytes + 1)
    if not line:
        return None
    if len(line) > max_bytes or not line.endswith(b"\n"):
        raise ProtocolError("Protocol frame exceeded maximum size or was truncated")
    try:
        data = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError(f"Invalid JSON frame: {exc}") from exc
    if not isinstance(data, dict):
        raise ProtocolError("Protocol frame must be a JSON object")
    return data


def sanitize_display(text: str, max_len: int = 240) -> str:
    """Strip control/format characters and clamp length for Polkit / HUD / notification text.

    Replaces ASCII C0/DEL, C1 controls, Unicode BiDi controls, every category Cf
    (zero-width / format) character and non-space whitespace with a single space
    (dropped at the ends) so displayed text stays on one line and cannot be visually
    reordered or hide content. Printable spaces are kept as-is. Over-long text ends
    in an explicit truncation marker.
    """
    # Mark every Cc/Cf character and non-space whitespace (newline, tab, ...) with NUL,
    # itself a Cc character, so ordinary spaces are kept verbatim: runs of spaces in
    # quoted arguments and paths must display exactly as they execute.
    marked = "".join(
        "\x00" if unicodedata.category(ch) in ("Cc", "Cf") or (ch.isspace() and ch != " ") else ch
        for ch in text
    )
    cleaned = re.sub(r"\x00+", " ", marked.strip("\x00"))
    if len(cleaned) > max_len:
        # Size the marker for the worst-case digit count so the result never exceeds max_len.
        marker_len = len(f" \u2026[+{len(cleaned)} chars truncated]")
        keep = max_len - marker_len
        if keep <= 0:
            return cleaned[: max(0, max_len - 1)] + "\u2026"
        return cleaned[:keep] + f" \u2026[+{len(cleaned) - keep} chars truncated]"
    return cleaned


_ANSI_C_ESCAPES = {"\n": "\\n", "\r": "\\r", "\t": "\\t", "\\": "\\\\", "'": "\\'"}


def _needs_ansi_c(ch: str) -> bool:
    # Exactly the characters sanitize_display would flatten to a space.
    return unicodedata.category(ch) in ("Cc", "Cf") or (ch.isspace() and ch != " ")


def _quote_arg(arg: str) -> str:
    """shlex-quote arg, or ANSI-C quote it ($'...') if it holds control/format characters.

    Escaping keeps newlines, tabs and other invisible characters visible on the single
    display line, so a multi-line argument cannot pass its later lines off as more text
    of the first one.
    """
    if not any(_needs_ansi_c(ch) for ch in arg):
        return shlex.quote(arg)
    out = []
    for ch in arg:
        if ch in _ANSI_C_ESCAPES:
            out.append(_ANSI_C_ESCAPES[ch])
        elif _needs_ansi_c(ch):
            code = ord(ch)
            out.append(f"\\x{code:02x}" if code < 0x80 else f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}")
        else:
            out.append(ch)
    return "$'" + "".join(out) + "'"


def format_command(argv: list[str], max_len: int = MAX_COMMAND_DISPLAY) -> str:
    """Render argv as a shell-escaped single line for human review."""
    joined = " ".join(_quote_arg(arg) for arg in argv)
    return sanitize_display(joined, max_len=max_len)


def format_duration(seconds: float) -> str:
    secs = max(0, int(round(seconds)))
    mins, rem = divmod(secs, 60)
    if mins > 0:
        return f"{mins}m {rem:02d}s"
    return f"{rem}s"


def _compact_duration(seconds: int) -> str:
    secs = max(0, int(seconds))
    if secs >= 60 and secs % 60 == 0:
        return f"{secs // 60}m"
    return format_duration(secs)


def format_grant_scope(lease_seconds: int | None, max_seconds: int | None = None) -> str:
    """Describe what approving grants: a cached lease, or this command only."""
    if not lease_seconds:
        return "This command only"
    text = f"Grants {_compact_duration(lease_seconds)} lease"
    if max_seconds and max_seconds > lease_seconds:
        text += f" (renews on use, max {_compact_duration(max_seconds)})"
    return text
