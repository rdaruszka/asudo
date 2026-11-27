"""Newline-delimited JSON protocol and display formatting helpers."""

from __future__ import annotations

import json
import re
import shlex
import socket
from typing import Any, IO

MAX_LINE_BYTES = 1024 * 1024  # 1 MiB per protocol frame
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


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
    """Strip control characters and clamp length for Polkit / notification text."""
    cleaned = _CONTROL_RE.sub(" ", text).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def format_command(argv: list[str], max_len: int = 240) -> str:
    """Render argv as a shell-escaped single line for human review."""
    joined = " ".join(shlex.quote(arg) for arg in argv)
    return sanitize_display(joined, max_len=max_len)


def format_duration(seconds: float) -> str:
    secs = max(0, int(round(seconds)))
    mins, rem = divmod(secs, 60)
    if mins > 0:
        return f"{mins}m {rem:02d}s"
    return f"{rem}s"
