"""Sanitized command execution and bidirectional streaming over the broker socket."""

from __future__ import annotations

import base64
import os
import re
import selectors
import signal
import subprocess
import threading
from typing import Callable, IO

from .scope import CallerScope

SAFE_ENV_KEYS = frozenset({
    "TERM",
    "COLORTERM",
    "LANG",
    "LANGUAGE",
    "NO_COLOR",
    "FORCE_COLOR",
})

_ENV_KEY_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_TERM_RE = re.compile(r"[A-Za-z0-9_.+-]{1,64}")
_LOCALE_RE = re.compile(r"[A-Za-z0-9_.@:-]{1,64}")
_COLOR_RE = re.compile(r"[A-Za-z0-9_.+-]{1,32}")
_COLOR_ENV_KEYS = frozenset({"COLORTERM", "NO_COLOR", "FORCE_COLOR"})

ROOT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def build_root_env(client_env: dict[str, str] | None, scope: CallerScope) -> dict[str, str]:
    """Construct a clean root environment similar to sudo env_reset."""
    env: dict[str, str] = {
        "PATH": ROOT_PATH,
        "HOME": "/root",
        "USER": "root",
        "LOGNAME": "root",
        "SUDO_USER": scope.username,
        "SUDO_UID": str(scope.creds.uid),
        "SUDO_GID": str(scope.creds.gid),
        "ASUDO_AGENT": scope.label,
    }
    if client_env:
        for key, value in client_env.items():
            if not isinstance(key, str) or not isinstance(value, str):
                continue
            if not _ENV_KEY_RE.fullmatch(key) or "\x00" in value:
                continue
            if not (key in SAFE_ENV_KEYS or key.startswith("LC_")):
                continue
            if key == "TERM" and not _TERM_RE.fullmatch(value):
                continue
            if key in _COLOR_ENV_KEYS and not _COLOR_RE.fullmatch(value):
                continue
            if (key in ("LANG", "LANGUAGE") or key.startswith("LC_")) and (
                not _LOCALE_RE.fullmatch(value) or ".." in value
            ):
                continue
            env[key] = value
    return env


def terminate_process_group(proc: subprocess.Popen[bytes], grace: float = 2.0) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass


def run_command_streaming(
    argv: list[str],
    cwd: str,
    env: dict[str, str],
    send_fn: Callable[[dict[str, object]], None],
    recv_fn: Callable[[], dict[str, object] | None],
    initial_stdin: bytes = b"",
    initial_stdin_eof: bool = False,
) -> int:
    """Spawn argv without a shell, stream stdio over the socket, and return exit code."""
    proc = subprocess.Popen(
        argv,
        cwd=cwd,
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        close_fds=True,
    )

    disconnected = threading.Event()

    def _stdin_pump() -> None:
        assert proc.stdin is not None
        try:
            if initial_stdin:
                try:
                    proc.stdin.write(initial_stdin)
                    proc.stdin.flush()
                except BrokenPipeError:
                    return
            if initial_stdin_eof:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
                # Still watch client socket for signals/disconnect until EOF
                while True:
                    msg = recv_fn()
                    if msg is None:
                        disconnected.set()
                        terminate_process_group(proc)
                        return
                    if msg.get("type") == "signal":
                        sig = getattr(signal, str(msg.get("signal")), None)
                        if sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                            try:
                                os.killpg(proc.pid, sig)
                            except ProcessLookupError:
                                pass
                return

            while True:
                msg = recv_fn()
                if msg is None:
                    disconnected.set()
                    terminate_process_group(proc)
                    return
                mtype = msg.get("type")
                if mtype == "stdin":
                    data_b64 = msg.get("data", "")
                    if isinstance(data_b64, str) and data_b64:
                        chunk = base64.b64decode(data_b64)
                        proc.stdin.write(chunk)
                        proc.stdin.flush()
                elif mtype == "stdin_eof":
                    break
                elif mtype == "signal":
                    sig_name = msg.get("signal")
                    sig = getattr(signal, str(sig_name), None)
                    if sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                        try:
                            os.killpg(proc.pid, sig)
                        except ProcessLookupError:
                            pass
        except (OSError, ValueError):
            disconnected.set()
            terminate_process_group(proc)
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass

    stdin_thread = threading.Thread(target=_stdin_pump, daemon=True)
    stdin_thread.start()

    assert proc.stdout is not None and proc.stderr is not None
    sel = selectors.DefaultSelector()
    sel.register(proc.stdout, selectors.EVENT_READ, "stdout")
    sel.register(proc.stderr, selectors.EVENT_READ, "stderr")

    try:
        while sel.get_map():
            for key, _ in sel.select(timeout=0.25):
                stream: IO[bytes] = key.fileobj  # type: ignore[assignment]
                chunk = os.read(stream.fileno(), 16384)
                if not chunk:
                    sel.unregister(stream)
                    stream.close()
                    continue
                try:
                    send_fn({
                        "type": key.data,
                        "data": base64.b64encode(chunk).decode("ascii"),
                    })
                except OSError:
                    disconnected.set()
                    terminate_process_group(proc)
                    return 130
    finally:
        sel.close()

    returncode = proc.wait()
    if returncode < 0:
        return 128 + (-returncode)
    return returncode
