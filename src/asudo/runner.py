"""Sanitized command execution and bidirectional streaming over the broker socket."""

from __future__ import annotations

import base64
import math
import os
import re
import select
import selectors
import signal
import subprocess
import threading
import time
from typing import Callable, IO

from .protocol import ProtocolError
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


class ProcessGroup:
    """Signals and reaps a child's process group without PGID-reuse races.

    os.killpg() is only issued while holding the lock and before the leader
    has been reaped; the leader is reaped (proc.wait) only under the same lock.
    Until then the unreaped leader keeps its PID/PGID reserved, so a signal can
    never reach an unrelated, recycled process group.
    """

    def __init__(self, proc: subprocess.Popen[bytes]) -> None:
        self.proc = proc
        self.reaped = False
        self._terminating = False  # a terminate() sequence is mid-flight
        self._lock = threading.Condition(threading.Lock())
        try:
            self._pidfd: int | None = os.pidfd_open(proc.pid)
        except (AttributeError, OSError):
            self._pidfd = None

    def signal(self, sig: int) -> None:
        with self._lock:
            if self.reaped:
                return
            try:
                os.killpg(self.proc.pid, sig)
            except ProcessLookupError:
                pass

    def _wait_exited(self, timeout: float | None) -> bool:
        """Block until the leader has exited, without reaping it."""
        if self._pidfd is not None:
            # poll(), not select(): pidfds may exceed FD_SETSIZE in a busy daemon.
            poller = select.poll()
            poller.register(self._pidfd, select.POLLIN)
            return bool(poller.poll(None if timeout is None else math.ceil(timeout * 1000)))
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            try:
                if os.waitid(os.P_PID, self.proc.pid, os.WEXITED | os.WNOWAIT | os.WNOHANG) is not None:
                    return True
            except ChildProcessError:
                return True
            if deadline is not None and time.monotonic() >= deadline:
                return False
            time.sleep(0.05)

    def reap(self, timeout: float | None = None) -> int | None:
        """Wait for exit and reap; returns the returncode, or None on timeout."""
        deadline = None if timeout is None else time.monotonic() + timeout
        if not self.reaped and not self._wait_exited(timeout):
            return None
        with self._lock:
            # Never reap mid-terminate(): its SIGKILL must still reach the group.
            remaining = None if deadline is None else max(0.0, deadline - time.monotonic())
            if not self._lock.wait_for(lambda: not self._terminating, remaining):
                return None
            if not self.reaped:
                self.proc.wait()
                self.reaped = True
        return self.proc.returncode

    def __del__(self) -> None:
        # Closed only on collection: another thread may still be selecting on it.
        if self._pidfd is not None:
            os.close(self._pidfd)

    @staticmethod
    def _has_other_live_pgid_members(pgid: int, leader_pid: int) -> bool:
        """Return True if any non-zombie process other than leader_pid is in pgid."""
        try:
            entries = os.listdir("/proc")
        except OSError:
            return False
        for entry in entries:
            if not entry.isdigit():
                continue
            pid = int(entry)
            if pid == leader_pid:
                continue
            try:
                with open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="replace") as f:
                    stat_text = f.read()
                rparen = stat_text.rindex(")")
                fields = stat_text[rparen + 2 :].split()
                if len(fields) >= 3 and fields[0] not in ("Z", "X") and int(fields[2]) == pgid:
                    return True
            except (OSError, ValueError):
                continue
        return False

    def terminate(self, grace: float = 2.0) -> None:
        with self._lock:
            # Concurrent callers wait for the in-flight sequence instead of racing it.
            self._lock.wait_for(lambda: not self._terminating)
            if self.reaped:
                return
            self._terminating = True
        try:
            deadline = time.monotonic() + grace
            self.signal(signal.SIGTERM)
            # Wait for the leader without reaping it: while it is unreaped its PGID
            # stays reserved, so SIGKILL still reaches descendants that outlived it.
            leader_exited = self._wait_exited(grace)
            if leader_exited:
                # If the leader (e.g. sh -c) exited quickly, give any surviving group
                # descendants the remainder of the SIGTERM grace period before SIGKILL.
                while time.monotonic() < deadline and self._has_other_live_pgid_members(
                    self.proc.pid, self.proc.pid
                ):
                    time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
            self.signal(signal.SIGKILL)
        finally:
            with self._lock:
                self._terminating = False
                self._lock.notify_all()
        self.reap(2.0)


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

    group = ProcessGroup(proc)
    # Set once the client is gone and the process group has been terminated.
    disconnected = threading.Event()

    def _abort() -> None:
        try:
            group.terminate()
        finally:
            disconnected.set()

    def _stdin_pump() -> None:
        assert proc.stdin is not None
        stdin_open = True

        def _close_stdin() -> None:
            nonlocal stdin_open
            stdin_open = False
            try:
                proc.stdin.close()
            except OSError:
                pass

        try:
            if initial_stdin:
                try:
                    proc.stdin.write(initial_stdin)
                    proc.stdin.flush()
                except BrokenPipeError:
                    _close_stdin()
            if initial_stdin_eof:
                _close_stdin()
            # Keep reading the client until it disconnects, even after stdin EOF,
            # so signals are forwarded and a vanished client stops the command.
            while True:
                msg = recv_fn()
                if msg is None:
                    _abort()
                    return
                mtype = msg.get("type")
                if mtype == "stdin" and stdin_open:
                    data_b64 = msg.get("data", "")
                    if isinstance(data_b64, str) and data_b64:
                        chunk = base64.b64decode(data_b64)
                        try:
                            proc.stdin.write(chunk)
                            proc.stdin.flush()
                        except BrokenPipeError:
                            _close_stdin()
                elif mtype == "stdin_eof" and stdin_open:
                    _close_stdin()
                elif mtype == "signal":
                    sig = getattr(signal, str(msg.get("signal")), None)
                    if sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                        group.signal(sig)
        except (OSError, ValueError, ProtocolError):
            _abort()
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
            # Descendants that escaped the group may still hold stdout/stderr;
            # stop streaming for a vanished client instead of pinning its slot.
            if disconnected.is_set():
                break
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
                    _abort()
                    return 130
    finally:
        for key in list(sel.get_map().values()):
            key.fileobj.close()  # type: ignore[union-attr]
        sel.close()

    if disconnected.is_set():
        returncode = group.reap(timeout=2.0)
        if returncode is None:
            return 130
    else:
        returncode = group.reap()
        assert returncode is not None
    if returncode < 0:
        return 128 + (-returncode)
    return returncode
