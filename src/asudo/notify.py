"""Best-effort desktop notifications sent into the caller's user session."""

from __future__ import annotations

import os
import shutil
import subprocess
import threading
from typing import Protocol

from .protocol import format_duration, sanitize_display

MAX_PENDING_NOTIFICATIONS = 4  # concurrent notify-send children (and reaper threads)
NOTIFY_TIMEOUT = 10.0  # seconds before a hung notify-send is killed


class Notifier(Protocol):
    def notify_cached_exec(
        self,
        uid: int,
        gid: int,
        agent_label: str,
        command_display: str,
        remaining_seconds: float,
    ) -> None: ...


class DesktopNotifier:
    """Sends a non-blocking notify-send toast as the caller's UID."""

    def __init__(self, binary: str | None = None) -> None:
        self._binary = binary or shutil.which("notify-send")
        self._slots = threading.BoundedSemaphore(MAX_PENDING_NOTIFICATIONS)

    def notify_cached_exec(
        self,
        uid: int,
        gid: int,
        agent_label: str,
        command_display: str,
        remaining_seconds: float,
    ) -> None:
        if not self._binary:
            return
        runtime_dir = f"/run/user/{uid}"
        bus_path = f"{runtime_dir}/bus"
        if not os.path.exists(bus_path):
            return

        title = f"asudo · {sanitize_display(agent_label, max_len=80)}"
        body = f"{sanitize_display(command_display, max_len=160)}\n{format_duration(remaining_seconds)} left"

        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "XDG_RUNTIME_DIR": runtime_dir,
            "DBUS_SESSION_BUS_ADDRESS": f"unix:path={bus_path}",
        }

        def _drop_privs() -> None:
            if os.geteuid() == 0:
                os.setgid(gid)
                os.setgroups([gid])
                os.setuid(uid)

        # Best effort: when saturated (e.g. notify-send hanging), skip the toast.
        if not self._slots.acquire(blocking=False):
            return
        try:
            proc = subprocess.Popen(
                [
                    self._binary,
                    "--app-name=asudo",
                    "--urgency=normal",
                    "--expire-time=5000",
                    title,
                    body,
                ],
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                preexec_fn=_drop_privs,
                start_new_session=True,
            )
        except Exception:
            self._slots.release()
            return
        # Reap in the background so finished toasts do not linger as zombies.
        try:
            threading.Thread(target=self._reap, args=(proc,), daemon=True).start()
        except Exception:
            # Thread exhaustion: kill now rather than leak an unreaped child.
            try:
                proc.kill()
                proc.wait(timeout=1.0)
            except Exception:
                return  # not confirmed reaped: keep its slot so hung children stay bounded
            self._slots.release()

    def _reap(self, proc: subprocess.Popen[bytes]) -> None:
        try:
            try:
                proc.wait(timeout=NOTIFY_TIMEOUT)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=1.0)
        except Exception:
            return  # not confirmed reaped: keep its slot so hung children stay bounded
        self._slots.release()
