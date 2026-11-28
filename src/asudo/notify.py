"""Best-effort desktop notifications sent into the caller's user session."""

from __future__ import annotations

import os
import shutil
import subprocess
import threading
from typing import Protocol

from .protocol import format_duration, sanitize_display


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
            return
        # Reap in the background so finished toasts do not linger as zombies.
        threading.Thread(target=proc.wait, daemon=True).start()
