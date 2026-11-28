"""Native Wayland HUD authorizer combining concurrent fprintd + PAM password auth."""

from __future__ import annotations

import json
import logging
import os
import pwd
import shutil
import signal
import subprocess
import threading
import time
from typing import Callable

from . import DEFAULT_AUTH_TIMEOUT
from .pam_auth import is_admin_user, verify_pam_password
from .polkit_auth import Authorizer, PolkitAuthorizer
from .protocol import MAX_COMMAND_DISPLAY, MAX_CWD_DISPLAY, MAX_LABEL_DISPLAY, sanitize_display
from .scope import CallerScope, read_proc_info, walk_ancestry

LOG = logging.getLogger("asudo.prompt_auth")

DEFAULT_PROMPT_BIN = "/usr/local/libexec/asudo-prompt"
DEFAULT_FPRINT_BIN = "/usr/local/libexec/asudo-fprint"


def find_wayland_env(uid: int, caller_pid: int) -> dict[str, str] | None:
    """Discover the caller's Wayland display and Qt theme env vars."""
    runtime_dir = f"/run/user/{uid}"
    if not os.path.isdir(runtime_dir):
        return None

    wayland_display = ""
    qt_theme = ""
    xdg_config_home = ""
    xdg_desktop = ""
    lang = ""

    # Inspect caller ancestry first for live session env
    for proc in walk_ancestry(caller_pid, reader=read_proc_info):
        env = proc.environ
        if not wayland_display and env.get("WAYLAND_DISPLAY"):
            wayland_display = env["WAYLAND_DISPLAY"]
        if not qt_theme and env.get("QT_QPA_PLATFORMTHEME"):
            qt_theme = env["QT_QPA_PLATFORMTHEME"]
        if not xdg_config_home and env.get("XDG_CONFIG_HOME"):
            xdg_config_home = env["XDG_CONFIG_HOME"]
        if not xdg_desktop and env.get("XDG_CURRENT_DESKTOP"):
            xdg_desktop = env["XDG_CURRENT_DESKTOP"]
        if not lang and env.get("LANG"):
            lang = env["LANG"]
        if wayland_display and qt_theme and lang:
            break

    # Fallback: scan /run/user/<uid>/wayland-*
    if not wayland_display:
        try:
            for entry in sorted(os.listdir(runtime_dir)):
                if entry.startswith("wayland-") and not entry.endswith(".lock"):
                    wayland_display = entry
                    break
        except OSError:
            return None

    if not wayland_display or not os.path.exists(os.path.join(runtime_dir, wayland_display)):
        return None

    try:
        pw = pwd.getpwuid(uid)
        home = pw.pw_dir
    except KeyError:
        home = ""

    out = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": home,
        "LANG": lang or "C.UTF-8",
        "XDG_RUNTIME_DIR": runtime_dir,
        "WAYLAND_DISPLAY": wayland_display,
        "QT_QPA_PLATFORM": "wayland",
        "QT_QPA_PLATFORMTHEME": qt_theme or "qt6ct",
    }
    if xdg_config_home:
        out["XDG_CONFIG_HOME"] = xdg_config_home
    if xdg_desktop:
        out["XDG_CURRENT_DESKTOP"] = xdg_desktop
    dbus_bus = os.path.join(runtime_dir, "bus")
    if os.path.exists(dbus_bus):
        out["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={dbus_bus}"
    return out


def has_enrolled_fingerprint(username: str, fprintd_list_bin: str | None = None) -> bool:
    binary = fprintd_list_bin or shutil.which("fprintd-list")
    if not binary:
        return False
    try:
        res = subprocess.run(
            [binary, username],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        return res.returncode == 0 and "#" in res.stdout
    except Exception:
        return False


def _send_prompt_json(proc: subprocess.Popen[bytes], obj: dict[str, object]) -> None:
    if proc.stdin is None or proc.poll() is not None:
        return
    try:
        data = (json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")
        proc.stdin.write(data)
        proc.stdin.flush()
    except OSError:
        pass


def _kill_proc(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.terminate()
    except OSError:
        return
    try:
        proc.wait(timeout=1.0)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass


class NativePromptAuthorizer:
    """Runs the native Qt6 top-center HUD alongside fprintd + PAM password auth.

    Falls back to PolkitAuthorizer if no Wayland session or prompt binary is available.
    """

    def __init__(
        self,
        prompt_bin: str | None = None,
        fprint_helper_bin: str | None = None,
        fprintd_verify_bin: str | None = None,
        timeout: int = DEFAULT_AUTH_TIMEOUT,
        fallback: Authorizer | None = None,
        admin_check: Callable[[str, int], bool] = is_admin_user,
        password_verifier: Callable[[str, str], bool] = verify_pam_password,
        env_finder: Callable[[int, int], dict[str, str] | None] = find_wayland_env,
        fprint_checker: Callable[[str], bool] = has_enrolled_fingerprint,
    ) -> None:
        self.prompt_bin = prompt_bin or os.environ.get("ASUDO_PROMPT_BIN", DEFAULT_PROMPT_BIN)
        self.fprint_helper_bin = (
            fprint_helper_bin
            if fprint_helper_bin is not None
            else os.environ.get("ASUDO_FPRINT_BIN", DEFAULT_FPRINT_BIN)
        )
        self.fprintd_verify_bin = fprintd_verify_bin or shutil.which("fprintd-verify")
        self.timeout = timeout
        self.fallback: Authorizer = fallback or PolkitAuthorizer(timeout=timeout)
        self._admin_check = admin_check
        self._verify_password = password_verifier
        self._find_env = env_finder
        self._has_fprint = fprint_checker

        self._cancel_lock = threading.Lock()
        self._active_cancels: dict[str, threading.Event] = {}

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
        if not self._admin_check(scope.username, scope.creds.uid):
            LOG.warning("User %s (uid=%d) is not in an admin group", scope.username, scope.creds.uid)
            return False

        wayland_env = self._find_env(scope.creds.uid, scope.creds.pid)
        if not wayland_env or not os.path.isfile(self.prompt_bin) or not os.access(self.prompt_bin, os.X_OK):
            LOG.info("Wayland prompt unavailable; falling back to Polkit")
            return self.fallback.authorize(
                scope,
                command_display,
                cwd,
                reason,
                cancellation_id,
                stdin_preview=stdin_preview,
                grant_scope=grant_scope,
            )

        cancel_evt = threading.Event()
        if cancellation_id:
            with self._cancel_lock:
                self._active_cancels[cancellation_id] = cancel_evt

        use_dbus_helper = bool(
            self.fprint_helper_bin
            and os.path.isfile(self.fprint_helper_bin)
            and os.access(self.fprint_helper_bin, os.X_OK)
        )
        fprint_enabled = (use_dbus_helper or bool(self.fprintd_verify_bin)) and self._has_fprint(scope.username)
        done_evt = threading.Event()
        result = {"authorized": False}
        fprint_proc_box: dict[str, subprocess.Popen[bytes] | None] = {"proc": None}
        fprint_lock = threading.Lock()

        def _drop_privs() -> None:
            if os.geteuid() == 0:
                os.setgid(scope.creds.gid)
                os.setgroups([scope.creds.gid])
                os.setuid(scope.creds.uid)

        prompt_proc = subprocess.Popen(
            [self.prompt_bin],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=wayland_env,
            preexec_fn=_drop_privs,
            start_new_session=True,
        )

        init_payload: dict[str, object] = {
            "type": "init",
            "thread": sanitize_display(scope.label, max_len=MAX_LABEL_DISPLAY),
            "command": sanitize_display(command_display, max_len=MAX_COMMAND_DISPLAY),
            "cwd": sanitize_display(cwd, max_len=MAX_CWD_DISPLAY),
            "reason": sanitize_display(reason, max_len=160),
            "grant": sanitize_display(grant_scope, max_len=100),
            "fprint": fprint_enabled,
        }
        if stdin_preview:
            init_payload["stdin"] = stdin_preview

        _send_prompt_json(prompt_proc, init_payload)

        def _stop_fprint() -> None:
            with fprint_lock:
                proc = fprint_proc_box["proc"]
                fprint_proc_box["proc"] = None
            _kill_proc(proc)

        def _fprint_dbus_worker() -> None:
            assert self.fprint_helper_bin is not None
            try:
                fp = subprocess.Popen(
                    [self.fprint_helper_bin, scope.username, "5"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
            except OSError:
                _send_prompt_json(prompt_proc, {"type": "status", "state": "unavailable", "hint": "Use password"})
                return

            with fprint_lock:
                if done_evt.is_set() or cancel_evt.is_set():
                    _kill_proc(fp)
                    return
                fprint_proc_box["proc"] = fp

            matched = False
            assert fp.stdout is not None
            try:
                for raw_line in fp.stdout:
                    if done_evt.is_set() or cancel_evt.is_set():
                        break
                    try:
                        evt = json.loads(raw_line.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        continue
                    if not isinstance(evt, dict):
                        continue
                    etype = evt.get("type")
                    if etype == "state":
                        st = evt.get("state")
                        if st in ("arming", "ready", "reading"):
                            _send_prompt_json(prompt_proc, {"type": "status", "state": st})
                    elif etype == "failed":
                        hint = str(evt.get("hint") or "No match")
                        if evt.get("finger_present"):
                            hint = f"{hint} — lift & try again"
                        else:
                            hint = f"{hint} — try again"
                        _send_prompt_json(prompt_proc, {"type": "status", "state": "retry", "hint": hint})
                    elif etype == "unavailable":
                        reason_code = str(evt.get("reason") or "")
                        if reason_code == "busy":
                            hint = "Sensor busy — use password"
                        elif reason_code == "max_retries":
                            hint = "Too many tries — use password"
                        else:
                            hint = "Use password"
                        _send_prompt_json(prompt_proc, {"type": "status", "state": "unavailable", "hint": hint})
                    elif etype == "matched":
                        matched = True
                        result["authorized"] = True
                        _send_prompt_json(prompt_proc, {"type": "status", "state": "matched"})
                        # Detach fp from _stop_fprint so VerifyStop/Release can finish cleanly
                        # in the background while the HUD closes and the command runs immediately.
                        with fprint_lock:
                            if fprint_proc_box["proc"] is fp:
                                fprint_proc_box["proc"] = None
                        done_evt.set()
                        break
            except OSError:
                pass

            if matched:
                def _reap(proc: subprocess.Popen[bytes]) -> None:
                    try:
                        proc.wait(timeout=5.0)
                    except subprocess.TimeoutExpired:
                        _kill_proc(proc)
                    try:
                        if proc.stdout is not None:
                            proc.stdout.close()
                    except OSError:
                        pass

                threading.Thread(target=_reap, args=(fp,), daemon=True).start()
                return

            rc = fp.wait()
            try:
                fp.stdout.close()
            except OSError:
                pass
            with fprint_lock:
                if fprint_proc_box["proc"] is fp:
                    fprint_proc_box["proc"] = None

            if done_evt.is_set() or cancel_evt.is_set():
                return
            if rc == 0 and matched:
                result["authorized"] = True
                _send_prompt_json(prompt_proc, {"type": "status", "state": "matched"})
                done_evt.set()

        def _fprint_cli_worker() -> None:
            assert self.fprintd_verify_bin is not None
            stdbuf = shutil.which("stdbuf")
            cmd = [self.fprintd_verify_bin, "-f", "any", scope.username]
            if stdbuf:
                cmd = [stdbuf, "-oL", *cmd]
            max_attempts = 5
            for _ in range(max_attempts):
                if done_evt.is_set() or cancel_evt.is_set():
                    return
                try:
                    fp = subprocess.Popen(
                        cmd,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        start_new_session=True,
                    )
                except OSError:
                    return
                with fprint_lock:
                    if done_evt.is_set() or cancel_evt.is_set():
                        _kill_proc(fp)
                        return
                    fprint_proc_box["proc"] = fp

                _send_prompt_json(prompt_proc, {"type": "status", "state": "ready"})
                matched = False
                assert fp.stdout is not None
                try:
                    for raw_line in fp.stdout:
                        if done_evt.is_set() or cancel_evt.is_set():
                            break
                        line = raw_line.decode("utf-8", errors="replace").lower()
                        if "verify-match" in line:
                            matched = True
                        elif "verify-retry" in line or "verify-swipe" in line or "verify-no-match" in line:
                            _send_prompt_json(
                                prompt_proc,
                                {"type": "status", "state": "retry", "hint": "No match — try again"},
                            )
                except OSError:
                    pass

                rc = fp.wait()
                try:
                    fp.stdout.close()
                except OSError:
                    pass
                with fprint_lock:
                    if fprint_proc_box["proc"] is fp:
                        fprint_proc_box["proc"] = None

                if done_evt.is_set() or cancel_evt.is_set():
                    return
                if rc == 0 and matched:
                    result["authorized"] = True
                    _send_prompt_json(prompt_proc, {"type": "status", "state": "matched"})
                    done_evt.set()
                    return
                if done_evt.wait(0.25):
                    return
            _send_prompt_json(
                prompt_proc,
                {"type": "status", "state": "unavailable", "hint": "Too many tries — use password"},
            )

        def _prompt_reader() -> None:
            assert prompt_proc.stdout is not None
            try:
                for raw_line in prompt_proc.stdout:
                    if done_evt.is_set() or cancel_evt.is_set():
                        return
                    try:
                        msg = json.loads(raw_line.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        continue
                    if not isinstance(msg, dict):
                        continue
                    mtype = msg.get("type")
                    if mtype == "cancel":
                        done_evt.set()
                        return
                    if mtype == "password":
                        pw = msg.get("value")
                        if isinstance(pw, str) and pw:
                            ok = self._verify_password(scope.username, pw)
                            if ok:
                                result["authorized"] = True
                                _send_prompt_json(prompt_proc, {"type": "status", "state": "matched"})
                                done_evt.set()
                                return
                            _send_prompt_json(prompt_proc, {"type": "status", "state": "pw_failed"})
            except OSError:
                pass
            finally:
                # Prompt exited (e.g. window closed)
                done_evt.set()

        fp_thread: threading.Thread | None = None
        if fprint_enabled:
            worker_fn = _fprint_dbus_worker if use_dbus_helper else _fprint_cli_worker
            fp_thread = threading.Thread(target=worker_fn, daemon=True)
            fp_thread.start()

        reader_thread = threading.Thread(target=_prompt_reader, daemon=True)
        reader_thread.start()

        deadline = time.monotonic() + self.timeout
        try:
            while not done_evt.is_set() and not cancel_evt.is_set():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                done_evt.wait(timeout=min(0.2, remaining))
        finally:
            done_evt.set()
            _stop_fprint()
            if not result["authorized"]:
                _send_prompt_json(prompt_proc, {"type": "status", "state": "close"})
            try:
                prompt_proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                _kill_proc(prompt_proc)
            if fp_thread is not None:
                fp_thread.join(timeout=1.0)
            reader_thread.join(timeout=1.0)
            for pipe in (prompt_proc.stdin, prompt_proc.stdout):
                if pipe is not None:
                    try:
                        pipe.close()
                    except OSError:
                        pass
            if cancellation_id:
                with self._cancel_lock:
                    self._active_cancels.pop(cancellation_id, None)

        return result["authorized"] and not cancel_evt.is_set()

    def cancel(self, cancellation_id: str) -> None:
        if not cancellation_id:
            return
        with self._cancel_lock:
            evt = self._active_cancels.get(cancellation_id)
        if evt is not None:
            evt.set()
        self.fallback.cancel(cancellation_id)
