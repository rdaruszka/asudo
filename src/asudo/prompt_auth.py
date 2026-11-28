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
from .pam_auth import configured_pam_service, is_admin_user, verify_pam_password
from .polkit_auth import Authorizer, PolkitAuthorizer
from .protocol import sanitize_display
from .scope import CallerScope, read_proc_info, walk_ancestry

LOG = logging.getLogger("asudo.prompt_auth")

DEFAULT_PROMPT_BIN = "/usr/local/libexec/asudo-prompt"
DEFAULT_FPRINT_BIN = "/usr/local/libexec/asudo-fprint"

MAX_PROMPT_LINE = 4096
MAX_PASSWORD_ATTEMPTS = 5
PROMPT_COOLDOWN = 0.4
SHOWN_TIMEOUT = 5.0
# How often logind is re-queried while the HUD is up.
SESSION_RECHECK_INTERVAL = 1.0
# The HUD may hold the keyboard for a few seconds after a remote close while the user is typing.
PROMPT_EXIT_GRACE = 4.0

LOGIN1 = "org.freedesktop.login1"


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


def check_local_session(uid: int, pid: int) -> bool:
    """True only if the caller's logind session(s) are local, active and unlocked.

    Checks the session containing ``pid`` (if any) and the user's display session,
    where the HUD would appear. Fails closed when logind cannot be queried.
    """
    try:
        import dbus  # Imported lazily so unit tests work without system D-Bus

        bus = dbus.SystemBus(private=True)
    except Exception:
        LOG.info("logind unavailable; refusing interactive HUD")
        return False
    try:
        manager = dbus.Interface(bus.get_object(LOGIN1, "/org/freedesktop/login1"), f"{LOGIN1}.Manager")
        paths: list[str] = []
        try:
            paths.append(str(manager.GetSessionByPID(dbus.UInt32(pid))))
        except dbus.DBusException as exc:
            # Agents usually run outside any logind session; anything else is a real failure.
            if exc.get_dbus_name() != f"{LOGIN1}.NoSessionForPID":
                raise
        user_path = manager.GetUser(dbus.UInt32(uid))
        user_props = dbus.Interface(bus.get_object(LOGIN1, user_path), "org.freedesktop.DBus.Properties")
        _, display_path = user_props.Get(f"{LOGIN1}.User", "Display")
        if str(display_path) != "/":
            paths.append(str(display_path))
        if not paths:
            LOG.info("No logind session for uid=%d pid=%d", uid, pid)
            return False
        for path in dict.fromkeys(paths):
            props = dbus.Interface(bus.get_object(LOGIN1, path), "org.freedesktop.DBus.Properties")
            info = props.GetAll(f"{LOGIN1}.Session")
            locked = bool(info.get("LockedHint", True))
            state = str(info.get("State", ""))
            remote = bool(info.get("Remote", True))
            if locked or state != "active" or remote:
                LOG.info("Session %s not eligible (locked=%s state=%s remote=%s)", path, locked, state, remote)
                return False
        return True
    except Exception as exc:
        LOG.info("logind query failed: %s", exc)
        return False
    finally:
        try:
            bus.close()
        except Exception:
            pass


def _send_prompt_json(proc: subprocess.Popen[bytes], obj: dict[str, object], lock: threading.Lock) -> None:
    with lock:
        if proc.stdin is None or proc.poll() is not None:
            return
        try:
            data = (json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")
            proc.stdin.write(data)
            proc.stdin.flush()
        except (OSError, ValueError):
            pass


def _iter_capped_lines(stream, limit: int = MAX_PROMPT_LINE):
    """Yield lines of at most ``limit`` bytes (newline included).

    Raises ValueError on an oversized line so the caller ends the authorization.
    """
    while True:
        line = stream.readline(limit + 1)
        if not line:
            return
        if len(line) > limit:
            LOG.warning("Prompt sent a line longer than %d bytes; ending authorization", limit)
            raise ValueError("prompt line too long")
        yield line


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

    Falls back to PolkitAuthorizer if no Wayland session, prompt binary or PAM service is
    available, or if the HUD fails to show. Denies outright if the session is not eligible.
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
        session_checker: Callable[[int, int], bool] = check_local_session,
        pam_service_checker: Callable[[], bool] | None = None,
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
        self._session_ok = session_checker
        if pam_service_checker is None:
            # A custom verifier does not use the PAM service.
            if password_verifier is verify_pam_password:
                pam_service_checker = lambda: configured_pam_service() is not None  # noqa: E731
            else:
                pam_service_checker = lambda: True  # noqa: E731
        self._pam_service_ok = pam_service_checker

        self._cancel_lock = threading.Lock()
        self._active_cancels: dict[str, threading.Event] = {}

        # One interactive authorization at a time per UID, across all agent scopes.
        self._uid_guard = threading.Lock()
        self._uid_locks: dict[int, threading.Lock] = {}
        self._last_prompt_close: dict[int, float] = {}

    def _uid_lock(self, uid: int) -> threading.Lock:
        with self._uid_guard:
            lock = self._uid_locks.get(uid)
            if lock is None:
                lock = threading.Lock()
                self._uid_locks[uid] = lock
            return lock

    def authorize(
        self,
        scope: CallerScope,
        command_display: str,
        cwd: str,
        reason: str,
        cancellation_id: str | None = None,
        stdin_preview: dict[str, object] | None = None,
    ) -> bool:
        if not self._admin_check(scope.username, scope.creds.uid):
            LOG.warning("User %s (uid=%d) is not in an admin group", scope.username, scope.creds.uid)
            return False

        uid = scope.creds.uid
        cancel_evt = threading.Event()
        if cancellation_id:
            with self._cancel_lock:
                self._active_cancels[cancellation_id] = cancel_evt
        try:
            uid_lock = self._uid_lock(uid)
            while not uid_lock.acquire(timeout=0.2):
                if cancel_evt.is_set():
                    return False
            try:
                if cancel_evt.is_set():
                    return False
                cooldown = self._last_prompt_close.get(uid, 0.0) + PROMPT_COOLDOWN - time.monotonic()
                if cooldown > 0 and cancel_evt.wait(cooldown):
                    return False

                if not self._session_ok(uid, scope.creds.pid):
                    LOG.info("Session locked, inactive or remote; denying")
                    return False
                outcome: bool | None = None
                wayland_env = self._find_env(uid, scope.creds.pid)
                if not wayland_env or not os.path.isfile(self.prompt_bin) or not os.access(self.prompt_bin, os.X_OK):
                    LOG.info("Wayland prompt unavailable; falling back to Polkit")
                elif not self._pam_service_ok():
                    LOG.info("No PAM service for password verification; falling back to Polkit")
                else:
                    try:
                        outcome = self._run_hud(
                            scope, command_display, reason, stdin_preview, wayland_env, cancel_evt
                        )
                    finally:
                        self._last_prompt_close[uid] = time.monotonic()
                    if outcome is None:
                        LOG.info("Wayland prompt failed to show; falling back to Polkit")

                if outcome is not None:
                    return outcome
                if cancel_evt.is_set():
                    return False
                if not self._session_ok(uid, scope.creds.pid):
                    LOG.info("Session locked, inactive or remote before Polkit fallback; denying")
                    return False
                try:
                    return self.fallback.authorize(
                        scope, command_display, cwd, reason, cancellation_id, stdin_preview=stdin_preview
                    )
                finally:
                    self._last_prompt_close[uid] = time.monotonic()
            finally:
                uid_lock.release()
        finally:
            if cancellation_id:
                with self._cancel_lock:
                    self._active_cancels.pop(cancellation_id, None)

    def _run_hud(
        self,
        scope: CallerScope,
        command_display: str,
        reason: str,
        stdin_preview: dict[str, object] | None,
        wayland_env: dict[str, str],
        cancel_evt: threading.Event,
    ) -> bool | None:
        """Run the HUD. Returns None if the prompt exited with an error before it was shown."""
        use_dbus_helper = bool(
            self.fprint_helper_bin
            and os.path.isfile(self.fprint_helper_bin)
            and os.access(self.fprint_helper_bin, os.X_OK)
        )
        fprint_enabled = (use_dbus_helper or bool(self.fprintd_verify_bin)) and self._has_fprint(scope.username)
        # The fingerprint check above can take seconds; the session may have locked meanwhile.
        if not self._session_ok(scope.creds.uid, scope.creds.pid):
            LOG.info("Session no longer eligible before showing the prompt; denying")
            return False
        done_evt = threading.Event()
        result = {"authorized": False}
        fprint_proc_box: dict[str, subprocess.Popen[bytes] | None] = {"proc": None}
        fprint_lock = threading.Lock()

        shown_evt = threading.Event()
        reader_eof = threading.Event()
        fprint_state = {"started": False, "blocked": False}

        start = time.monotonic()
        deadline = start + self.timeout
        shown_deadline = start + SHOWN_TIMEOUT

        drop_privs: dict[str, object] = {}
        if os.geteuid() == 0:
            drop_privs = {"user": scope.creds.uid, "group": scope.creds.gid, "extra_groups": [scope.creds.gid]}

        prompt_proc = subprocess.Popen(
            [self.prompt_bin],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=wayland_env,
            start_new_session=True,
            **drop_privs,
        )
        send_lock = threading.Lock()

        def _send(obj: dict[str, object]) -> None:
            _send_prompt_json(prompt_proc, obj, send_lock)

        # Terminal decisions are made under decision_lock. Once the authorization is
        # closed (timeout, cancel, denial, prompt exit), late PAM/fingerprint results are dropped.
        decision_lock = threading.Lock()
        decision = {"closed": False, "session_lost": False}

        def _is_closed() -> bool:
            # Caller holds decision_lock. Results arriving after the deadline are dropped.
            if not decision["closed"] and time.monotonic() >= deadline:
                decision["closed"] = True
                done_evt.set()
            return decision["closed"] or done_evt.is_set() or cancel_evt.is_set()

        def _close_decision() -> None:
            with decision_lock:
                decision["closed"] = True
                done_evt.set()

        def _grant(on_granted: Callable[[], None] | None = None) -> bool:
            with decision_lock:
                if _is_closed():
                    return False
            # The screen may have locked since the prompt was shown or the sensor armed.
            if not _session_still_ok():
                LOG.info("Session no longer eligible at grant; denying")
                return False
            with decision_lock:
                if _is_closed():
                    return False
                result["authorized"] = True
                decision["closed"] = True
                if on_granted is not None:
                    # Lock order: decision_lock -> fprint_lock (never the reverse).
                    on_granted()
                _send({"type": "status", "state": "matched"})
            done_evt.set()
            return True

        def _session_still_ok() -> bool:
            """Re-query logind; if the session is no longer eligible, close the authorization."""
            if self._session_ok(scope.creds.uid, scope.creds.pid):
                return True
            with decision_lock:
                if not result["authorized"]:
                    decision["session_lost"] = True
                decision["closed"] = True
                done_evt.set()
            return False

        def _send_if_open(obj: dict[str, object]) -> None:
            with decision_lock:
                if not _is_closed():
                    _send(obj)

        init_payload: dict[str, object] = {
            "type": "init",
            "thread": sanitize_display(scope.label, max_len=100),
            "command": sanitize_display(command_display, max_len=300),
            "reason": sanitize_display(reason, max_len=160),
            "fprint": fprint_enabled,
        }
        if stdin_preview:
            init_payload["stdin"] = stdin_preview

        _send(init_payload)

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
                _send({"type": "status", "state": "unavailable", "hint": "Use password"})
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
                            _send({"type": "status", "state": st})
                    elif etype == "failed":
                        hint = str(evt.get("hint") or "No match")
                        if evt.get("finger_present"):
                            hint = f"{hint} — lift & try again"
                        else:
                            hint = f"{hint} — try again"
                        _send({"type": "status", "state": "retry", "hint": hint})
                    elif etype == "unavailable":
                        reason_code = str(evt.get("reason") or "")
                        if reason_code == "busy":
                            hint = "Sensor busy — use password"
                        elif reason_code == "max_retries":
                            hint = "Too many tries — use password"
                        else:
                            hint = "Use password"
                        _send({"type": "status", "state": "unavailable", "hint": hint})
                    elif etype == "matched":
                        # Once approval commits, detach fp from _stop_fprint so VerifyStop/Release
                        # can finish in the background while the HUD closes and the command runs.
                        # Until then fp stays tracked so cleanup can still kill it.
                        def _detach_fp() -> None:
                            with fprint_lock:
                                if fprint_proc_box["proc"] is fp:
                                    fprint_proc_box["proc"] = None

                        if _grant(on_granted=_detach_fp):
                            matched = True
                        else:
                            _kill_proc(fp)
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

            fp.wait()
            try:
                fp.stdout.close()
            except OSError:
                pass
            with fprint_lock:
                if fprint_proc_box["proc"] is fp:
                    fprint_proc_box["proc"] = None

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

                _send({"type": "status", "state": "ready"})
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
                            _send({"type": "status", "state": "retry", "hint": "No match — try again"})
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
                    _grant()
                    return
                if done_evt.wait(0.25):
                    return
            _send({"type": "status", "state": "unavailable", "hint": "Too many tries — use password"})

        def _prompt_reader() -> None:
            assert prompt_proc.stdout is not None
            attempts = 0
            try:
                for raw_line in _iter_capped_lines(prompt_proc.stdout):
                    if done_evt.is_set() or cancel_evt.is_set():
                        return
                    try:
                        msg = json.loads(raw_line.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        continue
                    if not isinstance(msg, dict):
                        continue
                    mtype = msg.get("type")
                    if mtype == "shown":
                        shown_evt.set()
                        _arm_fprint()
                        continue
                    if mtype == "cancel":
                        _close_decision()
                        return
                    if mtype == "password":
                        pw = msg.get("value")
                        if isinstance(pw, str) and pw:
                            attempts += 1
                            ok = self._verify_password(scope.username, pw)
                            if ok:
                                _grant()
                                return
                            if attempts >= MAX_PASSWORD_ATTEMPTS:
                                LOG.warning("Too many password attempts for %s; denying", scope.username)
                                _close_decision()
                                return
                            _send_if_open({"type": "status", "state": "pw_failed"})
                reader_eof.set()
            except (OSError, ValueError):
                pass
            finally:
                # Prompt exited (e.g. window closed)
                _close_decision()

        fp_thread_box: dict[str, threading.Thread | None] = {"thread": None}

        def _arm_fprint() -> None:
            # Only arm the sensor once the prompt confirms the HUD is mapped on screen.
            if not fprint_enabled:
                return
            if not _session_still_ok():
                LOG.info("Session no longer eligible; fingerprint not armed, closing prompt")
                with fprint_lock:
                    fprint_state["blocked"] = True
                return
            with fprint_lock:
                if fprint_state["started"] or fprint_state["blocked"]:
                    return
                if done_evt.is_set() or cancel_evt.is_set():
                    return
                # A "shown" arriving after the readiness deadline must never arm the sensor.
                late = time.monotonic() >= shown_deadline
                if late:
                    fprint_state["blocked"] = True
                else:
                    fprint_state["started"] = True
                    worker_fn = _fprint_dbus_worker if use_dbus_helper else _fprint_cli_worker
                    thread = threading.Thread(target=worker_fn, daemon=True)
                    thread.start()
                    fp_thread_box["thread"] = thread
            if late:
                LOG.info("Prompt confirmed it was shown after the deadline; fingerprint not armed")
                _send_if_open({"type": "status", "state": "unavailable", "hint": "Use password"})

        reader_thread = threading.Thread(target=_prompt_reader, daemon=True)
        reader_thread.start()

        failed_to_show = False
        next_session_check = start + SESSION_RECHECK_INTERVAL
        try:
            while not done_evt.is_set() and not cancel_evt.is_set():
                now = time.monotonic()
                remaining = deadline - now
                if remaining <= 0:
                    break
                if now >= next_session_check:
                    if not _session_still_ok():
                        LOG.info("Session became locked, inactive or remote; closing prompt")
                        break
                    next_session_check = time.monotonic() + SESSION_RECHECK_INTERVAL
                if fprint_enabled and not shown_evt.is_set() and now >= shown_deadline:
                    with fprint_lock:
                        newly_blocked = not fprint_state["started"] and not fprint_state["blocked"]
                        fprint_state["blocked"] = True
                    if newly_blocked:
                        LOG.info("Prompt did not confirm it was shown; fingerprint not armed")
                        _send({"type": "status", "state": "unavailable", "hint": "Use password"})
                done_evt.wait(timeout=min(0.2, remaining))
        finally:
            _close_decision()
            _stop_fprint()
            if not shown_evt.is_set() and not result["authorized"] and not cancel_evt.is_set():
                reader_thread.join(timeout=0.5)
                if reader_eof.is_set():
                    try:
                        failed_to_show = prompt_proc.wait(timeout=1.0) != 0
                    except subprocess.TimeoutExpired:
                        pass
            if not result["authorized"]:
                _send({"type": "status", "state": "close"})
            try:
                prompt_proc.wait(timeout=PROMPT_EXIT_GRACE)
            except subprocess.TimeoutExpired:
                _kill_proc(prompt_proc)
            with fprint_lock:
                fprint_state["blocked"] = True
                fp_thread = fp_thread_box["thread"]
            if fp_thread is not None:
                fp_thread.join(timeout=1.0)
            reader_thread.join(timeout=1.0)
            for pipe in (prompt_proc.stdin, prompt_proc.stdout):
                if pipe is not None:
                    try:
                        pipe.close()
                    except OSError:
                        pass

        if decision["session_lost"]:
            return False
        if failed_to_show:
            # The prompt may have exited because the session locked before the periodic check ran.
            if not self._session_ok(scope.creds.uid, scope.creds.pid):
                LOG.info("Session no longer eligible after the prompt failed to show; denying")
                return False
            return None
        return result["authorized"] and not cancel_evt.is_set()

    def cancel(self, cancellation_id: str) -> None:
        if not cancellation_id:
            return
        with self._cancel_lock:
            evt = self._active_cancels.get(cancellation_id)
        if evt is not None:
            evt.set()
        self.fallback.cancel(cancellation_id)
