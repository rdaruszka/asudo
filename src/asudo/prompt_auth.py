"""Native Wayland HUD authorizer combining concurrent fprintd + PAM password auth."""

from __future__ import annotations

import json
import logging
import os
import pwd
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from typing import Callable

from . import DEFAULT_AUTH_TIMEOUT
from .pam_auth import configured_pam_service, is_admin_user, verify_pam_password
from .polkit_auth import Authorizer, PolkitAuthorizer
from .protocol import MAX_COMMAND_DISPLAY, MAX_CWD_DISPLAY, MAX_LABEL_DISPLAY, sanitize_display
from .scope import (
    CallerScope,
    PeerCreds,
    ProcInfo,
    close_peer_creds,
    get_peer_creds,
    parse_proc_stat,
    peer_still_alive,
    walk_ancestry,
)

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


WAYLAND_DISPLAY_RE = re.compile(r"\Awayland-[0-9]+\Z")
CONNECT_TIMEOUT = 2.0

# Run as the target user: connects the inherited socket fd to the inherited O_PATH socket fd.
_CONNECT_AS_USER = (
    "import socket,sys\n"
    "s=socket.socket(fileno=int(sys.argv[1]))\n"
    "s.settimeout(float(sys.argv[3]))\n"
    "s.connect('/proc/self/fd/'+sys.argv[2])\n"
    "s.detach()\n"
)

# Executable basenames accepted as the listening end of the user's Wayland socket.
# The binary must also be root-owned and not group/other-writable.
TRUSTED_COMPOSITORS = frozenset({
    "cage",
    "cosmic-comp",
    "gamescope",
    "gnome-shell",
    "Hyprland",
    "hyprland",
    "kwin_wayland",
    "kwin_wayland_wrapper",
    "labwc",
    "mutter",
    "niri",
    "river",
    "sway",
    "wayfire",
    "weston",
})


@dataclass(frozen=True)
class GraphicalSession:
    """The user's active, local Wayland session as reported by systemd-logind."""

    leader: int
    scope: str


LOGINCTL_SEARCH_PATH = "/usr/bin:/bin"
SESSION_ID_RE = re.compile(r"\A[A-Za-z0-9]+\Z")
SESSION_SCOPE_RE = re.compile(r"\Asession-[A-Za-z0-9]+\.scope\Z")


def _loginctl(*args: str) -> str | None:
    binary = shutil.which("loginctl", path=LOGINCTL_SEARCH_PATH)
    if not binary:
        return None
    try:
        res = subprocess.run(
            [binary, "--no-pager", *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            env={"LC_ALL": "C", "SYSTEMD_PAGER": ""},
            timeout=3,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return res.stdout if res.returncode == 0 else None


def graphical_session(uid: int) -> GraphicalSession | None:
    """Return the user's active local Wayland session, or None if there is none."""
    display = _loginctl("show-user", str(uid), "-p", "Display", "--value")
    if display is None or not SESSION_ID_RE.fullmatch(display.strip()):
        return None
    out = _loginctl(
        "show-session", display.strip(),
        "-p", "User", "-p", "Type", "-p", "Remote", "-p", "Active", "-p", "Class", "-p", "Leader", "-p", "Scope",
    )
    if out is None:
        return None
    props = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    if (
        props.get("User") != str(uid)
        or props.get("Type") != "wayland"
        or props.get("Remote") != "no"
        or props.get("Active") != "yes"
        or props.get("Class") != "user"
        or not props.get("Leader", "").isdigit()
        or int(props["Leader"]) <= 1
        or not SESSION_SCOPE_RE.fullmatch(props.get("Scope", ""))
    ):
        return None
    return GraphicalSession(leader=int(props["Leader"]), scope=props["Scope"])


def _read_proc_stat_only(pid: int) -> ProcInfo | None:
    """Like read_proc_info but never touches /proc/<pid>/environ."""
    try:
        with open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="replace") as f:
            comm, ppid, session, starttime, state = parse_proc_stat(f.read())
    except (OSError, ValueError):
        return None
    return ProcInfo(pid=pid, ppid=ppid, session=session, starttime=starttime, comm=comm, environ={}, state=state)


def _complete_ancestry(pid: int) -> list[ProcInfo] | None:
    """[pid, parent, ...] up to (excluding) PID 1, or None if the walk did not reach PID 1."""
    chain = walk_ancestry(pid, reader=_read_proc_stat_only)
    # An incomplete walk (unreadable entry, loop, depth limit) proves nothing about shared ancestry.
    if not chain or chain[-1].ppid > 1:
        return None
    return chain


def _proc_uid(pid: int) -> int | None:
    try:
        return os.stat(f"/proc/{pid}").st_uid
    except OSError:
        return None


def _proc_cgroup(pid: int) -> str | None:
    """The process's cgroup v2 path, or None."""
    try:
        with open(f"/proc/{pid}/cgroup", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("0::"):
                    return line[3:].rstrip("\n")
    except OSError:
        pass
    return None


def _is_user_manager(proc: ProcInfo, uid: int) -> bool:
    """True for the user's `systemd --user` manager (a direct child of PID 1)."""
    return proc.ppid == 1 and proc.comm == "systemd" and _proc_uid(proc.pid) == uid


def _shares_caller_ancestry(peer_chain: list[ProcInfo], caller_chain: list[ProcInfo], uid: int) -> bool:
    """True if the peer and caller share any ancestor below the session root.

    A compositor that is itself an ancestor of the caller (it launched the caller's
    terminal) is the expected case and does not count.
    """
    caller_pids = {proc.pid for proc in caller_chain}
    if peer_chain[0].pid in caller_pids:
        return False
    shared = [proc for proc in peer_chain if proc.pid in caller_pids]
    # Both chains end at a direct child of PID 1; only the user's systemd manager may be shared.
    return any(not _is_user_manager(proc, uid) for proc in shared)


def _session_association(peer_chain: list[ProcInfo], uid: int, session: GraphicalSession) -> str | None:
    """How the peer belongs to the user's active graphical session.

    "direct": it runs in the logind session scope or descends from its leader, as when a
    display manager or login shell starts the compositor. "indirect": it is a service of
    the user's systemd manager in session.slice, as for systemd-managed sessions; that
    slice is shared by all of the user's sessions. None: neither.
    """
    if any(proc.pid == session.leader for proc in peer_chain):
        return "direct"
    cgroup = _proc_cgroup(peer_chain[0].pid)
    if cgroup is None:
        return None
    user_slice = f"/user.slice/user-{uid}.slice"
    if cgroup == f"{user_slice}/{session.scope}":
        return "direct"
    if cgroup.startswith(f"{user_slice}/user@{uid}.service/session.slice/") and _is_user_manager(
        peer_chain[-1], uid
    ):
        return "indirect"
    return None


def _trusted_compositor_chain(
    peer: PeerCreds, uid: int, caller_pid: int, caller_chain: list[ProcInfo]
) -> list[ProcInfo] | None:
    """The peer's ancestry if it is a trusted compositor unrelated to the caller, else None."""
    if peer.uid != uid or peer.pid <= 1 or peer.pid == caller_pid:
        return None
    exe_link = f"/proc/{peer.pid}/exe"
    try:
        exe_path = os.readlink(exe_link)
        st = os.stat(exe_link)
    except OSError:
        return None
    if exe_path.endswith(" (deleted)") or os.path.basename(exe_path) not in TRUSTED_COMPOSITORS:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
        return None
    chain = _complete_ancestry(peer.pid)
    if chain is None or _shares_caller_ancestry(chain, caller_chain, uid):
        return None
    return chain


def _connect_socket_inode(sock: socket.socket, path_fd: int, uid: int) -> None:
    """Connect sock to the socket inode behind path_fd, as uid, within CONNECT_TIMEOUT."""
    target = f"/proc/self/fd/{path_fd}"
    if os.geteuid() == uid:
        sock.settimeout(CONNECT_TIMEOUT)
        try:
            sock.connect(target)
        finally:
            sock.settimeout(None)
        return
    # Running as root: connect from a short-lived child running as the target user so the
    # compositor sees the user's credentials. Credentials are not changed in this
    # multi-threaded process; subprocess sets them in the child before exec.
    gid = pwd.getpwuid(uid).pw_gid
    try:
        res = subprocess.run(
            [sys.executable, "-I", "-S", "-c", _CONNECT_AS_USER, str(sock.fileno()), str(path_fd), str(CONNECT_TIMEOUT)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env={},
            pass_fds=(sock.fileno(), path_fd),
            user=uid,
            group=gid,
            extra_groups=[],
            timeout=CONNECT_TIMEOUT + 3.0,
            check=False,
        )
    except subprocess.TimeoutExpired as e:
        raise OSError("connect helper timed out") from e
    finally:
        # The child shares the open file description; undo its non-blocking mode.
        os.set_blocking(sock.fileno(), True)
    if res.returncode != 0:
        raise OSError(f"connect helper failed with status {res.returncode}")


class IncompleteCallerAncestry(Exception):
    """The caller's process ancestry could not be walked to PID 1.

    Without it no compositor can be proven unrelated to the caller. A caller can arrange
    this itself (e.g. by nesting deeper than the walk follows), so it must deny rather
    than steer the request to the Polkit fallback.
    """


def _connect_verified_wayland(uid: int, caller_pid: int, runtime_dir: str) -> int | None:
    """Return a connected fd to the user's verified session compositor in runtime_dir, or None.

    Every candidate socket is checked. Compositors directly tied to the active graphical
    session (its scope or leader) win over session.slice services; among direct ones the
    longest-running wins, since a compositor started later (e.g. by an agent) cannot
    predate the session's own. A session.slice service is used only when it is the sole
    candidate compositor, since that slice does not say which of the user's sessions it serves.
    """
    session = graphical_session(uid)
    if session is None:
        return None
    caller_chain = _complete_ancestry(caller_pid)
    if caller_chain is None:
        raise IncompleteCallerAncestry(f"ancestry of pid {caller_pid} does not reach PID 1")
    try:
        dir_fd = os.open(runtime_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    # (starttime, display number, socket, peer pid) per accepted candidate.
    direct: list[tuple[int, int, socket.socket, int]] = []
    indirect: list[tuple[int, int, socket.socket, int]] = []
    try:
        dst = os.fstat(dir_fd)
        if not stat.S_ISDIR(dst.st_mode) or dst.st_uid != uid:
            return None
        try:
            names = os.listdir(dir_fd)
        except OSError:
            return None
        candidates = sorted(
            (n for n in names if WAYLAND_DISPLAY_RE.fullmatch(n)),
            key=lambda n: int(n.split("-", 1)[1]),
        )
        for name in candidates:
            try:
                # O_NOFOLLOW with O_PATH opens a symlink itself, which the S_ISSOCK check rejects.
                path_fd = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
            except OSError:
                continue
            sock: socket.socket | None = None
            try:
                st = os.fstat(path_fd)
                if not stat.S_ISSOCK(st.st_mode) or st.st_uid != uid:
                    continue
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                # Connect to exactly the inode checked above.
                _connect_socket_inode(sock, path_fd, uid)
                peer = get_peer_creds(sock)
            except (OSError, KeyError):
                if sock is not None:
                    sock.close()
                continue
            finally:
                os.close(path_fd)
            try:
                chain = _trusted_compositor_chain(peer, uid, caller_pid, caller_chain)
                if chain is None or not peer_still_alive(peer):
                    LOG.warning("Rejecting Wayland socket %s: untrusted peer pid=%d uid=%d", name, peer.pid, peer.uid)
                    sock.close()
                    continue
                association = _session_association(chain, uid, session)
                if association is None:
                    LOG.warning("Rejecting Wayland socket %s: peer pid=%d is outside the graphical session", name, peer.pid)
                    sock.close()
                    continue
                entry = (chain[0].starttime, int(name.split("-", 1)[1]), sock, peer.pid)
                (direct if association == "direct" else indirect).append(entry)
            finally:
                close_peer_creds(peer)
        if direct:
            pool = direct
        elif len({entry[3] for entry in indirect}) == 1:
            pool = indirect
        else:
            if indirect:
                LOG.warning("Rejecting Wayland sockets: several session.slice compositors and none tied to the session")
            return None
        pool.sort(key=lambda entry: entry[:2])
        return pool.pop(0)[2].detach()
    finally:
        for _, _, other, _ in direct + indirect:
            other.close()
        os.close(dir_fd)


def find_wayland_env(uid: int, caller_pid: int) -> dict[str, str] | None:
    """Connect to the user's verified compositor and build a fixed prompt env.

    Nothing is taken from the caller's environment. The connected socket is
    handed to the prompt through WAYLAND_SOCKET, so the prompt talks to exactly
    the compositor verified here; the caller holds the fd lifetime.

    Raises IncompleteCallerAncestry if the caller's ancestry cannot be fully walked.
    """
    runtime_dir = f"/run/user/{uid}"
    fd = _connect_verified_wayland(uid, caller_pid, runtime_dir)
    if fd is None:
        return None

    return {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "XDG_RUNTIME_DIR": runtime_dir,
        "WAYLAND_SOCKET": str(fd),
        "QT_QPA_PLATFORM": "wayland",
        # No platform theme and no readable config, data, cache or home dir: user-writable
        # Qt config, stylesheets, fonts (~/.fonts, ~/.local/share/fonts) and Fontconfig
        # caches must not be able to restyle, hide or spoof the prompt.
        "HOME": "/nonexistent",
        "XDG_CONFIG_HOME": "/nonexistent",
        "XDG_DATA_HOME": "/nonexistent",
        "XDG_CACHE_HOME": "/nonexistent",
        # No session bus or accessibility bus for other same-user clients to reach the prompt through.
        "DBUS_SESSION_BUS_ADDRESS": "disabled:",
        "AT_SPI_BUS_ADDRESS": "disabled:",
        "QT_LINUX_ACCESSIBILITY_ALWAYS_ON": "0",
        "NO_AT_BRIDGE": "1",
        "QT_ACCESSIBILITY": "0",
    }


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
    available, or if the HUD exits with an error before it is shown. Denies outright if the
    session is not eligible, the caller's ancestry is incomplete, or the HUD is killed by a
    signal before it is shown.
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
        grant_scope: str = "",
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
                try:
                    wayland_env = self._find_env(uid, scope.creds.pid)
                except IncompleteCallerAncestry as exc:
                    LOG.warning("Denying: %s", exc)
                    return False
                wayland_fd = (
                    int(wayland_env["WAYLAND_SOCKET"])
                    if wayland_env and "WAYLAND_SOCKET" in wayland_env
                    else None
                )
                if not wayland_env or not os.path.isfile(self.prompt_bin) or not os.access(self.prompt_bin, os.X_OK):
                    if wayland_fd is not None:
                        os.close(wayland_fd)
                    LOG.info("Wayland prompt unavailable; falling back to Polkit")
                elif not self._pam_service_ok():
                    if wayland_fd is not None:
                        os.close(wayland_fd)
                    LOG.info("No PAM service for password verification; falling back to Polkit")
                else:
                    try:
                        outcome = self._run_hud(
                            scope,
                            command_display,
                            cwd,
                            reason,
                            stdin_preview,
                            grant_scope,
                            wayland_env,
                            cancel_evt,
                            wayland_fd=wayland_fd,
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
                        scope,
                        command_display,
                        cwd,
                        reason,
                        cancellation_id,
                        stdin_preview=stdin_preview,
                        grant_scope=grant_scope,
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
        cwd: str,
        reason: str,
        stdin_preview: dict[str, object] | None,
        grant_scope: str,
        wayland_env: dict[str, str],
        cancel_evt: threading.Event,
        wayland_fd: int | None = None,
    ) -> bool | None:
        """Run the HUD. Returns None if the prompt exited with an error before it was shown."""
        try:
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
                pass_fds=(wayland_fd,) if wayland_fd is not None else (),
                **drop_privs,
            )
        finally:
            if wayland_fd is not None:
                os.close(wayland_fd)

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
            "thread": sanitize_display(scope.label, max_len=MAX_LABEL_DISPLAY),
            "command": sanitize_display(command_display, max_len=MAX_COMMAND_DISPLAY),
            "cwd": sanitize_display(cwd, max_len=MAX_CWD_DISPLAY),
            "reason": sanitize_display(reason, max_len=160),
            "grant": sanitize_display(grant_scope, max_len=100),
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
        killed_before_shown = False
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
                        prompt_rc = prompt_proc.wait(timeout=1.0)
                    except subprocess.TimeoutExpired:
                        pass
                    else:
                        # Killed by a signal (anyone with the user's uid can do that) is not
                        # a display failure: never let it steer the request to Polkit.
                        killed_before_shown = prompt_rc < 0
                        failed_to_show = prompt_rc > 0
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
        if killed_before_shown:
            LOG.info("Prompt was killed by a signal before it was shown; denying")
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
