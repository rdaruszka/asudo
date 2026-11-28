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
from .pam_auth import is_admin_user, verify_pam_password
from .polkit_auth import Authorizer, PolkitAuthorizer
from .protocol import sanitize_display
from .scope import CallerScope, PeerCreds, ProcInfo, get_peer_creds, parse_proc_stat, walk_ancestry

LOG = logging.getLogger("asudo.prompt_auth")

DEFAULT_PROMPT_BIN = "/usr/local/libexec/asudo-prompt"
DEFAULT_FPRINT_BIN = "/usr/local/libexec/asudo-fprint"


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
            comm, ppid, session, starttime = parse_proc_stat(f.read())
    except (OSError, ValueError):
        return None
    return ProcInfo(pid=pid, ppid=ppid, session=session, starttime=starttime, comm=comm, environ={})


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
        return None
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
            chain = _trusted_compositor_chain(peer, uid, caller_pid, caller_chain)
            if chain is None:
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
    """
    runtime_dir = f"/run/user/{uid}"
    fd = _connect_verified_wayland(uid, caller_pid, runtime_dir)
    if fd is None:
        return None

    try:
        home = pwd.getpwuid(uid).pw_dir
    except KeyError:
        home = ""

    return {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": home,
        "LANG": "C.UTF-8",
        "XDG_RUNTIME_DIR": runtime_dir,
        "WAYLAND_SOCKET": str(fd),
        "QT_QPA_PLATFORM": "wayland",
        # No platform theme and no readable config dir: user-writable Qt config and
        # stylesheets must not be able to restyle or hide the prompt.
        "XDG_CONFIG_HOME": "/nonexistent",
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
    ) -> bool:
        if not self._admin_check(scope.username, scope.creds.uid):
            LOG.warning("User %s (uid=%d) is not in an admin group", scope.username, scope.creds.uid)
            return False

        wayland_env = self._find_env(scope.creds.uid, scope.creds.pid)
        wayland_fd = int(wayland_env["WAYLAND_SOCKET"]) if wayland_env and "WAYLAND_SOCKET" in wayland_env else None
        if not wayland_env or not os.path.isfile(self.prompt_bin) or not os.access(self.prompt_bin, os.X_OK):
            if wayland_fd is not None:
                os.close(wayland_fd)
            LOG.info("Wayland prompt unavailable; falling back to Polkit")
            return self.fallback.authorize(
                scope, command_display, cwd, reason, cancellation_id, stdin_preview=stdin_preview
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

        try:
            prompt_proc = subprocess.Popen(
                [self.prompt_bin],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=wayland_env,
                preexec_fn=_drop_privs,
                start_new_session=True,
                pass_fds=(wayland_fd,) if wayland_fd is not None else (),
            )
        finally:
            if wayland_fd is not None:
                os.close(wayland_fd)

        init_payload: dict[str, object] = {
            "type": "init",
            "thread": sanitize_display(scope.label, max_len=100),
            "command": sanitize_display(command_display, max_len=300),
            "reason": sanitize_display(reason, max_len=160),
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
