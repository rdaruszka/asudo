"""Wayland display resolution for the native prompt (Fix 1).

These tests stand up real AF_UNIX listeners as stand-in compositors and run
the real verification code against them. Three things are redirected:

* the runtime directory (find_wayland_env hardcodes /run/user/<uid>);
* systemd-logind, which crosses a process boundary: a stand-in `loginctl`
  script on LOGINCTL_SEARCH_PATH reports the active session (its leader PID
  is a real process the test controls);
* for the positive cases, the compositor allowlist is widened to the
  root-owned Python binary so an unprivileged test can play the compositor.

A real session compositor is unrelated to the agent asking for root: it runs
under the session leader or the user's systemd manager, not next to the agent.
The positive cases model that with *detached* process trees: a launcher
double-forks a "session root" that gets reparented away from the test (to
`systemd --user` or PID 1), and the compositors/callers run under such roots.
"""

import json
import os
import pwd
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from unittest import mock

from asudo import prompt_auth
from asudo.prompt_auth import NativePromptAuthorizer
from asudo.scope import CallerScope, PeerCreds, ScopeKey

REAL_PYTHON = os.path.realpath(sys.executable)
UID = os.getuid()


def short_tmpdir() -> tempfile.TemporaryDirectory:
    """A temp dir whose paths fit AF_UNIX's 108-byte sun_path whatever TMPDIR is."""
    for base in (tempfile.gettempdir(), "/tmp", "/dev/shm"):
        if len(base) <= 32 and os.access(base, os.W_OK | os.X_OK):
            return tempfile.TemporaryDirectory(dir=base)
    raise unittest.SkipTest("no short writable temp dir for AF_UNIX socket paths")

# Stand-in compositor: accepts connections forever and prints, per connection,
# everything the client sent before closing (JSON-encoded, one line each).
LISTENER = r"""
import json, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sys.argv[1])
s.listen(8)
print("ready", flush=True)
while True:
    c, _ = s.accept()
    data = b""
    while True:
        b = c.recv(4096)
        if not b:
            break
        data += b
    c.close()
    print(json.dumps(data.decode("utf-8", "replace")), flush=True)
"""

# A compositor that launched the caller (e.g. via its terminal): forks a child, reports
# its pid, then behaves like LISTENER.
ANCESTOR_LISTENER = r"""
import os, sys
child = os.fork()
if child == 0:
    os.execv("/bin/sleep", ["sleep", "60"])
print("caller", child, flush=True)
exec(sys.argv[2])
"""

# Stand-in for a hung compositor: listens with the smallest backlog and never accepts.
STALLED_LISTENER = r"""
import socket, sys, time
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sys.argv[1])
s.listen(0)
print("ready", flush=True)
while True:
    time.sleep(60)
"""

# One compositor serving two displays (argv[1] and argv[2]); otherwise like LISTENER.
TWO_SOCKET_LISTENER = r"""
import json, selectors, socket, sys
sel = selectors.DefaultSelector()
for path in sys.argv[1:3]:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(path)
    s.listen(8)
    sel.register(s, selectors.EVENT_READ)
print("ready", flush=True)
while True:
    for key, _ in sel.select():
        c, _ = key.fileobj.accept()
        data = b""
        while True:
            b = c.recv(4096)
            if not b:
                break
            data += b
        c.close()
        print(json.dumps(data.decode("utf-8", "replace")), flush=True)
"""

# Reports the SO_PEERCRED uid/gid of every client that connects.
CREDS_LISTENER = r"""
import json, socket, struct, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sys.argv[1])
s.listen(8)
print("ready", flush=True)
while True:
    c, _ = s.accept()
    pid, uid, gid = struct.unpack("3i", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    print(json.dumps({"uid": uid, "gid": gid}), flush=True)
    c.close()
"""

# Forks a chain of argv[2] processes, then the last one becomes the LISTENER on argv[1].
DEEP_LISTENER = r"""
import os, sys
depth = int(sys.argv[2])
for _ in range(depth):
    pid = os.fork()
    if pid:
        os.waitpid(pid, 0)
        os._exit(0)
os.execv(sys.executable, [sys.executable, "-I", "-c", sys.argv[3], sys.argv[1]])
"""

# Double-forks a "session root" detached from the test's process tree, then starts the
# children described by the JSON spec in argv[1] under it, in order. Prints the root pid,
# then each child pid. Each child's stdout goes to its own log file.
SESSION_ROOT = r"""
import json, os, sys, time
spec = json.loads(sys.argv[1])
launcher = os.getpid()
root = os.fork()
if root:
    print(root, flush=True)
    os._exit(0)
os.setsid()
while os.getppid() == launcher:  # wait to be reparented away from the test
    time.sleep(0.005)
for item in spec:
    time.sleep(item.get("delay", 0))
    pid = os.fork()
    if pid == 0:
        fd = os.open(item["log"], os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        os.dup2(fd, 1)
        os.execve(item["argv"][0], item["argv"], item.get("env", dict(os.environ)))
    print(pid, flush=True)
sys.stdout.flush()
os.close(1)  # sys.stdout.close() leaves fd 1 open; the launcher's reader waits for EOF
while True:
    try:
        os.wait()
    except ChildProcessError:
        time.sleep(60)
"""

POISONED_CALLER_ENV = {
    "PATH": "/usr/bin:/bin",
    "WAYLAND_DISPLAY": "",  # filled per test
    "XDG_CONFIG_HOME": "/tmp/evil-config",
    "QT_QPA_PLATFORMTHEME": "evil-theme",
    "QT_PLUGIN_PATH": "/tmp/evil-plugins",
    "DBUS_SESSION_BUS_ADDRESS": "unix:path=/tmp/evil-bus",
    "AT_SPI_BUS_ADDRESS": "unix:path=/tmp/evil-a11y",
}

# Done-when 3: D-Bus and AT-SPI fallbacks are explicitly neutralized in the prompt's env.
NEUTRALIZED_PROMPT_ENV = {
    "DBUS_SESSION_BUS_ADDRESS": "disabled:",
    "AT_SPI_BUS_ADDRESS": "disabled:",
    "QT_LINUX_ACCESSIBILITY_ALWAYS_ON": "0",
    "NO_AT_BRIDGE": "1",
    "QT_ACCESSIBILITY": "0",
}

# Done-when 4 (no platform theme) plus caller-controlled lookups that must never reach the prompt.
FORBIDDEN_PROMPT_KEYS = ("WAYLAND_DISPLAY", "QT_QPA_PLATFORMTHEME", "QT_PLUGIN_PATH", "QT_STYLE_OVERRIDE", "LD_PRELOAD")


def _python_is_root_owned() -> bool:
    st = os.stat(REAL_PYTHON)
    return st.st_uid == 0 and not st.st_mode & 0o022


def _ancestors(pid: int) -> list[tuple[int, int, str]]:
    """[(pid, ppid, comm), ...] from pid up to (excluding) PID 1."""
    out = []
    while pid > 1:
        with open(f"/proc/{pid}/stat", encoding="utf-8") as f:
            data = f.read()
        comm = data[data.index("(") + 1 : data.rindex(")")]
        ppid = int(data[data.rindex(")") + 2 :].split()[1])
        out.append((pid, ppid, comm))
        pid = ppid
    return out


def assert_compositor_env(case: unittest.TestCase, env: dict[str, str]) -> None:
    """The prompt env contract (Done-when 3 and 4), as seen by whoever receives `env`."""
    for key, value in NEUTRALIZED_PROMPT_ENV.items():
        case.assertEqual(env.get(key), value, key)
    for key in FORBIDDEN_PROMPT_KEYS:
        case.assertNotIn(key, env)
    # User-writable Qt config (qt6ct, qtrc, stylesheets) is looked up under XDG_CONFIG_HOME:
    # it must point at a neutral path that does not exist, not the caller's or the user's.
    config_home = env.get("XDG_CONFIG_HOME")
    case.assertIsNotNone(config_home, "XDG_CONFIG_HOME unset: Qt would fall back to ~/.config")
    case.assertTrue(os.path.isabs(config_home))
    case.assertFalse(os.path.exists(config_home), f"XDG_CONFIG_HOME={config_home} exists")
    home = pwd.getpwuid(UID).pw_dir
    case.assertFalse(config_home.startswith(home.rstrip("/") + "/"))
    for value in env.values():
        case.assertNotIn("evil", value)
        case.assertNotIn("attacker", value)


class _Detached:
    """A session root detached from the test's process tree, and the children it started."""

    def __init__(self, root: int, children: list[int], logs: list[str]) -> None:
        self.root = root
        self.children = children
        self.logs = logs


class _Procs:
    def __init__(self, tmp: str) -> None:
        self.tmp = tmp
        self.procs: list[subprocess.Popen] = []
        self.groups: list[int] = []

    def listener(self, path: str, exe: str = REAL_PYTHON, script: str = LISTENER, args: tuple = (), **popen) -> subprocess.Popen:
        """A listener that is a direct child of the test process."""
        p = subprocess.Popen(
            [exe, "-I", "-c", script, path, *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            start_new_session=True,
            **popen,
        )
        self.procs.append(p)
        line = p.stdout.readline()
        if line.strip() != "ready":
            raise RuntimeError(f"listener {exe} failed to start")
        return p

    def caller(self, wayland_display: str = "") -> subprocess.Popen:
        """An 'agent' process that is a direct child of the test, with a fully hostile env."""
        env = dict(POISONED_CALLER_ENV, WAYLAND_DISPLAY=wayland_display)
        p = subprocess.Popen(["sleep", "60"], env=env)
        self.procs.append(p)
        return p

    def detached(self, *children: dict, wait_ready: bool = True) -> _Detached:
        """Start a detached session root running `children` (each {"argv", "env"?, "delay"?})."""
        spec = []
        logs = []
        for item in children:
            log = os.path.join(self.tmp, f"log-{uuid.uuid4().hex[:8]}")
            open(log, "w").close()
            logs.append(log)
            spec.append(dict(item, log=log))
        launcher = subprocess.Popen(
            [REAL_PYTHON, "-I", "-c", SESSION_ROOT, json.dumps(spec)],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        out, _ = launcher.communicate(timeout=10)
        pids = [int(x) for x in out.split()]
        if len(pids) != len(children) + 1:
            raise RuntimeError(f"session root did not start its children: {out!r}")
        root = pids[0]
        self.groups.append(root)
        shared = {a[0] for a in _ancestors(root)} & {a[0] for a in _ancestors(os.getpid())}
        if any(not (ppid == 1 and comm == "systemd") for pid, ppid, comm in _ancestors(root) if pid in shared):
            raise unittest.SkipTest("orphans are reparented to a subreaper inside the test's own process tree")
        if wait_ready:
            for log in logs:
                _wait_for_line(log, "ready")
        return _Detached(root, pids[1:], logs)

    def compositor(self, path: str, script: str = LISTENER, exe: str = REAL_PYTHON, delay: float = 0) -> dict:
        return {"argv": [exe, "-I", "-c", script, path], "delay": delay}

    def detached_caller(self, wayland_display: str = "") -> dict:
        return {"argv": ["/bin/sleep", "60"], "env": dict(POISONED_CALLER_ENV, WAYLAND_DISPLAY=wayland_display)}

    def close(self) -> None:
        for p in self.procs:
            try:
                os.killpg(p.pid, 9)  # listeners run in their own session; take any forked chain with them
            except (ProcessLookupError, PermissionError):
                p.kill()
            p.wait()
            if p.stdout:
                p.stdout.close()
        for pgid in self.groups:
            try:
                os.killpg(pgid, 9)
            except (ProcessLookupError, PermissionError):
                pass


def _log_lines(log: str) -> list[str]:
    with open(log, encoding="utf-8") as f:
        return f.read().splitlines()


def _wait_for_line(log: str, want: str, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if want in _log_lines(log):
            return
        time.sleep(0.01)
    raise RuntimeError(f"{log} never printed {want!r}")


def _received(listener, want, timeout: float = 5.0) -> list:
    """Per-connection payloads from a listener (a Popen or a log file) until `want` shows up."""
    if isinstance(listener, str):
        deadline = time.monotonic() + timeout
        got: list = []
        while time.monotonic() < deadline:
            got = [json.loads(line) for line in _log_lines(listener) if line != "ready" and not line.startswith("caller ")]
            if want in got:
                break
            time.sleep(0.02)
        return got
    os.set_blocking(listener.stdout.fileno(), False)
    got = []
    deadline = time.monotonic() + timeout
    buf = ""
    while time.monotonic() < deadline:
        try:
            chunk = listener.stdout.read()
        except (BlockingIOError, TypeError):
            chunk = None
        if chunk:
            buf += chunk
            *lines, buf = buf.split("\n")
            got.extend(json.loads(line) for line in lines if line)
            if want in got:
                return got
        time.sleep(0.02)
    return got


FAKE_LOGINCTL = """#!/bin/sh
# Stand-in for systemd-logind's CLI: {display_comment}
[ -n "{fail}" ] && exit 1
case "$2" in
  show-user) printf '%s\\n' '{display}' ;;
  show-session) printf '%s\\n' {props} ;;
  *) exit 1 ;;
esac
"""


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = short_tmpdir()
        self.tmp = self._tmp.name
        self.rundir = os.path.join(self.tmp, "run")
        os.mkdir(self.rundir, 0o700)
        self.bindir = os.path.join(self.tmp, "bin")
        os.mkdir(self.bindir)
        self.p = _Procs(self.tmp)
        patcher = mock.patch.object(prompt_auth, "LOGINCTL_SEARCH_PATH", self.bindir)
        patcher.start()
        self.addCleanup(patcher.stop)
        # No session until a test anchors one: nothing is found by accident.
        self.logind(display="")

    def tearDown(self) -> None:
        self.p.close()
        self._tmp.cleanup()

    def logind(self, leader: int = 0, display: str = "c7", fail: bool = False, uid: int = UID, **overrides) -> None:
        """Make loginctl report an active, local Wayland session led by `leader`."""
        props = {
            "User": str(uid),
            "Type": "wayland",
            "Remote": "no",
            "Active": "yes",
            "Class": "user",
            "Leader": str(leader),
            "Scope": f"session-{display or 'x'}.scope",
        }
        props.update(overrides)
        path = os.path.join(self.bindir, "loginctl")
        with open(path, "w", encoding="utf-8") as f:
            f.write(
                FAKE_LOGINCTL.format(
                    display_comment="fake",
                    fail="1" if fail else "",
                    display=display,
                    props=" ".join(f"'{k}={v}'" for k, v in props.items()),
                )
            )
        os.chmod(path, 0o755)

    def anchor(self, pid: int) -> None:
        self.logind(leader=pid)

    def find_env(self, caller_pid: int, rundir: str | None = None, uid: int = UID):
        """Real find_wayland_env, with only the runtime directory redirected."""
        rd = rundir or self.rundir
        real = prompt_auth._connect_verified_wayland
        with mock.patch.object(prompt_auth, "_connect_verified_wayland", lambda uid, pid, _rd: real(uid, pid, rd)):
            return prompt_auth.find_wayland_env(uid, caller_pid)

    def trust_python(self):
        return mock.patch.object(
            prompt_auth, "TRUSTED_COMPOSITORS", frozenset({os.path.basename(REAL_PYTHON)})
        )

    def session_compositor(self, name: str = "wayland-0", script: str = LISTENER) -> _Detached:
        """A compositor under a detached session root that logind names as the session leader."""
        session = self.p.detached(self.p.compositor(os.path.join(self.rundir, name), script=script))
        self.anchor(session.root)
        return session

    def unrelated_caller(self, wayland_display: str = "") -> int:
        return self.p.detached(self.p.detached_caller(wayland_display), wait_ready=False).children[0]

    def assert_no_display(self, env) -> None:
        if env is not None:
            os.close(int(env["WAYLAND_SOCKET"]))
        self.assertIsNone(env)

    def assert_connected_to(self, env, log: str, payload: bytes) -> None:
        self.assertIsNotNone(env)
        fd = int(env["WAYLAND_SOCKET"])
        try:
            os.write(fd, payload)
        finally:
            os.close(fd)
        self.assertIn(payload.decode(), _received(log, payload.decode()))


@unittest.skipUnless(_python_is_root_owned(), "needs a root-owned Python to stand in for a compositor")
class TestWaylandResolution(_Base):
    def test_accepted_socket_is_connected_to_the_verified_compositor(self) -> None:
        session = self.session_compositor()
        caller = self.unrelated_caller()
        with self.trust_python():
            env = self.find_env(caller)
        self.assertIsNotNone(env)
        fd = int(env["WAYLAND_SOCKET"])
        # Handed to the prompt as-is: the connect timeout must not leave it non-blocking.
        self.assertTrue(os.get_blocking(fd))
        self.assert_connected_to(env, session.logs[0], b"hello-compositor")

    def test_prompt_env_ignores_caller_environment(self) -> None:
        # The caller points at its own socket by absolute path and carries hostile Qt/D-Bus config.
        attacker = self.p.listener(os.path.join(self.tmp, "attacker.sock"))
        session = self.session_compositor()
        caller = self.unrelated_caller(wayland_display=os.path.join(self.tmp, "attacker.sock"))
        with self.trust_python():
            env = self.find_env(caller)
        self.assertIsNotNone(env)
        try:
            assert_compositor_env(self, env)
        except BaseException:
            os.close(int(env["WAYLAND_SOCKET"]))
            raise
        self.assert_connected_to(env, session.logs[0], b"to-real")
        self.assertNotIn("to-real", _received(attacker, "to-real", timeout=0.3))

    def test_caller_wayland_display_alone_is_never_used(self) -> None:
        # Nothing valid in the runtime dir: the caller's WAYLAND_DISPLAY must not rescue it.
        session = self.p.detached(self.p.compositor(os.path.join(self.tmp, "wayland-7")))
        self.anchor(session.root)
        caller = self.unrelated_caller(wayland_display=os.path.join(self.tmp, "wayland-7"))
        with self.trust_python():
            self.assert_no_display(self.find_env(caller))

    def test_only_bare_wayland_n_names_are_considered(self) -> None:
        caller = self.unrelated_caller()
        bad_names = (
            "wayland-0.sock",
            "wayland-x",
            "niri.wayland-1.sock",
            "wayland-",
            "wayland-1.lock",
            "xwayland-0",
            "wayland-0\n",  # R1: `$` also matches before a trailing newline
            "wayland-１",  # fullwidth digit: \d would accept it, [0-9] must not
        )
        for i, bad in enumerate(bad_names):
            with self.subTest(name=bad):
                rundir = os.path.join(self.tmp, f"r{i}")
                os.mkdir(rundir, 0o700)
                session = self.p.detached(self.p.compositor(os.path.join(rundir, bad)))
                self.anchor(session.root)
                with self.trust_python():
                    self.assert_no_display(self.find_env(caller, rundir))

    def test_symlinked_socket_is_rejected(self) -> None:
        session = self.p.detached(self.p.compositor(os.path.join(self.tmp, "real-wayland")))
        self.anchor(session.root)
        os.symlink(os.path.join(self.tmp, "real-wayland"), os.path.join(self.rundir, "wayland-0"))
        caller = self.unrelated_caller()
        with self.trust_python():
            self.assert_no_display(self.find_env(caller))

    def test_symlinked_runtime_dir_is_rejected(self) -> None:
        self.session_compositor()
        link = os.path.join(self.tmp, "run-link")
        os.symlink(self.rundir, link)
        caller = self.unrelated_caller()
        with self.trust_python():
            self.assert_no_display(self.find_env(caller, link))

    def test_listener_spawned_by_the_caller_is_rejected(self) -> None:
        # The test process is the listener's parent; as the caller, its own "compositor" must not
        # count even though logind names it as the session leader.
        listener = self.p.listener(os.path.join(self.rundir, "wayland-0"))
        self.anchor(listener.pid)
        with self.trust_python():
            self.assert_no_display(self.find_env(os.getpid()))

    def test_caller_listening_itself_is_rejected(self) -> None:
        listener = self.p.listener(os.path.join(self.rundir, "wayland-0"))
        self.anchor(listener.pid)
        with self.trust_python():
            self.assert_no_display(self.find_env(listener.pid))

    def test_sibling_listener_of_the_caller_is_rejected(self) -> None:
        # Done-when 2: an agent that starts a fake compositor next to itself shares an ancestor
        # with it. The listener is anchored (it is the logind leader), so only the shared
        # ancestry can reject it.
        listener = self.p.listener(os.path.join(self.rundir, "wayland-0"))
        caller = self.p.caller()
        self.anchor(listener.pid)
        with self.trust_python():
            self.assert_no_display(self.find_env(caller.pid))

    def test_sibling_whose_only_shared_ancestor_sits_just_below_the_session_root_is_rejected(self) -> None:
        # The shared parent is a direct child of `systemd --user` (or PID 1). Only the user's
        # systemd manager itself may be shared; a process merely reparented next to it may not.
        session = self.p.detached(
            self.p.detached_caller(),
            self.p.compositor(os.path.join(self.rundir, "wayland-0")),
            wait_ready=False,
        )
        _wait_for_line(session.logs[1], "ready")
        self.anchor(session.root)
        with self.trust_python():
            self.assert_no_display(self.find_env(session.children[0]))

    def test_compositor_that_is_an_ancestor_of_the_caller_is_accepted(self) -> None:
        # Done-when 2: the real compositor routinely launched the caller's terminal. Being the
        # caller's ancestor is not "shared ancestry".
        session = self.p.detached(
            {"argv": [REAL_PYTHON, "-I", "-c", ANCESTOR_LISTENER, os.path.join(self.rundir, "wayland-0"), LISTENER]}
        )
        self.anchor(session.root)
        caller = next(int(l.split()[1]) for l in _log_lines(session.logs[0]) if l.startswith("caller "))
        self.assertIn(session.children[0], [a[0] for a in _ancestors(caller)])
        with self.trust_python():
            env = self.find_env(caller)
        self.assert_connected_to(env, session.logs[0], b"from-descendant")

    def test_compositor_outside_the_graphical_session_is_rejected(self) -> None:
        # Done-when 2: a trusted, unrelated compositor that is not in the active session (not under
        # its leader, not in its scope or session.slice) is not the user's display.
        self.p.detached(self.p.compositor(os.path.join(self.rundir, "wayland-0")))
        elsewhere = self.p.detached()  # the real session leader, with nothing of ours under it
        self.anchor(elsewhere.root)
        caller = self.unrelated_caller()
        with self.trust_python():
            self.assert_no_display(self.find_env(caller))

    def test_session_compositor_on_wayland_1_beats_unanchored_wayland_0(self) -> None:
        # Done-when 2: discovery is anchored to the session, not "lowest number wins". The
        # outsider on wayland-0 also started first, so neither order nor age can rescue it.
        self.p.detached(self.p.compositor(os.path.join(self.rundir, "wayland-0")))
        time.sleep(0.05)
        session = self.session_compositor("wayland-1")
        caller = self.unrelated_caller()
        with self.trust_python():
            env = self.find_env(caller)
        self.assert_connected_to(env, session.logs[0], b"to-session")

    def test_longest_running_session_compositor_beats_a_lower_numbered_later_one(self) -> None:
        # Done-when 2: both are anchored (e.g. the user's compositor on wayland-1 and a nested one an
        # agent started inside the session on wayland-0). The session's own compositor predates
        # anything started after it, so the earlier one wins regardless of socket number.
        session = self.p.detached(
            self.p.compositor(os.path.join(self.rundir, "wayland-1")),
            self.p.compositor(os.path.join(self.rundir, "wayland-0"), delay=0.1),
        )
        self.anchor(session.root)
        caller = self.unrelated_caller()
        with self.trust_python():
            env = self.find_env(caller)
        self.assert_connected_to(env, session.logs[0], b"to-oldest")
        self.assertNotIn("to-oldest", _received(session.logs[1], "to-oldest", timeout=0.3))

    def test_unlisted_executable_is_rejected(self) -> None:
        # Without widening the allowlist, a root-owned but non-compositor binary is not trusted.
        self.session_compositor()
        caller = self.unrelated_caller()
        self.assert_no_display(self.find_env(caller))

    def test_user_owned_binary_named_like_a_compositor_is_rejected(self) -> None:
        # Done-when 1: kwin_wayland_wrapper (KDE Plasma's socket owner) joins the allowlist, but
        # like every entry it is only trusted as a root-owned binary.
        for name in ("weston", "kwin_wayland_wrapper"):
            with self.subTest(name=name):
                self.assertIn(name, prompt_auth.TRUSTED_COMPOSITORS)
                rundir = os.path.join(self.tmp, f"run-{name}")
                os.mkdir(rundir, 0o700)
                fake = os.path.join(self.tmp, name)
                shutil.copy(REAL_PYTHON, fake)
                os.chmod(fake, stat.S_IRWXU)
                try:
                    session = self.p.detached(self.p.compositor(os.path.join(rundir, "wayland-0"), exe=fake))
                except RuntimeError:
                    self.skipTest("copied python binary cannot run from a temp dir")
                self.anchor(session.root)
                caller = self.unrelated_caller()
                self.assert_no_display(self.find_env(caller, rundir))

    def test_hung_compositor_socket_does_not_stall_auth(self) -> None:
        # R2: wayland-0's listener never accepts and its backlog is full, so a blocking connect
        # would hang the auth request forever. It must give up and still find wayland-1.
        stalled_path = os.path.join(self.rundir, "wayland-0")
        session = self.p.detached(
            self.p.compositor(stalled_path, script=STALLED_LISTENER),
            self.p.compositor(os.path.join(self.rundir, "wayland-1"), delay=0.05),
        )
        self.anchor(session.root)
        fillers = []
        try:
            while True:
                c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                c.setblocking(False)
                fillers.append(c)
                c.connect(stalled_path)
                if len(fillers) > 64:
                    self.skipTest("could not fill the listen backlog")
        except BlockingIOError:
            pass
        caller = self.unrelated_caller()
        result: list = []
        try:
            with self.trust_python(), mock.patch.object(prompt_auth, "CONNECT_TIMEOUT", 0.5):
                t = threading.Thread(target=lambda: result.append(self.find_env(caller)), daemon=True)
                start = time.monotonic()
                t.start()
                t.join(timeout=15)
                elapsed = time.monotonic() - start
        finally:
            for c in fillers:
                c.close()
        self.assertFalse(t.is_alive(), "find_wayland_env blocked on a socket that never accepts")
        self.assertLess(elapsed, 5)
        env = result[0]
        self.assertIsNotNone(env, "the responsive compositor after the hung one was not used")
        self.assertTrue(os.get_blocking(int(env["WAYLAND_SOCKET"])))
        self.assert_connected_to(env, session.logs[1], b"after-stall")

    def test_caller_hidden_beyond_the_ancestry_walk_depth_is_rejected(self) -> None:
        # R3: the caller starts its "compositor" under a chain of forks deeper than walk_ancestry
        # follows. Not seeing the caller in a truncated chain is not proof it is absent.
        top = self.p.listener(
            os.path.join(self.rundir, "wayland-0"), script=DEEP_LISTENER, args=("80", LISTENER)
        )
        self.anchor(top.pid)
        with self.trust_python():
            self.assert_no_display(self.find_env(top.pid))

    def test_non_socket_named_like_a_display_is_rejected(self) -> None:
        with open(os.path.join(self.rundir, "wayland-0"), "w", encoding="utf-8"):
            pass
        os.mkfifo(os.path.join(self.rundir, "wayland-1"))
        self.anchor(self.p.detached().root)
        caller = self.unrelated_caller()
        with self.trust_python():
            self.assert_no_display(self.find_env(caller))

    def test_untrusted_socket_is_skipped_for_a_later_trusted_one(self) -> None:
        # wayland-0 is the caller's own listener; wayland-1 is the real compositor.
        caller_listener = self.p.listener(os.path.join(self.rundir, "wayland-0"))
        session = self.session_compositor("wayland-1")
        with self.trust_python():
            env = self.find_env(caller_listener.pid)
        self.assert_connected_to(env, session.logs[0], b"second")


@unittest.skipUnless(_python_is_root_owned(), "needs a root-owned Python to stand in for a compositor")
class TestGraphicalSessionGate(_Base):
    """Done-when 2: only the user's active, local, Wayland logind session anchors discovery."""

    def test_only_an_active_local_wayland_session_of_this_user_is_used(self) -> None:
        session = self.p.detached(self.p.compositor(os.path.join(self.rundir, "wayland-0")))
        caller = self.unrelated_caller()

        # Control: the valid session is accepted, so each rejection below is about one property.
        self.anchor(session.root)
        with self.trust_python():
            env = self.find_env(caller)
        self.assertIsNotNone(env)
        os.close(int(env["WAYLAND_SOCKET"]))

        variants = {
            "no graphical session": dict(display=""),
            "loginctl fails": dict(fail=True),
            "another user's session": dict(uid=UID + 1),
            "X11 session": dict(Type="x11"),
            "text console": dict(Type="tty"),
            "remote session": dict(Remote="yes"),
            "inactive (switched-away) session": dict(Active="no"),
            "greeter session": dict(Class="greeter"),
        }
        for label, overrides in variants.items():
            with self.subTest(label):
                self.logind(leader=session.root, **overrides)
                with self.trust_python():
                    self.assert_no_display(self.find_env(caller))

    def test_missing_loginctl_finds_no_display(self) -> None:
        session = self.p.detached(self.p.compositor(os.path.join(self.rundir, "wayland-0")))
        caller = self.unrelated_caller()
        os.unlink(os.path.join(self.bindir, "loginctl"))
        with self.trust_python():
            self.assert_no_display(self.find_env(caller))


def _user_systemd_run_works() -> bool:
    if not shutil.which("systemd-run") or not shutil.which("systemctl"):
        return False
    try:
        return subprocess.run(
            ["systemctl", "--user", "is-system-running"], capture_output=True, timeout=5
        ).stdout.strip() in (b"running", b"degraded")
    except (OSError, subprocess.TimeoutExpired):
        return False


@unittest.skipUnless(
    _python_is_root_owned() and _user_systemd_run_works(), "needs a user systemd manager and a root-owned Python"
)
class TestSystemdManagedSession(_Base):
    """Done-when 2: systemd-managed sessions (Plasma's plasma-kwin_wayland.service, niri.service)
    run the compositor as a service of `systemd --user` in session.slice, not under the leader."""

    def _service(self, slice_name: str, *names: str, script: str = LISTENER) -> str:
        unit = f"asudo-test-{uuid.uuid4().hex[:10]}"
        log = os.path.join(self.tmp, f"{unit}.log")
        paths = [os.path.join(self.rundir, name) for name in names or ("wayland-0",)]
        subprocess.run(
            [
                "systemd-run", "--user", "--quiet", "--collect", f"--unit={unit}", f"--slice={slice_name}",
                f"--property=StandardOutput=file:{log}",
                REAL_PYTHON, "-I", "-c", script, *paths,
            ],
            check=True,
            timeout=10,
        )
        self.addCleanup(subprocess.run, ["systemctl", "--user", "stop", f"{unit}.service"], capture_output=True, timeout=10)
        deadline = time.monotonic() + 10
        while not (os.path.exists(log) and "ready" in _log_lines(log)):
            if time.monotonic() > deadline:
                self.fail(f"{unit} did not start")
            time.sleep(0.02)
        return log

    def test_user_service_in_session_slice_is_accepted(self) -> None:
        log = self._service("session.slice")
        self.anchor(self.p.detached().root)  # the logind leader is elsewhere, as with a display manager
        caller = self.unrelated_caller()
        with self.trust_python():
            env = self.find_env(caller)
        self.assert_connected_to(env, log, b"to-service")

    def test_user_service_outside_session_slice_is_rejected(self) -> None:
        # Any app or agent can start a user service; only session.slice is the session's own.
        self._service("app.slice")
        self.anchor(self.p.detached().root)
        caller = self.unrelated_caller()
        with self.trust_python():
            self.assert_no_display(self.find_env(caller))

    def test_compositor_tied_to_the_session_beats_an_older_session_slice_service(self) -> None:
        # R1: session.slice is shared by all of the user's sessions, so a service there says
        # nothing about which session it serves. One tied to the active session (here, under
        # its leader) wins even though the service is older and holds the lower display number.
        service_log = self._service("session.slice", "wayland-0")
        time.sleep(0.05)
        session = self.session_compositor("wayland-1")
        caller = self.unrelated_caller()
        with self.trust_python():
            env = self.find_env(caller)
        self.assert_connected_to(env, session.logs[0], b"to-session")
        self.assertNotIn("to-session", _received(service_log, "to-session", timeout=0.3))

    def test_several_session_slice_compositors_and_none_tied_to_the_session_fall_back(self) -> None:
        # R1: two compositors in session.slice (e.g. one per seat or session) with neither tied to
        # the active session: picking one could show the prompt on the wrong screen. Fall back to
        # Polkit, and leave no probe connection open to either.
        self._service("session.slice", "wayland-0")
        self._service("session.slice", "wayland-1")
        self.anchor(self.p.detached().root)
        caller = self.unrelated_caller()
        before = set(os.listdir("/proc/self/fd"))
        with self.trust_python():
            env = self.find_env(caller)
        after = set(os.listdir("/proc/self/fd"))
        self.assert_no_display(env)
        self.assertEqual(after - before, set(), "probe sockets to the rejected compositors were left open")

    def test_one_session_slice_compositor_serving_two_displays_is_accepted(self) -> None:
        # R1: the ambiguity is about distinct compositors, not sockets. One service with two
        # displays (e.g. a compositor listening on two display names) is still the only candidate.
        log = self._service("session.slice", "wayland-0", "wayland-1", script=TWO_SOCKET_LISTENER)
        self.anchor(self.p.detached().root)
        caller = self.unrelated_caller()
        before = set(os.listdir("/proc/self/fd"))
        with self.trust_python():
            env = self.find_env(caller)
        self.assert_connected_to(env, log, b"to-only-service")
        self.assertEqual(set(os.listdir("/proc/self/fd")) - before, set(), "the unused socket was left open")


class TestSocketCreationFailure(_Base):
    """R7: running out of fds while probing a display must fall back, not raise or leak."""

    @staticmethod
    def _open_fds() -> set[str]:
        return set(os.listdir("/proc/self/fd"))

    def test_socket_creation_failure_falls_back_without_leaking_fds(self) -> None:
        import errno

        # A real user-owned socket inode, so validation reaches socket creation.
        for name in ("wayland-0", "wayland-1"):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.bind(os.path.join(self.rundir, name))
            self.addCleanup(s.close)
        self.anchor(self.p.detached().root)
        caller = self.p.caller()
        attempts = []

        def no_fds_left(*args, **kwargs):
            attempts.append(args)
            raise OSError(errno.EMFILE, "Too many open files")

        before = self._open_fds()
        # The fd table filling up is the non-deterministic resource this simulates.
        with mock.patch.object(prompt_auth.socket, "socket", no_fds_left):
            env = self.find_env(caller.pid)
        after = self._open_fds()
        self.assert_no_display(env)
        self.assertEqual(len(attempts), 2, "each candidate should be tried, not abort on the first failure")
        self.assertEqual(after - before, set(), "path/dir fds leaked after socket() failed")


@unittest.skipUnless(_python_is_root_owned(), "needs a root-owned Python to stand in for a compositor")
class TestPromptLaunchWithVerifiedSocket(_Base):
    def setUp(self) -> None:
        super().setUp()
        self.scope_for = lambda pid: CallerScope(
            creds=PeerCreds(pid=pid, uid=UID, gid=os.getgid()),
            caller_starttime=1,
            username="alice",
            key=ScopeKey(UID, pid, 1, "t"),
            label="Thread",
            harness="claude",
        )

    def _authorizer(self, prompt_bin: str, fallback) -> NativePromptAuthorizer:
        return NativePromptAuthorizer(
            prompt_bin=prompt_bin,
            fprint_helper_bin="",
            fprintd_verify_bin=None,
            fallback=fallback,
            admin_check=lambda u, uid: True,
            password_verifier=lambda u, pw: pw == "correct",
            env_finder=lambda uid, pid: self.find_env(pid),
            fprint_checker=lambda u: False,
            session_checker=lambda uid, pid: True,
        )

    def _prompt_that_must_not_run(self) -> str:
        prompt = os.path.join(self.tmp, "prompt.py")
        marker = os.path.join(self.tmp, "prompt-ran")
        with open(prompt, "w", encoding="utf-8") as f:
            f.write(f"#!{REAL_PYTHON}\nopen({marker!r}, 'w').close()\nraise SystemExit('prompt must not run')\n")
        os.chmod(prompt, stat.S_IRWXU)
        self.addCleanup(lambda: self.assertFalse(os.path.exists(marker), "prompt ran without a verified display"))
        return prompt

    class _Fallback:
        def __init__(self, answer: bool) -> None:
            self.answer = answer
            self.called = 0

        def authorize(self, *a, **k):
            self.called += 1
            return self.answer

        def cancel(self, _cid):
            pass

    def test_prompt_inherits_the_verified_socket_and_a_clean_env(self) -> None:
        session = self.session_compositor()
        caller = self.unrelated_caller(wayland_display="/tmp/evil-wayland")
        env_dump = os.path.join(self.tmp, "prompt-env.json")
        prompt = os.path.join(self.tmp, "prompt.py")
        with open(prompt, "w", encoding="utf-8") as f:
            f.write(
                f"#!{REAL_PYTHON}\n"
                "import json, os, sys\n"
                "sys.stdin.readline()\n"
                f"json.dump(dict(os.environ), open({env_dump!r}, 'w'))\n"
                "os.write(int(os.environ['WAYLAND_SOCKET']), b'from-prompt')\n"
                "sys.stdout.write(json.dumps({'type': 'password', 'value': 'correct'}) + '\\n'); sys.stdout.flush()\n"
                "sys.stdin.readline()\n"
            )
        os.chmod(prompt, stat.S_IRWXU)

        class _NoFallback:
            def authorize(self, *a, **k):
                raise AssertionError("fell back to Polkit despite a verified compositor")

            def cancel(self, _cid):
                pass

        with self.trust_python():
            ok = self._authorizer(prompt, _NoFallback()).authorize(self.scope_for(caller), "id", "/", "r")
        self.assertTrue(ok)

        with open(env_dump, encoding="utf-8") as f:
            seen = json.load(f)
        # What the prompt process actually received, after the authorizer spawned it.
        assert_compositor_env(self, seen)
        # The prompt wrote over the fd it was handed, and once it exited nobody else held it open:
        # the compositor sees the payload followed by EOF.
        self.assertIn("from-prompt", _received(session.logs[0], "from-prompt"))

    def test_falls_back_to_polkit_and_releases_socket_when_prompt_missing(self) -> None:
        session = self.session_compositor()
        caller = self.unrelated_caller()
        fallback = self._Fallback(True)
        with self.trust_python():
            ok = self._authorizer("/nonexistent/asudo-prompt", fallback).authorize(
                self.scope_for(caller), "id", "/", "r"
            )
        self.assertTrue(ok)
        self.assertEqual(fallback.called, 1)
        # A leaked fd would keep the compositor connection open: no EOF, no empty payload line.
        self.assertIn("", _received(session.logs[0], ""))

    def test_falls_back_to_polkit_when_only_untrusted_socket_exists(self) -> None:
        listener = self.p.listener(os.path.join(self.rundir, "wayland-0"))  # child of the caller below
        self.anchor(listener.pid)
        fallback = self._Fallback(False)
        with self.trust_python():
            ok = self._authorizer(self._prompt_that_must_not_run(), fallback).authorize(
                self.scope_for(os.getpid()), "id", "/", "r"
            )
        self.assertFalse(ok)
        self.assertEqual(fallback.called, 1)

    def test_falls_back_to_polkit_without_a_graphical_session(self) -> None:
        # Done-when 2: a perfectly good compositor, but logind reports no active local Wayland
        # session for the user (e.g. SSH-only login, or the seat is on another user).
        self.session_compositor()
        self.logind(display="")
        caller = self.unrelated_caller()
        fallback = self._Fallback(True)
        with self.trust_python():
            ok = self._authorizer(self._prompt_that_must_not_run(), fallback).authorize(
                self.scope_for(caller), "id", "/", "r"
            )
        self.assertTrue(ok)
        self.assertEqual(fallback.called, 1)


def _nobody() -> tuple[int, int] | None:
    try:
        pw = pwd.getpwnam("nobody")
    except KeyError:
        return None
    return pw.pw_uid, pw.pw_gid


@unittest.skipUnless(os.geteuid() == 0 and _python_is_root_owned() and _nobody(), "needs root, as asudo-daemon runs")
class TestRootDaemonConnectsAsTargetUser(_Base):
    """R5: the root daemon must reach the user's compositor with the user's credentials, not root's."""

    def test_compositor_sees_target_user_credentials(self) -> None:
        uid, gid = _nobody()
        os.chmod(self.tmp, 0o755)
        os.chown(self.rundir, uid, gid)
        creds = self.p.listener(
            os.path.join(self.rundir, "wayland-0"), script=CREDS_LISTENER, user=uid, group=gid, extra_groups=[]
        )
        self.logind(leader=creds.pid, uid=uid)
        caller = self.p.caller()
        with self.trust_python():
            env = self.find_env(caller.pid, uid=uid)
        self.assertIsNotNone(env, "root daemon could not verify the target user's compositor")
        fd = int(env["WAYLAND_SOCKET"])
        try:
            self.assertTrue(os.get_blocking(fd), "connect helper left the shared socket non-blocking")
        finally:
            os.close(fd)
        seen = _received(creds, {"uid": uid, "gid": gid})
        self.assertEqual(seen, [{"uid": uid, "gid": gid}])


def _live_wayland_socket() -> str | None:
    rundir = f"/run/user/{UID}"
    try:
        names = os.listdir(rundir)
    except OSError:
        return None
    for n in names:
        if prompt_auth.WAYLAND_DISPLAY_RE.fullmatch(n):
            return os.path.join(rundir, n)
    return None


@unittest.skipUnless(_live_wayland_socket(), "no live Wayland session for this uid")
class TestLiveSession(unittest.TestCase):
    """Against the real session and real logind: the user's actual compositor must pass verification."""

    def test_real_compositor_is_accepted_for_an_unrelated_caller(self) -> None:
        if prompt_auth.graphical_session(UID) is None:
            self.skipTest("logind reports no active local Wayland session for this uid")
        caller = subprocess.Popen(["sleep", "30"])
        try:
            env = prompt_auth.find_wayland_env(UID, caller.pid)
        finally:
            caller.kill()
            caller.wait()
        if env is None:
            self.fail(
                f"live compositor behind {_live_wayland_socket()} was rejected; "
                "is it missing from TRUSTED_COMPOSITORS, or not anchored to the logind session?"
            )
        fd = int(env["WAYLAND_SOCKET"])
        try:
            s = socket.socket(fileno=os.dup(fd))
            peer = prompt_auth.get_peer_creds(s)
            try:
                peer_pid = peer.pid
            finally:
                prompt_auth.close_peer_creds(peer)
            s.close()
            exe = os.path.basename(os.readlink(f"/proc/{peer_pid}/exe"))
            self.assertIn(exe, prompt_auth.TRUSTED_COMPOSITORS)
        finally:
            os.close(fd)


if __name__ == "__main__":
    unittest.main()
