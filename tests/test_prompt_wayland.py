"""Wayland display resolution for the native prompt (Fix 1).

These tests stand up real AF_UNIX listeners as stand-in compositors and run
the real verification code against them. The only redirection is the runtime
directory (find_wayland_env hardcodes /run/user/<uid>), and, for the positive
cases, the compositor allowlist is widened to the root-owned Python binary so
an unprivileged test can play the compositor.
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

POISONED_CALLER_ENV = {
    "PATH": "/usr/bin:/bin",
    "WAYLAND_DISPLAY": "",  # filled per test
    "XDG_CONFIG_HOME": "/tmp/evil-config",
    "QT_QPA_PLATFORMTHEME": "evil-theme",
    "QT_PLUGIN_PATH": "/tmp/evil-plugins",
    "DBUS_SESSION_BUS_ADDRESS": "unix:path=/tmp/evil-bus",
}

FORBIDDEN_PROMPT_KEYS = ("WAYLAND_DISPLAY", "XDG_CONFIG_HOME", "DBUS_SESSION_BUS_ADDRESS", "QT_PLUGIN_PATH", "LD_PRELOAD")


def _python_is_root_owned() -> bool:
    st = os.stat(REAL_PYTHON)
    return st.st_uid == 0 and not st.st_mode & 0o022


class _Procs:
    def __init__(self) -> None:
        self.procs: list[subprocess.Popen] = []

    def listener(self, path: str, exe: str = REAL_PYTHON, script: str = LISTENER, args: tuple = (), **popen) -> subprocess.Popen:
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
        """An unrelated 'agent' process whose environment is fully hostile."""
        env = dict(POISONED_CALLER_ENV, WAYLAND_DISPLAY=wayland_display)
        p = subprocess.Popen(["sleep", "60"], env=env)
        self.procs.append(p)
        return p

    def close(self) -> None:
        for p in self.procs:
            try:
                os.killpg(p.pid, 9)  # listeners run in their own session; take any forked chain with them
            except (ProcessLookupError, PermissionError):
                p.kill()
            p.wait()
            if p.stdout:
                p.stdout.close()


def _received(listener: subprocess.Popen, want: str, timeout: float = 5.0) -> list[str]:
    """Collect per-connection payloads from a listener until `want` shows up."""
    os.set_blocking(listener.stdout.fileno(), False)
    got: list[str] = []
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


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = short_tmpdir()
        self.tmp = self._tmp.name
        self.rundir = os.path.join(self.tmp, "run")
        os.mkdir(self.rundir, 0o700)
        self.p = _Procs()

    def tearDown(self) -> None:
        self.p.close()
        self._tmp.cleanup()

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

    def assert_no_display(self, env) -> None:
        if env is not None:
            os.close(int(env["WAYLAND_SOCKET"]))
        self.assertIsNone(env)


@unittest.skipUnless(_python_is_root_owned(), "needs a root-owned Python to stand in for a compositor")
class TestWaylandResolution(_Base):
    def test_accepted_socket_is_connected_to_the_verified_compositor(self) -> None:
        compositor = self.p.listener(os.path.join(self.rundir, "wayland-0"))
        caller = self.p.caller()
        with self.trust_python():
            env = self.find_env(caller.pid)
        self.assertIsNotNone(env)
        fd = int(env["WAYLAND_SOCKET"])
        # Handed to the prompt as-is: the connect timeout must not leave it non-blocking.
        self.assertTrue(os.get_blocking(fd))
        os.write(fd, b"hello-compositor")
        os.close(fd)
        self.assertIn("hello-compositor", _received(compositor, "hello-compositor"))

    def test_prompt_env_ignores_caller_environment(self) -> None:
        # The caller points at its own socket by absolute path and carries hostile Qt/D-Bus config.
        attacker = self.p.listener(os.path.join(self.tmp, "attacker.sock"))
        compositor = self.p.listener(os.path.join(self.rundir, "wayland-0"))
        caller = self.p.caller(wayland_display=os.path.join(self.tmp, "attacker.sock"))
        with self.trust_python():
            env = self.find_env(caller.pid)
        self.assertIsNotNone(env)
        try:
            for key in FORBIDDEN_PROMPT_KEYS:
                self.assertNotIn(key, env)
            self.assertEqual(env.get("QT_ACCESSIBILITY"), "0")
            self.assertNotEqual(env.get("QT_QPA_PLATFORMTHEME"), POISONED_CALLER_ENV["QT_QPA_PLATFORMTHEME"])
            for value in env.values():
                self.assertNotIn("evil", value)
                self.assertNotIn("attacker", value)
            os.write(int(env["WAYLAND_SOCKET"]), b"to-real")
        finally:
            os.close(int(env["WAYLAND_SOCKET"]))
        self.assertIn("to-real", _received(compositor, "to-real"))
        self.assertNotIn("to-real", _received(attacker, "to-real", timeout=0.3))

    def test_caller_wayland_display_alone_is_never_used(self) -> None:
        # Nothing valid in the runtime dir: the caller's WAYLAND_DISPLAY must not rescue it.
        self.p.listener(os.path.join(self.tmp, "wayland-7"))
        caller = self.p.caller(wayland_display=os.path.join(self.tmp, "wayland-7"))
        with self.trust_python():
            self.assert_no_display(self.find_env(caller.pid))

    def test_only_bare_wayland_n_names_are_considered(self) -> None:
        caller = self.p.caller()
        bad_names = (
            "wayland-0.sock",
            "wayland-x",
            "niri.wayland-1.sock",
            "wayland-",
            "wayland-1.lock",
            "xwayland-0",
            "wayland-0\n",  # R1: `$` also matches before a trailing newline
            "wayland-\uff11",  # fullwidth digit: \d would accept it, [0-9] must not
        )
        for i, bad in enumerate(bad_names):
            with self.subTest(name=bad):
                rundir = os.path.join(self.tmp, f"r{i}")
                os.mkdir(rundir, 0o700)
                self.p.listener(os.path.join(rundir, bad))
                with self.trust_python():
                    self.assert_no_display(self.find_env(caller.pid, rundir))

    def test_symlinked_socket_is_rejected(self) -> None:
        self.p.listener(os.path.join(self.tmp, "real-wayland"))
        os.symlink(os.path.join(self.tmp, "real-wayland"), os.path.join(self.rundir, "wayland-0"))
        caller = self.p.caller()
        with self.trust_python():
            self.assert_no_display(self.find_env(caller.pid))

    def test_symlinked_runtime_dir_is_rejected(self) -> None:
        self.p.listener(os.path.join(self.rundir, "wayland-0"))
        link = os.path.join(self.tmp, "run-link")
        os.symlink(self.rundir, link)
        caller = self.p.caller()
        with self.trust_python():
            self.assert_no_display(self.find_env(caller.pid, link))

    def test_listener_spawned_by_the_caller_is_rejected(self) -> None:
        # The test process is the listener's parent; as the caller, its own "compositor" must not count.
        self.p.listener(os.path.join(self.rundir, "wayland-0"))
        with self.trust_python():
            self.assert_no_display(self.find_env(os.getpid()))

    def test_caller_listening_itself_is_rejected(self) -> None:
        listener = self.p.listener(os.path.join(self.rundir, "wayland-0"))
        with self.trust_python():
            self.assert_no_display(self.find_env(listener.pid))

    def test_unlisted_executable_is_rejected(self) -> None:
        # Without widening the allowlist, a root-owned but non-compositor binary is not trusted.
        self.p.listener(os.path.join(self.rundir, "wayland-0"))
        caller = self.p.caller()
        self.assert_no_display(self.find_env(caller.pid))

    def test_user_owned_binary_named_like_a_compositor_is_rejected(self) -> None:
        fake = os.path.join(self.tmp, "weston")
        shutil.copy(REAL_PYTHON, fake)
        os.chmod(fake, stat.S_IRWXU)
        self.assertIn("weston", prompt_auth.TRUSTED_COMPOSITORS)
        try:
            self.p.listener(os.path.join(self.rundir, "wayland-0"), exe=fake)
        except RuntimeError:
            self.skipTest("copied python binary cannot run from a temp dir")
        caller = self.p.caller()
        self.assert_no_display(self.find_env(caller.pid))

    def test_hung_compositor_socket_does_not_stall_auth(self) -> None:
        # R2: wayland-0's listener never accepts and its backlog is full, so a blocking connect
        # would hang the auth request forever. It must give up and still find wayland-1.
        stalled_path = os.path.join(self.rundir, "wayland-0")
        self.p.listener(stalled_path, script=STALLED_LISTENER)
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
        compositor = self.p.listener(os.path.join(self.rundir, "wayland-1"))
        caller = self.p.caller()
        result: list = []
        try:
            with self.trust_python(), mock.patch.object(prompt_auth, "CONNECT_TIMEOUT", 0.5):
                t = threading.Thread(target=lambda: result.append(self.find_env(caller.pid)), daemon=True)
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
        fd = int(env["WAYLAND_SOCKET"])
        self.assertTrue(os.get_blocking(fd))
        os.write(fd, b"after-stall")
        os.close(fd)
        self.assertIn("after-stall", _received(compositor, "after-stall"))

    def test_caller_hidden_beyond_the_ancestry_walk_depth_is_rejected(self) -> None:
        # R3: the caller starts its "compositor" under a chain of forks deeper than walk_ancestry
        # follows. Not seeing the caller in a truncated chain is not proof it is absent.
        top = self.p.listener(
            os.path.join(self.rundir, "wayland-0"), script=DEEP_LISTENER, args=("80", LISTENER)
        )
        with self.trust_python():
            self.assert_no_display(self.find_env(top.pid))

    def test_non_socket_named_like_a_display_is_rejected(self) -> None:
        with open(os.path.join(self.rundir, "wayland-0"), "w", encoding="utf-8"):
            pass
        os.mkfifo(os.path.join(self.rundir, "wayland-1"))
        caller = self.p.caller()
        with self.trust_python():
            self.assert_no_display(self.find_env(caller.pid))

    def test_untrusted_socket_is_skipped_for_a_later_trusted_one(self) -> None:
        # wayland-0 is the caller's own listener; wayland-1 is the real compositor.
        caller_listener = self.p.listener(os.path.join(self.rundir, "wayland-0"))
        compositor = self.p.listener(os.path.join(self.rundir, "wayland-1"))
        with self.trust_python():
            env = self.find_env(caller_listener.pid)
        self.assertIsNotNone(env)
        os.write(int(env["WAYLAND_SOCKET"]), b"second")
        os.close(int(env["WAYLAND_SOCKET"]))
        self.assertIn("second", _received(compositor, "second"))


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
        )

    def test_prompt_inherits_the_verified_socket_and_a_clean_env(self) -> None:
        compositor = self.p.listener(os.path.join(self.rundir, "wayland-0"))
        caller = self.p.caller(wayland_display="/tmp/evil-wayland")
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
            ok = self._authorizer(prompt, _NoFallback()).authorize(self.scope_for(caller.pid), "id", "/", "r")
        self.assertTrue(ok)

        with open(env_dump, encoding="utf-8") as f:
            seen = json.load(f)
        for key in FORBIDDEN_PROMPT_KEYS:
            self.assertNotIn(key, seen)
        self.assertEqual(seen.get("QT_ACCESSIBILITY"), "0")
        self.assertNotEqual(seen.get("QT_QPA_PLATFORMTHEME"), "evil-theme")
        # The prompt wrote over the fd it was handed, and once it exited nobody else held it open:
        # the compositor sees the payload followed by EOF.
        self.assertIn("from-prompt", _received(compositor, "from-prompt"))

    def test_falls_back_to_polkit_and_releases_socket_when_prompt_missing(self) -> None:
        compositor = self.p.listener(os.path.join(self.rundir, "wayland-0"))
        caller = self.p.caller()

        class _Fallback:
            called = 0

            def authorize(self, *a, **k):
                _Fallback.called += 1
                return True

            def cancel(self, _cid):
                pass

        with self.trust_python():
            ok = self._authorizer("/nonexistent/asudo-prompt", _Fallback()).authorize(
                self.scope_for(caller.pid), "id", "/", "r"
            )
        self.assertTrue(ok)
        self.assertEqual(_Fallback.called, 1)
        # A leaked fd would keep the compositor connection open: no EOF, no empty payload line.
        self.assertIn("", _received(compositor, ""))

    def test_falls_back_to_polkit_when_only_untrusted_socket_exists(self) -> None:
        self.p.listener(os.path.join(self.rundir, "wayland-0"))  # child of the caller below

        class _Fallback:
            called = 0

            def authorize(self, *a, **k):
                _Fallback.called += 1
                return False

            def cancel(self, _cid):
                pass

        prompt = os.path.join(self.tmp, "prompt.py")
        with open(prompt, "w", encoding="utf-8") as f:
            f.write(f"#!{REAL_PYTHON}\nraise SystemExit('prompt must not run')\n")
        os.chmod(prompt, stat.S_IRWXU)
        with self.trust_python():
            ok = self._authorizer(prompt, _Fallback()).authorize(self.scope_for(os.getpid()), "id", "/", "r")
        self.assertFalse(ok)
        self.assertEqual(_Fallback.called, 1)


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
    """Against the real session: the user's actual compositor must pass verification."""

    def test_real_compositor_is_accepted_for_an_unrelated_caller(self) -> None:
        caller = subprocess.Popen(["sleep", "30"])
        try:
            env = prompt_auth.find_wayland_env(UID, caller.pid)
        finally:
            caller.kill()
            caller.wait()
        if env is None:
            self.fail(
                f"live compositor behind {_live_wayland_socket()} was rejected; "
                "is it missing from TRUSTED_COMPOSITORS?"
            )
        fd = int(env["WAYLAND_SOCKET"])
        try:
            s = socket.socket(fileno=os.dup(fd))
            peer_pid = prompt_auth.get_peer_creds(s).pid
            s.close()
            exe = os.path.basename(os.readlink(f"/proc/{peer_pid}/exe"))
            self.assertIn(exe, prompt_auth.TRUSTED_COMPOSITORS)
        finally:
            os.close(fd)


if __name__ == "__main__":
    unittest.main()
