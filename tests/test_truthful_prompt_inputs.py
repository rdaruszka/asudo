"""What the approver sees must match what runs: cwd pinning, argv escapes, stdin in
Polkit, lease duration, prompt isolation, and no forced fallback to Polkit."""

import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from asudo import prompt_auth
from asudo.daemon import AsudoDaemon, build_stdin_preview, resolve_effective_cwd
from asudo.leases import LeaseStore
from asudo.polkit_auth import PolkitAuthorizer, build_polkit_message
from asudo.prompt_auth import IncompleteCallerAncestry, NativePromptAuthorizer
from asudo.protocol import encode_message, format_command, recv_message
from asudo.scope import CallerScope, PeerCreds, ScopeKey

from _fake_dbus import fake_system_bus


class _Fallback:
    def __init__(self) -> None:
        self.called = 0

    def authorize(self, *a, **kw) -> bool:
        self.called += 1
        return True

    def cancel(self, cancellation_id: str) -> None:
        pass


class _Authorizer:
    def __init__(self, on_authorize=None) -> None:
        self.calls: list[dict] = []
        self.on_authorize = on_authorize
        self.result = True

    def authorize(self, scope, command_display, cwd, reason, cancellation_id=None, stdin_preview=None, grant_scope=""):
        self.calls.append({"command": command_display, "cwd": cwd, "grant_scope": grant_scope})
        if self.on_authorize:
            self.on_authorize()
        return self.result

    def cancel(self, cancellation_id: str) -> None:
        pass


def _fds_on(path: str) -> list[str]:
    """This process's open fds that refer to path (the daemon runs in-process here)."""
    out = []
    for fd in os.listdir("/proc/self/fd"):
        try:
            if os.readlink(f"/proc/self/fd/{fd}") == path:
                out.append(fd)
        except OSError:
            pass
    return out


class TestCommandEscapes(unittest.TestCase):
    def test_control_characters_in_argv_are_shown_as_escapes(self) -> None:
        argv = ["sh", "-c", "echo safe # note\nrm -rf /srv\tx\r\x1b[2J\u202eend"]
        shown = format_command(argv)
        self.assertNotIn("\n", shown)
        self.assertIn(r"$'echo safe # note\nrm -rf /srv\tx\r\x1b[2J" + "\\u202eend'", shown)

    @unittest.skipUnless(shutil.which("bash"), "needs bash")
    def test_escaped_command_parses_back_to_the_argv_that_runs(self) -> None:
        argv = ["printf", "%s\\n--\\n", "a\nb", "it's\t\\x", "\u00a0nbsp\x7f", "\U000e0001tag", "plain arg"]
        shown = format_command(argv)
        out = subprocess.run(["bash", "-c", shown], capture_output=True, text=True, check=True).stdout
        self.assertEqual(out.split("\n--\n")[:-1], argv[2:])

    def test_plain_arguments_keep_shlex_quoting(self) -> None:
        self.assertEqual(format_command(["/bin/echo", "a  b", "c"]), "/bin/echo 'a  b' c")

    def test_hud_init_escapes_the_command_but_flattens_single_line_labels(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dump = os.path.join(tmp, "init.json")
            script = os.path.join(tmp, "p.py")
            with open(script, "w", encoding="utf-8") as f:
                f.write(f"#!{sys.executable}\nimport sys\nopen({dump!r}, 'w').write(sys.stdin.readline())\n"
                        "sys.stdout.write('{\"type\": \"cancel\"}\\n'); sys.stdout.flush()\n")
            os.chmod(script, 0o700)
            scope = CallerScope(
                creds=PeerCreds(pid=os.getpid(), uid=os.getuid(), gid=os.getgid()), caller_starttime=1,
                username="alice", key=ScopeKey(os.getuid(), 1, 1, "t"), label="Thread\none", harness="x",
            )
            auth = NativePromptAuthorizer(
                prompt_bin=script, fprint_helper_bin="", fprintd_verify_bin=None, fallback=_Fallback(),
                admin_check=lambda u, uid: True, password_verifier=lambda u, pw: False,
                env_finder=lambda uid, pid: {"PATH": "/usr/bin:/bin"}, fprint_checker=lambda u: False,
                session_checker=lambda uid, pid: True,
            )
            command = format_command(["sh", "-c", "true # fine\nrm -rf /srv"])
            self.assertFalse(auth.authorize(scope, command, "/srv/a\nb", "why\tnot"))
            import json
            with open(dump, encoding="utf-8") as f:
                init = json.load(f)
        self.assertEqual(init["command"], "sh -c $'true # fine\\nrm -rf /srv'")
        self.assertEqual(init["thread"], "Thread one")
        self.assertEqual(init["cwd"], "/srv/a b")
        self.assertEqual(init["reason"], "why not")


class TestPolkitStdinSummary(unittest.TestCase):
    def test_finished_text_stdin_is_excerpted_with_line_count(self) -> None:
        preview = build_stdin_preview(b"rm -rf /srv\x1b[2J\nsecond\n", stdin_eof=True)
        lines = build_polkit_message("a", "sh", "", stdin_preview=preview).splitlines()
        self.assertIn("Stdin: 2 lines", lines)
        self.assertIn("  rm -rf /srv[2J", lines)
        self.assertIn("  second", lines)

    def test_long_stdin_says_how_many_lines_are_not_shown(self) -> None:
        preview = build_stdin_preview(b"".join(b"line %d\n" % i for i in range(20)), stdin_eof=True)
        msg = build_polkit_message("a", "sh", "", stdin_preview=preview)
        self.assertIn("Stdin: 20 lines", msg)
        self.assertIn("+12 more lines not shown", msg)
        self.assertNotIn("line 8", msg)

    def test_truncated_and_binary_stdin_are_described(self) -> None:
        big = build_stdin_preview(b"x" * 20000, stdin_eof=True)
        self.assertIn("truncated at 16,384 chars", build_polkit_message("a", "sh", "", stdin_preview=big))
        binary = build_stdin_preview(b"\x00\x01\x02", stdin_eof=True)
        self.assertIn("Stdin: binary data, 3 bytes", build_polkit_message("a", "sh", "", stdin_preview=binary))

    def test_polkit_fallback_shows_the_stdin_excerpt(self) -> None:
        # No Wayland session: NativePromptAuthorizer hands over to the real PolkitAuthorizer,
        # and the message polkitd would show carries the stdin excerpt.
        scope = CallerScope(
            creds=PeerCreds(pid=os.getpid(), uid=os.getuid(), gid=os.getgid()), caller_starttime=1,
            username="alice", key=ScopeKey(os.getuid(), 1, 1, "t"), label="L", harness="x",
        )
        auth = NativePromptAuthorizer(
            prompt_bin="/nonexistent", fallback=PolkitAuthorizer(), admin_check=lambda u, uid: True,
            env_finder=lambda uid, pid: None, session_checker=lambda uid, pid: True,
        )
        preview = build_stdin_preview(b"DROP TABLE users;\nCOMMIT;\n", stdin_eof=True)
        with fake_system_bus() as bus:
            self.assertTrue(auth.authorize(scope, "psql", "/srv", "", stdin_preview=preview))
        lines = bus.messages[0].splitlines()
        self.assertIn("Stdin: 2 lines", lines)
        self.assertIn("  DROP TABLE users;", lines)
        self.assertIn("  COMMIT;", lines)
        self.assertFalse(any("live stream" in l for l in lines))

    def test_streaming_stdin_gets_excerpt_and_live_warning(self) -> None:
        preview = build_stdin_preview(b"first\n", stdin_eof=False)
        msg = build_polkit_message("a", "sh", "", stdin_preview=preview)
        self.assertIn("  first", msg.splitlines())
        self.assertIn("live stream", msg)


class TestNoForcedPolkitFallback(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.scope = CallerScope(
            creds=PeerCreds(pid=os.getpid(), uid=os.getuid(), gid=os.getgid()),
            caller_starttime=1, username="alice", key=ScopeKey(os.getuid(), 1, 1, "t"), label="L", harness="x",
        )

    def _auth(self, prompt_bin: str, fallback: _Fallback, env_finder) -> NativePromptAuthorizer:
        return NativePromptAuthorizer(
            prompt_bin=prompt_bin, fprint_helper_bin="", fprintd_verify_bin=None, fallback=fallback,
            admin_check=lambda u, uid: True, password_verifier=lambda u, pw: False, env_finder=env_finder,
            fprint_checker=lambda u: False, session_checker=lambda uid, pid: True,
        )

    def _deep_caller(self, depth: int) -> int:
        """Pid of a process `depth` forks below this one (deeper than the ancestry walk follows)."""
        script = os.path.join(self.tmp.name, "deep.sh")
        pidfile = os.path.join(self.tmp.name, "deep.pid")
        with open(script, "w", encoding="utf-8") as f:
            # The trailing `:` keeps each shell alive as its child's parent (no exec of the last command).
            f.write('#!/bin/sh\nif [ "$1" -gt 0 ]; then "$0" $(($1 - 1)) "$2"; :; else echo $$ > "$2.tmp"; '
                    'mv "$2.tmp" "$2"; exec sleep 60; fi\n')
        os.chmod(script, 0o700)
        top = subprocess.Popen([script, str(depth), pidfile], start_new_session=True)
        self.addCleanup(lambda: (os.killpg(top.pid, signal.SIGKILL), top.wait()))
        for _ in range(500):
            if os.path.exists(pidfile):
                with open(pidfile, encoding="utf-8") as f:
                    return int(f.read())
            time.sleep(0.02)
        self.fail("deep caller chain never started")

    def test_caller_deeper_than_the_ancestry_walk_is_denied_without_polkit(self) -> None:
        # A real caller nested past the walk depth, through the real env finder: the walk cannot
        # reach PID 1, so nothing can be proven about it and no prompt of any kind may be shown.
        deep = self._deep_caller(80)
        scope = CallerScope(
            creds=PeerCreds(pid=deep, uid=os.getuid(), gid=os.getgid()), caller_starttime=1,
            username="alice", key=ScopeKey(os.getuid(), 1, 1, "t"), label="L", harness="x",
        )
        session = prompt_auth.GraphicalSession(leader=os.getpid(), scope="session-1.scope")
        with mock.patch.object(prompt_auth, "graphical_session", return_value=session):
            with self.assertRaises(IncompleteCallerAncestry):
                prompt_auth.find_wayland_env(os.getuid(), deep)
            fb = _Fallback()
            auth = self._auth("/bin/true", fb, prompt_auth.find_wayland_env)
            self.assertFalse(auth.authorize(scope, "id", "/", ""))
        self.assertEqual(fb.called, 0)

    def test_prompt_killed_by_signal_before_shown_denies_without_polkit(self) -> None:
        script = os.path.join(self.tmp.name, "p.py")
        with open(script, "w", encoding="utf-8") as f:
            f.write(f"#!{sys.executable}\nimport os, signal, sys\nsys.stdin.readline()\nos.kill(os.getpid(), signal.SIGKILL)\n")
        os.chmod(script, 0o700)
        fb = _Fallback()
        auth = self._auth(script, fb, lambda uid, pid: {"PATH": "/usr/bin:/bin"})
        self.assertFalse(auth.authorize(self.scope, "id", "/", ""))
        self.assertEqual(fb.called, 0)

    def test_prompt_env_points_home_data_and_cache_nowhere(self) -> None:
        r, w = os.pipe()
        os.close(w)
        with mock.patch.object(prompt_auth, "_connect_verified_wayland", return_value=r):
            env = prompt_auth.find_wayland_env(os.getuid(), os.getpid())
        os.close(r)
        for key in ("HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
            self.assertEqual(env[key], "/nonexistent", key)
        self.assertFalse(os.path.exists("/nonexistent"))


class TestDaemonRequestHandling(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.sock_path = os.path.join(self.tmp.name, "asudo.sock")
        self.caller_pid = os.getpid()
        self.authorizer = _Authorizer()
        self.scope_cwds: list[str] = []

        def scope(creds, cwd):
            self.scope_cwds.append(cwd)
            return CallerScope(creds=creds, caller_starttime=1, username="u",
                               key=ScopeKey(creds.uid, 1, 1, "t"), label="L", harness="x")

        def peer_creds(conn):
            return PeerCreds(pid=self.caller_pid, uid=os.getuid(), gid=os.getgid())

        self.daemon = AsudoDaemon(
            socket_path=self.sock_path, idle_timeout=0, authorizer=self.authorizer,
            notifier=mock.Mock(), leases=LeaseStore(ttl=300, max_ttl=900, alive_check=lambda p, s: True),
            scope_resolver=scope, peer_creds_fn=peer_creds, admin_check=lambda u, uid: True,
        )
        thread = threading.Thread(target=self.daemon.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 3.0)
        self.addCleanup(self.daemon.stop)
        for _ in range(100):
            try:
                probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                probe.connect(self.sock_path)
                probe.close()
                break
            except OSError:
                probe.close()
                time.sleep(0.02)

    def _exec(self, **req) -> list[dict]:
        msg = {"op": "exec", "argv": ["/bin/true"], "cwd": "/", "stdin_eof": True}
        msg.update(req)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(10)
            s.connect(self.sock_path)
            s.sendall(encode_message(msg))
            stream = s.makefile("rb")
            out = []
            while (m := recv_message(stream)) is not None:
                out.append(m)
                if m["type"] in ("exit", "error"):
                    break
            return out

    def test_client_ttl_is_ignored(self) -> None:
        msgs = self._exec(ttl=1)
        self.assertEqual(msgs[-1], {"type": "exit", "code": 0})
        self.assertTrue(self.authorizer.calls[0]["grant_scope"].startswith("Grants 5m lease"))
        started = next(m for m in msgs if m["type"] == "started")
        self.assertGreater(started["lease_remaining"], 290)

    def test_nul_in_argv_is_rejected_before_authorization(self) -> None:
        msgs = self._exec(argv=["/bin/echo", "a\x00b"], once=True)
        self.assertEqual(msgs[-1]["type"], "error")
        self.assertIn("NUL", msgs[-1]["message"])
        self.assertEqual(self.authorizer.calls, [])
        self.assertEqual(self.daemon.leases.active_count(), 0)

    def test_command_runs_in_the_pinned_directory_after_a_swap(self) -> None:
        base = os.path.realpath(self.tmp.name)
        approved, moved, decoy = (os.path.join(base, n) for n in ("approved", "moved", "decoy"))
        os.mkdir(approved)
        os.mkdir(decoy)
        caller = subprocess.Popen(["sleep", "30"], cwd=approved)
        self.addCleanup(lambda: (caller.kill(), caller.wait()))
        self.caller_pid = caller.pid

        def swap() -> None:
            # After the HUD showed `approved`, replace that path with a symlink elsewhere.
            os.rename(approved, moved)
            os.symlink(decoy, approved)

        self.authorizer.on_authorize = swap
        msgs = self._exec(argv=["/bin/pwd", "-P"], cwd="/claimed/elsewhere", once=True)
        self.assertEqual(msgs[-1], {"type": "exit", "code": 0}, msgs)
        self.assertEqual(self.authorizer.calls[0]["cwd"], approved)
        import base64
        out = b"".join(base64.b64decode(m["data"]) for m in msgs if m["type"] == "stdout").decode().strip()
        self.assertEqual(out, moved)  # same inode that was shown, not the swapped-in decoy
        time.sleep(0.1)
        self.assertEqual(_fds_on(moved), [], "pinned cwd fd leaked")

    def test_pinned_cwd_fd_is_closed_when_the_request_fails(self) -> None:
        pinned = os.path.join(os.path.realpath(self.tmp.name), "pinned")
        os.mkdir(pinned)
        caller = subprocess.Popen(["sleep", "30"], cwd=pinned)
        self.addCleanup(lambda: (caller.kill(), caller.wait()))
        self.caller_pid = caller.pid

        self.assertEqual(self._exec(argv=["/bin/echo", "a\x00b"])[-1]["type"], "error")
        self.assertEqual(self._exec(argv=[""])[-1]["type"], "error")
        self.authorizer.result = False
        self.assertEqual(self._exec(once=True)[-1]["type"], "error")
        self.assertEqual(len(self.authorizer.calls), 1)
        time.sleep(0.1)
        self.assertEqual(_fds_on(pinned), [], "pinned cwd fd leaked on a failed request")

    def test_unopenable_cwd_is_an_error_without_prompting(self) -> None:
        self.caller_pid = 999999999  # no /proc entry: only the requested path is left
        msgs = self._exec(cwd="/does/not/exist", once=True)
        self.assertEqual(msgs[-1]["type"], "error")
        self.assertIn("/does/not/exist", msgs[-1]["message"])
        self.assertEqual(self.authorizer.calls, [])

    def test_resolve_falls_back_to_requested_path_and_reports_unopenable(self) -> None:
        fd, path = resolve_effective_cwd(999999999, self.tmp.name)
        try:
            self.assertEqual(path, os.path.realpath(self.tmp.name))
        finally:
            os.close(fd)
        self.assertEqual(resolve_effective_cwd(999999999, "/does/not/exist"), (None, "/does/not/exist"))
        msgs = self._exec(cwd="/does/not/exist")  # caller pid has a real cwd: still runs
        self.assertEqual(msgs[-1]["type"], "exit")




if __name__ == "__main__":
    unittest.main()
