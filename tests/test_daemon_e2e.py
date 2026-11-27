import io
import os
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout

from asudo.cli import main as cli_main
from asudo.cli import parse_cli_args
from asudo.daemon import AsudoDaemon
from asudo.leases import LeaseStore
from asudo.polkit_auth import build_polkit_message
from asudo.runner import build_root_env
from asudo.scope import CallerScope, PeerCreds, ScopeKey


class FakeAuthorizer:
    def __init__(self, allow: bool = True) -> None:
        self.allow = allow
        self.calls: list[dict[str, str]] = []

    def authorize(self, scope, command_display, cwd, reason, cancellation_id=None) -> bool:
        self.calls.append({
            "agent": scope.label,
            "command": command_display,
            "cwd": cwd,
            "reason": reason,
        })
        return self.allow

    def cancel(self, cancellation_id: str) -> None:
        pass


class FakeNotifier:
    def __init__(self) -> None:
        self.events: list[tuple[int, int, str, str, float]] = []

    def notify_cached_exec(self, uid, gid, agent_label, command_display, remaining_seconds) -> None:
        self.events.append((uid, gid, agent_label, command_display, remaining_seconds))


class TestCliAndEnv(unittest.TestCase):
    def test_parse_cli_args_preserves_target_flags(self) -> None:
        args, cmd = parse_cli_args(["--reason", "Inspect logs", "journalctl", "-u", "asudo", "--no-pager"])
        self.assertEqual(args.reason, "Inspect logs")
        self.assertEqual(cmd, ["journalctl", "-u", "asudo", "--no-pager"])

    def test_parse_cli_args_with_double_dash(self) -> None:
        args, cmd = parse_cli_args(["--once", "--", "ls", "-la"])
        self.assertTrue(args.once)
        self.assertEqual(cmd, ["ls", "-la"])

    def test_build_polkit_message(self) -> None:
        msg = build_polkit_message("My Thread", "systemctl restart nginx", "Apply config")
        self.assertEqual(msg, "My Thread\nCommand: systemctl restart nginx\nReason: Apply config")
        msg_no_reason = build_polkit_message("My Thread", "id", "")
        self.assertEqual(msg_no_reason, "My Thread\nCommand: id")

    def test_build_root_env_strips_unsafe_vars(self) -> None:
        scope = CallerScope(
            creds=PeerCreds(100, 1000, 1000),
            caller_starttime=1,
            username="alice",
            key=ScopeKey(1000, 50, 1, "t1"),
            label="claude / demo",
            harness="claude",
        )
        env = build_root_env(
            {
                "TERM": "xterm-256color",
                "LC_ALL": "C.UTF-8",
                "LD_PRELOAD": "/tmp/evil.so",
                "SECRET_TOKEN": "should-not-leak",
            },
            scope,
        )
        self.assertEqual(env["TERM"], "xterm-256color")
        self.assertEqual(env["LC_ALL"], "C.UTF-8")
        self.assertEqual(env["SUDO_USER"], "alice")
        self.assertNotIn("LD_PRELOAD", env)
        self.assertNotIn("SECRET_TOKEN", env)


class TestDaemonEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.sock_path = os.path.join(self.tmpdir.name, "asudo.sock")
        self.authorizer = FakeAuthorizer(allow=True)
        self.notifier = FakeNotifier()
        self.current_thread = "thread-alpha"

        def fake_scope(creds: PeerCreds, cwd: str) -> CallerScope:
            return CallerScope(
                creds=creds,
                caller_starttime=1234,
                username="testuser",
                key=ScopeKey(creds.uid, 999, 1234, self.current_thread),
                label=f"codex / demo / #{self.current_thread[:6]}",
                harness="codex",
            )

        self.daemon = AsudoDaemon(
            socket_path=self.sock_path,
            idle_timeout=0,
            authorizer=self.authorizer,
            notifier=self.notifier,
            leases=LeaseStore(ttl=300, max_ttl=900, alive_check=lambda p, s: True),
            scope_resolver=fake_scope,
        )
        self.thread = threading.Thread(target=self.daemon.serve_forever, daemon=True)
        self.thread.start()
        for _ in range(50):
            if os.path.exists(self.sock_path):
                break
            time.sleep(0.02)

    def tearDown(self) -> None:
        self.daemon.stop()
        self.thread.join(timeout=3.0)
        self.tmpdir.cleanup()

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out_buf = io.BytesIO()
        err_buf = io.BytesIO()
        out_txt = io.TextIOWrapper(out_buf, encoding="utf-8")
        err_txt = io.TextIOWrapper(err_buf, encoding="utf-8")
        with redirect_stdout(out_txt), redirect_stderr(err_txt):
            code = cli_main(["--socket", self.sock_path, *argv])
        out_txt.flush()
        err_txt.flush()
        return code, out_buf.getvalue().decode("utf-8"), err_buf.getvalue().decode("utf-8")

    def test_auth_lease_cache_isolation_and_revoke(self) -> None:
        # 1. First command prompts Polkit and succeeds
        code, out, err = self._run_cli(["--reason", "Verify echo", "--", "/bin/echo", "hello world"])
        self.assertEqual(code, 0, err)
        self.assertEqual(out.strip(), "hello world")
        self.assertEqual(len(self.authorizer.calls), 1)
        self.assertEqual(self.authorizer.calls[0]["reason"], "Verify echo")
        self.assertEqual(len(self.notifier.events), 0)

        # 2. Second command in same thread uses lease cache and triggers notification
        code, out, err = self._run_cli(["--", "/bin/echo", "second"])
        self.assertEqual(code, 0, err)
        self.assertEqual(out.strip(), "second")
        self.assertEqual(len(self.authorizer.calls), 1)
        self.assertEqual(len(self.notifier.events), 1)

        # 3. --status reports active
        code, out, _ = self._run_cli(["--status"])
        self.assertEqual(code, 0)
        self.assertIn("active", out)

        # 4. Different agent thread must re-authorize
        self.current_thread = "thread-beta"
        code, out, err = self._run_cli(["--", "/bin/echo", "other-agent"])
        self.assertEqual(code, 0, err)
        self.assertEqual(len(self.authorizer.calls), 2)

        # 5. --once always prompts even when lease is active
        code, out, err = self._run_cli(["--once", "--", "/bin/echo", "once-only"])
        self.assertEqual(code, 0, err)
        self.assertEqual(len(self.authorizer.calls), 3)

        # 6. --revoke drops lease so next call prompts again
        code, out, _ = self._run_cli(["--revoke"])
        self.assertEqual(code, 0)
        self.assertIn("revoked 1", out)

        code, out, err = self._run_cli(["--", "/bin/echo", "after-revoke"])
        self.assertEqual(code, 0, err)
        self.assertEqual(len(self.authorizer.calls), 4)

    def test_denied_auth_blocks_execution(self) -> None:
        self.authorizer.allow = False
        code, out, err = self._run_cli(["--", "/bin/echo", "should-not-run"])
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("Authorization denied", err)

    def test_exit_code_and_stderr_passthrough(self) -> None:
        code, out, err = self._run_cli(["--", "/bin/sh", "-c", "echo oops >&2; exit 42"])
        self.assertEqual(code, 42)
        self.assertEqual(out, "")
        self.assertEqual(err.strip(), "oops")


if __name__ == "__main__":
    unittest.main()
