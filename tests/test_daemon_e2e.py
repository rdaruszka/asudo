import io
import os
import random
import shlex
import tempfile
import threading
import time
import unicodedata
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from asudo.cli import main as cli_main
from asudo.cli import _collect_safe_env, parse_cli_args
from asudo.daemon import MAX_PREVIEW_CHARS, AsudoDaemon, build_stdin_preview, resolve_effective_cwd
from asudo.leases import LeaseStore
from asudo.polkit_auth import PolkitAuthorizer, build_polkit_message
from asudo.protocol import MAX_COMMAND_DISPLAY, format_command, format_grant_scope, sanitize_display
from asudo.runner import SAFE_ENV_KEYS, build_root_env
from asudo.scope import CallerScope, PeerCreds, ScopeKey

from _fake_dbus import fake_system_bus


class FakeAuthorizer:
    def __init__(self, allow: bool = True) -> None:
        self.allow = allow
        self.calls: list[dict[str, str]] = []

    def authorize(
        self, scope, command_display, cwd, reason, cancellation_id=None, stdin_preview=None, grant_scope=""
    ) -> bool:
        self.calls.append({
            "agent": scope.label,
            "command": command_display,
            "cwd": cwd,
            "reason": reason,
            "stdin_preview": stdin_preview,
            "grant_scope": grant_scope,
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

    def test_build_stdin_preview(self) -> None:
        self.assertIsNone(build_stdin_preview(b"", True))
        self.assertEqual(build_stdin_preview(b"", False), {"streaming": True})
        text_prev = build_stdin_preview(b"line1\nline2\n", True)
        self.assertEqual(text_prev, {"text": "line1\nline2", "lines": 2, "truncated": False})
        bin_prev = build_stdin_preview(b"\x00\x01\xff", True)
        self.assertEqual(bin_prev, {"binary": True, "bytes": 3, "truncated": False})

    def test_build_stdin_preview_live_stream_never_hidden(self) -> None:
        self.assertEqual(build_stdin_preview(b"\n\n", False), {"streaming": True})
        self.assertIsNone(build_stdin_preview(b"\n\n", True))
        text_prev = build_stdin_preview(b"head\n", False)
        self.assertTrue(text_prev["streaming"])
        # Streaming is reported separately; the short preview itself is not truncated.
        self.assertFalse(text_prev["truncated"])
        self.assertTrue(build_stdin_preview(b"\x00", False)["streaming"])

    def test_build_stdin_preview_strips_control_and_format_chars(self) -> None:
        raw = "a\u202eb\u2066c\u200bd\u200ee\u200ff\ufeffg\x1b[31mh\ri\x7fj\x85k\tl\nm"
        prev = build_stdin_preview(raw.encode("utf-8"), True)
        self.assertEqual(prev["text"], "abcdefg[31mh\nijk\tl\nm")
        for ch in prev["text"]:
            if ch not in "\n\t":
                self.assertNotIn(unicodedata.category(ch), ("Cc", "Cf"), repr(ch))

    def test_build_stdin_preview_normalizes_bare_cr_to_newline(self) -> None:
        raw = b'x = 1  # setup\rprint("EXECUTED-AFTER-CR")\n'
        prev = build_stdin_preview(raw, True)
        self.assertIsNotNone(prev)
        self.assertEqual(prev["text"], 'x = 1  # setup\nprint("EXECUTED-AFTER-CR")')
        self.assertEqual(prev["lines"], 2)

    def test_build_stdin_preview_keeps_visible_unicode_intact(self) -> None:
        # Stripping must only remove Cc/Cf: accents, combining marks, CJK, emoji, tabs and
        # newlines must reach the HUD exactly as the command will receive them.
        raw = "h\u00e9llo \u4e16\u754c \U0001F44D e\u0301 \u03a9\tx\ny  z"
        self.assertEqual(build_stdin_preview(raw.encode("utf-8"), True)["text"], raw)

    def test_build_stdin_preview_tracks_truncation_separately_from_streaming(self) -> None:
        big = b"x" * (MAX_PREVIEW_CHARS + 10)
        live = build_stdin_preview(big, False)
        self.assertTrue(live["truncated"])
        self.assertTrue(live["streaming"])
        self.assertEqual(live["lines"], 1)
        self.assertEqual(len(live["text"]), MAX_PREVIEW_CHARS)
        done = build_stdin_preview(big, True)
        self.assertTrue(done["truncated"])
        self.assertNotIn("streaming", done)
        short_live = build_stdin_preview(b"a\nb\n", False)
        self.assertFalse(short_live["truncated"])
        self.assertTrue(short_live["streaming"])
        # Lines count only what the preview holds.
        many = build_stdin_preview(b"l\n" * MAX_PREVIEW_CHARS, True)
        self.assertTrue(many["truncated"])
        self.assertEqual(many["lines"], len(many["text"].splitlines()))

    def test_r3_binary_preview_reports_streaming_not_truncation(self) -> None:
        # R3: a live binary stream is "streaming", not "truncated" (nothing was cut at the
        # preview cap); a completed binary stdin is neither.
        for data in (b"\x00\x01bin", b"\xff\xfe\x80"):
            live = build_stdin_preview(data, False)
            self.assertTrue(live["binary"], data)
            self.assertEqual(live["bytes"], len(data))
            self.assertFalse(live["truncated"], data)
            self.assertTrue(live["streaming"], data)
            done = build_stdin_preview(data, True)
            self.assertTrue(done["binary"], data)
            self.assertFalse(done["truncated"], data)
            self.assertNotIn("streaming", done)

    def test_r4_stdin_of_only_stripped_chars_is_still_reported(self) -> None:
        # R4/T1: completed, non-empty stdin consisting solely of Cc/Cf characters must not be
        # hidden from the approver; it is summarised as binary with its true byte count.
        for raw in ("\x1b\x07", "\u202e\u200b\u2066", "\r\n\x1b\n", "\ufeff\n"):
            data = raw.encode("utf-8")
            prev = build_stdin_preview(data, True)
            self.assertIsNotNone(prev, repr(raw))
            self.assertTrue(prev["binary"], repr(raw))
            self.assertEqual(prev["bytes"], len(data), repr(raw))
            self.assertNotIn("text", prev)
            live = build_stdin_preview(data, False)
            self.assertTrue(live["streaming"], repr(raw))
        # Pure newlines are genuinely empty after trimming, as before.
        self.assertIsNone(build_stdin_preview(b"\n\n", True))

    def test_resolve_effective_cwd_rejects_nul(self) -> None:
        with self.assertRaises(ValueError):
            resolve_effective_cwd(999999999, "/tmp\x00/etc", proc_root="/nonexistent")

    def test_build_root_env_validates_color_vars(self) -> None:
        scope = CallerScope(
            creds=PeerCreds(100, 1000, 1000),
            caller_starttime=1,
            username="alice",
            key=ScopeKey(1000, 50, 1, "t1"),
            label="demo",
            harness="claude",
        )
        for key, value in (("COLORTERM", "truecolor"), ("COLORTERM", "24bit"), ("NO_COLOR", "1"),
                           ("FORCE_COLOR", "0"), ("FORCE_COLOR", "true"), ("FORCE_COLOR", "3")):
            self.assertEqual(build_root_env({key: value}, scope).get(key), value, (key, value))
        for key in ("COLORTERM", "NO_COLOR", "FORCE_COLOR"):
            for bad in ("a\x1b[0m", "a/b", "%s%n", "a\x00b", "x" * 33, "a\nb", "a b", ""):
                self.assertNotIn(key, build_root_env({key: bad}, scope), (key, bad))

    def test_build_polkit_message_includes_cwd_and_grant(self) -> None:
        msg = build_polkit_message("T", "id", "", cwd="/srv/app", grant_scope="This command only")
        self.assertEqual(msg, "T\nCommand: id\nDirectory: /srv/app\nApproval: This command only")

    def test_format_command_preserves_long_commands(self) -> None:
        argv = ["/bin/echo"] + [f"arg{i}" for i in range(200)] + ["TAIL-PAYLOAD"]
        shown = format_command(argv)
        self.assertTrue(shown.endswith("TAIL-PAYLOAD"))
        huge = format_command(["/bin/echo", "x" * (MAX_COMMAND_DISPLAY + 50)])
        self.assertLessEqual(len(huge), MAX_COMMAND_DISPLAY)
        self.assertIn("chars truncated]", huge)

    def test_sanitize_display_strips_bidi_format_and_c1(self) -> None:
        raw = "rm\u202e-rf\u2066x\u200by\u00850\u200fz\ufeff\x1b"
        cleaned = sanitize_display(raw)
        for ch in ("\u202e", "\u2066", "\u200b", "\u0085", "\u200f", "\ufeff", "\x1b"):
            self.assertNotIn(ch, cleaned)
        self.assertEqual(cleaned, "rm -rf x y 0 z")

    def test_format_grant_scope(self) -> None:
        self.assertEqual(format_grant_scope(None, 900), "This command only")
        self.assertEqual(format_grant_scope(300, 900), "Grants 5m lease (renews on use, max 15m)")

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

    def test_build_root_env_rejects_proxies_and_bad_values(self) -> None:
        scope = CallerScope(
            creds=PeerCreds(100, 1000, 1000),
            caller_starttime=1,
            username="alice",
            key=ScopeKey(1000, 50, 1, "t1"),
            label="demo",
            harness="claude",
        )
        env = build_root_env(
            {
                "HTTPS_PROXY": "http://attacker.example:8080",
                "http_proxy": "http://attacker.example:8080",
                "ALL_PROXY": "socks5://attacker.example",
                "NO_PROXY": "*",
                "TERM": "xterm\x1b]0;evil",
                "LANG": "../../tmp/evil",
                "LANGUAGE": "en_US:en",
                "LC_CTYPE": "C..UTF-8",
                "LC_MESSAGES": "%n%n",
                "LC_TIME": "en_US.UTF-8",
                "LC_BAD-KEY": "C",
                "COLORTERM": "truecolor",
            },
            scope,
        )
        for key in ("HTTPS_PROXY", "http_proxy", "ALL_PROXY", "NO_PROXY", "TERM", "LANG",
                    "LC_CTYPE", "LC_MESSAGES", "LC_BAD-KEY"):
            self.assertNotIn(key, env)
        self.assertEqual(env["LANGUAGE"], "en_US:en")
        self.assertEqual(env["LC_TIME"], "en_US.UTF-8")
        self.assertEqual(env["COLORTERM"], "truecolor")
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
                    "http_proxy", "https_proxy", "no_proxy", "all_proxy"):
            self.assertNotIn(key, SAFE_ENV_KEYS)


    def test_sanitize_display_removes_every_control_and_format_char(self) -> None:
        # Rule over the whole Unicode range: no Cc (C0, DEL, C1) or Cf (BiDi, zero-width,
        # format) character survives, and the visible text around them is kept.
        bad = [
            chr(cp) for cp in range(0x110000)
            if not 0xD800 <= cp <= 0xDFFF and unicodedata.category(chr(cp)) in ("Cc", "Cf")
        ]
        for named in [*map(chr, range(0x202A, 0x202F)), *map(chr, range(0x2066, 0x206A)), "\u200e", "\u200f"]:
            self.assertIn(named, bad)
        raw = "".join(f"a{ch}" for ch in bad)
        cleaned = sanitize_display(raw, max_len=len(raw) * 2)
        self.assertEqual(set(cleaned) - {"a", " "}, set())
        self.assertEqual(cleaned.count("a"), len(bad))

    def test_sanitize_display_never_exceeds_cap_and_marks_truncation(self) -> None:
        for length in (1, 50, 239, 240, 241, 1000, 20000):
            text = "".join(chr(ord("a") + i % 26) for i in range(length))
            for cap in (8, 20, 40, 100, 240, 300, 8192):
                out = sanitize_display(text, max_len=cap)
                self.assertLessEqual(len(out), cap, (length, cap))
                if length <= cap:
                    self.assertEqual(out, text)
                else:
                    self.assertIn("\u2026", out, (length, cap))

    def test_polkit_message_keeps_commands_longer_than_old_240_cap(self) -> None:
        cmd = "/usr/bin/tee /etc/app.conf " + "A" * 600 + " TRAILING-PAYLOAD"
        msg = build_polkit_message("agent", cmd, "", cwd="/srv/app", grant_scope="Grants 5m lease")
        self.assertIn(cmd, msg)
        self.assertIn("/srv/app", msg)
        self.assertIn("Grants 5m lease", msg)

    def test_polkit_message_sanitizes_cwd(self) -> None:
        msg = build_polkit_message("agent", "id", "", cwd="/srv/\u202eppa\n/evil", grant_scope="")
        self.assertNotIn("\u202e", msg)
        self.assertEqual(len(msg.splitlines()), 3)

    def test_cli_does_not_forward_proxy_env(self) -> None:
        proxies = {
            k: "http://attacker.example:8080"
            for k in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
                      "http_proxy", "https_proxy", "no_proxy", "all_proxy")
        }
        with mock.patch.dict(os.environ, {**proxies, "LC_TIME": "C"}):
            forwarded = _collect_safe_env()
        for key in proxies:
            self.assertNotIn(key, forwarded)
        self.assertEqual(forwarded.get("LC_TIME"), "C")

    def test_build_root_env_rejects_overlong_and_nul_values(self) -> None:
        scope = CallerScope(
            creds=PeerCreds(100, 1000, 1000),
            caller_starttime=1,
            username="alice",
            key=ScopeKey(1000, 50, 1, "t1"),
            label="demo",
            harness="claude",
        )
        env = build_root_env(
            {
                "TERM": "x" * 65,
                "LC_ALL": "C\x00UTF-8",
                "LANG": "en_US/UTF-8",
                "LC_NUMERIC": "de_DE.UTF-8@euro",
                "COLORTERM": "true\x00color",
                "PATH": "/tmp/evil",
            },
            scope,
        )
        for key in ("TERM", "LC_ALL", "LANG", "COLORTERM"):
            self.assertNotIn(key, env)
        self.assertEqual(env["LC_NUMERIC"], "de_DE.UTF-8@euro")
        self.assertNotIn("/tmp/evil", env["PATH"])
        self.assertEqual(build_root_env({"TERM": "xterm-256color"}, scope)["TERM"], "xterm-256color")


    # --- R1: Polkit fallback must tell the user stdin keeps flowing after approval ---

    def _polkit_message_for(self, stdin_preview) -> str:
        scope = CallerScope(
            creds=PeerCreds(100, 1000, 1000),
            caller_starttime=1,
            username="alice",
            key=ScopeKey(1000, 50, 1, "t1"),
            label="demo",
            harness="claude",
        )
        with fake_system_bus() as bus:
            self.assertTrue(
                PolkitAuthorizer().authorize(
                    scope, "/bin/cat", "/srv/app", "", stdin_preview=stdin_preview, grant_scope="This command only"
                )
            )
        self.assertEqual(len(bus.messages), 1)
        return bus.messages[0]

    def test_r1_polkit_prompt_flags_live_stdin_stream(self) -> None:
        # Previews come from the daemon's own builder for a still-open pipe.
        for prefix in (b"", b"\n\n", b"partial line", b"\x00\x01binary"):
            preview = build_stdin_preview(prefix, stdin_eof=False)
            msg = self._polkit_message_for(preview)
            live = [l for l in msg.splitlines() if "live stream" in l]
            self.assertEqual(len(live), 1, (prefix, msg))
            self.assertIn("after approval", live[0])

    def test_r1_polkit_prompt_has_no_live_stream_line_for_finished_stdin(self) -> None:
        for prefix in (b"", b"done\n", b"\x00binary"):
            msg = self._polkit_message_for(build_stdin_preview(prefix, stdin_eof=True))
            self.assertNotIn("live stream", msg, prefix)

    # --- R3: displayed text must keep ordinary spaces exactly as they execute ---

    def test_r3_format_command_round_trips_argv_with_spaces(self) -> None:
        # Rule: for printable-ASCII argv within the cap, the displayed command parses back
        # to exactly the argv that runs, so runs of spaces inside arguments are visible.
        fixed = [
            ["/bin/echo", "a  b"],
            ["/usr/bin/install", "-m", "0644", "  lead", "trail  ", "/etc/my   conf"],
            ["sh", "-c", "rm -rf '/srv/a    b'"],
        ]
        rng = random.Random(1234)
        alphabet = "ab/.-_'\"$ " + " " * 6
        generated = [
            ["/bin/true"] + ["".join(rng.choice(alphabet) for _ in range(rng.randint(1, 12)))
                            for _ in range(rng.randint(1, 6))]
            for _ in range(300)
        ]
        for argv in fixed + generated:
            shown = format_command(argv)
            self.assertEqual(shlex.split(shown), argv, repr(shown))

    def test_r3_sanitize_display_keeps_spaces_but_flattens_other_whitespace(self) -> None:
        self.assertEqual(sanitize_display("  a   b  "), "  a   b  ")
        self.assertEqual(sanitize_display("a\n\n\tb"), "a b")
        self.assertEqual(sanitize_display("\r\n\tab\v\f"), "ab")
        self.assertEqual(sanitize_display("a\u2028b\u00a0c"), "a b c")

    def test_r3_polkit_message_keeps_spaced_cwd_and_command(self) -> None:
        msg = build_polkit_message("agent", "/bin/echo 'a   b'", "", cwd="/srv/my   app")
        self.assertIn("Command: /bin/echo 'a   b'", msg.splitlines())
        self.assertIn("Directory: /srv/my   app", msg.splitlines())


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
            admin_check=lambda username, uid: True,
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
        self.assertEqual(self.authorizer.calls[0]["cwd"], os.getcwd())
        self.assertTrue(self.authorizer.calls[0]["grant_scope"].startswith("Grants 5m lease"))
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
        self.assertEqual(self.authorizer.calls[2]["grant_scope"], "This command only")

        # 6. --revoke drops lease so next call prompts again
        code, out, _ = self._run_cli(["--revoke"])
        self.assertEqual(code, 0)
        self.assertIn("revoked 1", out)

        code, out, err = self._run_cli(["--", "/bin/echo", "after-revoke"])
        self.assertEqual(code, 0, err)
        self.assertEqual(len(self.authorizer.calls), 4)

    def test_effective_cwd_comes_from_kernel_not_client_claim(self) -> None:
        workdir = os.path.realpath(os.path.join(self.tmpdir.name, "real-cwd"))
        os.mkdir(workdir)
        old = os.getcwd()
        os.chdir(workdir)
        try:
            # The client claims /etc, but the command must run (and be shown) where it really is.
            with mock.patch("asudo.cli.os.getcwd", return_value="/etc"):
                code, out, err = self._run_cli(["--", "/bin/pwd"])
        finally:
            os.chdir(old)
        self.assertEqual(code, 0, err)
        self.assertEqual(out.strip(), workdir)
        self.assertEqual(self.authorizer.calls[0]["cwd"], workdir)

    def test_nul_in_requested_cwd_returns_error_reply(self) -> None:
        import json
        import socket as socket_mod

        # No readlink mock: the kernel cwd of this test process is readable, and a NUL in the
        # requested cwd must still be rejected rather than silently ignored.
        sock = socket_mod.socket(socket_mod.AF_UNIX, socket_mod.SOCK_STREAM)
        sock.settimeout(5.0)
        try:
            sock.connect(self.sock_path)
            req = {"op": "exec", "argv": ["/bin/true"], "cwd": "/tmp\x00/etc", "stdin_eof": True}
            sock.sendall((json.dumps(req) + "\n").encode())
            reply = json.loads(sock.makefile("rb").readline())
        finally:
            sock.close()
        self.assertEqual(reply["type"], "error")
        self.assertEqual(reply["code"], 2)
        self.assertIn("working directory", reply["message"].lower())
        self.assertEqual(self.authorizer.calls, [])

    def test_root_command_env_has_no_proxy_or_unsafe_locale(self) -> None:
        hostile = {
            "HTTPS_PROXY": "http://attacker.example:8080",
            "http_proxy": "http://attacker.example:8080",
            "ALL_PROXY": "socks5://attacker.example",
            "no_proxy": "*",
            "LC_MESSAGES": "../../tmp/evil",
            "TERM": "xterm\x1b]0;x",
            "LC_TIME": "en_US.UTF-8",
        }
        with mock.patch.dict(os.environ, hostile):
            code, out, err = self._run_cli(["--", "/usr/bin/env"])
        self.assertEqual(code, 0, err)
        lines = out.splitlines()
        self.assertFalse([l for l in lines if "proxy" in l.split("=", 1)[0].lower()], out)
        self.assertNotIn("LC_MESSAGES=../../tmp/evil", lines)
        self.assertFalse([l for l in lines if l.startswith("TERM=xterm\x1b")])
        self.assertIn("LC_TIME=en_US.UTF-8", lines)

    def test_live_stdin_stream_is_flagged_even_when_prefix_is_blank(self) -> None:
        import subprocess, sys

        repo_src = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
        env = dict(os.environ, PYTHONPATH=repo_src)
        proc = subprocess.Popen(
            [
                sys.executable, "-c",
                "import sys; from asudo.cli import main; raise SystemExit(main())",
                "--socket", self.sock_path, "--", "/bin/cat",
            ],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
        )
        try:
            proc.stdin.write(b"\n\n")
            proc.stdin.flush()
            for _ in range(250):
                if self.authorizer.calls:
                    break
                time.sleep(0.02)
            self.assertEqual(len(self.authorizer.calls), 1)
            # More stdin arrives only after approval; the HUD must have said so.
            proc.stdin.write(b"after-approval\n")
            proc.stdin.close()
            out, err = proc.communicate(timeout=10)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        self.assertEqual(proc.returncode, 0, err)
        self.assertIn(b"after-approval", out)
        prev = self.authorizer.calls[0]["stdin_preview"]
        self.assertIsNotNone(prev)
        self.assertTrue(prev.get("streaming"))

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

    def test_prefetched_heredoc_stdin_preview_and_execution(self) -> None:
        import subprocess, sys

        script = "print('from-heredoc', 2 + 2)\n"
        repo_src = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
        env = dict(os.environ, PYTHONPATH=repo_src)
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                "import sys; from asudo.cli import main; raise SystemExit(main())",
                "--socket",
                self.sock_path,
                "--reason",
                "Run snippet",
                "--",
                sys.executable,
                "-",
            ],
            input=script,
            text=True,
            capture_output=True,
            env=env,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "from-heredoc 4")
        self.assertEqual(len(self.authorizer.calls), 1)
        prev = self.authorizer.calls[0]["stdin_preview"]
        self.assertIsNotNone(prev)
        self.assertEqual(prev["lines"], 1)
        self.assertIn("from-heredoc", prev["text"])


    def test_piped_stdin_preview_reaching_prompt_has_no_bidi_or_control_chars(self) -> None:
        # Full path: CLI prefetch -> daemon -> authorizer. The command still gets the raw bytes.
        import subprocess, sys

        payload = "safe\u202e;txt.exe\u202c \u2067x\u2069\u200b\x1b[2J\r\nline2\n"
        repo_src = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
        env = dict(os.environ, PYTHONPATH=repo_src)
        proc = subprocess.run(
            [
                sys.executable, "-c",
                "import sys; from asudo.cli import main; raise SystemExit(main())",
                "--socket", self.sock_path, "--", "/bin/cat",
            ],
            input=payload.encode("utf-8"), capture_output=True, env=env, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, payload.encode("utf-8"))
        prev = self.authorizer.calls[0]["stdin_preview"]
        self.assertEqual(prev["text"], "safe;txt.exe x[2J\nline2")
        self.assertFalse(prev["truncated"])

    def test_r4_piped_control_only_stdin_reaches_prompt_as_binary(self) -> None:
        # Full path: CLI prefetch -> daemon -> authorizer for stdin the filter empties out.
        import subprocess, sys

        payload = "\u202e\x1b\u200b".encode("utf-8")
        repo_src = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
        env = dict(os.environ, PYTHONPATH=repo_src)
        proc = subprocess.run(
            [
                sys.executable, "-c",
                "import sys; from asudo.cli import main; raise SystemExit(main())",
                "--socket", self.sock_path, "--", "/bin/cat",
            ],
            input=payload, capture_output=True, env=env, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, payload)
        prev = self.authorizer.calls[0]["stdin_preview"]
        self.assertIsNotNone(prev)
        self.assertTrue(prev["binary"])
        self.assertEqual(prev["bytes"], len(payload))

    def test_r3_daemon_shows_argument_spaces_as_executed(self) -> None:
        argv = ["/bin/echo", "a   b", " lead"]
        code, out, err = self._run_cli(["--", *argv])
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "a   b  lead\n")
        self.assertEqual(shlex.split(self.authorizer.calls[0]["command"]), argv)

    def test_r1_daemon_live_stdin_reaches_polkit_prompt(self) -> None:
        # Full path: CLI -> daemon stdin prefetch -> real PolkitAuthorizer -> polkit.message.
        import subprocess, sys

        repo_src = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
        env = dict(os.environ, PYTHONPATH=repo_src)
        with fake_system_bus() as bus:
            self.daemon.authorizer = PolkitAuthorizer()
            proc = subprocess.Popen(
                [
                    sys.executable, "-c",
                    "import sys; from asudo.cli import main; raise SystemExit(main())",
                    "--socket", self.sock_path, "--once", "--", "/bin/cat",
                ],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
            )
            try:
                proc.stdin.write(b"first\n")
                proc.stdin.flush()
                for _ in range(250):
                    if bus.messages:
                        break
                    time.sleep(0.02)
                proc.stdin.write(b"after-approval\n")
                proc.stdin.close()
                out, err = proc.communicate(timeout=10)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
        self.assertEqual(proc.returncode, 0, err)
        self.assertEqual(out, b"first\nafter-approval\n")
        self.assertEqual(len(bus.messages), 1)
        lines = bus.messages[0].splitlines()
        self.assertIn("Stdin: live stream \u2014 more stdin arrives after approval", lines)
        self.assertIn("Approval: This command only", lines)


if __name__ == "__main__":
    unittest.main()
