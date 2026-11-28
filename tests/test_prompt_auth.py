import io
import json
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from asudo import prompt_auth
from asudo.prompt_auth import NativePromptAuthorizer
from asudo.scope import CallerScope, PeerCreds, ScopeKey


def _make_script(tmpdir: str, name: str, body: str) -> str:
    path = os.path.join(tmpdir, name)
    with open(path, "w", encoding="utf-8") as f:
        f.write(f"#!{sys.executable}\n{body}\n")
    os.chmod(path, stat.S_IRWXU)
    return path


class _DummyFallback:
    def __init__(self, allow: bool = False) -> None:
        self.allow = allow
        self.called = 0

    def authorize(self, scope, command_display, cwd, reason, cancellation_id=None, stdin_preview=None) -> bool:
        self.called += 1
        return self.allow

    def cancel(self, cancellation_id: str) -> None:
        pass


class TestNativePromptAuthorizer(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.scope = CallerScope(
            creds=PeerCreds(pid=os.getpid(), uid=os.getuid(), gid=os.getgid()),
            caller_starttime=123,
            username="alice",
            key=ScopeKey(os.getuid(), 100, 123, "thread-1"),
            label="Demo Thread",
            harness="claude",
        )

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_non_admin_is_rejected_immediately(self) -> None:
        fb = _DummyFallback(allow=True)
        auth = NativePromptAuthorizer(
            prompt_bin="/nonexistent",
            fallback=fb,
            admin_check=lambda u, uid: False,
        )
        self.assertFalse(auth.authorize(self.scope, "id", "/tmp", "test"))
        self.assertEqual(fb.called, 0)

    def test_falls_back_to_polkit_when_no_wayland_env(self) -> None:
        fb = _DummyFallback(allow=True)
        auth = NativePromptAuthorizer(
            prompt_bin="/nonexistent",
            fallback=fb,
            admin_check=lambda u, uid: True,
            env_finder=lambda uid, pid: None,
        )
        self.assertTrue(auth.authorize(self.scope, "id", "/tmp", "test"))
        self.assertEqual(fb.called, 1)

    def test_password_retry_then_success(self) -> None:
        prompt_script = _make_script(
            self.tmpdir.name,
            "fake_prompt.py",
            """
import json, sys
init = json.loads(sys.stdin.readline())
assert init["thread"] == "Demo Thread"
assert init["command"] == "systemctl restart demo"
assert init["reason"] == "Apply config"
sys.stdout.write(json.dumps({"type": "password", "value": "wrong"}) + "\\n")
sys.stdout.flush()
st1 = json.loads(sys.stdin.readline())
assert st1 == {"type": "status", "state": "pw_failed"}
sys.stdout.write(json.dumps({"type": "password", "value": "correct"}) + "\\n")
sys.stdout.flush()
st2 = json.loads(sys.stdin.readline())
assert st2 == {"type": "status", "state": "matched"}
""",
        )
        auth = NativePromptAuthorizer(
            prompt_bin=prompt_script,
            fprintd_verify_bin=None,
            fallback=_DummyFallback(),
            admin_check=lambda u, uid: True,
            password_verifier=lambda u, pw: u == "alice" and pw == "correct",
            env_finder=lambda uid, pid: {"PATH": os.environ.get("PATH", "/usr/bin")},
            fprint_checker=lambda u: False,
            session_checker=lambda uid, pid: True,
        )
        self.assertTrue(auth.authorize(self.scope, "systemctl restart demo", "/tmp", "Apply config"))

    def test_fingerprint_match_closes_prompt(self) -> None:
        prompt_script = _make_script(
            self.tmpdir.name,
            "fake_prompt_fp.py",
            """
import json, sys
_ = json.loads(sys.stdin.readline())
sys.stdout.write(json.dumps({"type": "shown"}) + "\\n")
sys.stdout.flush()
seen = []
for _ in range(5):
    seen.append(json.loads(sys.stdin.readline()))
assert seen[0] == {"type": "status", "state": "arming"}
assert seen[1] == {"type": "status", "state": "ready"}
assert seen[2] == {"type": "status", "state": "reading"}
assert seen[3]["state"] == "retry"
assert "lift & try again" in seen[3]["hint"]
assert seen[4] == {"type": "status", "state": "matched"}
""",
        )
        fprint_helper = _make_script(
            self.tmpdir.name,
            "fake_fprint_dbus.py",
            """
import json, sys, time
def emit(obj):
    sys.stdout.write(json.dumps(obj) + "\\n")
    sys.stdout.flush()
emit({"type": "state", "state": "arming"})
emit({"type": "state", "state": "ready"})
emit({"type": "state", "state": "reading"})
emit({"type": "failed", "code": "verify-no-match", "hint": "No match", "finger_present": True})
time.sleep(0.05)
emit({"type": "matched"})
sys.exit(0)
""",
        )
        auth = NativePromptAuthorizer(
            prompt_bin=prompt_script,
            fprint_helper_bin=fprint_helper,
            fprintd_verify_bin=None,
            fallback=_DummyFallback(),
            admin_check=lambda u, uid: True,
            password_verifier=lambda u, pw: False,
            env_finder=lambda uid, pid: {"PATH": os.environ.get("PATH", "/usr/bin")},
            fprint_checker=lambda u: True,
            session_checker=lambda uid, pid: True,
        )
        self.assertTrue(auth.authorize(self.scope, "id", "/tmp", "Check uid"))

    def test_fprint_unavailable_falls_back_to_password(self) -> None:
        prompt_script = _make_script(
            self.tmpdir.name,
            "fake_prompt_unavail.py",
            """
import json, sys
_ = json.loads(sys.stdin.readline())
sys.stdout.write(json.dumps({"type": "shown"}) + "\\n")
sys.stdout.flush()
st1 = json.loads(sys.stdin.readline())
assert st1["state"] == "unavailable"
assert "Sensor busy" in st1["hint"]
sys.stdout.write(json.dumps({"type": "password", "value": "secret"}) + "\\n")
sys.stdout.flush()
st2 = json.loads(sys.stdin.readline())
assert st2 == {"type": "status", "state": "matched"}
""",
        )
        fprint_helper = _make_script(
            self.tmpdir.name,
            "fake_fprint_busy.py",
            """
import json, sys
sys.stdout.write(json.dumps({"type": "unavailable", "reason": "busy"}) + "\\n")
sys.stdout.flush()
sys.exit(1)
""",
        )
        auth = NativePromptAuthorizer(
            prompt_bin=prompt_script,
            fprint_helper_bin=fprint_helper,
            fprintd_verify_bin=None,
            fallback=_DummyFallback(),
            admin_check=lambda u, uid: True,
            password_verifier=lambda u, pw: pw == "secret",
            env_finder=lambda uid, pid: {"PATH": os.environ.get("PATH", "/usr/bin")},
            fprint_checker=lambda u: True,
            session_checker=lambda uid, pid: True,
        )
        self.assertTrue(auth.authorize(self.scope, "id", "/tmp", "Check uid"))

    def test_matched_returns_immediately_without_waiting_for_fprint_release(self) -> None:
        import time

        prompt_script = _make_script(
            self.tmpdir.name,
            "fake_prompt_fast.py",
            """
import json, sys
_ = json.loads(sys.stdin.readline())
sys.stdout.write(json.dumps({"type": "shown"}) + "\\n")
sys.stdout.flush()
st = json.loads(sys.stdin.readline())
assert st == {"type": "status", "state": "matched"}
""",
        )
        # Simulates Goodix VerifyStop/Release taking 2s after verify-match
        fprint_helper = _make_script(
            self.tmpdir.name,
            "fake_fprint_slow_release.py",
            """
import json, sys, time
sys.stdout.write(json.dumps({"type": "matched"}) + "\\n")
sys.stdout.flush()
time.sleep(2.0)
sys.exit(0)
""",
        )
        auth = NativePromptAuthorizer(
            prompt_bin=prompt_script,
            fprint_helper_bin=fprint_helper,
            fprintd_verify_bin=None,
            fallback=_DummyFallback(),
            admin_check=lambda u, uid: True,
            password_verifier=lambda u, pw: False,
            env_finder=lambda uid, pid: {"PATH": os.environ.get("PATH", "/usr/bin")},
            fprint_checker=lambda u: True,
            session_checker=lambda uid, pid: True,
        )
        t0 = time.monotonic()
        ok = auth.authorize(self.scope, "id", "/tmp", "Fast match")
        elapsed = time.monotonic() - t0
        self.assertTrue(ok)
        self.assertLess(elapsed, 0.8)

    def test_cancel_denies_authorization(self) -> None:
        prompt_script = _make_script(
            self.tmpdir.name,
            "fake_prompt_cancel.py",
            """
import json, sys
_ = json.loads(sys.stdin.readline())
sys.stdout.write(json.dumps({"type": "shown"}) + "\\n")
sys.stdout.flush()
sys.stdout.write(json.dumps({"type": "cancel"}) + "\\n")
sys.stdout.flush()
""",
        )
        auth = NativePromptAuthorizer(
            prompt_bin=prompt_script,
            fprintd_verify_bin=None,
            fallback=_DummyFallback(),
            admin_check=lambda u, uid: True,
            password_verifier=lambda u, pw: False,
            env_finder=lambda uid, pid: {"PATH": os.environ.get("PATH", "/usr/bin")},
            fprint_checker=lambda u: False,
            session_checker=lambda uid, pid: True,
        )
        self.assertFalse(auth.authorize(self.scope, "id", "/tmp", "Check uid"))


class TestPromptLifecycle(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.scope = CallerScope(
            creds=PeerCreds(pid=os.getpid(), uid=os.getuid(), gid=os.getgid()),
            caller_starttime=123,
            username="alice",
            key=ScopeKey(os.getuid(), 100, 123, "thread-1"),
            label="Demo Thread",
            harness="claude",
        )

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def _auth(self, prompt_script: str, **kw) -> NativePromptAuthorizer:
        opts = dict(
            prompt_bin=prompt_script,
            fprint_helper_bin="",
            fprintd_verify_bin=None,
            fallback=_DummyFallback(),
            admin_check=lambda u, uid: True,
            password_verifier=lambda u, pw: pw == "correct",
            env_finder=lambda uid, pid: {"PATH": os.environ.get("PATH", "/usr/bin")},
            fprint_checker=lambda u: False,
            session_checker=lambda uid, pid: True,
        )
        opts.update(kw)
        return NativePromptAuthorizer(**opts)

    def test_locked_or_remote_session_skips_hud(self) -> None:
        marker = os.path.join(self.tmpdir.name, "spawned")
        prompt_script = _make_script(self.tmpdir.name, "p.py", f"open({marker!r}, 'w').close()")
        fb = _DummyFallback(allow=True)
        auth = self._auth(prompt_script, fallback=fb, session_checker=lambda uid, pid: False)
        self.assertTrue(auth.authorize(self.scope, "id", "/tmp", "x"))
        self.assertEqual(fb.called, 1)
        self.assertFalse(os.path.exists(marker))

    def test_prompt_failing_before_shown_falls_back_to_polkit(self) -> None:
        prompt_script = _make_script(self.tmpdir.name, "p.py", "import sys; sys.stdin.readline(); sys.exit(3)")
        fb = _DummyFallback(allow=True)
        auth = self._auth(prompt_script, fallback=fb)
        self.assertTrue(auth.authorize(self.scope, "id", "/tmp", "x"))
        self.assertEqual(fb.called, 1)

    def test_fprint_armed_only_after_shown(self) -> None:
        marker = os.path.join(self.tmpdir.name, "armed")
        fprint_helper = _make_script(
            self.tmpdir.name,
            "fp.py",
            f"""
import json, sys, time
open({marker!r}, "w").close()
time.sleep(5)
""",
        )
        prompt_script = _make_script(
            self.tmpdir.name,
            "p.py",
            f"""
import json, os, sys, time
sys.stdin.readline()
time.sleep(0.4)
assert not os.path.exists({marker!r}), "fprint armed before shown"
sys.stdout.write(json.dumps({{"type": "shown"}}) + "\\n")
sys.stdout.flush()
for _ in range(50):
    if os.path.exists({marker!r}):
        break
    time.sleep(0.05)
assert os.path.exists({marker!r})
sys.stdout.write(json.dumps({{"type": "password", "value": "correct"}}) + "\\n")
sys.stdout.flush()
sys.stdin.readline()
""",
        )
        auth = self._auth(prompt_script, fprint_helper_bin=fprint_helper, fprint_checker=lambda u: True)
        self.assertTrue(auth.authorize(self.scope, "id", "/tmp", "x"))

    def test_fprint_never_armed_without_shown(self) -> None:
        marker = os.path.join(self.tmpdir.name, "armed")
        fprint_helper = _make_script(self.tmpdir.name, "fp.py", f"open({marker!r}, 'w').close()")
        prompt_script = _make_script(
            self.tmpdir.name,
            "p.py",
            """
import json, sys
sys.stdin.readline()
st = json.loads(sys.stdin.readline())
assert st["state"] == "unavailable", st
sys.stdout.write(json.dumps({"type": "password", "value": "correct"}) + "\\n")
sys.stdout.flush()
sys.stdin.readline()
""",
        )
        auth = self._auth(prompt_script, fprint_helper_bin=fprint_helper, fprint_checker=lambda u: True)
        with mock.patch.object(prompt_auth, "SHOWN_TIMEOUT", 0.3):
            self.assertTrue(auth.authorize(self.scope, "id", "/tmp", "x"))
        self.assertFalse(os.path.exists(marker))

    def test_password_attempts_capped(self) -> None:
        prompt_script = _make_script(
            self.tmpdir.name,
            "p.py",
            """
import json, sys
sys.stdin.readline()
for i in range(10):
    sys.stdout.write(json.dumps({"type": "password", "value": "wrong"}) + "\\n")
    sys.stdout.flush()
    st = json.loads(sys.stdin.readline())
    if st["state"] == "close":
        sys.exit(0)
    assert st["state"] == "pw_failed"
""",
        )
        calls = []
        auth = self._auth(prompt_script, password_verifier=lambda u, pw: calls.append(pw) or False)
        self.assertFalse(auth.authorize(self.scope, "id", "/tmp", "x"))
        self.assertEqual(len(calls), prompt_auth.MAX_PASSWORD_ATTEMPTS)

    def test_oversized_prompt_line_ends_authorization(self) -> None:
        # R5: an over-cap line is not skipped (resyncing mid-line could parse attacker-chosen
        # bytes as a message); the authorization is denied and the HUD told to close.
        log = os.path.join(self.tmpdir.name, "stdin.log")
        prompt_script = _make_script(
            self.tmpdir.name,
            "p.py",
            f"""
import json, sys
sys.stdin.readline()
sys.stdout.write(json.dumps({{"type": "shown"}}) + "\\n")
sys.stdout.write(json.dumps({{"type": "password", "value": "correct" + "x" * 10000}}) + "\\n")
sys.stdout.write(json.dumps({{"type": "password", "value": "correct"}}) + "\\n")
sys.stdout.flush()
with open({log!r}, "w") as f:
    for line in sys.stdin:
        f.write(line)
        f.flush()
""",
        )
        seen = []
        fb = _DummyFallback(allow=True)
        auth = self._auth(prompt_script, fallback=fb, password_verifier=lambda u, pw: seen.append(pw) or pw == "correct")
        self.assertFalse(auth.authorize(self.scope, "id", "/tmp", "x"))
        self.assertEqual(seen, [])
        self.assertEqual(fb.called, 0)
        with open(log) as f:
            states = [json.loads(line).get("state") for line in f]
        self.assertIn("close", states)
        self.assertNotIn("matched", states)

    def test_password_line_at_cap_is_accepted(self) -> None:
        # The cap is inclusive of the newline: a line of exactly MAX_PROMPT_LINE bytes is valid.
        overhead = len(json.dumps({"type": "password", "value": ""})) + 1
        password = "p" * (prompt_auth.MAX_PROMPT_LINE - overhead)
        prompt_script = _make_script(
            self.tmpdir.name,
            "p.py",
            f"""
import json, sys
sys.stdin.readline()
line = json.dumps({{"type": "password", "value": {password!r}}}) + "\\n"
assert len(line.encode()) == {prompt_auth.MAX_PROMPT_LINE}
sys.stdout.write(line)
sys.stdout.flush()
assert json.loads(sys.stdin.readline())["state"] == "matched"
""",
        )
        auth = self._auth(prompt_script, password_verifier=lambda u, pw: pw == password)
        self.assertTrue(auth.authorize(self.scope, "id", "/tmp", "x"))

    def test_iter_capped_lines_limit_includes_newline(self) -> None:
        for limit in (1, 5, 10, 64):
            ok = b"a" * (limit - 1) + b"\n"
            got = list(prompt_auth._iter_capped_lines(io.BytesIO(ok + ok), limit=limit))
            self.assertEqual(got, [ok, ok], limit)
            # One byte over (with or without a trailing newline) aborts; earlier lines were yielded.
            for bad in (b"a" * limit + b"\n", b"a" * (limit + 1)):
                it = prompt_auth._iter_capped_lines(io.BytesIO(ok + bad + ok), limit=limit)
                self.assertEqual(next(it), ok)
                with self.assertRaises(ValueError):
                    next(it)

    def test_session_locking_during_fprint_lookup_skips_hud(self) -> None:
        # R1: fprintd-list can take seconds; if the screen locks meanwhile, the HUD must not appear.
        marker = os.path.join(self.tmpdir.name, "spawned")
        prompt_script = _make_script(self.tmpdir.name, "p.py", f"open({marker!r}, 'w').close()")
        fprint_helper = _make_script(self.tmpdir.name, "fp.py", "")
        session = {"locked": False}

        def _lookup(user: str) -> bool:
            session["locked"] = True
            return True

        fb = _DummyFallback(allow=True)
        auth = self._auth(
            prompt_script,
            fallback=fb,
            fprint_helper_bin=fprint_helper,
            fprint_checker=_lookup,
            session_checker=lambda uid, pid: not session["locked"],
        )
        self.assertTrue(auth.authorize(self.scope, "id", "/tmp", "x"))
        self.assertEqual(fb.called, 1)
        self.assertFalse(os.path.exists(marker))

    def test_session_locking_before_shown_never_arms_fprint(self) -> None:
        # R1: the session is rechecked when the HUD reports "shown", right before the sensor arms.
        armed = os.path.join(self.tmpdir.name, "armed")
        locked = os.path.join(self.tmpdir.name, "locked")
        log = os.path.join(self.tmpdir.name, "stdin.log")
        fprint_helper = _make_script(self.tmpdir.name, "fp.py", f"open({armed!r}, 'w').close()")
        prompt_script = _make_script(
            self.tmpdir.name,
            "p.py",
            f"""
import json, sys
sys.stdin.readline()
open({locked!r}, "w").close()  # screen locks while the HUD is mapping
sys.stdout.write(json.dumps({{"type": "shown"}}) + "\\n")
sys.stdout.flush()
with open({log!r}, "w") as f:
    for line in sys.stdin:
        f.write(line)
        f.flush()
""",
        )
        fb = _DummyFallback(allow=True)
        auth = self._auth(
            prompt_script,
            fallback=fb,
            fprint_helper_bin=fprint_helper,
            fprint_checker=lambda u: True,
            session_checker=lambda uid, pid: not os.path.exists(locked),
            timeout=3,  # bound the wait if the HUD is (wrongly) left open
        )
        self.assertFalse(auth.authorize(self.scope, "id", "/tmp", "x"))
        time.sleep(0.2)
        self.assertFalse(os.path.exists(armed), "fingerprint armed on a locked session")
        with open(log) as f:
            self.assertIn("close", [json.loads(line).get("state") for line in f])

    def test_late_password_success_after_timeout_is_discarded(self) -> None:
        # R3: PAM finishing after the deadline must neither approve nor flash "matched" on the HUD.
        log = os.path.join(self.tmpdir.name, "stdin.log")
        prompt_script = _make_script(
            self.tmpdir.name,
            "p.py",
            f"""
import json, sys, time, select
sys.stdin.readline()
sys.stdout.write(json.dumps({{"type": "shown"}}) + "\\n")
sys.stdout.write(json.dumps({{"type": "password", "value": "correct"}}) + "\\n")
sys.stdout.flush()
end = None
with open({log!r}, "w") as f:
    while end is None or time.monotonic() < end:
        r, _, _ = select.select([sys.stdin], [], [], 0.05)
        if not r:
            continue
        line = sys.stdin.readline()
        if not line:
            break
        f.write(line)
        f.flush()
        if json.loads(line).get("state") == "close" and end is None:
            end = time.monotonic() + 1.0  # stay alive so a late "matched" would be seen
""",
        )

        def _slow_pam(user: str, pw: str) -> bool:
            # Block until the daemon has given up on this authorization, then succeed.
            for _ in range(100):
                try:
                    with open(log) as f:
                        if '"close"' in f.read():
                            break
                except FileNotFoundError:
                    pass
                time.sleep(0.05)
            return pw == "correct"

        auth = self._auth(prompt_script, timeout=1, password_verifier=_slow_pam)
        self.assertFalse(auth.authorize(self.scope, "id", "/tmp", "x"))
        with open(log) as f:
            states = [json.loads(line).get("state") for line in f]
        self.assertIn("close", states)
        self.assertNotIn("matched", states)

    def _logging_prompt(self, log: str, first_msg: str) -> str:
        # Fake HUD: reports shown (plus an optional message), logs every daemon message,
        # and exits once it sees a terminal state.
        return _make_script(
            self.tmpdir.name,
            "p_log.py",
            f"""
import json, sys
sys.stdin.readline()
sys.stdout.write(json.dumps({{"type": "shown"}}) + "\\n")
{first_msg}
sys.stdout.flush()
with open({log!r}, "w") as f:
    for line in sys.stdin:
        f.write(line)
        f.flush()
        if json.loads(line).get("state") in ("close", "matched"):
            break
""",
        )

    def _expired_in_workers(self):
        # The main loop (caller thread) keeps the real clock and so never notices the
        # timeout; every worker thread sees a clock already past the deadline. This pins
        # the window where PAM/fingerprint finishes after the deadline but before the
        # main loop has woken up and entered its cleanup.
        real = time.monotonic
        main = threading.current_thread()

        class _Clock:
            def __getattr__(self, name):
                return getattr(time, name)

            @staticmethod
            def monotonic() -> float:
                return real() if threading.current_thread() is main else real() + 3600.0

        return mock.patch.object(prompt_auth, "time", _Clock())

    def test_password_success_after_deadline_before_cleanup_is_denied(self) -> None:
        # R3: a PAM success that lands after the deadline must not approve, even if the
        # main loop has not yet noticed the timeout.
        log = os.path.join(self.tmpdir.name, "stdin.log")
        prompt_script = self._logging_prompt(
            log, 'sys.stdout.write(json.dumps({"type": "password", "value": "correct"}) + "\\n")'
        )
        auth = self._auth(prompt_script, timeout=30)
        started = time.monotonic()
        with self._expired_in_workers():
            self.assertFalse(auth.authorize(self.scope, "id", "/tmp", "x"))
        self.assertLess(time.monotonic() - started, 10, "expired grant did not end the authorization")
        with open(log) as f:
            states = [json.loads(line).get("state") for line in f]
        self.assertNotIn("matched", states)
        self.assertIn("close", states)

    def test_fingerprint_match_after_deadline_before_cleanup_is_denied(self) -> None:
        # R3: same window for a fingerprint match arriving from the sensor helper.
        log = os.path.join(self.tmpdir.name, "stdin.log")
        prompt_script = self._logging_prompt(log, "")
        fprint_helper = _make_script(
            self.tmpdir.name,
            "fp.py",
            'import json, sys\nsys.stdout.write(json.dumps({"type": "matched"}) + "\\n")\nsys.stdout.flush()',
        )
        auth = self._auth(
            prompt_script,
            timeout=30,
            fprint_helper_bin=fprint_helper,
            fprint_checker=lambda u: True,
            password_verifier=lambda u, pw: False,
        )
        started = time.monotonic()
        with self._expired_in_workers():
            self.assertFalse(auth.authorize(self.scope, "id", "/tmp", "x"))
        self.assertLess(time.monotonic() - started, 10, "expired grant did not end the authorization")
        with open(log) as f:
            states = [json.loads(line).get("state") for line in f]
        self.assertNotIn("matched", states)
        self.assertIn("close", states)

    def test_cooldown_applies_after_polkit_fallback(self) -> None:
        # R6: a Polkit dialog closing must also start the cooldown before the next prompt.
        times = []

        class _TimedFallback(_DummyFallback):
            def authorize(self, *a, **kw) -> bool:
                start = time.monotonic()
                time.sleep(0.1)
                times.append((start, time.monotonic()))
                return True

        auth = self._auth("/nonexistent", fallback=_TimedFallback())
        self.assertTrue(auth.authorize(self.scope, "id", "/tmp", "x"))
        self.assertTrue(auth.authorize(self.scope, "id", "/tmp", "x"))
        self.assertEqual(len(times), 2)
        self.assertGreaterEqual(times[1][0] - times[0][1], prompt_auth.PROMPT_COOLDOWN * 0.9)

    def test_prompts_serialized_per_uid_with_cooldown(self) -> None:
        log = os.path.join(self.tmpdir.name, "log")
        prompt_script = _make_script(
            self.tmpdir.name,
            "p.py",
            f"""
import json, sys, time
sys.stdin.readline()
with open({log!r}, "a") as f:
    f.write(f"start {{time.monotonic()}}\\n")
time.sleep(0.3)
with open({log!r}, "a") as f:
    f.write(f"end {{time.monotonic()}}\\n")
sys.stdout.write(json.dumps({{"type": "password", "value": "correct"}}) + "\\n")
sys.stdout.flush()
sys.stdin.readline()
""",
        )
        auth = self._auth(prompt_script)
        other_scope = CallerScope(
            creds=self.scope.creds,
            caller_starttime=456,
            username="alice",
            key=ScopeKey(os.getuid(), 200, 456, "thread-2"),
            label="Other Thread",
            harness="claude",
        )
        results = []
        threads = [
            threading.Thread(target=lambda sc=sc: results.append(auth.authorize(sc, "id", "/tmp", "x")))
            for sc in (self.scope, other_scope)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        self.assertEqual(results, [True, True])
        with open(log) as f:
            events = [line.split() for line in f]
        self.assertEqual([e[0] for e in events], ["start", "end", "start", "end"])
        gap = float(events[2][1]) - float(events[1][1])
        self.assertGreaterEqual(gap, prompt_auth.PROMPT_COOLDOWN * 0.9)

    def test_cancel_while_waiting_for_uid_slot(self) -> None:
        auth = self._auth("/nonexistent")
        lock = auth._uid_lock(os.getuid())
        lock.acquire()
        try:
            res = []
            t = threading.Thread(target=lambda: res.append(auth.authorize(self.scope, "id", "/tmp", "x", "cid-1")))
            t.start()
            time.sleep(0.3)
            auth.cancel("cid-1")
            t.join(timeout=2)
            self.assertEqual(res, [False])
        finally:
            lock.release()

    def test_remote_cancel_lets_hud_finish_keyboard_hold(self) -> None:
        # After "close" mid-typing the HUD keeps the grab for ~1.5s; killing it early would
        # hand the rest of the user's password to the window underneath.
        marker = os.path.join(self.tmpdir.name, "hold-finished")
        prompt_script = _make_script(
            self.tmpdir.name,
            "p.py",
            f"""
import json, signal, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
sys.stdin.readline()
sys.stdout.write(json.dumps({{"type": "shown"}}) + "\\n")
sys.stdout.flush()
while True:
    line = sys.stdin.readline()
    if not line or json.loads(line).get("state") == "close":
        break
time.sleep(1.5)
open({marker!r}, "w").close()
""",
        )
        auth = self._auth(prompt_script)
        res = []
        t = threading.Thread(target=lambda: res.append(auth.authorize(self.scope, "id", "/tmp", "x", "cid-hold")))
        t.start()
        time.sleep(0.5)
        auth.cancel("cid-hold")
        t.join(timeout=10)
        self.assertEqual(res, [False])
        self.assertTrue(os.path.exists(marker), "HUD was killed before its post-cancel hold finished")

    def test_no_preexec_fn_in_daemon_subprocesses(self) -> None:
        # preexec_fn is unsafe in the threaded daemon (fork + Python code can deadlock).
        src = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src", "asudo")
        for name in ("prompt_auth.py", "notify.py"):
            with open(os.path.join(src, name), encoding="utf-8") as f:
                self.assertNotIn("preexec_fn", f.read(), name)


if __name__ == "__main__":
    unittest.main()
