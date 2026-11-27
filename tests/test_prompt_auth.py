import json
import os
import stat
import sys
import tempfile
import unittest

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
        )
        self.assertTrue(auth.authorize(self.scope, "systemctl restart demo", "/tmp", "Apply config"))

    def test_fingerprint_match_closes_prompt(self) -> None:
        prompt_script = _make_script(
            self.tmpdir.name,
            "fake_prompt_fp.py",
            """
import json, sys
_ = json.loads(sys.stdin.readline())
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
        )
        self.assertTrue(auth.authorize(self.scope, "id", "/tmp", "Check uid"))

    def test_fprint_unavailable_falls_back_to_password(self) -> None:
        prompt_script = _make_script(
            self.tmpdir.name,
            "fake_prompt_unavail.py",
            """
import json, sys
_ = json.loads(sys.stdin.readline())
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
        )
        self.assertFalse(auth.authorize(self.scope, "id", "/tmp", "Check uid"))


if __name__ == "__main__":
    unittest.main()
