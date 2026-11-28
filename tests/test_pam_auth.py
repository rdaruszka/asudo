import ctypes
import ctypes.util
import os
import pwd
import re
import tempfile
import threading
import time
import unittest
from unittest import mock

from asudo import pam_auth


def _call_conv(conv_cb, styles):
    """Invoke a PAM conversation callback with the given message styles."""
    msgs = [pam_auth._PamMessage(style, b"prompt") for style in styles]
    ptrs = (ctypes.POINTER(pam_auth._PamMessage) * len(msgs))(*[ctypes.pointer(m) for m in msgs])
    resp = ctypes.POINTER(pam_auth._PamResponse)()
    rc = conv_cb(len(msgs), ptrs, ctypes.byref(resp), None)
    out = []
    if rc == pam_auth.PAM_SUCCESS:
        for idx in range(len(msgs)):
            r = resp[idx].resp
            out.append(ctypes.string_at(r) if r else None)
    return rc, out


class TestPamConversation(unittest.TestCase):
    def setUp(self) -> None:
        self.lib = pam_auth._PamLib()

    def test_echo_off_answered_once(self) -> None:
        conv = pam_auth._make_conv(self.lib, b"s3cret")
        rc, out = _call_conv(conv, [pam_auth.PAM_PROMPT_ECHO_OFF])
        self.assertEqual(rc, pam_auth.PAM_SUCCESS)
        self.assertEqual(out, [b"s3cret"])
        rc, _ = _call_conv(conv, [pam_auth.PAM_PROMPT_ECHO_OFF])
        self.assertEqual(rc, pam_auth.PAM_CONV_ERR)

    def test_echo_on_rejected(self) -> None:
        conv = pam_auth._make_conv(self.lib, b"s3cret")
        rc, _ = _call_conv(conv, [pam_auth.PAM_PROMPT_ECHO_ON])
        self.assertEqual(rc, 19)

    def test_two_prompts_in_one_call_rejected(self) -> None:
        conv = pam_auth._make_conv(self.lib, b"s3cret")
        rc, _ = _call_conv(conv, [pam_auth.PAM_PROMPT_ECHO_OFF, pam_auth.PAM_PROMPT_ECHO_OFF])
        self.assertEqual(rc, 19)

    def test_unknown_style_rejected(self) -> None:
        conv = pam_auth._make_conv(self.lib, b"s3cret")
        rc, _ = _call_conv(conv, [42])
        self.assertEqual(rc, 19)

    def test_info_messages_get_no_password(self) -> None:
        conv = pam_auth._make_conv(self.lib, b"s3cret")
        rc, out = _call_conv(conv, [pam_auth.PAM_TEXT_INFO, pam_auth.PAM_PROMPT_ECHO_OFF, pam_auth.PAM_ERROR_MSG])
        self.assertEqual(rc, pam_auth.PAM_SUCCESS)
        self.assertEqual(out, [None, b"s3cret", None])

    def test_exception_in_callback_returns_conv_err(self) -> None:
        conv = pam_auth._make_conv(self.lib, b"s3cret")
        resp = ctypes.POINTER(pam_auth._PamResponse)()
        self.assertEqual(conv(1, None, ctypes.byref(resp), None), 19)


class _FakeLib:
    instances = 0

    def __init__(self) -> None:
        _FakeLib.instances += 1
        self.pam_start = mock.Mock(return_value=4)  # PAM_SYSTEM_ERR
        self.pam_authenticate = mock.Mock()
        self.pam_acct_mgmt = mock.Mock()
        self.pam_end = mock.Mock()


class TestVerifyPamPassword(unittest.TestCase):
    def setUp(self) -> None:
        _FakeLib.instances = 0
        patcher_lib = mock.patch.object(pam_auth, "_PamLib", _FakeLib)
        patcher_cache = mock.patch.object(pam_auth, "_PAM_LIB", None)
        patcher_lib.start()
        patcher_cache.start()
        self.addCleanup(patcher_lib.stop)
        self.addCleanup(patcher_cache.stop)

    def test_nul_password_rejected_before_libpam(self) -> None:
        self.assertFalse(pam_auth.verify_pam_password("alice", "pa\x00ss", service="asudo"))
        self.assertEqual(_FakeLib.instances, 0)

    def test_libraries_loaded_once(self) -> None:
        self.assertFalse(pam_auth.verify_pam_password("alice", "one", service="asudo"))
        self.assertFalse(pam_auth.verify_pam_password("alice", "two", service="asudo"))
        self.assertEqual(_FakeLib.instances, 1)
        lib = pam_auth._PAM_LIB
        self.assertEqual(lib.pam_start.call_count, 2)
        self.assertEqual(lib.pam_start.call_args[0][0], b"asudo")


class TestServiceResolution(unittest.TestCase):
    """R2: no silent fallback to a generic (possibly fingerprint/U2F) stack such as system-auth."""

    def setUp(self) -> None:
        _FakeLib.instances = 0
        self.pam_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.pam_dir.cleanup)
        # Point the real default_pam_service() at an empty, controllable /etc/pam.d.
        for patcher in (
            mock.patch.object(pam_auth, "_PamLib", _FakeLib),
            mock.patch.object(pam_auth, "_PAM_LIB", None),
            mock.patch.object(pam_auth.default_pam_service, "__defaults__", (self.pam_dir.name,)),
            mock.patch.dict(os.environ, {}, clear=False),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        os.environ.pop("ASUDO_PAM_SERVICE", None)

    def _install_asudo(self) -> None:
        with open(os.path.join(self.pam_dir.name, "asudo"), "w") as f:
            f.write("auth required pam_unix.so\n")

    def test_default_service_only_when_installed(self) -> None:
        open(os.path.join(self.pam_dir.name, "system-auth"), "w").close()
        self.assertIsNone(pam_auth.default_pam_service())
        self._install_asudo()
        self.assertEqual(pam_auth.default_pam_service(), "asudo")

    def test_fails_closed_without_loading_libpam_when_not_installed(self) -> None:
        open(os.path.join(self.pam_dir.name, "system-auth"), "w").close()
        self.assertFalse(pam_auth.verify_pam_password("alice", "pw"))
        self.assertEqual(_FakeLib.instances, 0)
        self.assertIsNone(pam_auth._PAM_LIB)

    def test_installed_service_used_by_default(self) -> None:
        self._install_asudo()
        pam_auth.verify_pam_password("alice", "pw")
        self.assertEqual(pam_auth._PAM_LIB.pam_start.call_args[0][0], b"asudo")

    def test_env_override_used_even_when_asudo_missing(self) -> None:
        os.environ["ASUDO_PAM_SERVICE"] = "custom-pw"
        pam_auth.verify_pam_password("alice", "pw")
        self.assertEqual(pam_auth._PAM_LIB.pam_start.call_args[0][0], b"custom-pw")

    def test_explicit_service_beats_env_and_default(self) -> None:
        self._install_asudo()
        os.environ["ASUDO_PAM_SERVICE"] = "custom-pw"
        pam_auth.verify_pam_password("alice", "pw", service="explicit")
        self.assertEqual(pam_auth._PAM_LIB.pam_start.call_args[0][0], b"explicit")


class _RecordingLib:
    """Stands in for libpam: records overlapping transactions and returns scripted codes."""

    def __init__(self) -> None:
        self.auth_rc = 0
        self.acct_rc = 0
        self.active = 0
        self.max_active = 0
        self.started = 0
        self.ended = 0
        self.guard = threading.Lock()

    def pam_start(self, service, user, conv, handle):
        with self.guard:
            self.active += 1
            self.max_active = max(self.max_active, self.active)
            self.started += 1
        return 0

    def pam_authenticate(self, handle, flags):
        time.sleep(0.05)  # pam_unix does real work (and fail delays) here
        return self.auth_rc

    def pam_acct_mgmt(self, handle, flags):
        return self.acct_rc

    def pam_end(self, handle, rc):
        with self.guard:
            self.active -= 1
            self.ended += 1
        return 0


class TestVerifyPamTransactions(unittest.TestCase):
    def setUp(self) -> None:
        self.lib = _RecordingLib()
        patcher = mock.patch.object(pam_auth, "_PAM_LIB", self.lib)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_concurrent_verifications_never_overlap(self) -> None:
        threads = [
            threading.Thread(target=pam_auth.verify_pam_password, args=(f"user{i}", "pw", "asudo"))
            for i in range(6)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        self.assertEqual(self.lib.started, 6)
        self.assertEqual(self.lib.max_active, 1)

    def test_account_check_failure_denies(self) -> None:
        # Correct password but expired/locked account (pam_acct_mgmt fails).
        self.lib.acct_rc = 13  # PAM_ACCT_EXPIRED
        self.assertFalse(pam_auth.verify_pam_password("alice", "pw", service="asudo"))
        self.lib.acct_rc = 0
        self.assertTrue(pam_auth.verify_pam_password("alice", "pw", service="asudo"))

    def test_every_started_transaction_is_ended(self) -> None:
        for auth_rc, acct_rc in ((0, 0), (7, 0), (0, 13)):  # ok, PAM_AUTH_ERR, PAM_ACCT_EXPIRED
            self.lib.auth_rc, self.lib.acct_rc = auth_rc, acct_rc
            pam_auth.verify_pam_password("alice", "pw", service="asudo")
        self.assertEqual(self.lib.started, 3)
        self.assertEqual(self.lib.ended, 3)


class TestShippedPamConfig(unittest.TestCase):
    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def _read(self, rel: str) -> str:
        with open(os.path.join(self.ROOT, rel), encoding="utf-8") as f:
            return f.read()

    def _rules(self) -> list[tuple[str, str, str, list[str]]]:
        # (type, control, module, args); bracketed controls may contain spaces.
        out = []
        for ln in self._read("pam/asudo").splitlines():
            if not ln.strip() or ln.startswith("#"):
                continue
            m = re.match(r"\s*(\S+)\s+(\[[^\]]*\]|\S+)\s+(\S+)\s*(.*)$", ln)
            self.assertIsNotNone(m, ln)
            out.append((m.group(1), m.group(2), m.group(3), m.group(4).split()))
        return out

    def test_auth_stack_is_password_only(self) -> None:
        # The conversation answers one hidden prompt; pulling in another stack (fprintd, OTP,
        # system-auth/include) would make PAM block on or fail at non-password prompts.
        rules = self._rules()
        auth = [r for r in rules if r[0].lstrip("-") == "auth"]
        self.assertTrue(auth)
        for r in rules:
            self.assertNotIn(r[1], ("include", "substack"), r)
            self.assertNotIn("pam_fprintd.so", r[2])
        self.assertEqual([r[2] for r in auth if r[2] == "pam_unix.so"], ["pam_unix.so"])
        self.assertTrue({r[2] for r in auth} <= {"pam_unix.so", "pam_faillock.so", "pam_permit.so"}, auth)
        self.assertTrue(any(r[0] == "account" for r in rules))

    def test_install_and_uninstall_manage_pam_service(self) -> None:
        self.assertIn('"${ROOT_DIR}/pam/asudo" /etc/pam.d/asudo', self._read("install.sh"))
        self.assertIn("/etc/pam.d/asudo", self._read("uninstall.sh"))
        self.assertEqual(pam_auth.DEFAULT_PAM_SERVICE, "asudo")


PAM_AUTH_ERR = 7
PAM_PERM_DENIED = 6
_MISSING_MODULE = "pam_asudo_test_not_installed.so"


def _pam_stack_available() -> bool:
    try:
        lib = ctypes.CDLL(ctypes.util.find_library("pam") or "libpam.so.0")
        lib.pam_start_confdir  # Linux-PAM >= 1.4
    except (OSError, AttributeError):
        return False
    return any(os.path.isfile(os.path.join(d, "pam_permit.so")) for d in _PAM_MODULE_DIRS)


_PAM_MODULE_DIRS = ("/usr/lib/security", "/lib/security", "/usr/lib64/security", "/lib/x86_64-linux-gnu/security")


def _module_installed(name: str) -> bool:
    return any(os.path.isfile(os.path.join(d, name)) for d in _PAM_MODULE_DIRS)


@unittest.skipUnless(_pam_stack_available(), "libpam with pam_start_confdir and pam_permit/pam_deny required")
class TestShippedPamStackBehaviour(unittest.TestCase):
    """Runs the shipped pam/asudo through real libpam with a private confdir.

    pam_unix is swapped for pam_permit (right password) or pam_deny (wrong password),
    since the test cannot know a real password. Every control field is kept verbatim.
    pam_faillock is either the real module pointed at a private tally dir, or a
    non-existent module to model a system without pam_faillock.
    """

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.tally = os.path.join(self.tmp.name, "tally")
        os.mkdir(self.tally)
        self.user = pwd.getpwuid(os.getuid()).pw_name
        self.lib = ctypes.CDLL(ctypes.util.find_library("pam") or "libpam.so.0")
        self.lib.pam_start_confdir.restype = ctypes.c_int
        self.lib.pam_start_confdir.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.POINTER(pam_auth._PamConv),
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        self.lib.pam_authenticate.restype = ctypes.c_int
        self.lib.pam_authenticate.argtypes = [ctypes.c_void_p, ctypes.c_int]
        self.lib.pam_end.restype = ctypes.c_int
        self.lib.pam_end.argtypes = [ctypes.c_void_p, ctypes.c_int]

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _authenticate(self, password_ok: bool, faillock: str | dict[str, str]) -> int:
        """faillock: "real", "missing", or {"preauth"|"authfail"|"authsucc": module} overrides."""
        with open(os.path.join(self.ROOT, "pam/asudo"), encoding="utf-8") as f:
            lines = f.read().splitlines()
        out = []
        for ln in lines:
            m = re.match(r"(\s*-?auth\s+(?:\[[^\]]*\]|\S+)\s+)(\S+)(.*)$", ln)
            if not m:
                out.append(ln)
                continue
            head, module, args = m.groups()
            if module == "pam_unix.so":
                module = "pam_permit.so" if password_ok else "pam_deny.so"
            elif module == "pam_faillock.so":
                mode = args.split()[0]
                if faillock == "missing":
                    module = _MISSING_MODULE
                elif isinstance(faillock, dict) and mode in faillock:
                    module = faillock[mode]
                else:
                    args = f"{args} dir={self.tally} deny=2 unlock_time=600"
            out.append(f"{head}{module}{args}")
        with open(os.path.join(self.tmp.name, "asudo-test"), "w", encoding="utf-8") as f:
            f.write("\n".join(out) + "\n")

        conv = pam_auth._PamConv(pam_auth._CONV_FUNC(lambda n, m, r, a: pam_auth.PAM_CONV_ERR), None)
        handle = ctypes.c_void_p()
        rc = self.lib.pam_start_confdir(
            b"asudo-test", self.user.encode(), ctypes.byref(conv), self.tmp.name.encode(), ctypes.byref(handle)
        )
        self.assertEqual(rc, pam_auth.PAM_SUCCESS)
        try:
            rc = self.lib.pam_authenticate(handle, pam_auth.PAM_SILENT)
        finally:
            self.lib.pam_end(handle, rc)
        return rc

    def test_without_pam_faillock_password_alone_decides(self) -> None:
        # Systems without pam_faillock.so: no bypass, and no lockout of good passwords.
        self.assertNotEqual(self._authenticate(False, "missing"), pam_auth.PAM_SUCCESS)
        self.assertEqual(self._authenticate(True, "missing"), pam_auth.PAM_SUCCESS)

    def test_wrong_password_never_succeeds_whatever_faillock_returns(self) -> None:
        # pam_unix is the only factor: no pam_faillock outcome may turn a failure into success.
        variants = ("pam_permit.so", "pam_deny.so", _MISSING_MODULE)
        for pre in ("pam_permit.so", _MISSING_MODULE):
            for fail in variants:
                for succ in variants:
                    with self.subTest(preauth=pre, authfail=fail, authsucc=succ):
                        rc = self._authenticate(False, {"preauth": pre, "authfail": fail, "authsucc": succ})
                        self.assertNotEqual(rc, pam_auth.PAM_SUCCESS)

    def test_locked_account_refused_before_password(self) -> None:
        # preauth failing (account locked) ends the stack even with the right password.
        for succ in ("pam_permit.so", _MISSING_MODULE):
            with self.subTest(authsucc=succ):
                rc = self._authenticate(True, {"preauth": "pam_deny.so", "authfail": "pam_permit.so", "authsucc": succ})
                self.assertNotEqual(rc, pam_auth.PAM_SUCCESS)

    def test_right_password_skips_authfail(self) -> None:
        # A success must not be recorded as a failure (authfail is jumped over).
        rc = self._authenticate(True, {"preauth": "pam_permit.so", "authfail": "pam_deny.so", "authsucc": "pam_permit.so"})
        self.assertEqual(rc, pam_auth.PAM_SUCCESS)

    @unittest.skipUnless(_module_installed("pam_faillock.so"), "pam_faillock.so not installed")
    def test_real_faillock_locks_out_after_failures_and_success_resets(self) -> None:
        # One failure, then success: the tally resets, so another failure does not lock.
        self.assertNotEqual(self._authenticate(False, "real"), pam_auth.PAM_SUCCESS)
        self.assertEqual(self._authenticate(True, "real"), pam_auth.PAM_SUCCESS)
        self.assertNotEqual(self._authenticate(False, "real"), pam_auth.PAM_SUCCESS)
        self.assertEqual(self._authenticate(True, "real"), pam_auth.PAM_SUCCESS)
        # deny=2 consecutive failures lock the account: the right password is then refused.
        self.assertNotEqual(self._authenticate(False, "real"), pam_auth.PAM_SUCCESS)
        self.assertNotEqual(self._authenticate(False, "real"), pam_auth.PAM_SUCCESS)
        self.assertNotEqual(self._authenticate(True, "real"), pam_auth.PAM_SUCCESS)


if __name__ == "__main__":
    unittest.main()
