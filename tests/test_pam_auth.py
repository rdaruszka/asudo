import ctypes
import os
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

    def test_auth_stack_is_password_only(self) -> None:
        # The conversation answers one hidden prompt; pulling in another stack (fprintd, OTP,
        # system-auth/include) would make PAM block on or fail at non-password prompts.
        rules = [ln.split() for ln in self._read("pam/asudo").splitlines() if ln.strip() and not ln.startswith("#")]
        auth = [r for r in rules if r[0].lstrip("-") == "auth"]
        self.assertTrue(auth)
        for r in rules:
            self.assertNotIn(r[1], ("include", "substack"), r)
            self.assertNotIn("pam_fprintd.so", r)
        self.assertTrue(all(r[2] == "pam_unix.so" for r in auth), auth)
        self.assertTrue(any(r[0] == "account" for r in rules))

    def test_install_and_uninstall_manage_pam_service(self) -> None:
        self.assertIn('"${ROOT_DIR}/pam/asudo" /etc/pam.d/asudo', self._read("install.sh"))
        self.assertIn("/etc/pam.d/asudo", self._read("uninstall.sh"))
        self.assertEqual(pam_auth.DEFAULT_PAM_SERVICE, "asudo")


if __name__ == "__main__":
    unittest.main()
