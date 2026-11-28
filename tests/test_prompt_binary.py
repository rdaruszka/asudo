"""The native prompt binary's own hardening (Fix 1, Done-when 5 and 6).

* Fail closed: asudo-prompt must refuse to run, before reading anything, if it
  cannot make itself non-dumpable or disable core dumps. The real binary runs
  with an LD_PRELOAD shim that makes exactly one of those calls fail.
* No retained plaintext: the real prompt source is compiled into a harness that
  drives the real PromptHud on Qt's offscreen platform and scans its own memory
  for the typed password after submit, cancel, matched/close and destruction.
"""

import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROMPT_SRC = os.path.join(ROOT, "prompt", "asudo_prompt.cpp")
PROMPT_BIN = os.path.join(ROOT, "build", "asudo-prompt")
HARNESS_SRC = os.path.join(ROOT, "tests", "prompt_secret_harness.cpp")
SHIM_SRC = os.path.join(ROOT, "tests", "fail_syscalls_shim.c")
SECRET = "Zq7#pW9!xK"  # must match kSecret in the harness
ASTRAL_SECRET = "Zq7\U0001F600pW9\U00010348xK"  # must match kAstral in the harness


def _pkg_config(*args: str) -> list[str] | None:
    if not shutil.which("pkg-config"):
        return None
    res = subprocess.run(["pkg-config", *args], capture_output=True, text=True, check=False)
    return res.stdout.split() if res.returncode == 0 else None


@unittest.skipUnless(os.path.exists(PROMPT_BIN) and shutil.which("cc"), "needs build/asudo-prompt (make all) and a C compiler")
class TestPromptFailsClosed(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if os.path.getmtime(PROMPT_BIN) < os.path.getmtime(PROMPT_SRC):
            raise AssertionError("build/asudo-prompt is older than prompt/asudo_prompt.cpp; run `make all`")
        cls._tmp = tempfile.TemporaryDirectory()
        cls.shim = os.path.join(cls._tmp.name, "shim.so")
        subprocess.run(["cc", "-shared", "-fPIC", "-o", cls.shim, SHIM_SRC, "-ldl"], check=True)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def _run(self, fail: str | None) -> tuple[subprocess.Popen, str]:
        log = os.path.join(self._tmp.name, f"log-{fail}")
        if os.path.exists(log):
            os.unlink(log)
        env = {"PATH": "/usr/bin:/bin", "LD_PRELOAD": self.shim, "SHIM_LOG": log, "QT_QPA_PLATFORM": "offscreen"}
        if fail:
            env["SHIM_FAIL"] = fail
        # stdin stays open and empty: a prompt that carries on blocks waiting for its init line.
        proc = subprocess.Popen([PROMPT_BIN], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
        self.addCleanup(lambda: (proc.kill(), proc.wait(), proc.stdin.close(), proc.stdout.close()))
        return proc, log

    @staticmethod
    def _calls(log: str) -> list[str]:
        try:
            with open(log, encoding="utf-8") as f:
                return f.read().split()
        except FileNotFoundError:
            return []

    def test_control_both_protections_applied_then_waits_for_init(self) -> None:
        # Without this, the failure cases below could pass because the shim never took effect.
        proc, log = self._run(None)
        time.sleep(1.0)
        self.assertIsNone(proc.poll(), "prompt exited without any hardening call failing")
        self.assertEqual(self._calls(log), ["prctl", "setrlimit"])

    def test_exits_nonzero_without_reading_input_when_hardening_fails(self) -> None:
        for failing, expected_calls in (("prctl", ["prctl"]), ("setrlimit", ["prctl", "setrlimit"])):
            with self.subTest(failing=failing):
                proc, log = self._run(failing)
                try:
                    rc = proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.fail(f"prompt kept running after {failing} failed (it is waiting to take a password)")
                self.assertNotEqual(rc, 0)
                self.assertEqual(proc.stdout.read(), b"")
                self.assertEqual(self._calls(log), expected_calls)


_QT_FLAGS = _pkg_config("--cflags", "--libs", "Qt6Widgets", "Qt6Gui", "Qt6Core")


@unittest.skipUnless(_QT_FLAGS and shutil.which("g++"), "needs g++ and Qt6 development files")
class TestPasswordFieldRetainsNoPlaintext(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.harness = os.path.join(cls._tmp.name, "harness")
        subprocess.run(
            [
                "g++", "-std=c++20", "-fPIC", "-O1", "-w", f'-DASUDO_PROMPT_SRC="{PROMPT_SRC}"',
                HARNESS_SRC, "-o", cls.harness, *_QT_FLAGS, "-lLayerShellQtInterface",
            ],
            check=True,
            timeout=300,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def _run(self, scenario: str, *args: str) -> tuple[list[dict], dict]:
        env = {"PATH": "/usr/bin:/bin", "QT_QPA_PLATFORM": "offscreen", "LANG": "C.UTF-8", "HOME": self._tmp.name,
               "XDG_RUNTIME_DIR": self._tmp.name}
        res = subprocess.run([self.harness, scenario, *args], capture_output=True, env=env, timeout=60, check=False)
        self.assertEqual(res.returncode, 0, res.stderr.decode(errors="replace"))
        emitted = [json.loads(line) for line in res.stdout.decode().splitlines() if line]
        report = [l for l in res.stderr.decode(errors="replace").splitlines() if l.startswith("{")]
        self.assertTrue(report, res.stderr)
        return emitted, json.loads(report[-1])

    def test_no_copy_of_the_password_survives_any_exit_path(self) -> None:
        # The memory scan looks for UTF-8, UTF-16 and UTF-32 copies. The astral secret has
        # characters outside the BMP, which take surrogate pairs and their own decode paths.
        for secret, args in ((SECRET, ()), (ASTRAL_SECRET, ("astral",))):
            self._assert_no_copy_survives(secret, args)

    def _assert_no_copy_survives(self, secret: str, args: tuple[str, ...]) -> None:
        expected_emitted = {
            "submit": [{"type": "password", "value": secret}],
            "cancel": [{"type": "cancel"}],
            "matched": [],
            "close": [],
            "destroy": [],
        }
        for scenario, emitted_want in expected_emitted.items():
            with self.subTest(scenario, secret=secret):
                emitted, report = self._run(scenario, *args)
                self.assertEqual(emitted, emitted_want)
                # Control: while typed, the secret is in memory and the scan can see it.
                self.assertGreaterEqual(report["copies_before"], 1, "memory scan cannot see the live secret")
                self.assertEqual(report["copies_after"], 0, f"plaintext password still in memory after {scenario}")
                # The QLineEdit underneath (text and undo history) never held the real characters.
                self.assertFalse(report["control_leak_before"])
                self.assertFalse(report["control_leak_after"])

    def test_line_editing_produces_the_password_the_user_typed(self) -> None:
        # The secret buffer must still behave like a normal line edit: cursor movement,
        # selection, deletion and paste all apply to what is submitted.
        emitted, report = self._run("editing")
        self.assertEqual(
            [m.get("value") for m in emitted],
            ["Xb", "q", "Zcd", "abXY", "abcf", "new"],
        )
        self.assertTrue(all(m["type"] == "password" for m in emitted))
        self.assertFalse(report["control_leak"])

    def test_supplementary_plane_characters_are_edited_whole(self) -> None:
        # R2: an emoji is one character to the user. Editing must never split its surrogate
        # pair, which would submit a password the user did not type (or an invalid string).
        emitted, report = self._run("astral-editing")
        self.assertEqual(
            [m.get("value") for m in emitted],
            ["ab", "\U0001F601c", "\U0001F600m\U0001F601", "xZy", "a\U0001F600b", "k"],
        )
        self.assertTrue(all(m["type"] == "password" for m in emitted))
        self.assertFalse(report["control_leak"])


if __name__ == "__main__":
    unittest.main()
