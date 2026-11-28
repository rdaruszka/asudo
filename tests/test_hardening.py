"""Process and build hardening for the prompt, fprint helper and daemon (Fix 1)."""

import json
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD = os.path.join(REPO, "build")
PROMPT_SRC = os.path.join(REPO, "prompt", "asudo_prompt.cpp")
QT_PKGS = ["Qt6Widgets", "Qt6Gui", "Qt6Core", "wayland-client"]


def _fresh_binary(name: str, *sources: str) -> str | None:
    """Path of a built binary, only if it is newer than its sources and the Makefile."""
    path = os.path.join(BUILD, name)
    if not os.path.isfile(path):
        return None
    built = os.path.getmtime(path)
    for src in (*sources, os.path.join(REPO, "Makefile")):
        if os.path.getmtime(os.path.join(REPO, src)) > built:
            return None
    return path


PROMPT_BIN = _fresh_binary("asudo-prompt", "prompt/asudo_prompt.cpp")
FPRINT_BIN = _fresh_binary("asudo-fprint", "prompt/asudo_fprint.cpp")


def _wait_until(pred, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(0.02)
    return pred()


def _same_uid_can_read_memory_maps(pid: int) -> bool:
    """A dumpable process's /proc files are readable by its own uid; a non-dumpable one's are not."""
    try:
        with open(f"/proc/{pid}/environ", "rb") as f:
            f.read(1)
        return True
    except PermissionError:
        return False


def _core_limit(pid: int) -> tuple[str, str] | None:
    with open(f"/proc/{pid}/limits", encoding="utf-8") as f:
        for line in f:
            if line.startswith("Max core file size"):
                soft, hard = line.split()[4:6]
                return soft, hard
    return None


class TestPromptProcessHardening(unittest.TestCase):
    @unittest.skipUnless(PROMPT_BIN, "build/asudo-prompt missing or stale; run make all")
    def test_prompt_is_non_dumpable_and_coreless_before_reading_input(self) -> None:
        # Blocked waiting for its init line; the password arrives later, so protection must already be on.
        proc = subprocess.Popen(
            [PROMPT_BIN],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env={"PATH": "/usr/bin:/bin"},
        )
        try:
            self.assertTrue(
                _wait_until(lambda: not _same_uid_can_read_memory_maps(proc.pid)),
                "same-uid process can still read asudo-prompt's /proc files (PR_SET_DUMPABLE not 0)",
            )
            self.assertEqual(_core_limit(proc.pid), ("0", "0"))
            self.assertIsNone(proc.poll(), "prompt should still be waiting for its init line")
        finally:
            proc.kill()
            proc.wait()
            proc.stdin.close()


class TestDaemonProcessHardening(unittest.TestCase):
    def test_daemon_main_marks_process_non_dumpable(self) -> None:
        base = next((b for b in (tempfile.gettempdir(), "/tmp") if len(b) <= 64), None)
        if base is None:
            self.skipTest("TMPDIR too long for an AF_UNIX socket path")
        with tempfile.TemporaryDirectory(dir=base) as tmp:
            sock_path = os.path.join(tmp, "asudo.sock")
            env = {k: v for k, v in os.environ.items() if k not in ("LISTEN_FDS", "LISTEN_PID")}
            env["PYTHONPATH"] = os.path.join(REPO, "src")
            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    "import sys; from asudo.daemon import main; raise SystemExit(main(sys.argv[1:]))",
                    "--socket",
                    sock_path,
                    "--idle-timeout",
                    "30",
                ],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                self.assertTrue(_wait_until(lambda: os.path.exists(sock_path)), "daemon never started listening")
                self.assertFalse(
                    _same_uid_can_read_memory_maps(proc.pid),
                    "asudo-daemon is still dumpable after startup",
                )
            finally:
                proc.terminate()
                proc.wait(timeout=10)


class TestServiceUnit(unittest.TestCase):
    def test_service_disables_core_dumps(self) -> None:
        section = None
        limits = []
        with open(os.path.join(REPO, "systemd", "asudo.service"), encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if line.startswith("[") and line.endswith("]"):
                    section = line[1:-1]
                elif section == "Service" and line.startswith("LimitCORE="):
                    limits.append(line.split("=", 1)[1].strip())
        self.assertTrue(limits, "no LimitCORE= in [Service]")
        self.assertEqual(limits[-1], "0")  # systemd: last assignment wins


HARDEN_COMPILE = ("-fPIE", "-fstack-protector-strong", "-D_FORTIFY_SOURCE=2")
HARDEN_LINK = ("-pie", "-Wl,-z,relro,-z,now")


@unittest.skipUnless(shutil.which("make"), "make not installed")
class TestMakefileHardening(unittest.TestCase):
    def _recipes(self, *make_args: str) -> dict[str, str]:
        out = subprocess.run(
            ["make", "-n", "-B", "-C", REPO, *make_args, "build/asudo-prompt", "build/asudo-fprint"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        recipes = {}
        for line in out.splitlines():
            m = re.search(r"-o (build/asudo-(?:prompt|fprint))(\s|$)", line)
            if m:
                recipes[m.group(1)] = line
        return recipes

    def _assert_hardened(self, recipes: dict[str, str]) -> None:
        self.assertEqual(set(recipes), {"build/asudo-prompt", "build/asudo-fprint"})
        for target, cmd in recipes.items():
            args = cmd.split()
            for flag in HARDEN_COMPILE + HARDEN_LINK:
                with self.subTest(target=target, flag=flag):
                    self.assertIn(flag, args)

    def test_binaries_are_built_with_hardening_flags(self) -> None:
        self._assert_hardened(self._recipes())

    def test_hardening_survives_packager_cxxflags(self) -> None:
        # Distro builds (e.g. makepkg) override CXXFLAGS; that must not silently drop hardening.
        self._assert_hardened(self._recipes("CXXFLAGS=-O2 -std=c++20 -fPIC"))


@unittest.skipUnless(shutil.which("make"), "make not installed")
class TestMakefileRebuildsOnFlagChange(unittest.TestCase):
    """R6: binaries built before a Makefile (flag) change must not be treated as up to date."""

    TARGETS = ("build/asudo-prompt", "build/asudo-fprint")

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = self._tmp.name
        os.mkdir(os.path.join(self.dir, "prompt"))
        os.mkdir(os.path.join(self.dir, "build"))
        shutil.copy(os.path.join(REPO, "Makefile"), self.dir)
        for src in ("asudo_prompt.cpp", "asudo_fprint.cpp"):
            shutil.copy(os.path.join(REPO, "prompt", src), os.path.join(self.dir, "prompt"))
        # Sources at t=1000, outputs built after them at t=2000.
        self._stamp("prompt/asudo_prompt.cpp", 1000)
        self._stamp("prompt/asudo_fprint.cpp", 1000)
        for out in ("build/asudo_fprint.moc", *self.TARGETS):
            open(os.path.join(self.dir, out), "w").close()
            self._stamp(out, 2000)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _stamp(self, rel: str, t: int) -> None:
        os.utime(os.path.join(self.dir, rel), (t, t))

    def _up_to_date(self, target: str) -> bool:
        r = subprocess.run(["make", "-q", "-C", self.dir, target], capture_output=True, text=True)
        self.assertIn(r.returncode, (0, 1), r.stderr)
        return r.returncode == 0

    def test_makefile_change_forces_rebuild(self) -> None:
        self._stamp("Makefile", 1000)
        for target in self.TARGETS:
            with self.subTest(target=target, makefile="older"):
                self.assertTrue(self._up_to_date(target), "control: outputs newer than every input")
        self._stamp("Makefile", 3000)
        for target in self.TARGETS:
            with self.subTest(target=target, makefile="newer"):
                self.assertFalse(self._up_to_date(target), "edited Makefile (e.g. new hardening flags) did not trigger a rebuild")


@unittest.skipUnless(shutil.which("readelf"), "readelf not installed")
class TestBuiltBinaryHardening(unittest.TestCase):
    def _check(self, path: str | None) -> None:
        if path is None:
            self.skipTest("binary missing or stale; run make all")
        out = subprocess.run(["readelf", "-h", "-l", "-d", "--dyn-syms", "-W", path], capture_output=True, text=True, check=True).stdout
        self.assertRegex(out, r"Type:\s+DYN", "not a PIE")
        self.assertIn("GNU_RELRO", out, "no RELRO segment")
        self.assertRegex(out, r"\(FLAGS\)\s+.*BIND_NOW|\(FLAGS_1\)\s+Flags:.*\bNOW\b", "not full RELRO (BIND_NOW)")
        self.assertIn("__stack_chk_fail", out, "no stack protector")

    def test_prompt_binary_is_hardened(self) -> None:
        self._check(PROMPT_BIN)

    def test_fprint_binary_is_hardened(self) -> None:
        self._check(FPRINT_BIN)


HARNESS = r"""
#define main asudo_prompt_main
#include "@SRC@"
#undef main
#include <csignal>
#include <fstream>
#include <iterator>
#include <sys/time.h>

static void onAlarm(int) {}

int main(int argc, char **argv) {
    std::ifstream in(argv[1], std::ios::binary);
    std::string raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (argc > 2 && std::string(argv[2]) == "eintr") {
        struct sigaction sa {};
        sa.sa_handler = onAlarm;
        sa.sa_flags = 0;  // no SA_RESTART: blocked writes return short or EINTR
        sigaction(SIGALRM, &sa, nullptr);
        struct itimerval it {};
        it.it_interval.tv_usec = 500;
        it.it_value.tv_usec = 500;
        setitimer(ITIMER_REAL, &it, nullptr);
    }
    QString pw = QString::fromUtf8(raw.data(), static_cast<qsizetype>(raw.size()));
    emitPassword(pw);
    struct itimerval off {};
    setitimer(ITIMER_REAL, &off, nullptr);
    return 0;
}
"""


def _qt_build_available() -> bool:
    if not shutil.which("g++") or not shutil.which("pkg-config"):
        return False
    return subprocess.run(["pkg-config", "--exists", *QT_PKGS], capture_output=True).returncode == 0


@unittest.skipUnless(_qt_build_available(), "g++/Qt6 development files not available")
class TestPromptPasswordLine(unittest.TestCase):
    """Drives the prompt's real password-emitting code and parses what the daemon would read."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        src = os.path.join(cls._tmp.name, "harness.cpp")
        with open(src, "w", encoding="utf-8") as f:
            f.write(HARNESS.replace("@SRC@", PROMPT_SRC))
        cls.harness = os.path.join(cls._tmp.name, "harness")
        cflags = subprocess.run(["pkg-config", "--cflags", *QT_PKGS], capture_output=True, text=True, check=True).stdout.split()
        libs = subprocess.run(["pkg-config", "--libs", *QT_PKGS], capture_output=True, text=True, check=True).stdout.split()
        r = subprocess.run(
            ["g++", "-O2", "-std=c++20", "-fPIC", *cflags, src, "-o", cls.harness, *libs, "-lLayerShellQtInterface"],
            capture_output=True,
            text=True,
        )
        if r.returncode != 0:
            cls._tmp.cleanup()
            raise unittest.SkipTest(f"could not build prompt harness: {r.stderr[-500:]}")

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def _emit(self, password: str, mode: str = "", slow_reader: bool = False) -> str:
        pw_file = os.path.join(self._tmp.name, "pw")
        with open(pw_file, "wb") as f:
            f.write(password.encode("utf-8"))
        proc = subprocess.Popen([self.harness, pw_file, mode], stdout=subprocess.PIPE)
        chunks = []
        while True:
            b = proc.stdout.read1(4096) if slow_reader else proc.stdout.read()
            if not b:
                break
            chunks.append(b)
            if slow_reader:
                time.sleep(0.001)
        proc.stdout.close()
        self.assertEqual(proc.wait(timeout=30), 0)
        return b"".join(chunks).decode("utf-8")

    def _assert_round_trip(self, password: str, **kw) -> None:
        out = self._emit(password, **kw)
        self.assertTrue(out.endswith("\n") and out.count("\n") == 1, "password message must be exactly one line")
        msg = json.loads(out)
        self.assertEqual(msg, {"type": "password", "value": password})

    def test_password_survives_json_round_trip(self) -> None:
        # The daemon json.loads each line; any password the user can type must arrive unchanged.
        tricky = [
            "correct horse",
            '"',
            "\\",
            '\\"',
            '"}\n{"type":"password","value":"injected',
            "".join(chr(c) for c in range(1, 0x20)),
            "\x7f",
            "pässwörd",
            "  ",
            "\U0001F511key",
            "日本語のパスワード",
            "\\u0041",
            "\x00mid\x00",
        ]
        rng = random.Random(1234)
        alphabet = [chr(c) for c in range(1, 0x80)] + ["é", "ß", "€", "\U0001F600", "‏"]
        tricky += ["".join(rng.choice(alphabet) for _ in range(rng.randint(1, 64))) for _ in range(40)]
        for pw in tricky:
            with self.subTest(pw=pw):
                self._assert_round_trip(pw)

    def test_large_password_line_is_complete_despite_signals_and_short_writes(self) -> None:
        # A line far larger than the pipe buffer, a slow reader, and a timer signal without SA_RESTART:
        # write() returns short counts and EINTR; the full line must still arrive.
        pw = ('a"\\\n\x01é' * 40000)[:200000]
        self._assert_round_trip(pw, mode="eintr", slow_reader=True)


if __name__ == "__main__":
    unittest.main()
