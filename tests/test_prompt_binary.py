"""Tests for the compiled build/asudo-prompt binary (Fix 1 & Fix 2).

* Fail closed: asudo-prompt must refuse to run, before reading anything, if it
  cannot make itself non-dumpable or disable core dumps. The real binary runs
  with an LD_PRELOAD shim that makes exactly one of those calls fail.
* No retained plaintext: the real prompt source is compiled into a harness that
  drives the real PromptHud on Qt's offscreen platform and scans its own memory
  for the typed password after submit, cancel, matched/close and destruction.
* Layer-shell gate: drives the real build/asudo-prompt against a minimal fake
  Wayland compositor speaking wl_display.get_registry and wl_display.sync,
  verifying both WAYLAND_DISPLAY and WAYLAND_SOCKET handoff paths.
"""

import json
import os
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from asudo.prompt_auth import NativePromptAuthorizer
from asudo.scope import CallerScope, PeerCreds, ScopeKey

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


_QT_FLAGS = _pkg_config("--cflags", "--libs", "Qt6Widgets", "Qt6Gui", "Qt6Core", "wayland-client")


@unittest.skipUnless(_QT_FLAGS and shutil.which("g++"), "needs g++ and Qt6/wayland-client development files")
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


def _wl_string(s: str) -> bytes:
    raw = s.encode() + b"\0"
    pad = (-len(raw)) % 4
    return struct.pack("=I", len(raw)) + raw + b"\0" * pad


def _wl_msg(obj: int, opcode: int, payload: bytes) -> bytes:
    return struct.pack("=II", obj, ((8 + len(payload)) << 16) | opcode) + payload


class FakeCompositor:
    """Accepts Wayland clients and answers registry roundtrips with ``globals_``."""

    def __init__(self, runtime_dir: str, globals_: list[str]) -> None:
        self.globals = globals_
        self.registry_requests = 0
        self.connections = 0
        self.path = os.path.join(runtime_dir, "wl-fake")
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(self.path)
        self.sock.listen(8)
        self.sock.settimeout(0.2)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2)
        self.sock.close()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self._client, args=(conn,), daemon=True).start()

    def _client(self, conn: socket.socket) -> None:
        buf = b""
        conn.settimeout(5)
        try:
            while not self._stop.is_set():
                try:
                    chunk = conn.recv(4096)
                except socket.timeout:
                    return
                if not chunk:
                    return
                buf += chunk
                while len(buf) >= 8:
                    obj, word = struct.unpack("=II", buf[:8])
                    size, opcode = word >> 16, word & 0xFFFF
                    if size < 8 or len(buf) < size:
                        break
                    args, buf = buf[8:size], buf[size:]
                    if obj != 1:
                        continue
                    (new_id,) = struct.unpack("=I", args[:4])
                    if opcode == 1:  # wl_display.get_registry
                        self.registry_requests += 1
                        out = b""
                        for name, iface in enumerate(self.globals, start=1):
                            out += _wl_msg(new_id, 0, struct.pack("=I", name) + _wl_string(iface) + struct.pack("=I", 1))
                        conn.sendall(out)
                    elif opcode == 0:  # wl_display.sync -> wl_callback.done + delete_id
                        conn.sendall(_wl_msg(new_id, 0, struct.pack("=I", 1)) + _wl_msg(1, 1, struct.pack("=I", new_id)))
        except OSError:
            pass
        finally:
            conn.close()


@unittest.skipUnless(os.access(PROMPT_BIN, os.X_OK), "build/asudo-prompt not built (run make all)")
class TestPromptBinaryLayerShellGate(unittest.TestCase):
    def setUp(self) -> None:
        # AF_UNIX paths are limited to ~108 bytes, so keep the runtime dir short.
        self.runtime_dir = tempfile.mkdtemp(prefix="asudo-wl-", dir="/tmp" if os.path.isdir("/tmp") else None)
        os.chmod(self.runtime_dir, stat.S_IRWXU)
        self.addCleanup(shutil.rmtree, self.runtime_dir, True)
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": self.runtime_dir,
            "LANG": "C.UTF-8",
            "XDG_RUNTIME_DIR": self.runtime_dir,
            "WAYLAND_DISPLAY": "wl-fake",
            "QT_QPA_PLATFORM": "wayland",
        }

    def _compositor(self, globals_: list[str]) -> FakeCompositor:
        comp = FakeCompositor(self.runtime_dir, globals_)
        self.addCleanup(comp.close)
        return comp

    def test_exits_nonzero_without_showing_when_layer_shell_missing(self) -> None:
        comp = self._compositor(["wl_compositor", "wl_shm", "wl_seat", "xdg_wm_base"])
        init = {"type": "init", "thread": "t", "command": "id", "reason": "r", "fprint": True}
        proc = subprocess.run(
            [PROMPT_BIN],
            input=(json.dumps(init) + "\n").encode(),
            capture_output=True,
            env=self.env,
            timeout=10,
        )
        self.assertGreaterEqual(comp.registry_requests, 1, "prompt never probed the compositor")
        # A clean, deliberate non-zero exit (not a Qt abort from a half-working platform plugin).
        self.assertGreater(proc.returncode, 0, proc.stderr)
        self.assertNotIn(b"shown", proc.stdout)
        self.assertNotIn(b"password", proc.stdout)

    def test_wayland_socket_fd_probes_layer_shell_on_single_connection(self) -> None:
        # Fix 1 passes a pre-connected socket via WAYLAND_SOCKET (with WAYLAND_DISPLAY unset).
        # Probing zwlr_layer_shell_v1 must reuse Qt's connection instead of consuming the fd early.
        comp = self._compositor(["wl_compositor", "wl_shm", "wl_seat", "xdg_wm_base"])
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.connect(comp.path)
        fd = client.detach()
        try:
            env = {k: v for k, v in self.env.items() if k != "WAYLAND_DISPLAY"}
            env["WAYLAND_SOCKET"] = str(fd)
            init = {"type": "init", "thread": "t", "command": "id", "reason": "r", "fprint": True}
            proc = subprocess.run(
                [PROMPT_BIN],
                input=(json.dumps(init) + "\n").encode(),
                capture_output=True,
                env=env,
                pass_fds=(fd,),
                timeout=10,
            )
        finally:
            os.close(fd)
        self.assertEqual(comp.connections, 1, "expected exactly one pre-connected WAYLAND_SOCKET connection")
        self.assertGreaterEqual(comp.registry_requests, 1, "prompt never probed the compositor")
        self.assertGreater(proc.returncode, 0, proc.stderr)
        self.assertNotIn(b"shown", proc.stdout)
        self.assertNotIn(b"password", proc.stdout)

    def test_authorizer_falls_back_to_polkit_and_never_arms_fprint(self) -> None:
        self._compositor(["wl_compositor", "wl_shm", "wl_seat", "xdg_wm_base"])
        marker = os.path.join(self.runtime_dir, "fprint-armed")
        helper = os.path.join(self.runtime_dir, "fp.py")
        with open(helper, "w", encoding="utf-8") as f:
            f.write(f"#!{sys.executable}\nopen({marker!r}, 'w').close()\n")
        os.chmod(helper, stat.S_IRWXU)

        class Fallback:
            called = 0

            def authorize(self, *a, **kw) -> bool:
                Fallback.called += 1
                return True

            def cancel(self, cid: str) -> None:
                pass

        auth = NativePromptAuthorizer(
            prompt_bin=PROMPT_BIN,
            fprint_helper_bin=helper,
            fprintd_verify_bin=None,
            fallback=Fallback(),
            admin_check=lambda u, uid: True,
            password_verifier=lambda u, pw: False,
            env_finder=lambda uid, pid: dict(self.env),
            fprint_checker=lambda u: True,
            session_checker=lambda uid, pid: True,
        )
        scope = CallerScope(
            creds=PeerCreds(pid=os.getpid(), uid=os.getuid(), gid=os.getgid()),
            caller_starttime=1,
            username="alice",
            key=ScopeKey(os.getuid(), 1, 1, "t"),
            label="T",
            harness="claude",
        )
        self.assertTrue(auth.authorize(scope, "id", "/tmp", "r"))
        self.assertEqual(Fallback.called, 1)
        self.assertFalse(os.path.exists(marker))


if __name__ == "__main__":
    unittest.main()
