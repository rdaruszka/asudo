"""Drives the real build/asudo-prompt against a minimal fake Wayland compositor.

The fake compositor speaks just enough of the core wire protocol (wl_display.get_registry,
wl_display.sync) to answer a registry roundtrip, advertising a chosen set of globals.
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
import unittest

from asudo.prompt_auth import NativePromptAuthorizer
from asudo.scope import CallerScope, PeerCreds, ScopeKey

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROMPT_BIN = os.path.join(ROOT, "build", "asudo-prompt")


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
