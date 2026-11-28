"""Tests for notification bounds, disconnect cleanup, env truncation, SQLite fd
identity, zombie peers and CLI handling of early daemon rejection."""

import base64
import gc
import io
import os
import select
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import warnings
from contextlib import redirect_stderr
from unittest import mock

from asudo import notify as notify_mod
from asudo import t3_threads
from asudo.cli import main as cli_main
from asudo.notify import MAX_PENDING_NOTIFICATIONS, DesktopNotifier
from asudo.protocol import encode_message
from asudo.runner import ProcessGroup, run_command_streaming
from asudo.scope import (
    MAX_ENVIRON_BYTES,
    close_peer_creds,
    get_peer_creds,
    peer_still_alive,
    read_proc_info,
)


def _proc_state(pid: int) -> str | None:
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[0]
    except (OSError, IndexError):
        return None


def _wait_gone(pid: int, timeout: float = 5.0) -> bool:
    """True once pid no longer exists or is a zombie awaiting its reaper."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _proc_state(pid) in (None, "Z", "X"):
            return True
        time.sleep(0.02)
    return False


def _kill_quietly(pid: int) -> None:
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass


class TestNotifyBounds(unittest.TestCase):
    def setUp(self) -> None:
        self.procs: list[subprocess.Popen] = []
        real_popen = subprocess.Popen

        def spawn_sleeper(*args, **kwargs):
            kwargs.pop("preexec_fn", None)
            kwargs.pop("env", None)
            p = real_popen(["/bin/sleep", "30"], **kwargs)
            self.procs.append(p)
            return p

        patches = [
            mock.patch("asudo.notify.os.path.exists", return_value=True),
            mock.patch("asudo.notify.subprocess.Popen", side_effect=spawn_sleeper),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self._cleanup_procs)

    def _cleanup_procs(self) -> None:
        for p in self.procs:
            if p.poll() is None:
                p.kill()
                p.wait()

    def _notify(self, notifier: DesktopNotifier) -> None:
        notifier.notify_cached_exec(os.getuid(), os.getgid(), "lbl", "cmd", 10)

    def test_saturated_notifier_skips_toasts(self) -> None:
        notifier = DesktopNotifier(binary="/bin/true")
        for _ in range(MAX_PENDING_NOTIFICATIONS + 3):
            self._notify(notifier)
        self.assertEqual(len(self.procs), MAX_PENDING_NOTIFICATIONS)

    def test_hung_notify_send_is_killed_and_slot_released(self) -> None:
        notifier = DesktopNotifier(binary="/bin/true")
        with mock.patch.object(notify_mod, "NOTIFY_TIMEOUT", 0.2):
            for _ in range(MAX_PENDING_NOTIFICATIONS):
                self._notify(notifier)
            deadline = time.monotonic() + 5.0
            while any(p.returncode is None for p in self.procs) and time.monotonic() < deadline:
                time.sleep(0.02)
        self.assertTrue(all(p.returncode is not None for p in self.procs), "hung notify-send not reaped")
        self.assertEqual(self.procs[0].returncode, -signal.SIGTERM)
        # Slots are free again once the reapers finish.
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if notifier._slots.acquire(blocking=False):
                notifier._slots.release()
                break
            time.sleep(0.02)
        before = len(self.procs)
        self._notify(notifier)
        self.assertEqual(len(self.procs), before + 1)

    def test_thread_exhaustion_does_not_raise_or_leak(self) -> None:
        notifier = DesktopNotifier(binary="/bin/true")
        with mock.patch("asudo.notify.threading.Thread.start", side_effect=RuntimeError("can't start new thread")):
            for _ in range(MAX_PENDING_NOTIFICATIONS + 2):
                self._notify(notifier)  # must not raise
        # Each child was killed and reaped synchronously, and its slot released.
        self.assertEqual(len(self.procs), MAX_PENDING_NOTIFICATIONS + 2)
        self.assertTrue(all(p.returncode == -signal.SIGKILL for p in self.procs))

    def test_popen_failure_releases_slot(self) -> None:
        notifier = DesktopNotifier(binary="/bin/true")
        with mock.patch("asudo.notify.subprocess.Popen", side_effect=OSError("EAGAIN")):
            for _ in range(MAX_PENDING_NOTIFICATIONS + 2):
                self._notify(notifier)
        self._notify(notifier)
        self.assertEqual(len(self.procs), 1)

    def _unkillable_popen(self, wait_calls: list[int]):
        """A notify-send child that never dies (e.g. stuck in D state): every
        wait times out and terminate/kill have no effect."""
        created: list[object] = []

        class Unkillable:
            def __init__(self, idx: int) -> None:
                self.idx = idx
                self.pid = 999999

            def wait(self, timeout=None):
                wait_calls[self.idx] += 1
                raise subprocess.TimeoutExpired("notify-send", timeout)

            def terminate(self):
                pass

            def kill(self):
                pass

            def poll(self):
                return None

        def factory(*_a, **_k):
            wait_calls.append(0)
            p = Unkillable(len(created))
            created.append(p)
            return p

        return created, factory

    def test_unreapable_child_keeps_its_slot_after_reaper_gives_up(self) -> None:
        # R1: a reaper whose final wait times out must not free the slot, or
        # hung notify-send children grow without bound across notifications.
        notifier = DesktopNotifier(binary="/bin/true")
        wait_calls: list[int] = []
        created, factory = self._unkillable_popen(wait_calls)
        with mock.patch.object(notify_mod, "NOTIFY_TIMEOUT", 0.05), \
                mock.patch("asudo.notify.subprocess.Popen", side_effect=factory):
            for _ in range(MAX_PENDING_NOTIFICATIONS):
                self._notify(notifier)
            # Wait until every reaper has exhausted its wait/terminate/kill ladder.
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and not (
                    len(wait_calls) == MAX_PENDING_NOTIFICATIONS and all(c >= 3 for c in wait_calls)):
                time.sleep(0.02)
            self.assertTrue(all(c >= 3 for c in wait_calls), "reapers did not finish escalation")
            time.sleep(0.2)  # let any (wrong) post-wait release happen
            for _ in range(3):
                self._notify(notifier)
        self.assertEqual(len(created), MAX_PENDING_NOTIFICATIONS,
                         "slot released for a child that was never reaped")

    def test_unreapable_child_after_thread_failure_keeps_its_slot(self) -> None:
        # R1: same rule on the synchronous fallback when no reaper thread starts.
        notifier = DesktopNotifier(binary="/bin/true")
        wait_calls: list[int] = []
        created, factory = self._unkillable_popen(wait_calls)
        with mock.patch("asudo.notify.subprocess.Popen", side_effect=factory), \
                mock.patch("asudo.notify.threading.Thread.start",
                           side_effect=RuntimeError("can't start new thread")):
            for _ in range(MAX_PENDING_NOTIFICATIONS + 3):
                self._notify(notifier)  # must not raise
        self.assertEqual(len(created), MAX_PENDING_NOTIFICATIONS,
                         "slot released for a child that was never reaped")


class TestRunnerDisconnectCleanup(unittest.TestCase):
    def test_escaped_descendant_holding_stdout_does_not_pin_after_disconnect(self) -> None:
        # The setsid'd grandchild leaves the process group (so killpg cannot
        # reach it) but inherits stdout; it must not keep the stream open.
        script = 'setsid sh -c \'echo "$$"; exec sleep 30\' & sleep 30'
        sent: list[dict] = []
        escaped: list[int] = []

        def send_fn(msg):
            sent.append(msg)
            if msg.get("type") == "stdout" and not escaped:
                escaped.append(int(base64.b64decode(msg["data"]).split()[0]))

        def recv_fn():
            deadline = time.monotonic() + 5.0
            while not escaped and time.monotonic() < deadline:
                time.sleep(0.02)
            return None  # client vanished

        start = time.monotonic()
        try:
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always", ResourceWarning)
                code = run_command_streaming(["/bin/sh", "-c", script], "/", {"PATH": "/usr/bin:/bin"},
                                             send_fn, recv_fn, initial_stdin_eof=True)
                elapsed = time.monotonic() - start
                gc.collect()
        finally:
            for pid in escaped:
                _kill_quietly(pid)
        self.assertTrue(escaped, "grandchild pid not received")
        self.assertLess(elapsed, 6.0)
        self.assertEqual(code, 128 + signal.SIGTERM)
        # stdout/stderr pipes are closed explicitly, not left for the GC.
        unclosed = [str(w.message) for w in caught if issubclass(w.category, ResourceWarning)]
        self.assertEqual(unclosed, [])

    def test_terminate_kills_descendants_after_leader_exits(self) -> None:
        # Leader exits at once; its same-group child ignores SIGTERM and must
        # still be SIGKILLed via the (still reserved) PGID.
        proc = subprocess.Popen(
            ["/bin/sh", "-c", "trap '' TERM; sleep 30 & echo $!; exit 0"],
            stdout=subprocess.PIPE,
            start_new_session=True,
        )
        child = int(proc.stdout.readline())
        proc.stdout.close()
        try:
            group = ProcessGroup(proc)
            deadline = time.monotonic() + 5.0
            while _proc_state(proc.pid) != "Z" and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertEqual(_proc_state(proc.pid), "Z")
            group.terminate(grace=0.5)
            self.assertTrue(group.reaped)
            self.assertTrue(_wait_gone(child), "descendant survived terminate()")
        finally:
            _kill_quietly(child)
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    def test_terminate_preserves_sigterm_grace_for_descendants_when_leader_exits_fast(self) -> None:
        # When a wrapper leader (e.g. sh -c) exits immediately on SIGTERM,
        # surviving descendants must still get the remaining grace period before SIGKILL.
        with tempfile.TemporaryDirectory() as td:
            marker = os.path.join(td, "cleaned")
            script = (
                f'python3 -c \'import signal, sys, time; '
                f'signal.signal(signal.SIGTERM, lambda *_: (time.sleep(0.25), open("{marker}", "w").write("ok"), sys.exit(0))); '
                f'print("ready", flush=True); time.sleep(30)\' & wait'
            )
            ready = threading.Event()

            def send_fn(msg):
                if msg.get("type") == "stdout" and b"ready" in base64.b64decode(msg["data"]):
                    ready.set()

            def recv_fn():
                ready.wait(timeout=5.0)
                return None

            run_command_streaming(
                ["/bin/sh", "-c", script],
                "/",
                {"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
                send_fn,
                recv_fn,
                initial_stdin_eof=True,
            )
            self.assertTrue(ready.is_set(), "child did not start")
            self.assertTrue(
                os.path.exists(marker),
                "descendant was SIGKILLed before completing SIGTERM cleanup within grace period",
            )

    def test_concurrent_reap_does_not_preempt_terminate_sigkill(self) -> None:
        # R2: the client vanishes, terminate() SIGTERMs the group; the leader
        # dies (closing stdout) so the streaming thread proceeds to reap() while
        # terminate() is still between SIGTERM and SIGKILL. A same-group
        # descendant that ignores SIGTERM must still be SIGKILLed.
        script = ('sh -c "trap \\"\\" TERM; exec sleep 30" </dev/null >/dev/null 2>&1 & '
                  'echo $!; exec sleep 30')
        descendant: list[int] = []

        def send_fn(msg):
            if msg.get("type") == "stdout" and not descendant:
                descendant.append(int(base64.b64decode(msg["data"]).split()[0]))

        def recv_fn():
            deadline = time.monotonic() + 5.0
            while not descendant and time.monotonic() < deadline:
                time.sleep(0.02)
            time.sleep(0.1)  # let the descendant install its SIGTERM ignore
            return None

        real_signal = ProcessGroup.signal

        def slow_kill(self, sig):
            # Widen the scheduling window between the leader's exit and SIGKILL.
            if sig == signal.SIGKILL:
                time.sleep(0.5)
            real_signal(self, sig)

        try:
            with mock.patch.object(ProcessGroup, "signal", slow_kill):
                run_command_streaming(["/bin/sh", "-c", script], "/", {"PATH": "/usr/bin:/bin"},
                                      send_fn, recv_fn, initial_stdin_eof=True)
            self.assertTrue(descendant, "descendant pid not received")
            self.assertTrue(_wait_gone(descendant[0], 3.0),
                            "reap() let the leader go before terminate() sent SIGKILL")
        finally:
            for pid in descendant:
                _kill_quietly(pid)

    def test_reap_timeout_is_honoured_while_terminate_is_in_flight(self) -> None:
        # R2: a bounded reap() must not block for the whole terminate() sequence.
        proc = subprocess.Popen(["/bin/sh", "-c", "exec sleep 30"], start_new_session=True)
        group = ProcessGroup(proc)
        real_signal = ProcessGroup.signal
        in_kill_window = threading.Event()

        def slow_kill(self, sig):
            if sig == signal.SIGKILL:
                in_kill_window.set()
                time.sleep(1.0)
            real_signal(self, sig)

        try:
            with mock.patch.object(ProcessGroup, "signal", slow_kill):
                t = threading.Thread(target=group.terminate, kwargs={"grace": 0.1})
                t.start()
                self.assertTrue(in_kill_window.wait(3.0))
                start = time.monotonic()
                self.assertIsNone(group.reap(0.1))
                self.assertLess(time.monotonic() - start, 0.6)
                self.assertFalse(group.reaped)
                t.join(5.0)
            self.assertTrue(group.reaped)
            self.assertEqual(proc.returncode, -signal.SIGTERM)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


class TestEnvironTruncation(unittest.TestCase):
    def _read(self, payload: bytes):
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, "42"))
            with open(os.path.join(root, "42", "stat"), "w") as f:
                f.write("42 (x) S 1 42 42 " + " ".join(["0"] * 15) + " 777\n")
            with open(os.path.join(root, "42", "environ"), "wb") as f:
                f.write(payload)
            return read_proc_info(42, proc_root=root)

    def test_entry_cut_by_cap_is_discarded(self) -> None:
        head = b"EARLY=1\x00"
        tail = b"T3CODE_THREAD_ID=other-thread-id-that-is-cut\x00"
        pad_len = MAX_ENVIRON_BYTES - len(head) - len(b"PAD=\x00") - 20
        payload = head + b"PAD=" + b"a" * pad_len + b"\x00" + tail
        self.assertGreater(len(payload), MAX_ENVIRON_BYTES)
        info = self._read(payload)
        self.assertEqual(info.environ.get("EARLY"), "1")
        self.assertIn("PAD", info.environ)
        self.assertNotIn("T3CODE_THREAD_ID", info.environ)

    def test_single_entry_over_cap_yields_nothing(self) -> None:
        info = self._read(b"T3CODE_THREAD_ID=" + b"x" * MAX_ENVIRON_BYTES + b"\x00")
        self.assertEqual(info.environ, {})

    def test_entry_ending_exactly_at_cap_is_kept(self) -> None:
        tail = b"T3CODE_THREAD_ID=t1\x00"
        pad_len = MAX_ENVIRON_BYTES - len(tail) - len(b"PAD=\x00")
        payload = b"PAD=" + b"a" * pad_len + b"\x00" + tail + b"MORE=1\x00"
        info = self._read(payload)
        self.assertEqual(info.environ.get("T3CODE_THREAD_ID"), "t1")
        self.assertNotIn("MORE", info.environ)

    def test_unterminated_last_entry_under_cap_is_kept(self) -> None:
        # Only a read that hit the cap can have cut an entry; a short environ
        # whose last entry lacks its NUL (e.g. rewritten in place) is complete.
        info = self._read(b"EARLY=1\x00T3CODE_THREAD_ID=t1")
        self.assertEqual(info.environ.get("EARLY"), "1")
        self.assertEqual(info.environ.get("T3CODE_THREAD_ID"), "t1")


class TestSqliteFdIdentity(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = self._make_db("real.sqlite", "Real Title")
        self.other = self._make_db("other.sqlite", "Other Title")

    def _make_db(self, name: str, title: str) -> str:
        path = os.path.join(self.tmp.name, name)
        conn = sqlite3.connect(path)
        conn.execute("CREATE TABLE orchestration_v2_projection_threads (thread_id TEXT, title TEXT, payload_json TEXT)")
        conn.execute("INSERT INTO orchestration_v2_projection_threads VALUES ('t1', ?, '{}')", (title,))
        conn.commit()
        conn.close()
        return path

    def test_matching_fd_identity_resolves(self) -> None:
        fd = t3_threads._open_db_checked(self.db, os.getuid())
        try:
            st = os.fstat(fd)
            title = t3_threads._lookup_title(f"/proc/self/fd/{fd}", "t1", 4, (st.st_dev, st.st_ino))
        finally:
            os.close(fd)
        self.assertEqual(title, "Real Title")

    def test_sqlite_opening_a_different_file_is_rejected(self) -> None:
        # Verified fd is real.sqlite, but SQLite ends up opening other.sqlite.
        executed: list[str] = []
        real_connect = sqlite3.connect

        def traced_connect(*args, **kwargs):
            conn = real_connect(*args, **kwargs)
            conn.set_trace_callback(executed.append)
            return conn

        fd = t3_threads._open_db_checked(self.db, os.getuid())
        try:
            st = os.fstat(fd)
            with mock.patch("asudo.t3_threads.sqlite3.connect", side_effect=traced_connect):
                title = t3_threads._lookup_title(self.other, "t1", 4, (st.st_dev, st.st_ino))
                self.assertEqual(executed, [], "SQL ran before the fd identity check")
                self.assertEqual(
                    t3_threads._lookup_title(f"/proc/self/fd/{fd}", "t1", 4, (st.st_dev, st.st_ino)),
                    "Real Title")
        finally:
            os.close(fd)
        self.assertIsNone(title)
        self.assertTrue(executed)  # the trace hook does see SQL on the verified file

    def test_sqlite_opening_no_file_is_rejected(self) -> None:
        # If SQLite opens no descriptor at all (here: an in-memory database that
        # would answer the query), nothing proves it read the verified file.
        real_connect = sqlite3.connect

        def memory_connect(*args, **kwargs):
            conn = real_connect(":memory:")
            conn.execute("CREATE TABLE orchestration_v2_projection_threads (thread_id TEXT, title TEXT, payload_json TEXT)")
            conn.execute("INSERT INTO orchestration_v2_projection_threads VALUES ('t1', 'Spoofed', '{}')")
            return conn

        fd = t3_threads._open_db_checked(self.db, os.getuid())
        try:
            st = os.fstat(fd)
            with mock.patch("asudo.t3_threads.sqlite3.connect", side_effect=memory_connect):
                title = t3_threads._lookup_title(f"/proc/self/fd/{fd}", "t1", 4, (st.st_dev, st.st_ino))
        finally:
            os.close(fd)
        self.assertIsNone(title)

    def test_helper_end_to_end_still_resolves(self) -> None:
        self.assertEqual(t3_threads.resolve_root_thread_title(os.getuid(), "t1", db_path=self.db, timeout=10.0),
                         "Real Title")


class TestZombiePeer(unittest.TestCase):
    def test_unreaped_zombie_peer_is_dead(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "s")
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(path)
            server.listen(1)
            child = subprocess.Popen(
                [sys.executable, "-c",
                 "import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); sys.stdin.read()",
                 path],
                stdin=subprocess.PIPE,
            )
            conn, _ = server.accept()
            creds = get_peer_creds(conn)
            try:
                if creds.pidfd < 0:
                    self.skipTest("SO_PEERPIDFD unavailable on this kernel")
                self.assertTrue(peer_still_alive(creds))
                os.kill(child.pid, signal.SIGKILL)
                deadline = time.monotonic() + 5.0
                while _proc_state(child.pid) != "Z" and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertEqual(_proc_state(child.pid), "Z")
                self.assertFalse(peer_still_alive(creds))
            finally:
                close_peer_creds(creds)
                child.stdin.close()
                child.kill()
                child.wait()
                conn.close()
                server.close()


class TestCliEarlyRejection(unittest.TestCase):
    def test_send_failure_still_prints_daemon_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "asudo.sock")
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(path)
            server.listen(1)

            def reject():
                conn, _ = server.accept()
                conn.sendall(encode_message({"type": "error", "message": "Too many concurrent requests", "code": 1}))
                conn.close()

            t = threading.Thread(target=reject, daemon=True)
            t.start()
            err = io.StringIO()
            with mock.patch("asudo.cli.send_message", side_effect=BrokenPipeError(32, "Broken pipe")), \
                    mock.patch("asudo.cli._prefetch_stdin", return_value=(b"", True)), \
                    redirect_stderr(err):
                code = cli_main(["--socket", path, "--", "/bin/true"])
            t.join(5.0)
            server.close()
        self.assertEqual(code, 1)
        self.assertIn("Too many concurrent requests", err.getvalue())

    def test_real_over_limit_rejection_with_unsent_request(self) -> None:
        # Server closes without reading a large request: the send may hit
        # EPIPE/ECONNRESET, but the queued error frame must still be shown.
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "asudo.sock")
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(path)
            server.listen(1)
            accepted = threading.Event()

            def reject():
                conn, _ = server.accept()
                conn.sendall(encode_message({"type": "error", "message": "Too many concurrent requests", "code": 1}))
                conn.close()
                accepted.set()

            t = threading.Thread(target=reject, daemon=True)
            t.start()
            real_send = __import__("asudo.cli", fromlist=["send_message"]).send_message

            def delayed_send(sock, msg):
                accepted.wait(5.0)
                real_send(sock, msg)

            err = io.StringIO()
            big = b"x" * 65536
            with mock.patch("asudo.cli.send_message", side_effect=delayed_send), \
                    mock.patch("asudo.cli._prefetch_stdin", return_value=(big, False)), \
                    redirect_stderr(err):
                code = cli_main(["--socket", path, "--", "/bin/true"])
            t.join(5.0)
            server.close()
        self.assertEqual(code, 1)
        self.assertIn("Too many concurrent requests", err.getvalue())

    def test_reset_while_reading_reply_is_a_clean_error(self) -> None:
        # R3: the daemon closes with our request unread and sends nothing, so
        # the read gets ECONNRESET; the CLI must report it, not raise.
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "asudo.sock")
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(path)
            server.listen(1)

            def drop():
                conn, _ = server.accept()
                select.select([conn], [], [], 5.0)  # request is queued, unread
                conn.close()

            t = threading.Thread(target=drop, daemon=True)
            t.start()
            err = io.StringIO()
            with mock.patch("asudo.cli._prefetch_stdin", return_value=(b"", True)), \
                    redirect_stderr(err):
                code = cli_main(["--socket", path, "--", "/bin/true"])
            t.join(5.0)
            server.close()
        self.assertEqual(code, 1)
        self.assertIn("asudo:", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())


if __name__ == "__main__":
    unittest.main()
