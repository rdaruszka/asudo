"""Tests for pre-auth surface restriction and daemon robustness hardening."""

import contextlib
import errno
import json
import os
import resource
import select
import shutil
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from asudo import daemon as daemon_mod
from asudo import scope as scope_mod
from asudo import t3_threads
from asudo.daemon import AsudoDaemon
from asudo.leases import LeaseStore
from asudo.notify import DesktopNotifier
from asudo.protocol import ProtocolError, encode_message, recv_message
from asudo.runner import ProcessGroup, run_command_streaming
from asudo.scope import (
    MAX_ENVIRON_BYTES,
    CallerScope,
    PeerCreds,
    ProcInfo,
    ScopeKey,
    close_peer_creds,
    get_peer_creds,
    is_anchor_alive,
    peer_still_alive,
    read_proc_info,
)

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


class BlockingAuthorizer:
    def __init__(self) -> None:
        self.release = threading.Event()
        self.entered = threading.Event()
        self.cancelled: list[str] = []
        self.calls = 0

    def authorize(
        self, scope, command_display, cwd, reason, cancellation_id=None, stdin_preview=None, grant_scope=""
    ) -> bool:
        self.calls += 1
        self.entered.set()
        self.release.wait(5.0)
        return True

    def cancel(self, cancellation_id: str) -> None:
        self.cancelled.append(cancellation_id)
        self.release.set()


class NullNotifier:
    def notify_cached_exec(self, *args, **kwargs) -> None:
        pass


class DaemonHarness(unittest.TestCase):
    admin = True
    max_clients = 32
    peer_creds_fn = staticmethod(get_peer_creds)

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.sock_path = os.path.join(self.tmpdir.name, "asudo.sock")
        self.authorizer = BlockingAuthorizer()
        self.authorizer.release.set()
        self.scope_calls: list[str] = []

        def fake_scope(creds: PeerCreds, cwd: str) -> CallerScope:
            self.scope_calls.append(cwd)
            return CallerScope(
                creds=creds,
                caller_starttime=1,
                username="testuser",
                key=ScopeKey(creds.uid, 999, 1, "thread-x"),
                label="demo",
                harness="codex",
            )

        self.daemon = AsudoDaemon(
            socket_path=self.sock_path,
            idle_timeout=0,
            authorizer=self.authorizer,
            notifier=NullNotifier(),
            leases=LeaseStore(ttl=300, max_ttl=900, alive_check=lambda p, s: True),
            scope_resolver=fake_scope,
            admin_check=lambda username, uid: self.admin,
            max_clients=self.max_clients,
            peer_creds_fn=type(self).peer_creds_fn,
        )
        self.thread = threading.Thread(target=self.daemon.serve_forever, daemon=True)
        self.thread.start()
        for _ in range(100):
            if os.path.exists(self.sock_path):
                break
            time.sleep(0.02)

    def tearDown(self) -> None:
        self.authorizer.release.set()
        self.daemon.stop()
        self.thread.join(timeout=3.0)
        self.tmpdir.cleanup()

    def connect(self) -> socket.socket:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5.0)
        s.connect(self.sock_path)
        return s

    def request(self, s: socket.socket, **req) -> None:
        msg = {"op": "exec", "argv": ["/bin/true"], "cwd": "/", "stdin_eof": True}
        msg.update(req)
        s.sendall(encode_message(msg))

    def drain(self, s: socket.socket) -> list[dict]:
        """Read messages until a terminal one (exit/error/status/revoked) or EOF."""
        stream = s.makefile("rb")
        msgs = []
        while True:
            msg = recv_message(stream)
            if msg is None:
                return msgs
            msgs.append(msg)
            if msg["type"] in ("exit", "error", "status", "revoked"):
                return msgs

    @staticmethod
    def stdout_of(msgs: list[dict]) -> bytes:
        import base64
        return b"".join(base64.b64decode(m["data"]) for m in msgs
                        if m["type"] == "stdout")


class TestAdminGate(DaemonHarness):
    admin = False

    def test_non_admin_rejected_before_cwd_probe_and_scope(self) -> None:
        with mock.patch("asudo.daemon.os.path.isdir", side_effect=AssertionError("cwd probed")) as isdir:
            s = self.connect()
            self.request(s, cwd="/root/secret")
            reply = recv_message(s.makefile("rb"))
            s.close()
        self.assertEqual(reply["type"], "error")
        self.assertIn("admin", reply["message"])
        self.assertEqual(self.scope_calls, [])
        isdir.assert_not_called()
        self.assertEqual(self.authorizer.calls, 0)

    def test_non_admin_status_and_revoke_do_not_resolve_scope(self) -> None:
        # Scope resolution walks /proc and parses the caller's T3 SQLite DB;
        # it must sit behind the admin gate for every op, not only exec.
        for op in ("status", "revoke", "revoke-all"):
            with self.subTest(op=op):
                s = self.connect()
                self.request(s, op=op)
                msgs = self.drain(s)
                s.close()
                self.assertEqual(msgs[-1]["type"], "error")
                self.assertIn("admin", msgs[-1]["message"])
        self.assertEqual(self.scope_calls, [])


class TestSocketAndLimits(DaemonHarness):
    max_clients = 1

    def test_socket_mode_is_0660(self) -> None:
        self.assertEqual(stat.S_IMODE(os.stat(self.sock_path).st_mode), 0o660)

    def test_concurrency_limit_rejects_excess_clients(self) -> None:
        self.authorizer.release.clear()
        first = self.connect()
        self.request(first)
        self.assertTrue(self.authorizer.entered.wait(3.0))
        second = self.connect()
        reply = recv_message(second.makefile("rb"))
        self.assertEqual(reply["type"], "error")
        self.assertIn("Too many", reply["message"])
        second.close()
        self.authorizer.release.set()
        first.close()

    def test_concurrency_slot_is_released_after_each_client(self) -> None:
        # A leaked counter (rejected or finished clients never decremented)
        # would lock everyone out once max_clients requests had been seen.
        for _ in range(4):
            s = self.connect()
            self.request(s, once=True)
            msgs = self.drain(s)
            s.close()
            self.assertEqual(msgs[-1], {"type": "exit", "code": 0})
            time.sleep(0.05)  # let the handler thread finish and release its slot

    def test_initial_read_timeout_drops_silent_client(self) -> None:
        with mock.patch.object(daemon_mod, "INITIAL_READ_TIMEOUT", 0.2):
            s = self.connect()
            start = time.monotonic()
            data = s.recv(1)
            elapsed = time.monotonic() - start
            s.close()
        self.assertEqual(data, b"")
        self.assertLess(elapsed, 3.0)

    def test_initial_read_timeout_not_applied_after_first_frame(self) -> None:
        # A silent client during a slow prompt or long command is normal;
        # the short pre-request timeout must not leak into later reads.
        self.authorizer.release.clear()
        with mock.patch.object(daemon_mod, "INITIAL_READ_TIMEOUT", 0.2):
            s = self.connect()
            self.request(s, once=True, argv=["/bin/sh", "-c", "sleep 0.8; echo done"])
            threading.Timer(0.6, self.authorizer.release.set).start()
            msgs = self.drain(s)
            s.close()
        self.assertEqual(msgs[-1], {"type": "exit", "code": 0})
        self.assertEqual(self.stdout_of(msgs), b"done\n")

    def test_scope_locks_pruned_after_requests(self) -> None:
        for _ in range(3):
            s = self.connect()
            self.request(s, once=True)
            stream = s.makefile("rb")
            while True:
                msg = recv_message(stream)
                if msg is None or msg["type"] in ("exit", "error"):
                    break
            s.close()
        deadline = time.monotonic() + 2.0
        while self.daemon._scope_locks and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual(self.daemon._scope_locks, {})


class TestScopeSerialization(DaemonHarness):
    def test_parallel_same_scope_requests_prompt_once(self) -> None:
        # Pruning the lock map must never drop a lock that another handler
        # is still waiting on, or parallel first-run commands get two prompts.
        self.authorizer.release.clear()
        results: list[list[dict]] = []

        def client() -> None:
            s = self.connect()
            self.request(s)
            results.append(self.drain(s))
            s.close()

        threads = [threading.Thread(target=client) for _ in range(3)]
        for t in threads:
            t.start()
        self.assertTrue(self.authorizer.entered.wait(3.0))
        time.sleep(0.3)  # let the other handlers queue on the scope lock
        self.authorizer.release.set()
        for t in threads:
            t.join(10.0)
        self.assertEqual(len(results), 3)
        for msgs in results:
            self.assertEqual(msgs[-1], {"type": "exit", "code": 0})
        self.assertEqual(self.authorizer.calls, 1)
        self.assertEqual(self.daemon._scope_locks, {})


class TestDisconnectWatch(DaemonHarness):
    def test_bytes_during_auth_do_not_spin_and_disconnect_cancels(self) -> None:
        self.authorizer.release.clear()
        s = self.connect()
        self.request(s, once=True)
        stream = s.makefile("rb")
        self.assertEqual(recv_message(stream)["type"], "auth_required")
        self.assertTrue(self.authorizer.entered.wait(3.0))
        s.sendall(b'{"type":"stdin","data":"aGk="}\n')
        cpu_before = resource.getrusage(resource.RUSAGE_SELF)
        time.sleep(1.0)
        cpu_after = resource.getrusage(resource.RUSAGE_SELF)
        used = (cpu_after.ru_utime - cpu_before.ru_utime) + (cpu_after.ru_stime - cpu_before.ru_stime)
        self.assertLess(used, 0.5, f"watcher burned {used:.2f}s CPU in 1s")
        self.assertEqual(self.authorizer.cancelled, [])
        stream.close()
        s.close()
        deadline = time.monotonic() + 3.0
        while not self.authorizer.cancelled and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual(len(self.authorizer.cancelled), 1)

    def test_stdin_sent_during_auth_reaches_command(self) -> None:
        # The watcher must only observe the socket, never consume bytes the
        # client pipes in while the prompt is up.
        self.authorizer.release.clear()
        s = self.connect()
        self.request(s, once=True, argv=["/bin/cat"], stdin_eof=False)
        stream = s.makefile("rb")
        self.assertEqual(recv_message(stream)["type"], "auth_required")
        self.assertTrue(self.authorizer.entered.wait(3.0))
        s.sendall(encode_message({"type": "stdin", "data": "aGVsbG8K"}))  # "hello\n"
        s.sendall(encode_message({"type": "stdin_eof"}))
        time.sleep(0.4)
        self.authorizer.release.set()
        msgs = []
        while True:
            msg = recv_message(stream)
            if msg is None:
                break
            msgs.append(msg)
            if msg["type"] in ("exit", "error"):
                break
        s.close()
        self.assertEqual(msgs[-1], {"type": "exit", "code": 0})
        self.assertEqual(self.stdout_of(msgs), b"hello\n")
        self.assertEqual(self.authorizer.cancelled, [])


@contextlib.contextmanager
def fds_above_fd_setsize(test: unittest.TestCase, min_fd: int = 1100):
    """Fill the fd table so the next fds allocated are > FD_SETSIZE (1024).

    select.select() raises ValueError for such fds; a busy daemon reaches them.
    """
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    need = min_fd + 256
    if hard != resource.RLIM_INFINITY and hard < need:
        test.skipTest(f"RLIMIT_NOFILE hard limit {hard} too low")
    resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, need), hard))
    fds: list[int] = []
    try:
        while True:
            fd = os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
            fds.append(fd)
            if fd >= min_fd:
                break
        yield
    finally:
        for fd in fds:
            os.close(fd)
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


class TestInitialFrameDeadline(DaemonHarness):
    def test_slow_trickle_client_dropped_at_absolute_deadline(self) -> None:
        # A per-recv() timeout is reset by every byte; a client sending one byte
        # per 50ms without ever finishing the frame must still be cut off.
        with mock.patch.object(daemon_mod, "INITIAL_READ_TIMEOUT", 0.4):
            s = self.connect()
            start = time.monotonic()
            dropped_at = None
            payload = b'{"op":"exec","argv":["/bin/true"],"cwd":"/","pad":"' + b"a" * 200
            for b in payload:
                try:
                    s.send(bytes([b]))
                except OSError:
                    dropped_at = time.monotonic() - start
                    break
                r, _, _ = select.select([s], [], [], 0.05)
                try:
                    closed = bool(r) and s.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT) == b""
                except ConnectionResetError:
                    closed = True  # the daemon closed with our unread bytes queued
                if closed:
                    dropped_at = time.monotonic() - start
                    break
            s.close()
        self.assertIsNotNone(dropped_at, "trickling client was never disconnected")
        self.assertLess(dropped_at, 2.0)
        self.assertEqual(self.scope_calls, [])

    def test_bytes_pipelined_after_first_frame_reach_command(self) -> None:
        # Frame + stdin + stdin_eof in a single write: the deadline reader must
        # not drop what was buffered past the first newline.
        s = self.connect()
        s.sendall(encode_message({"op": "exec", "argv": ["/bin/cat"], "cwd": "/", "stdin_eof": False, "once": True})
                  + encode_message({"type": "stdin", "data": "cGlwZWxpbmVkCg=="})  # "pipelined\n"
                  + encode_message({"type": "stdin_eof"}))
        msgs = self.drain(s)
        s.close()
        self.assertEqual(msgs[-1], {"type": "exit", "code": 0})
        self.assertEqual(self.stdout_of(msgs), b"pipelined\n")


class _PidfdFailingSock:
    """Socket proxy whose SO_PEERPIDFD getsockopt fails with a chosen errno (kernel boundary)."""

    def __init__(self, real: socket.socket, err: int) -> None:
        self._real = real
        self._err = err

    def getsockopt(self, level, opt, *args):
        if opt == scope_mod.SO_PEERPIDFD:
            raise OSError(self._err, os.strerror(self._err))
        return self._real.getsockopt(level, opt, *args)


class TestPeerCredsFallback(unittest.TestCase):
    def setUp(self) -> None:
        if scope_mod.SO_PEERPIDFD is None:
            self.skipTest("Linux-only")
        self.a, self.b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)

    def tearDown(self) -> None:
        self.a.close()
        self.b.close()

    def test_old_kernel_falls_back_to_peercred(self) -> None:
        for err in (errno.ENOPROTOOPT, errno.EOPNOTSUPP):
            with self.subTest(err=errno.errorcode[err]):
                creds = get_peer_creds(_PidfdFailingSock(self.a, err))
                self.assertEqual((creds.pid, creds.uid, creds.gid, creds.pidfd),
                                 (os.getpid(), os.getuid(), os.getgid(), -1))
                self.assertTrue(peer_still_alive(creds))

    def test_other_pidfd_failures_reject_peer(self) -> None:
        # Peer already gone or fd exhaustion must not silently degrade to the
        # PID-reuse-prone SO_PEERCRED pid.
        for err in (errno.ESRCH, errno.EMFILE, errno.EINVAL):
            with self.subTest(err=errno.errorcode[err]):
                with self.assertRaises(OSError) as ctx:
                    get_peer_creds(_PidfdFailingSock(self.a, err))
                self.assertEqual(ctx.exception.errno, err)


def _creds_with_pidfd_errno(err: int):
    return lambda conn: get_peer_creds(_PidfdFailingSock(conn, err))


class TestDaemonPeerCredsOldKernel(DaemonHarness):
    peer_creds_fn = staticmethod(_creds_with_pidfd_errno(errno.ENOPROTOOPT))

    def test_request_served_without_so_peerpidfd(self) -> None:
        s = self.connect()
        self.request(s, once=True, argv=["/bin/echo", "ok"])
        msgs = self.drain(s)
        s.close()
        self.assertEqual(msgs[-1], {"type": "exit", "code": 0})
        self.assertEqual(self.stdout_of(msgs), b"ok\n")


class TestDaemonPeerCredsVanishedPeer(DaemonHarness):
    peer_creds_fn = staticmethod(_creds_with_pidfd_errno(errno.ESRCH))

    def test_peer_rejected_and_daemon_keeps_serving(self) -> None:
        for _ in range(2):
            s = self.connect()
            self.request(s, once=True)
            try:
                msgs = self.drain(s)
            except ConnectionResetError:  # closed with the unread request pending
                msgs = []
            s.close()
            self.assertFalse(any(m["type"] == "exit" for m in msgs), msgs)
        self.assertEqual(self.scope_calls, [])
        self.assertEqual(self.authorizer.calls, 0)
        self.assertTrue(self.thread.is_alive())


class TestHighFdDaemon(DaemonHarness):
    def test_auth_watch_works_with_fd_above_fd_setsize(self) -> None:
        self.authorizer.release.clear()
        with fds_above_fd_setsize(self):
            s = self.connect()
            self.request(s, once=True, argv=["/bin/echo", "hi"])
            threading.Timer(0.5, self.authorizer.release.set).start()
            msgs = self.drain(s)
            s.close()
        self.assertEqual(msgs[-1], {"type": "exit", "code": 0})
        self.assertEqual(self.stdout_of(msgs), b"hi\n")
        self.assertEqual(self.authorizer.cancelled, [])


class TestAcceptAndSystemd(unittest.TestCase):
    def test_transient_accept_errors_do_not_crash(self) -> None:
        d = AsudoDaemon(socket_path="/nonexistent/sock", idle_timeout=0, authorizer=BlockingAuthorizer(),
                        notifier=NullNotifier(), admin_check=lambda u, i: True)
        calls = {"n": 0}

        class FakeSock:
            def settimeout(self, _t):
                pass

            def accept(self):
                calls["n"] += 1
                if calls["n"] <= 2:
                    raise OSError(errno.EMFILE, "Too many open files")
                d.stop()
                raise socket.timeout()

            def close(self):
                pass

        with mock.patch.object(d, "_acquire_listen_socket", return_value=(FakeSock(), True)):
            d.serve_forever()
        self.assertEqual(calls["n"], 3)

    def test_systemd_listen_fd_adopted_without_dup(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(os.path.join(tmp.name, "s"))
        listener.listen(1)
        saved = None
        try:
            saved = os.dup(3)
        except OSError:
            saved = None
        try:
            os.dup2(listener.fileno(), 3, inheritable=True)
            before = set(os.listdir("/proc/self/fd"))
            d = AsudoDaemon(socket_path="/nonexistent/sock", authorizer=BlockingAuthorizer(),
                            notifier=NullNotifier())
            with mock.patch.dict(os.environ, {"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "1"}):
                sock, from_systemd = d._acquire_listen_socket()
            after = set(os.listdir("/proc/self/fd"))
            self.assertTrue(from_systemd)
            self.assertEqual(sock.fileno(), 3)
            self.assertFalse(os.get_inheritable(3))
            self.assertEqual(sock.family, socket.AF_UNIX)
            self.assertEqual(after - before, set())
            sock.detach()
        finally:
            if saved is not None:
                os.dup2(saved, 3, inheritable=False)
                os.close(saved)
            else:
                try:
                    os.close(3)
                except OSError:
                    pass
            listener.close()
            tmp.cleanup()


class TestScopeHardening(unittest.TestCase):
    def test_environ_read_is_capped(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, "42"))
            with open(os.path.join(root, "42", "stat"), "w") as f:
                f.write("42 (x) S 1 42 42 " + " ".join(["0"] * 15) + " 777\n")
            filler = b"PAD=" + b"a" * (MAX_ENVIRON_BYTES + 10) + b"\x00"
            with open(os.path.join(root, "42", "environ"), "wb") as f:
                f.write(b"EARLY=1\x00" + filler + b"T3CODE_THREAD_ID=late\x00")
            info = read_proc_info(42, proc_root=root)
        self.assertIsNotNone(info)
        self.assertEqual(info.environ.get("EARLY"), "1")
        self.assertNotIn("T3CODE_THREAD_ID", info.environ)
        self.assertEqual(info.state, "S")

    def test_zombie_anchor_is_dead_and_drops_lease(self) -> None:
        # An exited-but-unreaped anchor keeps its PID and starttime in /proc;
        # it must not keep a lease alive.
        live = subprocess.Popen(["/bin/sleep", "30"])
        dead = subprocess.Popen(["/bin/true"])
        try:
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                info = read_proc_info(dead.pid)
                if info is not None and info.state == "Z":
                    break
                time.sleep(0.02)
            dead_info = read_proc_info(dead.pid)
            live_info = read_proc_info(live.pid)
            self.assertIsNotNone(dead_info)
            self.assertEqual(dead_info.state, "Z")
            self.assertTrue(is_anchor_alive(live.pid, live_info.starttime))
            self.assertFalse(is_anchor_alive(live.pid, live_info.starttime + 1))
            self.assertFalse(is_anchor_alive(dead.pid, dead_info.starttime))

            store = LeaseStore(ttl=300, max_ttl=900)
            live_key = ScopeKey(os.getuid(), live.pid, live_info.starttime, "live")
            dead_key = ScopeKey(os.getuid(), dead.pid, dead_info.starttime, "dead")
            store.grant(live_key, "live")
            store.grant(dead_key, "dead")
            self.assertIsNotNone(store.check_and_touch(live_key))
            self.assertIsNone(store.check_and_touch(dead_key))
        finally:
            live.kill()
            live.wait()
            dead.wait()

    def test_peer_pidfd_tracks_peer_liveness(self) -> None:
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
                self.assertEqual(creds.pid, child.pid)
                self.assertEqual(creds.uid, os.getuid())
                if creds.pidfd < 0:
                    self.skipTest("SO_PEERPIDFD unavailable on this kernel")
                self.assertTrue(peer_still_alive(creds))
                child.kill()
                child.wait()
                self.assertFalse(peer_still_alive(creds))
            finally:
                close_peer_creds(creds)
                child.stdin.close()
                if child.poll() is None:
                    child.kill()
                    child.wait()
                conn.close()
                server.close()


class TestNotifyReaping(unittest.TestCase):
    def test_notify_send_child_is_reaped(self) -> None:
        procs = []
        real_popen = subprocess.Popen

        def capture(*args, **kwargs):
            kwargs.pop("preexec_fn", None)
            p = real_popen(["/bin/true"], **{k: v for k, v in kwargs.items() if k != "env"})
            procs.append(p)
            return p

        notifier = DesktopNotifier(binary="/bin/true")
        with mock.patch("asudo.notify.os.path.exists", return_value=True), \
                mock.patch("asudo.notify.subprocess.Popen", side_effect=capture):
            notifier.notify_cached_exec(os.getuid(), os.getgid(), "lbl", "cmd", 10)
        self.assertEqual(len(procs), 1)
        deadline = time.monotonic() + 3.0
        while procs[0].returncode is None and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual(procs[0].returncode, 0)


class TestRunnerHardening(unittest.TestCase):
    def _run(self, argv, msgs, timeout=10.0):
        it = iter(msgs)
        sent = []

        def recv_fn():
            item = next(it, None)
            if callable(item):
                return item()
            return item

        start = time.monotonic()
        code = run_command_streaming(argv, "/", {"PATH": "/usr/bin:/bin"}, sent.append, recv_fn,
                                     initial_stdin_eof=False)
        return code, time.monotonic() - start, sent

    def test_disconnect_after_stdin_eof_terminates_command(self) -> None:
        def later_disconnect():
            time.sleep(0.3)
            return None

        code, elapsed, _ = self._run(["/bin/sleep", "30"], [{"type": "stdin_eof"}, later_disconnect])
        self.assertLess(elapsed, 5.0)
        self.assertEqual(code, 128 + signal.SIGTERM)

    def test_signal_after_stdin_eof_is_forwarded(self) -> None:
        def later_sigint():
            time.sleep(0.3)
            return {"type": "signal", "signal": "SIGINT"}

        block = threading.Event()
        code, elapsed, _ = self._run(
            ["/bin/sleep", "30"],
            [{"type": "stdin_eof"}, later_sigint, lambda: (block.wait(10), None)[1]],
        )
        block.set()
        self.assertLess(elapsed, 5.0)
        self.assertEqual(code, 128 + signal.SIGINT)

    def test_protocol_error_in_stdin_pump_terminates_command(self) -> None:
        def bad():
            raise ProtocolError("garbage")

        code, elapsed, _ = self._run(["/bin/sleep", "30"], [bad])
        self.assertLess(elapsed, 5.0)
        self.assertEqual(code, 128 + signal.SIGTERM)

    def test_runs_with_fds_above_fd_setsize(self) -> None:
        block = threading.Event()
        try:
            with fds_above_fd_setsize(self):
                code, elapsed, sent = self._run(["/bin/sh", "-c", "echo hi"],
                                                [{"type": "stdin_eof"}, lambda: (block.wait(10), None)[1]])
        finally:
            block.set()
        self.assertEqual(code, 0)
        import base64
        out = b"".join(base64.b64decode(m["data"]) for m in sent if m.get("type") == "stdout")
        self.assertEqual(out, b"hi\n")

    def test_no_killpg_after_reap(self) -> None:
        proc = subprocess.Popen(["/bin/true"], start_new_session=True)
        group = ProcessGroup(proc)
        self.assertEqual(group.reap(5.0), 0)
        with mock.patch("asudo.runner.os.killpg") as killpg:
            group.signal(signal.SIGTERM)
            group.terminate()
        killpg.assert_not_called()


class TestT3Isolation(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "statev2.sqlite")
        conn = sqlite3.connect(self.db)
        conn.execute("CREATE TABLE orchestration_v2_projection_threads (thread_id TEXT, title TEXT, payload_json TEXT)")
        conn.execute("INSERT INTO orchestration_v2_projection_threads VALUES ('t1', 'Title One', ?)",
                     (json.dumps({}),))
        conn.commit()
        conn.close()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_lookup_runs_in_child_process(self) -> None:
        with mock.patch("asudo.t3_threads._lookup_title", side_effect=AssertionError("parsed in-process")):
            title = t3_threads.resolve_root_thread_title(os.getuid(), "t1", db_path=self.db)
        self.assertEqual(title, "Title One")

    def test_lookup_works_with_fds_above_fd_setsize(self) -> None:
        with fds_above_fd_setsize(self):
            title = t3_threads.resolve_root_thread_title(os.getuid(), "t1", db_path=self.db)
        self.assertEqual(title, "Title One")

    def test_symlink_rejected(self) -> None:
        link = os.path.join(self.tmp.name, "link.sqlite")
        os.symlink(self.db, link)
        self.assertIsNone(t3_threads.resolve_root_thread_title(os.getuid(), "t1", db_path=link))

    def test_wrong_owner_rejected(self) -> None:
        self.assertIsNone(t3_threads.resolve_root_thread_title(os.getuid() + 1, "t1", db_path=self.db))
        self.assertIsNone(t3_threads._open_db_checked(self.db, os.getuid() + 1))

    def test_non_regular_file_rejected(self) -> None:
        fifo = os.path.join(self.tmp.name, "fifo")
        os.mkfifo(fifo)
        self.assertIsNone(t3_threads._open_db_checked(fifo, os.getuid()))

    def test_hung_helper_is_killed_within_default_timeout(self) -> None:
        # Simulate a helper wedged on a hostile DB: the daemon thread must get
        # control back within the 0.5-1.0s budget and the child must be gone.
        pid_file = os.path.join(self.tmp.name, "helper.pid")
        hang = ("import os, sys, time; open(%r, 'w').write(str(os.getpid())); "
                "sys.stdout.flush(); time.sleep(30)" % pid_file)
        start = time.monotonic()
        with mock.patch.object(t3_threads, "_HELPER_CODE", hang):
            title = t3_threads.resolve_root_thread_title(os.getuid(), "t1", db_path=self.db)
        elapsed = time.monotonic() - start
        self.assertIsNone(title)
        self.assertGreaterEqual(elapsed, 0.5)
        self.assertLess(elapsed, 1.5)
        with open(pid_file) as f:
            helper_pid = int(f.read())
        with self.assertRaises(ProcessLookupError):  # killed and reaped, not a zombie
            os.kill(helper_pid, 0)

    def test_helper_drops_to_caller_uid_and_gid_when_root(self) -> None:
        # Popen is the process boundary; capture what the child would run as.
        seen = {}

        def fake_popen(argv, **kwargs):
            seen.update(kwargs)
            raise OSError("captured")

        with mock.patch("asudo.t3_threads.os.geteuid", return_value=0), \
                mock.patch("asudo.t3_threads.subprocess.Popen", side_effect=fake_popen):
            self.assertIsNone(t3_threads.resolve_root_thread_title(1234, "t1", db_path=self.db, gid=5678))
        self.assertEqual(seen.get("user"), 1234)
        self.assertEqual(seen.get("group"), 5678)
        self.assertEqual(seen.get("extra_groups"), [5678])

        seen.clear()
        me = os.getuid()
        import pwd
        expected_gid = pwd.getpwuid(me).pw_gid
        with mock.patch("asudo.t3_threads.os.geteuid", return_value=0), \
                mock.patch("asudo.t3_threads.subprocess.Popen", side_effect=fake_popen):
            t3_threads.resolve_root_thread_title(me, "t1", db_path=self.db)
        self.assertEqual((seen.get("user"), seen.get("group"), seen.get("extra_groups")),
                         (me, expected_gid, [expected_gid]))

    def test_progress_handler_aborts_runaway_query(self) -> None:
        # Run in a child so a missing step limit fails the test instead of hanging the suite.
        evil = os.path.join(self.tmp.name, "evil.sqlite")
        conn = sqlite3.connect(evil)
        conn.execute(
            "CREATE VIEW orchestration_v2_projection_threads AS "
            "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r) "
            "SELECT CAST(n AS TEXT) AS thread_id, 'x' AS title, '{}' AS payload_json FROM r WHERE n < 0"
        )
        conn.commit()
        conn.close()
        code = ("import sys; sys.path.insert(0, sys.argv[1]); from asudo import t3_threads; "
                "import os; st = os.stat(sys.argv[2]); "
                "print(repr(t3_threads._lookup_title(sys.argv[2], 't1', 4, (st.st_dev, st.st_ino))))")
        try:
            out = subprocess.run([sys.executable, "-I", "-c", code, os.path.join(REPO, "src"), evil],
                                 capture_output=True, text=True, timeout=10.0)
        except subprocess.TimeoutExpired:
            self.fail("runaway recursive view was not aborted by the SQLite step limit")
        self.assertEqual(out.stdout.strip(), "None", out.stderr)


class TestPackaging(unittest.TestCase):
    def _read(self, rel: str) -> str:
        with open(os.path.join(REPO, rel), encoding="utf-8") as f:
            return f.read()

    def test_socket_unit_restricted(self) -> None:
        unit = self._read("systemd/asudo.socket")
        self.assertIn("SocketMode=0660", unit)
        self.assertIn("SocketGroup=wheel", unit)
        self.assertNotIn("0666", unit)

    def test_daemon_entrypoint_runs_isolated(self) -> None:
        src = self._read("bin/asudo-daemon")
        self.assertEqual(src.splitlines()[0], "#!/usr/bin/python3 -I")

    _PROBE = r"""
import json, os, sys
script, fake_file, lib_present = sys.argv[1], sys.argv[2], sys.argv[3] == "1"
probed = []
real_isdir, real_realpath = os.path.isdir, os.path.realpath
def isdir(p):
    probed.append(os.path.normpath(p))
    if os.path.normpath(p).startswith("/usr/local/lib/asudo"):
        return lib_present
    return real_isdir(p)
os.path.isdir = isdir
os.path.realpath = lambda p, *a, **k: fake_file if p == fake_file else real_realpath(p, *a, **k)
g = {"__name__": "asudo_daemon_probe", "__file__": fake_file}
try:
    exec(compile(open(script).read(), script, "exec"), g)
    result = "imported"
except SystemExit as e:
    result = "exit"
except ImportError:
    result = "importerror"
print(json.dumps({"result": result, "probed": probed, "path0": os.path.normpath(sys.path[0])}))
"""

    def _probe_entrypoint(self, fake_file: str, lib_present: bool) -> dict:
        out = subprocess.run(
            [sys.executable, "-I", "-c", self._PROBE, os.path.join(REPO, "bin", "asudo-daemon"),
             fake_file, "1" if lib_present else "0"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        return json.loads(out.stdout.strip().splitlines()[-1])

    def test_installed_daemon_never_probes_usr_local_src(self) -> None:
        # /usr/local/libexec/../src == /usr/local/src, which may be writable by
        # a non-root group; the installed root daemon must not import from it.
        installed = "/usr/local/libexec/asudo-daemon"
        missing = self._probe_entrypoint(installed, lib_present=False)
        self.assertEqual(missing["result"], "exit")
        self.assertFalse([p for p in missing["probed"] if p.startswith("/usr/local/src")], missing)

        present = self._probe_entrypoint(installed, lib_present=True)
        self.assertEqual(present["path0"], "/usr/local/lib/asudo")
        self.assertFalse([p for p in present["probed"] if p.startswith("/usr/local/src")], present)

    def test_dev_checkout_prefers_install_lib_then_falls_back_to_src(self) -> None:
        dev = os.path.join(REPO, "bin", "asudo-daemon")
        self.assertEqual(self._probe_entrypoint(dev, lib_present=True)["path0"], "/usr/local/lib/asudo")
        fallback = self._probe_entrypoint(dev, lib_present=False)
        self.assertEqual(fallback["result"], "imported")
        self.assertEqual(fallback["path0"], os.path.join(REPO, "src"))

    def test_makefile_builds_into_requested_build_dir(self) -> None:
        # install.sh installs from $BUILD_DIR; if the Makefile ignored BUILD it
        # would install nothing (or a stale build/ binary).
        with tempfile.TemporaryDirectory() as out:
            res = subprocess.run(["make", "-n", "-B", "-C", REPO, f"BUILD={out}", "all"],
                                 capture_output=True, text=True, timeout=30)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn(f"-o {out}/asudo-prompt", res.stdout)
            self.assertIn(f"-o {out}/asudo-fprint", res.stdout)
            self.assertNotIn(" build/", res.stdout)

    def test_install_does_not_use_prebuilt_build_dir(self) -> None:
        script = self._read("install.sh")
        self.assertNotIn("${ROOT_DIR}/build/", script)
        self.assertIn('BUILD="${BUILD_DIR}"', script)


class TestInstallSocketRestart(unittest.TestCase):
    """Run install.sh as fake root (user namespace) with every external command stubbed."""

    STUB = """#!/bin/sh
echo "$(basename "$0") $*" >> "$ASUDO_TEST_LOG"
case "$(basename "$0")" in
  mktemp) echo "$ASUDO_TEST_BUILD" ;;
  systemctl) [ "$1" = is-active ] && exit "$ASUDO_TEST_ACTIVE" ;;
  systemd-run) while [ "${1#--}" != "$1" ]; do shift; done; exec "$@" ;;
esac
exit 0
"""

    def _run_install(self, service_active: bool) -> list[str]:
        unshare = shutil.which("unshare")
        if not unshare or subprocess.run([unshare, "-r", "true"], capture_output=True).returncode != 0:
            self.skipTest("unprivileged user namespaces unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            stubs = os.path.join(tmp, "bin")
            os.mkdir(stubs)
            for name in ("mktemp", "make", "rm", "install", "systemctl", "systemd-run", "sleep", "basename"):
                path = os.path.join(stubs, name)
                with open(path, "w") as f:
                    f.write(self.STUB)
                os.chmod(path, 0o755)
            os.remove(os.path.join(stubs, "basename"))
            for real in ("dirname", "basename"):
                os.symlink(subprocess.check_output(["sh", "-c", f"command -v {real}"], text=True).strip(),
                           os.path.join(stubs, real))
            log = os.path.join(tmp, "log")
            env = {"PATH": stubs, "ASUDO_TEST_LOG": log, "ASUDO_TEST_BUILD": os.path.join(tmp, "build"),
                   "ASUDO_TEST_ACTIVE": "0" if service_active else "3"}
            res = subprocess.run([unshare, "-r", "/bin/bash", os.path.join(REPO, "install.sh")],
                                 env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            with open(log) as f:
                return [line.strip() for line in f]

    def test_upgrade_with_running_service_restarts_socket_after_stop(self) -> None:
        calls = self._run_install(service_active=True)
        self.assertIn("systemctl restart asudo.socket", calls)
        self.assertIn("systemctl stop asudo.service", calls)
        self.assertLess(calls.index("systemctl stop asudo.service"),
                        calls.index("systemctl restart asudo.socket"), calls)
        # The stop/restart must be deferred to a transient unit, not run inline
        # in the (possibly asudo-hosted) installer.
        self.assertLess(next(i for i, c in enumerate(calls) if c.startswith("systemd-run")),
                        calls.index("systemctl stop asudo.service"), calls)

    def test_install_without_running_service_restarts_socket(self) -> None:
        calls = self._run_install(service_active=False)
        self.assertIn("systemctl restart asudo.socket", calls)
        self.assertNotIn("systemctl stop asudo.service", calls)
        self.assertFalse([c for c in calls if c.startswith("systemd-run")], calls)

    def test_installs_binaries_from_fresh_build_dir(self) -> None:
        calls = self._run_install(service_active=False)
        build_call = next(c for c in calls if c.startswith("make "))
        build_dir = build_call.split("BUILD=", 1)[1].split()[0]
        self.assertNotIn(os.path.join(REPO, "build"), build_dir)
        # asudo-prompt is execute-only for group/other: nobody but root needs to read it.
        for binary, mode in (("asudo-prompt", "0711"), ("asudo-fprint", "0755")):
            self.assertIn(f"install -m {mode} {build_dir}/{binary} /usr/local/libexec/{binary}", calls)


if __name__ == "__main__":
    unittest.main()
