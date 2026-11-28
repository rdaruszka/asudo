"""asudo root broker daemon."""

from __future__ import annotations

import argparse
import base64
import contextlib
import ctypes
import errno
import grp
import io
import logging
import os
import select
import signal
import socket
import sys
import threading
import time
import unicodedata
import uuid
from typing import Any, Callable, Iterator

from . import (
    DEFAULT_AUTH_TIMEOUT,
    DEFAULT_IDLE_TIMEOUT,
    DEFAULT_LEASE_TTL,
    DEFAULT_MAX_LEASE_TTL,
    DEFAULT_SOCKET_PATH,
    POLKIT_ACTION_ID,
)
from .leases import LeaseStore
from .notify import DesktopNotifier, Notifier
from .pam_auth import is_admin_user
from .polkit_auth import Authorizer, PolkitAuthorizer
from .prompt_auth import NativePromptAuthorizer
from .protocol import ProtocolError, format_command, format_grant_scope, recv_message, send_message
from .runner import build_root_env, run_command_streaming
from .scope import (
    CallerScope,
    PeerCreds,
    ScopeKey,
    close_peer_creds,
    get_peer_creds,
    lookup_username,
    peer_still_alive,
    resolve_scope,
)

LOG = logging.getLogger("asudo.daemon")
SD_LISTEN_FDS_START = 3
MAX_PREFETCH_BYTES = 65536
MAX_PREVIEW_CHARS = 16384
PR_SET_DUMPABLE = 4
MAX_CLIENTS = 32
INITIAL_READ_TIMEOUT = 5.0  # seconds allowed to receive the complete first request frame
SOCKET_MODE = 0o660
SOCKET_GROUP = "wheel"
TRANSIENT_ACCEPT_ERRNOS = frozenset({
    errno.EMFILE,
    errno.ENFILE,
    errno.ENOBUFS,
    errno.ENOMEM,
    errno.ECONNABORTED,
    errno.EINTR,
})


def disable_core_dumps() -> None:
    """Mark the daemon non-dumpable so passwords it handles cannot leak via cores or ptrace."""
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def build_stdin_preview(data: bytes, stdin_eof: bool) -> dict[str, object] | None:
    """Summarize prefetched stdin for display in the approval HUD."""
    if not data:
        if not stdin_eof:
            return {"streaming": True}
        return None
    binary: dict[str, object] = {"binary": True, "bytes": len(data), "truncated": False}
    if not stdin_eof:
        binary["streaming"] = True
    if b"\x00" in data:
        return binary
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return binary
    # Normalize CRLF and bare CR to LF before stripping Cc/Cf so interpreters like
    # python3/node that treat bare CR as a line terminator cannot disguise payloads
    # as trailing comment text on a single line.
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    filtered = "".join(
        ch for ch in normalized
        if ch in "\n\t" or unicodedata.category(ch) not in ("Cc", "Cf")
    )
    trimmed = filtered.rstrip("\n")
    if not trimmed:
        if len(filtered) != len(normalized):
            # Only non-printable characters were supplied: still report them as stdin.
            return binary
        # Never hide the stdin badge while more data may still arrive after approval.
        return None if stdin_eof else {"streaming": True}
    shown = trimmed[:MAX_PREVIEW_CHARS]
    preview: dict[str, object] = {
        "text": shown,
        # Lines actually present in the (scrollable) preview, not past the preview cap.
        "lines": len(shown.splitlines()),
        # Preview cap reached; live streaming is reported separately via "streaming".
        "truncated": len(trimmed) > MAX_PREVIEW_CHARS,
    }
    if not stdin_eof:
        preview["streaming"] = True
    return preview


_DIR_OPEN_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)


def resolve_effective_cwd(pid: int, requested: str, proc_root: str = "/proc") -> tuple[int | None, str]:
    """Pin the caller's working directory as an open fd; return (fd, its real path).

    The caller's kernel-reported cwd (/proc/<pid>/cwd, which the client cannot forge) is
    opened, falling back to the resolved requested path. The path returned is read back
    from the pinned fd, and the command later runs in that same directory inode, so a
    symlink or rename swapped in after approval cannot change where it runs.

    Returns (None, resolved requested path) if no directory could be opened. The caller
    must close the returned fd. Raises ValueError for a requested path containing NUL.
    """
    if "\x00" in requested:
        raise ValueError("Working directory contains a NUL byte")
    fallback = os.path.realpath(requested or "/")
    for path in (f"{proc_root}/{pid}/cwd", fallback):
        try:
            fd = os.open(path, _DIR_OPEN_FLAGS)
        except OSError:
            continue
        try:
            return fd, os.readlink(f"/proc/self/fd/{fd}")
        except OSError:
            os.close(fd)
    return None, fallback


class _DeadlineSocketIO(socket.SocketIO):
    """Raw socket reader enforcing an absolute deadline across all reads.

    A per-recv() timeout alone lets a client trickle one byte at a time and
    hold a slot forever; this bounds the whole initial request frame.
    """

    def __init__(self, sock: socket.socket) -> None:
        super().__init__(sock, "rb")
        self.deadline: float | None = None

    def readinto(self, b: Any) -> int | None:
        if self.deadline is not None:
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Initial request not received in time")
            self._sock.settimeout(remaining)
        return super().readinto(b)


class AsudoDaemon:
    def __init__(
        self,
        socket_path: str = DEFAULT_SOCKET_PATH,
        lease_ttl: int = DEFAULT_LEASE_TTL,
        max_lease_ttl: int = DEFAULT_MAX_LEASE_TTL,
        idle_timeout: int = DEFAULT_IDLE_TIMEOUT,
        authorizer: Authorizer | None = None,
        notifier: Notifier | None = None,
        leases: LeaseStore | None = None,
        scope_resolver: Callable[[PeerCreds, str], CallerScope] = resolve_scope,
        peer_creds_fn: Callable[[socket.socket], PeerCreds] = get_peer_creds,
        admin_check: Callable[[str, int], bool] = is_admin_user,
        max_clients: int = MAX_CLIENTS,
    ) -> None:
        self.socket_path = socket_path
        self.idle_timeout = idle_timeout
        self.authorizer: Authorizer = authorizer or NativePromptAuthorizer(
            timeout=DEFAULT_AUTH_TIMEOUT,
            fallback=PolkitAuthorizer(action_id=POLKIT_ACTION_ID, timeout=DEFAULT_AUTH_TIMEOUT),
        )
        self.notifier: Notifier = notifier or DesktopNotifier()
        self.leases = leases or LeaseStore(ttl=lease_ttl, max_ttl=max_lease_ttl)
        self._resolve_scope = scope_resolver
        self._get_peer_creds = peer_creds_fn
        self._admin_check = admin_check
        self.max_clients = max_clients

        self._stop_event = threading.Event()
        self._active_lock = threading.Lock()
        self._active_clients = 0
        self._last_activity = time.monotonic()

        self._scope_locks_guard = threading.Lock()
        # key -> [lock, number of handlers currently using it]; entries are
        # dropped as soon as no handler references them so the map stays bounded.
        self._scope_locks: dict[ScopeKey, list[Any]] = {}

    @contextlib.contextmanager
    def _scope_lock(self, key: ScopeKey) -> Iterator[None]:
        with self._scope_locks_guard:
            entry = self._scope_locks.get(key)
            if entry is None:
                entry = [threading.Lock(), 0]
                self._scope_locks[key] = entry
            entry[1] += 1
        try:
            with entry[0]:
                yield
        finally:
            with self._scope_locks_guard:
                entry[1] -= 1
                if entry[1] == 0 and self._scope_locks.get(key) is entry:
                    del self._scope_locks[key]

    def _acquire_listen_socket(self) -> tuple[socket.socket, bool]:
        """Return (listening_socket, from_systemd)."""
        listen_pid = os.environ.get("LISTEN_PID")
        listen_fds = os.environ.get("LISTEN_FDS")
        if listen_pid and listen_fds:
            try:
                if int(listen_pid) == os.getpid() and int(listen_fds) >= 1:
                    # Adopt fd 3 directly (no dup) and keep it out of spawned children.
                    os.set_inheritable(SD_LISTEN_FDS_START, False)
                    sock = socket.socket(fileno=SD_LISTEN_FDS_START)
                    LOG.info("Using systemd socket activation on fd %d", SD_LISTEN_FDS_START)
                    return sock, True
            except ValueError:
                pass

        sock_dir = os.path.dirname(self.socket_path)
        if sock_dir:
            os.makedirs(sock_dir, mode=0o755, exist_ok=True)
        if os.path.exists(self.socket_path):
            os.unlink(self.socket_path)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old_umask = os.umask(0o177)  # never expose the socket wider than 0600 before chmod
        try:
            sock.bind(self.socket_path)
        finally:
            os.umask(old_umask)
        if os.geteuid() == 0:
            try:
                os.chown(self.socket_path, 0, grp.getgrnam(SOCKET_GROUP).gr_gid)
            except KeyError:
                LOG.warning("Group %r not found; socket limited to root user and group", SOCKET_GROUP)
        # Non-root (test) runs keep the invoking user's own group, so 0660 still
        # lets that user connect while denying everyone else.
        os.chmod(self.socket_path, SOCKET_MODE)
        sock.listen(64)
        LOG.info("Listening on %s", self.socket_path)
        return sock, False

    def stop(self) -> None:
        self._stop_event.set()

    def serve_forever(self) -> None:
        sock, from_systemd = self._acquire_listen_socket()
        sock.settimeout(1.0)
        try:
            while not self._stop_event.is_set():
                try:
                    conn, _ = sock.accept()
                except socket.timeout:
                    if self._should_idle_exit():
                        LOG.info("Idle with no active leases; exiting cleanly")
                        break
                    continue
                except OSError as exc:
                    if self._stop_event.is_set():
                        break
                    if exc.errno in TRANSIENT_ACCEPT_ERRNOS:
                        LOG.warning("accept() failed transiently: %s", exc)
                        self._stop_event.wait(0.5)
                        continue
                    raise

                with self._active_lock:
                    over_limit = self._active_clients >= self.max_clients
                    if not over_limit:
                        self._active_clients += 1
                    self._last_activity = time.monotonic()
                if over_limit:
                    LOG.warning("Rejecting client: %d concurrent clients", self.max_clients)
                    try:
                        conn.setblocking(False)
                        send_message(conn, {"type": "error", "message": "Too many concurrent requests", "code": 1})
                    except OSError:
                        pass
                    conn.close()
                    continue

                thread = threading.Thread(
                    target=self._client_wrapper,
                    args=(conn,),
                    daemon=True,
                )
                thread.start()
        finally:
            sock.close()
            if not from_systemd and os.path.exists(self.socket_path):
                try:
                    os.unlink(self.socket_path)
                except OSError:
                    pass

    def _should_idle_exit(self) -> bool:
        if self.idle_timeout <= 0:
            return False
        with self._active_lock:
            if self._active_clients > 0:
                return False
            idle_for = time.monotonic() - self._last_activity
        if idle_for < self.idle_timeout:
            return False
        return self.leases.active_count() == 0

    def _client_wrapper(self, conn: socket.socket) -> None:
        try:
            self._handle_client(conn)
        except Exception:
            LOG.exception("Unhandled error handling client")
        finally:
            try:
                # Wake any helper thread still blocked reading this connection.
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                conn.close()
            except OSError:
                pass
            with self._active_lock:
                self._active_clients -= 1
                self._last_activity = time.monotonic()

    def _authorize_with_disconnect_watch(
        self,
        conn: socket.socket,
        scope: CallerScope,
        cmd_display: str,
        cwd: str,
        reason: str,
        stdin_preview: dict[str, object] | None = None,
        grant_scope: str = "",
    ) -> bool:
        cancel_id = f"asudo-{uuid.uuid4().hex}"
        auth_done = threading.Event()
        client_disconnected = threading.Event()

        rdhup = getattr(select, "POLLRDHUP", 0)

        def _watch() -> None:
            # With POLLRDHUP only hangup is watched, so bytes a client sends
            # while auth is pending cannot make poll() return in a busy loop.
            poller = select.poll()
            hup_mask = select.POLLHUP | select.POLLERR | select.POLLNVAL
            poller.register(conn, (rdhup | hup_mask) if rdhup else (select.POLLIN | hup_mask))
            while not auth_done.is_set():
                try:
                    events = poller.poll(200)
                except (OSError, ValueError):
                    client_disconnected.set()
                    self.authorizer.cancel(cancel_id)
                    return
                if not events:
                    continue
                mask = events[0][1]
                if not rdhup and not (mask & hup_mask):
                    try:
                        peek = conn.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT)
                    except BlockingIOError:
                        continue
                    except OSError:
                        peek = b""
                    if peek:
                        # Data pending but no hangup: back off instead of spinning.
                        auth_done.wait(0.2)
                        continue
                client_disconnected.set()
                self.authorizer.cancel(cancel_id)
                return

        watcher = threading.Thread(target=_watch, daemon=True)
        watcher.start()
        try:
            authorized = self.authorizer.authorize(
                scope=scope,
                command_display=cmd_display,
                cwd=cwd,
                reason=reason,
                cancellation_id=cancel_id,
                stdin_preview=stdin_preview,
                grant_scope=grant_scope,
            )
            return authorized and not client_disconnected.is_set()
        finally:
            auth_done.set()
            watcher.join(timeout=1.0)

    def _handle_client(self, conn: socket.socket) -> None:
        try:
            creds = self._get_peer_creds(conn)
        except OSError as exc:
            LOG.info("Rejecting client without usable credentials: %s", exc)
            return
        try:
            self._handle_authenticated_peer(conn, creds)
        finally:
            close_peer_creds(creds)

    def _handle_authenticated_peer(self, conn: socket.socket, creds: PeerCreds) -> None:
        raw = _DeadlineSocketIO(conn)
        # Buffered so bytes pipelined after the first frame stay available.
        stream = io.BufferedReader(raw)
        raw.deadline = time.monotonic() + INITIAL_READ_TIMEOUT
        try:
            req = recv_message(stream)
        except ProtocolError as exc:
            send_message(conn, {"type": "error", "message": str(exc), "code": 2})
            return
        except OSError:  # includes the initial read deadline
            return
        raw.deadline = None
        conn.settimeout(None)
        if req is None:
            return

        # Gate everything else (filesystem probes, /proc scans, SQLite title
        # lookups) behind the admin-group check.
        if not self._admin_check(lookup_username(creds.uid), creds.uid):
            LOG.warning("Rejecting non-admin uid=%d", creds.uid)
            send_message(conn, {"type": "error", "message": "Caller is not in an admin group", "code": 1})
            return

        requested_cwd = req.get("cwd") if isinstance(req.get("cwd"), str) else "/"
        try:
            cwd_fd, cwd = resolve_effective_cwd(creds.pid, requested_cwd)
        except ValueError as exc:
            send_message(conn, {"type": "error", "message": f"Invalid working directory: {exc}", "code": 2})
            return
        try:
            self._handle_request(conn, creds, req, stream, cwd_fd, cwd)
        finally:
            if cwd_fd is not None:
                os.close(cwd_fd)

    def _handle_request(
        self,
        conn: socket.socket,
        creds: PeerCreds,
        req: dict[str, Any],
        stream: io.BufferedReader,
        cwd_fd: int | None,
        cwd: str,
    ) -> None:
        op = req.get("op", "exec")
        try:
            scope = self._resolve_scope(creds, cwd)
        except Exception as exc:
            send_message(conn, {"type": "error", "message": f"Scope resolution failed: {exc}", "code": 1})
            return
        if not peer_still_alive(creds):
            LOG.info("Peer pid %d exited during scope resolution", creds.pid)
            return

        if op == "status":
            info = self.leases.status(scope.key)
            info["scope"] = scope.label
            info["anchor_pid"] = scope.key.anchor_pid
            if scope.key.thread_id:
                info["thread_id"] = scope.key.thread_id
            send_message(conn, {"type": "status", **info})
            return

        if op == "revoke":
            revoked = self.leases.revoke(scope.key)
            LOG.info("revoke uid=%d scope=%r revoked=%s", creds.uid, scope.label, revoked)
            send_message(conn, {"type": "revoked", "count": 1 if revoked else 0, "scope": scope.label})
            return

        if op == "revoke-all":
            count = self.leases.revoke_all_for_uid(creds.uid)
            LOG.info("revoke-all uid=%d count=%d", creds.uid, count)
            send_message(conn, {"type": "revoked", "count": count, "scope": "all"})
            return

        if op != "exec":
            send_message(conn, {"type": "error", "message": f"Unknown operation: {op}", "code": 2})
            return

        argv = req.get("argv")
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
            send_message(conn, {"type": "error", "message": "argv must be a non-empty list of strings", "code": 2})
            return
        if not argv[0]:
            send_message(conn, {"type": "error", "message": "Command executable cannot be empty", "code": 2})
            return
        if any("\x00" in a for a in argv):
            # exec would reject it only after approval; never prompt for an unrunnable command.
            send_message(conn, {"type": "error", "message": "argv must not contain NUL bytes", "code": 2})
            return

        if cwd_fd is None:
            send_message(conn, {"type": "error", "message": f"Working directory does not exist: {cwd}", "code": 2})
            return

        reason = req.get("reason") if isinstance(req.get("reason"), str) else ""
        # Only --once comes from the client; lease duration is always the daemon's own.
        once = bool(req.get("once", False))
        client_env = req.get("env") if isinstance(req.get("env"), dict) else {}

        stdin_eof = bool(req.get("stdin_eof", False))
        prefetched_stdin = b""
        raw_prefetched = req.get("stdin_prefetched")
        if isinstance(raw_prefetched, str) and raw_prefetched:
            try:
                prefetched_stdin = base64.b64decode(raw_prefetched, validate=True)
            except ValueError:
                send_message(conn, {"type": "error", "message": "Invalid base64 stdin_prefetched", "code": 2})
                return
            if len(prefetched_stdin) > MAX_PREFETCH_BYTES:
                send_message(conn, {"type": "error", "message": "stdin_prefetched exceeds limit", "code": 2})
                return

        stdin_preview = build_stdin_preview(prefetched_stdin, stdin_eof)
        cmd_display = format_command(argv)
        grant_scope = format_grant_scope(
            None if once else self.leases.ttl,
            self.leases.max_ttl,
        )

        # Serialize auth checks per agent scope so parallel first-run commands don't spawn duplicate popups
        cached = False
        lease_remaining = 0.0
        with self._scope_lock(scope.key):
            if not once:
                remaining = self.leases.check_and_touch(scope.key)
                if remaining is not None:
                    cached = True
                    lease_remaining = remaining

            if not cached:
                try:
                    send_message(conn, {"type": "auth_required", "scope": scope.label})
                except OSError:
                    return
                try:
                    authorized = self._authorize_with_disconnect_watch(
                        conn=conn,
                        scope=scope,
                        cmd_display=cmd_display,
                        cwd=cwd,
                        reason=reason,
                        stdin_preview=stdin_preview,
                        grant_scope=grant_scope,
                    )
                except Exception as exc:
                    LOG.warning("Polkit error uid=%d scope=%r: %s", creds.uid, scope.label, exc)
                    try:
                        send_message(conn, {"type": "error", "message": f"Authorization error: {exc}", "code": 1})
                    except OSError:
                        pass
                    return

                if not authorized:
                    LOG.info("DENIED uid=%d scope=%r cmd=%r reason=%r", creds.uid, scope.label, cmd_display, reason)
                    try:
                        send_message(conn, {"type": "error", "message": "Authorization denied", "code": 1})
                    except OSError:
                        pass
                    return

                if not once:
                    lease_remaining = self.leases.grant(scope.key, scope.label)

        if cached:
            self.notifier.notify_cached_exec(
                uid=creds.uid,
                gid=creds.gid,
                agent_label=scope.label,
                command_display=cmd_display,
                remaining_seconds=lease_remaining,
            )

        LOG.info(
            "EXEC uid=%d scope=%r cached=%s once=%s cwd=%r cmd=%r reason=%r",
            creds.uid,
            scope.label,
            cached,
            once,
            cwd,
            cmd_display,
            reason,
        )

        try:
            send_message(
                conn,
                {
                    "type": "started",
                    "cached": cached,
                    "lease_remaining": round(lease_remaining, 1),
                    "scope": scope.label,
                },
            )
        except OSError:
            return

        env = build_root_env(client_env, scope)
        try:
            exit_code = run_command_streaming(
                argv=argv,
                # Runs in the pinned directory inode itself: the child chdirs through its
                # inherited copy of cwd_fd before exec, never re-resolving the displayed path.
                cwd=f"/proc/self/fd/{cwd_fd}",
                env=env,
                send_fn=lambda m: send_message(conn, m),
                recv_fn=lambda: recv_message(stream),
                initial_stdin=prefetched_stdin,
                initial_stdin_eof=stdin_eof,
            )
        except FileNotFoundError:
            send_message(conn, {"type": "error", "message": f"Command not found: {argv[0]}", "code": 127})
            return
        except PermissionError as exc:
            send_message(conn, {"type": "error", "message": f"Permission denied: {exc}", "code": 126})
            return
        except OSError as exc:
            send_message(conn, {"type": "error", "message": f"Execution failed: {exc}", "code": 1})
            return

        LOG.info("DONE uid=%d scope=%r exit=%d cmd=%r", creds.uid, scope.label, exit_code, cmd_display)
        try:
            send_message(conn, {"type": "exit", "code": exit_code})
        except OSError:
            pass


def main(argv: list[str] | None = None) -> int:
    disable_core_dumps()
    parser = argparse.ArgumentParser(description="asudo root privilege broker daemon")
    parser.add_argument("--socket", default=os.environ.get("ASUDO_SOCKET", DEFAULT_SOCKET_PATH))
    parser.add_argument("--lease-ttl", type=int, default=int(os.environ.get("ASUDO_LEASE_TTL", DEFAULT_LEASE_TTL)))
    parser.add_argument(
        "--max-lease-ttl",
        type=int,
        default=int(os.environ.get("ASUDO_MAX_LEASE_TTL", DEFAULT_MAX_LEASE_TTL)),
    )
    parser.add_argument(
        "--idle-timeout",
        type=int,
        default=int(os.environ.get("ASUDO_IDLE_TIMEOUT", DEFAULT_IDLE_TIMEOUT)),
    )
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s %(message)s",
        stream=sys.stderr,
    )

    daemon = AsudoDaemon(
        socket_path=args.socket,
        lease_ttl=args.lease_ttl,
        max_lease_ttl=args.max_lease_ttl,
        idle_timeout=args.idle_timeout,
    )

    def _on_signal(_signum: int, _frame: Any) -> None:
        daemon.stop()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    daemon.serve_forever()
    return 0
