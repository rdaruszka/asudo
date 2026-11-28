"""asudo unprivileged CLI client."""

from __future__ import annotations

import argparse
import base64
import os
import select
import signal
import socket
import stat
import sys
import threading
import time
from typing import Any

from . import DEFAULT_SOCKET_PATH, __version__
from .protocol import ProtocolError, format_duration, recv_message, send_message
from .runner import SAFE_ENV_KEYS

MAX_STDIN_PREFETCH = 65536  # 64 KiB cap for pre-auth stdin inspection


def _prefetch_stdin() -> tuple[bytes, bool]:
    """Read already-available non-TTY stdin up to MAX_STDIN_PREFETCH bytes.

    Returns (data, reached_eof). Never blocks on interactive TTYs or slow streams.
    """
    try:
        if sys.stdin.isatty():
            return b"", True
        fd = sys.stdin.fileno()
        st = os.fstat(fd)
    except (OSError, ValueError):
        return b"", True

    # Regular file (e.g. bash <<'EOF' heredoc or '< file'): read immediately without blocking.
    if stat.S_ISREG(st.st_mode):
        chunks: list[bytes] = []
        total = 0
        while total < MAX_STDIN_PREFETCH:
            chunk = os.read(fd, min(16384, MAX_STDIN_PREFETCH - total))
            if not chunk:
                return b"".join(chunks), True
            chunks.append(chunk)
            total += len(chunk)
        # Check if we are already at EOF
        pos = os.lseek(fd, 0, os.SEEK_CUR)
        return b"".join(chunks), pos >= st.st_size

    # Pipe/FIFO: drain any immediately available bytes within a short budget.
    if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode):
        chunks = []
        total = 0
        deadline = time.monotonic() + 0.08
        while total < MAX_STDIN_PREFETCH:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return b"".join(chunks), False
            try:
                readable, _, _ = select.select([fd], [], [], min(0.025, rem))
            except (OSError, ValueError):
                return b"".join(chunks), True
            if not readable:
                return b"".join(chunks), False
            chunk = os.read(fd, min(16384, MAX_STDIN_PREFETCH - total))
            if not chunk:
                return b"".join(chunks), True
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks), False

    # Character devices such as /dev/null
    return b"", True


def _collect_safe_env() -> dict[str, str]:
    out: dict[str, str] = {}
    for key, val in os.environ.items():
        if key in SAFE_ENV_KEYS or key.startswith("LC_"):
            out[key] = val
    return out


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="asudo",
        usage="asudo [OPTIONS] [--] COMMAND [ARGS...]",
        description="Run a command as root via Polkit with per-agent lease caching.",
    )
    parser.add_argument("--version", action="version", version=f"asudo {__version__}")
    parser.add_argument(
        "--socket",
        default=os.environ.get("ASUDO_SOCKET", DEFAULT_SOCKET_PATH),
        help="Path to the asudo daemon Unix socket",
    )
    parser.add_argument(
        "-r",
        "--reason",
        default="",
        help="Short explanation shown in the Polkit approval dialog",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Always prompt via Polkit and do not create or extend a lease",
    )
    parser.add_argument(
        "--status",
        action="store_true",
        help="Show lease status for the current agent scope",
    )
    parser.add_argument(
        "--revoke",
        action="store_true",
        help="Revoke the active lease for the current agent scope",
    )
    parser.add_argument(
        "--revoke-all",
        action="store_true",
        help="Revoke all active leases for the current user",
    )
    return parser


def parse_cli_args(raw_argv: list[str]) -> tuple[argparse.Namespace, list[str]]:
    """Split asudo options from the target command without swallowing target flags."""
    parser = build_parser()
    # Stop option parsing at the first positional argument or '--'
    opt_tokens: list[str] = []
    cmd_tokens: list[str] = []
    idx = 0
    takes_value = {"--socket", "-r", "--reason"}

    while idx < len(raw_argv):
        tok = raw_argv[idx]
        if tok == "--":
            cmd_tokens = raw_argv[idx + 1 :]
            break
        if tok.startswith("-"):
            opt_tokens.append(tok)
            if tok in takes_value and idx + 1 < len(raw_argv):
                idx += 1
                opt_tokens.append(raw_argv[idx])
            idx += 1
        else:
            cmd_tokens = raw_argv[idx:]
            break

    args = parser.parse_args(opt_tokens)
    return args, cmd_tokens


def _connect(socket_path: str) -> socket.socket:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(socket_path)
    return sock


def main(raw_argv: list[str] | None = None) -> int:
    if raw_argv is None:
        raw_argv = sys.argv[1:]

    args, cmd = parse_cli_args(raw_argv)

    control_flags = [args.status, args.revoke, args.revoke_all]
    if sum(bool(f) for f in control_flags) > 1:
        print("asudo: choose at most one of --status, --revoke, --revoke-all", file=sys.stderr)
        return 2

    if args.status:
        op = "status"
    elif args.revoke:
        op = "revoke"
    elif args.revoke_all:
        op = "revoke-all"
    else:
        if not cmd:
            print("asudo: missing command (usage: asudo [OPTIONS] [--] COMMAND [ARGS...])", file=sys.stderr)
            return 2
        op = "exec"

    try:
        sock = _connect(args.socket)
    except OSError as exc:
        print(f"asudo: cannot connect to {args.socket}: {exc}", file=sys.stderr)
        print("asudo: is asudo.socket enabled? (systemctl status asudo.socket)", file=sys.stderr)
        return 1

    try:
        cwd = os.getcwd()
    except OSError:
        cwd = "/"

    prefetched_stdin = b""
    stdin_eof = True
    req: dict[str, Any] = {"op": op, "cwd": cwd}
    if op == "exec":
        prefetched_stdin, stdin_eof = _prefetch_stdin()
        req.update({
            "argv": cmd,
            "reason": args.reason,
            "once": args.once,
            "env": _collect_safe_env(),
            "stdin_eof": stdin_eof,
        })
        if prefetched_stdin:
            req["stdin_prefetched"] = base64.b64encode(prefetched_stdin).decode("ascii")

    send_lock = threading.Lock()

    def _safe_send(msg: dict[str, Any]) -> None:
        with send_lock:
            send_message(sock, msg)

    started = threading.Event()
    finished = threading.Event()

    def _on_signal(signum: int, _frame: Any) -> None:
        if started.is_set():
            sig_name = signal.Signals(signum).name
            try:
                _safe_send({"type": "signal", "signal": sig_name})
            except OSError:
                pass
        else:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    old_sigint = signal.signal(signal.SIGINT, _on_signal)
    old_sigterm = signal.signal(signal.SIGTERM, _on_signal)

    def _forward_stdin() -> None:
        try:
            fd = sys.stdin.fileno()
        except (OSError, ValueError):
            try:
                _safe_send({"type": "stdin_eof"})
            except OSError:
                pass
            return

        # Avoid blocking forever on an interactive terminal if the command exits quickly
        try:
            while not finished.is_set():
                chunk = os.read(fd, 16384)
                if not chunk:
                    _safe_send({"type": "stdin_eof"})
                    return
                _safe_send({
                    "type": "stdin",
                    "data": base64.b64encode(chunk).decode("ascii"),
                })
        except OSError:
            pass

    try:
        try:
            _safe_send(req)
        except OSError:
            # The daemon may reject (e.g. over its client limit) and close before
            # reading the request; its error frame is still waiting to be read.
            pass
        stream = sock.makefile("rb")
        while True:
            try:
                msg = recv_message(stream)
            except ProtocolError as exc:
                print(f"asudo: protocol error: {exc}", file=sys.stderr)
                return 1
            except OSError as exc:
                # e.g. reset by a daemon that closed with our request unread;
                # any frame it delivered first has already been handled above.
                print(f"asudo: connection to daemon lost: {exc}", file=sys.stderr)
                return 1
            if msg is None:
                return 130

            mtype = msg.get("type")
            if mtype == "status":
                scope = msg.get("scope", "unknown")
                if msg.get("active"):
                    rem = format_duration(float(msg.get("remaining", 0)))
                    hard = format_duration(float(msg.get("hard_remaining", 0)))
                    uses = msg.get("uses", 0)
                    print(f"active  scope={scope}  remaining={rem} (max {hard})  uses={uses}")
                    return 0
                print(f"inactive  scope={scope}")
                return 1
            if mtype == "revoked":
                count = msg.get("count", 0)
                scope = msg.get("scope", "")
                print(f"revoked {count} lease(s) ({scope})")
                return 0
            if mtype == "auth_required":
                continue
            if mtype == "started":
                started.set()
                if not stdin_eof:
                    threading.Thread(target=_forward_stdin, daemon=True).start()
                continue
            if mtype == "stdout":
                data = base64.b64decode(msg.get("data", ""))
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()
                continue
            if mtype == "stderr":
                data = base64.b64decode(msg.get("data", ""))
                sys.stderr.buffer.write(data)
                sys.stderr.buffer.flush()
                continue
            if mtype == "exit":
                finished.set()
                return int(msg.get("code", 0))
            if mtype == "error":
                finished.set()
                print(f"asudo: {msg.get('message', 'unknown error')}", file=sys.stderr)
                return int(msg.get("code", 1))
    except KeyboardInterrupt:
        return 130
    finally:
        finished.set()
        signal.signal(signal.SIGINT, old_sigint)
        signal.signal(signal.SIGTERM, old_sigterm)
        try:
            sock.close()
        except OSError:
            pass
