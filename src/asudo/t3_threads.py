"""Read-only lookup of top-level T3 Code thread titles from local statev2.sqlite.

The database is user-controlled, so the daemon never parses it in-process:
resolve_root_thread_title() runs a short-lived helper (this module's
_helper_main) as the caller's uid/gid with a hard wall-clock timeout, and the
helper opens the file O_NOFOLLOW, verifies it is a regular file owned by that
uid, and queries it with immutable=1, trusted_schema=OFF and a VM step limit.

Tradeoff of immutable=1: SQLite ignores the -wal file, so a title written but
not yet checkpointed into the main database is not seen; the lookup then falls
back to the harness/cwd label until T3 Code checkpoints.
"""

from __future__ import annotations

import json
import math
import os
import pwd
import select
import sqlite3
import stat
import subprocess
import sys
import time
import urllib.parse

from .protocol import sanitize_display

HELPER_TIMEOUT = 1.0  # seconds, wall clock, including interpreter startup
HELPER_MAX_OUTPUT = 64 * 1024
PROGRESS_INTERVAL = 1000  # SQLite VM instructions between progress callbacks
PROGRESS_MAX_CALLS = 5000  # ~5M VM instructions in total before aborting
_PKG_PARENT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_HELPER_CODE = (
    "import sys; sys.path.insert(0, sys.argv[1]); "
    "from asudo.t3_threads import _helper_main; raise SystemExit(_helper_main(sys.argv[2:]))"
)


def _t3_db_path_for_uid(uid: int, db_path_override: str | None = None) -> str | None:
    if db_path_override:
        return db_path_override
    env_override = os.environ.get("ASUDO_T3_DB")
    if env_override:
        return env_override
    try:
        home = pwd.getpwuid(uid).pw_dir
    except KeyError:
        return None
    if not home:
        return None
    return os.path.join(home, ".t3", "userdata", "statev2.sqlite")


def _fetch_v2_thread(conn: sqlite3.Connection, thread_id: str) -> tuple[str | None, dict[str, object]]:
    try:
        row = conn.execute(
            "SELECT title, payload_json FROM orchestration_v2_projection_threads WHERE thread_id = ?",
            (thread_id,),
        ).fetchone()
    except sqlite3.Error:
        return None, {}
    if not row:
        return None, {}
    title = row[0] if isinstance(row[0], str) else None
    payload: dict[str, object] = {}
    if isinstance(row[1], str) and row[1]:
        try:
            parsed = json.loads(row[1])
            if isinstance(parsed, dict):
                payload = parsed
        except json.JSONDecodeError:
            pass
    return title, payload


def _fetch_v1_title(conn: sqlite3.Connection, thread_id: str) -> str | None:
    try:
        row = conn.execute(
            "SELECT title FROM projection_threads WHERE thread_id = ?",
            (thread_id,),
        ).fetchone()
    except sqlite3.Error:
        return None
    if row and isinstance(row[0], str) and row[0].strip():
        return row[0].strip()
    return None


def _fetch_subagent_parent(conn: sqlite3.Connection, child_thread_id: str) -> str | None:
    try:
        row = conn.execute(
            "SELECT thread_id FROM orchestration_v2_projection_subagents WHERE child_thread_id = ? LIMIT 1",
            (child_thread_id,),
        ).fetchone()
    except sqlite3.Error:
        return None
    if row and isinstance(row[0], str) and row[0].strip():
        return row[0].strip()
    return None


def resolve_root_thread_title(
    uid: int,
    thread_id: str,
    db_path: str | None = None,
    max_hops: int = 16,
    gid: int | None = None,
    timeout: float = HELPER_TIMEOUT,
) -> str | None:
    """Resolve the highest-level (root) T3 Code thread title for thread_id.

    Strictly read-only and best-effort: returns None if the DB is absent,
    unsafe, slow, or the thread cannot be found. Parsing happens in a
    privilege-dropped child process, never in the caller.
    """
    if not thread_id:
        return None
    path = _t3_db_path_for_uid(uid, db_path_override=db_path)
    if not path:
        return None

    drop: dict[str, object] = {}
    if os.geteuid() == 0:
        if gid is None:
            try:
                gid = pwd.getpwuid(uid).pw_gid
            except KeyError:
                return None
        drop = {"user": uid, "group": gid, "extra_groups": [gid]}

    try:
        proc = subprocess.Popen(
            [sys.executable, "-I", "-c", _HELPER_CODE, _PKG_PARENT, path, str(uid), thread_id, str(max_hops)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
            cwd="/",
            close_fds=True,
            **drop,  # type: ignore[arg-type]
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return None

    assert proc.stdout is not None
    out = b""
    deadline = time.monotonic() + timeout
    try:
        fd = proc.stdout.fileno()
        poller = select.poll()  # not select(): fd may exceed FD_SETSIZE
        poller.register(fd, select.POLLIN)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            if not poller.poll(math.ceil(remaining * 1000)):
                return None
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            out += chunk
            if len(out) > HELPER_MAX_OUTPUT:
                return None
        try:
            if proc.wait(timeout=max(0.0, deadline - time.monotonic())) != 0:
                return None
        except subprocess.TimeoutExpired:
            return None
    except OSError:
        return None
    finally:
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
            try:
                proc.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                pass
        proc.stdout.close()

    try:
        result = json.loads(out.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    title = result.get("title") if isinstance(result, dict) else None
    if isinstance(title, str) and title.strip():
        return sanitize_display(title, max_len=100)
    return None


def _open_db_checked(path: str, expected_uid: int) -> int | None:
    """Open path O_RDONLY|O_NOFOLLOW and require a regular file owned by expected_uid."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
    except OSError:
        os.close(fd)
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_uid != expected_uid:
        os.close(fd)
        return None
    return fd


def _helper_main(argv: list[str]) -> int:
    """Entry point of the privilege-dropped lookup child: prints {"title": ...}."""
    try:
        path, uid_s, thread_id, hops_s = argv
        expected_uid = int(uid_s)
        max_hops = int(hops_s)
    except ValueError:
        return 2
    fd = _open_db_checked(path, expected_uid)
    if fd is None:
        print(json.dumps({"title": None}))
        return 0
    try:
        st = os.fstat(fd)
        title = _lookup_title(f"/proc/self/fd/{fd}", thread_id, max_hops, (st.st_dev, st.st_ino))
    finally:
        os.close(fd)
    print(json.dumps({"title": title}))
    return 0


def _open_fds() -> dict[int, tuple[int, int]]:
    """Map each currently open fd to its (st_dev, st_ino)."""
    fds: dict[int, tuple[int, int]] = {}
    for name in os.listdir("/proc/self/fd"):
        try:
            st = os.fstat(int(name))
        except (OSError, ValueError):
            continue  # e.g. the directory fd listdir itself used, now closed
        fds[int(name)] = (st.st_dev, st.st_ino)
    return fds


def _lookup_title(path: str, thread_id: str, max_hops: int, expected: tuple[int, int]) -> str | None:
    """Walk thread lineage to the root title. Runs only inside the helper child.

    expected is the (st_dev, st_ino) of the verified database file; SQLite's
    own descriptor must refer to exactly that file before any SQL runs.
    """
    conn: sqlite3.Connection | None = None
    try:
        uri = f"file:{urllib.parse.quote(path)}?mode=ro&immutable=1"
        before = _open_fds()
        conn = sqlite3.connect(uri, uri=True, timeout=0.0)
        opened = [ident for fd, ident in _open_fds().items() if fd not in before]
        if not opened or any(ident != expected for ident in opened):
            return None
        calls = [0]

        def _progress() -> int:
            calls[0] += 1
            return 1 if calls[0] > PROGRESS_MAX_CALLS else 0

        conn.set_progress_handler(_progress, PROGRESS_INTERVAL)
        conn.execute("PRAGMA trusted_schema = OFF")
        conn.execute("PRAGMA query_only = ON")

        current_id = thread_id
        seen: set[str] = set()
        last_title: str | None = None

        for _ in range(max_hops):
            if not current_id or current_id in seen:
                break
            seen.add(current_id)

            title, payload = _fetch_v2_thread(conn, current_id)
            if title and title.strip():
                last_title = title.strip()
            else:
                v1_title = _fetch_v1_title(conn, current_id)
                if v1_title:
                    last_title = v1_title

            next_id: str | None = None
            lineage = payload.get("lineage")
            if isinstance(lineage, dict):
                root_id = lineage.get("rootThreadId")
                parent_id = lineage.get("parentThreadId")
                if isinstance(root_id, str) and root_id and root_id != current_id and root_id not in seen:
                    next_id = root_id
                elif isinstance(parent_id, str) and parent_id and parent_id != current_id and parent_id not in seen:
                    next_id = parent_id

            if next_id is None:
                parent_from_sub = _fetch_subagent_parent(conn, current_id)
                if parent_from_sub and parent_from_sub != current_id and parent_from_sub not in seen:
                    next_id = parent_from_sub

            if next_id is None:
                break
            current_id = next_id

        if last_title:
            return sanitize_display(last_title, max_len=100)
        return None
    except (sqlite3.Error, ValueError):
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass
