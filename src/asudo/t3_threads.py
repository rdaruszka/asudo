"""Read-only lookup of top-level T3 Code thread titles from local statev2.sqlite."""

from __future__ import annotations

import json
import os
import pwd
import sqlite3

from .protocol import sanitize_display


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
) -> str | None:
    """Resolve the highest-level (root) T3 Code thread title for thread_id.

    Strictly read-only and best-effort: returns None if the DB is absent,
    locked, or the thread cannot be found.
    """
    if not thread_id:
        return None
    path = _t3_db_path_for_uid(uid, db_path_override=db_path)
    if not path or not os.path.isfile(path):
        return None

    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=0.5)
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
    except sqlite3.Error:
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass
