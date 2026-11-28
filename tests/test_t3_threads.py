import json
import os
import sqlite3
import tempfile
import unittest

from asudo.t3_threads import resolve_root_thread_title


class TestT3Threads(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "statev2.sqlite")
        conn = sqlite3.connect(self.db_path)
        conn.executescript(
            """
            CREATE TABLE orchestration_v2_projection_threads (
                thread_id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            CREATE TABLE orchestration_v2_projection_subagents (
                subagent_id TEXT PRIMARY KEY,
                thread_id TEXT NOT NULL,
                child_thread_id TEXT
            );
            CREATE TABLE projection_threads (
                thread_id TEXT PRIMARY KEY,
                title TEXT NOT NULL
            );
            """
        )
        conn.execute(
            "INSERT INTO orchestration_v2_projection_threads VALUES (?, ?, ?)",
            (
                "root-1",
                "Main Feature Thread",
                json.dumps({"lineage": {"parentThreadId": None, "rootThreadId": "root-1"}}),
            ),
        )
        conn.execute(
            "INSERT INTO orchestration_v2_projection_threads VALUES (?, ?, ?)",
            (
                "child-1",
                "Delegated Reviewer",
                json.dumps({"lineage": {"parentThreadId": "root-1", "rootThreadId": "root-1"}}),
            ),
        )
        conn.execute(
            "INSERT INTO orchestration_v2_projection_threads VALUES (?, ?, ?)",
            (
                "grandchild-1",
                "Nested Helper",
                json.dumps({"lineage": {"parentThreadId": "child-1", "rootThreadId": None}}),
            ),
        )
        conn.execute(
            "INSERT INTO orchestration_v2_projection_subagents VALUES (?, ?, ?)",
            ("sub-1", "root-1", "native-sub-1"),
        )
        conn.execute(
            "INSERT INTO projection_threads VALUES (?, ?)",
            ("legacy-1", "Legacy Thread Name"),
        )
        conn.commit()
        conn.close()

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_root_thread_title(self) -> None:
        title = resolve_root_thread_title(os.getuid(), "root-1", db_path=self.db_path)
        self.assertEqual(title, "Main Feature Thread")

    def test_child_resolves_to_root_via_lineage_root(self) -> None:
        title = resolve_root_thread_title(os.getuid(), "child-1", db_path=self.db_path)
        self.assertEqual(title, "Main Feature Thread")

    def test_grandchild_walks_parent_chain_to_root(self) -> None:
        title = resolve_root_thread_title(os.getuid(), "grandchild-1", db_path=self.db_path)
        self.assertEqual(title, "Main Feature Thread")

    def test_subagent_table_fallback_resolves_to_root(self) -> None:
        title = resolve_root_thread_title(os.getuid(), "native-sub-1", db_path=self.db_path)
        self.assertEqual(title, "Main Feature Thread")

    def test_legacy_projection_threads_fallback(self) -> None:
        title = resolve_root_thread_title(os.getuid(), "legacy-1", db_path=self.db_path)
        self.assertEqual(title, "Legacy Thread Name")

    def test_missing_db_returns_none(self) -> None:
        title = resolve_root_thread_title(os.getuid(), "root-1", db_path="/nonexistent/state.sqlite")
        self.assertIsNone(title)


if __name__ == "__main__":
    unittest.main()
