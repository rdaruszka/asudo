import unittest

from asudo.scope import PeerCreds, ProcInfo, parse_proc_environ, parse_proc_stat, resolve_scope


def make_stat(pid: int, comm: str, ppid: int, session: int, starttime: int) -> str:
    # Fields 3..22: state, ppid, pgrp, session, tty_nr, tpgid, flags, minflt, cminflt,
    # majflt, cmajflt, utime, stime, cutime, cstime, priority, nice, num_threads, itrealvalue, starttime
    fields = ["S", str(ppid), str(pid), str(session)] + ["0"] * 15 + [str(starttime)]
    return f"{pid} ({comm}) " + " ".join(fields) + "\n"


class TestScope(unittest.TestCase):
    def test_parse_proc_stat_with_parens_and_spaces(self) -> None:
        raw = make_stat(42, "weird (proc) name", ppid=10, session=5, starttime=987654)
        comm, ppid, session, starttime = parse_proc_stat(raw)
        self.assertEqual(comm, "weird (proc) name")
        self.assertEqual(ppid, 10)
        self.assertEqual(session, 5)
        self.assertEqual(starttime, 987654)

    def test_parse_proc_environ(self) -> None:
        env = parse_proc_environ(b"A=1\x00T3CODE_THREAD_ID=thread-abc\x00MALFORMED\x00B=x=y\x00")
        self.assertEqual(env, {"A": "1", "T3CODE_THREAD_ID": "thread-abc", "B": "x=y"})

    def test_t3_thread_scope_and_anti_spoofing(self) -> None:
        # Subshell tries to spoof T3CODE_THREAD_ID, but highest ancestor with T3CODE_THREAD_ID wins.
        procs = {
            500: ProcInfo(500, 400, 10, 5000, "asudo", {"T3CODE_THREAD_ID": "spoofed-thread"}),
            400: ProcInfo(400, 300, 10, 4000, "bash", {"T3CODE_THREAD_ID": "spoofed-thread"}),
            300: ProcInfo(300, 200, 10, 3000, "claude", {"T3CODE_THREAD_ID": "real-thread-1111"}),
            200: ProcInfo(200, 100, 10, 2000, "t3code", {}),
            100: ProcInfo(100, 1, 10, 1000, "systemd", {}),
        }
        scope = resolve_scope(
            PeerCreds(pid=500, uid=1000, gid=1000),
            cwd="/tmp/example-repo",
            reader=procs.get,
            title_resolver=lambda uid, tid: "My Top Thread" if tid == "real-thread-1111" else None,
        )
        self.assertEqual(scope.key.anchor_pid, 300)
        self.assertEqual(scope.key.anchor_starttime, 3000)
        self.assertEqual(scope.key.thread_id, "real-thread-1111")
        self.assertEqual(scope.harness, "claude")
        self.assertEqual(scope.label, "My Top Thread")

        # Fallback label when T3 DB title is unavailable
        scope_fallback = resolve_scope(
            PeerCreds(pid=500, uid=1000, gid=1000),
            cwd="/tmp/example-repo",
            reader=procs.get,
            title_resolver=lambda uid, tid: None,
        )
        self.assertEqual(scope_fallback.label, "claude (example-repo)")

    def test_t3_thread_id_without_t3code_ancestor_is_unverified(self) -> None:
        procs = {
            800: ProcInfo(800, 790, 40, 8000, "asudo", {}),
            790: ProcInfo(790, 780, 40, 7900, "bash", {"T3CODE_THREAD_ID": "real-thread-1111"}),
            780: ProcInfo(780, 1, 40, 7800, "zsh", {}),
        }
        calls: list[str] = []

        def resolver(uid: int, tid: str) -> str | None:
            calls.append(tid)
            return "My Top Thread"

        scope = resolve_scope(PeerCreds(800, 1000, 1000), "/tmp/repo", reader=procs.get, title_resolver=resolver)
        self.assertEqual(calls, [])
        self.assertNotEqual(scope.label, "My Top Thread")
        self.assertIn("unverified", scope.label)
        self.assertIn("pid 790", scope.label)
        self.assertIn("bash", scope.label)

    def test_other_thread_env_keys_never_resolve_t3_titles(self) -> None:
        procs = {
            810: ProcInfo(810, 300, 40, 8100, "asudo", {}),
            300: ProcInfo(300, 200, 40, 3000, "claude", {"CLAUDE_SESSION_ID": "real-thread-1111"}),
            200: ProcInfo(200, 1, 40, 2000, "t3code", {}),
        }
        scope = resolve_scope(
            PeerCreds(810, 1000, 1000),
            "/tmp/repo",
            reader=procs.get,
            title_resolver=lambda uid, tid: "My Top Thread",
        )
        self.assertNotEqual(scope.label, "My Top Thread")

    def test_orphans_reparented_to_session_manager_do_not_share_anchor(self) -> None:
        def orphan(pid: int) -> dict[int, ProcInfo]:
            return {
                pid: ProcInfo(pid, 900, 50, pid * 10, "asudo", {}),
                900: ProcInfo(900, 1, 50, 9000, "systemd", {}),
            }

        scope_a = resolve_scope(PeerCreds(901, 1000, 1000), "/tmp", reader=orphan(901).get)
        scope_b = resolve_scope(PeerCreds(902, 1000, 1000), "/tmp", reader=orphan(902).get)
        self.assertNotEqual(scope_a.key.anchor_pid, 900)
        self.assertNotEqual(scope_b.key.anchor_pid, 900)
        self.assertNotEqual(scope_a.key, scope_b.key)

    def test_double_forked_t3_child_reparented_to_systemd_is_not_verified(self) -> None:
        # A process forked off a real T3 thread inherits T3CODE_THREAD_ID, then double-forks so
        # systemd --user adopts it. It must neither show the thread title nor anchor on systemd.
        real = {
            500: ProcInfo(500, 300, 10, 5000, "asudo", {"T3CODE_THREAD_ID": "real-thread-1111"}),
            300: ProcInfo(300, 200, 10, 3000, "claude", {"T3CODE_THREAD_ID": "real-thread-1111"}),
            200: ProcInfo(200, 100, 10, 2000, "t3code", {}),
            100: ProcInfo(100, 1, 10, 1000, "systemd", {}),
        }
        orphan = {
            700: ProcInfo(700, 100, 77, 7000, "asudo", {"T3CODE_THREAD_ID": "real-thread-1111"}),
            100: ProcInfo(100, 1, 10, 1000, "systemd", {}),
        }
        titles: list[str] = []

        def resolver(uid: int, tid: str) -> str | None:
            titles.append(tid)
            return "My Top Thread"

        real_scope = resolve_scope(PeerCreds(500, 1000, 1000), "/tmp/r", reader=real.get, title_resolver=resolver)
        self.assertEqual(real_scope.label, "My Top Thread")
        titles.clear()
        orphan_scope = resolve_scope(PeerCreds(700, 1000, 1000), "/tmp/r", reader=orphan.get, title_resolver=resolver)
        self.assertEqual(titles, [])
        self.assertNotEqual(orphan_scope.label, "My Top Thread")
        self.assertIn("unverified", orphan_scope.label)
        self.assertNotEqual(orphan_scope.key.anchor_pid, 100)
        self.assertNotEqual(orphan_scope.key, real_scope.key)

    def test_t3_title_resolved_only_with_t3code_above_carrier(self) -> None:
        # Same chain shape; only the orchestrator binary differs. A look-alike parent is not t3code.
        def chain(orch: str) -> dict[int, ProcInfo]:
            return {
                510: ProcInfo(510, 310, 10, 5100, "asudo", {}),
                310: ProcInfo(310, 210, 10, 3100, "claude", {"T3CODE_THREAD_ID": "tid-9"}),
                210: ProcInfo(210, 1, 10, 2100, orch, {}),
            }

        resolve = lambda procs: resolve_scope(  # noqa: E731
            PeerCreds(510, 1000, 1000), "/tmp/r", reader=procs.get, title_resolver=lambda uid, tid: "Title"
        )
        self.assertEqual(resolve(chain("t3code")).label, "Title")
        spoof = resolve(chain("tmux"))
        self.assertNotEqual(spoof.label, "Title")
        self.assertIn("pid 310", spoof.label)

    def test_parallel_threads_produce_distinct_scopes(self) -> None:
        procs_a = {
            501: ProcInfo(501, 301, 10, 5001, "asudo", {"T3CODE_THREAD_ID": "thread-aaa"}),
            301: ProcInfo(301, 200, 10, 3001, "codex", {"T3CODE_THREAD_ID": "thread-aaa"}),
            200: ProcInfo(200, 1, 10, 2000, "t3code", {}),
        }
        procs_b = {
            502: ProcInfo(502, 302, 10, 5002, "asudo", {"T3CODE_THREAD_ID": "thread-bbb"}),
            302: ProcInfo(302, 200, 10, 3002, "codex", {"T3CODE_THREAD_ID": "thread-bbb"}),
            200: ProcInfo(200, 1, 10, 2000, "t3code", {}),
        }
        scope_a = resolve_scope(PeerCreds(501, 1000, 1000), "/tmp/repo", reader=procs_a.get)
        scope_b = resolve_scope(PeerCreds(502, 1000, 1000), "/tmp/repo", reader=procs_b.get)
        self.assertNotEqual(scope_a.key, scope_b.key)

    def test_standalone_harness_fallback(self) -> None:
        procs = {
            600: ProcInfo(600, 550, 20, 6000, "asudo", {}),
            550: ProcInfo(550, 500, 20, 5500, "bash", {}),
            500: ProcInfo(500, 400, 20, 5000, "codex", {}),
            400: ProcInfo(400, 1, 20, 4000, "zsh", {}),
        }
        scope = resolve_scope(PeerCreds(600, 1000, 1000), "/tmp/work", reader=procs.get)
        self.assertEqual(scope.key.anchor_pid, 500)
        self.assertEqual(scope.harness, "codex")
        self.assertEqual(scope.key.thread_id, "")

    def test_generic_shell_fallback(self) -> None:
        procs = {
            700: ProcInfo(700, 650, 30, 7000, "asudo", {}),
            650: ProcInfo(650, 1, 30, 6500, "fish", {}),
        }
        scope = resolve_scope(PeerCreds(700, 1000, 1000), "/tmp/work", reader=procs.get)
        self.assertEqual(scope.key.anchor_pid, 650)
        self.assertEqual(scope.harness, "fish")


if __name__ == "__main__":
    unittest.main()
