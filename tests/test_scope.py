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
        comm, ppid, session, starttime, state = parse_proc_stat(raw)
        self.assertEqual(state, "S")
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
