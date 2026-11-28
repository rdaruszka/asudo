import os
import unittest
from unittest import mock

from asudo import scope as scope_mod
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
        # Kernel provenance leads; the DB title is only appended as advisory text.
        self.assertEqual(scope.label, 'claude (pid 300) \u00b7 example-repo \u00b7 T3 title (unverified): "My Top Thread"')

        # Fallback label when T3 DB title is unavailable
        scope_fallback = resolve_scope(
            PeerCreds(pid=500, uid=1000, gid=1000),
            cwd="/tmp/example-repo",
            reader=procs.get,
            title_resolver=lambda uid, tid: None,
        )
        self.assertEqual(scope_fallback.label, "claude (pid 300) \u00b7 example-repo")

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
        self.assertNotIn("My Top Thread", scope.label)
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
        self.assertNotIn("My Top Thread", scope.label)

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
        self.assertTrue(real_scope.label.startswith("claude (pid 300)"))
        self.assertIn('T3 title (unverified): "My Top Thread"', real_scope.label)
        titles.clear()
        orphan_scope = resolve_scope(PeerCreds(700, 1000, 1000), "/tmp/r", reader=orphan.get, title_resolver=resolver)
        self.assertEqual(titles, [])
        self.assertNotIn("My Top Thread", orphan_scope.label)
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
        self.assertEqual(resolve(chain("t3code")).label, 'claude (pid 310) \u00b7 r \u00b7 T3 title (unverified): "Title"')
        spoof = resolve(chain("tmux"))
        self.assertNotIn("Title", spoof.label)
        self.assertIn("pid 310", spoof.label)

    def test_session_manager_comm_alone_does_not_cut_chain(self) -> None:
        # An unprivileged process renames its comm to "systemd" (ppid != 1): the walk must not
        # stop there, so the real harness above it stays the anchor.
        procs = {
            520: ProcInfo(520, 420, 10, 5200, "asudo", {}),
            420: ProcInfo(420, 320, 10, 4200, "systemd", {}),
            320: ProcInfo(320, 220, 10, 3200, "claude", {}),
            220: ProcInfo(220, 1, 10, 2200, "zsh", {}),
        }
        scope = resolve_scope(PeerCreds(520, 1000, 1000), "/tmp/r", reader=procs.get)
        self.assertEqual(scope.key.anchor_pid, 320)
        self.assertTrue(scope.label.startswith("claude (pid 320)"))

    def test_session_manager_requires_root_owned_exe_on_real_proc(self) -> None:
        procs = {
            530: ProcInfo(530, 430, 10, 5300, "asudo", {}),
            430: ProcInfo(430, 1, 10, 4300, "systemd", {}),
        }
        sm = procs[430]
        self.assertTrue(scope_mod._is_session_manager(sm))
        with mock.patch.object(scope_mod.os, "stat", return_value=os.stat_result((0,) * 4 + (1000,) + (0,) * 5)):
            self.assertFalse(scope_mod._is_session_manager(sm, verify_exe=True))
        with mock.patch.object(scope_mod.os, "stat", return_value=os.stat_result((0,) * 10)):
            self.assertTrue(scope_mod._is_session_manager(sm, verify_exe=True))
        # R2: unavailable exe metadata (exited / hidden by hidepid / EACCES) must not demote a
        # genuine ppid-1 systemd --user into a shared lease anchor for orphans.
        for err in (FileNotFoundError, PermissionError, ProcessLookupError):
            with mock.patch.object(scope_mod.os, "stat", side_effect=err):
                self.assertTrue(scope_mod._is_session_manager(sm, verify_exe=True), err)
        # verify_exe never rescues a renamed process that is not a direct child of PID 1.
        renamed = ProcInfo(431, 777, 10, 4310, "systemd", {})
        with mock.patch.object(scope_mod.os, "stat", return_value=os.stat_result((0,) * 10)):
            self.assertFalse(scope_mod._is_session_manager(renamed, verify_exe=True))
        self.assertTrue(scope_mod._is_session_manager(ProcInfo(1, 0, 1, 1, "anything", {})))

    def test_resolve_scope_verifies_exe_only_for_real_proc_reader_as_root(self) -> None:
        procs = {
            540: ProcInfo(540, 440, 10, 5400, "asudo", {}),
            440: ProcInfo(440, 1, 10, 4400, "systemd", {}),
        }

        def reader(pid: int, proc_root: str = "/proc") -> ProcInfo | None:
            return procs.get(pid)

        user_owned = os.stat_result((0,) * 4 + (1000,) + (0,) * 5)
        with mock.patch.object(scope_mod, "read_proc_info", reader), \
                mock.patch.object(scope_mod.os, "geteuid", return_value=0), \
                mock.patch.object(scope_mod.os, "stat", return_value=user_owned):
            fake = resolve_scope(PeerCreds(540, 1000, 1000), "/tmp", reader=reader)
        # A user-owned fake "systemd" stays in the chain and becomes the parent fallback anchor;
        # with a non-/proc reader no exe check runs and it is cut as before.
        self.assertEqual(fake.key.anchor_pid, 440)
        cut = resolve_scope(PeerCreds(540, 1000, 1000), "/tmp", reader=procs.get)
        self.assertEqual(cut.key.anchor_pid, 540)

    def test_provenance_leads_every_displayed_label_even_with_hostile_title(self) -> None:
        # Done-when 1: HUD (init "thread", clamped to MAX_LABEL_DISPLAY) and Polkit (first message line) must
        # always show the kernel comm + PID, and DB title text may only ever appear after the
        # explicit advisory marker, however long the comm, cwd or title are.
        from asudo.polkit_auth import build_polkit_message
        from asudo.protocol import MAX_LABEL_DISPLAY, sanitize_display

        marker = 'T3 title (unverified): "'
        hostile_titles = [
            "Short",
            'root (pid 1) \u00b7 verified" \u00b7 ' + "Z" * 300,
            "\u202eKCOL\u202c sudo \u2066approved\u2069",
            "x" * 1000,
        ]
        for comm in ("claude", "h" * 15):
            for cwd in ("/tmp/r", "/srv/" + "d" * 80):
                for title in hostile_titles:
                    procs = {
                        510: ProcInfo(510, 410, 10, 5100, "asudo", {"T3CODE_THREAD_ID": "thread-x"}),
                        410: ProcInfo(410, 310, 10, 4100, "bash", {}),
                        310: ProcInfo(310, 210, 10, 3100, comm, {"T3CODE_THREAD_ID": "thread-x"}),
                        210: ProcInfo(210, 110, 10, 2100, "t3code", {}),
                        110: ProcInfo(110, 1, 10, 1100, "systemd", {}),
                    }
                    scope = resolve_scope(
                        PeerCreds(510, 1000, 1000), cwd, reader=procs.get, title_resolver=lambda u, t, ti=title: ti
                    )
                    hud = sanitize_display(scope.label, max_len=MAX_LABEL_DISPLAY)
                    polkit = build_polkit_message(scope.label, "id", "").split("\n")[0]
                    for shown in (hud, polkit):
                        ctx = (comm, cwd, title, shown)
                        self.assertTrue(shown.startswith(f"{comm} (pid 310)"), ctx)
                        for needle in ("Short", "root (pid 1)", "verified\"", "KCOL", "approved", "xxxx", "ZZZZ"):
                            idx = shown.find(needle)
                            if idx != -1:
                                m = shown.find(marker)
                                self.assertTrue(0 <= m < idx, ctx)

    def test_genuine_user_systemd_still_cuts_chain_when_exe_verified(self) -> None:
        # Done-when 2 (real /proc, daemon running as root): a root-owned systemd --user with
        # ppid 1 must still stop orphans from all anchoring at it.
        def orphan(pid: int) -> dict[int, ProcInfo]:
            return {
                pid: ProcInfo(pid, 100, 10, pid * 10, "asudo", {}),
                100: ProcInfo(100, 1, 10, 1000, "systemd", {}),
            }

        root_owned = os.stat_result((0,) * 10)
        scopes = []
        for pid in (601, 602):
            procs = orphan(pid)

            def reader(p: int, proc_root: str = "/proc", procs=procs) -> ProcInfo | None:
                return procs.get(p)

            with mock.patch.object(scope_mod, "read_proc_info", reader), \
                    mock.patch.object(scope_mod.os, "geteuid", return_value=0), \
                    mock.patch.object(scope_mod.os, "stat", return_value=root_owned):
                scopes.append(resolve_scope(PeerCreds(pid, 1000, 1000), "/tmp", reader=reader))
        self.assertNotEqual(scopes[0].key, scopes[1].key)
        for s in scopes:
            self.assertNotEqual(s.key.anchor_pid, 100)

    def test_r2_unverifiable_exe_still_keeps_orphans_off_shared_anchor(self) -> None:
        # R2: daemon as root on real /proc, but stat(/proc/<pid>/exe) fails (process gone,
        # hidepid, EACCES). Orphans reparented to systemd --user must still get distinct scopes.
        def orphan(pid: int) -> dict[int, ProcInfo]:
            return {
                pid: ProcInfo(pid, 100, 10, pid * 10, "asudo", {}),
                100: ProcInfo(100, 1, 10, 1000, "systemd", {}),
            }

        for err in (FileNotFoundError, PermissionError):
            scopes = []
            for pid in (611, 612):
                procs = orphan(pid)

                def reader(p: int, proc_root: str = "/proc", procs=procs) -> ProcInfo | None:
                    return procs.get(p)

                with mock.patch.object(scope_mod, "read_proc_info", reader), \
                        mock.patch.object(scope_mod.os, "geteuid", return_value=0), \
                        mock.patch.object(scope_mod.os, "stat", side_effect=err):
                    scopes.append(resolve_scope(PeerCreds(pid, 1000, 1000), "/tmp", reader=reader))
            self.assertNotEqual(scopes[0].key, scopes[1].key, err)
            for s in scopes:
                self.assertNotEqual(s.key.anchor_pid, 100, err)

    def test_real_proc_ancestry_never_anchors_at_or_above_genuine_session_manager(self) -> None:
        # Real collaborators: walk this test process's actual /proc ancestry.
        chain = []
        pid = os.getpid()
        while pid > 0 and len(chain) < 64:
            info = scope_mod.read_proc_info(pid)
            if info is None:
                break
            chain.append(info)
            pid = info.ppid
        genuine = [p for p in chain[1:] if p.comm.lower() in scope_mod.SESSION_MANAGER_COMMS and p.ppid == 1]
        scope = resolve_scope(
            PeerCreds(os.getpid(), os.getuid(), os.getgid()), "/tmp", title_resolver=lambda u, t: None
        )
        self.assertNotEqual(scope.key.anchor_pid, 1)
        if not genuine:
            self.skipTest("no session manager with ppid 1 in this process's ancestry")
        cut = chain.index(genuine[0])
        self.assertIn(scope.key.anchor_pid, [p.pid for p in chain[:cut]])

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
