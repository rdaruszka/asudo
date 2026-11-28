"""The real asudo-prompt main() and HUD, driven headless through its stdin/stdout protocol.

tests/prompt_main_harness.cpp compiles prompt/asudo_prompt.cpp unchanged and runs its
main() on Qt's offscreen platform (only the Wayland platform-name check and the
layer-shell probe are pointed at stand-ins). These tests cover:

* init framing: status lines that arrive in the same read as the init line are acted on;
* the keyboard hold: when the daemon goes away (EOF) or approves by fingerprint
  ("matched") while the user is still typing, the HUD keeps the keyboard for a while
  instead of vanishing and letting the rest of the password reach the window below,
  but a submitted password or an empty field closes at once;
* overflow cues: any text view whose laid-out text is taller than its viewport shows a
  visible cue, stdin is sized by wrapped (visual) lines, and truncation notices are
  labels outside every scroll area.
"""

import json
import os
import queue
import shutil
import subprocess
import tempfile
import threading
import time
import unittest

from asudo.daemon import build_stdin_preview
from asudo.protocol import MAX_CWD_DISPLAY, format_command, sanitize_display

from test_prompt_binary import FakeCompositor, _pkg_config

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROMPT_SRC = os.path.join(ROOT, "prompt", "asudo_prompt.cpp")
HARNESS_SRC = os.path.join(ROOT, "tests", "prompt_main_harness.cpp")
_QT_FLAGS = _pkg_config("--cflags", "--libs", "Qt6Widgets", "Qt6Gui", "Qt6Core", "wayland-client")

# A fast close is well under the HUD's 1.5 s keyboard-hold idle time; a hold outlasts it.
FAST_EXIT_S = 0.8
HOLD_ALIVE_S = 1.0

CLOSE = b'{"type":"status","state":"close"}\n'
MATCHED = b'{"type":"status","state":"matched"}\n'


def _init(**overrides) -> dict:
    msg = {"type": "init", "thread": "t", "command": "id", "cwd": "/tmp", "reason": "r",
           "grant": "This command only", "fprint": False}
    msg.update(overrides)
    return msg


class _Prompt:
    """A running harness: stdin is the daemon side, stdout/stderr are collected in threads."""

    def __init__(self, harness: str, env: dict) -> None:
        self.proc = subprocess.Popen([harness], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, env=env)
        self.stdout: list[dict] = []
        self.stderr: "queue.Queue[str]" = queue.Queue()
        self._threads = [threading.Thread(target=self._read_out, daemon=True),
                         threading.Thread(target=self._read_err, daemon=True)]
        for t in self._threads:
            t.start()

    def _read_out(self) -> None:
        for line in self.proc.stdout:
            if line.strip():
                self.stdout.append(json.loads(line))

    def _read_err(self) -> None:
        for line in self.proc.stderr:
            self.stderr.put(line.decode(errors="replace").rstrip("\n"))

    def write(self, data: bytes) -> None:
        self.proc.stdin.write(data)
        self.proc.stdin.flush()

    def eof(self) -> None:
        self.proc.stdin.close()

    def wait_stdout(self, frame: dict, timeout: float = 5.0) -> None:
        # Other frames (e.g. "shown") may arrive first; wait for this one specifically.
        deadline = time.monotonic() + timeout
        while frame not in list(self.stdout):
            if time.monotonic() >= deadline:
                raise AssertionError(f"harness never wrote {frame!r}; got {list(self.stdout)!r} "
                                     f"(rc={self.proc.poll()})")
            time.sleep(0.02)

    def wait_stderr(self, prefix: str, timeout: float = 15.0) -> str:
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError(f"harness never wrote {prefix!r} (rc={self.proc.poll()})")
            try:
                line = self.stderr.get(timeout=remaining)
            except queue.Empty:
                continue
            if line.startswith(prefix):
                return line[len(prefix):]

    def exit_within(self, seconds: float) -> int | None:
        try:
            return self.proc.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            return None

    def finish(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait()
        for t in self._threads:
            t.join(timeout=2)
        for f in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            try:
                f.close()
            except (OSError, ValueError):
                pass


@unittest.skipUnless(_QT_FLAGS and shutil.which("g++"), "needs g++ and Qt6/wayland-client development files")
class _HarnessBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.harness = os.path.join(cls._tmp.name, "harness")
        subprocess.run(
            ["g++", "-std=c++20", "-fPIC", "-O1", "-w", f'-DASUDO_PROMPT_SRC="{PROMPT_SRC}"',
             HARNESS_SRC, "-o", cls.harness, *_QT_FLAGS, "-lLayerShellQtInterface"],
            check=True, timeout=300,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def setUp(self) -> None:
        # AF_UNIX paths are short; keep the runtime dir near the root.
        self.runtime_dir = tempfile.mkdtemp(prefix="asudo-wl-", dir="/tmp" if os.path.isdir("/tmp") else None)
        self.addCleanup(shutil.rmtree, self.runtime_dir, True)
        comp = FakeCompositor(self.runtime_dir, ["wl_compositor", "wl_shm", "wl_seat", "zwlr_layer_shell_v1"])
        self.addCleanup(comp.close)

    def start(self, init: dict, *, with_init_write: bytes = b"", **knobs: str) -> _Prompt:
        env = {"PATH": "/usr/bin:/bin", "QT_QPA_PLATFORM": "offscreen", "LANG": "C.UTF-8",
               "HOME": self.runtime_dir, "XDG_RUNTIME_DIR": self.runtime_dir, "WAYLAND_DISPLAY": "wl-fake"}
        env.update({f"HARNESS_{k.upper()}": v for k, v in knobs.items()})
        p = _Prompt(self.harness, env)
        self.addCleanup(p.finish)
        p.write((json.dumps(init) + "\n").encode() + with_init_write)
        return p

    def assert_no_password_sent(self, p: _Prompt) -> None:
        self.assertEqual([m for m in p.stdout if m.get("type") == "password"], [])


class TestInitFraming(_HarnessBase):
    def test_status_line_arriving_with_the_init_line_is_acted_on(self) -> None:
        # Control: with stdin held open and nothing after init, the HUD stays up.
        idle = self.start(_init())
        self.assertIsNone(idle.exit_within(HOLD_ALIVE_S), "HUD exited with no status and stdin open")

        # The daemon's close lands in the same pipe read as init (stdin stays open, so only
        # the close line can end the HUD). A stdio-buffered init read would strand it.
        p = self.start(_init(), with_init_write=CLOSE)
        self.assertEqual(p.exit_within(5.0), 0, "close sent together with init was never seen")
        self.assert_no_password_sent(p)


class TestKeyboardHold(_HarnessBase):
    def test_daemon_gone_with_empty_field_closes_at_once(self) -> None:
        p = self.start(_init(), report="1")
        p.wait_stderr("HARNESS report ")
        p.eof()
        self.assertEqual(p.exit_within(FAST_EXIT_S), 0)

    def test_daemon_gone_while_typing_holds_the_keyboard_then_exits(self) -> None:
        p = self.start(_init(), type="hunter")
        p.wait_stderr("HARNESS typed")
        p.eof()
        self.assertIsNone(p.exit_within(HOLD_ALIVE_S), "HUD vanished on EOF while the user was typing")
        self.assertEqual(p.exit_within(5.0), 0, "keyboard hold never ended")
        self.assert_no_password_sent(p)

    def test_fingerprint_match_while_typing_holds_the_keyboard_then_exits(self) -> None:
        p = self.start(_init(fprint=True), type="hunter")
        p.wait_stderr("HARNESS typed")
        p.write(MATCHED)
        self.assertIsNone(p.exit_within(HOLD_ALIVE_S), "HUD vanished on 'matched' while the user was typing")
        self.assertEqual(p.exit_within(5.0), 0, "keyboard hold never ended")
        self.assert_no_password_sent(p)

    def test_fingerprint_match_with_empty_field_closes_at_once(self) -> None:
        p = self.start(_init(fprint=True), report="1")
        p.wait_stderr("HARNESS report ")
        p.write(MATCHED)
        self.assertEqual(p.exit_within(FAST_EXIT_S), 0)

    def test_match_after_password_submitted_is_not_delayed(self) -> None:
        p = self.start(_init(fprint=True), type="hunter", submit="1")
        p.wait_stderr("HARNESS typed")
        p.wait_stdout({"type": "password", "value": "hunter"})
        p.write(MATCHED)
        self.assertEqual(p.exit_within(FAST_EXIT_S), 0, "submitted password still delayed the close")


class TestOverflowCues(_HarnessBase):
    def report(self, init: dict) -> dict:
        p = self.start(init, report="1")
        report = json.loads(p.wait_stderr("HARNESS report "))
        p.write(CLOSE)
        p.exit_within(5.0)
        return report

    def view(self, report: dict, startswith: str) -> dict:
        found = [v for v in report["views"] if v["text"].startswith(startswith)]
        self.assertEqual(len(found), 1, f"expected one view starting {startswith!r}")
        return found[0]

    def assert_cue_iff_overflow(self, report: dict) -> None:
        # The rule for every text view: a visible cue exactly when the laid-out text is
        # taller than what the viewport shows, and the cue never covers the text.
        self.assertTrue(report["views"])
        for v in report["views"]:
            with self.subTest(view=v["text"][:30]):
                vp = v["viewport"]
                overflowing = v["doc_height"] > vp["h"] + 0.5
                self.assertEqual(bool(v["cues"]), overflowing,
                                 f"doc_height={v['doc_height']} viewport_h={vp['h']} cues={len(v['cues'])}")
                for cue in v["cues"]:
                    self.assertGreaterEqual(cue["rect"]["y"], vp["y"] + vp["h"], "cue covers the text")
                    self.assertLessEqual(cue["rect"]["y"] + cue["rect"]["h"], v["height"], "cue is clipped")

    def test_long_command_cwd_and_stdin_each_show_a_cue(self) -> None:
        cwd = "/srv/" + "/".join(f"dir{i:03d}" for i in range(60))
        self.assertLess(len(cwd), MAX_CWD_DISPLAY)
        report = self.report(_init(
            command=format_command(["sh", "-c", " ".join(f"step{i}" for i in range(300))]),
            cwd=sanitize_display(cwd, max_len=MAX_CWD_DISPLAY),
            stdin=build_stdin_preview(b"".join(b"payload line %d\n" % i for i in range(40)), stdin_eof=True),
        ))
        for start in ("sh -c", "/srv/", "payload line 0"):
            self.assertTrue(self.view(report, start)["cues"], f"no overflow cue on {start!r}")
        self.assert_cue_iff_overflow(report)

    def test_content_that_fits_shows_no_cue(self) -> None:
        report = self.report(_init(command="id -u", cwd="/tmp",
                                   stdin=build_stdin_preview(b"one\ntwo\n", stdin_eof=True)))
        self.assertEqual(len(report["views"]), 3)
        self.assert_cue_iff_overflow(report)
        self.assertFalse(any(v["cues"] for v in report["views"]))

    def test_one_long_stdin_line_is_sized_by_its_wrapped_lines(self) -> None:
        # One logical line that wraps many times: the preview shows five visual lines
        # (not one, as a logical-line count would) and flags the rest.
        stdin = build_stdin_preview(b"curl -fsSL https://example.invalid/x | " + b"A" * 3000 + b"\n", stdin_eof=True)
        self.assertEqual(stdin["lines"], 1)
        v = self.view(self.report(_init(stdin=stdin)), "curl -fsSL")
        shown_lines = v["viewport"]["h"] / v["line_spacing"]
        self.assertGreaterEqual(shown_lines, 4.5, v["viewport"])
        self.assertLessEqual(shown_lines, 5.5, v["viewport"])
        self.assertTrue(v["cues"], "wrapped stdin overflows without a cue")

    def test_truncation_notices_are_labels_outside_any_scroll_area(self) -> None:
        command = format_command(["echo", "x" * 9000])  # longer than the HUD's command cap
        cwd = sanitize_display("/srv/" + "d" * 5000, max_len=MAX_CWD_DISPLAY)
        stdin = build_stdin_preview(b"y" * 20000, stdin_eof=True)
        self.assertTrue(stdin["truncated"])
        cmd_cut = int(command.rsplit("[+", 1)[1].split()[0])
        cwd_cut = int(cwd.rsplit("[+", 1)[1].split()[0])

        report = self.report(_init(command=command, cwd=cwd, stdin=stdin))
        notices = [l["text"] for l in report["labels"] if not l["in_scroll_area"]]
        self.assertTrue(any("ommand" in t and str(cmd_cut) in t for t in notices), notices)
        self.assertTrue(any("irectory" in t and str(cwd_cut) in t for t in notices), notices)
        self.assertTrue(any("tdin" in t and "truncated" in t for t in notices), notices)


if __name__ == "__main__":
    unittest.main()
