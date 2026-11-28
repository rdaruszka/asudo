"""Caller identity and per-agent scope resolution via SO_PEERCRED and /proc."""

from __future__ import annotations

import errno
import os
import pwd
import select
import signal
import socket
import struct
import sys
from dataclasses import dataclass
from typing import Callable

from .protocol import sanitize_display
from .t3_threads import resolve_root_thread_title

KNOWN_AGENT_HARNESSES = frozenset({
    "antigravity",
    "claude",
    "codex",
    "aider",
    "goose",
    "opencode",
    "pi",
})

ORCHESTRATOR_COMMS = frozenset({
    "t3code",
})

# Session managers / subreapers that adopt orphaned (double-forked) processes.
# They are shared by unrelated processes, so they must never anchor a lease.
SESSION_MANAGER_COMMS = frozenset({
    "systemd",
    "init",
    "upstart",
    "runit",
    "runsv",
    "s6-svscan",
    "s6-supervise",
    "dinit",
    "tini",
    "dumb-init",
})

T3_THREAD_ENV_KEY = "T3CODE_THREAD_ID"

THREAD_ENV_KEYS = (
    "T3CODE_THREAD_ID",
    "ANTIGRAVITY_CONVERSATION_ID",
    "CLAUDE_SESSION_ID",
    "CODEX_THREAD_ID",
)

MAX_ENVIRON_BYTES = 256 * 1024
# SO_PEERPIDFD (Linux >= 6.5); older Python builds may not export the constant.
SO_PEERPIDFD = getattr(socket, "SO_PEERPIDFD", 77) if sys.platform.startswith("linux") else None


@dataclass(frozen=True)
class PeerCreds:
    pid: int
    uid: int
    gid: int
    # pidfd pinning the connecting process (SO_PEERPIDFD), or -1 when unavailable.
    pidfd: int = -1


@dataclass(frozen=True)
class ProcInfo:
    pid: int
    ppid: int
    session: int
    starttime: int
    comm: str
    environ: dict[str, str]
    state: str = ""


@dataclass(frozen=True)
class ScopeKey:
    """Unique, kernel-anchored identity for an agent's elevation lease."""

    uid: int
    anchor_pid: int
    anchor_starttime: int
    thread_id: str  # Empty string if scoped purely by anchor process


@dataclass(frozen=True)
class CallerScope:
    creds: PeerCreds
    caller_starttime: int
    username: str
    key: ScopeKey
    label: str
    harness: str


def _pidfd_pid(pidfd: int) -> int:
    """Return the PID a pidfd refers to (-1 if the process has exited)."""
    with open(f"/proc/self/fdinfo/{pidfd}", "r", encoding="ascii", errors="replace") as f:
        for line in f:
            if line.startswith("Pid:"):
                return int(line.split()[1])
    raise OSError("pidfd fdinfo lacks Pid field")


def get_peer_creds(sock: socket.socket) -> PeerCreds:
    """Return peer credentials, pinning the peer with SO_PEERPIDFD when available.

    SO_PEERCRED's PID can be recycled if the peer exits; a pidfd refers to the
    exact connecting process, so the daemon can later confirm (via
    peer_still_alive) that /proc data it read belonged to that process.
    """
    raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    pid, uid, gid = struct.unpack("3i", raw)
    if SO_PEERPIDFD is None:
        return PeerCreds(pid=pid, uid=uid, gid=gid)
    try:
        pidfd = sock.getsockopt(socket.SOL_SOCKET, SO_PEERPIDFD)
    except OSError as exc:
        # Fall back only when the kernel lacks SO_PEERPIDFD; any other failure
        # (peer gone, fd exhaustion, ...) rejects the peer.
        if exc.errno in (errno.ENOPROTOOPT, errno.EOPNOTSUPP):
            return PeerCreds(pid=pid, uid=uid, gid=gid)
        raise
    try:
        pidfd_pid = _pidfd_pid(pidfd)
    except (OSError, ValueError) as exc:
        os.close(pidfd)
        raise OSError(f"Unable to inspect peer pidfd: {exc}") from exc
    if pidfd_pid <= 0:
        os.close(pidfd)
        raise ProcessLookupError("Peer process has already exited")
    return PeerCreds(pid=pidfd_pid, uid=uid, gid=gid, pidfd=pidfd)


def peer_still_alive(creds: PeerCreds) -> bool:
    """True unless the pinned peer process is known to have exited.

    Without a pidfd (old kernels) this cannot be checked and returns True.
    """
    if creds.pidfd < 0:
        return True
    # A pidfd polls readable once the process has exited, even while it is an
    # unreaped zombie (which pidfd_send_signal(..., 0) still reports as alive).
    try:
        poller = select.poll()
        poller.register(creds.pidfd, select.POLLIN)
        if poller.poll(0):
            return False
    except OSError:
        pass
    try:
        signal.pidfd_send_signal(creds.pidfd, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


def close_peer_creds(creds: PeerCreds) -> None:
    if creds.pidfd >= 0:
        try:
            os.close(creds.pidfd)
        except OSError:
            pass


def parse_proc_stat(stat_text: str) -> tuple[str, int, int, int, str]:
    """Parse /proc/<pid>/stat -> (comm, ppid, session, starttime, state)."""
    lparen = stat_text.index("(")
    rparen = stat_text.rindex(")")
    comm = stat_text[lparen + 1 : rparen]
    fields = stat_text[rparen + 2 :].split()
    if len(fields) < 20:
        raise ValueError(f"Unexpected /proc/stat field count: {len(fields)}")
    state = fields[0]
    ppid = int(fields[1])
    session = int(fields[3])
    starttime = int(fields[19])
    return comm, ppid, session, starttime, state


def parse_proc_environ(raw: bytes) -> dict[str, str]:
    env: dict[str, str] = {}
    for entry in raw.split(b"\x00"):
        if not entry or b"=" not in entry:
            continue
        k, v = entry.split(b"=", 1)
        try:
            key = k.decode("utf-8", errors="replace")
            val = v.decode("utf-8", errors="replace")
        except Exception:
            continue
        env[key] = val
    return env


def read_proc_info(pid: int, proc_root: str = "/proc") -> ProcInfo | None:
    try:
        with open(f"{proc_root}/{pid}/stat", "r", encoding="utf-8", errors="replace") as f:
            comm, ppid, session, starttime, state = parse_proc_stat(f.read())
    except (OSError, ValueError):
        return None

    env: dict[str, str] = {}
    try:
        with open(f"{proc_root}/{pid}/environ", "rb") as f:
            raw = f.read(MAX_ENVIRON_BYTES)
        if len(raw) >= MAX_ENVIRON_BYTES and not raw.endswith(b"\x00"):
            # Hit the cap mid-entry: drop the truncated trailing variable.
            raw = raw[: raw.rfind(b"\x00") + 1]
        env = parse_proc_environ(raw)
    except OSError:
        pass

    return ProcInfo(
        pid=pid,
        ppid=ppid,
        session=session,
        starttime=starttime,
        comm=comm,
        environ=env,
        state=state,
    )


def walk_ancestry(
    start_pid: int,
    reader: Callable[[int], ProcInfo | None] = read_proc_info,
    max_depth: int = 64,
) -> list[ProcInfo]:
    """Return [caller, parent, grandparent, ...] stopping before PID 1 or loops."""
    chain: list[ProcInfo] = []
    seen: set[int] = set()
    pid = start_pid
    for _ in range(max_depth):
        if pid <= 1 or pid in seen:
            break
        seen.add(pid)
        info = reader(pid)
        if info is None:
            break
        chain.append(info)
        if info.ppid <= 1 or info.ppid == pid:
            break
        pid = info.ppid
    return chain


def is_anchor_alive(
    anchor_pid: int,
    anchor_starttime: int,
    reader: Callable[[int], ProcInfo | None] = read_proc_info,
) -> bool:
    """Verify the anchor process still exists, is not a zombie, and has not been PID-recycled."""
    info = reader(anchor_pid)
    if info is None or info.starttime != anchor_starttime:
        return False
    return info.state not in ("Z", "X")


def _extract_thread_id(env: dict[str, str]) -> tuple[str, str]:
    """Return (env_key, thread_id) for the first thread env var present, or ("", "")."""
    for key in THREAD_ENV_KEYS:
        val = env.get(key, "").strip()
        if val:
            return key, val
    return "", ""


def _exe_is_root_owned(pid: int, proc_root: str = "/proc") -> bool | None:
    """True/False when the exe owner is known; None when the metadata is unavailable."""
    try:
        return os.stat(f"{proc_root}/{pid}/exe").st_uid == 0
    except OSError:
        return None


def _is_session_manager(proc: ProcInfo, verify_exe: bool = False) -> bool:
    """True for PID 1 or a genuine session manager / subreaper (e.g. systemd --user).

    comm is writable by any process (prctl(PR_SET_NAME) / /proc/self/comm), so a matching
    name alone never cuts the chain: the process must also be a direct child of PID 1 and,
    when verifiable against the real /proc, not run an executable confirmed as non-root-owned.
    Unavailable exe metadata still counts as a session manager, so an unverifiable genuine
    systemd --user never becomes a shared lease anchor for orphans.
    """
    if proc.pid <= 1:
        return True
    if proc.comm.lower() not in SESSION_MANAGER_COMMS or proc.ppid != 1:
        return False
    return not verify_exe or _exe_is_root_owned(proc.pid) is not False


def lookup_username(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def resolve_scope(
    creds: PeerCreds,
    cwd: str = "",
    reader: Callable[[int], ProcInfo | None] = read_proc_info,
    title_resolver: Callable[[int, str], str | None] = resolve_root_thread_title,
) -> CallerScope:
    """Resolve an unforgeable per-agent scope for the connecting process.

    Priority:
      1. Highest ancestor carrying a thread/conversation env var (e.g. T3CODE_THREAD_ID).
         Reading from the highest ancestor prevents ephemeral child shells from
         spoofing another thread's ID. A T3 thread title is only resolved when that
         ancestor runs under t3code; otherwise the label is marked unverified. Even a
         resolved title is advisory and never replaces the kernel-derived provenance.
      2. Highest ancestor matching a known agent harness binary (claude, codex, etc.),
         or direct child of a known orchestrator (t3code).
      3. Direct parent process (e.g. interactive terminal shell testing asudo).
    """
    chain = walk_ancestry(creds.pid, reader=reader)
    if not chain:
        raise RuntimeError(f"Unable to inspect caller process {creds.pid}")

    caller = chain[0]
    username = lookup_username(creds.uid)

    # Never look at or above a session manager / subreaper (systemd --user, init, ...):
    # orphaned or double-forked processes reparented to it would otherwise all share it
    # as a single common lease anchor.
    # The executable owner is only verifiable against the real /proc, and only root can stat
    # /proc/<pid>/exe of arbitrary processes.
    verify_exe = reader is read_proc_info and os.geteuid() == 0
    for idx, proc in enumerate(chain):
        if idx > 0 and _is_session_manager(proc, verify_exe=verify_exe):
            chain = chain[:idx]
            break

    # 1. Highest ancestor with a thread ID (closest to orchestrator, not forgeable by subshells)
    anchor: ProcInfo | None = None
    thread_id = ""
    thread_verified = False
    t3_unverified = False
    for idx in range(len(chain) - 1, -1, -1):
        env_key, tid = _extract_thread_id(chain[idx].environ)
        if tid:
            anchor = chain[idx]
            thread_id = tid
            if env_key == T3_THREAD_ENV_KEY:
                # Only trust a T3 thread ID (and its title) when the carrier runs under t3code.
                thread_verified = any(p.comm.lower() in ORCHESTRATOR_COMMS for p in chain[idx + 1 :])
                t3_unverified = not thread_verified
            break

    # 2. Direct child of a known orchestrator (e.g. harness under t3code)
    if anchor is None:
        for idx, proc in enumerate(chain[:-1]):
            parent = chain[idx + 1]
            if parent.comm.lower() in ORCHESTRATOR_COMMS:
                anchor = proc
                break

    # 3. Known standalone agent harness binary in ancestry
    if anchor is None:
        for proc in reversed(chain):
            if proc.comm.lower() in KNOWN_AGENT_HARNESSES:
                anchor = proc
                break

    # 4. Fallback: parent shell/process (or caller itself if parent unavailable / a session manager)
    if anchor is None:
        anchor = chain[1] if len(chain) > 1 else caller

    harness = sanitize_display(anchor.comm, max_len=32) or "agent"
    thread_title = title_resolver(creds.uid, thread_id) if thread_verified else None

    cwd_base = sanitize_display(os.path.basename(cwd.rstrip("/")) if cwd else "", max_len=40)
    # Kernel-derived provenance (anchor comm + PID) always leads the label. A T3 thread title
    # comes from a user-writable database, so it is only appended last as advisory text.
    parts = [f"{harness} (pid {anchor.pid})"]
    if t3_unverified:
        parts.append("unverified T3 thread")
    if cwd_base:
        parts.append(cwd_base)
    clean_title = sanitize_display(thread_title or "", max_len=60)
    if clean_title:
        parts.append(f'T3 title (unverified): "{clean_title}"')
    label = " \u00b7 ".join(parts)

    key = ScopeKey(
        uid=creds.uid,
        anchor_pid=anchor.pid,
        anchor_starttime=anchor.starttime,
        thread_id=thread_id,
    )
    return CallerScope(
        creds=creds,
        caller_starttime=caller.starttime,
        username=username,
        key=key,
        label=label,
        harness=harness,
    )
