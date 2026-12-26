# SPDX-License-Identifier: MIT
"""Dropped-privilege PipeWire monitor with O(n) incremental UTF-8 JSON parsing.

Runs `pw-dump --monitor --no-colors` as the active desktop user (dropping
supplementary groups, GID, and UID, then setting PR_SET_PDEATHSIG and checking
getppid()) to detect active audio streams and resolve them to host PIDs: via
`pipewire.sec.pid` for native clients, including Flatpak ones, and via the
number a PulseAudio client reports for itself.
"""

from __future__ import annotations

import codecs
import ctypes
import errno
import json
import os
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Any, Callable, Iterable

from .state import is_pid_owned_by_uid

PR_SET_PDEATHSIG = 1
MAX_BUFFER_BYTES = 4 * 1024 * 1024  # 4 MiB hard cap against overflow/garbage
MAX_JSON_DEPTH = 128
MAX_POLL_READ_ITERS = 32
MAX_POLL_READ_BYTES = 1024 * 1024  # 1 MiB per poll_read() call
MAX_PW_STATE_ENTRIES = 4096
EOF_GRACE_SECONDS = 5.0
RESTART_BACKOFF_SECONDS = 2.0

_PRCTL_FN = None


class StreamParseError(ValueError):
    """Raised on malformed UTF-8, non-JSON garbage, or 4 MiB overflow."""


def _load_prctl():
    """Load and cache libc prctl once in the parent via CDLL(None) / libc.so.6."""
    global _PRCTL_FN
    if _PRCTL_FN is not None:
        return _PRCTL_FN
    last_err: Exception | None = None
    for lib_name in (None, "libc.so.6"):
        try:
            libc = ctypes.CDLL(lib_name, use_errno=True)
            prctl = libc.prctl
            prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
            prctl.restype = ctypes.c_int
            _PRCTL_FN = prctl
            return prctl
        except (OSError, AttributeError) as exc:
            last_err = exc
    raise RuntimeError(f"unable to load libc prctl: {last_err}")


def drop_privileges_and_bind_parent(
    uid: int,
    gid: int,
    parent_pid: int,
    *,
    setgroups_fn=os.setgroups,
    setresgid_fn=os.setresgid,
    setresuid_fn=os.setresuid,
    prctl_fn=None,
    getppid_fn=os.getppid,
    exit_fn=os._exit,
) -> None:
    """Drop privileges in strict order: setgroups -> setresgid -> setresuid -> PR_SET_PDEATHSIG -> getppid."""
    if os.geteuid() == 0:
        if uid <= 0:
            raise ValueError(f"refusing to drop root privileges to non-positive uid {uid}")
        setgroups_fn([])
        setresgid_fn(gid, gid, gid)
        setresuid_fn(uid, uid, uid)
    if prctl_fn is None:
        prctl_fn = _load_prctl()
    rc = prctl_fn(PR_SET_PDEATHSIG, signal.SIGTERM, 0, 0, 0)
    if rc != 0:
        exit_fn(1)
    if getppid_fn() != parent_pid:
        exit_fn(1)


def make_drop_privs_preexec(uid: int, gid: int, parent_pid: int | None = None) -> Callable[[], None]:
    if os.geteuid() == 0 and uid <= 0:
        raise ValueError(f"refusing to spawn child with non-positive uid {uid} from root")
    ppid = os.getpid() if parent_pid is None else parent_pid
    # Pre-load and cache prctl in the parent process BEFORE fork().
    prctl_fn = _load_prctl()

    def _preexec() -> None:
        drop_privileges_and_bind_parent(uid, gid, ppid, prctl_fn=prctl_fn)

    return _preexec


class IncrementalJsonStreamParser:
    """O(n) streaming UTF-8 parser for concatenated top-level JSON arrays/objects.

    Scans each newly arrived byte only once, enforcing a strict maximum buffer
    size (default 4 MiB) and rejecting leading non-JSON garbage.
    """

    def __init__(self, max_bytes: int = MAX_BUFFER_BYTES):
        self.max_bytes = max_bytes
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="strict")
        self._chunks: list[str] = []
        self._buf_bytes: int = 0
        self._depth: int = 0
        self._in_string: bool = False
        self._escape: bool = False

    def reset(self) -> None:
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="strict")
        self._chunks.clear()
        self._buf_bytes = 0
        self._depth = 0
        self._in_string = False
        self._escape = False

    def feed(self, data: bytes) -> list[Any]:
        if not data:
            return []
        try:
            text = self._decoder.decode(data, final=False)
        except UnicodeDecodeError as exc:
            raise StreamParseError(f"invalid UTF-8 in pw-dump stream: {exc}") from exc

        results: list[Any] = []
        seg_start = 0
        n = len(text)
        i = 0

        while i < n:
            ch = text[i]
            if self._depth == 0:
                if ch in " \t\r\n":
                    i += 1
                    seg_start = i
                    continue
                if ch in "[{":
                    self._depth = 1
                    self._in_string = False
                    self._escape = False
                    seg_start = i
                    i += 1
                    continue
                raise StreamParseError(f"unexpected leading token {ch!r} in JSON stream")

            # Inside a top-level JSON value.
            if self._in_string:
                if self._escape:
                    self._escape = False
                elif ch == "\\":
                    self._escape = True
                elif ch == '"':
                    self._in_string = False
            else:
                if ch == '"':
                    self._in_string = True
                elif ch in "[{":
                    self._depth += 1
                    if self._depth > MAX_JSON_DEPTH:
                        raise StreamParseError("JSON nesting depth exceeded limit")
                elif ch in "]}":
                    self._depth -= 1
                    if self._depth == 0:
                        piece = text[seg_start : i + 1]
                        piece_bytes = len(piece.encode("utf-8"))
                        if self._buf_bytes + piece_bytes > self.max_bytes:
                            raise StreamParseError("JSON document exceeded max buffer size")
                        self._chunks.append(piece)
                        raw_doc = "".join(self._chunks)
                        self._chunks.clear()
                        self._buf_bytes = 0
                        try:
                            results.append(json.loads(raw_doc))
                        except (json.JSONDecodeError, RecursionError) as exc:
                            raise StreamParseError(f"malformed JSON in pw-dump stream: {exc}") from exc
                        seg_start = i + 1
            i += 1

        if self._depth > 0 and seg_start < n:
            tail = text[seg_start:]
            tail_bytes = len(tail.encode("utf-8"))
            if self._buf_bytes + tail_bytes > self.max_bytes:
                raise StreamParseError("JSON stream exceeded 4 MiB buffer limit")
            self._chunks.append(tail)
            self._buf_bytes += tail_bytes

        return results


def _parse_positive_int(val: Any) -> int | None:
    if val is None:
        return None
    try:
        parsed = int(val)
    except (TypeError, ValueError):
        return None
    return parsed if parsed > 0 else None


@dataclass(frozen=True)
class AudioClient:
    """The process behind an active audio stream."""

    pid: int
    # Set when the client reported the number itself: a sandboxed program knows
    # only the number it has in its own PID namespace.
    reported: bool = False
    binary: str = ""


def _file_name(path: str) -> str:
    # An update replaces the file of a running program.
    return os.path.basename(path.removesuffix(" (deleted)"))


def _program_name(pid: int, proc_root: str) -> str:
    try:
        return _file_name(os.readlink(os.path.join(proc_root, str(pid), "exe")))
    except OSError:
        return ""


def _inner_pid(pid: int, proc_root: str) -> int | None:
    """Return the number pid has in its innermost PID namespace, or None on the host's."""
    try:
        with open(os.path.join(proc_root, str(pid), "status"), encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith("NSpid:"):
                    numbers = line.split()[1:]
                    return int(numbers[-1]) if len(numbers) > 1 else None
    except (OSError, ValueError):
        pass
    return None


def resolve_audio_client(client: AudioClient, uid: int, proc_root: str = "/proc") -> frozenset[int]:
    """Return the user's host processes that client stands for.

    Only a program name that is known and matches tells which one it is. Without
    that, all that have the number are returned: the result keeps apps from being
    slowed down, so one too many does less harm than one missing.
    """
    owned = is_pid_owned_by_uid(client.pid, uid, proc_root=proc_root)
    on_host = frozenset({client.pid} if owned else ())
    if not client.reported:
        return on_host

    binary = _file_name(client.binary)

    def named(pids: Iterable[int]) -> frozenset[int]:
        return frozenset(pid for pid in pids if binary and _program_name(pid, proc_root) == binary)

    if named(on_host):
        return on_host
    try:
        pids = [int(name) for name in os.listdir(proc_root) if name.isdigit()]
    except OSError:
        pids = []
    inside = frozenset(
        pid
        for pid in pids
        if _inner_pid(pid, proc_root) == client.pid
        and is_pid_owned_by_uid(pid, uid, proc_root=proc_root)
    )
    return named(inside) or inside | on_host


class PipeWireState:
    """Tracks PipeWire clients and nodes to find the clients of active audio streams."""

    def __init__(self, max_entries: int = MAX_PW_STATE_ENTRIES):
        self.max_entries = max(1, int(max_entries))
        self.clients: dict[int, dict[str, Any]] = {}
        self.nodes: dict[int, dict[str, Any]] = {}

    def clear(self) -> None:
        self.clients.clear()
        self.nodes.clear()

    def apply_dump(self, items: Any) -> None:
        if not isinstance(items, list):
            return
        for obj in items:
            if not isinstance(obj, dict):
                continue
            obj_id = obj.get("id")
            if not isinstance(obj_id, int):
                continue
            info = obj.get("info")
            if info is None:
                # PipeWire signals object removal with info: null.
                self.clients.pop(obj_id, None)
                self.nodes.pop(obj_id, None)
                continue
            if not isinstance(info, dict):
                continue
            obj_type = obj.get("type", "")
            props = info.get("props")
            if not isinstance(props, dict):
                props = {}
            if obj_type == "PipeWire:Interface:Client":
                if obj_id in self.clients:
                    del self.clients[obj_id]
                elif len(self.clients) >= self.max_entries:
                    self.clients.pop(next(iter(self.clients)))
                self.clients[obj_id] = props
            elif obj_type == "PipeWire:Interface:Node":
                if obj_id in self.nodes:
                    del self.nodes[obj_id]
                elif len(self.nodes) >= self.max_entries:
                    self.nodes.pop(next(iter(self.nodes)))
                self.nodes[obj_id] = {
                    "state": str(info.get("state", "")).lower(),
                    "props": props,
                }

    def active_audio_clients(self) -> set[AudioClient]:
        clients: set[AudioClient] = set()
        for node in self.nodes.values():
            if node.get("state") != "running":
                continue
            props = node.get("props") or {}
            media_class = str(props.get("media.class", ""))
            client_id = _parse_positive_int(props.get("client.id"))
            client_props = self.clients.get(client_id, {}) if client_id is not None else {}

            is_stream = media_class.startswith("Stream/")
            has_app_pid = (
                props.get("pipewire.sec.pid") is not None
                or props.get("application.process.id") is not None
                or client_props.get("pipewire.sec.pid") is not None
                or client_props.get("application.process.id") is not None
            )
            if not is_stream and not has_app_pid:
                continue
            # Ignore pure hardware sinks/sources unless they carry a client stream.
            if not is_stream and media_class in ("Audio/Sink", "Audio/Source", "Audio/Duplex"):
                continue

            # PipeWire sees the peer of its own socket. For a PulseAudio client that is
            # pipewire-pulse, so the only number of the app is the one it reports itself.
            if "pipewire-pulse" in (props.get("client.api"), client_props.get("client.api")):
                pid = _parse_positive_int(
                    props.get("application.process.id")
                ) or _parse_positive_int(client_props.get("application.process.id"))
                if pid is not None:
                    binary = (
                        props.get("application.process.binary")
                        or client_props.get("application.process.binary")
                        or ""
                    )
                    clients.add(AudioClient(pid, reported=True, binary=str(binary)))
                continue

            # Prefer pipewire.sec.pid (kernel SO_PEERCRED host PID) over application.process.id
            # so Flatpak/sandboxed apps resolve to their real host PID instead of container PID 2.
            pid = (
                _parse_positive_int(props.get("pipewire.sec.pid"))
                or _parse_positive_int(client_props.get("pipewire.sec.pid"))
                or _parse_positive_int(props.get("application.process.id"))
                or _parse_positive_int(client_props.get("application.process.id"))
            )
            if pid is not None:
                clients.add(AudioClient(pid))
        return clients


class PipeWireMonitor:
    """Non-blocking pw-dump monitor with dropped privileges, 4 MiB guard, and 5 s EOF grace."""

    def __init__(
        self,
        uid: int,
        gid: int,
        runtime_dir: str,
        *,
        proc_root: str = "/proc",
        pw_dump_cmd: tuple[str, ...] = ("pw-dump", "--monitor", "--no-colors"),
        max_buffer_bytes: int = MAX_BUFFER_BYTES,
        max_poll_bytes: int = MAX_POLL_READ_BYTES,
        max_poll_iters: int = MAX_POLL_READ_ITERS,
        max_state_entries: int = MAX_PW_STATE_ENTRIES,
        eof_grace_seconds: float = EOF_GRACE_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        popen_fn=subprocess.Popen,
    ):
        self.uid = uid
        self.gid = gid
        self.runtime_dir = runtime_dir
        self.proc_root = proc_root
        self.pw_dump_cmd = list(pw_dump_cmd)
        self._max_poll_bytes = max(1, int(max_poll_bytes))
        self._max_poll_iters = max(1, int(max_poll_iters))
        self.eof_grace_seconds = eof_grace_seconds
        self._clock = clock
        self._popen = popen_fn

        self._proc: subprocess.Popen | None = None
        self._fd: int | None = None
        self._parser = IncrementalJsonStreamParser(max_bytes=max_buffer_bytes)
        self._state = PipeWireState(max_entries=max_state_entries)
        self._last_pids: frozenset[int] = frozenset()
        self._resolved: dict[AudioClient, frozenset[int]] = {}
        self._eof_since: float | None = None
        self._next_restart_at: float = 0.0

    def fileno(self) -> int | None:
        return self._fd

    def start(self, now: float | None = None) -> bool:
        t = self._clock() if now is None else now
        if self._proc is not None and self._proc.poll() is None:
            return True
        if t < self._next_restart_at:
            return False
        self._stop_proc()
        self._parser.reset()
        env = {
            "PATH": "/usr/bin:/bin:/run/current-system/sw/bin",
            "XDG_RUNTIME_DIR": self.runtime_dir,
        }
        try:
            proc = self._popen(
                self.pw_dump_cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=env,
                close_fds=True,
                preexec_fn=make_drop_privs_preexec(self.uid, self.gid),
            )
        except OSError:
            self._next_restart_at = t + RESTART_BACKOFF_SECONDS
            return False

        if proc.stdout is None:
            proc.kill()
            proc.wait()
            self._next_restart_at = t + RESTART_BACKOFF_SECONDS
            return False

        fd = proc.stdout.fileno()
        try:
            os.set_blocking(fd, False)
        except OSError:
            pass
        self._proc = proc
        self._fd = fd
        self._state.clear()
        # The number of a client that ended in the meantime can belong to another process now.
        self._resolved = {}
        return True

    def _stop_proc(self) -> None:
        proc, self._proc = self._proc, None
        self._fd = None
        if proc is None:
            return
        try:
            if proc.stdout is not None:
                proc.stdout.close()
        except OSError:
            pass
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=1.0)
            except (OSError, subprocess.TimeoutExpired):
                try:
                    proc.kill()
                    proc.wait(timeout=1.0)
                except (OSError, subprocess.TimeoutExpired):
                    pass

    def _handle_disconnect(self, now: float, reason: str) -> None:
        print(f"aurora-qos: pipewire monitor restarting ({reason})", file=sys.stderr, flush=True)
        self._stop_proc()
        self._parser.reset()
        if self._eof_since is None:
            self._eof_since = now
        self._next_restart_at = now + RESTART_BACKOFF_SECONDS

    def poll_read(self, now: float | None = None) -> bool:
        """Drain available non-blocking data from pw-dump. Returns True if audio PIDs changed."""
        t = self._clock() if now is None else now
        if self._fd is None:
            if t >= self._next_restart_at:
                self.start(now=t)
            return False

        changed = False
        saw_docs = False
        total_bytes = 0
        iters = 0
        while iters < self._max_poll_iters and total_bytes < self._max_poll_bytes:
            iters += 1
            read_size = min(65536, self._max_poll_bytes - total_bytes)
            try:
                chunk = os.read(self._fd, read_size)
            except BlockingIOError:
                break
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    break
                self._handle_disconnect(t, f"read error: {exc}")
                return False

            if not chunk:
                self._handle_disconnect(t, "EOF")
                return False

            total_bytes += len(chunk)
            try:
                docs = self._parser.feed(chunk)
            except StreamParseError as exc:
                self._handle_disconnect(t, str(exc))
                return False

            if docs:
                self._eof_since = None
                for doc in docs:
                    self._state.apply_dump(doc)
                saw_docs = True

        if saw_docs:
            new_pids = self._resolve_active_pids()
            if new_pids != self._last_pids:
                self._last_pids = new_pids
                changed = True

        return changed

    def _resolve_active_pids(self) -> frozenset[int]:
        # pw-dump reports every change of a stream, and a lookup can mean reading all of /proc:
        # do it once while the stream is active, also if it finds nothing.
        known, self._resolved = self._resolved, {}
        for client in self._state.active_audio_clients():
            pids = known.get(client)
            if pids is None:
                pids = resolve_audio_client(client, self.uid, self.proc_root)
            self._resolved[client] = pids
        return frozenset().union(*self._resolved.values())

    def active_pids(self, now: float | None = None) -> frozenset[int]:
        """Return currently active PipeWire client host PIDs, honoring 5 s EOF grace."""
        t = self._clock() if now is None else now
        if self._eof_since is not None and (t - self._eof_since) > self.eof_grace_seconds:
            self._last_pids = frozenset()
            self._state.clear()
        return self._last_pids

    def close(self) -> None:
        self._stop_proc()
        self._parser.reset()
        self._state.clear()
        self._last_pids = frozenset()
        self._eof_since = None
