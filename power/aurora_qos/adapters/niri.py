# SPDX-License-Identifier: MIT
"""Niri compositor adapter speaking pure-stdlib NDJSON over AF_UNIX."""

from __future__ import annotations

import errno
import glob
import json
import os
import select
import socket
import time

from ..state import is_pid_owned_by_uid
from .base import (
    CompositorAdapter,
    DesktopSnapshot,
    WindowInfo,
    connect_verified_unix_socket,
    verify_user_socket,
)

MAX_NDJSON_LINE = 4 * 1024 * 1024
NIRI_INTERESTING_EVENTS = frozenset({
    "WindowsChanged",
    "WindowOpenedOrChanged",
    "WindowClosed",
    "WindowFocusChanged",
    "WorkspacesChanged",
    "WorkspaceActivated",
})


def discover_niri_socket(runtime_dir: str, expected_uid: int | None = None) -> str | None:
    pattern = os.path.join(runtime_dir, "niri.*.sock")
    candidates: list[tuple[float, str]] = []
    for path in glob.glob(pattern):
        if verify_user_socket(path, expected_uid=expected_uid):
            try:
                mtime = os.lstat(path).st_mtime
            except OSError:
                mtime = 0.0
            candidates.append((mtime, path))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]


def _read_ndjson_line(sock: socket.socket, remainder: bytearray | None = None) -> str:
    buf = bytearray()
    while len(buf) < MAX_NDJSON_LINE:
        chunk = sock.recv(4096)
        if not chunk:
            break
        nl = chunk.find(b"\n")
        if nl >= 0:
            buf.extend(chunk[:nl])
            if remainder is not None and nl + 1 < len(chunk):
                remainder.extend(chunk[nl + 1:])
            break
        buf.extend(chunk)
    return buf.decode("utf-8", errors="replace").strip()


class NiriAdapter(CompositorAdapter):
    name = "niri"
    has_visibility = True

    def __init__(
        self,
        runtime_dir: str = "",
        expected_uid: int | None = None,
        *,
        socket_path: str | None = None,
        timeout: float = 1.0,
        proc_root: str = "/proc",
    ):
        self.runtime_dir = runtime_dir
        self.expected_uid = expected_uid
        self._explicit_socket_path = socket_path
        self._timeout = timeout
        self.proc_root = proc_root

        self._sock_path: str | None = None
        self._evt_sock: socket.socket | None = None
        self._evt_buf: bytearray = bytearray()
        self.compositor_pid: int | None = None

    def connect(self) -> bool:
        self.close()
        sock_path = self._explicit_socket_path or discover_niri_socket(
            self.runtime_dir, expected_uid=self.expected_uid
        )
        if not sock_path:
            return False

        evt_sock: socket.socket | None = None
        trailing = bytearray()
        try:
            evt_sock, peer_pid = connect_verified_unix_socket(
                sock_path, expected_uid=self.expected_uid, timeout=self._timeout
            )
            evt_sock.sendall(b'"EventStream"\n')
            ack_line = _read_ndjson_line(evt_sock, remainder=trailing)
            if ack_line:
                ack = json.loads(ack_line)
                if isinstance(ack, dict) and "Err" in ack:
                    evt_sock.close()
                    return False
        except (OSError, ValueError, RecursionError):
            if evt_sock is not None:
                try:
                    evt_sock.close()
                except OSError:
                    pass
            return False

        evt_sock.setblocking(False)
        self._sock_path = sock_path
        self._evt_sock = evt_sock
        self.compositor_pid = peer_pid
        self._evt_buf.clear()
        if trailing:
            self._evt_buf.extend(trailing[:MAX_NDJSON_LINE])
        return True

    def fileno(self) -> int | None:
        return self._evt_sock.fileno() if self._evt_sock is not None else None

    def _query(self, request_name: str):
        if not self._sock_path:
            return None
        sock, peer_pid = connect_verified_unix_socket(
            self._sock_path, expected_uid=self.expected_uid, timeout=self._timeout
        )
        self.compositor_pid = peer_pid
        try:
            sock.sendall((json.dumps(request_name) + "\n").encode("utf-8"))
            line = _read_ndjson_line(sock)
        finally:
            sock.close()
        if not line:
            return None
        parsed = json.loads(line)
        if isinstance(parsed, dict) and "Ok" in parsed:
            ok = parsed["Ok"]
            if isinstance(ok, dict) and request_name in ok:
                return ok[request_name]
            return ok
        return None

    def poll_events(self, timeout: float = 0.0) -> bool:
        if self._evt_sock is None:
            return False
        if timeout > 0:
            rlist, _, _ = select.select([self._evt_sock], [], [], timeout)
            if not rlist:
                return False

        iters = 0
        total_bytes = 0
        while iters < 32 and total_bytes < 512 * 1024:
            iters += 1
            try:
                data = self._evt_sock.recv(16384)
            except BlockingIOError:
                break
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    break
                self.close()
                return False
            if not data:
                self.close()
                return False
            total_bytes += len(data)
            self._evt_buf.extend(data)
            if len(self._evt_buf) > MAX_NDJSON_LINE:
                self.close()
                return False

        changed = False
        while b"\n" in self._evt_buf:
            idx = self._evt_buf.index(b"\n")
            line = bytes(self._evt_buf[:idx]).decode("utf-8", errors="replace").strip()
            del self._evt_buf[: idx + 1]
            if not line:
                continue
            try:
                event = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if isinstance(event, dict) and any(k in NIRI_INTERESTING_EVENTS for k in event):
                changed = True

        return changed

    def snapshot(self) -> DesktopSnapshot | None:
        if self._evt_sock is None:
            return None
        try:
            raw_windows = self._query("Windows")
            raw_workspaces = self._query("Workspaces")
        except (OSError, ValueError, RecursionError):
            return None

        if not isinstance(raw_windows, list):
            return None

        active_ws_ids: set[int] = set()
        if isinstance(raw_workspaces, list):
            for ws in raw_workspaces:
                if not isinstance(ws, dict):
                    continue
                ws_id = ws.get("id")
                if isinstance(ws_id, int) and (ws.get("is_active") or ws.get("is_focused")):
                    active_ws_ids.add(ws_id)

        windows: list[WindowInfo] = []
        focused_pid: int | None = None

        for win in raw_windows:
            if not isinstance(win, dict):
                continue
            pid = win.get("pid")
            if not isinstance(pid, int) or pid <= 0:
                continue
            if self.expected_uid is not None and not is_pid_owned_by_uid(
                pid, self.expected_uid, proc_root=self.proc_root
            ):
                continue
            focused = bool(win.get("is_focused", False))
            if focused:
                focused_pid = pid
            ws_id = win.get("workspace_id")
            visible = focused or (isinstance(ws_id, int) and ws_id in active_ws_ids)
            windows.append(
                WindowInfo(
                    window_id=str(win.get("id", f"pid:{pid}")),
                    pid=pid,
                    app_id=str(win.get("app_id") or "").lower(),
                    focused=focused,
                    visible=visible,
                    pinned=bool(win.get("is_floating", False) and ws_id is None),
                    workspace=str(ws_id) if ws_id is not None else "",
                    title=str(win.get("title") or ""),
                )
            )

        return DesktopSnapshot(
            adapter=self.name,
            compositor_pid=self.compositor_pid,
            compositor_name="niri",
            windows=tuple(windows),
            has_visibility=True,
            focused_pid=focused_pid,
            timestamp=time.monotonic(),
        )

    def close(self) -> None:
        if self._evt_sock is not None:
            try:
                self._evt_sock.close()
            except OSError:
                pass
            self._evt_sock = None
        self._evt_buf.clear()
