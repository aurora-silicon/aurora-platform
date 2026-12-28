# SPDX-License-Identifier: MIT
"""Hyprland compositor adapter using verified .socket.sock and .socket2.sock."""

from __future__ import annotations

import errno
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

HYPR_INTERESTING_EVENTS = (
    "activewindow>>",
    "activewindowv2>>",
    "workspace>>",
    "workspacev2>>",
    "focusedmon>>",
    "focusedmonv2>>",
    "openwindow>>",
    "closewindow>>",
    "movewindow>>",
    "movewindowv2>>",
    "pin>>",
    "fullscreen>>",
    "activespecial>>",
)


def discover_hyprland_socket_dir(runtime_dir: str, expected_uid: int | None = None) -> str | None:
    hypr_root = os.path.join(runtime_dir, "hypr")
    if not os.path.isdir(hypr_root):
        return None
    candidates: list[tuple[float, str]] = []
    try:
        entries = os.listdir(hypr_root)
    except OSError:
        return None
    for name in entries:
        d = os.path.join(hypr_root, name)
        s1 = os.path.join(d, ".socket.sock")
        s2 = os.path.join(d, ".socket2.sock")
        if verify_user_socket(s1, expected_uid=expected_uid) and verify_user_socket(s2, expected_uid=expected_uid):
            try:
                mtime = os.lstat(s1).st_mtime
            except OSError:
                mtime = 0.0
            candidates.append((mtime, d))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]


class HyprlandAdapter(CompositorAdapter):
    name = "hyprland"
    has_visibility = True

    def __init__(
        self,
        runtime_dir: str = "",
        expected_uid: int | None = None,
        *,
        socket_dir: str | None = None,
        timeout: float = 1.0,
        proc_root: str = "/proc",
    ):
        self.runtime_dir = runtime_dir
        self.expected_uid = expected_uid
        self._explicit_socket_dir = socket_dir
        self._timeout = timeout
        self.proc_root = proc_root

        self._socket_dir: str | None = None
        self._cmd_sock_path: str | None = None
        self._evt_sock_path: str | None = None
        self._evt_sock: socket.socket | None = None
        self._evt_buf: bytearray = bytearray()
        self.compositor_pid: int | None = None

    def connect(self) -> bool:
        self.close()
        sock_dir = self._explicit_socket_dir or discover_hyprland_socket_dir(
            self.runtime_dir, expected_uid=self.expected_uid
        )
        if not sock_dir:
            return False

        cmd_path = os.path.join(sock_dir, ".socket.sock")
        evt_path = os.path.join(sock_dir, ".socket2.sock")
        evt_sock: socket.socket | None = None
        try:
            evt_sock, peer_pid = connect_verified_unix_socket(
                evt_path, expected_uid=self.expected_uid, timeout=self._timeout
            )
            # Also verify command socket peer credentials on connect.
            probe_sock, cmd_pid = connect_verified_unix_socket(
                cmd_path, expected_uid=self.expected_uid, timeout=self._timeout
            )
            probe_sock.close()
        except OSError:
            if evt_sock is not None:
                try:
                    evt_sock.close()
                except OSError:
                    pass
            return False

        evt_sock.setblocking(False)
        self._socket_dir = sock_dir
        self._cmd_sock_path = cmd_path
        self._evt_sock_path = evt_path
        self._evt_sock = evt_sock
        self.compositor_pid = cmd_pid or peer_pid
        self._evt_buf.clear()
        return True

    def fileno(self) -> int | None:
        return self._evt_sock.fileno() if self._evt_sock is not None else None

    def _query_json(self, command: str):
        if not self._cmd_sock_path:
            return None
        sock, peer_pid = connect_verified_unix_socket(
            self._cmd_sock_path, expected_uid=self.expected_uid, timeout=self._timeout
        )
        self.compositor_pid = peer_pid
        try:
            sock.sendall(command.encode("utf-8"))
            chunks: list[bytes] = []
            total = 0
            while total < 4 * 1024 * 1024:
                data = sock.recv(65536)
                if not data:
                    break
                chunks.append(data)
                total += len(data)
        finally:
            sock.close()
        raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
        if not raw:
            return None
        return json.loads(raw)

    def poll_events(self, timeout: float = 0.0) -> bool:
        if self._evt_sock is None:
            return False
        if timeout > 0:
            rlist, _, _ = select.select([self._evt_sock], [], [], timeout)
            if not rlist:
                return False

        changed = False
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
            if len(self._evt_buf) > 512 * 1024:
                # Guard against runaway line buffers.
                self._evt_buf.clear()
                return True

        while b"\n" in self._evt_buf:
            idx = self._evt_buf.index(b"\n")
            line = bytes(self._evt_buf[:idx]).decode("utf-8", errors="replace").strip()
            del self._evt_buf[: idx + 1]
            if any(line.startswith(prefix) for prefix in HYPR_INTERESTING_EVENTS):
                changed = True

        return changed

    def snapshot(self) -> DesktopSnapshot | None:
        if self._evt_sock is None:
            return None
        try:
            clients = self._query_json("j/clients")
            active = self._query_json("j/activewindow")
            monitors = self._query_json("j/monitors")
        except (OSError, ValueError, RecursionError):
            return None

        if not isinstance(clients, list):
            return None

        active_ws_ids: set[int] = set()
        if isinstance(monitors, list):
            for mon in monitors:
                if not isinstance(mon, dict):
                    continue
                aws = mon.get("activeWorkspace")
                if isinstance(aws, dict) and isinstance(aws.get("id"), int):
                    active_ws_ids.add(aws["id"])
                sws = mon.get("specialWorkspace")
                if isinstance(sws, dict) and isinstance(sws.get("id"), int) and sws["id"] != 0:
                    active_ws_ids.add(sws["id"])

        active_addr = active.get("address") if isinstance(active, dict) else None
        focused_pid: int | None = None
        windows: list[WindowInfo] = []

        for client in clients:
            if not isinstance(client, dict):
                continue
            pid = client.get("pid")
            if not isinstance(pid, int) or pid <= 0:
                continue
            if self.expected_uid is not None and not is_pid_owned_by_uid(
                pid, self.expected_uid, proc_root=self.proc_root
            ):
                continue
            addr = str(client.get("address", ""))
            ws = client.get("workspace")
            ws_id = ws.get("id") if isinstance(ws, dict) else None
            ws_name = str(ws.get("name", "")) if isinstance(ws, dict) else ""
            pinned = bool(client.get("pinned", False))
            mapped = bool(client.get("mapped", True))
            hidden = bool(client.get("hidden", False))
            focused = bool(active_addr and addr == active_addr)
            if focused:
                focused_pid = pid
            visible = focused or (
                mapped
                and not hidden
                and (pinned or (isinstance(ws_id, int) and ws_id in active_ws_ids))
            )
            app_id = str(client.get("class") or client.get("initialClass") or "").lower()
            windows.append(
                WindowInfo(
                    window_id=addr or f"pid:{pid}",
                    pid=pid,
                    app_id=app_id,
                    focused=focused,
                    visible=visible,
                    pinned=pinned,
                    workspace=ws_name,
                    title=str(client.get("title", "")),
                )
            )

        return DesktopSnapshot(
            adapter=self.name,
            compositor_pid=self.compositor_pid,
            compositor_name="Hyprland",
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
