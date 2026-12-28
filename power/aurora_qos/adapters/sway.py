# SPDX-License-Identifier: MIT
"""Sway compositor adapter speaking pure-stdlib binary i3-ipc over AF_UNIX."""

from __future__ import annotations

import errno
import glob
import json
import os
import select
import socket
import struct
import time

from ..state import is_pid_owned_by_uid
from .base import (
    CompositorAdapter,
    DesktopSnapshot,
    WindowInfo,
    connect_verified_unix_socket,
    verify_user_socket,
)

I3_IPC_MAGIC = b"i3-ipc"
I3_IPC_HEADER_FMT = "<6sII"
I3_IPC_HEADER_SIZE = struct.calcsize(I3_IPC_HEADER_FMT)
MAX_IPC_PAYLOAD = 4 * 1024 * 1024
MAX_SWAY_TREE_DEPTH = 64

IPC_SUBSCRIBE = 2
IPC_GET_TREE = 4
IPC_EVENT_MASK = 0x80000000


def pack_i3_ipc(msg_type: int, payload: bytes = b"") -> bytes:
    return struct.pack(I3_IPC_HEADER_FMT, I3_IPC_MAGIC, len(payload), msg_type) + payload


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise ConnectionError("unexpected EOF on sway i3-ipc socket")
        buf.extend(chunk)
    return bytes(buf)


def recv_i3_ipc(sock: socket.socket) -> tuple[int, bytes]:
    header = _recv_exact(sock, I3_IPC_HEADER_SIZE)
    magic, length, msg_type = struct.unpack(I3_IPC_HEADER_FMT, header)
    if magic != I3_IPC_MAGIC:
        raise ValueError(f"invalid i3-ipc magic: {magic!r}")
    if length > MAX_IPC_PAYLOAD:
        raise ValueError(f"i3-ipc payload too large: {length}")
    payload = _recv_exact(sock, length) if length > 0 else b""
    return int(msg_type), payload


def discover_sway_socket(runtime_dir: str, expected_uid: int | None = None) -> str | None:
    pattern = os.path.join(runtime_dir, "sway-ipc.*.sock")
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


def _walk_sway_tree(
    node: dict,
    *,
    workspace_name: str,
    workspace_visible: bool,
    out: list[WindowInfo],
    depth: int = 0,
) -> None:
    if depth >= MAX_SWAY_TREE_DEPTH:
        return
    ntype = node.get("type", "")
    if ntype == "workspace":
        workspace_name = str(node.get("name", ""))
        if workspace_name == "__i3_scratch":
            workspace_visible = False
        else:
            workspace_visible = bool(node.get("visible", False) or node.get("focused", False))

    pid = node.get("pid")
    if isinstance(pid, int) and pid > 0 and ntype in ("con", "floating_con"):
        focused = bool(node.get("focused", False))
        pinned = bool(node.get("sticky", False))
        if isinstance(node.get("visible"), bool):
            visible = bool(node["visible"]) or focused or pinned
        else:
            visible = workspace_visible or focused or pinned
        win_props = node.get("window_properties")
        x11_class = win_props.get("class") if isinstance(win_props, dict) else None
        app_id = str(node.get("app_id") or x11_class or "").lower()
        out.append(
            WindowInfo(
                window_id=str(node.get("id", f"pid:{pid}")),
                pid=pid,
                app_id=app_id,
                focused=focused,
                visible=visible,
                pinned=pinned,
                workspace=workspace_name,
                title=str(node.get("name", "")),
            )
        )

    for key in ("nodes", "floating_nodes"):
        children = node.get(key)
        if isinstance(children, list):
            for child in children:
                if isinstance(child, dict):
                    _walk_sway_tree(
                        child,
                        workspace_name=workspace_name,
                        workspace_visible=workspace_visible,
                        out=out,
                        depth=depth + 1,
                    )


class SwayAdapter(CompositorAdapter):
    name = "sway"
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
        sock_path = self._explicit_socket_path or discover_sway_socket(
            self.runtime_dir, expected_uid=self.expected_uid
        )
        if not sock_path:
            return False

        evt_sock: socket.socket | None = None
        try:
            evt_sock, peer_pid = connect_verified_unix_socket(
                sock_path, expected_uid=self.expected_uid, timeout=self._timeout
            )
            evt_sock.sendall(pack_i3_ipc(IPC_SUBSCRIBE, b'["window","workspace"]'))
            msg_type, reply = recv_i3_ipc(evt_sock)
            if msg_type != IPC_SUBSCRIBE:
                evt_sock.close()
                return False
            parsed = json.loads(reply.decode("utf-8"))
            if not isinstance(parsed, dict) or not parsed.get("success", False):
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
        return True

    def fileno(self) -> int | None:
        return self._evt_sock.fileno() if self._evt_sock is not None else None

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
                chunk = self._evt_sock.recv(16384)
            except BlockingIOError:
                break
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    break
                self.close()
                return False
            if not chunk:
                self.close()
                return False
            total_bytes += len(chunk)
            self._evt_buf.extend(chunk)
            if len(self._evt_buf) > MAX_IPC_PAYLOAD:
                self.close()
                return False

        got_event = False
        while len(self._evt_buf) >= I3_IPC_HEADER_SIZE:
            magic, length, msg_type = struct.unpack(
                I3_IPC_HEADER_FMT, bytes(self._evt_buf[:I3_IPC_HEADER_SIZE])
            )
            if magic != I3_IPC_MAGIC or length > MAX_IPC_PAYLOAD:
                self.close()
                return False
            frame_len = I3_IPC_HEADER_SIZE + length
            if len(self._evt_buf) < frame_len:
                break
            del self._evt_buf[:frame_len]
            if msg_type & IPC_EVENT_MASK:
                got_event = True

        return got_event

    def snapshot(self) -> DesktopSnapshot | None:
        if self._evt_sock is None or not self._sock_path:
            return None
        try:
            sock, peer_pid = connect_verified_unix_socket(
                self._sock_path, expected_uid=self.expected_uid, timeout=self._timeout
            )
            self.compositor_pid = peer_pid
            try:
                sock.sendall(pack_i3_ipc(IPC_GET_TREE))
                msg_type, payload = recv_i3_ipc(sock)
            finally:
                sock.close()
            if msg_type != IPC_GET_TREE:
                return None
            tree = json.loads(payload.decode("utf-8"))
        except (OSError, ValueError, RecursionError):
            return None

        if not isinstance(tree, dict):
            return None

        windows: list[WindowInfo] = []
        _walk_sway_tree(tree, workspace_name="", workspace_visible=False, out=windows)
        if self.expected_uid is not None:
            windows = [
                w for w in windows if is_pid_owned_by_uid(w.pid, self.expected_uid, proc_root=self.proc_root)
            ]
        focused_pid = next((w.pid for w in windows if w.focused), None)

        return DesktopSnapshot(
            adapter=self.name,
            compositor_pid=self.compositor_pid,
            compositor_name="sway",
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
