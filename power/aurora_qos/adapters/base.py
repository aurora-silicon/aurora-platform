# SPDX-License-Identifier: MIT
"""Compositor adapter base types and verified AF_UNIX socket helpers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
import os
import socket
import stat
import struct

SO_PEERCRED = getattr(socket, "SO_PEERCRED", 17)


@dataclass(frozen=True)
class WindowInfo:
    window_id: str
    pid: int
    app_id: str
    focused: bool
    visible: bool
    pinned: bool = False
    workspace: str = ""
    title: str = ""


@dataclass(frozen=True)
class DesktopSnapshot:
    adapter: str
    compositor_pid: int | None
    compositor_name: str | None
    windows: tuple[WindowInfo, ...]
    has_visibility: bool
    focused_pid: int | None = None
    active_cgroups: tuple[str, ...] = ()
    timestamp: float = 0.0


def verify_user_socket(path: str, expected_uid: int | None = None) -> bool:
    """Verify path via lstat: must be a real UNIX socket (never a symlink) owned by expected_uid."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if not stat.S_ISSOCK(st.st_mode):
        return False
    if expected_uid is not None and st.st_uid != expected_uid:
        return False
    return True


def get_peer_cred(sock: socket.socket) -> tuple[int, int, int]:
    """Return (pid, uid, gid) of the connected AF_UNIX peer via SO_PEERCRED."""
    raw = sock.getsockopt(socket.SOL_SOCKET, SO_PEERCRED, struct.calcsize("iii"))
    pid, uid, gid = struct.unpack("iii", raw)
    return int(pid), int(uid), int(gid)


def connect_verified_unix_socket(
    path: str,
    expected_uid: int | None = None,
    timeout: float = 1.0,
) -> tuple[socket.socket, int]:
    """Verify socket path with lstat, connect, verify SO_PEERCRED uid, and return (sock, peer_pid)."""
    if not verify_user_socket(path, expected_uid=expected_uid):
        raise PermissionError(f"socket verification failed for {path!r}")

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(path)
        peer_pid, peer_uid, _peer_gid = get_peer_cred(sock)
        if expected_uid is not None and peer_uid != expected_uid:
            raise PermissionError(
                f"SO_PEERCRED uid mismatch on {path!r}: expected {expected_uid}, got {peer_uid}"
            )
        return sock, peer_pid
    except Exception:
        sock.close()
        raise


class CompositorAdapter(ABC):
    """Abstract interface implemented by every Wayland compositor adapter and fallback."""

    name: str = "base"
    has_visibility: bool = False

    @abstractmethod
    def connect(self) -> bool:
        """Attempt to connect to the compositor. Return True on success."""

    @abstractmethod
    def poll_events(self, timeout: float = 0.0) -> bool:
        """Wait up to timeout seconds for compositor events. Return True if state may have changed."""

    @abstractmethod
    def snapshot(self) -> DesktopSnapshot | None:
        """Return the current DesktopSnapshot, or None if disconnected."""

    def fileno(self) -> int | None:
        return None

    def is_waiting_for_initial_snapshot(self) -> bool:
        """True while a newly connected adapter is still awaiting its initial snapshot."""
        return False

    @abstractmethod
    def close(self) -> None:
        """Close sockets or helper processes cleanly."""
