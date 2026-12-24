# SPDX-License-Identifier: MIT
"""GNOME Shell adapter probing org.aurorasilicon.QosObserver1 then Introspect.

Silently and gracefully falls back (connect() returns False) on AccessDenied or
missing service so aurora-qos transitions cleanly to CgroupFallbackAdapter.
Subscribes to WindowsChanged via dropped-privilege busctl monitor and uses a
conservative idle poll interval (2.0 s) so it avoids frequent busctl forks.
"""

from __future__ import annotations

import errno
import json
import os
import select
import subprocess
import time
from typing import Any, Callable

from ..pipewire import make_drop_privs_preexec
from ..state import is_pid_owned_by_uid
from .base import CompositorAdapter, DesktopSnapshot, WindowInfo

GNOME_IDLE_POLL_SECONDS = 2.0
MAX_POLL_READ_ITERS = 32
MAX_POLL_READ_BYTES = 256 * 1024  # 256 KiB per poll_events() call

GNOME_PROBES = (
    ("org.aurorasilicon.QosObserver1", "/org/aurorasilicon/QosObserver1", "org.aurorasilicon.QosObserver1", "GetWindows"),
    ("org.gnome.Shell.Introspect", "/org/gnome/Shell/Introspect", "org.gnome.Shell.Introspect", "GetWindows"),
)


def _unwrap_dbus_variant(val: Any) -> Any:
    if isinstance(val, dict) and set(val.keys()) == {"type", "data"}:
        return val["data"]
    return val


def parse_gnome_windows(
    raw: Any,
    compositor_pid: int | None = None,
    *,
    expected_uid: int | None = None,
    proc_root: str = "/proc",
) -> DesktopSnapshot | None:
    """Parse GNOME GetWindows reply from busctl --json=short or direct dict/JSON."""
    if isinstance(raw, str):
        try:
            data = json.loads(raw)
        except (ValueError, RecursionError):
            return None
    else:
        data = raw

    if isinstance(data, dict) and "data" in data and isinstance(data["data"], list):
        # busctl --json=short call output: {"type":"a{ta{sv}}","data":[{win_id: {k: {type, data}}}]}
        if not data["data"]:
            return DesktopSnapshot(
                adapter="gnome",
                compositor_pid=compositor_pid,
                compositor_name="gnome-shell",
                windows=(),
                has_visibility=True,
                timestamp=time.monotonic(),
            )
        win_map = data["data"][0]
    elif isinstance(data, dict) and "windows" in data and isinstance(data["windows"], list):
        # Optional simplified observer payload: {"windows": [...]}
        win_map = {str(i): item for i, item in enumerate(data["windows"]) if isinstance(item, dict)}
    elif isinstance(data, dict):
        win_map = data
    else:
        return None

    if not isinstance(win_map, dict):
        return None

    windows: list[WindowInfo] = []
    focused_pid: int | None = None

    for wid, props in win_map.items():
        if not isinstance(props, dict):
            continue
        pid_val = _unwrap_dbus_variant(props.get("pid"))
        try:
            pid = int(pid_val) if pid_val is not None else -1
        except (TypeError, ValueError):
            pid = -1
        if pid <= 0:
            continue
        if expected_uid is not None and not is_pid_owned_by_uid(pid, expected_uid, proc_root=proc_root):
            continue

        focused = bool(_unwrap_dbus_variant(props.get("has-focus", props.get("focused", False))))
        if focused:
            focused_pid = pid
        # GNOME Shell Introspect exposes "is-hidden"; fall back to "hidden" / "minimized".
        raw_hidden = props.get("is-hidden")
        if raw_hidden is None:
            raw_hidden = props.get("hidden")
        if raw_hidden is None:
            raw_hidden = props.get("minimized", False)
        hidden = bool(_unwrap_dbus_variant(raw_hidden))
        pinned = bool(_unwrap_dbus_variant(props.get("on-all-workspaces", props.get("pinned", False))))
        explicit_visible = _unwrap_dbus_variant(props.get("visible"))
        if isinstance(explicit_visible, bool):
            visible = focused or explicit_visible or pinned
        else:
            visible = focused or (not hidden)
        app_id = str(
            _unwrap_dbus_variant(props.get("app-id"))
            or _unwrap_dbus_variant(props.get("wm-class"))
            or ""
        ).lower()
        ws = _unwrap_dbus_variant(props.get("workspace-index", props.get("workspace", "")))
        title = str(_unwrap_dbus_variant(props.get("title", "")) or "")
        windows.append(
            WindowInfo(
                window_id=str(wid),
                pid=pid,
                app_id=app_id,
                focused=focused,
                visible=visible,
                pinned=pinned,
                workspace=str(ws) if ws is not None else "",
                title=title,
            )
        )

    return DesktopSnapshot(
        adapter="gnome",
        compositor_pid=compositor_pid,
        compositor_name="gnome-shell",
        windows=tuple(windows),
        has_visibility=True,
        focused_pid=focused_pid,
        timestamp=time.monotonic(),
    )


class GnomeAdapter(CompositorAdapter):
    name = "gnome"
    has_visibility = True

    def __init__(
        self,
        uid: int,
        gid: int,
        runtime_dir: str,
        *,
        compositor_pid: int | None = None,
        proc_root: str = "/proc",
        poll_interval: float = GNOME_IDLE_POLL_SECONDS,
        max_poll_bytes: int = MAX_POLL_READ_BYTES,
        max_poll_iters: int = MAX_POLL_READ_ITERS,
        clock: Callable[[], float] = time.monotonic,
        run_fn=subprocess.run,
        popen_fn=subprocess.Popen,
    ):
        self.uid = uid
        self.gid = gid
        self.runtime_dir = runtime_dir
        self.compositor_pid = compositor_pid
        self.proc_root = proc_root
        self._poll_interval = poll_interval
        self._max_poll_bytes = max(1, int(max_poll_bytes))
        self._max_poll_iters = max(1, int(max_poll_iters))
        self._clock = clock
        self._run = run_fn
        self._popen = popen_fn
        self._active_probe: tuple[str, str, str, str] | None = None
        self._last_snapshot: DesktopSnapshot | None = None
        self._last_fetch: float = 0.0
        self._dirty: bool = True
        self._monitor_proc: subprocess.Popen | None = None

    def _user_env(self) -> dict[str, str]:
        return {
            "PATH": "/usr/bin:/bin:/run/current-system/sw/bin",
            "XDG_RUNTIME_DIR": self.runtime_dir,
            "DBUS_SESSION_BUS_ADDRESS": f"unix:path={self.runtime_dir}/bus",
        }

    def _invoke(self, probe: tuple[str, str, str, str]) -> DesktopSnapshot | None:
        service, path, iface, method = probe
        try:
            res = self._run(
                ["busctl", "--user", "--json=short", "call", service, path, iface, method],
                capture_output=True,
                text=True,
                timeout=2.0,
                env=self._user_env(),
                preexec_fn=make_drop_privs_preexec(self.uid, self.gid),
            )
        except (OSError, subprocess.TimeoutExpired):
            return None

        if res.returncode != 0:
            # AccessDenied or ServiceUnknown: silent graceful fallback.
            return None
        return parse_gnome_windows(
            res.stdout,
            compositor_pid=self.compositor_pid,
            expected_uid=self.uid,
            proc_root=self.proc_root,
        )

    def _start_signal_monitor(self, iface: str) -> None:
        self._stop_signal_monitor()
        if self._popen is None:
            return
        try:
            proc = self._popen(
                [
                    "busctl",
                    "--user",
                    "monitor",
                    "--json=short",
                    f"--match=interface='{iface}',member='WindowsChanged'",
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=self._user_env(),
                close_fds=True,
                preexec_fn=make_drop_privs_preexec(self.uid, self.gid),
            )
        except OSError:
            return
        if proc is None or proc.stdout is None:
            if proc is not None:
                try:
                    proc.kill()
                    proc.wait(timeout=1.0)
                except (OSError, subprocess.TimeoutExpired):
                    pass
            return
        try:
            os.set_blocking(proc.stdout.fileno(), False)
        except OSError:
            pass
        self._monitor_proc = proc

    def _stop_signal_monitor(self) -> None:
        proc, self._monitor_proc = self._monitor_proc, None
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

    def connect(self) -> bool:
        self.close()
        for probe in GNOME_PROBES:
            snap = self._invoke(probe)
            if snap is not None:
                self._active_probe = probe
                self._last_snapshot = snap
                self._last_fetch = self._clock()
                self._dirty = False
                self._start_signal_monitor(probe[2])
                return True
        return False

    def fileno(self) -> int | None:
        if self._monitor_proc is not None and self._monitor_proc.stdout is not None:
            return self._monitor_proc.stdout.fileno()
        return None

    def poll_events(self, timeout: float = 0.0) -> bool:
        if self._active_probe is None:
            return False
        fd = self.fileno()
        if fd is not None:
            if timeout > 0:
                try:
                    rlist, _, _ = select.select([fd], [], [], timeout)
                except (InterruptedError, ValueError, OSError):
                    rlist = []
                if not rlist:
                    return False
            got_signal = False
            total_bytes = 0
            iters = 0
            while iters < self._max_poll_iters and total_bytes < self._max_poll_bytes:
                iters += 1
                read_size = min(65536, self._max_poll_bytes - total_bytes)
                try:
                    chunk = os.read(fd, read_size)
                except BlockingIOError:
                    break
                except OSError as exc:
                    if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                        break
                    self._stop_signal_monitor()
                    self._dirty = True
                    return True
                if not chunk:
                    self._stop_signal_monitor()
                    self._dirty = True
                    return True
                total_bytes += len(chunk)
                got_signal = True
            if got_signal:
                self._dirty = True
            return got_signal

        if timeout > 0:
            time.sleep(min(timeout, self._poll_interval))
        return (self._clock() - self._last_fetch) >= self._poll_interval

    def snapshot(self) -> DesktopSnapshot | None:
        if self._active_probe is None:
            return None
        if self.fileno() is not None:
            self.poll_events(timeout=0.0)
        now = self._clock()
        if (
            self._last_snapshot is not None
            and not self._dirty
            and (now - self._last_fetch) < self._poll_interval
        ):
            return self._last_snapshot
        snap = self._invoke(self._active_probe)
        if snap is None:
            self.close()
            return None
        self._last_snapshot = snap
        self._last_fetch = now
        self._dirty = False
        return snap

    def close(self) -> None:
        self._stop_signal_monitor()
        self._active_probe = None
        self._last_snapshot = None
        self._dirty = True
