# SPDX-License-Identifier: MIT
"""Safe cgroup fallback adapter when no compositor visibility protocol is available.

Invariant: has_visibility is ALWAYS False. Never guesses hidden windows and never
demotes arbitrary apps to Tier 3. Grants Tier-1 boost to active interactive
app-*.scope cgroups (detected via CPU burst + optional GPU/input activity).
"""

from __future__ import annotations

import os
import time
from typing import Callable

from ..state import DEFAULT_CGROUP_ROOT, is_cgroup_owned_by_uid
from .base import CompositorAdapter, DesktopSnapshot

DEFAULT_BURST_USEC_THRESHOLD = 50_000  # 50 ms CPU time across polling window


def read_cgroup_cpu_usage_usec(cg_dir: str) -> int | None:
    path = os.path.join(cg_dir, "cpu.stat")
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("usage_usec "):
                    return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return None


def _cgroup_has_gpu_activity(cg_dir: str, proc_root: str) -> bool:
    procs_path = os.path.join(cg_dir, "cgroup.procs")
    try:
        with open(procs_path, encoding="utf-8") as fh:
            pids = [int(line.strip()) for line in fh if line.strip().isdigit()]
    except OSError:
        return False

    for pid in pids[:16]:
        fdinfo_dir = os.path.join(proc_root, str(pid), "fdinfo")
        try:
            entries = os.listdir(fdinfo_dir)
        except OSError:
            continue
        for entry in entries[:64]:
            try:
                with open(os.path.join(fdinfo_dir, entry), encoding="utf-8", errors="ignore") as fh:
                    content = fh.read(512)
                if "drm-engine-" in content or "drm-client-id:" in content:
                    return True
            except OSError:
                continue
    return False


class CgroupFallbackAdapter(CompositorAdapter):
    """Fallback adapter with has_visibility=False: boosts active app scopes, never demotes."""

    name = "fallback"
    has_visibility = False

    def __init__(
        self,
        app_slice_dir: str | None = None,
        *,
        proc_root: str = "/proc",
        expected_uid: int | None = None,
        cgroup_root: str = DEFAULT_CGROUP_ROOT,
        burst_usec_threshold: int = DEFAULT_BURST_USEC_THRESHOLD,
        input_active_fn: Callable[[], bool] | None = None,
        gpu_active_fn: Callable[[str], bool] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.app_slice_dir = app_slice_dir
        self.proc_root = proc_root
        self.expected_uid = expected_uid
        self.cgroup_root = cgroup_root
        self.burst_usec_threshold = burst_usec_threshold
        self._input_active_fn = input_active_fn
        self._gpu_active_fn = gpu_active_fn
        self._clock = clock
        self._prev_usage: dict[str, int] = {}

    def connect(self) -> bool:
        return True

    def poll_events(self, timeout: float = 0.0) -> bool:
        if timeout > 0:
            time.sleep(min(timeout, 0.5))
        return True

    def _discover_app_scopes(self) -> list[str]:
        if not self.app_slice_dir or not os.path.isdir(self.app_slice_dir):
            return []
        scopes: list[str] = []
        try:
            entries = sorted(os.listdir(self.app_slice_dir))
        except OSError:
            return []
        for name in entries:
            if name.startswith("app-") and (name.endswith(".scope") or name.endswith(".service")):
                full = os.path.join(self.app_slice_dir, name)
                if not os.path.isdir(full):
                    continue
                if self.expected_uid is not None and not is_cgroup_owned_by_uid(
                    full, self.expected_uid, cgroup_root=self.cgroup_root
                ):
                    continue
                scopes.append(full)
        return scopes

    def snapshot(self) -> DesktopSnapshot:
        t = self._clock()
        scopes = self._discover_app_scopes()
        input_active = True if self._input_active_fn is None else bool(self._input_active_fn())

        scored: list[tuple[int, str]] = []
        seen: set[str] = set()

        for cg_dir in scopes:
            seen.add(cg_dir)
            usage = read_cgroup_cpu_usage_usec(cg_dir)
            prev = self._prev_usage.get(cg_dir)
            if usage is not None:
                self._prev_usage[cg_dir] = usage

            delta = (usage - prev) if (usage is not None and prev is not None and usage >= prev) else 0
            gpu_active = (
                self._gpu_active_fn(cg_dir)
                if self._gpu_active_fn is not None
                else _cgroup_has_gpu_activity(cg_dir, self.proc_root)
            )
            if input_active and (delta >= self.burst_usec_threshold or (gpu_active and delta > 0)):
                scored.append((delta + (self.burst_usec_threshold if gpu_active else 0), cg_dir))

        for stale in list(self._prev_usage):
            if stale not in seen:
                del self._prev_usage[stale]

        scored.sort(key=lambda item: item[0], reverse=True)
        # Boost only the top active interactive app scope to avoid diluting Tier-1 boost.
        active_cgroups = (scored[0][1],) if scored else ()

        return DesktopSnapshot(
            adapter=self.name,
            compositor_pid=None,
            compositor_name=None,
            windows=(),
            has_visibility=False,
            focused_pid=None,
            active_cgroups=active_cgroups,
            timestamp=t,
        )

    def close(self) -> None:
        self._prev_usage.clear()
