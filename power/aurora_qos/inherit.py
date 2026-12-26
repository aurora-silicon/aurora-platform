# SPDX-License-Identifier: MIT
"""Release of the Tier-3 brake from processes that inherited it.

fork() hands scheduling policy, nice value, utilization clamp and I/O priority
down to the child, so a program that a hidden app starts runs with the app's
brake. The brake was set on the threads of the app's own process only, so
giving those their values back does not reach the child.

A process counts as an inheritor when it carries the brake, has no baseline of
its own in the state store, started after the app was demoted, and belongs to
the app: as a descendant, or as a member of the app's own cgroup.
"""

from __future__ import annotations

import os
import time
from typing import AbstractSet, Callable, Iterable

from .state import (
    DEFAULT_CGROUP_ROOT,
    StateStore,
    build_restore_sched_attr,
    read_cgroup_members,
    read_proc_uids,
    read_process_table,
)
from .syscalls import (
    IOPRIO_CLASS_BE,
    IOPRIO_CLASS_IDLE,
    IOPRIO_WHO_PROCESS,
    SCHED_BATCH,
    SCHED_FLAG_RESET_ON_FORK,
    SchedAttr,
    SyscallOps,
    ioprio_prio_class,
    ioprio_prio_value,
)

TIER3_NICE = 10
DEFAULT_IOPRIO_BE = ioprio_prio_value(IOPRIO_CLASS_BE, 4)


def boot_ticks() -> int:
    """Now, in the unit of the start time in /proc/<pid>/stat."""
    return int(time.clock_gettime(time.CLOCK_BOOTTIME) * os.sysconf("SC_CLK_TCK"))


def carries_brake(tid: int, syscalls: SyscallOps) -> SchedAttr | None:
    """Return the thread's attributes when they are what Tier 3 sets, or None."""
    try:
        attr = syscalls.sched_getattr(tid)
        if attr.sched_policy != SCHED_BATCH or attr.sched_nice < TIER3_NICE:
            return None
        ioprio = syscalls.ioprio_get(tid, who=IOPRIO_WHO_PROCESS)
    except OSError:
        return None
    return attr if ioprio_prio_class(ioprio) == IOPRIO_CLASS_IDLE else None


def _nearest(pid: int, table: dict[int, tuple[int, int]], wanted: AbstractSet[int]) -> int | None:
    """Return the first of `wanted` among pid and its ancestors."""
    seen: set[int] = set()
    while pid > 1 and pid not in seen:
        if pid in wanted:
            return pid
        seen.add(pid)
        pid = table.get(pid, (0, 0))[0]
    return None


def covering_brake(
    pid: int, cgroup: str | None, brakes: dict[str, dict], proc_root: str = "/proc"
) -> dict | None:
    """Return the brake of the hidden app that pid got its own values from, or None."""
    table = read_process_table(proc_root)
    if pid not in table:
        return None
    owner = _nearest(table[pid][0], table, {int(key) for key in brakes})
    if owner is not None:
        brake = brakes[str(owner)]
    else:
        brake = next((b for b in brakes.values() if cgroup and b.get("cgroup") == cgroup), None)
    if brake is None or table[pid][1] < int(brake["since"]):
        return None
    return brake


def own_baseline(attr: SchedAttr, brake: dict) -> dict:
    """Return the values a thread that inherited `brake` would have without it.

    What the program added to its nice value itself, for example through nice(1), is kept.
    """
    baseline = brake["baseline"]
    added = max(0, attr.sched_nice - int(brake["nice"]))
    return {**baseline, "nice": min(19, int(baseline.get("nice", 0)) + added)}


def _release_thread(tid: int, brake: dict, syscalls: SyscallOps) -> None:
    attr = carries_brake(tid, syscalls)
    if attr is None:
        return
    baseline = own_baseline(attr, brake)
    restore = build_restore_sched_attr(baseline, include_uclamp=syscalls.uclamp_supported)
    restore.sched_flags &= ~SCHED_FLAG_RESET_ON_FORK
    ioprio = baseline.get("ioprio")
    try:
        syscalls.sched_setattr(tid, restore)
        syscalls.ioprio_set(
            tid, DEFAULT_IOPRIO_BE if ioprio is None else int(ioprio), who=IOPRIO_WHO_PROCESS
        )
    except OSError:
        pass


def _is_user_process(pid: int, proc_root: str) -> bool:
    uids = read_proc_uids(pid, proc_root=proc_root)
    return uids is not None and 0 not in uids


def release_inherited(
    apps: Iterable[tuple[int, str | None, dict]],
    state: StateStore,
    syscalls: SyscallOps,
    *,
    hidden: AbstractSet[int] = frozenset(),
    allowed: Callable[[int], bool] | None = None,
    proc_root: str = "/proc",
    cgroup_root: str = DEFAULT_CGROUP_ROOT,
) -> None:
    """Take the brake from everything that belongs to `apps`: (pid, own cgroup, brake).

    What belongs to an app in `hidden` keeps it, also below one of `apps`.
    """
    apps = list(apps)
    if not apps:
        return
    if allowed is None:
        def allowed(pid: int) -> bool:
            return _is_user_process(pid, proc_root)

    table = read_process_table(proc_root)
    for app, cgroup, brake in apps:
        members = read_cgroup_members(cgroup, cgroup_root) if cgroup else set()
        since = int(brake["since"])
        for pid, (_, starttime) in table.items():
            if starttime < since:
                continue
            owner = _nearest(pid, table, (hidden - {app}) | {app})
            if owner != app and (owner is not None or pid not in members):
                continue
            if not allowed(pid):
                continue
            try:
                tids = [int(name) for name in os.listdir(os.path.join(proc_root, str(pid), "task"))]
            except (OSError, ValueError):
                continue
            for tid in tids:
                if str(tid) not in state.threads:
                    _release_thread(tid, brake, syscalls)
