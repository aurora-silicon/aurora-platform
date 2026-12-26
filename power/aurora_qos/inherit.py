# SPDX-License-Identifier: MIT
"""Release of the Tier-3 brake from processes that inherited it.

fork() hands scheduling policy, nice value, utilization clamp and I/O priority
down to the child, so a program that a hidden app starts runs with the app's
brake. The brake was set on the threads of the app's own process only, so
giving those their values back does not reach the child.

Nothing in /proc says "inherited", so `BrakeSources` works out what can have
been: a process got the brake from an app if it started after the app was
slowed down, and if everything between the two did as well. If the app is not
among its ancestors any more, because a process in between has ended, the
cgroup tells where it comes from.
"""

from __future__ import annotations

import errno
import os
import time
from typing import Callable, Mapping

from .state import (
    DEFAULT_CGROUP_ROOT,
    StateStore,
    build_restore_sched_attr,
    read_cgroup_members,
    read_proc_starttime,
    read_proc_uids,
    read_process_table,
)
from .syscalls import (
    IOPRIO_CLASS_BE,
    IOPRIO_CLASS_IDLE,
    IOPRIO_WHO_PROCESS,
    SCHED_BATCH,
    SCHED_FLAG_KEEP_ALL,
    SCHED_FLAG_RESET_ON_FORK,
    SCHED_FLAG_UTIL_CLAMP_MAX,
    SchedAttr,
    SyscallOps,
    UCLAMP_MAX_DEFAULT,
    UCLAMP_MIN_DEFAULT,
    UCLAMP_RESET,
    ioprio_prio_class,
    ioprio_prio_value,
)

TIER3_NICE = 10
DEFAULT_IOPRIO_BE = ioprio_prio_value(IOPRIO_CLASS_BE, 4)
# Each round reaches one more generation of what was started during the round before.
MAX_ROUNDS = 10


def boot_ticks() -> int:
    """Now, in the unit of the start time in /proc/<pid>/stat."""
    return int(time.clock_gettime(time.CLOCK_BOOTTIME) * os.sysconf("SC_CLK_TCK"))


def looks_demoted(attr: SchedAttr) -> bool:
    """True for the policy and nice value that Tier 3 sets."""
    return attr.sched_policy == SCHED_BATCH and attr.sched_nice >= TIER3_NICE


def parse_brake(record: dict) -> dict:
    """Return a saved brake record with checked types, or raise if it is damaged."""
    start, cgroup, baseline = record.get("start"), record.get("cgroup"), dict(record["baseline"])
    if cgroup is not None and not isinstance(cgroup, str):
        raise TypeError(f"cgroup is {cgroup!r}")
    build_restore_sched_attr(baseline)
    if baseline.get("ioprio") is not None:
        baseline["ioprio"] = int(baseline["ioprio"])
    return {
        "start": None if start is None else int(start),
        "since": int(record["since"]),
        "cgroup": cgroup,
        "own_cgroup": bool(record.get("own_cgroup")),
        "nice": int(record["nice"]),
        "baseline": baseline,
    }


class BrakeSources:
    """One reading of /proc, to find the hidden app that a process got the brake from."""

    def __init__(
        self,
        brakes: Mapping[int, dict],
        proc_root: str = "/proc",
        cgroup_root: str = DEFAULT_CGROUP_ROOT,
    ):
        self.brakes = brakes
        self.table = read_process_table(proc_root)
        self._cgroup_root = cgroup_root
        self._members: dict[str, set[int]] = {}

    def _is_app(self, pid: int) -> bool:
        """True for the process the record is about, not for a later one with the same number."""
        brake = self.brakes.get(pid)
        return brake is not None and brake.get("start") in (None, self.table[pid][1])

    def find(self, pid: int) -> list[int]:
        """Return the app whose brake pid has, or every one that fits if the app is no ancestor."""
        between: int | None = None
        seen: set[int] = set()
        cur = pid
        while cur > 1 and cur in self.table and cur not in seen:
            if self._is_app(cur):
                if between is None or between >= self.brakes[cur]["since"]:
                    return [cur]
                # What is older than the brake does not have it and did not hand it down.
                break
            seen.add(cur)
            parent, start = self.table[cur]
            between = start if between is None else min(between, start)
            cur = parent
        return [app for app, brake in self.brakes.items() if app != cur and self._left_behind(pid, brake)]

    def _left_behind(self, pid: int, brake: dict) -> bool:
        """True if pid is in the app's cgroup and nothing else there explains where it comes from."""
        cgroup = brake.get("cgroup")
        if not cgroup or pid not in self.table or self.table[pid][1] < brake["since"]:
            return False
        if cgroup not in self._members:
            self._members[cgroup] = read_cgroup_members(cgroup, self._cgroup_root)
        members = self._members[cgroup]
        if pid not in members:
            return False
        if brake.get("own_cgroup"):
            return True
        # Other apps live in this cgroup as well: take only what lost its parent.
        seen: set[int] = set()
        while pid not in seen:
            seen.add(pid)
            parent = self.table[pid][0]
            if parent not in members or parent not in self.table:
                break
            pid = parent
        return self.table[pid][1] >= brake["since"]


def own_baseline(attr: SchedAttr, brake: dict) -> dict:
    """Return the values a thread that inherited `brake` would have without it.

    What the program added to its nice value itself, for example through nice(1), is kept.
    """
    baseline = brake["baseline"]
    added = max(0, attr.sched_nice - brake["nice"])
    # Not above what it has: another thread of the app can have started it with a lower value.
    return {**baseline, "nice": min(attr.sched_nice, int(baseline.get("nice", 0)) + added)}


def _release_thread(tid: int, brake: dict, syscalls: SyscallOps) -> bool:
    """Take the brake from tid. True if there was something to take or tid has ended."""
    try:
        attr = syscalls.sched_getattr(tid)
        if not looks_demoted(attr):
            return False
        baseline = own_baseline(attr, brake)
        changed = False
        # Policy and nice value last: they are what a child started in between is found by.
        ioprio = baseline.get("ioprio")
        ioprio = DEFAULT_IOPRIO_BE if ioprio is None else int(ioprio)
        current = syscalls.ioprio_get(tid, who=IOPRIO_WHO_PROCESS)
        if ioprio_prio_class(current) == IOPRIO_CLASS_IDLE and current != ioprio:
            syscalls.ioprio_set(tid, ioprio, who=IOPRIO_WHO_PROCESS)
            changed = True
        wanted = [int(baseline["policy"]), baseline["nice"]]
        present = [attr.sched_policy, attr.sched_nice]
        if syscalls.uclamp_supported:
            wanted += [
                int(baseline.get("uclamp_min", UCLAMP_MIN_DEFAULT)),
                int(baseline.get("uclamp_max", UCLAMP_MAX_DEFAULT)),
            ]
            present += [attr.sched_util_min, attr.sched_util_max]
        if present != wanted:
            restore = build_restore_sched_attr(baseline, include_uclamp=syscalls.uclamp_supported)
            restore.sched_flags &= ~SCHED_FLAG_RESET_ON_FORK
            syscalls.sched_setattr(tid, restore)
            changed = True
        return changed
    except OSError as exc:
        return exc.errno == errno.ESRCH


def _lift_thread_cap(tid: int, _brake: dict, syscalls: SyscallOps) -> bool:
    """Take only the E-core cap from tid. True if it had one or tid has ended."""
    try:
        attr = syscalls.sched_getattr(tid)
        if not looks_demoted(attr) or attr.sched_util_max >= UCLAMP_MAX_DEFAULT:
            return False
        lift = SchedAttr()
        lift.sched_flags = SCHED_FLAG_KEEP_ALL | SCHED_FLAG_UTIL_CLAMP_MAX
        lift.sched_util_max = UCLAMP_RESET
        syscalls.sched_setattr(tid, lift)
        return True
    except OSError as exc:
        return exc.errno == errno.ESRCH


def _is_user_process(pid: int, proc_root: str) -> bool:
    uids = read_proc_uids(pid, proc_root=proc_root)
    return uids is not None and 0 not in uids


def _change_inheritors(
    change: Callable[[int, dict, SyscallOps], bool],
    apps: Mapping[int, dict],
    state: StateStore,
    syscalls: SyscallOps,
    *,
    allowed: Callable[[int], bool] | None = None,
    proc_root: str = "/proc",
    cgroup_root: str = DEFAULT_CGROUP_ROOT,
) -> None:
    """Call `change` for every thread that got its brake from one of `apps` ({pid: brake}).

    Threads with a baseline of their own in the state store are not touched, and neither is what
    belongs to another app in the store.
    """
    if not apps:
        return
    if allowed is None:
        def allowed(pid: int) -> bool:
            return _is_user_process(pid, proc_root)

    brakes = {**{int(pid): brake for pid, brake in state.brakes.items()}, **apps}
    oldest = min(brake["since"] for brake in apps.values())

    def one_round() -> bool:
        sources = BrakeSources(brakes, proc_root, cgroup_root)
        again = False
        for pid, (_parent, start) in sources.table.items():
            if start < oldest and pid not in apps:
                continue
            app = next((app for app in sources.find(pid) if app in apps), None)
            if app is None or not allowed(pid):
                continue
            brake = apps[app]
            try:
                tids = [int(name) for name in os.listdir(os.path.join(proc_root, str(pid), "task"))]
            except (OSError, ValueError):
                again = True
                continue
            for tid in tids:
                if str(tid) in state.threads:
                    continue
                if pid == app:
                    # Of the app itself only threads that were started with the brake.
                    started = read_proc_starttime(tid, proc_root=proc_root)
                    if started is None or started < brake["since"]:
                        continue
                if change(tid, brake, syscalls):
                    again = True
        return again

    # Until it is changed, a process hands the old values on, and one that has ended may have done so:
    # look again until there is nothing left.
    for _ in range(MAX_ROUNDS):
        if not one_round():
            break


def release_inherited(apps: Mapping[int, dict], state: StateStore, syscalls: SyscallOps, **where) -> None:
    """Take the brake from everything that got it from one of `apps`."""
    _change_inheritors(_release_thread, apps, state, syscalls, **where)


def lift_inherited_cap(apps: Mapping[int, dict], state: StateStore, syscalls: SyscallOps, **where) -> None:
    """Take the E-core cap, and nothing else, from everything that got it from one of `apps`."""
    _change_inheritors(_lift_thread_cap, apps, state, syscalls, **where)
