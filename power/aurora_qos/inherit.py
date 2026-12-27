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

from collections import Counter
import errno
import os
import time
from typing import Callable, Mapping

from .state import (
    DEFAULT_CGROUP_ROOT,
    TIER3_NICE,
    StateStore,
    build_restore_sched_attr,
    carries_brake,
    fork_baseline,
    is_pid_owned_by_uid,
    looks_demoted,
    read_cgroup_members,
    read_inner_pid,
    read_proc_starttime,
    read_process_table,
    release_thread,
)
from .syscalls import (
    IOPRIO_CLASS_IDLE,
    SCHED_FLAG_KEEP_ALL,
    SCHED_FLAG_RESET_ON_FORK,
    SCHED_FLAG_UTIL_CLAMP_MAX,
    SchedAttr,
    SyscallOps,
    UCLAMP_RESET,
    ioprio_prio_class,
)

# Each round reaches one more generation of what was started during the round before.
MAX_ROUNDS = 10


def boot_ticks() -> int:
    """Now, in the unit of the start time in /proc/<pid>/stat."""
    return int(time.clock_gettime(time.CLOCK_BOOTTIME) * os.sysconf("SC_CLK_TCK"))


def parse_brake(pid: int, record: dict) -> dict:
    """Return the saved brake record of pid with checked types, or raise if it is damaged."""
    uid, cap, cgroup = int(record["uid"]), record.get("cap"), record.get("cgroup")
    if pid <= 0 or uid <= 0:
        raise ValueError(f"pid is {pid} and uid is {uid}")
    baseline = dict(record["baseline"])
    if cgroup is not None and not isinstance(cgroup, str):
        raise TypeError(f"cgroup is {cgroup!r}")
    build_restore_sched_attr(baseline)
    if baseline.get("ioprio") is not None:
        baseline["ioprio"] = int(baseline["ioprio"])
    return {
        "uid": uid,
        "start": int(record["start"]),
        "since": int(record["since"]),
        "cgroup": cgroup,
        "own_cgroup": bool(record.get("own_cgroup")),
        "nice": int(record["nice"]),
        "cap": None if cap is None else int(cap),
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
        self._proc_root = proc_root
        self._cgroup_root = cgroup_root
        self._apps_in = Counter(brake.get("cgroup") for brake in brakes.values())
        self._members: dict[str, set[int]] = {}

    def _is_app(self, pid: int) -> bool:
        """True for the process the record is about, not for a later one with the same number."""
        brake = self.brakes.get(pid)
        return brake is not None and brake.get("start") == self.table[pid][1]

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
        found = [app for app, brake in self.brakes.items() if app != cur and self._left_behind(pid, brake)]
        # The cgroup of one app can be inside that of another one: the innermost is the nearest.
        depth = max((len(self.brakes[app]["cgroup"]) for app in found), default=0)
        return [app for app in found if len(self.brakes[app]["cgroup"]) == depth]

    def _left_behind(self, pid: int, brake: dict) -> bool:
        """True if pid is in the app's cgroup and nothing else there explains where it comes from."""
        cgroup = brake.get("cgroup")
        oldest = brake["since"]
        if not brake.get("own_cgroup") or self._apps_in[cgroup] > 1:
            # In a cgroup of the app's own, what is older than the app was still started for it.
            oldest = max(oldest, brake["start"])
        if not cgroup or pid not in self.table or self.table[pid][1] < oldest:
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
            if self.table[parent][1] < oldest:
                # Too old to have the brake. But the init of a sandbox takes in what lost its parent there.
                return read_inner_pid(parent, self._proc_root) == 1
            pid = parent
        return True


def own_baseline(attr: SchedAttr, brake: dict, ioprio: int | None = None) -> dict:
    """Return the values a thread that inherited `brake` would have without it.

    What it has changed itself, or rtkit for it, is kept. That includes what the program added to
    its nice value, for example through nice(1).
    """
    own = {**fork_baseline(brake["baseline"]), "flags": int(attr.sched_flags) & SCHED_FLAG_RESET_ON_FORK}
    if attr.sched_nice < TIER3_NICE:
        own["nice"] = attr.sched_nice
    else:
        added = max(0, attr.sched_nice - brake["nice"])
        # Not above what it has: another thread of the app can have started it with a lower value.
        own["nice"] = min(attr.sched_nice, int(own.get("nice", 0)) + added)
    if not looks_demoted(attr):
        own["policy"] = attr.sched_policy
    if ioprio is not None and ioprio_prio_class(ioprio) != IOPRIO_CLASS_IDLE:
        own["ioprio"] = ioprio
    return own


def _release(tid: int, brake: dict, syscalls: SyscallOps) -> bool:
    """Take the brake from tid. True if there was something to take."""
    attr = syscalls.sched_getattr(tid)
    if not carries_brake(attr, brake["cap"]):
        return False
    return release_thread(tid, attr, own_baseline(attr, brake), syscalls)


def _lift_cap(tid: int, brake: dict, syscalls: SyscallOps) -> bool:
    """Take only the E-core cap from tid. True if it had one."""
    if brake["cap"] is None or syscalls.sched_getattr(tid).sched_util_max != brake["cap"]:
        return False
    lift = SchedAttr()
    lift.sched_flags = SCHED_FLAG_KEEP_ALL | SCHED_FLAG_UTIL_CLAMP_MAX
    lift.sched_util_max = UCLAMP_RESET
    syscalls.sched_setattr(tid, lift)
    return True


def _change_inheritors(
    change: Callable[[int, dict, SyscallOps], bool],
    apps: Mapping[int, dict],
    state: StateStore,
    syscalls: SyscallOps,
    *,
    proc_root: str = "/proc",
    cgroup_root: str = DEFAULT_CGROUP_ROOT,
) -> None:
    """Call `change` for every thread that got its brake from one of `apps` ({pid: brake}).

    Threads with a baseline of their own in the state store are not touched, and neither is what
    belongs to another app in the store or to another user.
    """
    if not apps:
        return
    brakes = {**{int(pid): brake for pid, brake in state.brakes.items()}, **apps}
    oldest = min(brake["since"] for brake in apps.values())

    def one_round() -> bool:
        sources = BrakeSources(brakes, proc_root, cgroup_root)
        again = False
        for pid, (_parent, start) in sources.table.items():
            if start < oldest and pid not in apps:
                continue
            app = next((app for app in sources.find(pid) if app in apps), None)
            if app is None or not is_pid_owned_by_uid(pid, apps[app]["uid"], proc_root=proc_root):
                continue
            brake = apps[app]
            try:
                tids = [int(name) for name in os.listdir(os.path.join(proc_root, str(pid), "task"))]
            except OSError as exc:
                # Anything else than a process that has ended stays the same the next time.
                again |= exc.errno in (errno.ENOENT, errno.ESRCH)
                continue
            for tid in tids:
                started = read_proc_starttime(tid, proc_root=proc_root)
                if state.has_thread(tid, started):
                    continue
                # Of the app itself only threads that were started with the brake.
                if pid == app and (started is None or started < brake["since"]):
                    continue
                try:
                    again |= change(tid, brake, syscalls)
                except OSError as exc:
                    again |= exc.errno == errno.ESRCH
        return again

    # Until it is changed, a process hands the old values on, and one that has ended may have done so:
    # look again until there is nothing left.
    for _ in range(MAX_ROUNDS):
        if not one_round():
            break


def release_inherited(apps: Mapping[int, dict], state: StateStore, syscalls: SyscallOps, **where) -> None:
    """Take the brake from everything that got it from one of `apps`."""
    _change_inheritors(_release, apps, state, syscalls, **where)


def lift_inherited_cap(apps: Mapping[int, dict], state: StateStore, syscalls: SyscallOps, **where) -> None:
    """Take the E-core cap, and nothing else, from everything that got it from one of `apps`."""
    if syscalls.uclamp_supported:
        _change_inheritors(_lift_cap, apps, state, syscalls, **where)
