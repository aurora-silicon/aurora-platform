# SPDX-License-Identifier: MIT
"""Atomic state persistence and crash recovery for aurora-qos.

Persists original scheduler, I/O priority, and cgroup values under
/run/aurora-qos/state.json with 0600 permissions, O_NOFOLLOW, fsync, and
os.replace. Recovery verifies /proc/<tid>/stat starttime to avoid modifying
reused PIDs/TIDs and retains any entry whose restoration fails.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import errno
import json
import os

from .syscalls import (
    IOPRIO_CLASS_BE,
    IOPRIO_CLASS_IDLE,
    IOPRIO_WHO_PROCESS,
    SCHED_BATCH,
    SCHED_FLAG_KEEP_ALL,
    SCHED_FLAG_RESET_ON_FORK,
    SCHED_FLAG_UTIL_CLAMP_MAX,
    SCHED_FLAG_UTIL_CLAMP_MIN,
    SCHED_NORMAL,
    SchedAttr,
    SyscallOps,
    UCLAMP_MAX_DEFAULT,
    UCLAMP_MIN_DEFAULT,
    UCLAMP_RESET,
    ioprio_prio_class,
    ioprio_prio_value,
)

DEFAULT_STATE_PATH = "/run/aurora-qos/state.json"
DEFAULT_CGROUP_ROOT = "/sys/fs/cgroup"
STATE_VERSION = 1

TIER3_NICE = 10
DEFAULT_IOPRIO_BE = ioprio_prio_value(IOPRIO_CLASS_BE, 4)
# For a slowed thread that nothing is known about.
DEFAULT_BASELINE = {
    "policy": SCHED_NORMAL,
    "nice": 0,
    "priority": 0,
    "flags": 0,
    "uclamp_min": UCLAMP_MIN_DEFAULT,
    "uclamp_max": UCLAMP_MAX_DEFAULT,
    "ioprio": DEFAULT_IOPRIO_BE,
}


def read_proc_starttime(tid: int, proc_root: str = "/proc") -> int | None:
    """Return field 22 (starttime in clock ticks) from /proc/<tid>/stat, or None."""
    stat_path = os.path.join(proc_root, str(tid), "stat")
    try:
        with open(stat_path, encoding="utf-8", errors="replace") as fh:
            raw = fh.read()
    except OSError:
        return None
    rparen = raw.rfind(")")
    if rparen < 0:
        return None
    fields = raw[rparen + 1 :].split()
    # Field 3 (state) is index 0 -> field 22 (starttime) is index 19.
    if len(fields) <= 19:
        return None
    try:
        return int(fields[19])
    except ValueError:
        return None


def read_process_table(proc_root: str = "/proc") -> dict[int, tuple[int, int]]:
    """Map every process to (parent, start time in clock ticks since boot)."""
    table: dict[int, tuple[int, int]] = {}
    try:
        names = os.listdir(proc_root)
    except OSError:
        return table
    for name in names:
        if not name.isdigit():
            continue
        try:
            with open(os.path.join(proc_root, name, "stat"), encoding="utf-8", errors="replace") as fh:
                fields = fh.read().rpartition(")")[2].split()
            table[int(name)] = (int(fields[1]), int(fields[19]))
        except (OSError, ValueError, IndexError):
            continue
    return table


def read_cgroup_members(cg_dir: str, cgroup_root: str = DEFAULT_CGROUP_ROOT) -> set[int]:
    """Return the processes in cg_dir and in every cgroup below it.

    Nothing belongs to a path that does not resolve to a cgroup below cgroup_root.
    """
    pids: set[int] = set()
    cg_real = os.path.realpath(cg_dir)
    if not cg_real.startswith(os.path.realpath(cgroup_root) + os.sep):
        return pids
    for root, _dirs, _files in os.walk(cg_real, followlinks=False):
        try:
            with open(os.path.join(root, "cgroup.procs"), encoding="utf-8") as fh:
                pids.update(int(line) for line in fh if line.strip().isdigit())
        except OSError:
            continue
    return pids


def read_proc_uids(pid: int, proc_root: str = "/proc") -> tuple[int, int] | None:
    """Return (real_uid, effective_uid) from /proc/<pid>/status, or None."""
    if pid <= 0:
        return None
    status_path = os.path.join(proc_root, str(pid), "status")
    try:
        with open(status_path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith("Uid:"):
                    parts = line.split()
                    if len(parts) >= 3:
                        return int(parts[1]), int(parts[2])
                    return None
    except (OSError, ValueError):
        return None
    return None


def read_inner_pid(pid: int, proc_root: str = "/proc") -> int | None:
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


def is_pid_owned_by_uid(pid: int, expected_uid: int, proc_root: str = "/proc") -> bool:
    """True only when pid's real and effective UID both match non-root expected_uid."""
    if pid <= 0 or expected_uid <= 0:
        return False
    uids = read_proc_uids(pid, proc_root=proc_root)
    if uids is None:
        return False
    real_uid, eff_uid = uids
    return real_uid == expected_uid and eff_uid == expected_uid and real_uid != 0


def is_cgroup_owned_by_uid(
    cg_dir: str | None,
    expected_uid: int,
    cgroup_root: str = DEFAULT_CGROUP_ROOT,
) -> bool:
    """True only when cg_dir resolves strictly under /user.slice/user-<uid>.slice/ for uid != 0."""
    if not cg_dir or expected_uid <= 0:
        return False
    user_slice = os.path.realpath(
        os.path.join(cgroup_root, "user.slice", f"user-{expected_uid}.slice")
    )
    target_real = os.path.realpath(cg_dir)
    return target_real.startswith(user_slice + os.sep)


def extract_io_weight_default(raw: str | None) -> str | None:
    """Extract only the single 'default <weight>' line from cgroup v2 io.weight."""
    if not raw:
        return None
    for line in raw.splitlines():
        stripped = line.strip()
        if stripped.startswith("default "):
            parts = stripped.split()
            if len(parts) == 2 and parts[1].isdigit():
                return f"default {parts[1]}"
    return None


def _open_nofollow_read(path: str) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            return fh.read()
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def _atomic_write_json(path: str, payload: dict, mode: int = 0o600) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    data = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8") + b"\n"

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    tmp_path = None
    fd = -1
    for _ in range(16):
        candidate = os.path.join(parent, f".state.{os.getpid()}.{os.urandom(6).hex()}.tmp")
        try:
            fd = os.open(candidate, flags, mode)
            tmp_path = candidate
            break
        except FileExistsError:
            continue
    if fd < 0 or tmp_path is None:
        raise OSError(errno.EEXIST, "could not allocate unique temp file for state")

    try:
        try:
            os.fchmod(fd, mode)
        except OSError:
            pass
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(errno.EIO, "short write to state file")
            written += n
        os.fsync(fd)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    else:
        os.close(fd)

    os.replace(tmp_path, path)
    try:
        dir_fd = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass


def build_restore_sched_attr(entry: dict, include_uclamp: bool = True) -> SchedAttr:
    """Construct a SchedAttr that restores original policy, nice, priority, and uclamp."""
    attr = SchedAttr()
    attr.sched_policy = int(entry["policy"])
    attr.sched_nice = int(entry.get("nice", 0))
    attr.sched_priority = int(entry.get("priority", 0))
    flags = int(entry.get("flags", 0)) & SCHED_FLAG_RESET_ON_FORK

    if include_uclamp:
        orig_min = int(entry.get("uclamp_min", UCLAMP_MIN_DEFAULT))
        orig_max = int(entry.get("uclamp_max", UCLAMP_MAX_DEFAULT))
        flags |= SCHED_FLAG_UTIL_CLAMP_MIN | SCHED_FLAG_UTIL_CLAMP_MAX
        attr.sched_util_min = UCLAMP_RESET if orig_min == UCLAMP_MIN_DEFAULT else orig_min
        attr.sched_util_max = UCLAMP_RESET if orig_max == UCLAMP_MAX_DEFAULT else orig_max

    attr.sched_flags = flags
    return attr


def fork_baseline(baseline: dict) -> dict:
    """Return what a thread with these values hands down to a new one.

    With reset-on-fork, which rtkit sets, that is neither a negative nice value nor a clamp.
    """
    if not int(baseline.get("flags", 0)) & SCHED_FLAG_RESET_ON_FORK:
        return dict(baseline)
    return {
        **baseline,
        "nice": max(0, int(baseline.get("nice", 0))),
        "flags": 0,
        "uclamp_min": UCLAMP_MIN_DEFAULT,
        "uclamp_max": UCLAMP_MAX_DEFAULT,
    }


def looks_demoted(attr: SchedAttr) -> bool:
    """True for the policy and nice value that Tier 3 sets."""
    return attr.sched_policy == SCHED_BATCH and attr.sched_nice >= TIER3_NICE


def carries_brake(attr: SchedAttr, cap: int | None) -> bool:
    """True if attr has something from Tier 3. The E-core cap stays when the policy is changed."""
    return looks_demoted(attr) or (cap is not None and attr.sched_util_max == cap)


def build_release_attr(live: SchedAttr, baseline: dict, include_uclamp: bool = True) -> SchedAttr:
    """Construct a SchedAttr that gives a slowed thread its baseline back.

    A policy or nice value that Tier 3 does not set is from the program itself or from rtkit, for
    example for a thread that plays sound, and is kept.
    """
    attr = build_restore_sched_attr(baseline, include_uclamp=include_uclamp)
    if live.sched_nice < TIER3_NICE:
        # Also a realtime thread, which has none.
        attr.sched_flags |= SCHED_FLAG_KEEP_ALL
    else:
        attr.sched_flags |= int(live.sched_flags) & SCHED_FLAG_RESET_ON_FORK
        if live.sched_policy != SCHED_BATCH:
            attr.sched_policy = live.sched_policy
            attr.sched_priority = 0
    return attr


def _changes(live: SchedAttr, attr: SchedAttr) -> bool:
    if not attr.sched_flags & SCHED_FLAG_KEEP_ALL and (
        (attr.sched_policy, attr.sched_nice) != (live.sched_policy, live.sched_nice)
        or (attr.sched_flags ^ int(live.sched_flags)) & SCHED_FLAG_RESET_ON_FORK
    ):
        return True
    if not attr.sched_flags & SCHED_FLAG_UTIL_CLAMP_MAX:
        return False
    low = UCLAMP_MIN_DEFAULT if attr.sched_util_min == UCLAMP_RESET else attr.sched_util_min
    high = UCLAMP_MAX_DEFAULT if attr.sched_util_max == UCLAMP_RESET else attr.sched_util_max
    return (low, high) != (live.sched_util_min, live.sched_util_max)


def release_ioprio(tid: int, baseline: dict, syscalls: SyscallOps) -> bool:
    """Give a slowed thread its I/O priority back, unless it has changed it. True if that did something."""
    ioprio = baseline.get("ioprio")
    ioprio = DEFAULT_IOPRIO_BE if ioprio is None else int(ioprio)
    current = syscalls.ioprio_get(tid, who=IOPRIO_WHO_PROCESS)
    if ioprio_prio_class(current) != IOPRIO_CLASS_IDLE or current == ioprio:
        return False
    syscalls.ioprio_set(tid, ioprio, who=IOPRIO_WHO_PROCESS)
    return True


def release_thread(tid: int, live: SchedAttr, baseline: dict, syscalls: SyscallOps) -> bool:
    """Give a slowed thread its baseline back. True if that did something."""
    # Policy and nice value last: they are what a child that is started in between is found by.
    changed = release_ioprio(tid, baseline, syscalls)
    attr = build_release_attr(live, baseline, include_uclamp=syscalls.uclamp_supported)
    if _changes(live, attr):
        syscalls.sched_setattr(tid, attr)
        changed = True
    return changed


def _dict_entries(table: object) -> dict[str, dict]:
    """Return the entries of a loaded table that are tables themselves."""
    if not isinstance(table, dict):
        return {}
    return {k: dict(v) for k, v in table.items() if isinstance(k, str) and isinstance(v, dict)}


class StateStore:
    """Dirty-tracked persistent store of pre-modification baselines."""

    def __init__(self, path: str = DEFAULT_STATE_PATH):
        self.path = path
        self.threads: dict[str, dict] = {}
        self.cgroups: dict[str, dict[str, str]] = {}
        self.brakes: dict[str, dict] = {}
        self.compositor: dict | None = None
        self.dirty: bool = False

    def load(self) -> bool:
        try:
            raw = _open_nofollow_read(self.path)
            data = json.loads(raw)
        except FileNotFoundError:
            return False
        except (OSError, ValueError, TypeError):
            return False
        if not isinstance(data, dict):
            return False
        threads = data.get("threads")
        cgroups = data.get("cgroups")
        brakes = data.get("brakes")
        compositor = data.get("compositor")
        self.threads = _dict_entries(threads)
        self.cgroups = _dict_entries(cgroups)
        self.brakes = _dict_entries(brakes)
        self.compositor = dict(compositor) if isinstance(compositor, dict) else None
        self.dirty = False
        return True

    def has_thread(self, tid: int, starttime: int | None) -> bool:
        """True if there is a record of this very thread, not of an earlier one with the number."""
        entry = self.threads.get(str(tid))
        return entry is not None and starttime is not None and entry.get("starttime") == starttime

    def record_thread(
        self,
        tid: int,
        pid: int,
        starttime: int,
        attr: SchedAttr,
        ioprio: int | None,
    ) -> None:
        key = str(tid)
        if key in self.threads:
            # Keep original baseline unless PID/TID was reused.
            if self.threads[key].get("starttime") == starttime:
                return
        self.threads[key] = {
            "tid": tid,
            "pid": pid,
            "starttime": starttime,
            "policy": int(attr.sched_policy),
            "nice": int(attr.sched_nice),
            "priority": int(attr.sched_priority),
            "flags": int(attr.sched_flags),
            "uclamp_min": int(attr.sched_util_min),
            "uclamp_max": int(attr.sched_util_max),
            "ioprio": ioprio,
        }
        self.dirty = True

    def record_thread_from_baseline(
        self,
        tid: int,
        pid: int,
        starttime: int,
        baseline: dict,
    ) -> None:
        """Seed a newly spawned TID's saved original from a clean leader/sibling baseline."""
        key = str(tid)
        if key in self.threads:
            if self.threads[key].get("starttime") == starttime:
                return
        self.threads[key] = {
            "tid": tid,
            "pid": pid,
            "starttime": starttime,
            "policy": int(baseline.get("policy", 0)),
            "nice": int(baseline.get("nice", 0)),
            "priority": int(baseline.get("priority", 0)),
            "flags": int(baseline.get("flags", 0)),
            "uclamp_min": int(baseline.get("uclamp_min", UCLAMP_MIN_DEFAULT)),
            "uclamp_max": int(baseline.get("uclamp_max", UCLAMP_MAX_DEFAULT)),
            "ioprio": baseline.get("ioprio"),
        }
        self.dirty = True

    def forget_thread(self, tid: int) -> None:
        if self.threads.pop(str(tid), None) is not None:
            self.dirty = True

    def record_brake(
        self,
        pid: int,
        *,
        uid: int,
        start: int,
        since: int,
        cgroup: str | None,
        own_cgroup: bool,
        nice: int,
        cap: int | None,
        baseline: dict,
    ) -> None:
        """Remember when and how a hidden app was demoted, for the processes it starts from now on.

        uid and start are the user and the start time of the app itself, own_cgroup tells whether
        nothing else is in cgroup.
        """
        if str(pid) not in self.brakes:
            self.brakes[str(pid)] = {
                "uid": uid,
                "start": start,
                "since": since,
                "cgroup": cgroup,
                "own_cgroup": own_cgroup,
                "nice": nice,
                "cap": cap,
                "baseline": dict(baseline),
            }
            self.dirty = True

    def forget_brake(self, pid: int) -> None:
        if self.brakes.pop(str(pid), None) is not None:
            self.dirty = True

    def record_cgroup_attr(self, cgroup_dir: str, attr_name: str, original_value: str) -> None:
        entry = self.cgroups.setdefault(cgroup_dir, {})
        if attr_name not in entry:
            entry[attr_name] = original_value
            self.dirty = True

    def forget_cgroup_attr(self, cgroup_dir: str, attr_name: str) -> None:
        entry = self.cgroups.get(cgroup_dir)
        if entry is None:
            return
        if attr_name in entry:
            del entry[attr_name]
            if not entry:
                del self.cgroups[cgroup_dir]
            self.dirty = True

    def get_cgroup_original(self, cgroup_dir: str, attr_name: str) -> str | None:
        entry = self.cgroups.get(cgroup_dir)
        if not entry:
            return None
        return entry.get(attr_name)

    def record_compositor(
        self,
        pid: int,
        tid: int,
        starttime: int,
        attr: SchedAttr,
        exe: str,
    ) -> None:
        if (
            self.compositor is not None
            and self.compositor.get("tid") == tid
            and self.compositor.get("starttime") == starttime
        ):
            return
        self.compositor = {
            "pid": pid,
            "tid": tid,
            "starttime": starttime,
            "policy": int(attr.sched_policy),
            "nice": int(attr.sched_nice),
            "priority": int(attr.sched_priority),
            "flags": int(attr.sched_flags),
            "uclamp_min": int(attr.sched_util_min),
            "uclamp_max": int(attr.sched_util_max),
            "exe": exe,
        }
        self.dirty = True

    def forget_compositor(self) -> None:
        if self.compositor is not None:
            self.compositor = None
            self.dirty = True

    def is_empty(self) -> bool:
        return not self.threads and not self.cgroups and not self.brakes and self.compositor is None

    def flush(self, force: bool = False) -> bool:
        if not self.dirty and not force:
            return False
        payload = {
            "version": STATE_VERSION,
            "threads": self.threads,
            "cgroups": self.cgroups,
            "brakes": self.brakes,
            "compositor": self.compositor,
        }
        _atomic_write_json(self.path, payload)
        self.dirty = False
        return True

    def clear_file(self) -> None:
        self.threads.clear()
        self.cgroups.clear()
        self.brakes.clear()
        self.compositor = None
        self.dirty = False
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            pass


def _is_within_cgroup_root(path: str, cgroup_root: str) -> bool:
    root_real = os.path.realpath(cgroup_root)
    target_real = os.path.realpath(path)
    return target_real == root_real or target_real.startswith(root_real + os.sep)


def _write_cgroup_nofollow(path: str, value: str) -> None:
    flags = os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        os.write(fd, value.encode("utf-8"))
    finally:
        os.close(fd)


@dataclass
class RecoverResult:
    restored_threads: int = 0
    skipped_reused_threads: int = 0
    gone_threads: int = 0
    retained_threads: int = 0
    restored_cgroups: int = 0
    gone_cgroups: int = 0
    retained_cgroups: int = 0
    compositor_restored: bool = False
    compositor_retained: bool = False
    errors: list[str] = field(default_factory=list)

    @property
    def clean(self) -> bool:
        return (
            self.retained_threads == 0
            and self.retained_cgroups == 0
            and not self.compositor_retained
        )


def _restore_single_thread(
    tid: int,
    entry: dict,
    syscalls: SyscallOps,
    proc_root: str,
    *,
    forced: bool = False,
) -> str:
    """Restore one saved thread. Returns 'restored', 'gone', 'reused', 'error:<msg>' or 'damaged:<msg>'.

    What the thread has changed itself is kept, unless `forced`.
    """
    saved_start = entry.get("starttime")
    cur_start = read_proc_starttime(tid, proc_root=proc_root)
    if cur_start is None:
        return "gone"
    if cur_start != saved_start:
        return "reused"

    try:
        if forced:
            attr = build_restore_sched_attr(entry, include_uclamp=syscalls.uclamp_supported)
        else:
            attr = build_release_attr(
                syscalls.sched_getattr(tid), entry, include_uclamp=syscalls.uclamp_supported
            )
        syscalls.sched_setattr(tid, attr)
    except OSError as exc:
        if exc.errno == errno.ESRCH:
            return "gone"
        return f"error:sched_setattr({tid}): {exc}"
    except (KeyError, OverflowError, TypeError, ValueError) as exc:
        return f"damaged:record of {tid}: {exc!r}"

    try:
        release_ioprio(tid, entry, syscalls)
    except OSError as exc:
        if exc.errno == errno.ESRCH:
            return "gone"
        return f"error:ioprio_set({tid}): {exc}"
    except (OverflowError, TypeError, ValueError) as exc:
        return f"damaged:record of {tid}: {exc!r}"

    return "restored"


def recover_state(
    state_path: str = DEFAULT_STATE_PATH,
    syscalls: SyscallOps | None = None,
    proc_root: str = "/proc",
    cgroup_root: str = DEFAULT_CGROUP_ROOT,
) -> RecoverResult:
    """Restore all recorded thread, compositor, and cgroup baselines safely.

    Verifies strict /proc/<tid>/stat starttime match before touching any thread.
    Retains entries in state_path on transient failure so a later --recover retries.
    """
    result = RecoverResult()
    store = StateStore(state_path)
    if not store.load():
        return result

    if syscalls is None:
        from .syscalls import LinuxSyscallOps

        syscalls = LinuxSyscallOps()

    retained_threads: dict[str, dict] = {}
    for key, entry in list(store.threads.items()):
        try:
            tid = int(entry.get("tid", key))
        except (TypeError, ValueError):
            continue
        status = _restore_single_thread(tid, entry, syscalls, proc_root)
        if status == "restored":
            result.restored_threads += 1
        elif status == "gone":
            result.gone_threads += 1
        elif status == "reused":
            result.skipped_reused_threads += 1
        elif status.startswith("damaged:"):
            # Kept, it would fail again every time.
            result.errors.append(status)
        else:
            result.retained_threads += 1
            result.errors.append(status)
            retained_threads[key] = entry

    from .inherit import parse_brake, release_inherited

    # What still carries the brake and has no record left inherited it.
    store.threads = retained_threads
    released: dict[int, dict] = {}
    for key, brake in store.brakes.items():
        # A damaged record must not keep the others from being released.
        try:
            released[int(key)] = parse_brake(int(key), brake)
        except (AttributeError, KeyError, OverflowError, TypeError, ValueError) as exc:
            result.errors.append(f"inherited brake of {key}: {exc!r}")
    store.brakes = {}
    # All at once: with one app started by another, each process has to find the nearer one.
    release_inherited(released, store, syscalls, proc_root=proc_root, cgroup_root=cgroup_root)

    retained_compositor: dict | None = None
    if store.compositor is not None:
        comp = store.compositor
        try:
            tid = int(comp["tid"])
        except (KeyError, TypeError, ValueError):
            tid = -1
        if tid > 0:
            status = _restore_single_thread(tid, comp, syscalls, proc_root, forced=True)
            if status == "restored":
                result.compositor_restored = True
            elif status in ("gone", "reused"):
                pass
            elif status.startswith("damaged:"):
                result.errors.append(f"compositor:{status}")
            else:
                result.compositor_retained = True
                result.errors.append(f"compositor:{status}")
                retained_compositor = comp

    retained_cgroups: dict[str, dict[str, str]] = {}
    for cg_dir, attrs in list(store.cgroups.items()):
        if not os.path.isdir(cg_dir):
            result.gone_cgroups += 1
            continue
        if not _is_within_cgroup_root(cg_dir, cgroup_root):
            result.errors.append(f"cgroup outside root skipped: {cg_dir}")
            continue
        kept_attrs: dict[str, str] = {}
        for attr_name, orig_val in attrs.items():
            # Reject path traversal in attribute names.
            if "/" in attr_name or attr_name in (".", ".."):
                continue
            attr_path = os.path.join(cg_dir, attr_name)
            write_val = str(orig_val)
            if attr_name == "io.weight":
                extracted = extract_io_weight_default(write_val)
                if extracted is not None:
                    write_val = extracted
            try:
                _write_cgroup_nofollow(attr_path, write_val)
                result.restored_cgroups += 1
            except OSError as exc:
                if exc.errno in (errno.ENOENT, errno.ENODEV):
                    result.gone_cgroups += 1
                else:
                    result.retained_cgroups += 1
                    result.errors.append(f"cgroup:{attr_path}: {exc}")
                    kept_attrs[attr_name] = orig_val
        if kept_attrs:
            retained_cgroups[cg_dir] = kept_attrs

    store.cgroups = retained_cgroups
    store.compositor = retained_compositor

    if store.is_empty():
        store.clear_file()
    else:
        store.dirty = True
        try:
            store.flush(force=True)
        except OSError as exc:
            result.errors.append(f"state flush failed: {exc}")

    return result
