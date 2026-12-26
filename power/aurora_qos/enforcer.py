# SPDX-License-Identifier: MIT
"""4-tier QoS classifier and work-conserving enforcer for aurora-qos.

Strictly adheres to the Aurora power ownership contract:
- Owns ONLY per-thread sched_setattr / ioprio_set and per-app cgroup v2 weights,
  uclamp, and ancestor-guarded memory.low.
- NEVER writes cpufreq governors/limits, RT sysctls, EAS sysctls, workqueue
  cpumasks, BORE sysctls, CPU affinity, or RLIMIT_RTTIME.
"""

from __future__ import annotations

from dataclasses import dataclass
import errno
import os
import time
from typing import Callable, Iterable

from .adapters.base import DesktopSnapshot
from .config import QosConfig
from .inherit import (
    DEFAULT_IOPRIO_BE,
    TIER3_NICE,
    BrakeSources,
    boot_ticks,
    lift_inherited_cap,
    looks_demoted,
    own_baseline,
    release_inherited,
)
from .power import PowerState
from .state import (
    DEFAULT_CGROUP_ROOT,
    StateStore,
    build_restore_sched_attr,
    extract_io_weight_default,
    is_cgroup_owned_by_uid,
    is_pid_owned_by_uid,
    read_proc_starttime,
    read_proc_uids,
)
from .syscalls import (
    IOPRIO_CLASS_IDLE,
    IOPRIO_WHO_PROCESS,
    PROTECTED_POLICIES,
    RT_POLICIES,
    SCHED_BATCH,
    SCHED_FLAG_KEEP_ALL,
    SCHED_FLAG_RESET_ON_FORK,
    SCHED_FLAG_UTIL_CLAMP_MAX,
    SCHED_FLAG_UTIL_CLAMP_MIN,
    SCHED_NORMAL,
    SchedAttr,
    SyscallOps,
    UCLAMP_RESET,
    ioprio_prio_value,
)
from .topology import CpuTopology

TIER_SHIELD = 0
TIER_FOCUSED = 1
TIER_NEUTRAL = 2
TIER_HIDDEN = 3

DEMOTION_GRACE_SECONDS = 1.5

TIER1_CPU_WEIGHT = "200"
TIER1_IO_WEIGHT = "default 200"
TIER3_CPU_WEIGHT = "20"
TIER3_IO_WEIGHT = "default 20"

TIER1_UCLAMP_MIN_AC = 256
TIER1_UCLAMP_MIN_BATTERY = 128
TIER1_UCLAMP_MIN_POWER_SAVER = 0

TIER1_MEMORY_LOW_MAX_BYTES = 512 * 1024 * 1024
TIER1_MEMORY_LOW_MIN_BYTES = 64 * 1024 * 1024

TERMINAL_CLASSES = frozenset({
    "alacritty",
    "com.mitchellh.ghostty",
    "foot",
    "footclient",
    "ghostty",
    "gnome-terminal",
    "gnome-terminal-server",
    "kitty",
    "konsole",
    "org.codeberg.dnkl.foot",
    "org.gnome.console",
    "org.gnome.ptyxis",
    "org.gnome.terminal",
    "org.kde.konsole",
    "org.wezfurlong.wezterm",
    "ptyxis",
    "rio",
    "st",
    "st-256color",
    "terminator",
    "tilix",
    "urxvt",
    "wezterm",
    "wezterm-gui",
    "xfce4-terminal",
    "xterm",
})

_TIER0_BASE_COMMS = frozenset({
    "Hyprland",
    "NetworkManager",
    "Xwayland",
    "aurora-power-budget",
    "aurora-power-modes",
    "aurora-qos",
    "bluetoothd",
    "dbus-broker",
    "dbus-broker-launch",
    "dbus-daemon",
    "gdm",
    "gdm-wayland-session",
    "gnome-shell",
    "greetd",
    "iwd",
    "kwin_wayland",
    "niri",
    "pipewire",
    "pipewire-pulse",
    "polkitd",
    "rtkit-daemon",
    "sddm",
    "seatd",
    "sshd",
    "sway",
    "systemd",
    "tailscaled",
    "wireplumber",
    "wpa_supplicant",
})

# Linux /proc/<pid>/comm is truncated to 15 chars (TASK_COMM_LEN - 1); match both full and 15-char forms.
TIER0_EXACT_COMMS = _TIER0_BASE_COMMS | frozenset(c[:15] for c in _TIER0_BASE_COMMS)

TIER0_COMM_PREFIXES = (
    "aurora-",
    "systemd-",
    "xdg-desktop-por",
    "gdm-wayland-ses",
    "dbus-broker-lau",
)

TIER0_PROTECTED_CGROUP_SEGMENTS = frozenset({
    "init.scope",
    "session.slice",
    "system.slice",
})


def read_proc_comm(pid: int, proc_root: str = "/proc") -> str:
    try:
        with open(os.path.join(proc_root, str(pid), "comm"), encoding="utf-8", errors="replace") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def read_proc_cgroup_path(
    pid: int,
    proc_root: str = "/proc",
    cgroup_root: str = DEFAULT_CGROUP_ROOT,
) -> str | None:
    """Resolve the cgroup v2 directory path for pid, or None if unreadable."""
    cg_file = os.path.join(proc_root, str(pid), "cgroup")
    try:
        with open(cg_file, encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError:
        return None
    for line in lines:
        line = line.strip()
        # Unified cgroup v2 line has hierarchy-ID 0 and empty controllers: "0::/user.slice/..."
        if line.startswith("0::"):
            rel = line[3:].lstrip("/")
            if not rel:
                return None
            return os.path.normpath(os.path.join(cgroup_root, rel))
    return None


def is_isolated_app_cgroup(cg_dir: str | None) -> bool:
    """True only for dedicated per-app scopes/services (never shared slices or user-0.slice)."""
    if not cg_dir:
        return False
    parts = set(os.path.normpath(cg_dir).strip("/").split("/"))
    if "user-0.slice" in parts or (parts & TIER0_PROTECTED_CGROUP_SEGMENTS):
        return False
    base = os.path.basename(cg_dir.rstrip("/"))
    if base in TIER0_PROTECTED_CGROUP_SEGMENTS or base.endswith(".slice"):
        return False
    return base.startswith("app-") and (base.endswith(".scope") or base.endswith(".service"))


def is_pid_allowed_for_uid(pid: int, expected_uid: int | None, proc_root: str = "/proc") -> bool:
    """Verify PID ownership: strict match to non-root expected_uid, and never root (uid 0)."""
    if pid <= 0:
        return False
    if expected_uid is not None:
        return is_pid_owned_by_uid(pid, expected_uid, proc_root=proc_root)
    uids = read_proc_uids(pid, proc_root=proc_root)
    if uids is not None and (uids[0] == 0 or uids[1] == 0):
        return False
    return True


def is_cgroup_allowed_for_uid(
    cg_dir: str | None,
    expected_uid: int | None,
    cgroup_root: str = DEFAULT_CGROUP_ROOT,
) -> bool:
    """Verify cgroup ownership: strictly under /user.slice/user-<uid>.slice/ and never user-0.slice."""
    if not cg_dir:
        return False
    if expected_uid is not None:
        return is_cgroup_owned_by_uid(cg_dir, expected_uid, cgroup_root=cgroup_root)
    parts = set(os.path.normpath(cg_dir).strip("/").split("/"))
    if "user-0.slice" in parts or (parts & TIER0_PROTECTED_CGROUP_SEGMENTS):
        return False
    return True


def is_tier0_pid(
    pid: int,
    *,
    comm: str | None = None,
    cgroup_dir: str | None = None,
    compositor_pid: int | None = None,
    self_pid: int | None = None,
    proc_root: str = "/proc",
) -> bool:
    """Hard shield for kernel threads, core system daemons, audio, portals, and compositors."""
    if pid <= 2:
        return True
    if self_pid is not None and pid == self_pid:
        return True
    if compositor_pid is not None and pid == compositor_pid:
        return True

    # Kernel threads have an empty /proc/<pid>/cmdline and no /proc/<pid>/exe.
    if comm is None:
        comm = read_proc_comm(pid, proc_root=proc_root)
        cmdline_path = os.path.join(proc_root, str(pid), "cmdline")
        exe_path = os.path.join(proc_root, str(pid), "exe")
        try:
            with open(cmdline_path, "rb") as fh:
                empty_cmd = len(fh.read(1)) == 0
        except OSError:
            empty_cmd = False
        if empty_cmd and not os.path.exists(exe_path):
            return True

    if comm in TIER0_EXACT_COMMS:
        return True
    for prefix in TIER0_COMM_PREFIXES:
        if comm.startswith(prefix):
            return True

    if cgroup_dir:
        parts = set(cgroup_dir.strip("/").split("/"))
        if parts & TIER0_PROTECTED_CGROUP_SEGMENTS:
            # Allow isolated app-*.scope/service inside user.slice, never inside system.slice/session.slice.
            if "system.slice" in parts or "session.slice" in parts or "init.scope" in parts:
                return True
        base = os.path.basename(cgroup_dir.rstrip("/"))
        if base.startswith("user-runtime-dir@"):
            return True

    return False


@dataclass(frozen=True)
class ClassificationResult:
    pid_tiers: dict[int, int]
    pid_app_ids: dict[int, str]
    cgroup_tiers: dict[str, int]
    cgroup_app_ids: dict[str, set[str]]
    foreground_pids: frozenset[int]


def _merge_min_tier(mapping: dict, key, tier: int) -> None:
    prev = mapping.get(key)
    if prev is None or tier < prev:
        mapping[key] = tier


def classify_apps(
    snapshot: DesktopSnapshot,
    *,
    active_audio_pids: set[int] | frozenset[int] = frozenset(),
    pid_to_cgroup: dict[int, str | None] | None = None,
    tier0_check: Callable[[int], bool] | None = None,
    cgroup_to_pids: dict[str, list[int]] | None = None,
) -> ClassificationResult:
    """Classify PIDs and app cgroups into Tiers 0-3 with minimum-tier overlap resolution.

    Guarantees:
    - Tier 0 (shield) always wins over Tiers 1-3.
    - Minimum tier wins when one PID or cgroup maps to multiple windows/roles.
    - Tier 3 is NEVER assigned when snapshot.has_visibility is False.
    - Active PipeWire audio PIDs are at least Tier 2 (never Tier 3).
    """
    pid_cg = pid_to_cgroup or {}
    cg_pids = cgroup_to_pids or {}
    pid_tiers: dict[int, int] = {}
    pid_app_ids: dict[int, str] = {}
    cgroup_tiers: dict[str, int] = {}
    cgroup_app_ids: dict[str, set[str]] = {}
    foreground_pids: set[int] = set()

    def _is_t0(pid: int) -> bool:
        if tier0_check is not None:
            return tier0_check(pid)
        return is_tier0_pid(
            pid,
            cgroup_dir=pid_cg.get(pid),
            compositor_pid=snapshot.compositor_pid,
            self_pid=os.getpid(),
        )

    # 1. Classify windows reported by the compositor adapter.
    for win in snapshot.windows:
        if win.pid <= 0:
            continue
        if win.app_id:
            pid_app_ids[win.pid] = win.app_id.lower()
        if _is_t0(win.pid):
            tier = TIER_SHIELD
        elif win.focused:
            tier = TIER_FOCUSED
            foreground_pids.add(win.pid)
        elif win.visible or win.pinned:
            tier = TIER_NEUTRAL
        elif snapshot.has_visibility:
            tier = TIER_HIDDEN
        else:
            # Never guess hidden windows when the adapter lacks visibility data.
            tier = TIER_NEUTRAL
        _merge_min_tier(pid_tiers, win.pid, tier)

    # 2. Focused PID directly from snapshot (if not already in windows list).
    if snapshot.focused_pid and snapshot.focused_pid > 0:
        if _is_t0(snapshot.focused_pid):
            _merge_min_tier(pid_tiers, snapshot.focused_pid, TIER_SHIELD)
        else:
            _merge_min_tier(pid_tiers, snapshot.focused_pid, TIER_FOCUSED)
            foreground_pids.add(snapshot.focused_pid)

    # 3. Fallback adapter active app cgroups -> Tier 1 boost (never Tier 3).
    for cg_dir in snapshot.active_cgroups:
        if not is_isolated_app_cgroup(cg_dir):
            continue
        _merge_min_tier(cgroup_tiers, cg_dir, TIER_FOCUSED)
        for pid in cg_pids.get(cg_dir, ()):
            if _is_t0(pid):
                _merge_min_tier(pid_tiers, pid, TIER_SHIELD)
                _merge_min_tier(cgroup_tiers, cg_dir, TIER_SHIELD)
            else:
                _merge_min_tier(pid_tiers, pid, TIER_FOCUSED)
                foreground_pids.add(pid)

    # 4. Active PipeWire audio streams: keep at least Tier 2 (never Tier 3).
    for pid in active_audio_pids:
        if pid <= 0:
            continue
        if _is_t0(pid):
            _merge_min_tier(pid_tiers, pid, TIER_SHIELD)
        else:
            _merge_min_tier(pid_tiers, pid, TIER_NEUTRAL)

    # 5. Propagate minimum-tier overlap across shared isolated app cgroups.
    for pid, tier in list(pid_tiers.items()):
        cg_dir = pid_cg.get(pid)
        if not is_isolated_app_cgroup(cg_dir):
            continue
        assert cg_dir is not None
        _merge_min_tier(cgroup_tiers, cg_dir, tier)
        app_id = pid_app_ids.get(pid)
        if app_id:
            cgroup_app_ids.setdefault(cg_dir, set()).add(app_id)

    # Propagate resolved cgroup minimum tier back to sibling PIDs in that cgroup so
    # an audio or focused sibling protects the entire app scope from partial demotion.
    for pid in list(pid_tiers):
        cg_dir = pid_cg.get(pid)
        if cg_dir and cg_dir in cgroup_tiers:
            _merge_min_tier(pid_tiers, pid, cgroup_tiers[cg_dir])

    return ClassificationResult(
        pid_tiers=pid_tiers,
        pid_app_ids=pid_app_ids,
        cgroup_tiers=cgroup_tiers,
        cgroup_app_ids=cgroup_app_ids,
        foreground_pids=frozenset(foreground_pids),
    )


def _read_cgroup_file(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return None


def _write_cgroup_file(path: str, value: str) -> bool:
    flags = os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
        try:
            os.write(fd, value.encode("utf-8"))
        finally:
            os.close(fd)
        return True
    except OSError:
        return False


def _parse_cgroup_memory_value(raw: str | None) -> int | None:
    """Parse cgroup v2 memory.low/memory.current: returns int bytes, -1 for 'max', or None."""
    if raw is None or not raw:
        return None
    if raw == "max":
        return -1
    try:
        return int(raw)
    except ValueError:
        return None


def compute_ancestor_guarded_memory_low(
    cg_dir: str,
    cgroup_root: str = DEFAULT_CGROUP_ROOT,
) -> int | None:
    """Compute a safe memory.low value strictly bounded by ancestor cgroup protections.

    In cgroup v2, leaf memory.low has no effect if any ancestor has memory.low == 0.
    This helper walks ancestors between cg_dir and cgroup_root without modifying any
    ancestor. If every ancestor has memory.low > 0 (or 'max'), returns a guarded byte
    budget capped by the tightest ancestor limit; otherwise returns None.
    """
    root_real = os.path.realpath(cgroup_root)
    cur = os.path.dirname(os.path.realpath(cg_dir))
    ancestor_limits: list[int] = []

    while cur != root_real and cur.startswith(root_real + os.sep):
        raw = _read_cgroup_file(os.path.join(cur, "memory.low"))
        parsed = _parse_cgroup_memory_value(raw)
        if parsed is None or parsed == 0:
            return None
        if parsed > 0:
            ancestor_limits.append(parsed)
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent

    mem_current = _parse_cgroup_memory_value(_read_cgroup_file(os.path.join(cg_dir, "memory.current")))
    if mem_current is not None and mem_current > 0:
        desired = max(TIER1_MEMORY_LOW_MIN_BYTES, min(mem_current, TIER1_MEMORY_LOW_MAX_BYTES))
    else:
        desired = TIER1_MEMORY_LOW_MIN_BYTES

    if ancestor_limits:
        desired = min(desired, min(ancestor_limits))

    return desired if desired > 0 else None


def _iter_cgroup_dirs(cg_dir: str) -> tuple[list[str], bool]:
    """Return (dirs, ok) for cg_dir and all non-symlink descendant cgroup v2 directories."""
    if not cg_dir or os.path.islink(cg_dir) or not os.path.isdir(cg_dir):
        return [], False
    dirs: list[str] = []
    ok = True

    def _on_walk_error(exc: OSError) -> None:
        nonlocal ok
        if exc.errno not in (errno.ENOENT, errno.ENODEV):
            ok = False

    try:
        for root, subdirs, _files in os.walk(cg_dir, followlinks=False, onerror=_on_walk_error):
            if os.path.islink(root):
                subdirs[:] = []
                continue
            subdirs[:] = sorted(d for d in subdirs if not os.path.islink(os.path.join(root, d)))
            dirs.append(root)
    except OSError as exc:
        if exc.errno not in (errno.ENOENT, errno.ENODEV):
            ok = False
    return dirs, ok


def read_cgroup_pids(cg_dir: str) -> list[int]:
    raw = _read_cgroup_file(os.path.join(cg_dir, "cgroup.procs"))
    if not raw:
        return []
    out: list[int] = []
    for line in raw.splitlines():
        line = line.strip()
        if line.isdigit():
            out.append(int(line))
    return out


def _read_cgroup_subtree_pid_entries(cg_dir: str) -> tuple[list[tuple[str, int]], bool]:
    """Walk cg_dir and all descendant cgroups without following symlinks, returning ((dir, pid), ok)."""
    dirs, ok = _iter_cgroup_dirs(cg_dir)
    entries: list[tuple[str, int]] = []
    seen: set[int] = set()
    for d in dirs:
        for pid in read_cgroup_pids(d):
            if pid not in seen:
                seen.add(pid)
                entries.append((d, pid))
    return entries, ok


def read_cgroup_subtree_pids(cg_dir: str) -> list[int]:
    """Collect unique PIDs from cg_dir and all descendant cgroup v2 directories."""
    entries, _ = _read_cgroup_subtree_pid_entries(cg_dir)
    return [pid for _, pid in entries]


def _read_single_cgroup_tids(cg_dir: str, proc_root: str = "/proc") -> list[int]:
    raw = _read_cgroup_file(os.path.join(cg_dir, "cgroup.threads"))
    if raw:
        tids = [int(line.strip()) for line in raw.splitlines() if line.strip().isdigit()]
        if tids:
            return tids
    tids: list[int] = []
    for pid in read_cgroup_pids(cg_dir):
        task_dir = os.path.join(proc_root, str(pid), "task")
        try:
            sub = [int(name) for name in os.listdir(task_dir) if name.isdigit()]
            tids.extend(sub if sub else [pid])
        except OSError:
            tids.append(pid)
    return tids


def read_cgroup_tids(cg_dir: str, proc_root: str = "/proc") -> list[int]:
    """Collect unique TIDs across cg_dir and all descendant cgroup v2 directories."""
    dirs, _ = _iter_cgroup_dirs(cg_dir)
    tids: list[int] = []
    seen: set[int] = set()
    for d in dirs:
        for tid in _read_single_cgroup_tids(d, proc_root=proc_root):
            if tid not in seen:
                seen.add(tid)
                tids.append(tid)
    return tids


def _list_tids_for_pid(pid: int, proc_root: str = "/proc") -> list[int]:
    task_dir = os.path.join(proc_root, str(pid), "task")
    try:
        tids = [int(name) for name in os.listdir(task_dir) if name.isdigit()]
        # The main thread first: its values stand for the process.
        return sorted(tids, key=lambda tid: (tid != pid, tid)) if tids else [pid]
    except OSError:
        return [pid]


def compute_tier1_uclamp_min(power: PowerState) -> int:
    if power.is_power_saver:
        return TIER1_UCLAMP_MIN_POWER_SAVER
    return TIER1_UCLAMP_MIN_AC if power.on_ac else TIER1_UCLAMP_MIN_BATTERY


@dataclass
class EnforcementSummary:
    tier1_pids: int = 0
    tier2_pids: int = 0
    tier3_pids: int = 0
    tier3_pending_grace: int = 0
    tier1_cgroups: int = 0
    tier3_cgroups: int = 0
    background_slice_capped: bool = False
    last_promotion_ms: float = 0.0


class QosEnforcer:
    """Applies 4-tier scheduler, I/O, and cgroup QoS policies safely and work-conservingly."""

    def __init__(
        self,
        config: QosConfig,
        topology: CpuTopology,
        syscalls: SyscallOps,
        state: StateStore,
        *,
        proc_root: str = "/proc",
        cgroup_root: str = DEFAULT_CGROUP_ROOT,
        demotion_grace_seconds: float = DEMOTION_GRACE_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        foreground_busy_fn: Callable[[frozenset[int]], bool] | None = None,
        session_uid: int | None = None,
        boot_ticks_fn: Callable[[], int] = boot_ticks,
    ):
        self.config = config
        self.topology = topology
        self.syscalls = syscalls
        self.state = state
        self.proc_root = proc_root
        self.cgroup_root = cgroup_root
        self.demotion_grace_seconds = demotion_grace_seconds
        self._clock = clock
        self._foreground_busy_fn = foreground_busy_fn
        self._boot_ticks = boot_ticks_fn
        self.session_uid = session_uid
        self._current_session_uid: int | None = session_uid

        self._hidden_pid_since: dict[int, float] = {}
        self._hidden_cg_since: dict[str, float] = {}
        self._applied_pid_state: dict[int, tuple[int, int | None, int | None]] = {}
        self._applied_pid_tids: dict[int, set[tuple[int, int]]] = {}
        self._applied_cg_state: dict[str, tuple[int, int | None]] = {}
        self._prev_fg_cpu_ticks: dict[int, tuple[float, int]] = {}
        self._background_slice_capped: set[str] = set()

    def _is_foreground_busy(self, foreground_pids: frozenset[int], now: float) -> bool:
        if self._foreground_busy_fn is not None:
            return bool(self._foreground_busy_fn(foreground_pids))
        if not foreground_pids:
            return False
        busy = False
        # Lightweight /proc/<pid>/stat utime+stime delta check (> 15% of one core).
        for pid in foreground_pids:
            stat_path = os.path.join(self.proc_root, str(pid), "stat")
            try:
                with open(stat_path, encoding="utf-8", errors="replace") as fh:
                    raw = fh.read()
            except OSError:
                continue
            rparen = raw.rfind(")")
            if rparen < 0:
                continue
            fields = raw[rparen + 1 :].split()
            if len(fields) <= 12:
                continue
            try:
                ticks = int(fields[11]) + int(fields[12])
            except ValueError:
                continue
            prev = self._prev_fg_cpu_ticks.get(pid)
            self._prev_fg_cpu_ticks[pid] = (now, ticks)
            if prev is not None:
                dt = now - prev[0]
                if dt > 0.05:
                    hz = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
                    util = (ticks - prev[1]) / (dt * hz)
                    if util >= 0.15:
                        busy = True
        # Prune stale PIDs from cache.
        for stale in list(self._prev_fg_cpu_ticks):
            if stale not in foreground_pids:
                del self._prev_fg_cpu_ticks[stale]
        return busy

    def _should_apply_tier3_ecore_cap(
        self,
        app_ids: set[str] | frozenset[str],
        power: PowerState,
        foreground_busy: bool,
    ) -> bool:
        if not self.topology.is_asymmetric or self.topology.ecore_uclamp_max is None:
            return False
        if self.config.tier3_ecore_cap == "off":
            return False
        if not (foreground_busy or not power.on_ac):
            return False
        if power.on_ac and self.config.terminal_ac_exempt:
            if any(cls.lower() in TERMINAL_CLASSES for cls in app_ids):
                return False
        return True

    def _cgroup_has_rt_member(self, cg_dir: str) -> bool:
        dirs, walk_ok = _iter_cgroup_dirs(cg_dir)
        if not walk_ok:
            # Fail closed if a descendant cgroup could not be inspected.
            return True
        seen: set[int] = set()
        for d in dirs:
            for tid in _read_single_cgroup_tids(d, proc_root=self.proc_root):
                if tid in seen:
                    continue
                seen.add(tid)
                try:
                    attr = self.syscalls.sched_getattr(tid)
                except OSError:
                    continue
                if attr.sched_policy in RT_POLICIES:
                    return True
        return False

    def _set_cgroup_attr(self, cg_dir: str, attr_name: str, value: str) -> bool:
        if not is_cgroup_allowed_for_uid(cg_dir, self._current_session_uid, cgroup_root=self.cgroup_root):
            return False
        path = os.path.join(cg_dir, attr_name)
        cur = _read_cgroup_file(path)
        if cur is None:
            return False
        if attr_name == "io.weight":
            cur = extract_io_weight_default(cur)
            if cur is None:
                return False
        self.state.record_cgroup_attr(cg_dir, attr_name, cur)
        if cur == value:
            return True
        return _write_cgroup_file(path, value)

    def _restore_cgroup_attr(self, cg_dir: str, attr_name: str) -> bool:
        orig = self.state.get_cgroup_original(cg_dir, attr_name)
        if orig is None:
            return False
        if attr_name == "io.weight":
            extracted = extract_io_weight_default(orig)
            if extracted is not None:
                orig = extracted
        path = os.path.join(cg_dir, attr_name)
        if _write_cgroup_file(path, orig) or not os.path.exists(path):
            self.state.forget_cgroup_attr(cg_dir, attr_name)
            return True
        return False

    def _restore_cgroup(self, cg_dir: str) -> None:
        for attr_name in ("cpu.weight", "io.weight", "memory.low", "cpu.uclamp.min", "cpu.uclamp.max"):
            self._restore_cgroup_attr(cg_dir, attr_name)
        self._applied_cg_state.pop(cg_dir, None)

    def _find_clean_pid_baseline(self, pid: int) -> dict | None:
        leader = self.state.threads.get(str(pid))
        if leader is not None and leader.get("pid") == pid:
            return dict(leader)
        for entry in self.state.threads.values():
            if entry.get("pid") == pid:
                return dict(entry)
        return None

    def _build_default_cfs_restore_attr(self) -> SchedAttr:
        attr = SchedAttr()
        attr.sched_policy = SCHED_NORMAL
        attr.sched_nice = 0
        attr.sched_priority = 0
        attr.sched_flags = 0
        if self.syscalls.uclamp_supported:
            attr.sched_flags |= SCHED_FLAG_UTIL_CLAMP_MIN | SCHED_FLAG_UTIL_CLAMP_MAX
            attr.sched_util_min = UCLAMP_RESET
            attr.sched_util_max = UCLAMP_RESET
        return attr

    _looks_demoted = staticmethod(looks_demoted)

    def _starts_demoted(self, pid: int) -> bool:
        """True if the first thread of pid that Tier 3 would touch looks demoted."""
        for tid in _list_tids_for_pid(pid, proc_root=self.proc_root):
            try:
                attr = self.syscalls.sched_getattr(tid)
            except OSError:
                continue
            if attr.sched_policy not in PROTECTED_POLICIES:
                return self._looks_demoted(attr)
        return False

    def _find_inherited(self, pids: Iterable[int]) -> dict[int, dict]:
        """Map those of `pids` that run with the brake of a hidden app that started them to it."""
        if not self.state.brakes:
            return {}
        demoted = [
            pid
            for pid in pids
            if pid not in self._applied_pid_state
            and str(pid) not in self.state.threads
            and self._starts_demoted(pid)
        ]
        if not demoted:
            return {}
        brakes = {int(pid): brake for pid, brake in self.state.brakes.items()}
        sources = BrakeSources(brakes, self.proc_root, self.cgroup_root)
        return {pid: brakes[apps[0]] for pid in demoted if (apps := sources.find(pid))}

    def _change_inherited(self, change: Callable[..., None], apps: dict[int, dict]) -> None:
        change(
            apps,
            self.state,
            self.syscalls,
            allowed=lambda pid: is_pid_allowed_for_uid(
                pid, self._current_session_uid, proc_root=self.proc_root
            ),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
        )

    def _release_passed_on(self) -> None:
        """Take the brake from what apps that are no longer hidden passed on."""
        shown = {
            int(pid): brake
            for pid, brake in self.state.brakes.items()
            if self._applied_pid_state.get(int(pid), (None,))[0] != TIER_HIDDEN
        }
        self._change_inherited(release_inherited, shown)
        for pid in shown:
            self.state.forget_brake(pid)

    def _restore_pid(self, pid: int) -> None:
        existing_baseline = self._find_clean_pid_baseline(pid)
        prev_state = self._applied_pid_state.get(pid)
        tids = _list_tids_for_pid(pid, proc_root=self.proc_root)
        # Also restore any recorded tids belonging to this pid in state.
        recorded_for_pid = [
            int(k)
            for k, entry in list(self.state.threads.items())
            if entry.get("pid") == pid
        ]
        for tid in sorted(set(tids) | set(recorded_for_pid)):
            entry = self.state.threads.get(str(tid))
            if entry is not None:
                cur_start = read_proc_starttime(tid, proc_root=self.proc_root)
                if cur_start is None or cur_start != entry.get("starttime"):
                    self.state.forget_thread(tid)
                    continue
                if not is_pid_allowed_for_uid(tid, self._current_session_uid, proc_root=self.proc_root):
                    self.state.forget_thread(tid)
                    continue
                attr = build_restore_sched_attr(entry, include_uclamp=self.syscalls.uclamp_supported)
                try:
                    self.syscalls.sched_setattr(tid, attr)
                except OSError as exc:
                    if exc.errno == errno.ESRCH:
                        self.state.forget_thread(tid)
                        continue
                orig_ioprio = entry.get("ioprio")
                if orig_ioprio is not None:
                    try:
                        self.syscalls.ioprio_set(tid, int(orig_ioprio), who=IOPRIO_WHO_PROCESS)
                    except OSError:
                        pass
                self.state.forget_thread(tid)
                continue

            # Unrecorded live TID (e.g. spawned while demoted or boosted between ticks).
            if not is_pid_allowed_for_uid(tid, self._current_session_uid, proc_root=self.proc_root):
                continue
            try:
                cur_attr = self.syscalls.sched_getattr(tid)
            except OSError:
                continue
            if cur_attr.sched_policy in PROTECTED_POLICIES:
                continue
            if self._looks_demoted(cur_attr):
                restore_attr = (
                    build_restore_sched_attr(existing_baseline, include_uclamp=self.syscalls.uclamp_supported)
                    if existing_baseline is not None
                    else self._build_default_cfs_restore_attr()
                )
                try:
                    self.syscalls.sched_setattr(tid, restore_attr)
                except OSError:
                    continue
                restore_ioprio = (
                    int(existing_baseline["ioprio"])
                    if existing_baseline is not None and existing_baseline.get("ioprio") is not None
                    else DEFAULT_IOPRIO_BE
                )
                try:
                    self.syscalls.ioprio_set(tid, restore_ioprio, who=IOPRIO_WHO_PROCESS)
                except OSError:
                    pass
            elif (
                prev_state is not None
                and prev_state[0] == TIER_FOCUSED
                and prev_state[1]
                and self.syscalls.uclamp_supported
                and cur_attr.sched_util_min == prev_state[1]
            ):
                reset_attr = SchedAttr()
                reset_attr.sched_flags = (
                    SCHED_FLAG_KEEP_ALL | SCHED_FLAG_UTIL_CLAMP_MIN | SCHED_FLAG_UTIL_CLAMP_MAX
                )
                reset_attr.sched_util_min = UCLAMP_RESET
                reset_attr.sched_util_max = UCLAMP_RESET
                try:
                    self.syscalls.sched_setattr(tid, reset_attr)
                except OSError:
                    pass
        self._applied_pid_state.pop(pid, None)
        self._applied_pid_tids.pop(pid, None)

    def _apply_tier1_pid(self, pid: int, power: PowerState) -> None:
        uclamp_min = compute_tier1_uclamp_min(power)
        desired_state = (TIER_FOCUSED, uclamp_min if self.syscalls.uclamp_supported else None, None)
        prev_state = self._applied_pid_state.get(pid)
        same_state = prev_state == desired_state
        already_tids = self._applied_pid_tids.get(pid, set()) if same_state else set()
        existing_baseline = self._find_clean_pid_baseline(pid)
        new_applied_tids: set[tuple[int, int]] = set()

        # Always scan /proc/<pid>/task so newly spawned threads inherit clean baselines and convergence.
        for tid in _list_tids_for_pid(pid, proc_root=self.proc_root):
            starttime = read_proc_starttime(tid, proc_root=self.proc_root)
            if starttime is None:
                continue
            tid_key = (tid, starttime)
            if tid_key in already_tids:
                new_applied_tids.add(tid_key)
                continue
            if not is_pid_allowed_for_uid(tid, self._current_session_uid, proc_root=self.proc_root):
                continue
            try:
                cur_attr = self.syscalls.sched_getattr(tid)
            except OSError:
                continue
            if cur_attr.sched_policy in PROTECTED_POLICIES:
                continue

            saved = self.state.threads.get(str(tid))
            if saved is not None and saved.get("starttime") == starttime:
                # Restore original policy/nice/priority and apply Tier-1 uclamp_min in a single syscall!
                new_attr = build_restore_sched_attr(saved, include_uclamp=self.syscalls.uclamp_supported)
                if self.syscalls.uclamp_supported:
                    new_attr.sched_flags |= SCHED_FLAG_UTIL_CLAMP_MIN | SCHED_FLAG_UTIL_CLAMP_MAX
                    new_attr.sched_util_min = uclamp_min if uclamp_min > 0 else UCLAMP_RESET
                    new_attr.sched_util_max = UCLAMP_RESET
                try:
                    self.syscalls.sched_setattr(tid, new_attr)
                except OSError:
                    continue
                if saved.get("ioprio") is not None:
                    try:
                        self.syscalls.ioprio_set(tid, int(saved["ioprio"]), who=IOPRIO_WHO_PROCESS)
                    except OSError:
                        pass
                if uclamp_min == 0:
                    self.state.forget_thread(tid)
                new_applied_tids.add(tid_key)
            elif self._looks_demoted(cur_attr):
                # Unrecorded thread spawned during Tier-3 demotion (inherited SCHED_BATCH/nice >= 10):
                # reset cleanly even in power-saver (uclamp_min == 0).
                if existing_baseline is not None:
                    restore_attr = build_restore_sched_attr(
                        existing_baseline, include_uclamp=self.syscalls.uclamp_supported
                    )
                    restore_ioprio = (
                        int(existing_baseline["ioprio"])
                        if existing_baseline.get("ioprio") is not None
                        else DEFAULT_IOPRIO_BE
                    )
                else:
                    restore_attr = self._build_default_cfs_restore_attr()
                    restore_ioprio = DEFAULT_IOPRIO_BE

                if self.syscalls.uclamp_supported:
                    restore_attr.sched_flags |= SCHED_FLAG_UTIL_CLAMP_MIN | SCHED_FLAG_UTIL_CLAMP_MAX
                    restore_attr.sched_util_min = uclamp_min if uclamp_min > 0 else UCLAMP_RESET
                    restore_attr.sched_util_max = UCLAMP_RESET

                if uclamp_min > 0 and self.syscalls.uclamp_supported:
                    clean_seed = (
                        existing_baseline
                        if existing_baseline is not None
                        else {
                            "policy": SCHED_NORMAL,
                            "nice": 0,
                            "priority": 0,
                            "flags": 0,
                            "uclamp_min": 0,
                            "uclamp_max": 1024,
                            "ioprio": DEFAULT_IOPRIO_BE,
                        }
                    )
                    self.state.record_thread_from_baseline(tid, pid, starttime, clean_seed)

                try:
                    self.syscalls.sched_setattr(tid, restore_attr)
                except OSError:
                    continue
                try:
                    self.syscalls.ioprio_set(tid, restore_ioprio, who=IOPRIO_WHO_PROCESS)
                except OSError:
                    pass
                new_applied_tids.add(tid_key)
            else:
                if uclamp_min == 0 or not self.syscalls.uclamp_supported:
                    # Reset inherited Tier-1 uclamp_min if thread spawned during an earlier boost.
                    if (
                        prev_state is not None
                        and prev_state[0] == TIER_FOCUSED
                        and prev_state[1]
                        and self.syscalls.uclamp_supported
                        and cur_attr.sched_util_min == prev_state[1]
                    ):
                        reset_attr = SchedAttr()
                        reset_attr.sched_flags = (
                            SCHED_FLAG_KEEP_ALL | SCHED_FLAG_UTIL_CLAMP_MIN | SCHED_FLAG_UTIL_CLAMP_MAX
                        )
                        reset_attr.sched_util_min = UCLAMP_RESET
                        reset_attr.sched_util_max = UCLAMP_RESET
                        try:
                            self.syscalls.sched_setattr(tid, reset_attr)
                        except OSError:
                            continue
                    new_applied_tids.add(tid_key)
                    continue
                if existing_baseline is not None:
                    self.state.record_thread_from_baseline(tid, pid, starttime, existing_baseline)
                else:
                    try:
                        orig_ioprio = self.syscalls.ioprio_get(tid, who=IOPRIO_WHO_PROCESS)
                    except OSError:
                        orig_ioprio = None
                    self.state.record_thread(tid, pid, starttime, cur_attr, orig_ioprio)
                boost = SchedAttr()
                boost.sched_flags = SCHED_FLAG_KEEP_ALL | SCHED_FLAG_UTIL_CLAMP_MIN | SCHED_FLAG_UTIL_CLAMP_MAX
                boost.sched_util_min = uclamp_min
                boost.sched_util_max = UCLAMP_RESET
                try:
                    self.syscalls.sched_setattr(tid, boost)
                except OSError:
                    continue
                new_applied_tids.add(tid_key)

        self._applied_pid_state[pid] = desired_state
        self._applied_pid_tids[pid] = new_applied_tids

    def _apply_tier3_pid(
        self,
        pid: int,
        ecore_cap: int | None,
        cg_dir: str | None = None,
        inherited: dict | None = None,
    ) -> bool:
        """Demote pid. True if what it started before can have an E-core cap that it no longer has."""
        desired_state = (TIER_HIDDEN, None, ecore_cap if self.syscalls.uclamp_supported else None)
        prev_state = self._applied_pid_state.get(pid)
        same_state = prev_state == desired_state
        already_tids = self._applied_pid_tids.get(pid, set()) if same_state else set()
        existing_baseline = self._find_clean_pid_baseline(pid)
        since = self._boot_ticks()
        if inherited is not None:
            # What this app started before now runs with the brake it got itself.
            since = min(since, int(inherited["since"]))
        new_applied_tids: set[tuple[int, int]] = set()

        # Always scan /proc/<pid>/task so newly spawned threads get clean baselines (not inherited demotion).
        for tid in _list_tids_for_pid(pid, proc_root=self.proc_root):
            starttime = read_proc_starttime(tid, proc_root=self.proc_root)
            if starttime is None:
                continue
            tid_key = (tid, starttime)
            if tid_key in already_tids:
                new_applied_tids.add(tid_key)
                continue
            if not is_pid_allowed_for_uid(tid, self._current_session_uid, proc_root=self.proc_root):
                continue
            # Mandatory live sched_getattr recheck immediately before demotion!
            try:
                cur_attr = self.syscalls.sched_getattr(tid)
            except OSError:
                continue
            if cur_attr.sched_policy in PROTECTED_POLICIES:
                continue

            saved = self.state.threads.get(str(tid))
            if saved is None or saved.get("starttime") != starttime:
                if existing_baseline is not None:
                    self.state.record_thread_from_baseline(tid, pid, starttime, existing_baseline)
                elif inherited is not None and self._looks_demoted(cur_attr):
                    # Started by a hidden app: these values are its brake, not the program's own.
                    self.state.record_thread_from_baseline(
                        tid, pid, starttime, own_baseline(cur_attr, inherited)
                    )
                else:
                    try:
                        orig_ioprio = self.syscalls.ioprio_get(tid, who=IOPRIO_WHO_PROCESS)
                    except OSError:
                        orig_ioprio = None
                    self.state.record_thread(tid, pid, starttime, cur_attr, orig_ioprio)
                saved = self.state.threads.get(str(tid))

            base_nice = int(saved["nice"]) if saved else int(cur_attr.sched_nice)
            demote_nice = max(base_nice, TIER3_NICE)
            if self._looks_demoted(cur_attr):
                # Slowed down already: what was started since then has this nice value.
                demote_nice = max(demote_nice, cur_attr.sched_nice)
            if saved is not None:
                # Recorded before the brake is set: from here on a new process can inherit it.
                self.state.record_brake(
                    pid,
                    start=read_proc_starttime(pid, proc_root=self.proc_root),
                    since=since,
                    cgroup=cg_dir,
                    own_cgroup=is_isolated_app_cgroup(cg_dir),
                    nice=demote_nice,
                    baseline=saved,
                )

            attr = SchedAttr()
            attr.sched_policy = SCHED_BATCH
            attr.sched_nice = demote_nice
            attr.sched_priority = 0
            attr.sched_flags = int(cur_attr.sched_flags) & SCHED_FLAG_RESET_ON_FORK
            if self.syscalls.uclamp_supported:
                attr.sched_flags |= SCHED_FLAG_UTIL_CLAMP_MIN | SCHED_FLAG_UTIL_CLAMP_MAX
                attr.sched_util_min = UCLAMP_RESET
                attr.sched_util_max = ecore_cap if ecore_cap is not None else UCLAMP_RESET

            try:
                self.syscalls.sched_setattr(tid, attr)
            except OSError:
                continue

            try:
                self.syscalls.ioprio_set(
                    tid,
                    ioprio_prio_value(IOPRIO_CLASS_IDLE, 0),
                    who=IOPRIO_WHO_PROCESS,
                )
            except OSError:
                pass
            new_applied_tids.add(tid_key)

        self._applied_pid_state[pid] = desired_state
        self._applied_pid_tids[pid] = new_applied_tids
        had_cap = inherited is not None if prev_state is None else prev_state[2] is not None
        return had_cap and desired_state[2] is None

    def _apply_tier1_cgroup(self, cg_dir: str, power: PowerState) -> None:
        uclamp_min = compute_tier1_uclamp_min(power)
        desired_key = (TIER_FOCUSED, uclamp_min)
        if self._applied_cg_state.get(cg_dir) == desired_key:
            return

        # Lift any prior Tier-3 E-core cap immediately.
        self._restore_cgroup_attr(cg_dir, "cpu.uclamp.max")

        self._set_cgroup_attr(cg_dir, "cpu.weight", TIER1_CPU_WEIGHT)
        self._set_cgroup_attr(cg_dir, "io.weight", TIER1_IO_WEIGHT)

        if self.syscalls.uclamp_supported:
            if uclamp_min > 0:
                pct = f"{(uclamp_min * 100.0) / 1024.0:.2f}"
                self._set_cgroup_attr(cg_dir, "cpu.uclamp.min", pct)
            else:
                # power-saver zeroes Tier-1 uclamp.min.
                if self.state.get_cgroup_original(cg_dir, "cpu.uclamp.min") is not None:
                    self._restore_cgroup_attr(cg_dir, "cpu.uclamp.min")

        if self.config.memory_low:
            guarded = compute_ancestor_guarded_memory_low(cg_dir, cgroup_root=self.cgroup_root)
            if guarded is not None:
                self._set_cgroup_attr(cg_dir, "memory.low", str(guarded))
            else:
                self._restore_cgroup_attr(cg_dir, "memory.low")
        else:
            self._restore_cgroup_attr(cg_dir, "memory.low")

        self._applied_cg_state[cg_dir] = desired_key

    def _apply_tier3_cgroup(self, cg_dir: str, ecore_cap: int | None) -> None:
        # Never apply cpu.uclamp.max to a scope if ANY member thread is RT or DEADLINE.
        effective_cap = ecore_cap
        if effective_cap is not None and self._cgroup_has_rt_member(cg_dir):
            effective_cap = None

        desired_key = (TIER_HIDDEN, effective_cap)
        if self._applied_cg_state.get(cg_dir) == desired_key:
            return

        # Restore any Tier-1 boosts first.
        self._restore_cgroup_attr(cg_dir, "memory.low")
        self._restore_cgroup_attr(cg_dir, "cpu.uclamp.min")

        self._set_cgroup_attr(cg_dir, "cpu.weight", TIER3_CPU_WEIGHT)
        self._set_cgroup_attr(cg_dir, "io.weight", TIER3_IO_WEIGHT)

        if effective_cap is not None and self.syscalls.uclamp_supported:
            pct = f"{(effective_cap * 100.0) / 1024.0:.2f}"
            self._set_cgroup_attr(cg_dir, "cpu.uclamp.max", pct)
        else:
            self._restore_cgroup_attr(cg_dir, "cpu.uclamp.max")

        self._applied_cg_state[cg_dir] = desired_key

    def enforce_background_slice(
        self,
        background_slice_dir: str | None,
        *,
        active_audio_pids: set[int] | frozenset[int] = frozenset(),
        compositor_pid: int | None = None,
        session_uid: int | None = None,
    ) -> bool:
        """Optionally cap user background.slice to E-cores when configured and free of RT/audio/Tier-0."""
        eff_uid = self.session_uid if session_uid is None else session_uid
        self._current_session_uid = eff_uid
        if not background_slice_dir or not os.path.isdir(background_slice_dir):
            return False
        if not is_cgroup_allowed_for_uid(background_slice_dir, eff_uid, cgroup_root=self.cgroup_root):
            return False

        should_cap = (
            self.config.background_slice_ecore_cap
            and self.topology.is_asymmetric
            and self.topology.ecore_uclamp_max is not None
            and self.syscalls.uclamp_supported
        )

        if should_cap:
            member_entries, walk_ok = _read_cgroup_subtree_pid_entries(background_slice_dir)
            if not walk_ok:
                should_cap = False
            else:
                for sub_dir, pid in member_entries:
                    if not is_pid_allowed_for_uid(pid, eff_uid, proc_root=self.proc_root):
                        should_cap = False
                        break
                    if pid in active_audio_pids:
                        should_cap = False
                        break
                    if is_tier0_pid(
                        pid,
                        cgroup_dir=sub_dir,
                        compositor_pid=compositor_pid,
                        self_pid=os.getpid(),
                        proc_root=self.proc_root,
                    ):
                        should_cap = False
                        break
            if should_cap and self._cgroup_has_rt_member(background_slice_dir):
                should_cap = False

        if should_cap and self.topology.ecore_uclamp_max is not None:
            pct = f"{(self.topology.ecore_uclamp_max * 100.0) / 1024.0:.2f}"
            if self._set_cgroup_attr(background_slice_dir, "cpu.uclamp.max", pct):
                self._background_slice_capped.add(background_slice_dir)
                return True
            return False

        if background_slice_dir in self._background_slice_capped:
            self._restore_cgroup_attr(background_slice_dir, "cpu.uclamp.max")
            self._background_slice_capped.discard(background_slice_dir)
        return False

    def apply(
        self,
        snapshot: DesktopSnapshot,
        power: PowerState,
        *,
        active_audio_pids: set[int] | frozenset[int] = frozenset(),
        background_slice_dir: str | None = None,
        now: float | None = None,
        session_uid: int | None = None,
    ) -> EnforcementSummary:
        t = self._clock() if now is None else now
        eff_uid = self.session_uid if session_uid is None else session_uid
        self._current_session_uid = eff_uid
        summary = EnforcementSummary()

        # Strictly filter all PIDs and cgroups to session_uid (and never uid 0 / user-0.slice).
        verified_windows = tuple(
            win
            for win in snapshot.windows
            if win.pid > 0 and is_pid_allowed_for_uid(win.pid, eff_uid, proc_root=self.proc_root)
        )
        verified_focused_pid = (
            snapshot.focused_pid
            if snapshot.focused_pid
            and snapshot.focused_pid > 0
            and is_pid_allowed_for_uid(snapshot.focused_pid, eff_uid, proc_root=self.proc_root)
            else None
        )
        verified_active_cgroups = tuple(
            cg_dir
            for cg_dir in snapshot.active_cgroups
            if is_isolated_app_cgroup(cg_dir)
            and is_cgroup_allowed_for_uid(cg_dir, eff_uid, cgroup_root=self.cgroup_root)
        )
        verified_audio_pids = frozenset(
            pid
            for pid in active_audio_pids
            if pid > 0 and is_pid_allowed_for_uid(pid, eff_uid, proc_root=self.proc_root)
        )

        filtered_snapshot = DesktopSnapshot(
            adapter=snapshot.adapter,
            compositor_pid=snapshot.compositor_pid,
            compositor_name=snapshot.compositor_name,
            windows=verified_windows,
            has_visibility=snapshot.has_visibility,
            focused_pid=verified_focused_pid,
            active_cgroups=verified_active_cgroups,
            timestamp=snapshot.timestamp,
        )

        # Map relevant verified PIDs to their verified cgroups.
        candidate_pids: set[int] = set(verified_audio_pids)
        for win in verified_windows:
            candidate_pids.add(win.pid)
        if verified_focused_pid is not None:
            candidate_pids.add(verified_focused_pid)

        cgroup_to_pids: dict[str, list[int]] = {}
        for cg_dir in verified_active_cgroups:
            pids = [
                p
                for p in read_cgroup_subtree_pids(cg_dir)
                if is_pid_allowed_for_uid(p, eff_uid, proc_root=self.proc_root)
            ]
            cgroup_to_pids[cg_dir] = pids
            candidate_pids.update(pids)

        pid_to_cgroup: dict[int, str | None] = {}
        for pid in candidate_pids:
            cg_path = read_proc_cgroup_path(pid, proc_root=self.proc_root, cgroup_root=self.cgroup_root)
            if cg_path is not None and not is_cgroup_allowed_for_uid(
                cg_path, eff_uid, cgroup_root=self.cgroup_root
            ):
                cg_path = None
            pid_to_cgroup[pid] = cg_path

        result = classify_apps(
            filtered_snapshot,
            active_audio_pids=verified_audio_pids,
            pid_to_cgroup=pid_to_cgroup,
            cgroup_to_pids=cgroup_to_pids,
            tier0_check=lambda pid: is_tier0_pid(
                pid,
                cgroup_dir=pid_to_cgroup.get(pid),
                compositor_pid=snapshot.compositor_pid,
                self_pid=os.getpid(),
                proc_root=self.proc_root,
            ),
        )

        fg_busy = self._is_foreground_busy(result.foreground_pids, t)

        # Apps that a hidden app started and that now have a window of their own.
        inherited = self._find_inherited(result.pid_tiers)

        # 1. Fast promotion FIRST (< 5 ms target): promote Tier-1 cgroups and PIDs immediately.
        promo_t0 = time.monotonic()
        promoted_any = False

        for cg_dir, tier in result.cgroup_tiers.items():
            if tier == TIER_FOCUSED:
                self._hidden_cg_since.pop(cg_dir, None)
                self._apply_tier1_cgroup(cg_dir, power)
                summary.tier1_cgroups += 1
                promoted_any = True

        # Before the promotion, so that it finds and records the program's own values.
        started = {}
        for pid, brake in inherited.items():
            if result.pid_tiers[pid] != TIER_HIDDEN:
                own_cgroup = is_isolated_app_cgroup(pid_to_cgroup.get(pid))
                started[pid] = {
                    **brake,
                    "start": read_proc_starttime(pid, proc_root=self.proc_root),
                    # What else is in a shared one can belong to the app that is still hidden.
                    "cgroup": pid_to_cgroup.get(pid) if own_cgroup else None,
                    "own_cgroup": own_cgroup,
                }
        self._change_inherited(release_inherited, started)

        for pid, tier in result.pid_tiers.items():
            if tier == TIER_FOCUSED:
                self._hidden_pid_since.pop(pid, None)
                self._apply_tier1_pid(pid, power)
                summary.tier1_pids += 1
                promoted_any = True

        if promoted_any:
            summary.last_promotion_ms = (time.monotonic() - promo_t0) * 1000.0

        # 2. Restore Tier-0 / Tier-2 / departed PIDs & cgroups.
        for cg_dir, tier in result.cgroup_tiers.items():
            if tier in (TIER_SHIELD, TIER_NEUTRAL):
                self._hidden_cg_since.pop(cg_dir, None)
                if cg_dir in self._applied_cg_state:
                    self._restore_cgroup(cg_dir)

        for cg_dir in list(self._applied_cg_state):
            if cg_dir not in result.cgroup_tiers:
                self._hidden_cg_since.pop(cg_dir, None)
                self._restore_cgroup(cg_dir)

        for pid, tier in result.pid_tiers.items():
            if tier in (TIER_SHIELD, TIER_NEUTRAL):
                self._hidden_pid_since.pop(pid, None)
                if pid in self._applied_pid_state:
                    self._restore_pid(pid)
                if tier == TIER_NEUTRAL:
                    summary.tier2_pids += 1

        for pid in list(self._applied_pid_state):
            if pid not in result.pid_tiers:
                self._hidden_pid_since.pop(pid, None)
                self._restore_pid(pid)

        self._release_passed_on()

        # Prune grace timers for entries no longer in Tier 3.
        for pid in list(self._hidden_pid_since):
            if result.pid_tiers.get(pid) != TIER_HIDDEN:
                del self._hidden_pid_since[pid]
        for cg_dir in list(self._hidden_cg_since):
            if result.cgroup_tiers.get(cg_dir) != TIER_HIDDEN:
                del self._hidden_cg_since[cg_dir]

        # 3. Tier-3 demotion (ONLY when snapshot.has_visibility is True and grace elapsed).
        if snapshot.has_visibility:
            for cg_dir, tier in result.cgroup_tiers.items():
                if tier != TIER_HIDDEN:
                    continue
                first_seen = self._hidden_cg_since.setdefault(cg_dir, t)
                if (t - first_seen) < self.demotion_grace_seconds:
                    continue
                app_ids = result.cgroup_app_ids.get(cg_dir, set())
                cap = (
                    self.topology.ecore_uclamp_max
                    if self._should_apply_tier3_ecore_cap(app_ids, power, fg_busy)
                    else None
                )
                self._apply_tier3_cgroup(cg_dir, cap)
                summary.tier3_cgroups += 1

            uncapped = {}
            for pid, tier in result.pid_tiers.items():
                if tier != TIER_HIDDEN:
                    continue
                first_seen = self._hidden_pid_since.setdefault(pid, t)
                if (t - first_seen) < self.demotion_grace_seconds:
                    summary.tier3_pending_grace += 1
                    continue
                app_id = result.pid_app_ids.get(pid, "")
                app_ids = {app_id} if app_id else set()
                cap = (
                    self.topology.ecore_uclamp_max
                    if self._should_apply_tier3_ecore_cap(app_ids, power, fg_busy)
                    else None
                )
                if self._apply_tier3_pid(pid, cap, pid_to_cgroup.get(pid), inherited.get(pid)):
                    if (brake := self.state.brakes.get(str(pid))) is not None:
                        uncapped[pid] = brake
                summary.tier3_pids += 1
            self._change_inherited(lift_inherited_cap, uncapped)

        # 4. Optional background.slice E-core cap (opt-in via qos.conf).
        summary.background_slice_capped = self.enforce_background_slice(
            background_slice_dir,
            active_audio_pids=verified_audio_pids,
            compositor_pid=snapshot.compositor_pid,
            session_uid=eff_uid,
        )

        return summary

    def next_grace_deadline(self, now: float | None = None) -> float | None:
        """Return seconds until the earliest pending Tier-3 grace period expires, or None."""
        t = self._clock() if now is None else now
        earliest: float | None = None
        for since in list(self._hidden_pid_since.values()) + list(self._hidden_cg_since.values()):
            rem = (since + self.demotion_grace_seconds) - t
            if rem > 0:
                if earliest is None or rem < earliest:
                    earliest = rem
        return earliest

    def restore_all(self) -> None:
        for pid in list(self._applied_pid_state):
            self._restore_pid(pid)
        self._release_passed_on()
        for cg_dir in list(self._applied_cg_state):
            self._restore_cgroup(cg_dir)
        for bg_dir in list(self._background_slice_capped):
            self._restore_cgroup_attr(bg_dir, "cpu.uclamp.max")
        self._background_slice_capped.clear()
        self._hidden_pid_since.clear()
        self._hidden_cg_since.clear()
        self._applied_pid_tids.clear()
