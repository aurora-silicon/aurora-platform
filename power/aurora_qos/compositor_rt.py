# SPDX-License-Identifier: MIT
"""Safe RT promotion and runaway watchdog for non-RT allowlisted Wayland compositors.

Safety guarantees:
- Only considers allowlisted binaries (Hyprland, sway, niri) located under trusted
  root-owned non-group/world-writable system prefixes.
- Explicitly excludes gnome-shell and kwin_wayland.
- Never touches or downgrades any compositor that already has an RT/DEADLINE thread.
- Requires a hardware DRM render node (non-vgem/vkms).
- Requires active kernel RT starvation protection (legacy 0 < rt_runtime < rt_period
  OR Linux 6.12+/7.x fair_server).
- Uses SCHED_RR priority 5 + SCHED_FLAG_RESET_ON_FORK + battery-safe uclamp_min
  (0 in power-saver or battery idle, 512 on AC active).
- Monitors /proc/<pid>/task/<pid>/schedstat and demotes back to CFS for the session
  if the promoted compositor burns > 1.5 s CPU in <= 2.0 s wall time (never kills it).
- Never touches RLIMIT_RTTIME or CPU affinity.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import errno
import os
import stat
import sys
import time
from typing import Callable

from .power import PowerState
from .state import StateStore, build_restore_sched_attr, read_proc_starttime
from .syscalls import (
    RT_POLICIES,
    SCHED_FLAG_RESET_ON_FORK,
    SCHED_FLAG_UTIL_CLAMP_MIN,
    SCHED_RR,
    SchedAttr,
    SyscallOps,
)
from .topology import CPU_SYSFS, parse_cpulist

ALLOWLISTED_COMPOSITORS = frozenset({"Hyprland", "sway", "niri"})
EXCLUDED_COMPOSITORS = frozenset({"gnome-shell", "kwin_wayland"})
TRUSTED_EXE_PREFIXES = (
    "/usr/bin/",
    "/bin/",
    "/run/current-system/sw/bin/",
    "/nix/store/",
)
SOFTWARE_DRM_DRIVERS = frozenset({"vgem", "vkms"})

COMPOSITOR_RT_PRIORITY = 5
COMPOSITOR_UCLAMP_AC_ACTIVE = 512
COMPOSITOR_UCLAMP_BATTERY_ACTIVE = 256
COMPOSITOR_UCLAMP_IDLE_OR_SAVER = 0

WATCHDOG_WINDOW_SECONDS = 2.0
WATCHDOG_CPU_LIMIT_SECONDS = 1.5
WATCHDOG_SUSTAINED_BURN_RATE = WATCHDOG_CPU_LIMIT_SECONDS / WATCHDOG_WINDOW_SECONDS


@dataclass(frozen=True)
class CompositorRTGateResult:
    allowed: bool
    reason: str
    exe_path: str | None = None
    already_rt: bool = False


def compute_compositor_uclamp_min(power: PowerState, active: bool) -> int:
    """Battery-safe RT uclamp_min: 0 in power-saver or idle, 512 on AC active, 256 battery active."""
    if power.is_power_saver or not active:
        return COMPOSITOR_UCLAMP_IDLE_OR_SAVER
    if power.on_ac:
        return COMPOSITOR_UCLAMP_AC_ACTIVE
    return COMPOSITOR_UCLAMP_BATTERY_ACTIVE


def check_binary_gate(pid: int, proc_root: str = "/proc") -> tuple[bool, str, str | None]:
    """Gate 1: verify allowlisted compositor basename, trusted prefix, root-owned, non-writable."""
    exe_link = os.path.join(proc_root, str(pid), "exe")
    try:
        exe_path = os.readlink(exe_link)
    except OSError as exc:
        return False, f"cannot read exe link: {exc}", None

    if exe_path.endswith(" (deleted)"):
        return False, f"deleted binary rejected: {exe_path}", exe_path

    basename = os.path.basename(exe_path)
    if basename in EXCLUDED_COMPOSITORS:
        return False, f"compositor {basename!r} is explicitly excluded from RT promotion", exe_path
    if basename not in ALLOWLISTED_COMPOSITORS:
        return False, f"compositor {basename!r} is not in RT allowlist", exe_path

    if not any(exe_path.startswith(prefix) for prefix in TRUSTED_EXE_PREFIXES):
        return False, f"binary path {exe_path!r} outside trusted prefixes", exe_path

    try:
        st_proc = os.stat(exe_link)
    except OSError as exc:
        return False, f"cannot stat mapped exe {exe_link!r}: {exc}", exe_path

    if not stat.S_ISREG(st_proc.st_mode):
        return False, f"mapped exe {exe_link!r} is not a regular file", exe_path
    if st_proc.st_uid != 0:
        return False, f"mapped exe {exe_link!r} is not root-owned (uid={st_proc.st_uid})", exe_path
    if st_proc.st_mode & 0o022:
        return False, f"mapped exe {exe_link!r} is group/world writable (mode={oct(st_proc.st_mode)})", exe_path

    try:
        st_path = os.stat(exe_path)
    except OSError as exc:
        return False, f"cannot stat binary {exe_path!r}: {exc}", exe_path

    if not stat.S_ISREG(st_path.st_mode):
        return False, f"binary {exe_path!r} is not a regular file", exe_path
    if st_path.st_uid != 0:
        return False, f"binary {exe_path!r} is not root-owned (uid={st_path.st_uid})", exe_path
    if st_path.st_mode & 0o022:
        return False, f"binary {exe_path!r} is group/world writable (mode={oct(st_path.st_mode)})", exe_path
    if (st_proc.st_dev, st_proc.st_ino) != (st_path.st_dev, st_path.st_ino):
        return (
            False,
            f"mapped exe inode ({st_proc.st_dev}:{st_proc.st_ino}) does not match "
            f"{exe_path!r} ({st_path.st_dev}:{st_path.st_ino})",
            exe_path,
        )

    return True, "ok", exe_path


def _drm_node_driver(node_path: str) -> str | None:
    driver_link = os.path.join(node_path, "device", "driver")
    try:
        target = os.readlink(driver_link)
        name = os.path.basename(target)
        if name:
            return name
    except OSError:
        pass
    uevent_path = os.path.join(node_path, "device", "uevent")
    try:
        with open(uevent_path, encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("DRIVER="):
                    val = line.split("=", 1)[1].strip()
                    if val:
                        return val
    except OSError:
        pass
    return None


def check_drm_hardware_gate(drm_root: str = "/sys/class/drm") -> tuple[bool, str]:
    """Gate 2: require at least one hardware DRM renderD* node (non-vgem/vkms)."""
    try:
        entries = sorted(os.listdir(drm_root))
    except OSError as exc:
        return False, f"cannot inspect DRM sysfs {drm_root}: {exc}"

    found_drivers: list[str] = []
    for name in entries:
        if not name.startswith("renderD"):
            continue
        driver = _drm_node_driver(os.path.join(drm_root, name))
        if driver:
            found_drivers.append(driver)
            if driver.lower() not in SOFTWARE_DRM_DRIVERS:
                return True, f"hardware render node {name} ({driver})"

    if found_drivers:
        return False, f"only software DRM render nodes found: {found_drivers}"
    return False, "no hardware DRM renderD* node found"


def _read_int(path: str) -> int | None:
    try:
        with open(path, encoding="utf-8") as fh:
            return int(fh.read().strip())
    except (OSError, ValueError):
        return None


def check_rt_starvation_protection(
    proc_sys_kernel: str = "/proc/sys/kernel",
    debug_sched: str = "/sys/kernel/debug/sched",
    cpu_root: str = CPU_SYSFS,
) -> tuple[bool, str]:
    """Gate 3: require active kernel RT starvation protection (legacy throttling or fair_server)."""
    rt_period = _read_int(os.path.join(proc_sys_kernel, "sched_rt_period_us"))
    rt_runtime = _read_int(os.path.join(proc_sys_kernel, "sched_rt_runtime_us"))
    if rt_period is not None and rt_runtime is not None:
        if rt_period > 0 and 0 < rt_runtime < rt_period:
            return True, f"legacy RT throttling active ({rt_runtime}/{rt_period} us)"

    # Check sched/features FIRST for explicit NO_FAIR_SERVER disablement.
    features_tokens: list[str] | None = None
    features_path = os.path.join(debug_sched, "features")
    try:
        with open(features_path, encoding="utf-8") as fh:
            features_tokens = fh.read().split()
    except OSError:
        features_tokens = None

    if features_tokens is not None and "NO_FAIR_SERVER" in features_tokens:
        return False, "fair_server disabled (NO_FAIR_SERVER in sched/features)"

    # Linux 6.12+/7.x fair_server (DL server replaces legacy RT throttling when rt_runtime == -1).
    # When fair_server/ exists, require ALL online CPUs to have 0 < runtime < period and NEVER
    # fall through to sched/features if any online CPU has runtime == 0 or is missing.
    fair_dir = os.path.join(debug_sched, "fair_server")
    if os.path.isdir(fair_dir):
        online_cpus: list[int] | None = None
        online_path = os.path.join(cpu_root, "online")
        try:
            with open(online_path, encoding="utf-8") as fh:
                online_text = fh.read().strip()
        except FileNotFoundError:
            online_text = None
        except OSError as exc:
            return False, f"cannot read online CPU list {online_path}: {exc}"

        if online_text is not None:
            try:
                online_cpus = parse_cpulist(online_text)
            except ValueError as exc:
                return False, f"invalid online CPU list {online_text!r}: {exc}"
            if not online_cpus:
                return False, "online CPU list is empty"

        try:
            fair_entries = sorted(
                name
                for name in os.listdir(fair_dir)
                if name.startswith("cpu")
                and name[3:].isdigit()
                and os.path.isdir(os.path.join(fair_dir, name))
            )
        except OSError as exc:
            return False, f"cannot inspect fair_server directory: {exc}"

        if online_cpus is not None:
            target_cpus = [f"cpu{c}" for c in online_cpus]
        elif fair_entries:
            target_cpus = fair_entries
        else:
            return False, "fair_server directory has no cpu* entries"

        for cpu_entry in target_cpus:
            cdir = os.path.join(fair_dir, cpu_entry)
            if not os.path.isdir(cdir):
                return False, f"fair_server missing entry for online {cpu_entry}"
            runtime = _read_int(os.path.join(cdir, "runtime"))
            period = _read_int(os.path.join(cdir, "period"))
            if runtime is None or period is None or period <= 0 or not (0 < runtime < period):
                return False, f"fair_server inactive on {cpu_entry} ({runtime}/{period})"

        return True, f"fair_server active on all {len(target_cpus)} online CPUs"

    if features_tokens is not None and "FAIR_SERVER" in features_tokens:
        return True, "fair_server enabled in sched features"

    return False, "no active kernel RT starvation protection (rt_runtime throttling or fair_server)"


def list_process_tids(pid: int, proc_root: str = "/proc") -> list[int]:
    task_dir = os.path.join(proc_root, str(pid), "task")
    try:
        tids = [int(name) for name in os.listdir(task_dir) if name.isdigit()]
        return sorted(tids) if tids else [pid]
    except OSError:
        return [pid]


def read_schedstat_run_ns(pid: int, tid: int | None = None, proc_root: str = "/proc") -> int | None:
    """Read cumulative CPU run time in nanoseconds (field 0 of schedstat)."""
    target_tid = pid if tid is None else tid
    paths = (
        os.path.join(proc_root, str(pid), "task", str(target_tid), "schedstat"),
        os.path.join(proc_root, str(target_tid), "schedstat"),
    )
    for path in paths:
        try:
            with open(path, encoding="utf-8") as fh:
                parts = fh.read().split()
            if parts:
                return int(parts[0])
        except (OSError, ValueError):
            continue
    return None


class CompositorRTManager:
    """Manages safe RT promotion and runaway watchdog for one Wayland compositor."""

    def __init__(
        self,
        syscalls: SyscallOps,
        state: StateStore,
        *,
        enabled: bool = True,
        proc_root: str = "/proc",
        drm_root: str = "/sys/class/drm",
        proc_sys_kernel: str = "/proc/sys/kernel",
        debug_sched: str = "/sys/kernel/debug/sched",
        cpu_root: str = CPU_SYSFS,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.syscalls = syscalls
        self.state = state
        self.enabled = enabled
        self.proc_root = proc_root
        self.drm_root = drm_root
        self.proc_sys_kernel = proc_sys_kernel
        self.debug_sched = debug_sched
        self.cpu_root = cpu_root
        self._clock = clock

        self.promoted_pid: int | None = None
        self.promoted_starttime: int | None = None
        self.promoted_exe: str | None = None
        self.current_uclamp_min: int | None = None
        self.already_rt_pids: set[tuple[int, int]] = set()
        self.demoted_sessions: set[tuple[int, int]] = set()
        self._samples: deque[tuple[float, int]] = deque()
        self.last_gate_reason: str = "uninitialized"

    def _clear_promoted(self) -> None:
        self.promoted_pid = None
        self.promoted_starttime = None
        self.promoted_exe = None
        self.current_uclamp_min = None
        self._samples.clear()

    def adopt_from_state(self, now: float | None = None) -> bool:
        """Adopt a live previously-promoted compositor from state.json so it is never orphaned."""
        if self.promoted_pid is not None:
            return True
        saved = self.state.compositor
        if not isinstance(saved, dict):
            return False
        try:
            pid = int(saved["pid"])
            tid = int(saved.get("tid", pid))
            starttime = int(saved["starttime"])
        except (KeyError, TypeError, ValueError):
            return False
        if pid <= 0 or tid <= 0:
            return False

        cur_start = read_proc_starttime(pid, proc_root=self.proc_root)
        if cur_start != starttime:
            return False
        try:
            cur_attr = self.syscalls.sched_getattr(tid)
        except OSError:
            return False
        if cur_attr.sched_policy not in RT_POLICIES:
            return False

        t = self._clock() if now is None else now
        self.promoted_pid = pid
        self.promoted_starttime = starttime
        exe = saved.get("exe")
        self.promoted_exe = str(exe) if exe else None
        self.current_uclamp_min = int(cur_attr.sched_util_min) if self.syscalls.uclamp_supported else None
        self._samples.clear()
        run_ns = read_schedstat_run_ns(pid, pid, proc_root=self.proc_root)
        if run_ns is not None:
            self._samples.append((t, run_ns))
        self.last_gate_reason = "adopted promoted compositor from persisted state"
        return True

    def evaluate_gates(self, pid: int) -> CompositorRTGateResult:
        if not self.enabled:
            return CompositorRTGateResult(False, "disabled by config/flag")

        starttime = read_proc_starttime(pid, proc_root=self.proc_root)
        if starttime is None:
            return CompositorRTGateResult(False, f"compositor pid {pid} does not exist")

        session_key = (pid, starttime)
        if session_key in self.demoted_sessions:
            return CompositorRTGateResult(False, "compositor demoted by runaway watchdog this session")
        if session_key in self.already_rt_pids:
            return CompositorRTGateResult(False, "compositor already uses RT scheduling", already_rt=True)

        ok, reason, exe_path = check_binary_gate(pid, proc_root=self.proc_root)
        if not ok:
            return CompositorRTGateResult(False, reason, exe_path=exe_path)

        # Gate 4: never touch or downgrade any compositor that already has an RT/DEADLINE thread.
        for tid in list_process_tids(pid, proc_root=self.proc_root):
            try:
                cur = self.syscalls.sched_getattr(tid)
            except OSError as exc:
                if exc.errno == errno.ESRCH:
                    continue
                return CompositorRTGateResult(False, f"sched_getattr({tid}) failed: {exc}", exe_path=exe_path)
            if cur.sched_policy in RT_POLICIES:
                if self.promoted_pid == pid and self.promoted_starttime == starttime and tid == pid:
                    continue
                self.already_rt_pids.add(session_key)
                return CompositorRTGateResult(
                    False,
                    f"compositor thread {tid} already runs RT policy {cur.sched_policy}",
                    exe_path=exe_path,
                    already_rt=True,
                )

        ok_drm, reason_drm = check_drm_hardware_gate(drm_root=self.drm_root)
        if not ok_drm:
            return CompositorRTGateResult(False, reason_drm, exe_path=exe_path)

        ok_rt, reason_rt = check_rt_starvation_protection(
            proc_sys_kernel=self.proc_sys_kernel,
            debug_sched=self.debug_sched,
            cpu_root=self.cpu_root,
        )
        if not ok_rt:
            return CompositorRTGateResult(False, reason_rt, exe_path=exe_path)

        return CompositorRTGateResult(True, "all safety gates passed", exe_path=exe_path)

    def ensure_promoted(
        self,
        pid: int | None,
        power: PowerState,
        active: bool = True,
        now: float | None = None,
    ) -> bool:
        """Promote an eligible non-RT compositor or update its battery-safe uclamp_min."""
        if pid is None or pid <= 0:
            return False

        t = self._clock() if now is None else now
        starttime = read_proc_starttime(pid, proc_root=self.proc_root)
        if starttime is None:
            return False

        # If persisted state holds this exact promoted compositor (e.g. after crash-restart),
        # adopt it so Gate 4 never misclassifies it into already_rt_pids.
        if self.promoted_pid is None and self.state.compositor is not None:
            self.adopt_from_state(now=t)

        # Already promoted this exact compositor instance: just keep uclamp_min in sync.
        if self.promoted_pid == pid and self.promoted_starttime == starttime:
            if (pid, starttime) in self.demoted_sessions or not self.enabled:
                self.restore()
                return False
            self.update_uclamp(power, active)
            return True

        # If a different compositor PID was previously promoted, restore/clear it first.
        if self.promoted_pid is not None and (self.promoted_pid != pid or self.promoted_starttime != starttime):
            self.restore()

        gate = self.evaluate_gates(pid)
        self.last_gate_reason = gate.reason
        if not gate.allowed:
            return False

        try:
            orig_attr = self.syscalls.sched_getattr(pid)
        except OSError as exc:
            self.last_gate_reason = f"sched_getattr failed: {exc}"
            return False

        if orig_attr.sched_policy in RT_POLICIES:
            self.already_rt_pids.add((pid, starttime))
            self.last_gate_reason = "compositor became RT concurrently"
            return False

        uclamp_min = compute_compositor_uclamp_min(power, active)
        new_attr = SchedAttr()
        new_attr.sched_policy = SCHED_RR
        new_attr.sched_priority = COMPOSITOR_RT_PRIORITY
        new_attr.sched_flags = SCHED_FLAG_RESET_ON_FORK
        if self.syscalls.uclamp_supported:
            new_attr.sched_flags |= SCHED_FLAG_UTIL_CLAMP_MIN
            new_attr.sched_util_min = uclamp_min

        self.state.record_compositor(
            pid=pid,
            tid=pid,
            starttime=starttime,
            attr=orig_attr,
            exe=gate.exe_path or "",
        )
        try:
            self.syscalls.sched_setattr(pid, new_attr)
        except OSError as exc:
            self.state.forget_compositor()
            self.last_gate_reason = f"sched_setattr failed: {exc}"
            return False

        self.promoted_pid = pid
        self.promoted_starttime = starttime
        self.promoted_exe = gate.exe_path
        self.current_uclamp_min = uclamp_min if self.syscalls.uclamp_supported else None
        self._samples.clear()
        run_ns = read_schedstat_run_ns(pid, pid, proc_root=self.proc_root)
        if run_ns is not None:
            self._samples.append((t, run_ns))
        return True

    def update_uclamp(self, power: PowerState, active: bool) -> bool:
        if self.promoted_pid is None or not self.syscalls.uclamp_supported:
            return False
        desired = compute_compositor_uclamp_min(power, active)
        if desired == self.current_uclamp_min:
            return False

        # Verify starttime before touching the thread.
        cur_start = read_proc_starttime(self.promoted_pid, proc_root=self.proc_root)
        if cur_start != self.promoted_starttime:
            self._clear_promoted()
            self.state.forget_compositor()
            return False

        attr = SchedAttr()
        attr.sched_policy = SCHED_RR
        attr.sched_priority = COMPOSITOR_RT_PRIORITY
        attr.sched_flags = SCHED_FLAG_RESET_ON_FORK | SCHED_FLAG_UTIL_CLAMP_MIN
        attr.sched_util_min = desired
        try:
            self.syscalls.sched_setattr(self.promoted_pid, attr)
        except OSError:
            return False
        self.current_uclamp_min = desired
        return True

    def check_watchdog(self, now: float | None = None) -> bool:
        """Check schedstat CPU runtime; demote back to CFS if > 1.5 s CPU in <= 2.0 s wall time.

        Returns True if the watchdog triggered a demotion.
        """
        if self.promoted_pid is None or self.promoted_starttime is None:
            return False

        t = self._clock() if now is None else now
        pid = self.promoted_pid
        starttime = self.promoted_starttime

        cur_start = read_proc_starttime(pid, proc_root=self.proc_root)
        if cur_start != starttime:
            self._clear_promoted()
            self.state.forget_compositor()
            return False

        run_ns = read_schedstat_run_ns(pid, pid, proc_root=self.proc_root)
        if run_ns is None:
            return False

        # Evaluate CPU burn against ALL retained samples BEFORE pruning old samples.
        # If a runaway SCHED_RR compositor or slow IPC stalls aurora-qos for > 2.0 s,
        # checking sustained burn rate against pre-stall samples catches the runaway
        # instead of blindly pruning the window empty.
        for sample_t, sample_ns in self._samples:
            wall_delta = t - sample_t
            if wall_delta <= 0.0:
                continue
            cpu_delta_s = (run_ns - sample_ns) / 1_000_000_000.0
            if wall_delta <= WATCHDOG_WINDOW_SECONDS:
                exceeded = cpu_delta_s > WATCHDOG_CPU_LIMIT_SECONDS
            else:
                exceeded = (
                    cpu_delta_s > WATCHDOG_CPU_LIMIT_SECONDS
                    and (cpu_delta_s / wall_delta) > WATCHDOG_SUSTAINED_BURN_RATE
                )
            if exceeded:
                print(
                    f"aurora-qos: compositor RT watchdog triggered for pid {pid} "
                    f"({cpu_delta_s:.2f}s CPU in {wall_delta:.2f}s); demoting to CFS for session",
                    file=sys.stderr,
                    flush=True,
                )
                self.demoted_sessions.add((pid, starttime))
                restored = self.restore()
                self.last_gate_reason = (
                    "demoted by runaway watchdog"
                    if restored
                    else "watchdog demotion pending (restore failed)"
                )
                return True

        # Prune samples strictly older than the 2.0 s sliding window after evaluation.
        while self._samples and (t - self._samples[0][0]) > WATCHDOG_WINDOW_SECONDS:
            self._samples.popleft()

        if not self._samples or self._samples[-1][0] < t:
            self._samples.append((t, run_ns))
        return False

    def restore(self) -> bool:
        """Restore compositor back to its saved original CFS attributes (never kills it)."""
        if self.promoted_pid is None or self.promoted_starttime is None:
            return False

        pid = self.promoted_pid
        starttime = self.promoted_starttime
        saved = self.state.compositor

        cur_start = read_proc_starttime(pid, proc_root=self.proc_root)
        if cur_start != starttime:
            self._clear_promoted()
            self.state.forget_compositor()
            return False

        if saved is None:
            return False

        restore_attr = build_restore_sched_attr(saved, include_uclamp=self.syscalls.uclamp_supported)
        try:
            self.syscalls.sched_setattr(pid, restore_attr)
        except OSError as exc:
            if exc.errno == errno.ESRCH:
                self._clear_promoted()
                self.state.forget_compositor()
                return False
            return False

        self._clear_promoted()
        self.state.forget_compositor()
        return True

    def status_dict(self) -> dict:
        return {
            "enabled": self.enabled,
            "promoted_pid": self.promoted_pid,
            "promoted_exe": self.promoted_exe,
            "uclamp_min": self.current_uclamp_min,
            "watchdog_demoted_count": len(self.demoted_sessions),
            "last_gate_reason": self.last_gate_reason,
        }
