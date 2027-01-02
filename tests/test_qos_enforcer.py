import errno
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "power") not in sys.path:
    sys.path.insert(0, str(ROOT / "power"))

from aurora_qos.adapters.base import DesktopSnapshot, WindowInfo
from aurora_qos.config import QosConfig
from aurora_qos.enforcer import (
    QosEnforcer,
    TIER_FOCUSED,
    TIER_HIDDEN,
    TIER_NEUTRAL,
    TIER_SHIELD,
    classify_apps,
    is_tier0_pid,
)
from aurora_qos.inherit import MAX_ROUNDS, lift_inherited_cap
from aurora_qos.power import PowerState
from aurora_qos.state import DEFAULT_IOPRIO_BE, StateStore, read_process_table, recover_state
from aurora_qos.syscalls import (
    IOPRIO_CLASS_BE,
    IOPRIO_CLASS_IDLE,
    IOPRIO_WHO_PROCESS,
    SCHED_BATCH,
    SCHED_DEADLINE,
    SCHED_EXT,
    SCHED_FIFO,
    SCHED_FLAG_RESET_ON_FORK,
    SCHED_FLAG_UTIL_CLAMP,
    SCHED_IDLE,
    SCHED_NORMAL,
    SCHED_RR,
    SchedAttr,
    SyscallOps,
    UCLAMP_RESET,
    ioprio_prio_class,
    ioprio_prio_value,
)
from aurora_qos.topology import CpuCluster, CpuTopology, compute_ecore_uclamp_max


class FakeSyscalls(SyscallOps):
    def __init__(self):
        self.uclamp_supported = True
        self.attrs: dict[int, SchedAttr] = {}
        self.ioprios: dict[int, int] = {}
        self.set_calls: list[tuple[int, SchedAttr]] = []
        self.fail_tids: set[int] = set()

    def init_thread(self, tid: int, policy: int = SCHED_NORMAL, nice: int = 0, prio: int = 0, umin: int = 0, umax: int = 1024, ioprio: int = 0):
        a = SchedAttr()
        a.sched_policy = policy
        a.sched_nice = nice
        a.sched_priority = prio
        a.sched_util_min = umin
        a.sched_util_max = umax
        self.attrs[tid] = a
        self.ioprios[tid] = ioprio

    def sched_getattr(self, tid: int) -> SchedAttr:
        if tid not in self.attrs:
            raise OSError(errno.ESRCH, "No such process")
        return self.attrs[tid].clone()

    def sched_setattr(self, tid: int, attr: SchedAttr) -> None:
        if tid in self.fail_tids:
            raise OSError(errno.EPERM, "Operation not permitted")
        if tid not in self.attrs:
            raise OSError(errno.ESRCH, "No such process")
        cur = self.attrs[tid].clone()
        from aurora_qos.syscalls import (
            SCHED_FLAG_KEEP_PARAMS,
            SCHED_FLAG_KEEP_POLICY,
            SCHED_FLAG_RESET_ON_FORK,
            SCHED_FLAG_UTIL_CLAMP_MAX,
            SCHED_FLAG_UTIL_CLAMP_MIN,
        )

        if not (attr.sched_flags & SCHED_FLAG_KEEP_POLICY):
            cur.sched_policy = attr.sched_policy
            cur.sched_flags = attr.sched_flags & SCHED_FLAG_RESET_ON_FORK
        if not (attr.sched_flags & SCHED_FLAG_KEEP_PARAMS):
            cur.sched_nice = attr.sched_nice
            cur.sched_priority = attr.sched_priority
        if attr.sched_flags & SCHED_FLAG_UTIL_CLAMP_MIN:
            cur.sched_util_min = 0 if attr.sched_util_min == UCLAMP_RESET else attr.sched_util_min
        if attr.sched_flags & SCHED_FLAG_UTIL_CLAMP_MAX:
            cur.sched_util_max = 1024 if attr.sched_util_max == UCLAMP_RESET else attr.sched_util_max
        self.attrs[tid] = cur
        self.set_calls.append((tid, attr.clone()))

    def ioprio_get(self, tid: int, who: int = IOPRIO_WHO_PROCESS) -> int:
        if tid not in self.ioprios:
            raise OSError(errno.ESRCH, "No such process")
        return self.ioprios[tid]

    def ioprio_set(self, tid: int, ioprio: int, who: int = IOPRIO_WHO_PROCESS) -> None:
        if tid in self.fail_tids:
            raise OSError(errno.EPERM, "Operation not permitted")
        self.ioprios[tid] = ioprio


class NoUclampSyscalls(FakeSyscalls):
    """A kernel without CONFIG_UCLAMP_TASK, which the first clamp that is set tells."""

    def sched_getattr(self, tid: int) -> SchedAttr:
        attr = super().sched_getattr(tid)
        attr.sched_util_min = attr.sched_util_max = 0
        return attr

    def sched_setattr(self, tid: int, attr: SchedAttr) -> None:
        super().sched_setattr(tid, attr)
        if attr.sched_flags & SCHED_FLAG_UTIL_CLAMP:
            self.uclamp_supported = False
            self.attrs[tid].sched_util_min, self.attrs[tid].sched_util_max = 0, 1024


def _make_m4_topology() -> CpuTopology:
    ecap = 520
    return CpuTopology(
        clusters=(
            CpuCluster(0, (0, 1, 2, 3), (0, 1, 2, 3), ecap, 2592000),
            CpuCluster(4, (4, 5, 6, 7), (4, 5, 6, 7), 1024, 4512000),
        ),
        cpu_capacities={0: ecap, 1: ecap, 2: ecap, 3: ecap, 4: 1024, 5: 1024, 6: 1024, 7: 1024},
        e_cpus=(0, 1, 2, 3),
        p_cpus=(4, 5, 6, 7),
        other_cpus=(),
        offline_cpus=(),
        e_capacity=ecap,
        p_capacity=1024,
        is_asymmetric=True,
        ecore_uclamp_max=compute_ecore_uclamp_max(ecap),
    )


def _make_fake_proc(
    proc_root: Path,
    pid: int,
    *,
    comm: str,
    starttime: int,
    cgroup_rel: str,
    tids=None,
    uid: int = 1000,
    euid: int | None = None,
    ppid: int = 0,
):
    eff = uid if euid is None else euid
    pdir = proc_root / str(pid)
    pdir.mkdir(parents=True, exist_ok=True)
    (pdir / "comm").write_text(comm + "\n", encoding="utf-8")
    (pdir / "cmdline").write_bytes(comm.encode("utf-8") + b"\x00")
    (pdir / "cgroup").write_text(f"0::{cgroup_rel}\n", encoding="utf-8")
    (pdir / "status").write_text(f"Name:\t{comm}\nUid:\t{uid}\t{eff}\t{eff}\t{eff}\n", encoding="utf-8")
    # /proc/<pid>/stat: pid (comm) state + 18 fields + starttime (field 22 = index 19 after ')')
    stat_fields = ["S", str(ppid)] + ["0"] * 17 + [str(starttime)] + ["0"] * 10
    stat_line = f"{pid} ({comm}) " + " ".join(stat_fields) + "\n"
    (pdir / "stat").write_text(stat_line, encoding="utf-8")
    for tid in (tids or [pid]):
        tdir = pdir / "task" / str(tid)
        tdir.mkdir(parents=True, exist_ok=True)
        # Also populate /proc/<tid>/stat and /proc/<tid>/status for per-tid checks.
        tid_root = proc_root / str(tid)
        tid_root.mkdir(parents=True, exist_ok=True)
        (tid_root / "stat").write_text(f"{tid} ({comm}) " + " ".join(stat_fields) + "\n", encoding="utf-8")
        (tid_root / "status").write_text(f"Name:\t{comm}\nUid:\t{uid}\t{eff}\t{eff}\t{eff}\n", encoding="utf-8")


def _make_app_cgroup(cg_root: Path, rel: str, pids, *, ancestor_mem_low: str = "2147483648", leaf_mem_low: str = "0"):
    parts = [p for p in rel.strip("/").split("/") if p]
    cur = cg_root
    for i, part in enumerate(parts):
        cur = cur / part
        cur.mkdir(parents=True, exist_ok=True)
        if i < len(parts) - 1:
            (cur / "memory.low").write_text(ancestor_mem_low + "\n", encoding="utf-8")
    (cur / "cpu.weight").write_text("100\n", encoding="utf-8")
    (cur / "io.weight").write_text("default 100\n", encoding="utf-8")
    (cur / "cpu.uclamp.min").write_text("0.00\n", encoding="utf-8")
    (cur / "cpu.uclamp.max").write_text("max\n", encoding="utf-8")
    (cur / "memory.low").write_text(leaf_mem_low + "\n", encoding="utf-8")
    (cur / "memory.current").write_text(str(200 * 1024 * 1024) + "\n", encoding="utf-8")
    (cur / "cgroup.procs").write_text("\n".join(str(p) for p in pids) + "\n", encoding="utf-8")
    (cur / "cgroup.threads").write_text("\n".join(str(p) for p in pids) + "\n", encoding="utf-8")
    return cur


class EnforcerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.proc = self.base / "proc"
        self.cg = self.base / "cgroup"
        self.state_path = self.base / "run" / "state.json"
        self.proc.mkdir()
        self.cg.mkdir()
        self.syscalls = FakeSyscalls()
        self.state = StateStore(str(self.state_path))
        self.topo = _make_m4_topology()

    def tearDown(self):
        self.tmp.cleanup()

    def test_four_tier_classification_and_minimum_tier_overlap(self):
        snap = DesktopSnapshot(
            adapter="hyprland",
            compositor_pid=500,
            compositor_name="Hyprland",
            has_visibility=True,
            focused_pid=1001,
            windows=(
                WindowInfo("w1", 1001, "firefox", focused=True, visible=True),
                WindowInfo("w2", 1001, "firefox", focused=False, visible=False),  # overlap -> Tier 1 wins!
                WindowInfo("w3", 1002, "editor", focused=False, visible=True),
                WindowInfo("w4", 1003, "music", focused=False, visible=False),   # audio -> Tier 2 wins!
                WindowInfo("w5", 1004, "chat", focused=False, visible=False),    # hidden -> Tier 3
                WindowInfo("w6", 500, "hyprland", focused=False, visible=False), # compositor -> Tier 0!
            ),
        )
        cls = classify_apps(
            snap,
            active_audio_pids={1003},
            pid_to_cgroup={
                1001: "/sys/fs/cgroup/user.slice/app-firefox.scope",
                1002: "/sys/fs/cgroup/user.slice/app-editor.scope",
                1003: "/sys/fs/cgroup/user.slice/app-music.scope",
                1004: "/sys/fs/cgroup/user.slice/app-chat.scope",
                500: "/sys/fs/cgroup/user.slice/session.slice",
            },
            tier0_check=lambda p: p == 500,
        )
        self.assertEqual(cls.pid_tiers[500], TIER_SHIELD)
        self.assertEqual(cls.pid_tiers[1001], TIER_FOCUSED)
        self.assertEqual(cls.pid_tiers[1002], TIER_NEUTRAL)
        self.assertEqual(cls.pid_tiers[1003], TIER_NEUTRAL)
        self.assertEqual(cls.pid_tiers[1004], TIER_HIDDEN)

    def test_tier1_boost_ancestor_guarded_memory_low_and_power_saver(self):
        rel = "/user.slice/user-1000.slice/app.slice/app-browser.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [1001], ancestor_mem_low="134217728", leaf_mem_low="1048576")
        _make_fake_proc(self.proc, 1001, comm="browser", starttime=111, cgroup_rel=rel)
        self.syscalls.init_thread(1001)

        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
        )
        snap = DesktopSnapshot(
            adapter="hyprland",
            compositor_pid=500,
            compositor_name="Hyprland",
            has_visibility=True,
            focused_pid=1001,
            windows=(WindowInfo("w1", 1001, "browser", focused=True, visible=True),),
        )

        # Balanced on AC: boosted uclamp_min=256, cpu.weight=200, io.weight=default 200, memory.low bounded by ancestor (128 MiB).
        enf.apply(snap, PowerState("balanced", on_ac=True), now=10.0)
        self.assertEqual(self.syscalls.attrs[1001].sched_util_min, 256)
        self.assertEqual((cg_dir / "cpu.weight").read_text().strip(), "200")
        self.assertEqual((cg_dir / "io.weight").read_text().strip(), "default 200")
        self.assertEqual((cg_dir / "memory.low").read_text().strip(), "134217728")

        # Switch to power-saver: Tier-1 uclamp_min drops to 0.
        enf.apply(snap, PowerState("power-saver", on_ac=False), now=11.0)
        self.assertEqual(self.syscalls.attrs[1001].sched_util_min, 0)
        self.assertEqual((cg_dir / "cpu.uclamp.min").read_text().strip(), "0.00")

        # Restore: exact saved original memory.low (1048576) comes back!
        enf.restore_all()
        self.assertEqual((cg_dir / "memory.low").read_text().strip(), "1048576")
        self.assertEqual((cg_dir / "cpu.weight").read_text().strip(), "100")

        # When ancestor memory.low == 0, ancestor guard skips touching leaf memory.low.
        (self.cg / "user.slice" / "user-1000.slice" / "app.slice" / "memory.low").write_text("0\n", encoding="utf-8")
        enf.apply(snap, PowerState("balanced", on_ac=True), now=12.0)
        self.assertEqual((cg_dir / "memory.low").read_text().strip(), "1048576")

    def test_tier3_grace_smart_ecore_cap_terminal_exemption_and_rt_skip(self):
        rel_term = "/user.slice/user-1000.slice/app.slice/app-kitty.scope"
        rel_chat = "/user.slice/user-1000.slice/app.slice/app-chat.scope"
        rel_rt = "/user.slice/user-1000.slice/app.slice/app-daw.scope"
        cg_term = _make_app_cgroup(self.cg, rel_term, [2001])
        cg_chat = _make_app_cgroup(self.cg, rel_chat, [2002])
        cg_rt = _make_app_cgroup(self.cg, rel_rt, [2003, 2004])

        _make_fake_proc(self.proc, 1000, comm="fgapp", starttime=10, cgroup_rel="/user.slice/app.slice")
        _make_fake_proc(self.proc, 2001, comm="kitty", starttime=11, cgroup_rel=rel_term)
        _make_fake_proc(self.proc, 2002, comm="chat", starttime=12, cgroup_rel=rel_chat)
        _make_fake_proc(self.proc, 2003, comm="daw", starttime=13, cgroup_rel=rel_rt, tids=[2003, 2004])
        self.syscalls.init_thread(1000)
        self.syscalls.init_thread(2001)
        self.syscalls.init_thread(2002)
        self.syscalls.init_thread(2003, policy=SCHED_NORMAL)
        self.syscalls.init_thread(2004, policy=SCHED_FIFO, prio=20)  # RT audio worker inside scope!

        fg_busy = [True]
        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: fg_busy[0],
        )
        snap = DesktopSnapshot(
            adapter="hyprland",
            compositor_pid=500,
            compositor_name="Hyprland",
            has_visibility=True,
            focused_pid=1000,
            windows=(
                WindowInfo("w0", 1000, "fgapp", focused=True, visible=True),
                WindowInfo("w1", 2001, "kitty", focused=False, visible=False),
                WindowInfo("w2", 2002, "chat", focused=False, visible=False),
                WindowInfo("w3", 2003, "daw", focused=False, visible=False),
            ),
        )

        # T=0 and T=1.0: still within 1.5 s grace -> NOT demoted yet!
        enf.apply(snap, PowerState("balanced", on_ac=True), now=0.0)
        enf.apply(snap, PowerState("balanced", on_ac=True), now=1.0)
        self.assertEqual(self.syscalls.attrs[2002].sched_policy, SCHED_NORMAL)

        # T=2.0: grace expired, AC + foreground_busy=True:
        enf.apply(snap, PowerState("balanced", on_ac=True), now=2.0)
        # Chat demoted with E-core uclamp_max cap.
        self.assertEqual(self.syscalls.attrs[2002].sched_policy, SCHED_BATCH)
        self.assertGreaterEqual(self.syscalls.attrs[2002].sched_nice, 10)
        self.assertEqual(ioprio_prio_class(self.syscalls.ioprios[2002]), IOPRIO_CLASS_IDLE)
        self.assertEqual(self.syscalls.attrs[2002].sched_util_max, self.topo.ecore_uclamp_max)
        self.assertEqual((cg_chat / "cpu.weight").read_text().strip(), "20")
        self.assertEqual((cg_chat / "io.weight").read_text().strip(), "default 20")
        self.assertNotEqual((cg_chat / "cpu.uclamp.max").read_text().strip(), "max")

        # Terminal (kitty) is AC-exempt from E-core uclamp_max cap!
        self.assertEqual(self.syscalls.attrs[2001].sched_policy, SCHED_BATCH)
        self.assertEqual(self.syscalls.attrs[2001].sched_util_max, 1024)
        self.assertEqual((cg_term / "cpu.uclamp.max").read_text().strip(), "max")

        # DAW scope has an RT thread (2004): RT thread untouched AND scope cpu.uclamp.max skipped!
        self.assertEqual(self.syscalls.attrs[2004].sched_policy, SCHED_FIFO)
        self.assertEqual(self.syscalls.attrs[2004].sched_priority, 20)
        self.assertEqual((cg_rt / "cpu.uclamp.max").read_text().strip(), "max")

        # On battery, hidden terminal IS E-core capped!
        enf.apply(snap, PowerState("balanced", on_ac=False), now=3.0)
        self.assertEqual(self.syscalls.attrs[2001].sched_util_max, self.topo.ecore_uclamp_max)

        # On AC with foreground IDLE, chat lifts E-core cap (work-conserving!).
        fg_busy[0] = False
        enf.apply(snap, PowerState("balanced", on_ac=True), now=4.0)
        self.assertEqual(self.syscalls.attrs[2002].sched_util_max, 1024)
        self.assertEqual((cg_chat / "cpu.uclamp.max").read_text().strip(), "max")

        # Fast promotion (< 5 ms) when chat becomes focused!
        snap_promote = DesktopSnapshot(
            adapter="hyprland",
            compositor_pid=500,
            compositor_name="Hyprland",
            has_visibility=True,
            focused_pid=2002,
            windows=(WindowInfo("w2", 2002, "chat", focused=True, visible=True),),
        )
        t0 = time.monotonic()
        summary = enf.apply(snap_promote, PowerState("balanced", on_ac=True), now=5.0)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        self.assertLess(elapsed_ms, 50.0)  # generous CI bound; summary.last_promotion_ms < 5 ms
        self.assertLess(summary.last_promotion_ms, 5.0)
        self.assertEqual(self.syscalls.attrs[2002].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[2002].sched_nice, 0)
        self.assertEqual(self.syscalls.attrs[2002].sched_util_min, 256)

    def test_grace_that_expires_during_a_pass_is_still_due(self):
        for pid in (2001, 2002):
            _make_fake_proc(self.proc, pid, comm="app", starttime=pid, cgroup_rel="/user.slice/app.slice")
            self.syscalls.init_thread(pid)
        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: False,
        )

        def hide(*pids: int, now: float) -> None:
            windows = tuple(WindowInfo(str(pid), pid, "app", focused=False, visible=False) for pid in pids)
            enf.apply(DesktopSnapshot("kwin", None, "kwin_wayland", windows, has_visibility=True), PowerState(), now=now)

        self.assertIsNone(enf.next_grace_deadline(now=9.0))
        hide(2001, now=10.0)
        hide(2001, 2002, now=10.25)
        self.assertEqual(enf.next_grace_deadline(now=10.5), 1.0)
        self.assertEqual(enf.next_grace_deadline(now=11.5), 0.0)

        # This pass slows the first app down and takes until the time of the second one is over, too.
        hide(2001, 2002, now=11.5)
        self.assertEqual([self.syscalls.attrs[pid].sched_policy for pid in (2001, 2002)], [SCHED_BATCH, SCHED_NORMAL])
        self.assertEqual(enf.next_grace_deadline(now=11.625), 0.125)
        self.assertEqual(enf.next_grace_deadline(now=12.0), 0.0)

        hide(2001, 2002, now=12.0)
        self.assertEqual(self.syscalls.attrs[2002].sched_policy, SCHED_BATCH)
        self.assertIsNone(enf.next_grace_deadline(now=12.0))

    def test_live_sched_getattr_recheck_skips_protected_policies(self):
        _make_fake_proc(
            self.proc,
            3001,
            comm="app",
            starttime=55,
            cgroup_rel="/user.slice/user-1000.slice/app.slice",
            tids=[3001, 3002, 3003, 3004, 3005],
        )
        self.syscalls.init_thread(3001, policy=SCHED_FIFO, prio=10)
        self.syscalls.init_thread(3002, policy=SCHED_RR, prio=5)
        self.syscalls.init_thread(3003, policy=SCHED_DEADLINE)
        self.syscalls.init_thread(3004, policy=SCHED_IDLE)
        self.syscalls.init_thread(3005, policy=SCHED_EXT)

        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        snap = DesktopSnapshot(
            adapter="sway",
            compositor_pid=500,
            compositor_name="sway",
            has_visibility=True,
            windows=(WindowInfo("w1", 3001, "app", focused=False, visible=False),),
        )
        enf.apply(snap, PowerState("balanced", on_ac=False), now=0.0)
        enf.apply(snap, PowerState("balanced", on_ac=False), now=2.0)
        self.assertEqual(self.syscalls.set_calls, [])
        self.assertEqual(self.syscalls.attrs[3005].sched_policy, SCHED_EXT)

    def test_thread_inheritance_cleanup_in_tier3_tier1_and_power_saver(self):
        rel = "/user.slice/user-1000.slice/app.slice/app-worker.scope"
        _make_app_cgroup(self.cg, rel, [6100])
        _make_fake_proc(self.proc, 6000, comm="fgapp", starttime=50, cgroup_rel="/user.slice/user-1000.slice/app.slice")
        _make_fake_proc(self.proc, 6100, comm="worker", starttime=51, cgroup_rel=rel, tids=[6100])
        self.syscalls.init_thread(6000, policy=SCHED_NORMAL, ioprio=DEFAULT_IOPRIO_BE)
        self.syscalls.init_thread(6100, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        snap_hidden = DesktopSnapshot(
            adapter="hyprland",
            compositor_pid=500,
            compositor_name="Hyprland",
            has_visibility=True,
            focused_pid=6000,
            windows=(
                WindowInfo("w0", 6000, "fgapp", focused=True, visible=True),
                WindowInfo("w1", 6100, "worker", focused=False, visible=False),
            ),
        )

        # Demote 6100 to Tier 3.
        enf.apply(snap_hidden, PowerState("balanced", on_ac=True), now=0.0)
        enf.apply(snap_hidden, PowerState("balanced", on_ac=True), now=2.0)
        self.assertEqual(self.syscalls.attrs[6100].sched_policy, SCHED_BATCH)

        # Thread 6101 spawns while 6100 is demoted -> Linux inherits SCHED_BATCH, nice=10, IDLE ioprio, ecore cap!
        _make_fake_proc(self.proc, 6100, comm="worker", starttime=51, cgroup_rel=rel, tids=[6100, 6101])
        self.syscalls.init_thread(
            6101,
            policy=SCHED_BATCH,
            nice=10,
            umax=self.topo.ecore_uclamp_max,
            ioprio=ioprio_prio_value(IOPRIO_CLASS_IDLE, 0),
        )
        # Reconcile tick in Tier 3 MUST scan /proc/6100/task and seed 6101 from 6100's clean baseline!
        enf.apply(snap_hidden, PowerState("balanced", on_ac=True), now=2.5)
        self.assertIn("6101", self.state.threads)
        self.assertEqual(self.state.threads["6101"]["policy"], SCHED_NORMAL)
        self.assertEqual(self.state.threads["6101"]["nice"], 0)
        self.assertEqual(self.state.threads["6101"]["ioprio"], DEFAULT_IOPRIO_BE)

        # Thread 6102 spawns right before focus promotion (never seen during Tier 3 -> unrecorded!).
        _make_fake_proc(self.proc, 6100, comm="worker", starttime=51, cgroup_rel=rel, tids=[6100, 6101, 6102])
        self.syscalls.init_thread(
            6102,
            policy=SCHED_BATCH,
            nice=10,
            umax=self.topo.ecore_uclamp_max,
            ioprio=ioprio_prio_value(IOPRIO_CLASS_IDLE, 0),
        )

        # Promote 6100 to Tier 1 in power-saver (uclamp_min == 0): ALL threads (6100, 6101, 6102) MUST reset cleanly!
        snap_focus = DesktopSnapshot(
            adapter="hyprland",
            compositor_pid=500,
            compositor_name="Hyprland",
            has_visibility=True,
            focused_pid=6100,
            windows=(WindowInfo("w1", 6100, "worker", focused=True, visible=True),),
        )
        enf.apply(snap_focus, PowerState("power-saver", on_ac=False), now=3.0)
        for tid in (6100, 6101, 6102):
            self.assertEqual(self.syscalls.attrs[tid].sched_policy, SCHED_NORMAL, tid)
            self.assertEqual(self.syscalls.attrs[tid].sched_nice, 0, tid)
            self.assertEqual(self.syscalls.attrs[tid].sched_util_min, 0, tid)
            self.assertEqual(self.syscalls.attrs[tid].sched_util_max, 1024, tid)
            self.assertEqual(ioprio_prio_class(self.syscalls.ioprios[tid]), IOPRIO_CLASS_BE, tid)

        # Now boost 6100 on AC (uclamp_min=256), spawn thread 6103 (inherits uclamp_min=256),
        # reconcile Tier 1, then spawn 6104 right before switching to power-saver -> both must reset to 0!
        enf.apply(snap_focus, PowerState("balanced", on_ac=True), now=4.0)
        self.assertEqual(self.syscalls.attrs[6100].sched_util_min, 256)

        _make_fake_proc(self.proc, 6100, comm="worker", starttime=51, cgroup_rel=rel, tids=[6100, 6101, 6102, 6103])
        self.syscalls.init_thread(6103, policy=SCHED_NORMAL, umin=256, ioprio=DEFAULT_IOPRIO_BE)
        enf.apply(snap_focus, PowerState("balanced", on_ac=True), now=4.5)
        self.assertIn("6103", self.state.threads)
        self.assertEqual(self.state.threads["6103"]["uclamp_min"], 0)

        _make_fake_proc(self.proc, 6100, comm="worker", starttime=51, cgroup_rel=rel, tids=[6100, 6101, 6102, 6103, 6104])
        self.syscalls.init_thread(6104, policy=SCHED_NORMAL, umin=256, ioprio=DEFAULT_IOPRIO_BE)
        enf.apply(snap_focus, PowerState("power-saver", on_ac=False), now=5.0)
        self.assertEqual(self.syscalls.attrs[6103].sched_util_min, 0)
        self.assertEqual(self.syscalls.attrs[6104].sched_util_min, 0)

    def _hidden_app_with_children(self, game_nice=10):
        """App 100 was hidden at tick 2000 and has started programs since then. It is tick 3000 now."""
        ticks = [2000]
        idle = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)
        app_cg = "user.slice/user-1000.slice/app.slice/app-term-1.scope"
        own_cg = "user.slice/user-1000.slice/app.slice/app-game-2.scope"
        _make_app_cgroup(self.cg, app_cg, [100])
        _make_app_cgroup(self.cg, own_cg, [])
        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            demotion_grace_seconds=0.0,
            foreground_busy_fn=lambda _pids: False,
            session_uid=1000,
            boot_ticks_fn=lambda: ticks[0],
        )

        def start(pid, starttime, ppid, cgroup=app_cg, tids=None, nice=None):
            _make_fake_proc(
                self.proc, pid, comm=f"p{pid}", starttime=starttime, cgroup_rel="/" + cgroup, tids=tids, ppid=ppid
            )
            procs = self.cg / cgroup / "cgroup.procs"
            procs.write_text(procs.read_text() + f"{pid}\n", encoding="utf-8")
            for tid in tids or [pid]:
                self.syscalls.init_thread(tid, ioprio=DEFAULT_IOPRIO_BE)
                if nice is not None:
                    self.syscalls.init_thread(tid, policy=SCHED_BATCH, nice=nice, umax=520, ioprio=idle)

        start(100, 1000, 1)
        # The user asked for these values before the app was hidden.
        start(103, 1500, 100, nice=10)
        enf.apply(self._windows(app=False), PowerState(on_ac=False), now=1.0)
        self.assertEqual(self.syscalls.attrs[100].sched_policy, SCHED_BATCH)

        start(101, 2500, 100, tids=[101, 201], nice=10)
        start(102, 2500, 101, nice=15)
        # Detached from the app, only the cgroup still tells where it comes from.
        start(104, 2600, 1, nice=10)
        # Moved to a scope of its own by the launcher, with a helper process.
        start(110, 2700, 100, cgroup=own_cg, nice=game_nice)
        start(111, 2700, 110, cgroup=own_cg, nice=game_nice)
        ticks[0] = 3000
        return enf

    @staticmethod
    def _windows(app, game=None, focused=None):
        windows = [WindowInfo("1", 100, "term", focused=focused == 100, visible=app)]
        if game is not None:
            windows.append(WindowInfo("2", 110, "game", focused=focused == 110, visible=game))
        return DesktopSnapshot("test", 10, "Hyprland", tuple(windows), has_visibility=True)

    def _assert_braked(self, *tids):
        for tid in tids:
            self.assertEqual(self.syscalls.attrs[tid].sched_policy, SCHED_BATCH, tid)
            self.assertEqual(ioprio_prio_class(self.syscalls.ioprios[tid]), IOPRIO_CLASS_IDLE, tid)

    def _assert_released(self, *tids, nice=0):
        for tid in tids:
            attr = self.syscalls.attrs[tid]
            self.assertEqual(attr.sched_policy, SCHED_NORMAL, tid)
            self.assertEqual(attr.sched_nice, nice, tid)
            self.assertEqual(attr.sched_util_max, 1024, tid)
            self.assertEqual(self.syscalls.ioprios[tid], DEFAULT_IOPRIO_BE, tid)

    def test_programs_started_by_a_hidden_app_lose_the_brake_with_it(self):
        on_battery = PowerState(on_ac=False)
        shown = {
            "visible": lambda enf: enf.apply(self._windows(app=True), on_battery, now=2.0),
            "focused": lambda enf: enf.apply(self._windows(app=True, focused=100), on_battery, now=2.0),
            "window closed": lambda enf: enf.apply(
                DesktopSnapshot("test", 10, "Hyprland", (), has_visibility=True), on_battery, now=2.0
            ),
            "service stopped": lambda enf: enf.restore_all(),
        }
        for how, show in shown.items():
            with self.subTest(how):
                self.tearDown()
                self.setUp()
                enf = self._hidden_app_with_children()
                self._assert_braked(101, 201, 102, 104, 110, 111)
                show(enf)
                self._assert_released(101, 201, 104, 110, 111)
                # What a program added itself stays.
                self._assert_released(102, nice=5)
                self._assert_braked(103)
                self.assertEqual(self.state.brakes, {})

    def test_programs_started_by_a_hidden_app_are_released_by_recover(self):
        enf = self._hidden_app_with_children()
        self.state.flush(force=True)
        del enf
        result = recover_state(
            self.state.path, syscalls=self.syscalls, proc_root=str(self.proc), cgroup_root=str(self.cg)
        )
        self.assertTrue(result.clean, result.errors)
        self.assertEqual(result.errors, [])
        self._assert_released(100, 101, 201, 104, 110, 111)
        self._assert_released(102, nice=5)
        self._assert_braked(103)
        self.assertFalse(os.path.exists(self.state.path))

    def test_program_with_its_own_window_is_judged_by_that_window(self):
        on_battery = PowerState(on_ac=False)
        enf = self._hidden_app_with_children()

        # Its window is visible while the app that started it stays hidden.
        enf.apply(self._windows(app=False, game=True), on_battery, now=2.0)
        self._assert_released(110, 111)
        self._assert_braked(100, 101, 104)

        # Hidden on its own account it keeps the brake when the app comes back. Its helper
        # process was started before that, with the brake of the app.
        for game_nice in (10, 15):
            with self.subTest(game_nice=game_nice):
                self.tearDown()
                self.setUp()
                enf = self._hidden_app_with_children(game_nice)
                enf.apply(self._windows(app=False, game=False), on_battery, now=2.0)
                enf.apply(self._windows(app=True, game=False), on_battery, now=3.0)
                self._assert_released(100, 101, 104)
                self._assert_braked(110, 111)
                enf.apply(self._windows(app=True, game=True), on_battery, now=4.0)
                self._assert_released(110, 111, nice=game_nice - 10)

    def test_focused_program_started_by_a_hidden_app_gets_its_own_values_back(self):
        for power in (PowerState("performance", on_ac=True), PowerState("power-saver", on_ac=False)):
            for game_nice in (10, 15):
                with self.subTest(profile=power.profile, game_nice=game_nice):
                    self.tearDown()
                    self.setUp()
                    enf = self._hidden_app_with_children(game_nice)
                    enf.apply(self._windows(app=False, game=True, focused=110), power, now=2.0)
                    self._assert_released(110, 111, nice=game_nice - 10)
                    self._assert_braked(100, 101, 104)
                    # The values recorded for the time after the boost are its own, too.
                    enf.apply(self._windows(app=False, game=True), power, now=3.0)
                    self._assert_released(110, 111, nice=game_nice - 10)
                    self.assertEqual(self.syscalls.attrs[110].sched_util_min, 0)
                    self._assert_braked(100, 101, 104)

    def test_recover_survives_damaged_brake_records(self):
        self._hidden_app_with_children()
        # Members of a cgroup outside the cgroup tree are nobody's business.
        outside = Path(self.tmp.name) / "outside"
        outside.mkdir()
        (outside / "cgroup.procs").write_text("103\n", encoding="utf-8")
        (self.cg / "link").symlink_to(outside)
        good = self.state.brakes.pop("100")
        self.state.brakes = {
            "1": "text",
            "2": {},
            "x": good,
            "4": {**good, "cgroup": 5},
            "5": {**good, "cgroup": str(outside), "since": 0},
            "6": {**good, "cgroup": str(self.cg / "link"), "since": 0},
            "7": {**good, "cgroup": str(self.cg), "since": 0},
            "0": good,
            "-100": good,
            "10": {**good, "uid": 0},
            "11": {name: value for name, value in good.items() if name != "uid"},
            "12": {**good, "start": None},
            "100": good,
        }
        self.state.threads["9"] = "text"
        # A damaged record of a thread is dropped as well, and the others are restored.
        _make_fake_proc(self.proc, 300, comm="p300", starttime=1000, cgroup_rel="/x", tids=[300, 301, 302, 303])
        good = {**self.state.threads["100"], "pid": 300, "starttime": 1000}
        damage = {300: {"policy": None}, 301: {"ioprio": "x"}, 302: {"starttime": []}, 303: {"nice": {}}}
        for tid, wrong in damage.items():
            self.syscalls.init_thread(tid, policy=SCHED_BATCH, nice=10, ioprio=ioprio_prio_value(IOPRIO_CLASS_IDLE, 0))
            self.state.threads[str(tid)] = {**good, "tid": tid, **wrong}
        self.state.threads = dict(sorted(self.state.threads.items(), reverse=True))
        self.state.flush(force=True)
        result = recover_state(
            self.state.path, syscalls=self.syscalls, proc_root=str(self.proc), cgroup_root=str(self.cg)
        )
        self._assert_released(100, 101, 201, 104, 110, 111)
        self._assert_braked(103)
        self.assertEqual(len(result.errors), 11, result.errors)
        self.assertFalse(os.path.exists(self.state.path))

    def test_strict_uid_and_cgroup_ownership_rejects_root_and_foreign_users(self):
        rel_user = "/user.slice/user-1000.slice/app.slice/app-ok.scope"
        rel_root = "/user.slice/user-0.slice/app.slice/app-ssh.scope"
        rel_other = "/user.slice/user-1001.slice/app.slice/app-other.scope"
        cg_user = _make_app_cgroup(self.cg, rel_user, [7001])
        cg_root = _make_app_cgroup(self.cg, rel_root, [7002])
        cg_other = _make_app_cgroup(self.cg, rel_other, [7003])

        _make_fake_proc(self.proc, 7001, comm="okapp", starttime=10, cgroup_rel=rel_user, uid=1000)
        _make_fake_proc(self.proc, 7002, comm="rootapp", starttime=11, cgroup_rel=rel_root, uid=0)
        _make_fake_proc(self.proc, 7003, comm="otherapp", starttime=12, cgroup_rel=rel_other, uid=1001)
        _make_fake_proc(self.proc, 7004, comm="suidapp", starttime=13, cgroup_rel=rel_user, uid=1000, euid=0)

        for pid in (7001, 7002, 7003, 7004):
            self.syscalls.init_thread(pid, policy=SCHED_NORMAL)

        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        snap = DesktopSnapshot(
            adapter="hyprland",
            compositor_pid=500,
            compositor_name="Hyprland",
            has_visibility=True,
            focused_pid=7002,  # spoofed root focused_pid!
            active_cgroups=(str(cg_root), str(cg_other)),  # spoofed foreign cgroups!
            windows=(
                WindowInfo("w1", 7001, "okapp", focused=False, visible=False),
                WindowInfo("w2", 7002, "rootapp", focused=False, visible=False),
                WindowInfo("w3", 7003, "otherapp", focused=False, visible=False),
                WindowInfo("w4", 7004, "suidapp", focused=False, visible=False),
            ),
        )

        enf.apply(snap, PowerState("balanced", on_ac=True), active_audio_pids={7002, 7003}, now=0.0)
        enf.apply(snap, PowerState("balanced", on_ac=True), active_audio_pids={7002, 7003}, now=2.0)

        # Legitimate user-1000 PID/cgroup was demoted.
        self.assertEqual(self.syscalls.attrs[7001].sched_policy, SCHED_BATCH)
        self.assertEqual((cg_user / "cpu.weight").read_text().strip(), "20")

        # Spoofed root (7002), other user (7003), and setuid-root (7004) MUST be completely untouched!
        for bad_pid in (7002, 7003, 7004):
            self.assertEqual(self.syscalls.attrs[bad_pid].sched_policy, SCHED_NORMAL, bad_pid)
            self.assertEqual(self.syscalls.attrs[bad_pid].sched_util_min, 0, bad_pid)
        self.assertEqual((cg_root / "cpu.weight").read_text().strip(), "100")
        self.assertEqual((cg_other / "cpu.weight").read_text().strip(), "100")

    def test_15_char_truncated_comm_shielded_as_tier0(self):
        for comm in ("xdg-desktop-por", "gdm-wayland-ses", "dbus-broker-lau", "aurora-power-bu"):
            self.assertTrue(is_tier0_pid(12345, comm=comm), comm)

    def test_multiline_io_weight_capture_and_restore(self):
        rel = "/user.slice/user-1000.slice/app.slice/app-io.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [7100])
        (cg_dir / "io.weight").write_text("default 100\n259:0 50\n", encoding="utf-8")
        _make_fake_proc(self.proc, 7100, comm="ioapp", starttime=70, cgroup_rel=rel, uid=1000)
        self.syscalls.init_thread(7100)

        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            session_uid=1000,
        )
        snap = DesktopSnapshot(
            adapter="hyprland",
            compositor_pid=500,
            compositor_name="Hyprland",
            has_visibility=True,
            focused_pid=7100,
            windows=(WindowInfo("w1", 7100, "ioapp", focused=True, visible=True),),
        )
        enf.apply(snap, PowerState("balanced", on_ac=True), now=1.0)
        self.assertEqual(self.state.get_cgroup_original(str(cg_dir), "io.weight"), "default 100")
        self.assertEqual((cg_dir / "io.weight").read_text().strip(), "default 200")

        enf.restore_all()
        self.assertEqual((cg_dir / "io.weight").read_text().strip(), "default 100")

    def test_state_persistence_recover_starttime_reuse_and_retention(self):
        rel = "/user.slice/user-1000.slice/app.slice/app-chat.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [4001])
        _make_fake_proc(self.proc, 4001, comm="chat", starttime=700, cgroup_rel=rel)
        _make_fake_proc(self.proc, 4002, comm="reused", starttime=999, cgroup_rel=rel)
        _make_fake_proc(self.proc, 4003, comm="failme", starttime=800, cgroup_rel=rel)

        self.syscalls.init_thread(4001, policy=SCHED_BATCH, nice=12, umax=400)
        self.syscalls.init_thread(4002, policy=SCHED_FIFO, prio=15)  # reused PID must NOT be touched!
        self.syscalls.init_thread(4003, policy=SCHED_BATCH, nice=12)

        orig_normal = SchedAttr()
        orig_normal.sched_policy = SCHED_NORMAL
        orig_normal.sched_nice = 0
        orig_normal.sched_util_min = 0
        orig_normal.sched_util_max = 1024

        self.state.record_thread(4001, 4001, starttime=700, attr=orig_normal, ioprio=0)
        self.state.record_thread(4002, 4002, starttime=555, attr=orig_normal, ioprio=0)  # stale starttime!
        self.state.record_thread(4003, 4003, starttime=800, attr=orig_normal, ioprio=0)
        self.state.record_cgroup_attr(str(cg_dir), "cpu.weight", "100")
        (cg_dir / "cpu.weight").write_text("20\n", encoding="utf-8")

        self.assertTrue(self.state.flush())
        self.assertFalse(self.state.flush())  # dirty-tracked no-op
        mode = stat.S_IMODE(os.stat(self.state_path).st_mode)
        self.assertEqual(mode, 0o600)

        # Fail restore on 4003 -> must retain 4003 in state.json while restoring 4001 and skipping reused 4002!
        self.syscalls.fail_tids.add(4003)
        res = recover_state(
            str(self.state_path),
            syscalls=self.syscalls,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
        )
        self.assertEqual(res.restored_threads, 1)
        self.assertEqual(res.skipped_reused_threads, 1)
        self.assertEqual(res.retained_threads, 1)
        self.assertFalse(res.clean)
        self.assertEqual(self.syscalls.attrs[4001].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[4002].sched_policy, SCHED_FIFO)  # untouched!
        self.assertEqual((cg_dir / "cpu.weight").read_text().strip(), "100")
        self.assertTrue(self.state_path.exists())

        # Clear failure -> second --recover finishes cleanly and removes state.json.
        self.syscalls.fail_tids.clear()
        res2 = recover_state(
            str(self.state_path),
            syscalls=self.syscalls,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
        )
        self.assertTrue(res2.clean)
        self.assertEqual(res2.restored_threads, 1)
        self.assertFalse(self.state_path.exists())

    def test_background_slice_ecore_cap_opt_in_and_guards(self):
        bg_rel = "/user.slice/user-1000.slice/user@1000.service/background.slice"
        bg_dir = _make_app_cgroup(self.cg, bg_rel, [5001])
        _make_fake_proc(self.proc, 5001, comm="indexer", starttime=300, cgroup_rel=bg_rel)
        self.syscalls.init_thread(5001, policy=SCHED_NORMAL)

        # Default config (background_slice_ecore_cap=False): untouched.
        enf_off = QosEnforcer(
            QosConfig(background_slice_ecore_cap=False),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
        )
        self.assertFalse(enf_off.enforce_background_slice(str(bg_dir)))
        self.assertEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")

        # Enabled: clean background.slice gets E-core cap.
        enf_on = QosEnforcer(
            QosConfig(background_slice_ecore_cap=True),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
        )
        self.assertTrue(enf_on.enforce_background_slice(str(bg_dir)))
        self.assertNotEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")

        # If a member PID becomes an active audio PID, cap is lifted immediately!
        self.assertFalse(enf_on.enforce_background_slice(str(bg_dir), active_audio_pids={5001}))
        self.assertEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")

        # Re-cap, then verify a portal/Tier-0 PID inside background.slice lifts cap!
        self.assertTrue(enf_on.enforce_background_slice(str(bg_dir)))
        _make_fake_proc(self.proc, 5002, comm="xdg-desktop-portal-gtk", starttime=301, cgroup_rel=bg_rel)
        self.syscalls.init_thread(5002, policy=SCHED_NORMAL)
        (bg_dir / "cgroup.procs").write_text("5001\n5002\n", encoding="utf-8")
        (bg_dir / "cgroup.threads").write_text("5001\n5002\n", encoding="utf-8")
        self.assertFalse(enf_on.enforce_background_slice(str(bg_dir)))
        self.assertEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")

        # Replace portal with an RT thread -> still refuses to cap!
        (self.proc / "5002" / "comm").write_text("worker\n", encoding="utf-8")
        self.syscalls.init_thread(5002, policy=SCHED_RR, prio=5)
        self.assertFalse(enf_on.enforce_background_slice(str(bg_dir)))
        self.assertEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")

    def test_background_slice_and_rt_member_traverse_cgroup_v2_subtrees(self):
        # Under cgroup v2 no-internal-process rule, background.slice/cgroup.procs & cgroup.threads
        # are EMPTY while real processes live in descendant .service/.scope subtrees.
        bg_rel = "/user.slice/user-1000.slice/user@1000.service/background.slice"
        bg_dir = _make_app_cgroup(self.cg, bg_rel, [])
        (bg_dir / "cgroup.procs").write_text("", encoding="utf-8")
        (bg_dir / "cgroup.threads").write_text("", encoding="utf-8")

        svc_clean = _make_app_cgroup(self.cg, f"{bg_rel}/indexer.service", [5101])
        _make_fake_proc(self.proc, 5101, comm="indexer", starttime=400, cgroup_rel=f"{bg_rel}/indexer.service", uid=1000)
        self.syscalls.init_thread(5101, policy=SCHED_NORMAL)

        enf = QosEnforcer(
            QosConfig(background_slice_ecore_cap=True),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            session_uid=1000,
        )

        # Clean descendant service -> background.slice capped!
        self.assertTrue(enf.enforce_background_slice(str(bg_dir)))
        self.assertNotEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")

        # 1. Active audio PID inside descendant service -> cap lifted!
        self.assertFalse(enf.enforce_background_slice(str(bg_dir), active_audio_pids={5101}))
        self.assertEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")

        # 2. Tier-0 PID inside descendant service -> refuses/lifts cap!
        self.assertTrue(enf.enforce_background_slice(str(bg_dir)))
        svc_portal = _make_app_cgroup(self.cg, f"{bg_rel}/portal.service", [5102])
        _make_fake_proc(self.proc, 5102, comm="xdg-desktop-por", starttime=401, cgroup_rel=f"{bg_rel}/portal.service", uid=1000)
        self.syscalls.init_thread(5102, policy=SCHED_NORMAL)
        self.assertFalse(enf.enforce_background_slice(str(bg_dir)))
        self.assertEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")

        # 3. Foreign/root UID PID inside descendant scope -> refuses/lifts cap!
        (svc_portal / "cgroup.procs").write_text("", encoding="utf-8")
        (svc_portal / "cgroup.threads").write_text("", encoding="utf-8")
        self.assertTrue(enf.enforce_background_slice(str(bg_dir)))
        svc_foreign = _make_app_cgroup(self.cg, f"{bg_rel}/foreign.scope", [5103])
        _make_fake_proc(self.proc, 5103, comm="helper", starttime=402, cgroup_rel=f"{bg_rel}/foreign.scope", uid=0)
        self.syscalls.init_thread(5103, policy=SCHED_NORMAL)
        self.assertFalse(enf.enforce_background_slice(str(bg_dir)))
        self.assertEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")

        # 4. RT thread inside deeply nested descendant cgroup -> _cgroup_has_rt_member detects and lifts cap!
        (svc_foreign / "cgroup.procs").write_text("", encoding="utf-8")
        (svc_foreign / "cgroup.threads").write_text("", encoding="utf-8")
        self.assertTrue(enf.enforce_background_slice(str(bg_dir)))
        nested_rt = _make_app_cgroup(self.cg, f"{bg_rel}/nested.slice/rt-worker.service", [5104])
        _make_fake_proc(self.proc, 5104, comm="worker", starttime=403, cgroup_rel=f"{bg_rel}/nested.slice/rt-worker.service", tids=[5104, 5105], uid=1000)
        (nested_rt / "cgroup.threads").write_text("5104\n5105\n", encoding="utf-8")
        self.syscalls.init_thread(5104, policy=SCHED_NORMAL)
        self.syscalls.init_thread(5105, policy=SCHED_RR, prio=5)
        self.assertTrue(enf._cgroup_has_rt_member(str(bg_dir)))
        self.assertFalse(enf.enforce_background_slice(str(bg_dir)))
        self.assertEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")

        # 5. Symlinked subdirectory inside background.slice is NOT followed (followlinks=False)!
        (nested_rt / "cgroup.procs").write_text("", encoding="utf-8")
        (nested_rt / "cgroup.threads").write_text("", encoding="utf-8")
        outside_rt = _make_app_cgroup(self.cg, "/user.slice/user-1000.slice/outside-rt.scope", [5105])
        os.symlink(str(outside_rt), bg_dir / "evil-link.scope")
        self.assertFalse(enf._cgroup_has_rt_member(str(bg_dir)))
        self.assertTrue(enf.enforce_background_slice(str(bg_dir)))
        self.assertEqual(svc_clean.name, "indexer.service")

    def test_power_supply_ac_detection(self):
        from aurora_qos.power import read_power_supply_on_ac

        ps = self.base / "power_supply"
        ps.mkdir()
        # Desktop (no battery): on_ac is True.
        self.assertTrue(read_power_supply_on_ac(str(ps)))

        # Wireless mouse battery (scope=Device) does not count as laptop battery.
        mouse = ps / "hid-mouse"
        mouse.mkdir()
        (mouse / "type").write_text("Battery\n", encoding="utf-8")
        (mouse / "scope").write_text("Device\n", encoding="utf-8")
        self.assertTrue(read_power_supply_on_ac(str(ps)))

        # System battery + offline USB-PD adapter -> on battery (False).
        bat = ps / "macsmc-battery"
        bat.mkdir()
        (bat / "type").write_text("Battery\n", encoding="utf-8")
        ac = ps / "macsmc-ac"
        ac.mkdir()
        (ac / "type").write_text("Mains\n", encoding="utf-8")
        (ac / "online").write_text("0\n", encoding="utf-8")
        self.assertFalse(read_power_supply_on_ac(str(ps)))

        # Plug in AC -> True.
        (ac / "online").write_text("1\n", encoding="utf-8")
        self.assertTrue(read_power_supply_on_ac(str(ps)))

    def test_sysfs_platform_profile_avoids_busctl_fork(self):
        from unittest import mock
        from aurora_qos import power as power_mod

        pp_dir = self.base / "platform-profile" / "platform-profile-0"
        pp_dir.mkdir(parents=True)
        prof_file = pp_dir / "profile"

        prof_file.write_text("low-power\n", encoding="utf-8")
        self.assertEqual(
            power_mod.read_sysfs_platform_profile(
                profile_glob=str(self.base / "platform-profile" / "*" / "profile"),
                acpi_path=str(self.base / "no-acpi"),
            ),
            "power-saver",
        )
        prof_file.write_text("performance\n", encoding="utf-8")
        self.assertEqual(
            power_mod.read_sysfs_platform_profile(
                profile_glob=str(self.base / "platform-profile" / "*" / "profile"),
                acpi_path=str(self.base / "no-acpi"),
            ),
            "performance",
        )
        with (
            mock.patch.object(power_mod, "PLATFORM_PROFILE_GLOB", str(self.base / "platform-profile" / "*" / "profile")),
            mock.patch.object(power_mod, "ACPI_PLATFORM_PROFILE", str(self.base / "no-acpi")),
            mock.patch.object(power_mod.subprocess, "run", side_effect=AssertionError("must not fork busctl")),
        ):
            self.assertEqual(power_mod.read_active_profile(), "performance")

    def test_daemon_status_skips_unchanged_writes_and_watchdog_skips_snapshot(self):
        from aurora_qos.adapters.base import CompositorAdapter, DesktopSnapshot
        from aurora_qos.daemon import QosDaemon, UserSession
        from aurora_qos.power import PowerMonitor

        class _CountingAdapter(CompositorAdapter):
            name = "fake"
            has_visibility = True

            def __init__(self):
                self.snapshots = 0

            def connect(self) -> bool:
                return True

            def fileno(self) -> int | None:
                return None

            def poll_events(self, timeout: float = 0.0) -> bool:
                return False

            def snapshot(self) -> DesktopSnapshot | None:
                self.snapshots += 1
                return DesktopSnapshot(
                    adapter=self.name,
                    compositor_pid=None,
                    compositor_name="fake",
                    windows=(),
                    has_visibility=True,
                    focused_pid=None,
                    timestamp=1.0,
                )

            def close(self) -> None:
                pass

        adapter = _CountingAdapter()
        status_file = self.base / "status.json"
        daemon = QosDaemon(
            QosConfig(compositor_rt="off"),
            state_path=str(self.base / "state.json"),
            status_path=str(status_file),
            cpu_root=str(self.base / "no-cpu"),
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            syscalls=self.syscalls,
            power_monitor=PowerMonitor(profile_reader=lambda: "balanced", ac_reader=lambda: True),
            adapter=adapter,
            session=UserSession(uid=1000, gid=1000, runtime_dir=str(self.base), app_slice_dir=None, background_slice_dir=None),
            persist_state=False,
        )
        self.assertTrue(daemon.step(now=10.0, force_status=True))
        self.assertTrue(status_file.exists())
        mtime1 = status_file.stat().st_mtime_ns
        # Identical step >1s later must not rewrite unchanged status.json.
        self.assertTrue(daemon.step(now=12.0, force_status=False))
        self.assertEqual(status_file.stat().st_mtime_ns, mtime1)

    def test_no_session_idle_loop_sleeps_rediscover_interval(self):
        """When no graphical session is active, run() sleeps REDISCOVER_INTERVAL_SECONDS, not 50 ms."""
        from aurora_qos.daemon import QosDaemon, REDISCOVER_INTERVAL_SECONDS, _is_greeter_username
        from aurora_qos.power import PowerMonitor
        import pwd
        from unittest import mock

        now = [100.0]
        sleeps: list[float] = []
        discover_calls = [0]

        def fake_discover():
            discover_calls[0] += 1
            return None

        daemon = QosDaemon(
            QosConfig(compositor_rt="off"),
            state_path=str(self.base / "state.json"),
            status_path=str(self.base / "status.json"),
            cpu_root=str(self.base / "no-cpu"),
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            syscalls=self.syscalls,
            power_monitor=PowerMonitor(profile_reader=lambda: "balanced", ac_reader=lambda: True),
            session_discoverer=fake_discover,
            persist_state=False,
            clock=lambda: now[0],
        )

        def fake_sleep(dt: float) -> None:
            sleeps.append(dt)
            now[0] += dt
            if len(sleeps) >= 3:
                daemon.request_stop()

        with mock.patch("aurora_qos.daemon.time.sleep", side_effect=fake_sleep), \
             mock.patch("aurora_qos.daemon.signal.signal"):
            rc = daemon.run(once=False)
        self.assertEqual(rc, 0)
        self.assertEqual(len(sleeps), 3)
        for dt in sleeps:
            self.assertAlmostEqual(dt, REDISCOVER_INTERVAL_SECONDS, places=3)
        # Initial step + 2 wakeups before stop -> 3 discover calls, never 20 Hz.
        self.assertEqual(discover_calls[0], 3)

        # Prefix-matching GDM 49+ dynamic gdm-greeter-<N> accounts.
        fake_pw = pwd.struct_passwd(("gdm-greeter-2", "x", 60578, 60578, "", "/", "/sbin/nologin"))
        with mock.patch("aurora_qos.daemon.pwd.getpwuid", return_value=fake_pw):
            self.assertTrue(_is_greeter_username(60578))

    def test_loop_does_not_wait_for_the_reconcile_after_a_slow_pass(self):
        """Two windows are hidden 10 ms apart, and slowing the first one takes 50 ms."""
        from aurora_qos.daemon import QosDaemon, UserSession
        from aurora_qos.power import PowerMonitor
        from unittest import mock

        for pid in (2001, 2002):
            _make_fake_proc(self.proc, pid, comm="app", starttime=pid, cgroup_rel="/user.slice/app.slice")
            self.syscalls.init_thread(pid)
        now = [100.0]
        slowed: dict[int, float] = {}
        plain_setattr = self.syscalls.sched_setattr

        def slow_setattr(tid, attr):
            plain_setattr(tid, attr)
            if attr.sched_policy == SCHED_BATCH:
                slowed.setdefault(tid, now[0])
                now[0] += 0.05

        class _Adapter:
            name = "kwin"
            has_visibility = True
            name_lost = False
            hidden = [2001]

            def connect(self) -> bool:
                return True

            def close(self) -> None:
                pass

            def fileno(self) -> int | None:
                return None

            def is_waiting_for_initial_snapshot(self) -> bool:
                return False

            def poll_events(self, timeout: float = 0.0) -> bool:
                if len(slowed) == 2 or now[0] > 120.0:
                    daemon.request_stop()
                if len(self.hidden) == 1:
                    self.hidden.append(2002)
                    now[0] += 0.01
                    return True
                now[0] += timeout
                return False

            def snapshot(self) -> DesktopSnapshot:
                windows = tuple(WindowInfo(str(pid), pid, "app", focused=False, visible=False) for pid in self.hidden)
                return DesktopSnapshot(self.name, None, "kwin_wayland", windows, has_visibility=True)

        daemon = QosDaemon(
            QosConfig(compositor_rt="off"),
            state_path=str(self.base / "state.json"),
            status_path=str(self.base / "status.json"),
            cpu_root=str(self.base / "no-cpu"),
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            syscalls=self.syscalls,
            power_monitor=PowerMonitor(profile_reader=lambda: "balanced", ac_reader=lambda: True),
            adapter=_Adapter(),
            session=UserSession(uid=1000, gid=1000, runtime_dir=str(self.base), app_slice_dir=None, background_slice_dir=None),
            persist_state=False,
            clock=lambda: now[0],
        )
        with mock.patch.object(self.syscalls, "sched_setattr", slow_setattr), \
             mock.patch("aurora_qos.daemon.signal.signal"):
            self.assertEqual(daemon.run(once=False), 0)
        self.assertAlmostEqual(slowed[2001], 101.5, delta=0.1)
        self.assertAlmostEqual(slowed[2002], 101.5, delta=0.2)

    def test_strict_non_overlap_ownership_contract(self):
        """Explicitly verify aurora-qos never writes or references forbidden system/kernel knobs."""
        import ast

        forbidden_tokens = (
            "scaling_governor",
            "scaling_max_freq",
            "sched_util_clamp_min_rt_default",
            "sched_energy_aware",
            "workqueue/cpumask",
            "sched_bore",
            "sched_setaffinity",
            "RLIMIT_RTTIME",
            "prlimit64",
        )
        source_files = [ROOT / "power" / "aurora-qos"] + sorted((ROOT / "power" / "aurora_qos").rglob("*.py"))
        self.assertGreaterEqual(len(source_files), 15)
        for src in source_files:
            text = src.read_text(encoding="utf-8")
            tree = ast.parse(text, filename=str(src))
            # Collect docstring AST nodes so prose explaining what is NOT done does not false-positive,
            # while every executable identifier, attribute, and string literal is strictly checked.
            docstring_nodes = set()
            for node in ast.walk(tree):
                if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                    if node.body and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant):
                        if isinstance(node.body[0].value.value, str):
                            docstring_nodes.add(node.body[0].value)

            for node in ast.walk(tree):
                if node in docstring_nodes:
                    continue
                values_to_check = []
                if isinstance(node, ast.Name):
                    values_to_check.append(node.id)
                elif isinstance(node, ast.Attribute):
                    values_to_check.append(node.attr)
                elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                    values_to_check.append(node.value)
                for val in values_to_check:
                    for token in forbidden_tokens:
                        self.assertNotIn(
                            token,
                            val,
                            f"Forbidden knob/call {token!r} found in executable AST of {src.relative_to(ROOT)}: {val!r}",
                        )


class InheritedBrakeTests(unittest.TestCase):
    """What a hidden app passes on with fork(), one case per way to get it wrong."""

    IDLE = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)
    APP = "user.slice/user-1000.slice/user@1000.service/app.slice/app-term-1.scope"
    OWN = "user.slice/user-1000.slice/user@1000.service/app.slice/app-game-2.scope"
    # What a compositor without a scope per app gives to everything it starts.
    SESSION = "user.slice/user-1000.slice/session-2.scope"
    BATTERY = PowerState(on_ac=False)
    AC = PowerState(on_ac=True)

    setUp = EnforcerTests.setUp
    tearDown = EnforcerTests.tearDown
    _assert_braked = EnforcerTests._assert_braked
    _assert_released = EnforcerTests._assert_released

    def _begin(self, busy=False):
        self.ticks = 2000
        self.now = 0.0
        self.busy = busy
        self.enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            demotion_grace_seconds=0.0,
            session_uid=1000,
            foreground_busy_fn=lambda _pids: self.busy,
            boot_ticks_fn=lambda: self.ticks,
        )

    def _start(self, pid, ppid, cgroup=None, *, at=None, parent=None, tids=None, nice=0, uid=1000, **values):
        """Fork pid from the thread `parent` with its present values, as the kernel does."""
        cgroup = cgroup or self.APP
        source = parent if parent is not None else ppid
        _make_fake_proc(
            self.proc,
            pid,
            comm=f"p{pid}",
            starttime=at or self.ticks,
            cgroup_rel="/" + cgroup,
            tids=tids,
            uid=uid,
            ppid=ppid,
        )
        procs = self.cg / cgroup / "cgroup.procs"
        if not procs.exists():
            _make_app_cgroup(self.cg, cgroup, [])
        procs.write_text(procs.read_text() + f"{pid}\n", encoding="utf-8")
        for tid in tids or [pid]:
            if source not in self.syscalls.attrs or values:
                self.syscalls.init_thread(tid, nice=nice, **{"ioprio": DEFAULT_IOPRIO_BE, **values})
            else:
                self._fork(source, tid)
                self._change(tid, nice=min(19, self.syscalls.attrs[tid].sched_nice + nice))

    def _fork(self, source, tid):
        attr = self.syscalls.attrs[source].clone()
        if attr.sched_flags & SCHED_FLAG_RESET_ON_FORK:
            # sched_fork() and uclamp_fork() for a thread that is not realtime.
            attr.sched_nice = max(0, attr.sched_nice)
            attr.sched_flags = attr.sched_util_min = 0
            attr.sched_util_max = 1024
        self.syscalls.attrs[tid] = attr
        self.syscalls.ioprios[tid] = self.syscalls.ioprios[source]

    def _exit(self, pid, orphans=()):
        shutil.rmtree(self.proc / str(pid))
        del self.syscalls.attrs[pid], self.syscalls.ioprios[pid]
        for child in orphans:
            stat_file = self.proc / str(child) / "stat"
            head, _, tail = stat_file.read_text().rpartition(")")
            fields = tail.split()
            fields[1] = "1"
            stat_file.write_text(f"{head}) " + " ".join(fields) + "\n", encoding="utf-8")

    def _show(self, power=None, focused=None, **windows):
        """One pass with the given windows: p100=False is process 100 with a hidden window."""
        self.now += 1.0
        self.ticks += 100
        infos = tuple(
            WindowInfo(name, int(name[1:]), name, focused=focused == int(name[1:]), visible=visible)
            for name, visible in windows.items()
        )
        self.enf.apply(
            DesktopSnapshot("test", 10, "Hyprland", infos, has_visibility=True), power or self.BATTERY, now=self.now
        )

    def _recover(self):
        self.state.flush(force=True)
        return recover_state(
            self.state.path, syscalls=self.syscalls, proc_root=str(self.proc), cgroup_root=str(self.cg)
        )

    def test_values_come_from_the_main_thread(self):
        # The number of a thread can be below that of its process once the numbers wrapped around.
        for worker in (90, 190):
            for how in ("shown", "recover"):
                with self.subTest(worker=worker, how=how):
                    self.tearDown()
                    self.setUp()
                    self._begin()
                    self._start(100, 1, at=1000, tids=[worker, 100])
                    self.syscalls.init_thread(worker, nice=19, ioprio=self.IDLE)
                    self._show(p100=False)
                    self._start(101, 100)
                    self._assert_braked(101)
                    self._show(p100=True) if how == "shown" else self._recover()
                    self._assert_released(100, 101)
                    self.assertEqual(self.syscalls.attrs[worker].sched_nice, 19)

    def test_release_never_makes_a_program_slower(self):
        # Started by a thread with a lower nice value than the main thread's.
        self._begin()
        self._start(100, 1, at=1000, tids=[100, 190])
        self.syscalls.init_thread(100, nice=15, ioprio=DEFAULT_IOPRIO_BE)
        self._show(p100=False)
        self._start(101, 100, parent=190)
        self.assertEqual(self.syscalls.attrs[101].sched_nice, 10)
        self._show(p100=True)
        self.assertEqual(self.syscalls.attrs[101].sched_policy, SCHED_NORMAL)
        self.assertLessEqual(self.syscalls.attrs[101].sched_nice, 10)

    def test_nested_apps_released_together_get_their_own_values(self):
        ways = {
            "shown": lambda: self._show(p100=True, p110=True),
            "closed": lambda: self._show(),
            "stopped": lambda: self.enf.restore_all(),
            "recover": self._recover,
        }
        for how, release in ways.items():
            with self.subTest(how):
                self.tearDown()
                self.setUp()
                self._begin()
                self._start(100, 1, at=1000, nice=5)
                # Not started with a brake, so its values are not derived from the outer app's.
                self._start(110, 100, self.OWN, at=1500, nice=2, ioprio=DEFAULT_IOPRIO_BE)
                self._show(p100=False, p110=False)
                self._start(101, 100)
                self._start(111, 110, self.OWN)
                self._assert_braked(100, 101, 110, 111)
                release()
                self._assert_released(100, 101, nice=5)
                self._assert_released(110, 111, nice=2)

    def test_two_hidden_apps_in_one_cgroup(self):
        # 130 lost its parent, so only the cgroup tells where it comes from: 120 was hidden after it started.
        for order in ("100 first", "120 first"):
            with self.subTest(order):
                self.tearDown()
                self.setUp()
                self._begin()
                self._start(50, 1, self.SESSION, at=500)
                self._start(100, 50, self.SESSION, at=1000, nice=5)
                self._start(120, 50, self.SESSION, at=1000)
                self._show(p100=False)
                self._start(130, 1, self.SESSION, parent=100)
                self._show(p100=False, p120=False)
                if order == "120 first":
                    self.state.brakes["100"] = self.state.brakes.pop("100")
                self._show(p100=False, p120=False, p130=False)
                self._show(p100=True, p120=True, p130=False)
                self._assert_released(100, nice=5)
                self._assert_released(120)
                self._assert_braked(130)
                self._show(p100=True, p120=True, p130=True)
                self._assert_released(130, nice=5)

    def test_detached_helper_without_an_app_scope(self):
        # A daemon that an app starts gets a new parent at once: build servers, agents, adb.
        ways = {
            "shown": lambda: self._show(p100=True, p120=False),
            "focused": lambda: self._show(focused=100, p100=True, p120=False),
            "closed": lambda: (self._exit(100, orphans=[103]), self._show(p120=False)),
            "stopped": lambda: self.enf.restore_all(),
            "recover": self._recover,
        }
        for how, release in ways.items():
            with self.subTest(how):
                self.tearDown()
                self.setUp()
                self._begin()
                self._start(50, 1, self.SESSION, at=500)
                self._start(100, 50, self.SESSION, at=1000)
                self._start(120, 50, self.SESSION, at=1000)
                self._show(p100=False, p120=False)
                self._start(101, 1, self.SESSION, parent=100)
                self._start(102, 101, self.SESSION)
                self._start(103, 100, self.SESSION)
                # What the user slowed down on purpose in the same session has a parent there.
                own = {"policy": SCHED_BATCH, "ioprio": self.IDLE}
                self._start(104, 50, self.SESSION, nice=12, **own)
                self._assert_braked(101, 102, 103)
                release()
                self._assert_released(101, 102, 103)
                self._assert_braked(104)
                self.assertEqual(self.syscalls.attrs[104].sched_nice, 12)

    def test_own_choice_below_a_program_without_the_brake_is_kept(self):
        # Hidden terminal: the shell is older than the brake, so it did not hand it down.
        for how in ("shown", "stopped", "recover"):
            with self.subTest(how):
                self.tearDown()
                self.setUp()
                self._begin()
                self._start(100, 1, at=1000)
                self._start(101, 100, at=1100)
                self._show(p100=False)
                self._start(102, 101, nice=12, policy=SCHED_BATCH, ioprio=self.IDLE)
                {"shown": lambda: self._show(p100=True), "stopped": self.enf.restore_all, "recover": self._recover}[how]()
                self._assert_released(100, 101)
                self._assert_braked(102)
                self.assertEqual(self.syscalls.attrs[102].sched_nice, 12)

    def test_program_that_set_its_own_disk_class_is_released(self):
        self._begin()
        self._start(100, 1, at=1000)
        self._show(p100=False)
        self._start(101, 100)
        own = ioprio_prio_value(IOPRIO_CLASS_BE, 6)
        self.syscalls.ioprios[101] = own
        self._show(p100=True)
        self.assertEqual(self.syscalls.attrs[101].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[101].sched_nice, 0)
        self.assertEqual(self.syscalls.ioprios[101], own)

    def test_what_starts_during_the_release_is_released(self):
        ways = {
            "visible": lambda: self._show(p100=True),
            "stopped": lambda: self.enf.restore_all(),
            "recover": self._recover,
        }
        for how, release in ways.items():
            with self.subTest(how):
                self.tearDown()
                self.setUp()
                self._begin()
                self._start(100, 1, at=1000)
                self._show(p100=False)
                self._start(101, 100)
                hooks = {
                    # A thread of the app, right before its creator gets its values back.
                    100: lambda: self._add_thread(100, 191),
                    # A program from a helper, right before the helper gets its values back.
                    101: lambda: self._start(102, 101),
                    # And one more from that one, on the second look.
                    102: lambda: self._start(103, 102),
                }
                plain = self.syscalls.sched_setattr

                def sched_setattr(tid, attr):
                    hook = hooks.pop(tid, None)
                    if hook is not None:
                        hook()
                    plain(tid, attr)

                self.syscalls.sched_setattr = sched_setattr
                release()
                self.assertEqual(hooks, {})
                self._assert_released(100, 191, 101, 102, 103)

    def _add_thread(self, pid, tid):
        self._fork(pid, tid)
        (self.proc / str(pid) / "task" / str(tid)).mkdir()
        _make_fake_proc(self.proc, tid, comm="thread", starttime=self.ticks, cgroup_rel="/" + self.APP, ppid=1)
        # A thread is not listed in /proc.
        (self.proc / str(tid)).rename(self.proc / f"t{tid}")
        (self.proc / str(tid)).symlink_to(self.proc / f"t{tid}")

    def test_app_that_slowed_itself_down_is_left_as_it_was(self):
        self._begin()
        self._start(100, 1, at=1000, nice=12, policy=SCHED_BATCH, ioprio=self.IDLE)
        self._show(p100=False)
        self._start(101, 100)
        self.assertLess(self.syscalls.attrs[101].sched_util_max, 1024)
        before = len(self.syscalls.set_calls)
        self._show(p100=True)
        self.assertLess(len(self.syscalls.set_calls) - before, 6)
        for pid in (100, 101):
            self._assert_braked(pid)
            self.assertEqual(self.syscalls.attrs[pid].sched_nice, 12)
            self.assertEqual(self.syscalls.attrs[pid].sched_util_max, 1024)

    def test_threads_that_slowed_themselves_down_are_left_as_they_were(self):
        self._begin()
        self._start(100, 1, at=1000, tids=[100, 190])
        self.syscalls.init_thread(190, policy=SCHED_BATCH, nice=15, ioprio=self.IDLE)
        self._show(p100=False)
        self._show(p100=True)
        self._assert_released(100)
        self._assert_braked(190)
        self.assertEqual(self.syscalls.attrs[190].sched_nice, 15)

    def test_number_of_the_app_was_given_to_another_process(self):
        self._begin()
        self._start(100, 1, at=1000)
        self._show(p100=False)
        self.state.flush(force=True)
        self._exit(100)
        self._start(100, 1, self.OWN, at=2500)
        own = {"policy": SCHED_BATCH, "ioprio": self.IDLE}
        self._start(105, 100, self.OWN, at=2600, nice=12, **own)
        recover_state(self.state.path, syscalls=self.syscalls, proc_root=str(self.proc), cgroup_root=str(self.cg))
        self._assert_braked(105)
        self.assertEqual(self.syscalls.attrs[105].sched_nice, 12)

    def test_app_that_ends_while_it_is_slowed_down(self):
        self._begin()
        self._start(100, 1, at=1000, tids=[100, 190])
        (self.proc / "100" / "stat").unlink()
        self._show(p100=False)
        self.assertEqual(self.state.brakes, {})
        self.assertEqual(self.state.threads, {})

    def test_number_of_a_hidden_app_was_given_to_another_hidden_app(self):
        self._begin()
        self._start(100, 1, at=1000, nice=5)
        self._show(p100=False)
        self._start(101, 100)
        self._assert_braked(100, 101)
        self._exit(100, orphans=[101])
        # Started from somewhere else, with values of its own.
        self._start(100, 1, self.OWN, nice=2, ioprio=DEFAULT_IOPRIO_BE)
        self._show(p100=False)
        self._assert_released(101, nice=5)
        self._assert_braked(100)
        self._start(102, 100, self.OWN)
        self._show(p100=True)
        self._assert_released(100, 102, nice=2)

    def test_record_of_an_earlier_process_with_the_number_is_not_used(self):
        for focused in (True, False):
            with self.subTest(focused=focused):
                self.tearDown()
                self.setUp()
                self._begin()
                self._start(100, 1, at=1000, tids=[100, 190])
                old = self.syscalls.attrs[100].clone()
                old.sched_nice, old.sched_util_max = 5, 800
                self.state.record_thread(100, 100, 900, old, self.IDLE)
                self._show(self.AC, focused=100 if focused else None, p100=focused)
                self._show(self.AC, p100=True)
                self._assert_released(100, 190)

    def test_number_of_a_thread_was_given_to_a_program(self):
        # 190 was a thread of 120, which stays hidden, and is a program from 100 now.
        for shown in ({"p100": True}, {"p100": False, "p190": True}):
            with self.subTest(shown):
                self.tearDown()
                self.setUp()
                self._begin()
                self._start(100, 1, at=1000)
                self._start(120, 1, self.SESSION, at=1000, tids=[120, 190])
                self._show(p100=False, p120=False)
                self.assertIn("190", self.state.threads)
                shutil.rmtree(self.proc / "120" / "task" / "190")
                self._exit(190)
                self._start(190, 100, self.OWN)
                self._assert_braked(190)
                self._show(p120=False, **shown)
                self._assert_released(190)
                self._assert_braked(120)

    def test_cap_that_was_passed_on_goes_with_the_cap_of_the_app(self):
        self._begin()
        self._start(100, 1, at=1000)
        self._show(p100=False)
        self._start(101, 100)
        self._start(110, 100, self.OWN)
        self._start(111, 110, self.OWN)
        cap = self.syscalls.attrs[100].sched_util_max
        self.assertLess(cap, 1024)
        self.assertEqual(self.syscalls.attrs[101].sched_util_max, cap)
        # Plugged in and the foreground is idle: hidden, but free to use what is left.
        self._show(self.AC, p100=False, p110=False)
        self._assert_braked(100, 101, 110, 111)
        for pid in (100, 101, 110, 111):
            self.assertEqual(self.syscalls.attrs[pid].sched_util_max, 1024, pid)
        self._show(p100=True, p110=True)
        self._assert_released(100, 101, 110, 111)

    def _change(self, tid, **values):
        """What a thread does itself, or rtkit for it."""
        for name, value in values.items():
            setattr(self.syscalls.attrs[tid], f"sched_{name}", value)

    def test_realtime_thread_stays_realtime(self):
        # An app starts to play sound after its thread was recorded, and rtkit makes the thread realtime.
        ways = {
            "neutral": lambda: self._show(self.AC, p100=True),
            "focused": lambda: self._show(self.AC, focused=100, p100=True),
            "closed": lambda: self._show(self.AC),
            "stopped": lambda: self.enf.restore_all(),
            "recover": self._recover,
        }
        for before in ("hidden", "focused"):
            for how, release in ways.items():
                with self.subTest(before=before, then=how):
                    self.tearDown()
                    self.setUp()
                    self._begin()
                    self._start(100, 1, at=1000, tids=[100, 190])
                    self._start(101, 100, tids=[101, 191]) if before == "focused" else None
                    if before == "hidden":
                        self._show(p100=False)
                        self._start(101, 100, tids=[101, 191])
                    else:
                        self._show(self.AC, focused=100, p100=True)
                        self.assertGreater(self.syscalls.attrs[190].sched_util_min, 0)
                    for tid in (190, 191):
                        self._change(tid, policy=SCHED_RR, priority=20, nice=0, flags=SCHED_FLAG_RESET_ON_FORK)
                    release()
                    for tid in (190, 191):
                        attr = self.syscalls.attrs[tid]
                        self.assertEqual((attr.sched_policy, attr.sched_priority), (SCHED_RR, 20), tid)
                        self.assertEqual(attr.sched_flags, SCHED_FLAG_RESET_ON_FORK)
                        self.assertEqual(attr.sched_util_max, 1024, tid)
                        self.assertEqual(self.syscalls.ioprios[tid], DEFAULT_IOPRIO_BE, tid)
                        if how != "focused":
                            self.assertEqual(attr.sched_util_min, 0, tid)

    def test_values_that_a_thread_chose_itself_stay(self):
        ways = {
            "neutral": lambda: self._show(self.AC, p100=True),
            "focused": lambda: self._show(self.AC, focused=100, p100=True),
            "stopped": lambda: self.enf.restore_all(),
            "recover": self._recover,
        }
        for how, release in ways.items():
            with self.subTest(how):
                self.tearDown()
                self.setUp()
                self._begin()
                self._start(100, 1, at=1000, tids=[100, 190, 191])
                self._show(p100=False)
                self._start(101, 100, tids=[101, 192, 193])
                for urgent, plain in ((190, 191), (192, 193)):
                    # High priority from rtkit, and a pool that asks for the normal policy.
                    self._change(urgent, policy=SCHED_NORMAL, nice=-11, flags=SCHED_FLAG_RESET_ON_FORK)
                    self._change(plain, policy=SCHED_NORMAL, flags=SCHED_FLAG_RESET_ON_FORK)
                self._add_thread(101, 194)
                self._change(194, policy=SCHED_IDLE)
                release()
                self._assert_released(100, 101, 191, 193)
                self._assert_released(190, 192, nice=-11)
                for tid in (190, 191, 192, 193):
                    self.assertEqual(self.syscalls.attrs[tid].sched_flags, SCHED_FLAG_RESET_ON_FORK)
                self.assertEqual(self.syscalls.attrs[194].sched_policy, SCHED_IDLE)
                self.assertEqual(self.syscalls.attrs[194].sched_nice, 0)
                self.assertEqual(self.syscalls.attrs[194].sched_util_max, 1024)

    def test_values_that_a_new_thread_chose_itself_stay(self):
        # First seen while the app is hidden, so what it chose has to be told from the brake.
        ways = {
            "neutral": lambda: self._show(self.AC, p100=True, p110=True),
            "focused": lambda: self._show(self.AC, focused=100, p100=True, p110=True),
            "closed": lambda: self._show(self.AC),
            "stopped": lambda: self.enf.restore_all(),
            "recover": self._recover,
        }
        own = ioprio_prio_value(IOPRIO_CLASS_BE, 6)
        for how, release in ways.items():
            for second_pass in (False, True):
                with self.subTest(how, second_pass=second_pass):
                    self.tearDown()
                    self.setUp()
                    self._begin()
                    self._start(100, 1, at=1000, nice=1)
                    self._show(p100=False)
                    self._start(110, 100, self.OWN)
                    for pid in (100, 110):
                        for number in range(1, 6):
                            self._add_thread(pid, pid + number * 100)
                        self._change(pid + 100, policy=SCHED_NORMAL, nice=-11, flags=SCHED_FLAG_RESET_ON_FORK)
                        # 5 more than what it got.
                        self._change(pid + 200, nice=15)
                        self._change(pid + 300, policy=SCHED_NORMAL)
                        self.syscalls.ioprios[pid + 400] = own
                        # Set from outside as well.
                        self._change(pid + 500, policy=SCHED_BATCH, nice=5)
                    if second_pass:
                        self._show(p100=False, p110=False)
                        self._assert_braked(100, 200, 300, 400, 500, 600, 110, 210, 310, 410, 510, 610)
                        self.assertEqual(self.state.threads["200"]["flags"], SCHED_FLAG_RESET_ON_FORK)
                    release()
                    for pid in (100, 110):
                        self._assert_released(pid, pid + 300, nice=1)
                        self._assert_released(pid + 100, nice=-11)
                        self._assert_released(pid + 200, nice=6)
                        self.assertEqual(self.syscalls.attrs[pid + 100].sched_flags, SCHED_FLAG_RESET_ON_FORK)
                        self.assertEqual(self.syscalls.ioprios[pid + 400], own)
                        attr = self.syscalls.attrs[pid + 500]
                        self.assertEqual((attr.sched_policy, attr.sched_nice), (SCHED_BATCH, 5))

    def test_high_priority_from_rtkit_is_not_handed_down(self):
        ways = {
            "neutral": lambda: self._show(self.AC, p100=True, p110=True),
            "focused": lambda: self._show(self.AC, focused=100, p100=True, p110=True),
            "closed": lambda: self._show(self.AC),
            "stopped": lambda: self.enf.restore_all(),
            "recover": self._recover,
        }
        for how, release in ways.items():
            for second_pass in (False, True):
                with self.subTest(how, second_pass=second_pass):
                    self.tearDown()
                    self.setUp()
                    self._begin()
                    self._start(100, 1, at=1000)
                    self._change(100, nice=-11, flags=SCHED_FLAG_RESET_ON_FORK)
                    self._show(p100=False)
                    self.assertEqual(self.syscalls.attrs[100].sched_flags, SCHED_FLAG_RESET_ON_FORK)
                    self._add_thread(100, 190)
                    self._start(101, 100)
                    self._start(110, 100, self.OWN)
                    self._assert_braked(100, 101, 110, 190)
                    if second_pass:
                        self._show(p100=False, p110=False)
                    release()
                    self._assert_released(100, nice=-11)
                    self._assert_released(101, 110, 190)
                    for tid, flags in ((100, SCHED_FLAG_RESET_ON_FORK), (101, 0), (110, 0), (190, 0)):
                        self.assertEqual(self.syscalls.attrs[tid].sched_flags, flags, tid)

    def test_reset_on_fork_comes_back_with_the_nice_value(self):
        # With the second pair of values nothing but the flag is left to give back.
        for policy, nice in ((SCHED_NORMAL, -11), (SCHED_BATCH, 12)):
            with self.subTest(policy=policy, nice=nice):
                self.tearDown()
                self.setUp()
                self._begin()
                self._start(100, 1, at=1000, ioprio=self.IDLE)
                self._change(100, policy=policy, nice=nice, flags=SCHED_FLAG_RESET_ON_FORK)
                self._show(self.AC, p100=False)
                # Something else with the right to do that has set the policy meanwhile.
                self._change(100, flags=0)
                self._show(self.AC, p100=True)
                attr = self.syscalls.attrs[100]
                self.assertEqual((attr.sched_policy, attr.sched_nice), (policy, nice))
                self.assertEqual(attr.sched_flags, SCHED_FLAG_RESET_ON_FORK)

    def test_nice_value_chosen_while_focused_stays(self):
        self._begin()
        self._start(100, 1, at=1000, tids=[100, 190])
        self._show(self.AC, focused=100, p100=True)
        self._change(190, nice=12)
        self.syscalls.ioprios[190] = self.IDLE
        # Unplugged: the clamp changes, and nothing else.
        self._show(focused=100, p100=True)
        self.assertEqual(self.syscalls.attrs[190].sched_nice, 12)
        self.assertEqual(self.syscalls.ioprios[190], self.IDLE)
        # A new worker that chose the background itself.
        self._add_thread(100, 192)
        self._change(192, policy=SCHED_BATCH, nice=15)
        self._show(focused=100, p100=True)
        # And one that has only the clamp of its creator, right before the focus goes.
        self._add_thread(100, 191)
        self.assertGreater(self.syscalls.attrs[191].sched_util_min, 0)
        self._show(self.AC, p100=True)
        self.assertEqual(self.syscalls.attrs[192].sched_policy, SCHED_BATCH)
        self.assertEqual(self.syscalls.attrs[192].sched_nice, 15)
        self.assertEqual(self.syscalls.ioprios[190], self.IDLE)
        self.assertEqual(self.syscalls.attrs[190].sched_util_min, 0)
        self.assertEqual(self.syscalls.attrs[191].sched_util_min, 0)
        self.syscalls.ioprios[190] = DEFAULT_IOPRIO_BE
        self._assert_released(100)
        self._assert_released(190, nice=12)
        # From the focus straight to a hidden window.
        self._show(self.AC, focused=100, p100=True)
        self._change(100, nice=3)
        self._show(p100=False)
        self._assert_braked(100, 190)
        self._show(p100=True)
        self._assert_released(100, nice=3)
        self._assert_released(190, nice=12)

    def test_own_clamp_comes_back_after_the_focus(self):
        for power in (self.AC, PowerState("power-saver", on_ac=False)):
            with self.subTest(power=power):
                self.tearDown()
                self.setUp()
                self._begin()
                self._start(100, 1, at=1000, umin=100, umax=800)
                self._show(self.AC, focused=100, p100=True)
                self.assertEqual(self.syscalls.attrs[100].sched_util_min, 256)
                self._show(power, focused=100, p100=True)
                self._show(power, p100=True)
                attr = self.syscalls.attrs[100]
                self.assertEqual((attr.sched_util_min, attr.sched_util_max), (100, 800))

    def test_recover_takes_the_realtime_policy_from_the_compositor(self):
        # Here it was the service that set it.
        self._begin()
        self._start(100, 1, at=1000)
        self.state.record_compositor(100, 100, 1000, self.syscalls.attrs[100].clone(), "/usr/bin/Hyprland")
        self._change(100, policy=SCHED_RR, priority=1)
        self.assertTrue(self._recover().compositor_restored)
        self.assertEqual(self.syscalls.attrs[100].sched_policy, SCHED_NORMAL)

    def test_app_that_runs_in_the_background_on_purpose_keeps_that_with_the_focus(self):
        for power in (self.AC, PowerState("power-saver", on_ac=False)):
            with self.subTest(power=power):
                self.tearDown()
                self.setUp()
                self._begin()
                self._start(100, 1, at=1000, tids=[100, 190], nice=12, policy=SCHED_BATCH, ioprio=self.IDLE)
                for focused in (100, None, 100):
                    self._show(power, focused=focused, p100=True)
                    self._assert_braked(100, 190)
                    self.assertEqual(self.syscalls.attrs[100].sched_nice, 12)

    def test_thread_that_gets_realtime_while_hidden_loses_the_cap(self):
        self._begin()
        self._start(100, 1, at=1000)
        self._show(p100=False)
        self._add_thread(100, 190)
        self._change(190, policy=SCHED_FIFO, priority=20, nice=0)
        self.assertLess(self.syscalls.attrs[190].sched_util_max, 1024)
        self._show(p100=False)
        self._assert_braked(100)
        self.assertEqual(self.syscalls.attrs[190].sched_policy, SCHED_FIFO)
        self.assertEqual(self.syscalls.attrs[190].sched_util_max, 1024)
        self.assertEqual(self.syscalls.ioprios[190], DEFAULT_IOPRIO_BE)

    def test_program_shown_next_to_the_hidden_app_in_a_shared_cgroup(self):
        # The daemon is from 100, which is still hidden, and not from 110.
        self._begin()
        self._start(50, 1, self.SESSION, at=500)
        self._start(100, 50, self.SESSION, at=1000)
        self._show(p100=False)
        self._start(110, 100, self.SESSION)
        self._start(111, 110, self.SESSION)
        self._start(101, 1, self.SESSION, parent=100)
        self._show(p100=False, p110=True)
        self._assert_released(110, 111)
        self._assert_braked(100, 101)
        self._show(p100=True, p110=True)
        self._assert_released(100, 101)

    def test_daemon_in_a_sandbox_gets_the_init_of_the_sandbox_as_parent(self):
        self._begin()
        self._start(90, 1, at=900)
        self._start(100, 90, at=1000)
        self._show(p100=False)
        self._start(101, 90, parent=100)
        self._assert_braked(101)
        self._show(p100=True)
        self._assert_released(100, 101)

    def test_helper_of_an_app_that_is_still_hidden_in_the_same_scope(self):
        self._begin()
        self._start(100, 1, at=1000)
        self._show(p100=False)
        self._start(101, 1, parent=100)
        self._start(110, 100)
        self._start(111, 110)
        # A desktop can move an app to another scope later on.
        (self.proc / "100" / "cgroup").write_text(f"0::/{self.OWN}\n", encoding="utf-8")
        self._show(p100=False, p110=True)
        self._assert_released(110, 111)
        self._assert_braked(100, 101)
        self._show(p100=True, p110=True)
        self._assert_released(100, 101)

    def test_scope_of_a_hidden_app_inside_the_scope_of_another_one(self):
        inner = self.APP + "/app-tab-3.scope"
        for order in ((100, 120), (120, 100)):
            with self.subTest(order):
                self.tearDown()
                self.setUp()
                self._begin()
                self._start(100, 1, inner, at=1000, nice=5)
                self._start(120, 1, at=1000)
                self._show(**{f"p{pid}": False for pid in order})
                self._start(101, 1, inner, parent=100)
                self._start(121, 1, parent=120)
                self._show(p100=False, p120=True)
                self._assert_released(120, 121)
                self._assert_braked(100, 101)
                self._show(p100=True, p120=True)
                self._assert_released(100, 101, nice=5)

    def test_helper_that_is_older_than_the_program_that_was_hidden_itself(self):
        # 110 has the brake for as long as 100, but did not start what was there before it.
        self._begin()
        self._start(50, 1, self.SESSION, at=500)
        self._start(100, 50, self.SESSION, at=1000)
        self._show(p100=False)
        self._start(101, 1, self.SESSION, parent=100)
        self.ticks += 10
        self._start(110, 100, self.SESSION)
        self._start(111, 1, self.SESSION, parent=110)
        self._show(p100=False, p110=False)
        self._show(p100=False, p110=True)
        self._assert_released(110, 111)
        self._assert_braked(100, 101)
        self._show(p100=True, p110=True)
        self._assert_released(100, 101)

    def test_own_batch_job_that_is_older_than_the_program(self):
        # 110 has the brake for longer than it exists, but no other slowed app is in this cgroup.
        self._begin()
        self._start(50, 1, self.SESSION, at=500)
        self._start(100, 1, at=1000)
        self._show(p100=False)
        self._start(104, 1, self.SESSION, nice=12, policy=SCHED_BATCH, ioprio=self.IDLE)
        self.ticks += 10
        self._start(110, 100, self.SESSION)
        self._show(p100=False, p110=False)
        self._show(p100=False, p110=True)
        self._assert_released(110)
        self._assert_braked(100, 104)
        self.assertEqual(self.syscalls.attrs[104].sched_nice, 12)

    def test_helper_that_is_older_than_the_program_in_a_scope_of_its_own(self):
        # Like the D-Bus proxy of a sandbox. There is no other app that it could belong to.
        for hidden_before in (False, True):
            with self.subTest(hidden_before=hidden_before):
                self.tearDown()
                self.setUp()
                self._begin()
                self._start(100, 1, at=1000)
                self._show(p100=False)
                self._start(109, 1, self.OWN, parent=100)
                self.ticks += 10
                self._start(110, 100, self.OWN)
                self._start(111, 109, self.OWN)
                self._show(p100=False, p110=False) if hidden_before else None
                self._show(p100=False, p110=True)
                self._assert_released(109, 110, 111)
                self._assert_braked(100)

    def test_daemon_in_a_sandbox_without_an_app_scope(self):
        self._begin()
        self._start(50, 1, self.SESSION, at=500)
        self._start(90, 50, self.SESSION, at=900)
        with open(self.proc / "90" / "status", "a", encoding="utf-8") as status:
            status.write("NSpid:\t90\t1\n")
        self._start(100, 90, self.SESSION, at=1000)
        self._show(p100=False)
        self._start(101, 90, self.SESSION, parent=100)
        self._assert_braked(101)
        self._show(p100=True)
        self._assert_released(100, 101)

    def test_older_program_in_the_cgroup_of_the_app(self):
        own = {"policy": SCHED_BATCH, "ioprio": self.IDLE}
        self._begin()
        self._start(100, 1, at=1000)
        self._start(120, 1, at=1500, nice=12, **own)
        self._show(p100=False)
        for release in (lambda: self._show(p100=False, p120=True), lambda: self._show(p100=True, p120=True)):
            release()
            self._assert_braked(120)
            self.assertEqual(self.syscalls.attrs[120].sched_nice, 12)
        self._show(p100=False)
        self._show(p100=False, p120=False)
        self._show(p100=False, p120=True)
        self._assert_braked(120)
        self.assertEqual(self.syscalls.attrs[120].sched_nice, 12)

    def test_job_of_a_program_that_was_shown_before(self):
        # A terminal from a hidden launcher: what runs in it was started without the brake.
        self._begin()
        self._start(100, 1, at=1000)
        self._show(p100=False)
        self._start(110, 100, self.OWN)
        self._show(p100=False, p110=True)
        self._start(111, 110, self.OWN, nice=15, ioprio=self.IDLE)
        self._change(111, util_max=800)
        self._show(p100=True, p110=True)
        self._assert_released(100, 110)
        attr = self.syscalls.attrs[111]
        self.assertEqual((attr.sched_policy, attr.sched_nice, attr.sched_util_max), (SCHED_NORMAL, 15, 800))
        self.assertEqual(self.syscalls.ioprios[111], self.IDLE)

    def test_program_that_ends_during_the_release_has_started_another_one(self):
        for how in ("shown", "stopped", "recover"):
            with self.subTest(how):
                self.tearDown()
                self.setUp()
                self._begin()
                self._start(100, 1, at=1000)
                self._show(p100=False)
                self._start(101, 100)
                plain = self.syscalls.sched_setattr

                def sched_setattr(tid, attr):
                    if tid == 101:
                        self._start(102, 1, parent=101)
                        self._exit(101)
                    plain(tid, attr)

                self.syscalls.sched_setattr = sched_setattr
                {"shown": lambda: self._show(p100=True), "stopped": self.enf.restore_all, "recover": self._recover}[how]()
                self._assert_released(100, 102)

    def test_program_that_slowed_itself_down_after_it_was_released(self):
        self._begin()
        self._start(100, 1, at=1000)
        self._show(self.AC, p100=False)
        self._start(110, 100, self.OWN)
        self._show(self.AC, focused=110, p100=False, p110=True)
        self._change(110, policy=SCHED_BATCH, nice=12)
        self.syscalls.ioprios[110] = self.IDLE
        self._show(self.AC, focused=110, p100=True, p110=True)
        self._assert_released(100)
        self._assert_braked(110)
        self.assertEqual(self.syscalls.attrs[110].sched_nice, 12)

    def test_other_users_are_not_touched(self):
        for how in ("shown", "stopped", "recover"):
            with self.subTest(how):
                self.tearDown()
                self.setUp()
                self._begin()
                self._start(100, 1, at=1000)
                self._show(p100=False)
                self._start(101, 100, uid=0)
                self._start(102, 100)
                # From sudo -u: also what is in the cgroup of the app without a parent.
                self._start(103, 100, uid=1001)
                self._start(104, 1, uid=1001, parent=100)
                self.syscalls.set_calls.clear()
                {"shown": lambda: self._show(p100=True), "stopped": self.enf.restore_all, "recover": self._recover}[how]()
                self._assert_released(100, 102)
                self._assert_braked(101, 103, 104)
                self.assertEqual({tid for tid, _attr in self.syscalls.set_calls}, {100, 102})

    def test_process_that_cannot_be_read_is_not_tried_again_and_again(self):
        for error, rounds in ((errno.EACCES, 2), (errno.ENOENT, MAX_ROUNDS), (errno.ESRCH, MAX_ROUNDS)):
            with self.subTest(errno.errorcode[error]):
                self.tearDown()
                self.setUp()
                self._begin()
                self._start(100, 1, at=1000)
                self._show(p100=False)
                self._start(101, 100)
                self._start(102, 100)
                plain = os.listdir

                def listdir(path):
                    if str(path) == str(self.proc / "101" / "task"):
                        raise OSError(error, os.strerror(error))
                    return plain(path)

                with (
                    mock.patch("aurora_qos.inherit.os.listdir", side_effect=listdir),
                    mock.patch("aurora_qos.inherit.read_process_table", side_effect=read_process_table) as scan,
                ):
                    self._show(p100=True)
                self.assertEqual(scan.call_count, rounds)
                self._assert_released(100, 102)

    def test_kernel_without_clamps(self):
        # The first one that is set tells. From then on none is set and nothing looks for one.
        for first in ("focused", "hidden"):
            with self.subTest(first):
                self.tearDown()
                self.setUp()
                self.syscalls = NoUclampSyscalls()
                self._begin()
                self._start(100, 1, at=1000, tids=[100, 190])
                self._show(focused=100, p100=True) if first == "focused" else None
                with (
                    mock.patch("aurora_qos.inherit.read_process_table") as scan,
                    mock.patch("aurora_qos.enforcer.lift_inherited_cap") as lift,
                ):
                    self._show(p100=False)
                    self.assertFalse(self.syscalls.uclamp_supported)
                    self.syscalls.set_calls.clear()
                    # Hidden and free of the cap: there is none to take from what it has started.
                    self._show(self.AC, p100=False)
                    self._show(p100=False)
                    self.assertEqual([call.args[0] for call in lift.call_args_list], [{}] * 3)
                    brakes = {int(pid): brake for pid, brake in self.state.brakes.items()}
                    self.assertEqual(list(brakes), [100])
                    lift_inherited_cap(brakes, self.state, self.syscalls, proc_root=str(self.proc))
                    scan.assert_not_called()
                self._start(101, 100)
                self._start(110, 100, self.OWN)
                with mock.patch("aurora_qos.enforcer.lift_inherited_cap") as lift:
                    self._show(self.AC, p100=False, p110=False)
                    self.assertEqual(lift.call_args.args[0], {})
                self._assert_braked(100, 101, 110, 190)
                self._show(p100=True, p110=False)
                self._assert_released(100, 101, 190)
                self._show(focused=110, p100=True, p110=True)
                self._assert_released(110)
                self._show(self.AC, focused=110, p100=True, p110=True)
                self._show(self.AC, p100=True, p110=True)
                self.enf.restore_all()
                flags = [attr.sched_flags & SCHED_FLAG_UTIL_CLAMP for _tid, attr in self.syscalls.set_calls]
                self.assertEqual(set(flags), {0})

    def test_window_with_a_realtime_main_thread(self):
        self._begin()
        self._start(100, 1, at=1000)
        self._show(p100=False)
        self._start(110, 100, self.OWN, tids=[110, 210])
        self.syscalls.init_thread(110, policy=SCHED_RR, prio=5, ioprio=DEFAULT_IOPRIO_BE)
        self._show(p100=False, p110=True)
        self._assert_released(210)
        self.assertEqual(self.syscalls.attrs[110].sched_policy, SCHED_RR)


if __name__ == "__main__":
    unittest.main()
