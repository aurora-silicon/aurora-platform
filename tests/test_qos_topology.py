import ctypes
import errno
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "power") not in sys.path:
    sys.path.insert(0, str(ROOT / "power"))

from aurora_qos.config import QosConfig, load_config
from aurora_qos.syscalls import (
    IOPRIO_CLASS_IDLE,
    LinuxSyscallOps,
    SCHED_BATCH,
    SCHED_FLAG_KEEP_ALL,
    SCHED_FLAG_UTIL_CLAMP_MAX,
    SCHED_FLAG_UTIL_CLAMP_MIN,
    SCHED_NORMAL,
    SchedAttr,
    ioprio_prio_class,
    ioprio_prio_data,
    ioprio_prio_value,
    syscall_numbers_for_arch,
)
from aurora_qos.topology import compute_ecore_uclamp_max, discover_topology, parse_cpulist


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class TopologyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cpu_root = Path(self.tmp.name) / "cpu"
        self.cpu_root.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def _populate_soc(self, policies, caps, online=None):
        all_cpus = sorted(set(caps) | {c for _, cpus, _ in policies for c in cpus})
        _write(self.cpu_root / "present", f"0-{max(all_cpus)}\n")
        if online is not None:
            _write(self.cpu_root / "online", ",".join(str(c) for c in sorted(online)) + "\n")
        for c in all_cpus:
            is_on = (online is None) or (c in online)
            if c > 0:
                _write(self.cpu_root / f"cpu{c}" / "online", "1\n" if is_on else "0\n")
            if is_on and c in caps:
                _write(self.cpu_root / f"cpu{c}" / "cpu_capacity", f"{caps[c]}\n")
        for pid, cpus, max_freq in policies:
            pdir = self.cpu_root / "cpufreq" / f"policy{pid}"
            _write(pdir / "related_cpus", " ".join(str(c) for c in cpus) + "\n")
            if max_freq is not None:
                _write(pdir / "cpuinfo_max_freq", f"{max_freq}\n")

    def test_m2_topology(self):
        caps = {**{c: 571 for c in range(4)}, **{c: 1024 for c in range(4, 8)}}
        self._populate_soc(
            [(0, [0, 1, 2, 3], 2424000), (4, [4, 5, 6, 7], 3504000)],
            caps,
        )
        topo = discover_topology(str(self.cpu_root))
        self.assertTrue(topo.is_asymmetric)
        self.assertEqual(topo.e_cpus, (0, 1, 2, 3))
        self.assertEqual(topo.p_cpus, (4, 5, 6, 7))
        self.assertEqual(topo.e_capacity, 571)
        self.assertEqual(topo.p_capacity, 1024)
        self.assertEqual(topo.ecore_uclamp_max, compute_ecore_uclamp_max(571))
        # Verify strict fits_capacity margin: uclamp_max * 1280 < e_capacity * 1024.
        self.assertLess(topo.ecore_uclamp_max * 1280, 571 * 1024)

    def test_m4_max_with_offlined_secondary_cluster(self):
        # M4 Max layout: E cluster 0-3, P cluster 0 (4-9), P cluster 1 (10-15) offlined.
        caps = {**{c: 520 for c in range(4)}, **{c: 1024 for c in range(4, 16)}}
        online = list(range(10))  # secondary P cluster 10-15 offlined
        self._populate_soc(
            [
                (0, [0, 1, 2, 3], 2592000),
                (4, [4, 5, 6, 7, 8, 9], 4512000),
                (10, [10, 11, 12, 13, 14, 15], 4512000),
            ],
            caps,
            online=online,
        )
        topo = discover_topology(str(self.cpu_root))
        self.assertTrue(topo.is_asymmetric)
        self.assertEqual(topo.e_cpus, (0, 1, 2, 3))
        self.assertEqual(topo.p_cpus, tuple(range(4, 16)))
        self.assertEqual(topo.offline_cpus, (10, 11, 12, 13, 14, 15))
        self.assertEqual(topo.e_capacity, 520)
        self.assertEqual(topo.p_capacity, 1024)

    def test_m4_pro_non_contiguous_e_cores_and_partial_offline(self):
        # M4 Pro: CPU 0 is P, CPUs 1-4 are E, CPUs 5-13 are P; cpu2 temporarily offline.
        caps = {0: 1024, 1: 540, 2: 540, 3: 540, 4: 540, **{c: 1024 for c in range(5, 14)}}
        online = [c for c in range(14) if c != 2]
        self._populate_soc(
            [
                (0, [0, 5, 6, 7, 8], 4512000),
                (1, [1, 2, 3, 4], 2592000),
                (9, [9, 10, 11, 12, 13], 4512000),
            ],
            caps,
            online=online,
        )
        topo = discover_topology(str(self.cpu_root))
        self.assertTrue(topo.is_asymmetric)
        self.assertEqual(topo.e_cpus, (1, 2, 3, 4))
        self.assertEqual(topo.offline_cpus, (2,))
        self.assertEqual(topo.e_capacity, 540)

    def test_three_tier_asymmetric_topology(self):
        # 3-tier E / M / P layout (e.g. M5-class or big.MEDIUM.little).
        caps = {0: 400, 1: 400, 2: 750, 3: 750, 4: 1024, 5: 1024}
        self._populate_soc(
            [(0, [0, 1], 2400000), (2, [2, 3], 3600000), (4, [4, 5], 4600000)],
            caps,
        )
        topo = discover_topology(str(self.cpu_root))
        self.assertTrue(topo.is_asymmetric)
        self.assertEqual(topo.e_cpus, (0, 1))
        self.assertEqual(topo.other_cpus, (2, 3))
        self.assertEqual(topo.p_cpus, (4, 5))
        self.assertEqual(topo.e_capacity, 400)
        self.assertEqual(topo.p_capacity, 1024)

    def test_symmetric_topology_disables_ecore_cap(self):
        caps = {c: 1024 for c in range(8)}
        self._populate_soc([(0, list(range(8)), 3600000)], caps)
        topo = discover_topology(str(self.cpu_root))
        self.assertFalse(topo.is_asymmetric)
        self.assertIsNone(topo.ecore_uclamp_max)
        self.assertEqual(topo.e_cpus, ())
        self.assertEqual(topo.p_cpus, tuple(range(8)))

    def test_parse_cpulist(self):
        self.assertEqual(parse_cpulist("0-2,4,6-7"), [0, 1, 2, 4, 6, 7])
        self.assertEqual(parse_cpulist("0 1 2 3"), [0, 1, 2, 3])
        self.assertEqual(parse_cpulist(""), [])


class ConfigAndSyscallsTests(unittest.TestCase):
    def test_config_defaults_and_overrides(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "qos.conf"
            self.assertEqual(load_config(p), QosConfig())

            warnings = []
            p.write_text(
                "# comment\n"
                "compositor_rt = off\n"
                "memory_low = off\n"
                "tier3_ecore_cap = off\n"
                "background_slice_ecore_cap = on\n"
                "terminal_ac_exempt = off\n"
                "adapter = sway\n"
                "unknown_knob = 123\n",
                encoding="utf-8",
            )
            cfg = load_config(p, warn=warnings.append)
            self.assertEqual(cfg.compositor_rt, "off")
            self.assertFalse(cfg.memory_low)
            self.assertEqual(cfg.tier3_ecore_cap, "off")
            self.assertTrue(cfg.background_slice_ecore_cap)
            self.assertFalse(cfg.terminal_ac_exempt)
            self.assertEqual(cfg.adapter, "sway")
            self.assertEqual(len(warnings), 1)

    def test_sched_attr_size_and_arch_numbers(self):
        self.assertEqual(ctypes.sizeof(SchedAttr), 56)
        arm = syscall_numbers_for_arch("aarch64")
        self.assertEqual(arm["sched_setattr"], 274)
        self.assertEqual(arm["sched_getattr"], 275)
        self.assertEqual(arm["ioprio_set"], 30)
        self.assertEqual(arm["ioprio_get"], 31)
        x86 = syscall_numbers_for_arch("x86_64")
        self.assertEqual(x86["sched_setattr"], 314)
        self.assertEqual(x86["sched_getattr"], 315)
        self.assertEqual(x86["ioprio_set"], 251)
        self.assertEqual(x86["ioprio_get"], 252)

        val = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)
        self.assertEqual(ioprio_prio_class(val), IOPRIO_CLASS_IDLE)
        self.assertEqual(ioprio_prio_data(val), 0)

    def test_eopnotsupp_uclamp_fallback(self):
        calls = []

        class FakeLibc:
            def syscall(self, nr, tid, attr_ptr, flags):
                attr = ctypes.cast(attr_ptr, ctypes.POINTER(SchedAttr)).contents
                calls.append((int(nr.value), int(tid.value), int(attr.sched_policy), int(attr.sched_flags)))
                if attr.sched_flags & (SCHED_FLAG_UTIL_CLAMP_MIN | SCHED_FLAG_UTIL_CLAMP_MAX):
                    ctypes.set_errno(errno.EOPNOTSUPP)
                    return -1
                return 0

        ops = LinuxSyscallOps(machine="aarch64", libc=FakeLibc())
        self.assertTrue(ops.uclamp_supported)

        attr = SchedAttr()
        attr.sched_policy = SCHED_BATCH
        attr.sched_nice = 10
        attr.sched_flags = SCHED_FLAG_UTIL_CLAMP_MAX
        attr.sched_util_max = 400
        ops.sched_setattr(4242, attr)

        self.assertFalse(ops.uclamp_supported)
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0][3], SCHED_FLAG_UTIL_CLAMP_MAX)
        self.assertEqual(calls[1][3], 0)  # retried without uclamp flags

        # Subsequent uclamp-only boost becomes a clean no-op without calling syscall again.
        boost = SchedAttr()
        boost.sched_flags = SCHED_FLAG_KEEP_ALL | SCHED_FLAG_UTIL_CLAMP_MIN
        boost.sched_util_min = 256
        ops.sched_setattr(4242, boost)
        self.assertEqual(len(calls), 2)


if __name__ == "__main__":
    unittest.main()
