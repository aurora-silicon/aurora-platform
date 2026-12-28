# SPDX-License-Identifier: MIT
"""Dynamic CPU topology discovery for Apple silicon (M1-M5), asymmetric, and symmetric hosts.

Reads /sys/devices/system/cpu/cpu*/cpu_capacity and cpufreq/policy*/related_cpus.
Resilient to offline CPUs (such as offlined secondary clusters under aurora-power-modes).
"""

from __future__ import annotations

from dataclasses import dataclass
import os
import re

CPU_SYSFS = "/sys/devices/system/cpu"
SCHED_CAPACITY_SCALE = 1024

_CPU_DIR_RE = re.compile(r"^cpu(\d+)$")
_POLICY_DIR_RE = re.compile(r"^policy(\d+)$")


def parse_cpulist(text: str) -> list[int]:
    """Parse Linux cpulist ('0-3,6,8-11') or whitespace-separated CPU indices."""
    cpus: set[int] = set()
    cleaned = text.strip()
    if not cleaned:
        return []
    for token in re.split(r"[,\s]+", cleaned):
        if not token:
            continue
        if "-" in token:
            lo_s, hi_s = token.split("-", 1)
            lo, hi = int(lo_s), int(hi_s)
            if lo < 0 or hi < lo:
                raise ValueError(f"invalid cpulist range: {token!r}")
            cpus.update(range(lo, hi + 1))
        else:
            cpu = int(token)
            if cpu < 0:
                raise ValueError(f"invalid cpu index: {token!r}")
            cpus.add(cpu)
    return sorted(cpus)


def _read_text(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return None


def _read_int(path: str) -> int | None:
    raw = _read_text(path)
    if raw is None or not raw:
        return None
    try:
        return int(raw)
    except ValueError:
        return None


@dataclass(frozen=True)
class CpuCluster:
    policy_id: int
    cpus: tuple[int, ...]
    online_cpus: tuple[int, ...]
    capacity: int | None
    max_freq_khz: int | None = None


@dataclass(frozen=True)
class CpuTopology:
    clusters: tuple[CpuCluster, ...]
    cpu_capacities: dict[int, int]
    e_cpus: tuple[int, ...]
    p_cpus: tuple[int, ...]
    other_cpus: tuple[int, ...]
    offline_cpus: tuple[int, ...]
    e_capacity: int | None
    p_capacity: int | None
    is_asymmetric: bool
    ecore_uclamp_max: int | None

    def to_dict(self) -> dict:
        return {
            "is_asymmetric": self.is_asymmetric,
            "e_capacity": self.e_capacity,
            "p_capacity": self.p_capacity,
            "ecore_uclamp_max": self.ecore_uclamp_max,
            "e_cpus": list(self.e_cpus),
            "p_cpus": list(self.p_cpus),
            "other_cpus": list(self.other_cpus),
            "offline_cpus": list(self.offline_cpus),
            "clusters": [
                {
                    "policy_id": c.policy_id,
                    "cpus": list(c.cpus),
                    "online_cpus": list(c.online_cpus),
                    "capacity": c.capacity,
                    "max_freq_khz": c.max_freq_khz,
                }
                for c in self.clusters
            ],
        }


def compute_ecore_uclamp_max(e_capacity: int) -> int:
    """Compute a uclamp.max that fits strictly within E-core capacity under Linux EAS.

    Linux's fits_capacity() checks util * 1280 < cap * 1024 (the 20% capacity margin).
    Using (e_capacity * 1024) // 1280 - 1 guarantees EAS packs capped background tasks
    onto E cores without triggering misfit migration while still letting schedutil
    ramp E cores near their full frequency when busy.
    """
    if e_capacity <= 1:
        return 1
    cap = (e_capacity * 1024) // 1280 - 1
    return max(1, min(SCHED_CAPACITY_SCALE, cap))


def _discover_present_cpus(cpu_root: str) -> list[int]:
    present_text = _read_text(os.path.join(cpu_root, "present"))
    if present_text:
        try:
            cpus = parse_cpulist(present_text)
            if cpus:
                return cpus
        except ValueError:
            pass
    cpus = []
    try:
        entries = os.listdir(cpu_root)
    except OSError:
        return []
    for name in entries:
        m = _CPU_DIR_RE.match(name)
        if m:
            cpus.append(int(m.group(1)))
    return sorted(cpus)


def _is_cpu_online(cpu_root: str, cpu: int, online_set: set[int] | None) -> bool:
    if online_set is not None:
        return cpu in online_set
    val = _read_text(os.path.join(cpu_root, f"cpu{cpu}", "online"))
    if val is None:
        # cpu0 often has no 'online' file on Linux and is always online.
        return True
    return val == "1"


def discover_topology(cpu_root: str = CPU_SYSFS) -> CpuTopology:
    """Discover CPU clusters, capacities, E/P sets, and E-core uclamp.max dynamically."""
    present_cpus = _discover_present_cpus(cpu_root)

    online_text = _read_text(os.path.join(cpu_root, "online"))
    online_set: set[int] | None = None
    if online_text:
        try:
            online_set = set(parse_cpulist(online_text))
        except ValueError:
            online_set = None

    raw_caps: dict[int, int] = {}
    offline_cpus: list[int] = []
    for cpu in present_cpus:
        online = _is_cpu_online(cpu_root, cpu, online_set)
        if not online:
            offline_cpus.append(cpu)
        cap = _read_int(os.path.join(cpu_root, f"cpu{cpu}", "cpu_capacity"))
        if cap is not None and cap > 0:
            raw_caps[cpu] = cap

    # Parse cpufreq/policy*/related_cpus (and fall back to affected_cpus if needed).
    cpufreq_dir = os.path.join(cpu_root, "cpufreq")
    policy_groups: list[tuple[int, list[int], int | None]] = []
    try:
        policy_entries = os.listdir(cpufreq_dir)
    except OSError:
        policy_entries = []

    for name in policy_entries:
        m = _POLICY_DIR_RE.match(name)
        if not m:
            continue
        pid = int(m.group(1))
        pdir = os.path.join(cpufreq_dir, name)
        cpus_text = _read_text(os.path.join(pdir, "related_cpus"))
        if not cpus_text:
            cpus_text = _read_text(os.path.join(pdir, "affected_cpus"))
        if not cpus_text:
            continue
        try:
            cpus = parse_cpulist(cpus_text)
        except ValueError:
            continue
        if not cpus:
            continue
        max_freq = _read_int(os.path.join(pdir, "cpuinfo_max_freq"))
        policy_groups.append((pid, cpus, max_freq))

    policy_groups.sort(key=lambda item: item[0])

    # Include any CPU discovered from policy related_cpus even if offline/missing in cpu* scan.
    all_cpus_set = set(present_cpus)
    for _, cpus, _ in policy_groups:
        all_cpus_set.update(cpus)
    all_cpus = sorted(all_cpus_set)

    # Recompute offline list across all known CPUs.
    offline_cpus = [c for c in all_cpus if not _is_cpu_online(cpu_root, c, online_set)]
    offline_set = set(offline_cpus)

    # Build clusters and propagate capacity across offline siblings in the same policy cluster.
    clusters: list[CpuCluster] = []
    cpu_capacities: dict[int, int] = dict(raw_caps)
    covered_cpus: set[int] = set()

    for pid, cpus, max_freq in policy_groups:
        covered_cpus.update(cpus)
        caps_in_cluster = [raw_caps[c] for c in cpus if c in raw_caps]
        cluster_cap = max(caps_in_cluster) if caps_in_cluster else None
        if cluster_cap is not None:
            for c in cpus:
                cpu_capacities.setdefault(c, cluster_cap)
        online_in_cluster = tuple(c for c in cpus if c not in offline_set)
        clusters.append(
            CpuCluster(
                policy_id=pid,
                cpus=tuple(cpus),
                online_cpus=online_in_cluster,
                capacity=cluster_cap,
                max_freq_khz=max_freq,
            )
        )

    # Fallback: if a system has cpu_capacity without cpufreq policies, group by capacity.
    uncovered = [c for c in all_cpus if c not in covered_cpus]
    if uncovered:
        by_cap: dict[int | None, list[int]] = {}
        for c in uncovered:
            by_cap.setdefault(cpu_capacities.get(c), []).append(c)
        next_pid = (max((cl.policy_id for cl in clusters), default=-1) + 1)
        for cap_val in sorted(by_cap, key=lambda x: (-1 if x is None else x)):
            group = sorted(by_cap[cap_val])
            online_in_group = tuple(c for c in group if c not in offline_set)
            clusters.append(
                CpuCluster(
                    policy_id=next_pid,
                    cpus=tuple(group),
                    online_cpus=online_in_group,
                    capacity=cap_val,
                    max_freq_khz=None,
                )
            )
            next_pid += 1

    # Infer missing capacity for fully-offlined clusters if max_freq_khz is known relative to an online cluster.
    known_freq_cap = [
        (cl.max_freq_khz, cl.capacity)
        for cl in clusters
        if cl.max_freq_khz and cl.capacity
    ]
    if known_freq_cap:
        updated_clusters: list[CpuCluster] = []
        for cl in clusters:
            if cl.capacity is None and cl.max_freq_khz:
                # Match another cluster with the exact same max_freq_khz first (e.g. twin P clusters on Max/Ultra).
                matched = next((cap for freq, cap in known_freq_cap if freq == cl.max_freq_khz), None)
                if matched is not None:
                    for c in cl.cpus:
                        cpu_capacities.setdefault(c, matched)
                    cl = CpuCluster(
                        policy_id=cl.policy_id,
                        cpus=cl.cpus,
                        online_cpus=cl.online_cpus,
                        capacity=matched,
                        max_freq_khz=cl.max_freq_khz,
                    )
            updated_clusters.append(cl)
        clusters = updated_clusters

    distinct_caps = sorted(set(cpu_capacities.values()))
    if len(distinct_caps) >= 2:
        e_cap = distinct_caps[0]
        p_cap = distinct_caps[-1]
        is_asymmetric = e_cap < p_cap
    elif len(distinct_caps) == 1:
        e_cap = None
        p_cap = distinct_caps[0]
        is_asymmetric = False
    else:
        e_cap = None
        p_cap = None
        is_asymmetric = False

    if is_asymmetric and e_cap is not None and p_cap is not None:
        e_cpus = tuple(sorted(c for c, cap in cpu_capacities.items() if cap == e_cap))
        p_cpus = tuple(sorted(c for c, cap in cpu_capacities.items() if cap == p_cap))
        other_cpus = tuple(
            sorted(c for c, cap in cpu_capacities.items() if e_cap < cap < p_cap)
        )
        ecore_uclamp_max = compute_ecore_uclamp_max(e_cap)
    else:
        e_cpus = ()
        p_cpus = tuple(sorted(all_cpus))
        other_cpus = ()
        ecore_uclamp_max = None

    return CpuTopology(
        clusters=tuple(clusters),
        cpu_capacities=cpu_capacities,
        e_cpus=e_cpus,
        p_cpus=p_cpus,
        other_cpus=other_cpus,
        offline_cpus=tuple(sorted(offline_cpus)),
        e_capacity=e_cap,
        p_capacity=p_cap,
        is_asymmetric=is_asymmetric,
        ecore_uclamp_max=ecore_uclamp_max,
    )
