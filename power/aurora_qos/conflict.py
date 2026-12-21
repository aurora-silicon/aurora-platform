# SPDX-License-Identifier: MIT
"""Conflict detection against legacy omarchy-mac-focus-boost.service."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
import subprocess
import sys

from .state import read_proc_starttime

CONFLICT_UNIT = "omarchy-mac-focus-boost.service"
CONFLICT_STATE_FILE = "/run/omarchy-mac-focus-boost-state.json"
ENABLED_STATES = frozenset({"enabled", "enabled-runtime"})


@dataclass
class ConflictReport:
    has_conflict: bool = False
    reasons: list[str] = field(default_factory=list)


def _is_pid_alive(pid: int, starttime: int | None = None, proc_root: str = "/proc") -> bool:
    if pid <= 0:
        return False
    proc_dir = os.path.join(proc_root, str(pid))
    if not os.path.isdir(proc_dir):
        return False
    if starttime is not None:
        cur_start = read_proc_starttime(pid, proc_root=proc_root)
        if cur_start is None or cur_start != starttime:
            return False
    return True


def detect_conflict(
    *,
    unit: str = CONFLICT_UNIT,
    state_file: str = CONFLICT_STATE_FILE,
    proc_root: str = "/proc",
    runner=None,
) -> ConflictReport:
    """Check whether omarchy-mac-focus-boost is active, enabled, or holds a live state PID."""
    run = runner or subprocess.run
    report = ConflictReport()

    # 1. Active check.
    try:
        active = run(
            ["systemctl", "is-active", "--quiet", unit],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if active.returncode == 0:
            report.has_conflict = True
            report.reasons.append(f"{unit} is active")
    except (OSError, subprocess.TimeoutExpired):
        pass

    # 2. Enabled check (disabled / masked / not-found are NOT conflicts).
    try:
        enabled = run(
            ["systemctl", "is-enabled", unit],
            capture_output=True,
            text=True,
            timeout=5,
        )
        state_str = (enabled.stdout or "").strip().lower()
        if state_str in ENABLED_STATES:
            report.has_conflict = True
            report.reasons.append(f"{unit} is {state_str}")
    except (OSError, subprocess.TimeoutExpired):
        pass

    # 3. Live PID check in /run/omarchy-mac-focus-boost-state.json.
    try:
        with open(state_file, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError, RecursionError):
        data = None

    if isinstance(data, dict):
        raw_pid = data.get("pid") if data.get("pid") is not None else data.get("daemon_pid")
        raw_start = data.get("starttime")
        try:
            pid = int(raw_pid) if raw_pid is not None else -1
        except (TypeError, ValueError):
            pid = -1
        try:
            starttime = int(raw_start) if raw_start is not None else None
        except (TypeError, ValueError):
            starttime = None
        if pid > 0 and _is_pid_alive(pid, starttime=starttime, proc_root=proc_root):
            report.has_conflict = True
            report.reasons.append(f"{state_file} references live pid {pid}")

    return report


def check_conflict(
    *,
    unit: str = CONFLICT_UNIT,
    state_file: str = CONFLICT_STATE_FILE,
    proc_root: str = "/proc",
    runner=None,
    quiet: bool = False,
) -> int:
    """Exit code helper for systemd ExecCondition=: 0 if clear, 1 if conflict detected."""
    report = detect_conflict(
        unit=unit,
        state_file=state_file,
        proc_root=proc_root,
        runner=runner,
    )
    if report.has_conflict:
        if not quiet:
            reasons = "; ".join(report.reasons)
            print(
                f"aurora-qos: conflict detected ({reasons}); refusing to run alongside {unit}",
                file=sys.stderr,
                flush=True,
            )
        return 1
    return 0
