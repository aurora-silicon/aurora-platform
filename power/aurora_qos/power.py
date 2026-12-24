# SPDX-License-Identifier: MIT
"""Read-only power profile and AC/battery source monitor for aurora-qos.

Never writes any power profile, governor, cpufreq, or sysctl knob.
"""

from __future__ import annotations

from dataclasses import dataclass
import glob
import os
import subprocess
import time
from typing import Callable

POWER_SUPPLY_ROOT = "/sys/class/power_supply"
PLATFORM_PROFILE_GLOB = "/sys/class/platform-profile/*/profile"
ACPI_PLATFORM_PROFILE = "/sys/firmware/acpi/platform_profile"
PPD_SERVICES = (
    ("org.freedesktop.UPower.PowerProfiles", "/org/freedesktop/UPower/PowerProfiles"),
    ("net.hadess.PowerProfiles", "/net/hadess/PowerProfiles"),
)
VALID_PROFILES = frozenset({"power-saver", "balanced", "performance"})
PLATFORM_PROFILE_MAP = {
    "low-power": "power-saver",
    "power-saver": "power-saver",
    "balanced": "balanced",
    "performance": "performance",
}


@dataclass(frozen=True)
class PowerState:
    profile: str = "balanced"
    on_ac: bool = True

    @property
    def is_power_saver(self) -> bool:
        return self.profile == "power-saver"


def read_power_supply_on_ac(root: str = POWER_SUPPLY_ROOT) -> bool:
    """Return True on AC power or desktop (no system battery), False on battery."""
    has_battery = False
    mains_online = False
    try:
        entries = sorted(os.listdir(root))
    except OSError:
        return True

    for name in entries:
        base = os.path.join(root, name)
        try:
            with open(os.path.join(base, "type"), encoding="utf-8") as fh:
                kind = fh.read().strip()
        except OSError:
            continue
        if kind == "Battery":
            try:
                with open(os.path.join(base, "scope"), encoding="utf-8") as fh:
                    if fh.read().strip() == "Device":
                        continue
            except OSError:
                pass
            has_battery = True
        elif kind in ("Mains", "USB", "USB_PD", "USB_C"):
            try:
                with open(os.path.join(base, "online"), encoding="utf-8") as fh:
                    if fh.read().strip() == "1":
                        mains_online = True
            except OSError:
                pass

    if not has_battery:
        return True
    return mains_online


def read_sysfs_platform_profile(
    profile_glob: str | None = None,
    acpi_path: str | None = None,
) -> str | None:
    """Zero-fork sysfs read for kernel platform_profile, mapped to PPD profile names."""
    glob_pat = PLATFORM_PROFILE_GLOB if profile_glob is None else profile_glob
    acpi = ACPI_PLATFORM_PROFILE if acpi_path is None else acpi_path
    paths = sorted(glob.glob(glob_pat))
    paths.append(acpi)
    for path in paths:
        try:
            with open(path, encoding="utf-8") as fh:
                raw = fh.read().strip().lower()
        except OSError:
            continue
        mapped = PLATFORM_PROFILE_MAP.get(raw)
        if mapped is not None:
            return mapped
    return None


def read_active_profile(runner=None) -> str:
    """Read-only query for active power profile (sysfs first when no runner is injected, busctl fallback)."""
    if runner is None:
        sysfs_prof = read_sysfs_platform_profile()
        if sysfs_prof is not None:
            return sysfs_prof
    run = runner or subprocess.run
    for name, path in PPD_SERVICES:
        try:
            res = run(
                ["busctl", "--system", "get-property", name, path, name, "ActiveProfile"],
                capture_output=True,
                text=True,
                timeout=2,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        if res.returncode == 0 and res.stdout.startswith("s "):
            val = res.stdout[2:].strip().strip('"').lower()
            if val in VALID_PROFILES:
                return val
    return "balanced"


class PowerMonitor:
    """Cached read-only power profile and AC/battery tracker."""

    def __init__(
        self,
        *,
        power_supply_root: str = POWER_SUPPLY_ROOT,
        profile_reader: Callable[[], str] | None = None,
        ac_reader: Callable[[], bool] | None = None,
        refresh_interval: float = 5.0,
        clock: Callable[[], float] = time.monotonic,
    ):
        self._power_supply_root = power_supply_root
        self._profile_reader = profile_reader or read_active_profile
        self._ac_reader = ac_reader or (lambda: read_power_supply_on_ac(self._power_supply_root))
        self._refresh_interval = refresh_interval
        self._clock = clock
        self._last_check: float = -1e9
        self._state = PowerState()

    def current(self, force: bool = False, now: float | None = None) -> PowerState:
        t = self._clock() if now is None else now
        if force or (t - self._last_check) >= self._refresh_interval:
            profile = self._profile_reader()
            on_ac = self._ac_reader()
            self._state = PowerState(profile=profile, on_ac=on_ac)
            self._last_check = t
        return self._state
