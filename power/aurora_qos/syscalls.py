# SPDX-License-Identifier: MIT
"""Zero-fork Linux scheduler and I/O priority syscall wrappers via ctypes.

Provides sched_setattr, sched_getattr, ioprio_set, and ioprio_get for aarch64
and x86_64 with graceful EOPNOTSUPP fallback when kernel uclamp is unavailable.
Intentionally omits CPU affinity and RLIMIT_RTTIME manipulation.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
import ctypes
import ctypes.util
import errno
import os
import platform

# Linux scheduling policies (<linux/sched.h>)
SCHED_NORMAL = 0
SCHED_OTHER = 0
SCHED_FIFO = 1
SCHED_RR = 2
SCHED_BATCH = 3
SCHED_IDLE = 5
SCHED_DEADLINE = 6
SCHED_EXT = 7

RT_POLICIES = frozenset({SCHED_FIFO, SCHED_RR, SCHED_DEADLINE})
PROTECTED_POLICIES = frozenset({SCHED_FIFO, SCHED_RR, SCHED_DEADLINE, SCHED_IDLE, SCHED_EXT})

# sched_attr.sched_flags (<linux/sched/types.h>)
SCHED_FLAG_RESET_ON_FORK = 0x01
SCHED_FLAG_RECLAIM = 0x02
SCHED_FLAG_DL_OVERRUN = 0x04
SCHED_FLAG_KEEP_POLICY = 0x08
SCHED_FLAG_KEEP_PARAMS = 0x10
SCHED_FLAG_UTIL_CLAMP_MIN = 0x20
SCHED_FLAG_UTIL_CLAMP_MAX = 0x40
SCHED_FLAG_KEEP_ALL = SCHED_FLAG_KEEP_POLICY | SCHED_FLAG_KEEP_PARAMS
SCHED_FLAG_UTIL_CLAMP = SCHED_FLAG_UTIL_CLAMP_MIN | SCHED_FLAG_UTIL_CLAMP_MAX

UCLAMP_RESET = 0xFFFFFFFF
UCLAMP_MIN_DEFAULT = 0
UCLAMP_MAX_DEFAULT = 1024

# I/O priority (<linux/ioprio.h>)
IOPRIO_WHO_PROCESS = 1
IOPRIO_WHO_PGRP = 2
IOPRIO_WHO_USER = 3

IOPRIO_CLASS_NONE = 0
IOPRIO_CLASS_RT = 1
IOPRIO_CLASS_BE = 2
IOPRIO_CLASS_IDLE = 3

IOPRIO_CLASS_SHIFT = 13
IOPRIO_PRIO_MASK = (1 << IOPRIO_CLASS_SHIFT) - 1


def ioprio_prio_value(cls: int, data: int = 0) -> int:
    return (int(cls) << IOPRIO_CLASS_SHIFT) | (int(data) & IOPRIO_PRIO_MASK)


def ioprio_prio_class(mask: int) -> int:
    return (int(mask) >> IOPRIO_CLASS_SHIFT) & 0x7


def ioprio_prio_data(mask: int) -> int:
    return int(mask) & IOPRIO_PRIO_MASK


class SchedAttr(ctypes.Structure):
    """Exact 56-byte Linux struct sched_attr (ABI stable on aarch64 and x86_64)."""

    _fields_ = [
        ("size", ctypes.c_uint32),
        ("sched_policy", ctypes.c_uint32),
        ("sched_flags", ctypes.c_uint64),
        ("sched_nice", ctypes.c_int32),
        ("sched_priority", ctypes.c_uint32),
        ("sched_runtime", ctypes.c_uint64),
        ("sched_deadline", ctypes.c_uint64),
        ("sched_period", ctypes.c_uint64),
        ("sched_util_min", ctypes.c_uint32),
        ("sched_util_max", ctypes.c_uint32),
    ]

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        if self.size == 0:
            self.size = ctypes.sizeof(SchedAttr)

    def clone(self) -> SchedAttr:
        copy = SchedAttr()
        ctypes.memmove(ctypes.byref(copy), ctypes.byref(self), ctypes.sizeof(SchedAttr))
        return copy


SCHED_ATTR_SIZE = ctypes.sizeof(SchedAttr)
assert SCHED_ATTR_SIZE == 56, f"SchedAttr must be 56 bytes, got {SCHED_ATTR_SIZE}"


# Architecture syscall numbers (<asm/unistd.h>)
_SYSCALL_NUMBERS: dict[str, dict[str, int]] = {
    "aarch64": {
        "ioprio_set": 30,
        "ioprio_get": 31,
        "sched_setattr": 274,
        "sched_getattr": 275,
    },
    "x86_64": {
        "ioprio_set": 251,
        "ioprio_get": 252,
        "sched_setattr": 314,
        "sched_getattr": 315,
    },
}


def syscall_numbers_for_arch(machine: str | None = None) -> dict[str, int]:
    arch = (machine or platform.machine()).lower()
    if arch == "arm64":
        arch = "aarch64"
    elif arch == "amd64":
        arch = "x86_64"
    if arch not in _SYSCALL_NUMBERS:
        raise NotImplementedError(f"unsupported architecture for aurora-qos syscalls: {arch!r}")
    return dict(_SYSCALL_NUMBERS[arch])


class SyscallOps(ABC):
    """Injectable interface for scheduler and I/O priority syscalls."""

    uclamp_supported: bool = True

    @abstractmethod
    def sched_getattr(self, tid: int) -> SchedAttr:
        """Read struct sched_attr for thread tid."""

    @abstractmethod
    def sched_setattr(self, tid: int, attr: SchedAttr) -> None:
        """Apply struct sched_attr to thread tid (with EOPNOTSUPP uclamp fallback)."""

    @abstractmethod
    def ioprio_get(self, tid: int, who: int = IOPRIO_WHO_PROCESS) -> int:
        """Read I/O priority mask for thread/process tid."""

    @abstractmethod
    def ioprio_set(self, tid: int, ioprio: int, who: int = IOPRIO_WHO_PROCESS) -> None:
        """Set I/O priority mask for thread/process tid."""


class LinuxSyscallOps(SyscallOps):
    """Direct libc.syscall implementation for Linux aarch64 and x86_64."""

    def __init__(self, machine: str | None = None, libc=None):
        self._nr = syscall_numbers_for_arch(machine)
        if libc is None:
            libc_name = ctypes.util.find_library("c") or "libc.so.6"
            libc = ctypes.CDLL(libc_name, use_errno=True)
        self._libc = libc
        self._syscall = libc.syscall
        if hasattr(self._syscall, "restype"):
            self._syscall.restype = ctypes.c_long
        self.uclamp_supported = True

    def _raw_sched_setattr(self, tid: int, attr: SchedAttr) -> int:
        attr.size = SCHED_ATTR_SIZE
        ctypes.set_errno(0)
        rc = self._syscall(
            ctypes.c_long(self._nr["sched_setattr"]),
            ctypes.c_int(tid),
            ctypes.byref(attr),
            ctypes.c_uint(0),
        )
        return int(rc)

    def sched_getattr(self, tid: int) -> SchedAttr:
        attr = SchedAttr()
        attr.size = SCHED_ATTR_SIZE
        ctypes.set_errno(0)
        rc = self._syscall(
            ctypes.c_long(self._nr["sched_getattr"]),
            ctypes.c_int(tid),
            ctypes.byref(attr),
            ctypes.c_uint(SCHED_ATTR_SIZE),
            ctypes.c_uint(0),
        )
        if rc != 0:
            err = ctypes.get_errno() or errno.EINVAL
            raise OSError(err, os.strerror(err))
        return attr

    def sched_setattr(self, tid: int, attr: SchedAttr) -> None:
        working = attr.clone()
        working.size = SCHED_ATTR_SIZE

        if not self.uclamp_supported and (working.sched_flags & SCHED_FLAG_UTIL_CLAMP):
            working.sched_flags &= ~SCHED_FLAG_UTIL_CLAMP
            working.sched_util_min = 0
            working.sched_util_max = 0
            if working.sched_flags == SCHED_FLAG_KEEP_ALL:
                return

        rc = self._raw_sched_setattr(tid, working)
        if rc == 0:
            return

        err = ctypes.get_errno() or errno.EINVAL
        if err == errno.EOPNOTSUPP and (working.sched_flags & SCHED_FLAG_UTIL_CLAMP):
            # Kernel lacks CONFIG_UCLAMP_TASK: disable uclamp globally and retry policy/nice if needed.
            self.uclamp_supported = False
            fallback = working.clone()
            fallback.sched_flags &= ~SCHED_FLAG_UTIL_CLAMP
            fallback.sched_util_min = 0
            fallback.sched_util_max = 0
            if (fallback.sched_flags & SCHED_FLAG_KEEP_ALL) == SCHED_FLAG_KEEP_ALL:
                return
            rc2 = self._raw_sched_setattr(tid, fallback)
            if rc2 == 0:
                return
            err = ctypes.get_errno() or errno.EINVAL

        raise OSError(err, os.strerror(err))

    def ioprio_get(self, tid: int, who: int = IOPRIO_WHO_PROCESS) -> int:
        ctypes.set_errno(0)
        rc = self._syscall(
            ctypes.c_long(self._nr["ioprio_get"]),
            ctypes.c_int(who),
            ctypes.c_int(tid),
        )
        if rc < 0:
            err = ctypes.get_errno() or errno.EINVAL
            raise OSError(err, os.strerror(err))
        return int(rc)

    def ioprio_set(self, tid: int, ioprio: int, who: int = IOPRIO_WHO_PROCESS) -> None:
        ctypes.set_errno(0)
        rc = self._syscall(
            ctypes.c_long(self._nr["ioprio_set"]),
            ctypes.c_int(who),
            ctypes.c_int(tid),
            ctypes.c_int(ioprio),
        )
        if rc < 0:
            err = ctypes.get_errno() or errno.EINVAL
            raise OSError(err, os.strerror(err))
