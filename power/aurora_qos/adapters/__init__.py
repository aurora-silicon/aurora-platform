# SPDX-License-Identifier: MIT
"""Compositor adapters for aurora-qos."""

from .base import CompositorAdapter, DesktopSnapshot, WindowInfo
from .fallback import CgroupFallbackAdapter
from .gnome import GnomeAdapter
from .hyprland import HyprlandAdapter
from .kwin import KWinAdapter
from .niri import NiriAdapter
from .sway import SwayAdapter

__all__ = [
    "CgroupFallbackAdapter",
    "CompositorAdapter",
    "DesktopSnapshot",
    "GnomeAdapter",
    "HyprlandAdapter",
    "KWinAdapter",
    "NiriAdapter",
    "SwayAdapter",
    "WindowInfo",
]
