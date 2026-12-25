"""Wählt den Collector passend zur Plattform."""
from __future__ import annotations

import sys

from collectors.base import BaseCollector


def get_collector() -> BaseCollector:
    if sys.platform == "win32":
        from collectors.windows import WindowsCollector
        return WindowsCollector()
    if sys.platform.startswith("linux"):
        from collectors.linux import LinuxCollector
        return LinuxCollector()
    if sys.platform == "darwin":
        from collectors.macos import MacOSCollector
        return MacOSCollector()
    raise NotImplementedError(f"Plattform nicht unterstützt: {sys.platform}")
