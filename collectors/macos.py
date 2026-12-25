"""macOS-Stub (später: /Applications & Homebrew)."""
from __future__ import annotations

from datetime import datetime
from typing import Dict, List

from collectors.base import BaseCollector
from core.models import AppRecord


class MacOSCollector(BaseCollector):
    def collect_apps(self) -> List[AppRecord]:
        # TODO: /Applications, Homebrew
        return []

    def check_updates(self, apps: List[AppRecord]) -> List[AppRecord]:
        return apps

    def detect_usage(self, apps: List[AppRecord]) -> Dict[str, datetime]:
        return {}
