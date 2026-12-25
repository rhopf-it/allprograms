"""Abstrakte Collector-Basisklasse."""
from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime
from typing import Dict, List

from core.models import AppRecord


class BaseCollector(ABC):
    """Schnittstelle für plattformspezifische Collector."""

    @abstractmethod
    def collect_apps(self) -> List[AppRecord]:
        """Installierte Programme ermitteln."""

    @abstractmethod
    def check_updates(self, apps: List[AppRecord]) -> List[AppRecord]:
        """Setzt version_available / version_diff_type; gibt die Liste zurück."""

    @abstractmethod
    def detect_usage(self, apps: List[AppRecord]) -> Dict[str, datetime]:
        """Liefert Mapping Programmname -> letzte Nutzung (soweit ermittelbar)."""
