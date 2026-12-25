"""Datenmodelle."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Optional

VERSION_DIFF_TYPES = ("none", "patch", "minor", "major", "unknown")
STATUSES = ("green", "yellow", "red", "unknown")
INSTALL_REASONS = ("manual", "auto")


@dataclass
class AppRecord:
    name: str
    version_installed: Optional[str] = None
    version_available: Optional[str] = None
    version_diff_type: str = "unknown"  # none/patch/minor/major/unknown
    publisher: Optional[str] = None
    install_date: Optional[datetime] = None
    last_used: Optional[datetime] = None
    install_path: Optional[str] = None
    install_location: Optional[str] = None
    executable_path: Optional[str] = None
    uninstall_string: Optional[str] = None
    registry_key: Optional[str] = None
    winget_id: Optional[str] = None
    package_full_name: Optional[str] = None
    is_orphaned: bool = False
    source: str = ""  # z. B. registry_hklm, registry_hkcu, appx
    is_system_component: bool = False
    install_reason: Optional[str] = None  # "manual", "auto" oder None (z. B. Windows/unbekannt)
    score: Optional[float] = None
    status: Optional[str] = None  # green/yellow/red/unknown
    recommendation: str = "OK"
    note: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        for key in ("install_date", "last_used"):
            if d[key] is not None:
                d[key] = d[key].isoformat()
        return d
