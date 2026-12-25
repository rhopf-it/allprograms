"""Gemeinsame Scan-Pipeline für UI und Headless-Modus."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Callable, Optional

from collectors.factory import get_collector
from core.db import DEFAULT_DB_PATH, merge_historical_last_used, save_scan
from core.models import AppRecord
from core.scoring import score_apps


@dataclass
class ScanResult:
    scan_id: int
    scanned_at: datetime
    apps: list[AppRecord]
    raw_source_counts: dict[str, int] | None = None
    source_counts: dict[str, int] | None = None


def run_scan(
    db_path: Path | str = DEFAULT_DB_PATH,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> ScanResult:
    """Führt einen vollständigen Scan aus, bewertet die Apps und speichert in SQLite."""
    def _notify(msg: str) -> None:
        if progress_cb is not None:
            progress_cb(msg)

    collector = get_collector()

    _notify("Sammle installierte Programme…")
    apps = collector.collect_apps()

    _notify(f"Prüfe Updates für {len(apps)} Programme…")
    apps = collector.check_updates(apps)

    _notify("Ermittle Nutzungsdaten…")
    usage = collector.detect_usage(apps)
    for app in apps:
        if app.last_used is None and app.name in usage:
            app.last_used = usage[app.name]
    merge_historical_last_used(apps, db_path=db_path)

    _notify("Bewerte Programme…")
    now = datetime.now()
    score_apps(apps, now=now)

    _notify("Speichere Scan in Datenbank…")
    scan_id = save_scan(apps, scanned_at=now, db_path=db_path)

    return ScanResult(
        scan_id=scan_id,
        scanned_at=now,
        apps=apps,
        raw_source_counts=getattr(collector, "last_raw_source_counts", None),
        source_counts=getattr(collector, "last_source_counts", None),
    )
