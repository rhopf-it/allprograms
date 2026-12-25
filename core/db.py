"""SQLite-Persistenz für Scans und App-Snapshots."""
from __future__ import annotations

import sqlite3
import sys
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Iterator, Optional, Sequence

from core.models import AppRecord

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "allprograms.db"

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scanned_at TEXT NOT NULL,
    platform TEXT NOT NULL,
    total_apps INTEGER NOT NULL,
    green_count INTEGER NOT NULL DEFAULT 0,
    yellow_count INTEGER NOT NULL DEFAULT 0,
    red_count INTEGER NOT NULL DEFAULT 0,
    unknown_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS app_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    version_installed TEXT,
    version_available TEXT,
    version_diff_type TEXT NOT NULL,
    publisher TEXT,
    install_date TEXT,
    last_used TEXT,
    install_path TEXT,
    install_location TEXT,
    executable_path TEXT,
    uninstall_string TEXT,
    registry_key TEXT,
    winget_id TEXT,
    package_full_name TEXT,
    is_orphaned INTEGER NOT NULL DEFAULT 0,
    source TEXT NOT NULL,
    is_system_component INTEGER NOT NULL DEFAULT 0,
    install_reason TEXT,
    score REAL,
    status TEXT,
    recommendation TEXT NOT NULL DEFAULT 'OK',
    note TEXT NOT NULL DEFAULT '',
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_snapshots_scan_id ON app_snapshots(scan_id);
CREATE INDEX IF NOT EXISTS idx_snapshots_name ON app_snapshots(name);
"""


@contextmanager
def _connect(db_path: Path | str = DEFAULT_DB_PATH) -> Iterator[sqlite3.Connection]:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def init_db(db_path: Path | str = DEFAULT_DB_PATH) -> Path:
    """Initialisiert die SQLite-Datenbank und legt den Ordner bei Bedarf an."""
    path = Path(db_path)
    with _connect(path) as conn:
        conn.executescript(SCHEMA_SQL)
        cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(app_snapshots)").fetchall()
        }
        snapshot_migrations = [
            ("recommendation", "TEXT NOT NULL DEFAULT 'OK'"),
            ("install_location", "TEXT"),
            ("executable_path", "TEXT"),
            ("uninstall_string", "TEXT"),
            ("registry_key", "TEXT"),
            ("winget_id", "TEXT"),
            ("package_full_name", "TEXT"),
            ("is_orphaned", "INTEGER NOT NULL DEFAULT 0"),
            ("install_reason", "TEXT"),
        ]
        for col_name, col_def in snapshot_migrations:
            if col_name not in cols:
                conn.execute(
                    f"ALTER TABLE app_snapshots ADD COLUMN {col_name} {col_def}"
                )
        scan_cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(scans)").fetchall()
        }
        if "unknown_count" not in scan_cols:
            conn.execute(
                "ALTER TABLE scans ADD COLUMN unknown_count INTEGER NOT NULL DEFAULT 0"
            )
    return path


def _dt_to_iso(dt: Optional[datetime]) -> Optional[str]:
    return dt.isoformat() if dt is not None else None


def _iso_to_dt(val: Optional[str]) -> Optional[datetime]:
    if not val:
        return None
    try:
        dt = datetime.fromisoformat(val)
        return dt.replace(tzinfo=None) if dt.tzinfo is not None else dt
    except ValueError:
        return None


def merge_historical_last_used(
    apps: Sequence[AppRecord],
    db_path: Path | str = DEFAULT_DB_PATH,
) -> int:
    """Übernimmt bekannte neuere/gültige last_used-Werte aus früheren Scans.

    Verhindert den Verlust historischer Nutzungsdaten, wenn ein neuer Scan
    `None` (oder einen älteren Registry-Zeitstempel) liefert.
    Gibt die Anzahl aktualisierter Einträge zurück.
    """
    init_db(db_path)
    by_name: dict[str, datetime] = {}
    path_candidates: dict[str, set[str]] = {}
    by_path: dict[str, datetime] = {}

    with _connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT name, install_path, last_used
            FROM app_snapshots
            WHERE last_used IS NOT NULL AND last_used != ''
            """
        ).fetchall()

    for r in rows:
        dt = _iso_to_dt(r["last_used"])
        if dt is None:
            continue
        key = (r["name"] or "").strip().lower()
        if key and (key not in by_name or dt > by_name[key]):
            by_name[key] = dt
        raw_path = (r["install_path"] or "").strip().lower()
        if raw_path and len(raw_path) > 3:
            path_candidates.setdefault(raw_path, set()).add(key)
            if raw_path not in by_path or dt > by_path[raw_path]:
                by_path[raw_path] = dt

    updated = 0
    for app in apps:
        name_key = app.name.strip().lower()
        hist_dt = by_name.get(name_key)
        if hist_dt is None and app.install_path:
            p_key = app.install_path.strip().lower()
            if len(path_candidates.get(p_key, ())) == 1:
                hist_dt = by_path.get(p_key)
        if hist_dt is None:
            continue

        cur_dt = app.last_used
        if cur_dt is not None and cur_dt.tzinfo is not None:
            cur_dt = cur_dt.replace(tzinfo=None)

        if cur_dt is None or hist_dt > cur_dt:
            app.last_used = hist_dt
            updated += 1
    return updated


def save_scan(
    apps: Sequence[AppRecord],
    platform: Optional[str] = None,
    scanned_at: Optional[datetime] = None,
    db_path: Path | str = DEFAULT_DB_PATH,
) -> int:
    """Speichert einen Scan samt aller App-Snapshots und gibt die scan_id zurück."""
    init_db(db_path)
    merge_historical_last_used(apps, db_path=db_path)
    ts = (scanned_at or datetime.now()).isoformat()
    plat = platform or sys.platform

    green = sum(1 for a in apps if a.status == "green")
    yellow = sum(1 for a in apps if a.status == "yellow")
    red = sum(1 for a in apps if a.status == "red")
    unknown = sum(1 for a in apps if a.status == "unknown")

    with _connect(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO scans (scanned_at, platform, total_apps, green_count, yellow_count, red_count, unknown_count)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (ts, plat, len(apps), green, yellow, red, unknown),
        )
        scan_id = int(cur.lastrowid)

        rows = [
            (
                scan_id,
                app.name,
                app.version_installed,
                app.version_available,
                app.version_diff_type,
                app.publisher,
                _dt_to_iso(app.install_date),
                _dt_to_iso(app.last_used),
                app.install_path,
                app.install_location,
                app.executable_path,
                app.uninstall_string,
                app.registry_key,
                app.winget_id,
                app.package_full_name,
                1 if app.is_orphaned else 0,
                app.source,
                1 if app.is_system_component else 0,
                app.install_reason,
                app.score,
                app.status,
                app.recommendation,
                app.note,
            )
            for app in apps
        ]
        conn.executemany(
            """
            INSERT INTO app_snapshots (
                scan_id, name, version_installed, version_available, version_diff_type,
                publisher, install_date, last_used, install_path,
                install_location, executable_path, uninstall_string, registry_key,
                winget_id, package_full_name, is_orphaned,
                source, is_system_component, install_reason, score, status, recommendation, note
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
    return scan_id


def get_scans(limit: int = 20, db_path: Path | str = DEFAULT_DB_PATH) -> list[dict]:
    """Gibt die letzten Scans (neueste zuerst) als Liste von Dicts zurück."""
    init_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, scanned_at, platform, total_apps, green_count, yellow_count, red_count, unknown_count
            FROM scans
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_scan_apps(scan_id: int, db_path: Path | str = DEFAULT_DB_PATH) -> list[AppRecord]:
    """Lädt alle AppRecord-Einträge zu einer bestimmten scan_id."""
    init_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT name, version_installed, version_available, version_diff_type,
                   publisher, install_date, last_used, install_path,
                   install_location, executable_path, uninstall_string, registry_key,
                   winget_id, package_full_name, is_orphaned,
                   source, is_system_component, install_reason, score, status, recommendation, note
            FROM app_snapshots
            WHERE scan_id = ?
            ORDER BY LOWER(name) ASC
            """,
            (scan_id,),
        ).fetchall()

    return [
        AppRecord(
            name=r["name"],
            version_installed=r["version_installed"],
            version_available=r["version_available"],
            version_diff_type=r["version_diff_type"],
            publisher=r["publisher"],
            install_date=_iso_to_dt(r["install_date"]),
            last_used=_iso_to_dt(r["last_used"]),
            install_path=r["install_path"],
            install_location=r["install_location"],
            executable_path=r["executable_path"],
            uninstall_string=r["uninstall_string"],
            registry_key=r["registry_key"],
            winget_id=r["winget_id"],
            package_full_name=r["package_full_name"],
            is_orphaned=bool(r["is_orphaned"]),
            source=r["source"],
            is_system_component=bool(r["is_system_component"]),
            install_reason=r["install_reason"],
            score=r["score"],
            status=r["status"],
            recommendation=r["recommendation"] or "OK",
            note=r["note"],
        )
        for r in rows
    ]


def get_app_history(
    app_name: str,
    limit: int = 20,
    db_path: Path | str = DEFAULT_DB_PATH,
) -> list[dict]:
    """Gibt die Historie eines Programms über vergangene Scans zurück."""
    init_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT s.id AS scan_id, s.scanned_at, a.version_installed, a.version_available,
                   a.version_diff_type, a.last_used, a.score, a.status, a.recommendation, a.note
            FROM app_snapshots a
            JOIN scans s ON s.id = a.scan_id
            WHERE LOWER(a.name) = LOWER(?)
            ORDER BY s.id DESC
            LIMIT ?
            """,
            (app_name, limit),
        ).fetchall()
    return [dict(r) for r in rows]
