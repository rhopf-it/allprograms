"""Export-Funktionen für AppRecord-Listen (CSV und JSON)."""
from __future__ import annotations

import csv
import json
from datetime import datetime
from pathlib import Path
from typing import Optional, Sequence

from core.models import AppRecord

DEFAULT_EXPORTS_DIR = Path(__file__).resolve().parent.parent / "exports"

CSV_FIELDNAMES = [
    "name",
    "version_installed",
    "version_available",
    "version_diff_type",
    "publisher",
    "install_date",
    "last_used",
    "install_path",
    "install_location",
    "executable_path",
    "uninstall_string",
    "registry_key",
    "winget_id",
    "package_full_name",
    "is_orphaned",
    "source",
    "is_system_component",
    "install_reason",
    "score",
    "status",
    "recommendation",
    "note",
]


def _resolve_output_path(
    ext: str,
    output_path: Optional[Path | str] = None,
    exports_dir: Path | str = DEFAULT_EXPORTS_DIR,
) -> Path:
    if output_path is not None:
        target = Path(output_path)
    else:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        target = Path(exports_dir) / f"allprograms_{ts}.{ext}"
    target.parent.mkdir(parents=True, exist_ok=True)
    return target


def export_csv(
    apps: Sequence[AppRecord],
    output_path: Optional[Path | str] = None,
    exports_dir: Path | str = DEFAULT_EXPORTS_DIR,
) -> Path:
    """Exportiert AppRecord-Objekte als CSV (UTF-8-SIG für Excel)."""
    target = _resolve_output_path("csv", output_path, exports_dir)
    with target.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_FIELDNAMES)
        writer.writeheader()
        for app in apps:
            row = app.to_dict()
            writer.writerow({key: row.get(key) for key in CSV_FIELDNAMES})
    return target


def export_json(
    apps: Sequence[AppRecord],
    output_path: Optional[Path | str] = None,
    exports_dir: Path | str = DEFAULT_EXPORTS_DIR,
) -> Path:
    """Exportiert AppRecord-Objekte als formatiertes JSON (UTF-8)."""
    target = _resolve_output_path("json", output_path, exports_dir)
    payload = [app.to_dict() for app in apps]
    target.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return target
