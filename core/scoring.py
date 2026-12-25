"""Objektives Scoring-Modell für installierte Programme."""
from __future__ import annotations

import json
import logging
import re
from datetime import datetime
from pathlib import Path
from typing import Iterable, Optional

from core.models import AppRecord

log = logging.getLogger(__name__)

DEFAULT_WHITELIST_PATH = Path(__file__).resolve().parent.parent / "config" / "whitelist.json"

WEIGHT_FRESHNESS = 0.55
WEIGHT_USAGE = 0.35
WEIGHT_QUALITY = 0.10

FRESHNESS_SCORES: dict[str, float] = {
    "none": 100.0,
    "patch": 75.0,
    "minor": 60.0,
    "major": 5.0,
    "unknown": 85.0,
}

UNUSED_RED_DAYS = 180


def load_whitelist(path: Path = DEFAULT_WHITELIST_PATH) -> dict:
    """Lädt die Systemkomponenten-Whitelist aus JSON."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        log.warning("Whitelist nicht lesbar (%s): %s", path, exc)
        return {}


def is_whitelisted_system_component(app: AppRecord, whitelist: dict) -> bool:
    """Prüft, ob ein AppRecord laut Whitelist eine Systemkomponente ist."""
    name = app.name.lower()
    for pat in whitelist.get("name_patterns", []):
        if pat.lower() in name:
            return True

    pub = (app.publisher or "").lower()
    for pat in whitelist.get("publisher_patterns", []):
        if pat.lower() in pub:
            return True

    if app.source == "appx":
        for prefix in whitelist.get("appx_name_prefixes", []):
            if name.startswith(prefix.lower()):
                return True

    if app.source in ("apt", "pacman", "dnf", "flatpak"):
        for exc_pat in whitelist.get("linux_exclude_regex", []):
            try:
                if re.search(exc_pat, app.name, re.IGNORECASE):
                    return False
            except re.error:
                continue
        for rx_pat in whitelist.get("linux_name_regex", []):
            try:
                if re.search(rx_pat, app.name, re.IGNORECASE):
                    return True
            except re.error:
                continue

    return False


def _days_since(dt: datetime, now: datetime) -> int:
    """Berechnet die vergangenen Tage zwischen dt und now (tz-sicher)."""
    if dt.tzinfo is not None and now.tzinfo is None:
        now_cmp = datetime.now(dt.tzinfo)
    elif dt.tzinfo is None and now.tzinfo is not None:
        now_cmp = now.replace(tzinfo=None)
    else:
        now_cmp = now
    return max(0, (now_cmp - dt).days)


def _freshness_score(
    app: AppRecord,
    quality: float,
    now: datetime,
) -> float:
    if app.version_diff_type != "unknown":
        return FRESHNESS_SCORES.get(app.version_diff_type, FRESHNESS_SCORES["unknown"])

    # Programme ohne winget-Update-Info nicht pauschal abstrafen, wenn sie
    # kürzlich genutzt wurden oder eine saubere Datenqualität aufweisen.
    if app.last_used is not None:
        if _days_since(app.last_used, now) <= 90:
            return FRESHNESS_SCORES["unknown"]
        return 60.0

    return FRESHNESS_SCORES["unknown"] if quality >= 70.0 else 60.0


def _usage_score(last_used: datetime, now: datetime) -> float:
    days = _days_since(last_used, now)
    if days <= 30:
        return 100.0
    if days <= 90:
        return 60.0
    if days <= 180:
        return 25.0
    return 0.0


def _quality_score(app: AppRecord, now: datetime) -> float:
    """Bewertet Metadaten-Vollständigkeit und Installationsalter (0–100)."""
    score = 0.0
    if app.version_installed:
        score += 30.0
    if app.publisher:
        score += 20.0
    if app.install_path or app.install_location or app.executable_path:
        score += 20.0
    if app.install_date is not None:
        score += 20.0
        age_days = _days_since(app.install_date, now)
        score += 10.0 if age_days <= 730 else 5.0
    return min(100.0, score)


def _status_for_score(score: float) -> str:
    if score >= 80.0:
        return "green"
    if score >= 50.0:
        return "yellow"
    return "red"


def _compute_recommendation(app: AppRecord, now: datetime) -> str:
    """Berechnet die Handlungsempfehlung nach fester Priorität."""
    if app.is_system_component:
        if app.version_diff_type == "major":
            return "System-Major-Update"
        if app.version_diff_type == "minor":
            return "System-Update empfohlen"
        if app.version_diff_type == "patch":
            return "System-Update (Patch)"
        return "System / behalten"
    if app.is_orphaned:
        return "Verwaist (Registry-Rest)"
    if app.status == "unknown":
        return "Unbekannt"
    if app.version_diff_type == "major":
        return "Major-Update empfohlen"
    if app.version_diff_type == "minor":
        return "Update empfohlen"
    if (
        app.status == "red"
        and app.last_used is not None
        and _days_since(app.last_used, now) > UNUSED_RED_DAYS
    ):
        return "Deinstallieren prüfen"
    if app.version_diff_type == "patch":
        return "Kleines Update"
    if app.status in ("yellow", "red"):
        return "Beobachten"
    return "OK"


def _format_missing_orphan_paths(app: AppRecord) -> str:
    """Formatiert die fehlenden Zielpfade eines verwaisten Registry-Eintrags."""
    if app.install_location and app.executable_path:
        return f"Ordner & EXE fehlen ({app.install_location}; {app.executable_path})"
    if app.install_location:
        return f"Installationsordner fehlt ({app.install_location})"
    if app.executable_path:
        return f"Programmdatei fehlt ({app.executable_path})"
    if app.install_path:
        return f"Zielpfad fehlt ({app.install_path})"
    return "Zielpfad nicht mehr vorhanden"


def _build_note(app: AppRecord, existing_note: str, now: datetime) -> str:
    """Erzeugt für jeden Eintrag eine kurze, menschlich lesbare Begründungsnotiz."""
    if app.is_orphaned and not app.is_system_component:
        orphan_reason = f"Verwaister Registry-Eintrag: {_format_missing_orphan_paths(app)}"
        parts = [orphan_reason]
        if existing_note:
            for chunk in existing_note.split(";"):
                cleaned = chunk.strip()
                if cleaned and cleaned not in parts and not cleaned.startswith("Verwaister Registry-Eintrag:"):
                    parts.append(cleaned)
        return "; ".join(parts)

    is_linux_src = app.source in ("apt", "pacman", "dnf", "flatpak")
    diff = app.version_diff_type
    if diff == "none":
        fresh_part = f"Aktuell laut {app.source}" if is_linux_src else "Aktuell laut winget"
    elif diff == "patch":
        fresh_part = (
            f"Patch-Update verfügbar ({app.version_available})"
            if app.version_available
            else "Patch-Update verfügbar"
        )
    elif diff == "minor":
        fresh_part = (
            f"Minor-Update verfügbar ({app.version_available})"
            if app.version_available
            else "Minor-Update verfügbar"
        )
    elif diff == "major":
        fresh_part = (
            f"Major-Update verfügbar ({app.version_available})"
            if app.version_available
            else "Major-Update verfügbar"
        )
    else:
        fresh_part = f"Keine Update-Info ({app.source})" if is_linux_src else "Kein winget-Paket"

    if app.last_used is not None:
        days = _days_since(app.last_used, now)
        if days == 0:
            usage_part = "heute genutzt"
        elif days == 1:
            usage_part = "zuletzt vor 1 Tag genutzt"
        else:
            usage_part = f"zuletzt vor {days} Tagen genutzt"
    else:
        usage_part = "keine Nutzungsdaten"

    reason_tag = ""
    if app.install_reason == "manual":
        reason_tag = "manuell installiert"
    elif app.install_reason == "auto":
        reason_tag = "Abhängigkeit"

    if app.is_system_component:
        sys_prefix = (
            f"Systemkomponente ({reason_tag})"
            if reason_tag
            else "Systemkomponente (behalten)"
        )
        if diff in ("patch", "minor", "major"):
            reason = f"{sys_prefix}; {fresh_part}, {usage_part}"
        else:
            reason = f"{sys_prefix}; {fresh_part.lower()}, {usage_part}"
    elif diff == "unknown" and app.last_used is None:
        base_unknown = (
            f"Keine Update-Info ({app.source}) und keine Nutzungsdaten"
            if is_linux_src
            else "Kein winget-Paket und keine Nutzungsdaten"
        )
        reason = f"{base_unknown} ({reason_tag})" if reason_tag else base_unknown
    else:
        reason = f"{fresh_part}, {usage_part}"
        if reason_tag:
            reason = f"{reason} ({reason_tag})"

    parts = [reason]
    if existing_note:
        for chunk in existing_note.split(";"):
            cleaned = chunk.strip()
            if cleaned and cleaned not in parts:
                parts.append(cleaned)
    return "; ".join(parts)


def score_app(
    app: AppRecord,
    now: Optional[datetime] = None,
    whitelist: Optional[dict] = None,
) -> AppRecord:
    """Berechnet Score (0–100), Status, Empfehlung und Hinweis für einen AppRecord."""
    ref_now = now or datetime.now()
    wl = whitelist if whitelist is not None else load_whitelist()
    existing_note = app.note or ""

    if is_whitelisted_system_component(app, wl):
        app.is_system_component = True

    if app.is_system_component:
        app.is_orphaned = False

    quality = _quality_score(app, ref_now)
    freshness = _freshness_score(app, quality, ref_now)

    if app.is_system_component:
        # Systemkomponenten werden nie wegen fehlender Nutzung abgewertet, aber verfügbare
        # Updates bleiben transparent als Gelb (Patch/Minor) bzw. Rot (Major) sichtbar.
        total_base = WEIGHT_FRESHNESS + WEIGHT_QUALITY
        w_fresh = WEIGHT_FRESHNESS / total_base
        w_qual = WEIGHT_QUALITY / total_base
        total = w_fresh * freshness + w_qual * quality
        if app.version_diff_type == "major":
            app.score = round(max(10.0, min(45.0, total)), 1)
            app.status = "red"
        elif app.version_diff_type == "minor":
            app.score = round(max(55.0, min(69.0, total)), 1)
            app.status = "yellow"
        elif app.version_diff_type == "patch":
            app.score = round(max(70.0, min(79.0, total)), 1)
            app.status = "yellow"
        else:
            app.score = round(max(80.0, min(100.0, total)), 1)
            app.status = "green"
    elif app.is_orphaned:
        app.score = 0.0
        app.status = "red"
    elif app.version_diff_type == "unknown" and app.last_used is None:
        # Weder Update-Quelle noch Nutzungsdaten bekannt -> ehrlich als "Unbekannt" markieren.
        app.score = None
        app.status = "unknown"
    elif app.last_used is None:
        # Bekannte Update-Quelle, aber keine Nutzungsdaten: Nutzung proportional umverteilen.
        total_base = WEIGHT_FRESHNESS + WEIGHT_QUALITY
        w_fresh = WEIGHT_FRESHNESS / total_base
        w_qual = WEIGHT_QUALITY / total_base
        total = w_fresh * freshness + w_qual * quality
        app.score = round(max(0.0, min(100.0, total)), 1)
        app.status = _status_for_score(app.score)
    else:
        usage = _usage_score(app.last_used, ref_now)
        total = (
            WEIGHT_FRESHNESS * freshness
            + WEIGHT_USAGE * usage
            + WEIGHT_QUALITY * quality
        )
        app.score = round(max(0.0, min(100.0, total)), 1)
        app.status = _status_for_score(app.score)

    app.recommendation = _compute_recommendation(app, ref_now)
    app.note = _build_note(app, existing_note, ref_now)
    return app


def score_apps(
    apps: Iterable[AppRecord],
    now: Optional[datetime] = None,
    whitelist: Optional[dict] = None,
) -> list[AppRecord]:
    """Bewertet eine Liste von AppRecord-Objekten in-place und gibt sie zurück."""
    ref_now = now or datetime.now()
    wl = whitelist if whitelist is not None else load_whitelist()
    result: list[AppRecord] = []
    for app in apps:
        result.append(score_app(app, now=ref_now, whitelist=wl))
    return result
