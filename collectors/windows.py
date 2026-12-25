"""Windows-Collector (ohne Admin-Rechte). Alle Windows-spezifischen Imports nur hier."""
from __future__ import annotations

import codecs
import csv
import ctypes
import ctypes.wintypes as wt
import io
import json
import logging
import os
import re
import subprocess
import unicodedata
import winreg  # nur Windows
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from packaging.version import InvalidVersion, Version

from collectors.base import BaseCollector
from core.models import AppRecord

log = logging.getLogger(__name__)

WHITELIST_PATH = Path(__file__).resolve().parent.parent / "config" / "whitelist.json"

UNINSTALL_SOURCES = [
    (
        winreg.HKEY_LOCAL_MACHINE,
        r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
        "registry_hklm",
        winreg.KEY_WOW64_64KEY,
        "HKLM",
    ),
    (
        winreg.HKEY_LOCAL_MACHINE,
        r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        "registry_hklm_wow64",
        0,
        "HKLM",
    ),
    (
        winreg.HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
        "registry_hkcu",
        0,
        "HKCU",
    ),
]

USERASSIST_KEY = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
APPSWITCHED_KEY = r"Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppSwitched"

# Bekannte Ordner-GUIDs aus UserAssist-/AppSwitched-Einträgen -> Umgebungsvariablen
KNOWN_FOLDERS = {
    "{6D809377-6AF0-444B-8957-A3773F02200E}": "ProgramW6432",
    "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}": "ProgramFiles(x86)",
    "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}": "SystemRoot",
    "{F38BF404-1D43-42F2-9305-67DE0B28FC23}": "SystemRoot",
    "{0762D272-C50A-4BB0-A382-697DCD729B80}": "USERPROFILE",
    "{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}": "LOCALAPPDATA",
    "{3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}": "APPDATA",
}

# System-Launcher, die in UninstallString/DisplayIcon auftauchen, aber nicht das Programm selbst sind
SYSTEM_HOST_EXES = {
    "msiexec.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "conhost.exe",
    "explorer.exe",
    "dllhost.exe",
    "svchost.exe",
}

# Generische EXE-Stämme, die nicht allein über den Dateinamen (ohne Pfad) gematcht werden dürfen
GENERIC_EXE_STEMS = {
    "uninstall",
    "uninst",
    "unins000",
    "unins001",
    "unins002",
    "uninstaller",
    "setup",
    "install",
    "installer",
    "update",
    "updater",
    "helper",
    "launcher",
    "crashpad_handler",
    "crashreporter",
    "unitycrashhandler64",
    "unitycrashhandler32",
    "createdump",
    "app",
    "main",
    "client",
    "service",
}

AUMID_NOISE_TOKENS = {
    "com",
    "org",
    "net",
    "io",
    "de",
    "md",
    "uk",
    "eu",
    "app",
    "apps",
    "desktop",
    "windows",
    "win",
    "client",
    "beta",
    "stable",
    "release",
    "squirrel",
    "electron",
    "desktopttoasts",
    "desktoptoasts",
    "startcenter",
    "writer",
    "calc",
    "impress",
    "draw",
    "inc",
    "ltd",
    "gmbh",
    "corp",
}

_PAREN_META_RE = re.compile(
    r"\(\s*(?:"
    r"x64|x86|64-?bit|32-?bit|amd64|arm64|win64|win32|"
    r"user|machine|system|all\s+users|current\s+user|"
    r"msi|exe|remove\s+only|nur\s+entfernen|"
    r"(?:x64|x86|64-?bit|32-?bit)\s+[a-z]{2}(?:-[a-z]{2})?|"
    r"[a-z]{2}-[a-z]{2}"
    r")\s*\)",
    re.IGNORECASE,
)
_TRAILING_ARCH_RE = re.compile(
    r"(?:\s+[-–—])?\s+\b(?:64-?bit|32-?bit|x64|x86|win64|win32|amd64|arm64)\s*$",
    re.IGNORECASE,
)
_TRAILING_MULTI_VER_RE = re.compile(
    r"(?:\s+[-–—]\s*|\s+version\s+|\s+v\.?\s*|\s+)"
    r"(?:[a-z]\.)?\d+\.\d+(?:[.\-+_][0-9a-z]+)*\s*$",
    re.IGNORECASE,
)
_TRAILING_V_VER_RE = re.compile(
    r"(?:\s+[-–—]\s*|\s+)(?:version\s+|v\.?)\d+(?:\.\d+)*\s*$",
    re.IGNORECASE,
)
_EXE_OR_ICON_PATH_RE = re.compile(
    r'([a-zA-Z]:\\[^",;*?<>|\r\n]*?\.(?:exe|ico|dll))',
    re.IGNORECASE,
)
_GUID_RE = re.compile(r"^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")
_WINGET_ID_RE = re.compile(r"^[A-Za-z0-9._+-]+$")


def _path_exists_or_protected(path_str: Optional[str]) -> bool:
    """Prüft defensiv, ob ein Pfad existiert.

    Gibt bei `PermissionError` (z. B. geschützte System-/WindowsApps-Ordner)
    oder nicht eingehängtem Laufwerk `True` zurück, um Fehlalarme bei der
    Verwaist-Erkennung auszuschließen.
    """
    if not path_str:
        return False
    try:
        p = Path(path_str)
        if p.anchor:
            try:
                os.stat(p.anchor)
            except FileNotFoundError:
                # Laufwerk/Netzlaufwerk aktuell nicht verbunden -> nicht als verwaist werten
                return True
            except PermissionError:
                pass
            except OSError:
                return True
        os.stat(p)
        return True
    except PermissionError:
        return True
    except FileNotFoundError:
        return False
    except OSError as exc:
        # WinError 2 / 3 = Datei/Pfad nicht gefunden; sonstige Sperren konservativ als vorhanden werten
        winerr = getattr(exc, "winerror", None)
        if winerr in (2, 3):
            return False
        return True


def _is_usable_exe_candidate(fp: Optional[Path]) -> bool:
    """Prüft, ob ein extrahierter Dateipfad als echte Programm-EXE taugt."""
    if fp is None or fp.suffix.lower() != ".exe":
        return False
    s = str(fp)
    if not (re.match(r"^[a-zA-Z]:\\", s) or s.startswith("\\\\")):
        return False
    low = s.lower()
    if fp.name.lower() in SYSTEM_HOST_EXES:
        return False
    if _is_temp_or_installer_cache_path(low):
        return False
    return True


def _select_executable_path(icon_file: Optional[Path], uninst_file: Optional[Path]) -> Optional[str]:
    """Wählt konservativ einen bereinigten EXE-Pfad aus DisplayIcon / UninstallString.

    Bevorzugt eine tatsächlich vorhandene EXE (z. B. falls DisplayIcon nach einem
    In-Place-Update veraltet ist, der Uninstaller aber existiert), und fällt nur
    dann auf den fehlenden Pfad zurück, wenn keiner der Kandidaten existiert.
    """
    valid: List[Path] = [fp for fp in (icon_file, uninst_file) if _is_usable_exe_candidate(fp)]
    if not valid:
        return None
    for fp in valid:
        if _path_exists_or_protected(str(fp)):
            return str(fp)
    return str(valid[0])


def _clean_winget_id(raw_id: Optional[str], raw_source: Optional[str] = None) -> Optional[str]:
    """Validiert eine winget-Paket-ID (keine abgeschnittenen Spalten oder ARP/MSIX-Pseudo-IDs)."""
    if not raw_id:
        return None
    s = raw_id.strip()
    if not s or s.endswith(("…", "...")):
        return None
    if s.upper().startswith(("ARP\\", "MSIX\\")):
        return None
    if not _WINGET_ID_RE.match(s):
        return None
    if raw_source:
        src_low = raw_source.strip().lower()
        if src_low and src_low not in ("winget", "msstore"):
            return None
    return s


def _evaluate_is_orphaned(app: AppRecord) -> bool:
    """Konservative Erkennung verwaister Registry-Einträge ohne Fehlalarme."""
    if not app.registry_key or app.is_system_component:
        return False
    has_loc = bool(app.install_location)
    has_exe = bool(app.executable_path)
    if not (has_loc or has_exe):
        return False
    loc_exists = _path_exists_or_protected(app.install_location) if has_loc else False
    exe_exists = _path_exists_or_protected(app.executable_path) if has_exe else False
    return (not loc_exists) and (not exe_exists)


@dataclass
class _AppMeta:
    """Interne Zusatzmetadaten für Update- und Nutzungs-Matching."""

    raw_name: str = ""
    registry_subkey: str = ""
    package_name: str = ""
    package_family_name: str = ""
    exe_paths: Set[str] = field(default_factory=set)
    exe_names: Set[str] = field(default_factory=set)
    install_dirs: Set[str] = field(default_factory=set)


def _load_whitelist() -> dict:
    try:
        return json.loads(WHITELIST_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        log.warning("Whitelist nicht lesbar (%s): %s", WHITELIST_PATH, exc)
        return {}


def _norm(text: str) -> str:
    """Einfache alphanumerische Normalisierung (inkl. Umlaute, ohne Sonderzeichen)."""
    return re.sub(r"[\W_]+", "", text.lower())


def _clean_app_name(name: str, version_installed: Optional[str] = None) -> str:
    """Bereinigt Programmnamen für das Matching zwischen Registry, winget und AUMIDs.

    Entfernt Architektur-/Benutzer-Zusätze wie '(x64)', '(64-bit)', '(User)',
    '(x64 de)', '(remove only)' sowie angehängte Versionsnummern
    (z. B. 'Ledger Wallet 4.28.0' -> 'Ledger Wallet').
    """
    if not name:
        return ""
    cleaned = name.replace("®", " ").replace("™", " ").replace("©", " ").strip()
    cleaned = _PAREN_META_RE.sub(" ", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()

    # Falls die exakt installierte Version am Ende steht, zuerst gezielt entfernen
    stripped_exact_ver = False
    if version_installed:
        ver_raw = version_installed.strip().lstrip("vV")
        if ver_raw:
            pat = re.compile(
                rf"(?:\s+[-–—]\s*|\s+version\s+|\s+v\.?\s*|\s+){re.escape(ver_raw)}\s*$",
                re.IGNORECASE,
            )
            candidate = pat.sub("", cleaned).strip()
            if len(candidate) >= 2 and candidate != cleaned:
                cleaned = candidate
                stripped_exact_ver = True

    cleaned = _TRAILING_ARCH_RE.sub("", cleaned).strip()

    # Angehängte mehrteilige Versionsnummer einmalig vom Ende entfernen (falls noch nicht erfolgt)
    if not stripped_exact_ver:
        candidate = _TRAILING_MULTI_VER_RE.sub("", cleaned).strip()
        if len(candidate) >= 2:
            cleaned = candidate
        else:
            candidate = _TRAILING_V_VER_RE.sub("", cleaned).strip()
            if len(candidate) >= 2:
                cleaned = candidate

    # Abschließend evtl. vor der Version gestandene Architektur-Tags nochmals bereinigen
    cleaned = _TRAILING_ARCH_RE.sub("", cleaned).strip(" -–—_.,")
    return cleaned or name.strip()


def _norm_clean(name: str, version_installed: Optional[str] = None) -> str:
    return _norm(_clean_app_name(name, version_installed))


def _append_note(app: AppRecord, msg: str) -> None:
    if not msg:
        return
    parts = [p.strip() for p in app.note.split(";") if p.strip()] if app.note else []
    if msg not in parts:
        parts.append(msg)
    app.note = "; ".join(parts)


def _filetime_to_datetime(ft: int) -> Optional[datetime]:
    if ft <= 0:
        return None
    try:
        return datetime(1601, 1, 1) + timedelta(microseconds=ft // 10)
    except OverflowError:
        return None


def _parse_install_date(raw) -> Optional[datetime]:
    """Parst Registry-InstallDate (primär YYYYMMDD -> YYYY-MM-DD)."""
    if not raw:
        return None
    s = str(raw).strip()
    if not s:
        return None
    now_year = datetime.now().year + 1
    for fmt in ("%Y%m%d", "%Y-%m-%d", "%Y/%m/%d", "%d.%m.%Y"):
        try:
            dt = datetime.strptime(s[:10] if "-" in s or "/" in s or "." in s else s, fmt)
            if 1995 <= dt.year <= now_year:
                return datetime(dt.year, dt.month, dt.day)
        except ValueError:
            continue
    return None


def _generic_system_dirs() -> Set[str]:
    """Verzeichnisse, deren Ordner-Zeitstempel nicht zu einem einzelnen Programm gehört."""
    roots = {
        r"c:",
        r"c:\windows",
        r"c:\windows\system32",
        r"c:\windows\syswow64",
        r"c:\windows\installer",
        r"c:\windows\systemapps",
        r"c:\program files",
        r"c:\program files (x86)",
        r"c:\program files\common files",
        r"c:\program files (x86)\common files",
        r"c:\program files\windowsapps",
        r"c:\programdata",
        r"c:\users",
    }
    for env_key in (
        "SystemRoot",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "CommonProgramFiles",
        "CommonProgramFiles(x86)",
        "ProgramData",
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "TEMP",
        "TMP",
    ):
        val = os.environ.get(env_key)
        if val:
            roots.add(str(Path(val)).rstrip("\\/").lower())
            if env_key == "LOCALAPPDATA":
                roots.add(str(Path(val) / "Programs").rstrip("\\/").lower())
    return roots


GENERIC_SYSTEM_DIRS = _generic_system_dirs()


def _is_generic_dir(path: Path) -> bool:
    norm_p = str(path).rstrip("\\/").lower()
    return len(norm_p) <= 3 or norm_p in GENERIC_SYSTEM_DIRS


def _is_temp_or_installer_cache_path(low_path: str) -> bool:
    return any(
        marker in low_path
        for marker in (
            "\\temp\\",
            "\\tmp\\",
            "\\downloads\\",
            "\\$windows.~",
            "\\windows\\installer\\",
        )
    )


def _oldest_plausible_fs_date(path: Path, now: Optional[datetime] = None) -> Optional[datetime]:
    """Ermittelt das älteste plausible Erstellungs-/Änderungsdatum eines Pfads."""
    ref_now = now or datetime.now()
    min_dt = datetime(1998, 1, 1)
    max_dt = ref_now + timedelta(days=1)
    try:
        st = path.stat()
    except OSError:
        return None

    candidates: List[datetime] = []
    for raw_ts in (st.st_ctime, st.st_mtime):
        if not raw_ts or raw_ts <= 0:
            continue
        try:
            dt = datetime.fromtimestamp(raw_ts)
        except (OSError, OverflowError, ValueError):
            continue
        if min_dt <= dt <= max_dt:
            candidates.append(dt)

    if not candidates:
        return None
    oldest = min(candidates)
    return datetime(oldest.year, oldest.month, oldest.day)


def _extract_file_path(raw: Optional[str]) -> Optional[Path]:
    """Extrahiert sauber einen EXE-/Icon-/DLL-Pfad aus DisplayIcon oder UninstallString."""
    if not raw or not isinstance(raw, str):
        return None
    expanded = os.path.expandvars(raw.strip())
    if not expanded:
        return None

    candidate_str: Optional[str] = None
    # 1. Pfad in Anführungszeichen am Anfang: "C:\Pfad\App.exe,0" --flag
    if expanded.startswith('"'):
        end_q = expanded.find('"', 1)
        if end_q > 1:
            inner = expanded[1:end_q].strip()
            # Icon-Index innerhalb der Anführungszeichen entfernen ("C:\...\app.exe,0")
            inner = re.sub(r",\s*-?\d+\s*$", "", inner).strip()
            if inner:
                candidate_str = inner

    # 2. Ungequoteter Pfad mit Laufwerksbuchstabe (auch mit Leerzeichen!) bis .exe/.ico/.dll
    if not candidate_str:
        m = _EXE_OR_ICON_PATH_RE.search(expanded)
        if m:
            candidate_str = m.group(1).strip()

    # 3. Fallback: vor Komma (Icon-Index) splitten, falls existiert
    if not candidate_str:
        head = re.sub(r",\s*-?\d+\s*$", "", expanded).strip('" ')
        if re.match(r"^[a-zA-Z]:\\", head) and not any(c in head for c in '*?<>|"'):
            candidate_str = head.split(" /")[0].split(" -")[0].strip()

    if not candidate_str:
        return None

    try:
        p = Path(candidate_str)
    except (OSError, ValueError):
        return None

    if p.name.lower() in SYSTEM_HOST_EXES:
        return None
    low_parent = str(p.parent).rstrip("\\/").lower()
    sys_root = os.environ.get("SystemRoot", r"C:\Windows").rstrip("\\/").lower()
    if low_parent in (f"{sys_root}\\system32", f"{sys_root}\\syswow64"):
        return None
    return p


def _expand_known_folder(decoded: str) -> str:
    m = re.match(r"^(\{[0-9A-Fa-f-]{36}\})\\(.*)$", decoded)
    if m and m.group(1).upper() in KNOWN_FOLDERS:
        base = os.environ.get(KNOWN_FOLDERS[m.group(1).upper()])
        if base:
            return str(Path(base) / m.group(2))
    return decoded


def _clean_version_str(ver: Optional[str]) -> Optional[str]:
    if not ver:
        return None
    s = ver.strip().lstrip("< ")
    if not s or s.lower() in ("unknown", "unbekannt"):
        return None
    return s


def _parse_pep440_loose(ver: Optional[str]) -> Optional[Version]:
    s = _clean_version_str(ver)
    if not s:
        return None
    s_clean = s.lstrip("vV")
    for candidate in (s_clean, re.split(r"[-+]", s_clean)[0]):
        if not candidate:
            continue
        try:
            return Version(candidate)
        except InvalidVersion:
            continue
    return None


def _diff_type(installed: Optional[str], available: Optional[str]) -> str:
    a, b = _parse_pep440_loose(installed), _parse_pep440_loose(available)
    if a is None or b is None:
        return "unknown"
    if b <= a:
        return "none"
    ra = list(a.release) + [0] * 3
    rb = list(b.release) + [0] * 3
    if rb[0] != ra[0]:
        return "major"
    if rb[1] != ra[1]:
        return "minor"
    return "patch"


def _char_display_width(ch: str) -> int:
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1


def _display_width(text: str) -> int:
    return sum(_char_display_width(c) for c in text)


def _slice_by_display_width(line: str, start_col: int, end_col: Optional[int]) -> str:
    col = 0
    out: List[str] = []
    for ch in line:
        w = _char_display_width(ch)
        if end_col is not None and col >= end_col:
            break
        if col + w > start_col:
            out.append(ch)
        col += w
    return "".join(out).strip()


class WindowsCollector(BaseCollector):
    def __init__(self) -> None:
        self.whitelist = _load_whitelist()
        self._app_meta: Dict[int, _AppMeta] = {}
        self.last_raw_source_counts: Dict[str, int] = {}
        self.last_source_counts: Dict[str, int] = {}

    # ------------------------------------------------------------------ apps
    def collect_apps(self) -> List[AppRecord]:
        self._app_meta.clear()
        raw_counts: Dict[str, int] = {}
        apps: List[AppRecord] = []

        for hive, path, source, extra, hive_label in UNINSTALL_SOURCES:
            found = self._read_uninstall_key(hive, path, source, extra, hive_label)
            raw_counts[source] = len(found)
            apps.extend(found)

        appx_found = self._read_appx()
        raw_counts["appx"] = len(appx_found)
        apps.extend(appx_found)
        self.last_raw_source_counts = raw_counts

        seen: Set[Tuple[str, str]] = set()
        unique: List[AppRecord] = []
        dedup_counts: Dict[str, int] = {k: 0 for k in raw_counts}

        for app in apps:
            key = (app.name.lower(), app.version_installed or "")
            if key in seen:
                continue
            seen.add(key)
            app.is_system_component = app.is_system_component or self._is_whitelisted(app)
            app.is_orphaned = _evaluate_is_orphaned(app)
            self._enrich_folder_exes(app)
            unique.append(app)
            dedup_counts[app.source] = dedup_counts.get(app.source, 0) + 1

        self.last_source_counts = dedup_counts
        log.info(
            "Quellen-Statistik (roh -> dedupliziert): HKLM=%d->%d, WOW6432=%d->%d, HKCU=%d->%d, Appx=%d->%d (Gesamt=%d)",
            raw_counts.get("registry_hklm", 0),
            dedup_counts.get("registry_hklm", 0),
            raw_counts.get("registry_hklm_wow64", 0),
            dedup_counts.get("registry_hklm_wow64", 0),
            raw_counts.get("registry_hkcu", 0),
            dedup_counts.get("registry_hkcu", 0),
            raw_counts.get("appx", 0),
            dedup_counts.get("appx", 0),
            len(unique),
        )

        unique.sort(key=lambda a: a.name.lower())
        return unique

    def _register_exe_candidate(self, meta: _AppMeta, exe_path: Path, allow_name_match: bool = True) -> None:
        if exe_path.suffix.lower() != ".exe":
            return
        fname = exe_path.name.lower()
        if fname in SYSTEM_HOST_EXES:
            return
        full_low = str(exe_path).lower()
        if not _is_temp_or_installer_cache_path(full_low):
            meta.exe_paths.add(full_low)
        stem = exe_path.stem.lower()
        if allow_name_match and len(stem) >= 3 and stem not in GENERIC_EXE_STEMS and not stem.startswith("unins"):
            meta.exe_names.add(fname)

    def _enrich_folder_exes(self, app: AppRecord) -> None:
        """Ergänzt Top-Level-EXE-Dateien aus dedizierten Programmordnern für die Nutzungserkennung."""
        meta = self._app_meta.setdefault(id(app), _AppMeta(raw_name=app.name))
        if not app.install_path:
            return
        try:
            folder = Path(app.install_path)
            if _is_generic_dir(folder) or _is_temp_or_installer_cache_path(str(folder).lower()):
                return
            if not folder.is_dir():
                return
            meta.install_dirs.add(str(folder).rstrip("\\/").lower())
            # Maximal 12 Top-Level-EXEs im Programmverzeichnis inspizieren (schnell & ohne Admin-Rechte)
            count = 0
            for child in folder.iterdir():
                if child.suffix.lower() == ".exe" and child.is_file():
                    self._register_exe_candidate(meta, child, allow_name_match=True)
                    count += 1
                    if count >= 12:
                        break
        except OSError:
            return

    def _is_whitelisted(self, app: AppRecord) -> bool:
        meta = self._app_meta.get(id(app))
        names_to_check = [app.name.lower()]
        if meta and meta.package_name and meta.package_name.lower() not in names_to_check:
            names_to_check.append(meta.package_name.lower())

        for pat in self.whitelist.get("name_patterns", []):
            pat_low = pat.lower()
            if any(pat_low in n for n in names_to_check):
                return True
        pub = (app.publisher or "").lower()
        for pat in self.whitelist.get("publisher_patterns", []):
            if pat.lower() in pub:
                return True
        if app.source == "appx":
            for prefix in self.whitelist.get("appx_name_prefixes", []):
                pref_low = prefix.lower()
                if any(n.startswith(pref_low) for n in names_to_check):
                    return True
        return False

    def _read_uninstall_key(
        self,
        hive,
        path: str,
        source: str,
        extra: int,
        hive_label: str = "HKLM",
    ) -> List[AppRecord]:
        result: List[AppRecord] = []
        now = datetime.now()
        try:
            root = winreg.OpenKey(hive, path, 0, winreg.KEY_READ | extra)
        except OSError as exc:
            log.debug("Registry-Pfad nicht lesbar %s: %s", path, exc)
            return result
        with root:
            index = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, index)
                except OSError:
                    break
                index += 1
                try:
                    with winreg.OpenKey(root, sub) as k:
                        values = self._read_values(k)
                except OSError as exc:
                    log.debug("Key %s nicht lesbar: %s", sub, exc)
                    continue
                name = values.get("DisplayName")
                if not name or not isinstance(name, str) or not name.strip():
                    continue
                if values.get("ParentKeyName") or values.get("ParentDisplayName"):
                    continue  # Patches/Updates

                raw_loc_val = values.get("InstallLocation")
                raw_loc_str = (
                    os.path.expandvars(str(raw_loc_val).strip('" '))
                    if isinstance(raw_loc_val, str) and raw_loc_val.strip('" ')
                    else None
                )
                raw_loc_path: Optional[Path] = None
                if raw_loc_str and (
                    re.match(r"^[a-zA-Z]:\\", raw_loc_str) or raw_loc_str.startswith("\\\\")
                ):
                    try:
                        raw_loc_path = Path(raw_loc_str)
                    except (OSError, ValueError):
                        raw_loc_path = None

                clean_install_location: Optional[str] = (
                    str(raw_loc_path)
                    if raw_loc_path is not None
                    and not _is_generic_dir(raw_loc_path)
                    and not _is_temp_or_installer_cache_path(str(raw_loc_path).lower() + "\\")
                    else None
                )

                raw_uninst_val = values.get("UninstallString")
                raw_quiet_val = values.get("QuietUninstallString")
                raw_uninstall_string: Optional[str] = None
                if isinstance(raw_uninst_val, str) and raw_uninst_val.strip():
                    raw_uninstall_string = raw_uninst_val.strip()
                elif isinstance(raw_quiet_val, str) and raw_quiet_val.strip():
                    raw_uninstall_string = raw_quiet_val.strip()

                icon_file = _extract_file_path(values.get("DisplayIcon"))
                uninst_file = _extract_file_path(values.get("UninstallString")) or _extract_file_path(
                    values.get("QuietUninstallString")
                )
                clean_executable_path = _select_executable_path(icon_file, uninst_file)
                full_registry_key = f"{hive_label}\\{path}\\{sub}"

                # Install-Pfad bestimmen
                resolved_install_path: Optional[str] = clean_install_location
                if not resolved_install_path:
                    for fp in (icon_file, uninst_file):
                        if fp is not None and not _is_generic_dir(fp.parent):
                            if "\\windows\\installer" not in str(fp.parent).lower():
                                resolved_install_path = str(fp.parent)
                                break

                # Install-Datum mit Dateisystem-Fallbacks bestimmen
                note = ""
                install_date = _parse_install_date(values.get("InstallDate"))
                if install_date is None and raw_loc_path is not None and not _is_generic_dir(raw_loc_path):
                    fs_dt = _oldest_plausible_fs_date(raw_loc_path, now=now)
                    if fs_dt is not None:
                        install_date = fs_dt
                        note = "Install-Datum aus Ordner-Zeitstempel"

                if install_date is None:
                    for fp in (icon_file, uninst_file):
                        if fp is None:
                            continue
                        fs_dt = _oldest_plausible_fs_date(fp, now=now)
                        if fs_dt is not None:
                            install_date = fs_dt
                            note = "Install-Datum aus Datei-Zeitstempel"
                            break
                        if not _is_generic_dir(fp.parent) and "\\windows\\installer" not in str(fp.parent).lower():
                            fs_dt = _oldest_plausible_fs_date(fp.parent, now=now)
                            if fs_dt is not None:
                                install_date = fs_dt
                                note = "Install-Datum aus Ordner-Zeitstempel"
                                break

                app = AppRecord(
                    name=name.strip(),
                    version_installed=(
                        str(values["DisplayVersion"]).strip()
                        if values.get("DisplayVersion") and str(values["DisplayVersion"]).strip()
                        else None
                    ),
                    publisher=(
                        str(values["Publisher"]).strip()
                        if values.get("Publisher") and str(values["Publisher"]).strip()
                        else None
                    ),
                    install_date=install_date,
                    install_path=resolved_install_path,
                    install_location=clean_install_location,
                    executable_path=clean_executable_path,
                    uninstall_string=raw_uninstall_string,
                    registry_key=full_registry_key,
                    source=source,
                    is_system_component=bool(values.get("SystemComponent") == 1),
                    note=note,
                )

                meta = _AppMeta(raw_name=app.name, registry_subkey=sub)
                if raw_loc_path is not None and not _is_generic_dir(raw_loc_path):
                    low_dir = str(raw_loc_path).rstrip("\\/").lower()
                    if not _is_temp_or_installer_cache_path(low_dir + "\\"):
                        meta.install_dirs.add(low_dir)

                if icon_file is not None:
                    self._register_exe_candidate(meta, icon_file, allow_name_match=True)
                    if not _is_generic_dir(icon_file.parent):
                        low_p = str(icon_file.parent).rstrip("\\/").lower()
                        if not _is_temp_or_installer_cache_path(low_p + "\\"):
                            meta.install_dirs.add(low_p)

                if uninst_file is not None:
                    self._register_exe_candidate(meta, uninst_file, allow_name_match=True)
                    if not _is_generic_dir(uninst_file.parent):
                        low_p = str(uninst_file.parent).rstrip("\\/").lower()
                        if not _is_temp_or_installer_cache_path(low_p + "\\"):
                            meta.install_dirs.add(low_p)

                self._app_meta[id(app)] = meta
                result.append(app)
        return result

    @staticmethod
    def _read_values(key) -> dict:
        values = {}
        i = 0
        while True:
            try:
                n, v, _ = winreg.EnumValue(key, i)
            except OSError:
                break
            values[n] = v
            i += 1
        return values

    @staticmethod
    def _parse_appx_manifest(install_dir: Path) -> Tuple[Optional[str], List[Path], Optional[datetime]]:
        """Liest optional Anzeigename, EXE-Pfade und Manifest-Zeitstempel aus AppxManifest.xml."""
        manifest_path = install_dir / "AppxManifest.xml"
        manifest_dt = _oldest_plausible_fs_date(manifest_path)
        try:
            if not manifest_path.is_file():
                return None, [], manifest_dt
            tree = ET.parse(manifest_path)
            root = tree.getroot()
        except (OSError, ET.ParseError):
            return None, [], manifest_dt

        def _is_usable_display_name(val: Optional[str]) -> bool:
            if not val:
                return False
            s = val.strip()
            if len(s) < 2 or s.lower().startswith("ms-resource:"):
                return False
            if _GUID_RE.match(s):
                return False
            return True

        display_name: Optional[str] = None
        exe_paths: List[Path] = []

        for elem in root.iter():
            tag = elem.tag.split("}")[-1]
            if tag == "DisplayName" and display_name is None:
                if _is_usable_display_name(elem.text):
                    display_name = elem.text.strip()
            elif tag == "VisualElements" and display_name is None:
                vis_name = elem.attrib.get("DisplayName")
                if _is_usable_display_name(vis_name):
                    display_name = vis_name.strip()
            elif tag == "Application":
                exe_rel = elem.attrib.get("Executable")
                if exe_rel and exe_rel.lower().endswith(".exe"):
                    exe_paths.append(install_dir / exe_rel)

        return display_name, exe_paths, manifest_dt

    def _read_appx(self) -> List[AppRecord]:
        ps_script = (
            "$ProgressPreference='SilentlyContinue'; "
            "$WarningPreference='SilentlyContinue'; "
            "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
            "$startMap=@{}; "
            "try { "
            "  foreach ($s in (Get-StartApps -ErrorAction SilentlyContinue)) { "
            "    if ($s.AppID -and $s.Name) { "
            "      $pfn=($s.AppID -split '!')[0]; "
            "      if ($pfn -and -not $startMap.ContainsKey($pfn)) { $startMap[$pfn]=$s.Name } "
            "    } "
            "  } "
            "} catch {} "
            "@(Get-AppxPackage -ErrorAction SilentlyContinue | ForEach-Object { "
            "  [PSCustomObject]@{ "
            "    Name=$_.Name; "
            "    PackageFullName=$_.PackageFullName; "
            "    PackageFamilyName=$_.PackageFamilyName; "
            "    StartDisplayName=$startMap[$_.PackageFamilyName]; "
            "    Version=[string]$_.Version; "
            "    Publisher=$_.Publisher; "
            "    InstallLocation=$_.InstallLocation; "
            "    IsFramework=[bool]$_.IsFramework; "
            "    NonRemovable=[bool]$_.NonRemovable; "
            "    SignatureKind=[string]$_.SignatureKind "
            "  } "
            "}) | ConvertTo-Json -Compress -Depth 3"
        )
        cmd = [
            "powershell",
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            ps_script,
        ]

        stdout = ""
        last_err = ""
        for attempt in range(2):
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=180,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                last_err = str(exc)
                log.warning("Get-AppxPackage Versuch %d fehlgeschlagen: %s", attempt + 1, exc)
                continue

            raw_out = (proc.stdout or "").strip()
            if proc.returncode == 0 and raw_out:
                stdout = raw_out
                break
            last_err = (proc.stderr or "").strip()[:240]

        if not stdout:
            log.warning("Get-AppxPackage ohne Ergebnis: %s", last_err)
            return []

        # Falls PowerShell trotz Preferences Text vor dem JSON ausgibt, ab '[' oder '{' schneiden
        json_start = next((i for i, ch in enumerate(stdout) if ch in "[{"), -1)
        if json_start > 0:
            stdout = stdout[json_start:]

        try:
            data = json.loads(stdout)
        except ValueError as exc:
            log.warning("Appx-JSON ungültig: %s", exc)
            return []

        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            return []

        now = datetime.now()
        result: List[AppRecord] = []
        for item in data:
            if not isinstance(item, dict):
                continue
            pkg_name = (item.get("Name") or "").strip()
            if not pkg_name:
                continue

            pkg_full_name = (item.get("PackageFullName") or "").strip() or None
            pfn = (item.get("PackageFamilyName") or "").strip()
            start_display = (item.get("StartDisplayName") or "").strip() or None
            raw_loc = (item.get("InstallLocation") or "").strip()
            loc_path: Optional[Path] = None
            if raw_loc:
                try:
                    loc_path = Path(raw_loc)
                except (OSError, ValueError):
                    loc_path = None

            manifest_display: Optional[str] = None
            manifest_exes: List[Path] = []
            manifest_dt: Optional[datetime] = None
            if loc_path is not None:
                manifest_display, manifest_exes, manifest_dt = self._parse_appx_manifest(loc_path)

            # Anzeigename: bevorzugt StartApps-Name (lokalisiert) -> Manifest-DisplayName -> Paketname
            is_framework = bool(item.get("IsFramework"))
            if is_framework:
                chosen_name = manifest_display or pkg_name
            else:
                chosen_name = start_display or manifest_display or pkg_name

            publisher = (item.get("Publisher") or "").strip() or None
            if publisher:
                m = re.search(r"CN=([^,]+)", publisher)
                publisher = m.group(1).strip('"') if m else publisher

            is_sys = bool(
                is_framework
                or item.get("NonRemovable")
                or str(item.get("SignatureKind", "")).lower() == "system"
            )

            install_date: Optional[datetime] = None
            note = ""
            if loc_path is not None and not _is_generic_dir(loc_path):
                fs_dt = _oldest_plausible_fs_date(loc_path, now=now)
                if fs_dt is not None:
                    install_date = fs_dt
                    note = "Install-Datum aus Ordner-Zeitstempel"
                elif manifest_dt is not None:
                    install_date = manifest_dt
                    note = "Install-Datum aus Datei-Zeitstempel"

            appx_install_loc = (
                str(loc_path) if (loc_path is not None and not _is_generic_dir(loc_path)) else None
            )
            appx_exe_path: Optional[str] = None
            for exe_cand in manifest_exes:
                if exe_cand.suffix.lower() == ".exe" and _path_exists_or_protected(str(exe_cand)):
                    appx_exe_path = str(exe_cand)
                    break

            app = AppRecord(
                name=chosen_name,
                version_installed=(item.get("Version") or "").strip() or None,
                publisher=publisher,
                install_date=install_date,
                install_path=str(loc_path) if loc_path is not None else None,
                install_location=appx_install_loc,
                executable_path=appx_exe_path,
                package_full_name=pkg_full_name,
                source="appx",
                is_system_component=is_sys,
                note=note,
            )

            meta = _AppMeta(
                raw_name=pkg_name,
                package_name=pkg_name.lower(),
                package_family_name=pfn.lower(),
            )
            if loc_path is not None and not _is_generic_dir(loc_path):
                meta.install_dirs.add(str(loc_path).rstrip("\\/").lower())
            for exe_p in manifest_exes:
                self._register_exe_candidate(meta, exe_p, allow_name_match=True)

            self._app_meta[id(app)] = meta
            result.append(app)
        return result

    # --------------------------------------------------------------- updates
    @staticmethod
    def _run_winget(subargs: List[str], timeout: int = 180) -> Optional[str]:
        cmd = [
            "winget",
            *subargs,
            "--accept-source-agreements",
            "--disable-interactivity",
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
            )
            return proc.stdout or ""
        except FileNotFoundError:
            log.warning("winget nicht gefunden – Update-Prüfung übersprungen.")
            return None
        except (OSError, subprocess.SubprocessError) as exc:
            log.warning("winget (%s) fehlgeschlagen: %s", " ".join(subargs), exc)
            return None

    def check_updates(self, apps: List[AppRecord]) -> List[AppRecord]:
        if not apps:
            return apps

        upgrade_out = self._run_winget(["upgrade", "--include-unknown"])
        if upgrade_out is None:
            return apps
        list_out = self._run_winget(["list"])

        # Suchindizes für robustes Matching zwischen Registry/Appx und winget aufbauen
        by_raw_norm: Dict[str, List[AppRecord]] = {}
        by_clean_norm: Dict[str, List[AppRecord]] = {}
        by_subkey: Dict[str, List[AppRecord]] = {}
        by_pfn: Dict[str, List[AppRecord]] = {}
        by_pkg_name: Dict[str, List[AppRecord]] = {}

        for app in apps:
            rn = _norm(app.name)
            if rn:
                by_raw_norm.setdefault(rn, []).append(app)
            cn = _norm_clean(app.name, app.version_installed)
            if cn:
                by_clean_norm.setdefault(cn, []).append(app)

            meta = self._app_meta.get(id(app))
            if meta:
                if meta.registry_subkey:
                    by_subkey.setdefault(meta.registry_subkey.lower(), []).append(app)
                if meta.package_family_name:
                    by_pfn.setdefault(meta.package_family_name.lower(), []).append(app)
                if meta.package_name:
                    by_pkg_name.setdefault(meta.package_name.lower(), []).append(app)
                    pn_norm = _norm(meta.package_name)
                    if pn_norm:
                        by_clean_norm.setdefault(pn_norm, []).append(app)

        def _disambiguate_by_version(candidates: List[AppRecord], winget_installed: str) -> List[AppRecord]:
            # Deduplizieren unter Beibehaltung der Reihenfolge
            seen_ids: Set[int] = set()
            uniq: List[AppRecord] = []
            for c in candidates:
                if id(c) not in seen_ids:
                    seen_ids.add(id(c))
                    uniq.append(c)
            if len(uniq) <= 1:
                return uniq

            w_ver = _clean_version_str(winget_installed)
            if not w_ver:
                return uniq

            exact = [c for c in uniq if (c.version_installed or "").strip().lstrip("vV") == w_ver.lstrip("vV")]
            if exact:
                return exact

            w_parsed = _parse_pep440_loose(w_ver)
            if w_parsed is not None and len(w_parsed.release) >= 2:
                mm = w_parsed.release[:2]
                mm_matches = [
                    c
                    for c in uniq
                    if (cp := _parse_pep440_loose(c.version_installed)) is not None
                    and len(cp.release) >= 2
                    and cp.release[:2] == mm
                ]
                if mm_matches:
                    return mm_matches
            return uniq

        def _match_entry(entry: dict) -> List[AppRecord]:
            w_name = entry.get("name", "")
            w_id = entry.get("id", "")
            w_inst = entry.get("installed", "")
            w_id_low = w_id.lower()

            # 1. Direkter ID-Treffer für MSIX/ARP-Einträge (installationsspezifische IDs)
            if w_id_low.startswith("msix\\"):
                msix_tail = w_id_low.split("\\", 1)[1]
                pfn_cand = msix_tail.split("_")[0] + "_" + msix_tail.split("_")[-1] if "_" in msix_tail else msix_tail
                if pfn_cand in by_pfn:
                    return _disambiguate_by_version(by_pfn[pfn_cand], w_inst)
                pkg_prefix = msix_tail.split("_")[0]
                if pkg_prefix in by_pkg_name:
                    return _disambiguate_by_version(by_pkg_name[pkg_prefix], w_inst)
            elif w_id_low.startswith("arp\\"):
                parts = w_id_low.split("\\", 3)
                if len(parts) == 4 and parts[3] in by_subkey:
                    return _disambiguate_by_version(by_subkey[parts[3]], w_inst)

            # 2. Exakter roher Namens-Match
            is_truncated = w_name.endswith("…") or w_name.endswith("...")
            if not is_truncated:
                rn = _norm(w_name)
                if rn and rn in by_raw_norm:
                    return _disambiguate_by_version(by_raw_norm[rn], w_inst)

                # 3. Bereinigter Namens-Match (ohne Version/Architektur/(User))
                cn = _norm_clean(w_name, w_inst)
                if cn and cn in by_clean_norm:
                    return _disambiguate_by_version(by_clean_norm[cn], w_inst)

            # 4. Abgeschnittene Namen ("…" am Ende der winget-Spalte)
            if is_truncated:
                stem_raw = _norm(w_name.rstrip("…."))
                stem_clean = _norm_clean(w_name.rstrip("…."), w_inst)
                for stem in (stem_raw, stem_clean):
                    if len(stem) >= 5:
                        cands = [
                            a
                            for k, bucket in by_clean_norm.items()
                            if k.startswith(stem)
                            for a in bucket
                        ]
                        if not cands:
                            cands = [
                                a
                                for k, bucket in by_raw_norm.items()
                                if k.startswith(stem)
                                for a in bucket
                            ]
                        if cands:
                            return _disambiguate_by_version(cands, w_inst)

            # 5. Fallback über winget-Paket-ID / Appx-Paketname (z. B. "Microsoft.VisualStudioCode")
            id_cands: List[AppRecord] = []
            if w_id_low in by_pfn:
                id_cands.extend(by_pfn[w_id_low])
            if w_id_low in by_pkg_name:
                id_cands.extend(by_pkg_name[w_id_low])
            if w_id and "\\" not in w_id and "." in w_id:
                id_full_norm = _norm(w_id)
                if len(id_full_norm) >= 5 and id_full_norm in by_clean_norm:
                    id_cands.extend(by_clean_norm[id_full_norm])
                id_parts = w_id.split(".")
                # z. B. "Bitwarden.Bitwarden" -> "bitwarden", "TheDocumentFoundation.LibreOffice" -> "libreoffice"
                tail_norm = _norm(".".join(id_parts[1:]))
                if len(tail_norm) >= 5 and tail_norm in by_clean_norm:
                    id_cands.extend(by_clean_norm[tail_norm])
                last_seg_norm = _norm(id_parts[-1])
                if len(last_seg_norm) >= 6 and last_seg_norm in by_clean_norm:
                    id_cands.extend(by_clean_norm[last_seg_norm])
            if id_cands:
                return _disambiguate_by_version(id_cands, w_inst)

            return []

        upgrade_entries = self._parse_winget_table(upgrade_out)
        upgraded_app_ids: Set[int] = set()
        upgraded_winget_ids: Set[str] = set()

        for e in upgrade_entries:
            if not e.get("available"):
                continue
            if e.get("id"):
                upgraded_winget_ids.add(e["id"].lower())
            targets = _match_entry(e)
            if not targets:
                continue
            w_inst_clean = _clean_version_str(e.get("installed"))
            clean_wid = _clean_winget_id(e.get("id"), e.get("source"))
            for target in targets:
                if clean_wid:
                    target.winget_id = clean_wid
                target.version_available = e["available"]
                # Bevorzuge die winget-Installed-Version, falls die Registry eine interne MSI-Buildnummer führt
                diff = _diff_type(w_inst_clean, e["available"]) if w_inst_clean else "unknown"
                if diff in ("unknown", "none") and target.version_installed:
                    alt_diff = _diff_type(target.version_installed, e["available"])
                    if alt_diff != "unknown":
                        diff = alt_diff
                target.version_diff_type = diff
                upgraded_app_ids.add(id(target))

        if list_out:
            list_entries = self._parse_winget_table(list_out)
            for e in list_entries:
                src = (e.get("source") or "").strip().lower()
                if src not in ("winget", "msstore"):
                    continue
                w_id_low = (e.get("id") or "").lower()
                clean_wid = _clean_winget_id(e.get("id"), src)

                targets = _match_entry(e)
                if not targets:
                    continue

                avail = _clean_version_str(e.get("available"))
                inst = _clean_version_str(e.get("installed"))
                list_diff = _diff_type(inst, avail) if (inst and avail) else "none"

                for target in targets:
                    if clean_wid and not target.winget_id:
                        target.winget_id = clean_wid
                    if (w_id_low and w_id_low in upgraded_winget_ids) or id(target) in upgraded_app_ids:
                        continue
                    if avail and list_diff in ("patch", "minor", "major"):
                        target.version_available = avail
                        target.version_diff_type = list_diff
                        upgraded_app_ids.add(id(target))
                    else:
                        target.version_diff_type = "none"

        return apps

    @staticmethod
    def _parse_winget_table(output: str) -> List[dict]:
        """Parst Tabellen von `winget upgrade` und `winget list` spaltengetreu."""
        lines = [ln.split("\r")[-1].rstrip() for ln in output.splitlines()]
        sep = next((i for i, ln in enumerate(lines) if re.fullmatch(r"-{5,}", ln.strip())), None)
        if sep is None or sep == 0:
            return []

        header = lines[sep - 1]
        col_matches = list(
            re.finditer(
                r"(?:Name|Nom|ID|Id|Version|Verfügbar|Available|Disponible|Quelle|Source)\b|\S+(?: \S+)*",
                header,
            )
        )
        if len(col_matches) < 3:
            return []

        starts = [_display_width(header[: m.start()]) for m in col_matches]
        headers_low = [m.group(0).strip().lower() for m in col_matches]

        has_five = len(starts) >= 5
        fourth_is_source = (
            len(starts) == 4
            and headers_low[3] in ("source", "quelle", "origen", "origine", "bron")
        )

        rows: List[dict] = []
        for idx in range(sep + 1, len(lines)):
            ln = lines[idx]
            stripped = ln.strip()
            if not stripped:
                continue
            # Zweite Tabelle (z. B. angeheftete Pakete am Ende von `winget upgrade`) beendet Haupttabelle
            if re.fullmatch(r"-{5,}", stripped):
                if rows:
                    rows.pop()  # Vorherige Zeile war der Header der Folgetabelle
                break
            if re.match(r"^\d+\s+\S+.*(?:verfügbar|available)\.?$", stripped, re.IGNORECASE):
                continue

            cols = [
                _slice_by_display_width(ln, s, e)
                for s, e in zip(starts, starts[1:] + [None])
            ]
            if len(cols) < 3 or not cols[0] or not cols[1]:
                continue

            if has_five:
                name, pkg_id, installed, available, source = (
                    cols[0],
                    cols[1],
                    cols[2].lstrip("< ").strip(),
                    cols[3].strip(),
                    cols[4].strip(),
                )
            elif fourth_is_source:
                name, pkg_id, installed, available, source = (
                    cols[0],
                    cols[1],
                    cols[2].lstrip("< ").strip(),
                    "",
                    cols[3].strip(),
                )
            elif len(cols) >= 4:
                name, pkg_id, installed, available, source = (
                    cols[0],
                    cols[1],
                    cols[2].lstrip("< ").strip(),
                    cols[3].strip(),
                    "",
                )
            else:
                name, pkg_id, installed, available, source = (
                    cols[0],
                    cols[1],
                    cols[2].lstrip("< ").strip(),
                    "",
                    "",
                )

            # Zusammenfassungs-/Hinweistexte am Tabellenende herausfiltern
            if " " in pkg_id and not pkg_id.upper().startswith(("ARP\\", "MSIX\\")):
                continue

            rows.append(
                {
                    "name": name,
                    "id": pkg_id,
                    "installed": installed,
                    "available": available,
                    "source": source,
                }
            )
        return rows

    # ----------------------------------------------------------------- usage
    def detect_usage(self, apps: List[AppRecord]) -> Dict[str, datetime]:
        now = datetime.now()
        usage: Dict[str, datetime] = {}
        if not apps:
            return usage

        # Lookup-Strukturen für Multi-Signal-Matching vorbereiten
        by_exe_path: Dict[str, List[AppRecord]] = {}
        by_exe_name: Dict[str, List[AppRecord]] = {}
        by_exe_stem: Dict[str, List[AppRecord]] = {}
        install_dir_pairs: List[Tuple[str, AppRecord]] = []
        by_pfn: Dict[str, List[AppRecord]] = {}
        by_pkg_name: Dict[str, List[AppRecord]] = {}
        by_clean_name: Dict[str, List[AppRecord]] = {}

        for app in apps:
            cn = _norm_clean(app.name, app.version_installed)
            if len(cn) >= 4:
                by_clean_name.setdefault(cn, []).append(app)
                # Auch z. B. "bibox20" -> "bibox2" ergänzen
                if cn.endswith("0") and len(cn) >= 6:
                    by_clean_name.setdefault(cn[:-1], []).append(app)

            meta = self._app_meta.get(id(app))
            if meta is None:
                meta = _AppMeta(raw_name=app.name)
                if app.install_path:
                    try:
                        p = Path(app.install_path)
                        if not _is_generic_dir(p):
                            meta.install_dirs.add(str(p).rstrip("\\/").lower())
                    except (OSError, ValueError):
                        pass
                self._app_meta[id(app)] = meta

            for ep in meta.exe_paths:
                by_exe_path.setdefault(ep, []).append(app)
            for en in meta.exe_names:
                by_exe_name.setdefault(en, []).append(app)
                stem_norm = _norm(Path(en).stem)
                if len(stem_norm) >= 4:
                    by_exe_stem.setdefault(stem_norm, []).append(app)
            for d in meta.install_dirs:
                if len(d) > 3:
                    install_dir_pairs.append((d + "\\", app))
            if meta.package_family_name:
                by_pfn.setdefault(meta.package_family_name, []).append(app)
            if meta.package_name:
                by_pkg_name.setdefault(meta.package_name, []).append(app)
            elif app.source == "appx":
                by_pkg_name.setdefault(app.name.lower(), []).append(app)

        # Längste Verzeichnispfade zuerst prüfen (spezifischster Ordner gewinnt)
        install_dir_pairs.sort(key=lambda item: len(item[0]), reverse=True)

        def _record_ts(targets: List[AppRecord], ts: datetime, overwrite_newer_only: bool = True) -> None:
            clamped = min(ts, now)
            for t in targets:
                prev = usage.get(t.name)
                if prev is None or (overwrite_newer_only and clamped > prev):
                    usage[t.name] = clamped

        def _match_identifier_or_path(entry: str) -> List[AppRecord]:
            if not entry or entry.startswith("*PID") or entry.startswith("Microsoft.AutoGenerated."):
                return []
            expanded = _expand_known_folder(entry.strip().strip('"'))
            low = expanded.lower()

            # 1. UWP / MSIX AUMID ("PackageFamilyName!App")
            if "!" in low and not re.match(r"^[a-z]:\\", low):
                pfn_part = low.split("!", 1)[0]
                if pfn_part in by_pfn:
                    return by_pfn[pfn_part]
                pkg_part = pfn_part.split("_", 1)[0]
                if pkg_part in by_pkg_name:
                    return by_pkg_name[pkg_part]
                pkg_norm = _norm(pkg_part)
                if len(pkg_norm) >= 5 and pkg_norm in by_clean_name:
                    return by_clean_name[pkg_norm]

            # 2. Dateisystempfad
            if re.match(r"^[a-z]:\\", low) or low.startswith("\\\\"):
                if _is_temp_or_installer_cache_path(low):
                    return []
                if low in by_exe_path:
                    return by_exe_path[low]
                dir_matches = [app for prefix, app in install_dir_pairs if low.startswith(prefix)]
                if dir_matches:
                    return [dir_matches[0]]
                fname = Path(low).name
                if fname in by_exe_name:
                    return by_exe_name[fname]
                stem = _norm(Path(low).stem)
                if len(stem) >= 5 and stem not in GENERIC_EXE_STEMS and stem in by_clean_name:
                    return by_clean_name[stem]
                return []

            # 3. AUMIDs / Kurznamen (z. B. "com.google.antigravity", "md.obsidian", "MSEdge")
            base_id = low.split(";", 1)[0]
            m_exe = re.search(r"([a-z0-9_.-]+\.exe)", base_id)
            if m_exe:
                exe_n = m_exe.group(1)
                if exe_n in by_exe_name:
                    return by_exe_name[exe_n]

            full_norm = _norm(base_id)
            if len(full_norm) >= 4:
                if full_norm in by_clean_name:
                    return by_clean_name[full_norm]
                if full_norm in by_exe_stem:
                    return by_exe_stem[full_norm]

            raw_segments = [seg for seg in base_id.split(".") if seg]
            meaningful = [
                seg
                for seg in raw_segments
                if _norm(seg) not in AUMID_NOISE_TOKENS and not seg.isdigit()
            ]
            # Letzte sinnvolle Segmente (Produktname steht bei Reverse-DNS hinten)
            for seg in reversed(meaningful):
                seg_stripped = re.sub(r"-(?:desktop|app|client|windows)$", "", seg)
                for cand in (_norm(seg), _norm(seg_stripped)):
                    if len(cand) >= 4:
                        if cand in by_clean_name:
                            return by_clean_name[cand]
                        if cand in by_exe_stem:
                            return by_exe_stem[cand]

            if len(meaningful) >= 2:
                joined_tail = _norm("".join(meaningful[-2:]))
                if len(joined_tail) >= 5 and joined_tail in by_clean_name:
                    return by_clean_name[joined_tail]

            return []

        # Signal 1: UserAssist (exakte Ausführungs-FILETIMEs)
        for decoded, ts in self._read_userassist():
            matches = _match_identifier_or_path(decoded)
            if matches:
                _record_ts(matches, ts, overwrite_newer_only=True)

        # Signal 2: Explorer FeatureUsage\AppSwitched (aktive Fensterwechsel)
        switched_entries, switched_ts = self._read_app_switched(now=now)
        for entry_name, count in switched_entries:
            if count <= 0:
                continue
            matches = _match_identifier_or_path(entry_name)
            for m in matches:
                # Nur ergänzen, wenn UserAssist noch keinen Zeitstempel geliefert hat
                if m.name not in usage:
                    usage[m.name] = switched_ts

        # Signal 3: Aktuell laufende Prozesse (ohne Admin-Rechte via tasklist + Win32 Snapshot)
        running_names, running_paths = self._read_running_processes()
        for r_path in running_paths:
            if _is_temp_or_installer_cache_path(r_path):
                continue
            if r_path in by_exe_path:
                _record_ts(by_exe_path[r_path], now, overwrite_newer_only=True)
            else:
                for prefix, app in install_dir_pairs:
                    if r_path.startswith(prefix):
                        _record_ts([app], now, overwrite_newer_only=True)
                        break

        for r_name in running_names:
            if r_name in SYSTEM_HOST_EXES:
                continue
            if r_name in by_exe_name:
                _record_ts(by_exe_name[r_name], now, overwrite_newer_only=True)
                continue
            stem = _norm(Path(r_name).stem)
            if len(stem) >= 4 and stem not in GENERIC_EXE_STEMS:
                if stem in by_clean_name:
                    _record_ts(by_clean_name[stem], now, overwrite_newer_only=True)
                elif stem in by_exe_stem:
                    _record_ts(by_exe_stem[stem], now, overwrite_newer_only=True)

        for app in apps:
            if app.name in usage:
                app.last_used = usage[app.name]
        return usage

    def _read_userassist(self) -> List[Tuple[str, datetime]]:
        """Liefert [(dekodierter Pfad, letzte Ausführung)] aus HKCU UserAssist."""
        found: List[Tuple[str, datetime]] = []
        try:
            root = winreg.OpenKey(winreg.HKEY_CURRENT_USER, USERASSIST_KEY)
        except OSError as exc:
            log.warning("UserAssist nicht lesbar: %s", exc)
            return found
        with root:
            gi = 0
            while True:
                try:
                    guid = winreg.EnumKey(root, gi)
                except OSError:
                    break
                gi += 1
                try:
                    with winreg.OpenKey(root, guid + r"\Count") as count:
                        vi = 0
                        while True:
                            try:
                                name, data, _ = winreg.EnumValue(count, vi)
                            except OSError:
                                break
                            vi += 1
                            if not isinstance(data, (bytes, bytearray)) or len(data) < 68:
                                continue
                            ts = _filetime_to_datetime(int.from_bytes(data[60:68], "little"))
                            if ts is None or ts.year < 2000:
                                continue
                            decoded = _expand_known_folder(codecs.decode(name, "rot_13"))
                            found.append((decoded, ts))
                except OSError:
                    continue
        return found

    def _read_app_switched(self, now: Optional[datetime] = None) -> Tuple[List[Tuple[str, int]], datetime]:
        """Liest defensiv HKCU\\...\\FeatureUsage\\AppSwitched samt Key-Zeitstempel."""
        ref_now = now or datetime.now()
        entries: List[Tuple[str, int]] = []
        key_ts = ref_now
        try:
            root = winreg.OpenKey(winreg.HKEY_CURRENT_USER, APPSWITCHED_KEY)
        except OSError as exc:
            log.debug("AppSwitched nicht lesbar: %s", exc)
            return entries, key_ts

        with root:
            try:
                _, _, last_write_ft = winreg.QueryInfoKey(root)
                parsed_ts = _filetime_to_datetime(last_write_ft)
                if parsed_ts is not None and 2000 <= parsed_ts.year <= ref_now.year + 1:
                    key_ts = min(parsed_ts, ref_now)
            except OSError:
                pass

            vi = 0
            while True:
                try:
                    name, val, _ = winreg.EnumValue(root, vi)
                except OSError:
                    break
                vi += 1
                if not name or not isinstance(val, int) or val <= 0:
                    continue
                entries.append((name, val))
        return entries, key_ts

    @staticmethod
    def _read_running_processes() -> Tuple[Set[str], Set[str]]:
        """Ermittelt laufende Prozesse ohne Admin-Rechte (tasklist /FO CSV /NH + Win32-Fallback)."""
        names: Set[str] = set()
        paths: Set[str] = set()

        # 1. tasklist /FO CSV /NH (wie spezifiziert, mit defensivem Timeout)
        try:
            proc = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
            )
            if proc.stdout:
                for row in csv.reader(io.StringIO(proc.stdout)):
                    if row and row[0]:
                        img = row[0].strip().lower()
                        if img.endswith(".exe"):
                            names.add(img)
        except (OSError, subprocess.SubprocessError) as exc:
            log.debug("tasklist fehlgeschlagen/Timeout (nutze Win32-Snapshot): %s", exc)

        # 2. Win32 CreateToolhelp32Snapshot + QueryFullProcessImageNameW (ohne Admin-Rechte)
        # Liefert zusätzlich exakte EXE-Pfade und funktioniert auch, falls WMI/tasklist blockiert.
        try:
            class _PROCESSENTRY32W(ctypes.Structure):
                _fields_ = [
                    ("dwSize", wt.DWORD),
                    ("cntUsage", wt.DWORD),
                    ("th32ProcessID", wt.DWORD),
                    ("th32DefaultHeapID", ctypes.c_size_t),
                    ("th32ModuleID", wt.DWORD),
                    ("cntThreads", wt.DWORD),
                    ("th32ParentProcessID", wt.DWORD),
                    ("pcPriClassBase", wt.LONG),
                    ("dwFlags", wt.DWORD),
                    ("szExeFile", wt.WCHAR * 260),
                ]

            k32 = ctypes.windll.kernel32
            snap = k32.CreateToolhelp32Snapshot(0x00000002, 0)  # TH32CS_SNAPPROCESS
            if snap != ctypes.c_void_p(-1).value and snap != -1:
                try:
                    pe = _PROCESSENTRY32W()
                    pe.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
                    buf = ctypes.create_unicode_buffer(1024)
                    if k32.Process32FirstW(snap, ctypes.byref(pe)):
                        while True:
                            exe_name = (pe.szExeFile or "").strip().lower()
                            if exe_name.endswith(".exe"):
                                names.add(exe_name)
                            pid = pe.th32ProcessID
                            if pid > 4:
                                # PROCESS_QUERY_LIMITED_INFORMATION = 0x1000 (keine Admin-Rechte nötig)
                                h_proc = k32.OpenProcess(0x1000, False, pid)
                                if h_proc:
                                    try:
                                        size = wt.DWORD(1024)
                                        if k32.QueryFullProcessImageNameW(h_proc, 0, buf, ctypes.byref(size)):
                                            full_p = buf.value.strip().lower()
                                            if full_p:
                                                paths.add(full_p)
                                    finally:
                                        k32.CloseHandle(h_proc)
                            if not k32.Process32NextW(snap, ctypes.byref(pe)):
                                break
                finally:
                    k32.CloseHandle(snap)
        except Exception as exc:  # noqa: BLE001
            log.debug("Win32-Prozess-Snapshot fehlgeschlagen: %s", exc)

        return names, paths
