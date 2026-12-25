"""Gekapselte System-Aktionen (ohne dauerhafte Admin-/Root-Rechte in der Haupt-App)."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional, Tuple

if sys.platform == "win32":
    import ctypes
    import ctypes.wintypes as wt

from core.models import AppRecord

DEFAULT_REG_BACKUP_DIR = Path(__file__).resolve().parent.parent / "data" / "reg_backups"

CANONICAL_UNINSTALL_PREFIXES: Tuple[str, ...] = (
    "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\",
    "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\",
    "HKLM\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\",
)

_SAFE_WINGET_ID_RE = re.compile(r"^[A-Za-z0-9._+-]+$")
_SAFE_APPX_FULL_NAME_RE = re.compile(r"^[A-Za-z0-9._~+-]+$")
_DRIVE_EXEC_EXT_RE = re.compile(r"\.(?:exe|msi|bat|cmd)(?=\s|/|-|$)", re.IGNORECASE)


@dataclass
class ActionResult:
    """Einheitliches Rückgabeobjekt für alle System-Aktionen."""

    ok: bool
    message: str
    backup_path: Optional[str] = None


def _is_windows() -> bool:
    return sys.platform == "win32"


def _is_linux() -> bool:
    return sys.platform.startswith("linux")


def _shell_execute(
    verb: str,
    file: str,
    parameters: Optional[str] = None,
    directory: Optional[str] = None,
    show_cmd: int = 1,
) -> int:
    """Ruft Win32 ShellExecuteW mit 64-Bit-sicheren ctypes-Signaturen auf."""
    if sys.platform != "win32":
        raise NotImplementedError("ShellExecuteW ist nur unter Windows (win32) verfügbar.")
    shell32 = ctypes.windll.shell32
    shell32.ShellExecuteW.argtypes = [
        wt.HWND,
        wt.LPCWSTR,
        wt.LPCWSTR,
        wt.LPCWSTR,
        wt.LPCWSTR,
        ctypes.c_int,
    ]
    shell32.ShellExecuteW.restype = ctypes.c_ssize_t
    res = shell32.ShellExecuteW(None, verb, file, parameters, directory, show_cmd)
    return int(res)


def _is_windowsapps_path(path_str: Optional[str]) -> bool:
    if not path_str:
        return False
    norm = (os.path.normpath(os.path.expandvars(path_str)).rstrip("\\/") + "\\").lower()
    return "\\windowsapps\\" in norm


def can_open_file_location(app: AppRecord) -> bool:
    """Prüft für die UI, ob ein Pfad zum Öffnen hinterlegt und nicht verwaist ist."""
    if app.is_orphaned:
        return False
    return bool(app.executable_path or app.install_location or app.install_path)


def _open_file_location_linux(app: AppRecord) -> ActionResult:
    """Öffnet den Dateispeicherort unter Linux non-blocking via `xdg-open` (ohne Root)."""
    xdg_open = shutil.which("xdg-open")
    if not xdg_open:
        return ActionResult(
            ok=False,
            message=(
                "Unter Linux wurde 'xdg-open' nicht gefunden (z. B. Paket 'xdg-utils' "
                "nicht installiert oder Server-System ohne Desktop-Umgebung)."
            ),
        )

    raw_target = (
        (app.executable_path or "").strip()
        or (app.install_location or "").strip()
        or (app.install_path or "").strip()
    )
    if not raw_target:
        return ActionResult(
            ok=False,
            message="Unter Linux ist kein Dateispeicherort für diesen Eintrag hinterlegt.",
        )

    target_path = Path(os.path.expandvars(raw_target)).expanduser()
    try:
        exists = target_path.exists()
    except OSError as exc:
        return ActionResult(
            ok=False,
            message=f"Zugriff auf Dateispeicherort fehlgeschlagen ({raw_target}): {exc}",
        )

    if not exists:
        return ActionResult(
            ok=False,
            message=f"Der hinterlegte Pfad existiert nicht mehr auf der Festplatte: {raw_target}",
        )

    open_target = target_path.parent if target_path.is_file() else target_path
    try:
        subprocess.Popen(
            [xdg_open, str(open_target)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError as exc:
        return ActionResult(
            ok=False,
            message=f"Dateispeicherort konnte mit xdg-open nicht geöffnet werden: {exc}",
        )

    return ActionResult(
        ok=True,
        message=f"Dateispeicherort geöffnet: {open_target}",
    )


def open_file_location(app: AppRecord) -> ActionResult:
    """Öffnet den Dateispeicherort im Windows Explorer (/select für EXE oder Ordner) oder unter Linux via xdg-open."""
    if not _is_windows():
        if _is_linux():
            return _open_file_location_linux(app)
        return ActionResult(ok=False, message="Explorer-Aktion ist nur unter Windows verfügbar.")

    exe_raw = (app.executable_path or "").strip() or None
    dir_raw = (app.install_location or app.install_path or "").strip() or None

    if not exe_raw and not dir_raw:
        return ActionResult(ok=False, message="Kein Dateispeicherort für diesen Eintrag hinterlegt.")

    if _is_windowsapps_path(exe_raw) or (not exe_raw and _is_windowsapps_path(dir_raw)):
        return ActionResult(
            ok=False,
            message=(
                "Geschützter Store-Pfad ('WindowsApps'): Windows sperrt den direkten "
                "Explorer-Zugriff ohne Sonderrechte."
            ),
        )

    if exe_raw:
        try:
            exe_path = Path(os.path.expandvars(exe_raw))
            if exe_path.is_file():
                norm_exe = os.path.normpath(str(exe_path))
                subprocess.Popen(f'explorer.exe /select,"{norm_exe}"')
                return ActionResult(ok=True, message=f"Dateispeicherort geöffnet: {norm_exe}")
        except OSError as exc:
            return ActionResult(ok=False, message=f"Dateispeicherort konnte nicht geöffnet werden: {exc}")

    if dir_raw:
        if _is_windowsapps_path(dir_raw):
            return ActionResult(
                ok=False,
                message=(
                    "Geschützter Store-Pfad ('WindowsApps'): Windows sperrt den direkten "
                    "Explorer-Zugriff ohne Sonderrechte."
                ),
            )
        try:
            dir_path = Path(os.path.expandvars(dir_raw))
            if dir_path.is_dir():
                norm_dir = os.path.normpath(str(dir_path))
                subprocess.Popen(f'explorer.exe "{norm_dir}"')
                return ActionResult(ok=True, message=f"Installationsordner geöffnet: {norm_dir}")
        except OSError as exc:
            return ActionResult(ok=False, message=f"Installationsordner konnte nicht geöffnet werden: {exc}")

    missing_target = exe_raw or dir_raw
    return ActionResult(
        ok=False,
        message=f"Der hinterlegte Pfad existiert nicht mehr auf der Festplatte: {missing_target}",
    )


def open_windows_apps() -> ActionResult:
    """Öffnet die Windows-App-Verwaltung (Installierte Apps)."""
    if not _is_windows():
        if _is_linux():
            return ActionResult(
                ok=False,
                message="Windows-App-Verwaltung ist unter Linux nicht verfügbar.",
            )
        return ActionResult(ok=False, message="Windows-App-Verwaltung ist nur unter Windows verfügbar.")
    try:
        os.startfile("ms-settings:appsfeatures")  # type: ignore[attr-defined]
        return ActionResult(ok=True, message="Windows-App-Verwaltung (ms-settings:appsfeatures) geöffnet.")
    except OSError as exc:
        return ActionResult(ok=False, message=f"Windows-App-Verwaltung konnte nicht geöffnet werden: {exc}")


def split_uninstall_command(raw_cmd: Optional[str]) -> Optional[Tuple[str, str]]:
    """Zerlegt einen Windows-UninstallString defensiv in (Executable, Argumente)."""
    if not raw_cmd or not isinstance(raw_cmd, str):
        return None
    if any(ch in raw_cmd for ch in ("\r", "\n", "\x00")):
        return None
    expanded = os.path.expandvars(raw_cmd.strip())
    if not expanded:
        return None

    # 1. Gequoteter Programmpfad am Anfang: "C:\Program Files\App\unins000.exe" /SILENT
    if expanded.startswith('"'):
        end_q = expanded.find('"', 1)
        if end_q <= 1:
            return None
        exe = expanded[1:end_q].strip()
        args = expanded[end_q + 1 :].strip()
        return (exe, args) if exe else None

    # 2. Ungequoteter Laufwerks-/UNC-Pfad (ggf. mit Leerzeichen wie C:\Program Files\...)
    if re.match(r"^[a-zA-Z]:\\", expanded) or expanded.startswith("\\\\"):
        matches = list(_DRIVE_EXEC_EXT_RE.finditer(expanded))
        if matches:
            for m in matches:
                cand_exe = expanded[: m.end()].strip()
                try:
                    if Path(cand_exe).is_file():
                        return cand_exe, expanded[m.end() :].strip()
                except OSError:
                    continue
            first_end = matches[0].end()
            return expanded[:first_end].strip(), expanded[first_end:].strip()

    # 3. Systembefehl über PATH (z. B. "MsiExec.exe /I{GUID}" oder "MsiExec.exe/X{GUID}")
    m_cmd = re.match(r"^([^\s/]+)\s*(.*)$", expanded)
    if m_cmd:
        exe = m_cmd.group(1).strip()
        args = m_cmd.group(2).strip()
        if exe:
            return exe, args
    return None


def get_uninstall_command_preview(app: AppRecord, mode: str) -> Optional[str]:
    """Liefert den exakten Befehl als Vorschau für den UI-Bestätigungsdialog."""
    if mode == "native":
        if app.uninstall_string and app.uninstall_string.strip():
            return app.uninstall_string.strip()
        if app.package_full_name and _SAFE_APPX_FULL_NAME_RE.match(app.package_full_name.strip()):
            return f'Remove-AppxPackage -Package "{app.package_full_name.strip()}"'
        return None
    if mode == "winget":
        wid = (app.winget_id or "").strip()
        if wid and _SAFE_WINGET_ID_RE.match(wid) and not wid.upper().startswith(("ARP\\", "MSIX\\")):
            return f'winget uninstall --id "{wid}" --exact'
        return None
    if mode == "windows_apps":
        return "ms-settings:appsfeatures"
    return None


def uninstall_app(app: AppRecord, mode: str = "native") -> ActionResult:
    """Startet die Deinstallation im gewählten Modus ('native' oder 'winget')."""
    if not _is_windows():
        if _is_linux():
            return ActionResult(
                ok=False,
                message=(
                    "Deinstallation über die Oberfläche ist unter Linux noch nicht implementiert "
                    "(allprograms nutzt kein sudo/Root). Bitte das Paket über den jeweiligen "
                    f"Paketmanager ({app.source or 'Terminal'}) entfernen."
                ),
            )
        return ActionResult(ok=False, message="Deinstallation wird aktuell nur unter Windows unterstützt.")

    new_console_flag = getattr(subprocess, "CREATE_NEW_CONSOLE", 0x00000010)

    if mode == "native":
        # 1. Klassische Registry-Programme via ShellExecuteW("open", ...)
        if app.uninstall_string and app.uninstall_string.strip():
            parsed = split_uninstall_command(app.uninstall_string)
            if not parsed:
                return ActionResult(
                    ok=False,
                    message=f"UninstallString konnte nicht sicher geparst werden: {app.uninstall_string}",
                )
            exe, args = parsed
            if re.match(r"^[a-zA-Z]:\\", exe) or exe.startswith("\\\\"):
                try:
                    os.stat(exe)
                except FileNotFoundError:
                    return ActionResult(
                        ok=False,
                        message=(
                            f"Uninstaller-Datei existiert nicht mehr ({exe}). "
                            "Falls das Programm bereits gelöscht wurde, kann der Registry-Rest bereinigt werden."
                        ),
                    )
                except OSError:
                    pass

            workdir: Optional[str] = None
            if app.install_location:
                try:
                    if Path(app.install_location).is_dir():
                        workdir = app.install_location
                except OSError:
                    workdir = None
            if workdir is None and (re.match(r"^[a-zA-Z]:\\", exe) or exe.startswith("\\\\")):
                try:
                    parent = Path(exe).parent
                    if parent.is_dir():
                        workdir = str(parent)
                except OSError:
                    workdir = None

            try:
                ret = _shell_execute("open", exe, args if args else None, workdir, 1)
            except OSError as exc:
                return ActionResult(ok=False, message=f"Uninstaller-Start fehlgeschlagen: {exc}")

            if ret <= 32:
                if ret == 5:
                    return ActionResult(
                        ok=False,
                        message="Deinstallation abgebrochen (UAC-Freigabe abgelehnt oder Zugriff verweigert).",
                    )
                return ActionResult(
                    ok=False,
                    message=f"Uninstaller konnte nicht gestartet werden (Windows-Code {ret}).",
                )
            return ActionResult(
                ok=True,
                message=(
                    f"Original-Uninstaller für '{app.name}' gestartet. "
                    "Bitte nach Abschluss der Deinstallation 'Jetzt scannen' ausführen."
                ),
            )

        # 2. Appx-/Store-Pakete in sichtbarem PowerShell-Fenster
        pkg = (app.package_full_name or "").strip()
        if pkg:
            if not _SAFE_APPX_FULL_NAME_RE.match(pkg):
                return ActionResult(
                    ok=False,
                    message=f"Ungültiger Appx-Paketname blockiert: {pkg}",
                )
            ps_cmd = f'Remove-AppxPackage -Package "{pkg}"'
            try:
                subprocess.Popen(
                    [
                        "powershell.exe",
                        "-NoLogo",
                        "-NoProfile",
                        "-NoExit",
                        "-Command",
                        ps_cmd,
                    ],
                    creationflags=new_console_flag,
                )
            except OSError as exc:
                return ActionResult(ok=False, message=f"PowerShell konnte nicht gestartet werden: {exc}")
            return ActionResult(
                ok=True,
                message=(
                    f"Sichtbares PowerShell-Fenster für '{app.name}' geöffnet ({ps_cmd}). "
                    "Bitte nach Abschluss 'Jetzt scannen' ausführen."
                ),
            )

        return ActionResult(
            ok=False,
            message="Kein nativer Uninstaller oder Appx-Paketname für diesen Eintrag vorhanden.",
        )

    if mode == "winget":
        wid = (app.winget_id or "").strip()
        if not wid or not _SAFE_WINGET_ID_RE.match(wid) or wid.upper().startswith(("ARP\\", "MSIX\\")):
            return ActionResult(
                ok=False,
                message="Keine gültige winget-ID für dieses Programm hinterlegt.",
            )
        ps_cmd = f'winget uninstall --id "{wid}" --exact'
        try:
            subprocess.Popen(
                [
                    "powershell.exe",
                    "-NoLogo",
                    "-NoProfile",
                    "-NoExit",
                    "-Command",
                    ps_cmd,
                ],
                creationflags=new_console_flag,
            )
        except OSError as exc:
            return ActionResult(ok=False, message=f"PowerShell für winget konnte nicht gestartet werden: {exc}")
        return ActionResult(
            ok=True,
            message=(
                f"Sichtbares PowerShell-Fenster mit '{ps_cmd}' geöffnet. "
                "Bitte nach Abschluss 'Jetzt scannen' ausführen."
            ),
        )

    return ActionResult(ok=False, message=f"Unbekannter Deinstallationsmodus: {mode}")


def validate_uninstall_registry_key(registry_key: Optional[str]) -> Tuple[bool, str]:
    """Prüft hart, ob registry_key ein direkter Unterschlüssel der 3 erlaubten Uninstall-Pfade ist.

    Gibt `(True, kanonischer_registry_key)` oder `(False, fehlergrund)` zurück.
    Blockiert zuverlässig den Basis-`Uninstall`-Schlüssel selbst, beliebige andere
    Registry-Pfade (z. B. `HKLM\\Software`), tiefere Unterordner, Pfad-Traversal
    und jegliche Steuer-/Anführungszeichen.
    """
    if not registry_key or not isinstance(registry_key, str):
        return False, "Kein Registry-Schlüssel angegeben"

    if any(ch in registry_key for ch in ('"', "\r", "\n", "\x00", "/")):
        return False, "Unzulässige Sonderzeichen im Registry-Schlüssel"

    raw = registry_key.strip()
    if not raw:
        return False, "Leerer Registry-Schlüssel"

    raw_low = raw.lower()
    matched_canonical: Optional[str] = None
    subkey: str = ""
    for canonical in CANONICAL_UNINSTALL_PREFIXES:
        if raw_low.startswith(canonical.lower()):
            matched_canonical = canonical
            subkey = raw[len(canonical) :]
            break

    if matched_canonical is None:
        return (
            False,
            "Schlüssel liegt nicht direkt unter einem erlaubten Windows-Uninstall-Pfad",
        )

    if not subkey or not subkey.strip():
        return False, "Basis-Uninstall-Schlüssel selbst darf niemals gelöscht werden"

    if subkey != subkey.strip():
        return False, "Ungültige Leerzeichen am Unterschlüssel"

    if "\\" in subkey or "/" in subkey:
        return False, "Nur direkte Unterschlüssel von Uninstall sind erlaubt (keine Unterpfade)"

    if subkey in (".", ".."):
        return False, "Ungültiger Unterschlüsselname"

    return True, f"{matched_canonical}{subkey}"


def requires_uac_for_registry(registry_key: Optional[str]) -> bool:
    """Gibt True zurück, wenn der Registry-Schlüssel in HKLM liegt (On-Demand-UAC nötig)."""
    ok, norm_or_err = validate_uninstall_registry_key(registry_key)
    return ok and norm_or_err.upper().startswith("HKLM\\")


def can_cleanup_registry_entry(app: AppRecord) -> bool:
    """Prüft für die UI, ob für diesen Eintrag die Registry-Bereinigung freigegeben werden darf."""
    if app.is_system_component:
        return False
    ok, _ = validate_uninstall_registry_key(app.registry_key)
    return ok


def _build_backup_file_path(app_name: str, backup_dir: Path) -> Path:
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", (app_name or "entry").strip()).strip("_.")[:48]
    if not slug:
        slug = "registry_entry"
    candidate = backup_dir / f"{ts}_{slug}.reg"
    counter = 1
    while candidate.exists():
        candidate = backup_dir / f"{ts}_{slug}_{counter}.reg"
        counter += 1
    return candidate


def cleanup_registry_entry(
    app: AppRecord,
    backup_dir: Optional[Path | str] = None,
) -> ActionResult:
    """Sichert einen Uninstall-Unterschlüssel als .reg-Datei und löscht ihn anschließend sicher.

    Erzwingt alle drei Sicherheits-Guardrails:
    1. Nur direkte Unterschlüssel der drei erlaubten HKCU/HKLM-Uninstall-Pfade.
    2. Harte Sperre bei `is_system_component == True`.
    3. Pflicht-Backup via `reg export` in `data/reg_backups/`; Abbruch bei Backup-Fehler.
    """
    # Guardrail 2: Systemkomponenten strikt sperren
    if app.is_system_component:
        return ActionResult(
            ok=False,
            message="Sicherheits-Sperre: Systemkomponenten dürfen nicht aus der Registry bereinigt werden.",
        )

    # Guardrail 1: Nur direkte Unterschlüssel der erlaubten Uninstall-Pfade zulassen
    valid, norm_or_reason = validate_uninstall_registry_key(app.registry_key)
    if not valid:
        return ActionResult(
            ok=False,
            message=f"Sicherheits-Sperre: Registry-Bereinigung verweigert ({norm_or_reason}).",
        )
    normalized_key = norm_or_reason

    if not _is_windows():
        if _is_linux():
            return ActionResult(
                ok=False,
                message="Registry-Bereinigung ist unter Linux nicht verfügbar (nur Windows-Registry).",
            )
        return ActionResult(
            ok=False,
            message="Registry-Bereinigung ist nur unter Windows verfügbar.",
        )

    # Guardrail 3: Pflicht-Backup vor dem Löschen
    target_dir = Path(backup_dir) if backup_dir is not None else DEFAULT_REG_BACKUP_DIR
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return ActionResult(
            ok=False,
            message=f"Backup-Ordner konnte nicht erstellt werden – Löschung abgebrochen: {exc}",
        )

    backup_file = _build_backup_file_path(app.name, target_dir)
    try:
        export_proc = subprocess.run(
            ["reg.exe", "export", normalized_key, str(backup_file), "/y"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return ActionResult(
            ok=False,
            message=f"Pflicht-Backup fehlgeschlagen – Löschung sofort abgebrochen: {exc}",
        )

    try:
        backup_ok = (
            export_proc.returncode == 0
            and backup_file.is_file()
            and backup_file.stat().st_size > 0
        )
    except OSError:
        backup_ok = False

    if not backup_ok:
        detail = (export_proc.stderr or export_proc.stdout or "").strip() or f"Code {export_proc.returncode}"
        return ActionResult(
            ok=False,
            message=f"Pflicht-Backup fehlgeschlagen – Löschung sofort abgebrochen ({detail}).",
        )

    backup_str = str(backup_file)

    # Löschung nach erfolgreichem Backup
    if normalized_key.upper().startswith("HKCU\\"):
        try:
            del_proc = subprocess.run(
                ["reg.exe", "delete", normalized_key, "/f"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return ActionResult(
                ok=False,
                message=f"HKCU-Löschung fehlgeschlagen ({exc}). Backup gespeichert unter: {backup_str}",
                backup_path=backup_str,
            )

        if del_proc.returncode != 0:
            detail = (del_proc.stderr or del_proc.stdout or "").strip() or f"Code {del_proc.returncode}"
            return ActionResult(
                ok=False,
                message=f"HKCU-Löschung fehlgeschlagen ({detail}). Backup gespeichert unter: {backup_str}",
                backup_path=backup_str,
            )

        return ActionResult(
            ok=True,
            message=(
                f"Registry-Eintrag für '{app.name}' gelöscht. "
                f"Backup gespeichert unter: {backup_str} – bitte 'Jetzt scannen' zum Aktualisieren ausführen."
            ),
            backup_path=backup_str,
        )

    # HKLM: On-Demand-UAC ausschließlich für diesen einzelnen reg.exe-Befehl
    try:
        ret = _shell_execute(
            "runas",
            "reg.exe",
            f'delete "{normalized_key}" /f',
            None,
            1,
        )
    except (OSError, NotImplementedError) as exc:
        return ActionResult(
            ok=False,
            message=f"UAC-Aufruf für HKLM fehlgeschlagen ({exc}). Backup gespeichert unter: {backup_str}",
            backup_path=backup_str,
        )

    if ret <= 32:
        reason = "UAC-Abfrage abgebrochen" if ret == 5 else f"Windows-Code {ret}"
        return ActionResult(
            ok=False,
            message=f"HKLM-Löschung nicht ausgeführt ({reason}). Backup gespeichert unter: {backup_str}",
            backup_path=backup_str,
        )

    return ActionResult(
        ok=True,
        message=(
            f"HKLM-Registry-Bereinigung für '{app.name}' per UAC ausgeführt. "
            f"Backup gespeichert unter: {backup_str} – bitte 'Jetzt scannen' zum Aktualisieren ausführen."
        ),
        backup_path=backup_str,
    )
