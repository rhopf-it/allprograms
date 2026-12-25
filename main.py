"""Zentraler Einstiegspunkt für allprograms."""
from __future__ import annotations

import argparse
import logging
import subprocess
import sys
from collections import Counter
from typing import Sequence

from core.models import VERSION_DIFF_TYPES, AppRecord
from core.scanner import ScanResult, run_scan


def _send_windows_toast(title: str, message: str) -> bool:
    """Sendet defensiv eine Windows-Toast-Benachrichtigung via PowerShell."""
    if sys.platform != "win32":
        return False

    safe_title = title.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    safe_msg = message.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    ps_script = f"""
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml(@"
<toast>
  <visual>
    <binding template="ToastText02">
      <text id="1">{safe_title}</text>
      <text id="2">{safe_msg}</text>
    </binding>
  </visual>
</toast>
"@)
$appId = '{{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}}\\WindowsPowerShell\\v1.0\\powershell.exe'
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show($toast)
""".strip()

    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
            capture_output=True,
            text=True,
            timeout=8,
        )
        return proc.returncode == 0
    except Exception:  # noqa: BLE001
        return False


def _print_summary(result: ScanResult) -> None:
    apps: Sequence[AppRecord] = result.apps
    total = len(apps)
    green = sum(1 for a in apps if a.status == "green")
    yellow = sum(1 for a in apps if a.status == "yellow")
    red = sum(1 for a in apps if a.status == "red")
    unknown = sum(1 for a in apps if a.status == "unknown")
    major_updates = [a for a in apps if a.version_diff_type == "major"]
    sys_count = sum(1 for a in apps if a.is_system_component)

    src_counts = Counter(a.source for a in apps)
    reg_hklm = src_counts.get("registry_hklm", 0)
    reg_wow64 = src_counts.get("registry_hklm_wow64", 0)
    reg_hkcu = src_counts.get("registry_hkcu", 0)
    reg_total = reg_hklm + reg_wow64 + reg_hkcu
    appx_total = src_counts.get("appx", 0)

    with_install_date = sum(1 for a in apps if a.install_date is not None)
    with_last_used = sum(1 for a in apps if a.last_used is not None)
    with_loc_or_exe = sum(1 for a in apps if a.executable_path or a.install_location)
    with_exe = sum(1 for a in apps if a.executable_path)
    with_install_loc = sum(1 for a in apps if a.install_location)
    with_uninstall = sum(1 for a in apps if a.uninstall_string)
    with_reg_key = sum(1 for a in apps if a.registry_key)
    with_winget_id = sum(1 for a in apps if a.winget_id)
    with_pkg_full = sum(1 for a in apps if a.package_full_name)
    orphaned_apps = [a for a in apps if a.is_orphaned]
    diff_counts = Counter(a.version_diff_type for a in apps)
    diff_str = ", ".join(f"{dt}={diff_counts.get(dt, 0)}" for dt in VERSION_DIFF_TYPES)

    print(f"\nScan #{result.scan_id} abgeschlossen: {total} Programme ({sys_count} Systemkomponenten)")
    if any(a.source in ("apt", "pacman", "dnf", "flatpak") for a in apps):
        print(
            f"Quellen: apt={src_counts.get('apt', 0)}, "
            f"pacman={src_counts.get('pacman', 0)}, "
            f"dnf={src_counts.get('dnf', 0)}, "
            f"flatpak={src_counts.get('flatpak', 0)} | Gesamt={total}"
        )
    else:
        print(
            f"Quellen: Registry gesamt={reg_total} "
            f"(HKLM={reg_hklm}, WOW6432Node={reg_wow64}, HKCU={reg_hkcu}), "
            f"Appx={appx_total} | Gesamt={total}"
        )
    print(f"Installationsdatum vorhanden: {with_install_date}/{total}")
    print(f"version_diff_type: {diff_str}")
    manual_count = sum(1 for a in apps if a.install_reason == "manual")
    auto_count = sum(1 for a in apps if a.install_reason == "auto")
    if manual_count or auto_count:
        print(f"Installationsart: Manuell={manual_count}, Abhängigkeit={auto_count}")
    print(f"Letzte Nutzung (last_used) vorhanden: {with_last_used}/{total}")
    print(
        f"Metadaten (Phase 1.7): Pfad (executable_path/install_location)={with_loc_or_exe}/{total} "
        f"(exe={with_exe}, install_location={with_install_loc}), "
        f"uninstall_string={with_uninstall}, registry_key={with_reg_key}, "
        f"winget_id={with_winget_id}, package_full_name={with_pkg_full}"
    )
    print(f"Verwaiste Einträge (is_orphaned): {len(orphaned_apps)}")
    if orphaned_apps:
        orphan_names = ", ".join(a.name for a in orphaned_apps)
        print(f"Erkannte verwaiste Einträge: {orphan_names}")
    print(f"Status: Grün={green}, Gelb={yellow}, Rot={red}, Unbekannt={unknown}")
    print(f"Major-Updates: {len(major_updates)}")
    if major_updates:
        preview = ", ".join(a.name for a in major_updates[:5])
        suffix = " …" if len(major_updates) > 5 else ""
        print(f"Betroffene Programme: {preview}{suffix}")


def run_headless_scan() -> int:
    """Führt den Headless-Scan aus und gibt den Exit-Code zurück."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    result = run_scan(progress_cb=lambda msg: print(msg))
    _print_summary(result)

    major_count = sum(1 for a in result.apps if a.version_diff_type == "major")
    if major_count > 0 and sys.platform == "win32":
        sent = _send_windows_toast(
            "allprograms: Major-Updates verfügbar",
            f"{major_count} Programm(e) mit Major-Update gefunden (Scan #{result.scan_id}).",
        )
        if not sent:
            print("Hinweis: Windows-Benachrichtigung konnte nicht gesendet werden (optional).")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="allprograms",
        description="Übersicht und Bewertung installierter Programme.",
    )
    parser.add_argument(
        "--scan-only",
        action="store_true",
        help="Führt einen Headless-Scan durch, speichert in SQLite und gibt eine Zusammenfassung aus.",
    )
    args = parser.parse_args(argv)

    if args.scan_only:
        return run_headless_scan()

    from ui.app import launch_ui

    launch_ui()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
