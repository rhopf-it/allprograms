# PROGRESS

## Phase 1 abgeschlossen (Schritte 1–3)

### Schritt 1 – Collector & Datenmodell
- Struktur: `core/`, `collectors/`, `config/`, `ui/`, `data/`, `exports/`
- `requirements.txt` (`customtkinter`, `packaging`), `config/whitelist.json`
- `core/models.py` (`AppRecord`), `collectors/base.py`, `collectors/factory.py`, `collectors/linux.py`/`macos.py` (Stubs), `collectors/windows.py`
- Windows-Collector: Registry (HKLM/WOW6432Node/HKCU), `Get-AppxPackage`, `winget`-Updates, UserAssist (ROT13/FILETIME)

### Schritt 2 – Scoring, SQLite & Export
- `core/scoring.py`: Objektiver Score (0–100) & Status (`green` 80–100, `yellow` 50–79, `red` < 50), Standard-Gewichtung 45 % Aktualität / 35 % letzte Nutzung / 20 % Datenqualität/Alter, dynamische Umverteilung bei `last_used=None` mit Vermerk in `note`, Systemkomponenten-Markierung via `config/whitelist.json` ohne „Ungenutzt“-Abwertung.
- `core/db.py`: SQLite-Persistenz unter `data/allprograms.db` (`scans` & `app_snapshots`, automatische Ordneranlage, Abfrage von Scans, Snapshots und App-Historie).
- `core/exporter.py`: CSV-Export (`utf-8-sig` für Excel) und JSON-Export in `exports/`.

### Schritt 3 – UI, Scan-Pipeline & Einstiegspunkt
- `core/scanner.py`: Gemeinsame Scan-Pipeline (`collect_apps` → `check_updates` → `detect_usage` → Scoring → SQLite speichern).
- `ui/app.py`: CustomTkinter-Desktop-UI im Dark Mode mit Volltextsuche, Status-Filter (Alle / Grün / Gelb / Rot), Checkbox „Systemkomponenten ausblenden“, „Jetzt scannen“ im Hintergrund-Thread (`after(...)`), CSV/JSON-Export, sortierbarer Tabelle und Detail-/Notizleiste (`note`). Lädt beim Start automatisch den letzten Scan aus `data/allprograms.db`.
- `main.py`: Zentraler Einstiegspunkt (`python main.py` für UI, `python main.py --scan-only` für Headless-Scan mit Zusammenfassung und optionalem Windows-Toast bei `major`-Updates).
- Terminal-Test (Sandbox): `main.py --scan-only` (Scan #2: 139 Programme, 39 Systemkomponenten, Grün=0, Gelb=113, Rot=26) und `AllProgramsApp`-Initialisierung (139 Tabellenzeilen geladen) erfolgreich geprüft.

## Phase 1.5 abgeschlossen (Windows-Feinschliff)
- **Empfehlungsspalte (`recommendation`)**:
  - `core/models.py`: `AppRecord` um `recommendation: str = "OK"` ergänzt.
  - `core/scoring.py`: Priorisierte Empfehlungslogik (`System / behalten`, `Major-Update empfohlen` / `Update empfohlen`, `Deinstallieren prüfen`, `Kleines Update`, `Beobachten`, `OK`).
  - `core/db.py`: Spalte `recommendation` in `app_snapshots` ergänzt (inkl. automatischer `ALTER TABLE`-Migration für bestehende DBs) und in `get_scan_apps` / `get_app_history` integriert.
  - `core/exporter.py`: `recommendation` in CSV- und JSON-Export aufgenommen.
- **Scoring-Kalibrierung (`core/scoring.py`)**:
  - Programme mit `version_diff_type == "unknown"` werden bei aktueller Nutzung (`<= 90` Tage) oder sauberer Metadaten-Qualität (`>= 70`) nicht mehr pauschal abgestraft (`85.0` statt `50.0`), sodass aktive Programme überwiegend `green` sind und `yellow`/`red` echte Handlungsfälle markieren.
- **Whitelist (`config/whitelist.json`)**:
  - Gängige Windows-Systemkomponenten und Treiber-Muster ergänzt (u. a. `MicrosoftWindows.Client.CBS`, `Microsoft.Windows.ShellExperienceHost`, `Microsoft.Windows.PrintQueueActionCenter`, `Microsoft .NET Host`, `Intel® Software Installer`, `RealtekSemiconductorCorp.RealtekAudioControl`).
- **UI-Feinschliff (`ui/app.py`)**:
  - Neue Spalte **„Empfehlung“** in der Tabelle (farblich passend zum Status), klickbare Spaltenköpfe mit Sortierrichtungs-Anzeige (`▲`/`▼`) sowie Anzeige von Empfehlung und Bewertungsnotiz (`note`) in der Detailzeile.
- **Terminal-Test (Sandbox)**: `main.py --scan-only` (Scan #6: 139 Programme, 40 Systemkomponenten, Grün=105, Gelb=21, Rot=13; Empfehlungen: `OK`=66, `System / behalten`=40, `Beobachten`=24, `Deinstallieren prüfen`=9).

## Phase 1.6a abgeschlossen (Datenqualität im Windows-Collector & Persistenz)
- **Ursache für Programm-Schwund (389 vs. 139) & Quellen-Transparenz (`collectors/windows.py`, `main.py`)**:
  - Ursache geklärt: Scans mit 139 Einträgen stammten aus isolierten Sandbox-Läufen (`HKCU=0`, `Appx=0`), während reguläre Benutzer-Scans alle vier Quellen erfassen (`HKLM`, `WOW6432Node`, `HKCU`, `Appx`).
  - Explizite 64-Bit-Registry-Sicht (`KEY_WOW64_64KEY`), robuster `Get-AppxPackage`-Aufruf (180s Timeout, Retry, bereinigter JSON-Stream) sowie detailliertes Quellen-Logging (`roh -> dedupliziert` je Quelle).
  - Lesbare, lokalisierte Anzeigenamen für Appx-Pakete aus `Get-StartApps` und `AppxManifest.xml` (`DisplayName` / `VisualElements`) mit sauberem Fallback auf den Paketnamen.
- **`winget list` + `winget upgrade` kombiniert (`check_updates`)**:
  - Abfrage von `winget list` zusätzlich zu `winget upgrade --include-unknown` (`utf-8`, `errors="replace"`, spaltengetreues Parsing für 4- und 5-spaltige deutsche/englische Ausgaben).
  - Programme mit Paketquelle (`winget` / `msstore`), die nicht in `winget upgrade` auftauchen, erhalten nachweislich `version_diff_type = "none"` statt `"unknown"`.
  - Verbesserte Namens-Normalisierung (Entfernung angehängter Versionsnummern, Architektur-/Edition-Zusätzen wie `(x64)`, `(64-bit)`, `64Bit`, `(User)`, `(x64 de)`, `(remove only)` sowie Disambiguierung über Versionsnummern und Paket-/ARP-/MSIX-IDs).
- **Installationsdatum-Fallbacks (`install_date`)**:
  - Primär weiterhin Registry `InstallDate` (`YYYYMMDD` → `YYYY-MM-DD`).
  - Fallback 1: Ältester plausibler Zeitstempel des Programmordners aus `InstallLocation` (`note`: `"Install-Datum aus Ordner-Zeitstempel"`).
  - Fallback 2: Bereinigter EXE-/Icon-Pfad aus `DisplayIcon` oder `UninstallString` (ohne Anführungszeichen, Parameter, Icon-Index `,0` und ohne System-Hosts wie `msiexec.exe`) mit Datei-/Ordner-Zeitstempel (`note`: `"Install-Datum aus Datei-Zeitstempel"` bzw. `"Install-Datum aus Ordner-Zeitstempel"`).
- **Multi-Signal-Nutzungserkennung (`detect_usage`) & DB-Persistenz (`core/db.py`, `core/scanner.py`)**:
  - Kombination aus `UserAssist` (ROT13/FILETIME + extrahierte EXE-Pfade/-Namen), `HKCU\...\Explorer\FeatureUsage\AppSwitched` (aktive Fensterwechsel & AUMIDs) sowie aktuell laufenden Prozessen ohne Admin-Rechte (`tasklist /FO CSV /NH` + Win32-Prozess-Snapshot).
  - `merge_historical_last_used` in `core/db.py`: Übernimmt bekannte gültige/neuere `last_used`-Zeitstempel aus früheren Scans, falls ein neuer Scan `None` (oder einen älteren Wert) liefert.
- **Terminal-Test (reguläre Windows-Session, Scan #8)**:
  - **Quellen**: Registry gesamt = **224** (`HKLM=138`, `WOW6432Node=69`, `HKCU=17`), Appx = **164** | **Gesamt = 388** (162 Systemkomponenten)
  - **`install_date` vorhanden**: **387 / 388** (zuvor 127 / 389)
  - **`version_diff_type`**: `none=66`, `patch=12`, `minor=10`, `major=4`, `unknown=296` (zuvor `none=0`, `unknown=366`)
  - **`last_used` vorhanden**: **140 / 388** (zuvor 86 / 389)

## Phase 1.6b abgeschlossen (Ehrliches Scoring, Status Unbekannt, UI & Matching-Feinschliff)
- **4. Status `unknown` („Unbekannt“ / Grau) & ehrliches Scoring (`core/models.py`, `core/scoring.py`, `core/db.py`)**:
  - `STATUSES` um `"unknown"` erweitert; `scans`-Tabelle in SQLite um `unknown_count` (inkl. automatischer `ALTER TABLE`-Migration) ergänzt.
  - Einträge mit `is_system_component == False`, `version_diff_type == "unknown"` und `last_used is None` werden nicht mehr als „Schein-Grün“ bewertet, sondern erhalten `status = "unknown"`, `score = None` und `recommendation = "Unbekannt"`.
  - Systemkomponenten (`is_system_component == True`) erhalten einheitlich `status = "green"` (`score >= 80.0`) und `recommendation = "System / behalten"` (auch bei unvollständigen Metadaten wie `.NET Host`).
  - `_build_note` erzeugt für jeden Eintrag eine kurze, menschlich lesbare `note` (nie leer/`—`), die Grund für Score und Empfehlung sowie ggf. den `install_date`-Hinweis erklärt.
- **UI-Update (`ui/app.py`, `main.py`)**:
  - Neue sortierbare Tabellenspalte **„Installiert am“** (`install_date` als `YYYY-MM-DD` oder `—`).
  - Filterleiste um **„Unbekannt“** (Alle / Grün / Gelb / Rot / Unbekannt) in neutralem Grau (`#9ca3af`) sowie Zusammenfassungszeile (`Grün · Gelb · Rot · Unbekannt`) und CLI-Ausgabe erweitert.
  - Detailzeile zeigt bei Auswahl immer `Empfehlung`, `Installationsdatum`, `Herausgeber`, `Quelle` und `Notiz`.
- **Whitelist abgerundet (`config/whitelist.json`)**:
  - Generische Muster für OEM-/Treiber- und Sprachpaket-Einträge ergänzt (`AURA Service`, ` Drivers`, `Intel(R) Arc Software & Drivers`, `Intel(R) Dynamic Tuning`, `GIGABYTE Storage Library`, `Microsoft 365 - `, `Language Pack`, `Sprachpaket`).
- **Windows-Collector Matching-Fixes (`collectors/windows.py`)**:
  - `check_updates`: Exakte/normalisierte Namens-Treffer (`by_raw_norm`, `by_clean_norm`) werden vor generischen Paket-IDs geprüft und alle ID-Kandidaten per Version disambiguiert – `Microsoft Visual Studio Code (User)` (`1.146.0`) matcht wieder zuverlässig `1.151.0` (`minor`).
  - `detect_usage`: Prozess-Matching prüft zusätzlich zum exakten EXE-Namen auch bereinigte EXE-Stämme gegen `by_clean_name` / `by_exe_stem` – laufende Hintergrund-/Tray-Apps wie `nextcloud.exe` → `Nextcloud` werden zuverlässig als heute genutzt markiert.
- **Terminal-Test (reguläre Windows-Session, Scan #9)**:
  - **Gesamt**: **388** Programme (**176** Systemkomponenten), `install_date` vorhanden: **387 / 388**, `last_used` vorhanden: **144 / 388**, leere Notizen: **0 / 388**
  - **Status**: `Grün=240`, `Gelb=44`, `Rot=20`, `Unbekannt=84`
  - **Checks**: `Microsoft Visual Studio Code (User)` → `1.151.0` (`minor`), `Nextcloud` → heute genutzt (`2026-12-18`), `.NET Host` → einheitlich `green` (`System / behalten`).

## Phase 1.7 abgeschlossen (Dateispeicherort, On-Demand-Deinstallation, Verwaist-Erkennung & sichere Registry-Bereinigung)
- **Datenmodell, Export & SQLite-Migration (`core/models.py`, `core/db.py`, `core/exporter.py`)**:
  - `AppRecord` abwärtskompatibel um `install_location`, `executable_path`, `uninstall_string`, `registry_key`, `winget_id`, `package_full_name` und `is_orphaned` erweitert.
  - Automatische `ALTER TABLE`-Migration in `init_db` (`PRAGMA table_info(app_snapshots)`) sowie deterministisches Schließen der SQLite-Handles unter Windows.
  - `.gitignore` auf `data/` (inkl. `data/reg_backups/`) ausgeweitet.
- **Metadaten & konservative Verwaist-Erkennung (`collectors/windows.py`, `core/scoring.py`)**:
  - Erfassung des vollständigen `registry_key` (`HKCU\...`, `HKLM\...`, `HKLM\...\WOW6432Node\...`), des rohen `uninstall_string`, bereinigter `executable_path`- und `install_location`-Pfade, validierter `winget_id`s sowie `package_full_name` für Appx-Pakete.
  - Konservative Verwaist-Erkennung (`is_orphaned = True`): greift ausschließlich bei Nicht-System-Registry-Einträgen mit mindestens einer Pfadangabe (`install_location` oder `executable_path`), wenn weder Ordner noch EXE auf einem verbundenen Laufwerk existieren (reine `msiexec.exe`-Einträge ohne Pfadangabe sowie `PermissionError`-geschützte Ordner erzeugen keine Fehlalarme).
  - Verwaiste Einträge erhalten in `core/scoring.py` `status = "red"`, `score = 0.0`, `recommendation = "Verwaist (Registry-Rest)"` und den fehlenden Pfad in `note`.
- **Gekapseltes Aktions-Modul (`core/actions.py`)**:
  - `open_file_location`: Öffnet `explorer.exe /select,"<executable_path>"` bzw. `explorer.exe "<install_location>"` und fängt gesperrte `WindowsApps`-Pfade oder fehlende Pfade sauber mit `ActionResult(ok=False, ...)` ab.
  - `open_windows_apps`: Öffnet `ms-settings:appsfeatures`.
  - `uninstall_app`: Startet `native` via `ShellExecuteW(..., "open", ...)` (On-Demand-UAC nur bei Bedarf des Uninstallers; `allprograms` bleibt unprivilegiert) bzw. für Appx/winget in einem sichtbaren PowerShell-Fenster (`Remove-AppxPackage` / `winget uninstall --id ... --exact`).
  - `cleanup_registry_entry`: Erzwingt 3 harte Sicherheits-Guardrails (nur direkte Unterschlüssel der 3 erlaubten `Uninstall`-Pfade, Sperre bei `is_system_component == True`, Pflicht-Backup via `reg export` in `data/reg_backups/` mit sofortigem Abbruch bei Backup-Fehler); löscht `HKCU` direkt und `HKLM` per On-Demand-UAC (`ShellExecuteW(..., "runas", "reg.exe", ...)`).
- **UI-Integration (`ui/app.py`)**:
  - Rechtsklick-Kontextmenü (`<Button-3>` mit automatischer Zeilenauswahl) und kompakte Aktionsbuttons in der unteren Detailleiste (*Dateispeicherort öffnen*, *Deinstallieren...*, *In Windows-Apps öffnen*, *Registry-Rest bereinigen...*) plus kontextueller Neu-Scannen-Button.
  - Bestätigungsdialoge mit exakter Befehlsvorschau, automatischem Kopieren von `app.name` in die Zwischenablage, Registry-Schlüssel-Anzeige, Backup-Hinweis und HKLM-UAC-Hinweis.
- **Sicherer Test & Headless-Scan (Scan #11, ohne echte Löschung/Deinstallation)**:
  - **Gesamt**: **386** Programme (**176** Systemkomponenten) | Registry = **222**, Appx = **164**
  - **Metadaten**: `executable_path`/`install_location` = **318 / 386** (`exe=227`, `install_location=261`), `uninstall_string` = **207**, `registry_key` = **222**, `winget_id` = **94**, `package_full_name` = **164**, `is_orphaned` = **0** (keine Fehlalarme)
  - Guardrail-Selbsttest, SQLite-Migrations-Test und `ui.app`-Import fehlerfrei bestanden.

## Phase 2 abgeschlossen (Linux-Collector & Plattform-Guards ohne Root/sudo)
- **Linux-Collector (`collectors/linux.py`)**:
  - Implementiert `BaseCollector` mit identischer Schnittstelle zu `WindowsCollector` (`collect_apps`, `check_updates`, `detect_usage`), vollständig ohne Admin-/Root-Rechte (`kein sudo`).
  - Prüft jedes Tool vorab via `shutil.which(...)` und nutzt durchgängig `encoding="utf-8", errors="replace"`, C-Locale für deterministische CLI-Ausgaben sowie defensive Timeouts:
    - **Debian/Ubuntu (`source="apt"`)**: Installierte Pakete via `dpkg-query -W -f=...` (filtert deinstallierte `config-files`-Reste heraus), Updates lesend via `apt list --upgradable`.
    - **Arch/CachyOS (`source="pacman"`)**: Installierte Pakete via `pacman -Q` inkl. belastbarem `install_date` und `Packager` aus `pacman -Qi`, Updates bevorzugt via `checkupdates` (ohne Root, inkl. Exit-Code `2` = keine Updates) mit Fallback auf `pacman -Qu`.
    - **Fedora/RHEL (`source="dnf"`)**: Installierte Pakete via `rpm -qa --qf ...` (inkl. Epoch, `INSTALLTIME` und `gpg-pubkey`-Filter), Updates via `dnf check-update` (behandelt Exit-Code `100` regulär als „Updates vorhanden“ und `0` als aktuell).
    - **Flatpak (`source="flatpak"`)**: Installierte Apps via `flatpak list --app --columns=name,application,version`, Updates via `flatpak remote-ls --updates --columns=application,version`.
  - **Versionsvergleich (`compute_version_diff_type`)**: Ermittelt `none`/`patch`/`minor`/`major`/`unknown` über `packaging.version` inkl. Bereinigung/Auswertung von Epochs (`1:2.3.4-1`) und Distributions-Revisionen (`-1ubuntu2`, `.arch1-1`).
  - **Nutzungserkennung (`detect_usage`)**: Matcht laufende Prozesse ohne Root über `ps -eo comm` (inkl. Reverse-DNS-Flatpak-IDs und 15-Zeichen-Kernel-`TASK_COMM_LEN`-Kürzung) als „heute aktiv“; optionaler konservativer `atime`-Fallback auf echten Linux-Binaries nur bei nachweislichem Zugriff >24h nach Installation/Änderung (sonst ehrlich `None`).
- **Plattform-Kompatibilität & Whitelist (`collectors/factory.py`, `core/actions.py`, `ui/app.py`, `core/scoring.py`, `config/whitelist.json`, `main.py`)**:
  - Windows-spezifische Module (`winreg`, `ctypes.windll`, `ctypes.wintypes`) strikt hinter `sys.platform == "win32"` gekapselt.
  - `core/actions.py` liefert unter Linux verständliche `ActionResult(ok=False, ...)`-Hinweise (bzw. `NotImplementedError` in `_shell_execute`), ohne das Windows-Verhalten zu verändern.
  - `config/whitelist.json` abwärtskompatibel um `linux_name_regex` (`^lib`, `^linux-`, `^systemd`, `^glibc`, `^fonts-`, `^xorg-`, `^pipewire`, `^mesa`) und `linux_exclude_regex` (`^libreoffice`, `^librewolf`) erweitert; `core/scoring.py` liest alle bestehenden Windows-Keys unverändert weiter.
- **Unit-Tests (`tests/test_linux_collector.py`)**:
  - 12 gemockte `unittest`-Tests für `dpkg-query`/`apt`, `pacman`/`checkupdates`/`pacman -Qu`, `rpm`/`dnf` (inkl. Exit-Code `100`), `flatpak`, `ps -eo comm`, Versionsdifferenzen, Whitelist und Plattform-Guards unter Windows erfolgreich ausgeführt (`OK`).

## Phase 2.5 abgeschlossen (Linux-Feinschliff nach Live-Test auf einem Linux-Testsystem)
- **UI-Plattformweiche & Versionsdarstellung (`ui/app.py`)**:
  - Windows-spezifische Buttons (**„In Windows-Apps öffnen“**, **„Registry-Rest bereinigen...“**) und zugehörige Kontextmenü-Einträge (inkl. Trennlinie) werden unter Linux/Nicht-Windows (`sys.platform != "win32"`) sauber ausgeblendet bzw. entfernt, sodass kein toter Leerraum entsteht.
  - **„Dateispeicherort öffnen“** ist nun auch unter Linux aktivierbar, sobald ein Pfad hinterlegt ist; **„Deinstallieren...“** bleibt bedienbar und liefert unter Linux einen klaren Hinweis ohne `sudo`.
  - Spalten **„Installiert“** und **„Verfügbar“** von `110` auf `155` px verbreitert; zusätzlich zeigt die untere Detailzeile bei Auswahl immer die ungekürzten Versionsstrings (`Version: <installiert> → <verfügbar>`).
- **`dpkg`-Installationsdatum & Pfad-Auflösung (`collectors/linux.py`)**:
  - Einmaliges Einlesen von `/var/lib/dpkg/info/*.list` (`_build_dpkg_list_index`) für schnelle `O(1)`-Lookups inkl. Multiarch-Fallback (`<paket>:<arch>.list`); nutzt `st_mtime` als plausibles `install_date` und belässt fehlende/unlesbare Dateien ehrlich bei `None` (kein Fehler, kein `sudo`).
  - `_resolve_linux_binary` prüft auf Linux nun `shutil.which(name)` mit Fallback auf `/usr/bin/<name>` und `/usr/local/bin/<name>` (ohne langsame Einzelprozesse).
- **`xdg-open` unter Linux (`core/actions.py`)**:
  - `_open_file_location_linux` öffnet unter Linux non-blocking via `subprocess.Popen(..., start_new_session=True)` den übergeordneten Ordner bei Dateien bzw. direkt den Ordnerpfad.
  - Bei fehlendem `xdg-open` oder nicht vorhandenem Pfad erfolgt eine verständliche `ActionResult(ok=False, ...)`-Rückmeldung.
- **Debian-/Proxmox-Whitelist (`config/whitelist.json`)**:
  - `linux_name_regex` abwärtskompatibel um `^proxmox-`, `^pve-`, `^amd64-microcode`, `^intel-microcode`, `^chrony$` und `^docker-` erweitert; Windows-Muster und Windows-Einträge bleiben unverändert.
- **Unit-Tests (`tests/test_linux_collector.py`)**:
  - Erweitert um Tests für `dpkg`-Install-Datum (exakter Treffer, Multiarch-Fallback, fehlend/ungültig), gemocktes `xdg-open` (Datei, Ordner, fehlendes Tool, fehlender Pfad) und die neuen Linux-Whitelist-Muster (inkl. Negativprüfung für Windows-Quellen). **14/14 Tests bestanden (`OK`)**.

## Phase 2.6 abgeschlossen (Scoring-Kalibrierung, Linux-Paketklassifizierung & UI-Übersichtlichkeit)
- **Trennung „Manuell installiert“ vs. „Automatische Abhängigkeit“ (`core/models.py`, `core/db.py`, `core/exporter.py`, `collectors/linux.py`)**:
  - `AppRecord`, SQLite (`app_snapshots` inkl. automatischer `ALTER TABLE`-Migration) und CSV/JSON-Export abwärtskompatibel um `install_reason` (`"manual"` / `"auto"` / `None`) erweitert.
  - Linux-Collector ermittelt `install_reason` rein lesend ohne `sudo`: `apt-mark showmanual` (Debian/Ubuntu), `pacman -Qeq` (Arch/CachyOS), `dnf repoquery --userinstalled` (Fedora/RHEL) sowie `"manual"` für `flatpak list --app`.
- **Debian-/Distro-Versionsvergleich gefixt (`collectors/linux.py`)**:
  - `_split_version_parts` parst bei vorhandenem Distro-Suffix nun zuerst die Upstream-Version, sodass Debian-Revisionen wie `5.2.37-2+b9 → 5.2.37-2+b10` (`bash`) oder `0.29-3 → 0.29-4~deb13u1` nicht mehr fälschlich auf `none` fallen. Bekannte Paketmanager-Upgrades werden mindestens als `patch` eingestuft.
- **Ehrliches Scoring & sichtbare System-Updates (`core/scoring.py`)**:
  - Gewichtung auf `55 % Aktualität / 35 % Nutzung / 10 % Qualität` und `FRESHNESS_SCORES["minor"] = 60.0` / `["major"] = 5.0` kalibriert: Minor-Updates ohne Nutzungs-/Pfaddaten landen sauber auf **Gelb** (`Update empfohlen`) statt künstlich bei `46.5` auf **Rot**; Major-Updates landen zuverlässig auf **Rot**.
  - Systemkomponenten mit verfügbarem Update werden nicht mehr pauschal grün versteckt: `patch`/`minor` → **Gelb** (`System-Update (Patch)` / `System-Update empfohlen`), `major` → **Rot** (`System-Major-Update`), aktuell → **Grün** (`System / behalten`); niemals `Deinstallieren prüfen` oder `Verwaist`.
  - `_build_note` zeigt transparent die Kategorie (`manuell installiert` / `Abhängigkeit` / `Systemkomponente`), den Update-Typ und Nutzungsstatus.
- **UI-Schnellfilter & Details (`ui/app.py`, `main.py`)**:
  - Neue Schnellfilter-Leiste mit **„Nur Updates“**, **„Abhängigkeiten ausblenden“** (unter Linux standardmäßig aktiv) und **„Systemkomponenten ausblenden“** (logisch UND-verknüpft).
  - Statuszeile zeigt Gesamt-Updates und Abhängigkeitsanzahl; Detailzeile zeigt zusätzlich `Kategorie` und `Score`; CLI (`--scan-only`) weist `Manuell`/`Abhängigkeit` aus.
- **Verifikation (`tests/test_linux_collector.py` & Debian-/Proxmox-Testsystem-Export)**:
  - **18/18 Unit-Tests bestanden (`OK`)**.
  - Simulation auf einem realen Debian-/Proxmox-Testsystem-Export (790 `apt`-Pakete): `Grün=573`, `Gelb=217`, `Rot=0` (zuvor 30 Fehlalarme bei `46.5`), alle **227/227** Updates erkannt (`patch=177`, `minor=50`), `proxmox-ve`/`pve-manager`/`docker-ce`/`amd64-microcode`/`chrony` sichtbar als **Gelb** (`System-Update empfohlen`).

## Nächste Schritte
- **Live-Test auf einem Linux-Testsystem** nach Git-Sync (`python main.py --scan-only` & `python main.py`) zur Verifikation von `apt-mark showmanual`, `dpkg`-Installationsdatum, neuen Schnellfiltern und Scoring.
- **Phase 3 – macOS-Adapter (`collectors/macos.py`)**: Implementierung für `/Applications` (App-Bundles/`Info.plist`) und Homebrew (`brew info` / `brew outdated`), ebenfalls vollständig ohne `sudo`/Root-Rechte.

## Startanleitung
```powershell
# Desktop-UI starten
.venv\Scripts\python.exe main.py

# Headless-Scan ohne UI ausführen (z. B. für Aufgabenplanung)
.venv\Scripts\python.exe main.py --scan-only
```

## Bekannte Punkte
- `Get-AppxPackage` und `winget` laufen nur außerhalb der Agent-Sandbox; in einer normalen Windows-Shell funktionieren sie.
- UserAssist-Zuordnung zu Programmen ist heuristisch (Pfad-Präfix, Exe-Name, Appx-Name).
- Appx-Publisher teils GUIDs; Appx-Duplikate/Framework-Pakete werden über Whitelist/Flags als Systemkomponenten markiert (noch grob).
