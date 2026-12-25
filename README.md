# allprograms

[![Tests](https://github.com/rhopf-it/allprograms/actions/workflows/tests.yml/badge.svg)](https://github.com/rhopf-it/allprograms/actions/workflows/tests.yml)

Desktop- und CLI-Anwendung zur Inventarisierung, Aktualitätsprüfung und Bewertung installierter Programme unter **Windows** und **Linux** – vollständig ohne dauerhafte Admin-/Root-Rechte (`sudo`).

## Funktionsumfang

- **Multi-Quellen-Inventarisierung**
  - **Windows:** Registry (`HKLM`, `WOW6432Node`, `HKCU`), Microsoft-Store-/Appx-Pakete (`Get-AppxPackage`), Update-Abgleich über `winget list` und `winget upgrade --include-unknown`.
  - **Linux (ohne `sudo`):** `apt` (`dpkg-query` / `apt list --upgradable`), `pacman` (`checkupdates` / `pacman -Qu`), `dnf` (`rpm` / `dnf check-update`) und `flatpak`, inkl. Unterscheidung zwischen manuell installierten Paketen und automatischen Abhängigkeiten (`install_reason`).
  - **macOS:** Stub vorhanden (`collectors/macos.py`, geplant für Phase 3).
- **Nutzungserkennung**
  - **Windows:** Kombination aus `UserAssist`, `AppSwitched` (`FeatureUsage`) und laufenden Prozessen, inkl. Übernahme früherer `last_used`-Zeitstempel aus der SQLite-Historie.
  - **Linux:** Abgleich laufender Prozesse (`ps -eo comm`) sowie konservativer `atime`-Fallback auf Programmdateien.
- **Objektives Scoring & Empfehlungen**
  - Bewertung von 0–100 (`WEIGHT_FRESHNESS = 0.55`, `WEIGHT_USAGE = 0.35`, `WEIGHT_QUALITY = 0.10`) mit Status:
    - **Grün** (`green`, 80–100): aktuell / OK
    - **Gelb** (`yellow`, 50–79): Patch-/Minor-Update oder beobachten
    - **Rot** (`red`, < 50): Major-Update, lange ungenutzt oder verwaiste Einträge
    - **Unbekannt** (`unknown`): weder Update- noch Nutzungsdaten vorhanden (keine Schein-Grün-Wertung)
  - Systemkomponenten werden über `config/whitelist.json` erkannt (getrennte Muster für Windows und Linux) und nicht als „ungenutzt“ oder „verwaist“ markiert; verfügbare System-Updates bleiben dennoch sichtbar.
  - Jedes Programm erhält eine nachvollziehbare Empfehlung (`recommendation`) und eine lesbare Begründung (`note`).
- **Desktop-UI (`ui/app.py`)**
  - CustomTkinter-Oberfläche im Dark Mode mit Volltextsuche, Status-Filter (*Alle / Grün / Gelb / Rot / Unbekannt*), Schnellfiltern (*Nur Updates*, *Abhängigkeiten ausblenden*, *Systemkomponenten ausblenden*), sortierbarer Tabelle und Detailleiste.
  - Automatischer Scan im Hintergrund-Thread; lädt beim Start den letzten Scan aus SQLite.
  - Plattformspezifische Kontextaktionen (per Rechtsklick oder Button-Leiste).
- **Aktionen & Sicherheits-Guardrails (`core/actions.py`)**
  - Dateispeicherort öffnen (Windows Explorer / Linux `xdg-open`).
  - **Windows-spezifisch:** Deinstallation (nativ / Appx / `winget`), Öffnen von *Windows-Apps* (`ms-settings:appsfeatures`), konservative Verwaist-Erkennung sowie sichere Registry-Bereinigung mit drei Schutzmechanismen: nur erlaubte `Uninstall`-Unterschlüssel, Sperre für Systemkomponenten und Pflicht-Backup via `reg export` in `data/reg_backups/`.
  - **Linux:** Keine automatische Paket-Deinstallation ohne `sudo`; UI blendet Windows-spezifische Aktionen automatisch aus.
- **Persistenz & Export**
  - SQLite-Historie unter `data/allprograms.db` (automatische Ordneranlage und Schema-Migration).
  - Export als **CSV** (`utf-8-sig` für Excel) und **JSON** in `exports/`.

## Projektstruktur

```text
allprograms/
├── main.py                  # Einstiegspunkt (UI & --scan-only)
├── collectors/              # Plattformspezifische Sammler
│   ├── base.py              # Gemeinsame Collector-Schnittstelle
│   ├── factory.py           # Plattform-Auswahl
│   ├── windows.py           # Registry, Appx, winget, UserAssist/AppSwitched
│   ├── linux.py             # apt, pacman, dnf, flatpak, ps
│   └── macos.py             # Stub (Phase 3)
├── core/
│   ├── models.py            # Datenmodell (AppRecord)
│   ├── scanner.py           # Scan-Pipeline
│   ├── scoring.py           # Scoring, Whitelist & Empfehlungen
│   ├── db.py                # SQLite-Persistenz & Migrationen
│   ├── exporter.py          # CSV- & JSON-Export
│   └── actions.py           # Dateipfad, Deinstallation & Registry-Bereinigung
├── ui/
│   └── app.py               # CustomTkinter-Desktop-UI
├── config/
│   └── whitelist.json       # Systemkomponenten-Muster (Windows & Linux)
├── tests/
│   └── test_linux_collector.py
├── data/                    # SQLite-DB & Registry-Backups (gitignored)
├── exports/                 # Generierte CSV-/JSON-Exporte
└── PROGRESS.md              # Detailliertes Entwicklungsprotokoll
```

## Voraussetzungen & Installation

- Python 3 (entwickelt mit Python 3.13)
- Abhängigkeiten aus `requirements.txt` (`customtkinter`, `packaging`)

```powershell
# Virtuelle Umgebung erstellen (falls noch nicht vorhanden)
python -m venv .venv

# Windows
.venv\Scripts\pip.exe install -r requirements.txt

# Linux / macOS
.venv/bin/pip install -r requirements.txt
```

## Nutzung

### Windows

```powershell
# Desktop-UI starten
.venv\Scripts\python.exe main.py

# Headless-Scan ohne UI (z. B. für die Aufgabenplanung)
.venv\Scripts\python.exe main.py --scan-only
```

### Linux

```bash
# Desktop-UI starten
.venv/bin/python main.py

# Headless-Scan ohne UI
.venv/bin/python main.py --scan-only
```

Im Modus `--scan-only` wird ein vollständiger Scan durchgeführt, in `data/allprograms.db` gespeichert und eine Zusammenfassung im Terminal ausgegeben (unter Windows optional mit Toast-Benachrichtigung bei `major`-Updates).

## Tests

Die gemockten Unit-Tests für den Linux-Collector, Versionsvergleiche, `dpkg`-Installationsdaten, `xdg-open` und die Linux-Whitelist lassen sich plattformunabhängig ausführen:

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -v
```

## Bekannte Einschränkungen & Roadmap

- `Get-AppxPackage` und `winget` benötigen unter Windows eine reguläre Benutzer-Session.
- Die `UserAssist`-Zuordnung zu Programmen erfolgt heuristisch über Pfad-Präfixe, EXE- und Appx-Namen.
- Appx-Publisher sind teilweise GUIDs; Framework-Pakete werden derzeit grob über Whitelist/Flags als Systemkomponenten eingestuft.
- **Nächste Schritte:** Live-Test der Phase 2.6 auf einem Debian-/Proxmox-Testsystem sowie Implementierung des macOS-Adapters (`collectors/macos.py` für `/Applications` und Homebrew).

Weitere Details zu allen bisherigen Entwicklungsphasen stehen in [PROGRESS.md](PROGRESS.md).
