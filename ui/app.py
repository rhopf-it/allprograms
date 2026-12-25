"""CustomTkinter-Desktop-UI für allprograms (Dark Mode)."""
from __future__ import annotations

import sys
import threading
import tkinter as tk
from datetime import datetime
from tkinter import ttk
from typing import Callable, Optional

import customtkinter as ctk

from core.actions import (
    ActionResult,
    DEFAULT_REG_BACKUP_DIR,
    can_cleanup_registry_entry,
    can_open_file_location,
    cleanup_registry_entry,
    get_uninstall_command_preview,
    open_file_location,
    open_windows_apps,
    requires_uac_for_registry,
    uninstall_app,
)
from core.db import DEFAULT_DB_PATH, get_scan_apps, get_scans
from core.exporter import export_csv, export_json
from core.models import AppRecord
from core.scanner import ScanResult, run_scan

STATUS_LABELS = {
    "Alle": None,
    "Grün": "green",
    "Gelb": "yellow",
    "Rot": "red",
    "Unbekannt": "unknown",
}

STATUS_DISPLAY = {
    "green": "● Grün",
    "yellow": "● Gelb",
    "red": "● Rot",
    "unknown": "● Unbekannt",
}

COLUMNS = (
    ("status", "Status", 95, "center"),
    ("name", "Name", 240, "w"),
    ("version_installed", "Installiert", 155, "w"),
    ("version_available", "Verfügbar", 155, "w"),
    ("version_diff_type", "Differenz", 85, "center"),
    ("install_date", "Installiert am", 105, "center"),
    ("last_used", "Letzte Nutzung", 115, "center"),
    ("score", "Score", 70, "e"),
    ("recommendation", "Empfehlung", 185, "w"),
)


def _format_dt(dt: Optional[datetime]) -> str:
    return dt.strftime("%Y-%m-%d") if dt is not None else "—"


class UninstallDialog(ctk.CTkToplevel):
    """Bestätigungsdialog für die Programm-Deinstallation mit exakter Befehlsvorschau."""

    def __init__(
        self,
        parent: ctk.CTk,
        app: AppRecord,
        on_confirm: Callable[[str], None],
    ) -> None:
        super().__init__(parent)
        self._app = app
        self._on_confirm = on_confirm

        self.title(f"Deinstallieren – {app.name}")
        self.geometry("660x430")
        self.minsize(560, 390)
        self.transient(parent)
        self.grid_columnconfigure(0, weight=1)

        self._native_cmd = get_uninstall_command_preview(app, "native")
        self._winget_cmd = get_uninstall_command_preview(app, "winget")
        self._winapps_cmd = get_uninstall_command_preview(app, "windows_apps") or "ms-settings:appsfeatures"

        default_mode = "native" if self._native_cmd else ("winget" if self._winget_cmd else "windows_apps")
        self.mode_var = tk.StringVar(value=default_mode)

        self._build_content()
        self._update_command_preview()

        self.bind("<Escape>", lambda _e: self.destroy())
        self.after(20, self._make_modal)

    def _make_modal(self) -> None:
        try:
            self.grab_set()
            self.focus_force()
        except tk.TclError:
            pass

    def _build_content(self) -> None:
        app = self._app
        header = ctk.CTkFrame(self, corner_radius=8)
        header.grid(row=0, column=0, padx=16, pady=(16, 8), sticky="ew")
        header.grid_columnconfigure(0, weight=1)

        title_lbl = ctk.CTkLabel(
            header,
            text=app.name,
            anchor="w",
            font=ctk.CTkFont(size=15, weight="bold"),
        )
        title_lbl.grid(row=0, column=0, padx=12, pady=(10, 2), sticky="ew")

        meta_text = (
            f"Version: {app.version_installed or '—'}  |  "
            f"Herausgeber: {app.publisher or '—'}  |  "
            f"Quelle: {app.source or '—'}"
        )
        ctk.CTkLabel(
            header,
            text=meta_text,
            anchor="w",
            text_color="#a1a1aa",
            font=ctk.CTkFont(size=12),
        ).grid(row=1, column=0, padx=12, pady=(0, 8), sticky="ew")

        if app.is_system_component:
            ctk.CTkLabel(
                header,
                text="Warnung: Dieser Eintrag ist als Systemkomponente markiert!",
                anchor="w",
                text_color="#f87171",
                font=ctk.CTkFont(size=12, weight="bold"),
            ).grid(row=2, column=0, padx=12, pady=(0, 8), sticky="ew")

        opts = ctk.CTkFrame(self, corner_radius=8)
        opts.grid(row=1, column=0, padx=16, pady=6, sticky="ew")
        opts.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            opts,
            text="Deinstallationsmethode wählen:",
            anchor="w",
            font=ctk.CTkFont(size=12, weight="bold"),
        ).grid(row=0, column=0, padx=12, pady=(10, 6), sticky="ew")

        native_label = (
            "Original-Uninstaller (Appx via PowerShell)"
            if (not app.uninstall_string and app.package_full_name)
            else "Original-Uninstaller"
        )
        if not self._native_cmd:
            native_label += " (nicht hinterlegt)"

        rb_native = ctk.CTkRadioButton(
            opts,
            text=native_label,
            variable=self.mode_var,
            value="native",
            command=self._update_command_preview,
            state="normal" if self._native_cmd else "disabled",
        )
        rb_native.grid(row=1, column=0, padx=14, pady=4, sticky="w")

        winget_label = (
            f"via winget ({app.winget_id})"
            if self._winget_cmd
            else "via winget (keine winget-ID verfügbar)"
        )
        rb_winget = ctk.CTkRadioButton(
            opts,
            text=winget_label,
            variable=self.mode_var,
            value="winget",
            command=self._update_command_preview,
            state="normal" if self._winget_cmd else "disabled",
        )
        rb_winget.grid(row=2, column=0, padx=14, pady=4, sticky="w")

        rb_winapps = ctk.CTkRadioButton(
            opts,
            text="In Windows-Apps öffnen (Name kopiert)",
            variable=self.mode_var,
            value="windows_apps",
            command=self._update_command_preview,
        )
        rb_winapps.grid(row=3, column=0, padx=14, pady=(4, 10), sticky="w")

        cmd_frame = ctk.CTkFrame(self, corner_radius=8)
        cmd_frame.grid(row=2, column=0, padx=16, pady=6, sticky="nsew")
        cmd_frame.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        ctk.CTkLabel(
            cmd_frame,
            text="Exakter Befehl / Aktion:",
            anchor="w",
            font=ctk.CTkFont(size=12, weight="bold"),
        ).grid(row=0, column=0, padx=12, pady=(8, 4), sticky="ew")

        self.cmd_box = ctk.CTkTextbox(
            cmd_frame,
            height=72,
            font=ctk.CTkFont(family="Consolas", size=12),
            wrap="word",
        )
        self.cmd_box.grid(row=1, column=0, padx=12, pady=(0, 4), sticky="nsew")
        cmd_frame.grid_rowconfigure(1, weight=1)

        self.hint_lbl = ctk.CTkLabel(
            cmd_frame,
            text="",
            anchor="w",
            text_color="#a1a1aa",
            font=ctk.CTkFont(size=11),
        )
        self.hint_lbl.grid(row=2, column=0, padx=12, pady=(0, 8), sticky="ew")

        btn_bar = ctk.CTkFrame(self, fg_color="transparent")
        btn_bar.grid(row=3, column=0, padx=16, pady=(6, 14), sticky="e")

        ctk.CTkButton(
            btn_bar,
            text="Abbrechen",
            width=110,
            fg_color="#3a3f47",
            hover_color="#4b525c",
            command=self.destroy,
        ).grid(row=0, column=0, padx=(0, 8))

        ctk.CTkButton(
            btn_bar,
            text="Ausführen",
            width=130,
            fg_color="#2563eb",
            hover_color="#1d4ed8",
            command=self._confirm,
        ).grid(row=0, column=1)

    def _update_command_preview(self) -> None:
        mode = self.mode_var.get()
        if mode == "native":
            cmd_text = self._native_cmd or "—"
            if not self._app.uninstall_string and self._app.package_full_name:
                hint = "Öffnet ein sichtbares PowerShell-Fenster (kein verstecktes Ausführen)."
            else:
                hint = "Startet über Windows ShellExecute (fragt UAC nur bei Bedarf ab; allprograms bleibt ohne Admin-Rechte)."
        elif mode == "winget":
            cmd_text = self._winget_cmd or "—"
            hint = "Öffnet ein sichtbares PowerShell-Fenster mit exakter winget-ID."
        else:
            cmd_text = f'{self._winapps_cmd}   [Zwischenablage: "{self._app.name}"]'
            hint = "Kopiert den Programmnamen in die Zwischenablage und öffnet die Windows-App-Verwaltung."

        self.cmd_box.configure(state="normal")
        self.cmd_box.delete("1.0", "end")
        self.cmd_box.insert("1.0", cmd_text)
        self.cmd_box.configure(state="disabled")
        self.hint_lbl.configure(text=hint)

    def _confirm(self) -> None:
        chosen_mode = self.mode_var.get()
        self.destroy()
        self._on_confirm(chosen_mode)


class RegistryCleanupDialog(ctk.CTkToplevel):
    """Bestätigungsdialog für die sichere Bereinigung eines Uninstall-Registry-Schlüssels."""

    def __init__(
        self,
        parent: ctk.CTk,
        app: AppRecord,
        on_confirm: Callable[[], None],
    ) -> None:
        super().__init__(parent)
        self._app = app
        self._on_confirm = on_confirm
        self._needs_uac = requires_uac_for_registry(app.registry_key)

        self.title(f"Registry-Rest bereinigen – {app.name}")
        self.geometry("680x420")
        self.minsize(560, 380)
        self.transient(parent)
        self.grid_columnconfigure(0, weight=1)

        self._build_content()
        self.bind("<Escape>", lambda _e: self.destroy())
        self.after(20, self._make_modal)

    def _make_modal(self) -> None:
        try:
            self.grab_set()
            self.focus_force()
        except tk.TclError:
            pass

    def _build_content(self) -> None:
        app = self._app
        header = ctk.CTkFrame(self, corner_radius=8)
        header.grid(row=0, column=0, padx=16, pady=(16, 8), sticky="ew")
        header.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            header,
            text=f"Registry-Eintrag entfernen: {app.name}",
            anchor="w",
            font=ctk.CTkFont(size=15, weight="bold"),
        ).grid(row=0, column=0, padx=12, pady=(10, 4), sticky="ew")

        if app.is_orphaned:
            status_msg = "Erkannt als verwaist: Weder Installationsordner noch EXE sind auf der Festplatte vorhanden."
            status_col = "#f87171"
        else:
            status_msg = (
                "Hinweis: Dieser Eintrag ist NICHT als verwaist markiert. "
                "Nur bereinigen, wenn das Programm bereits manuell gelöscht wurde!"
            )
            status_col = "#facc15"

        ctk.CTkLabel(
            header,
            text=status_msg,
            anchor="w",
            justify="left",
            wraplength=610,
            text_color=status_col,
            font=ctk.CTkFont(size=12),
        ).grid(row=1, column=0, padx=12, pady=(0, 10), sticky="ew")

        key_frame = ctk.CTkFrame(self, corner_radius=8)
        key_frame.grid(row=1, column=0, padx=16, pady=6, sticky="ew")
        key_frame.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            key_frame,
            text="Exakter Registry-Schlüssel:",
            anchor="w",
            font=ctk.CTkFont(size=12, weight="bold"),
        ).grid(row=0, column=0, padx=12, pady=(8, 4), sticky="ew")

        key_box = ctk.CTkTextbox(
            key_frame,
            height=54,
            font=ctk.CTkFont(family="Consolas", size=12),
            wrap="word",
        )
        key_box.grid(row=1, column=0, padx=12, pady=(0, 10), sticky="ew")
        key_box.insert("1.0", app.registry_key or "—")
        key_box.configure(state="disabled")

        info_frame = ctk.CTkFrame(self, corner_radius=8)
        info_frame.grid(row=2, column=0, padx=16, pady=6, sticky="nsew")
        info_frame.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        backup_info = (
            f"• Automatisches Pflicht-Backup: Vor dem Löschen wird der Schlüssel als .reg-Datei "
            f"unter '{DEFAULT_REG_BACKUP_DIR}' gesichert. Schlägt das Backup fehl, wird sofort abgebrochen."
        )
        ctk.CTkLabel(
            info_frame,
            text=backup_info,
            anchor="w",
            justify="left",
            wraplength=610,
            text_color="#d4d4d8",
            font=ctk.CTkFont(size=12),
        ).grid(row=0, column=0, padx=12, pady=(10, 6), sticky="ew")

        if self._needs_uac:
            uac_info = (
                "• Windows-UAC-Abfrage (HKLM): Für diesen systemweiten HKLM-Schlüssel fragt Windows "
                "einmalig per UAC-Dialog nach Administrator-Freigabe für reg.exe. "
                "Die Haupt-App allprograms bleibt dauerhaft ohne Admin-Rechte."
            )
            uac_color = "#facc15"
        else:
            uac_info = (
                "• Keine Admin-Rechte nötig (HKCU): Dieser Benutzerschlüssel kann direkt ohne "
                "Windows-UAC-Abfrage bereinigt werden."
            )
            uac_color = "#4ade80"

        ctk.CTkLabel(
            info_frame,
            text=uac_info,
            anchor="w",
            justify="left",
            wraplength=610,
            text_color=uac_color,
            font=ctk.CTkFont(size=12),
        ).grid(row=1, column=0, padx=12, pady=(0, 10), sticky="ew")

        btn_bar = ctk.CTkFrame(self, fg_color="transparent")
        btn_bar.grid(row=3, column=0, padx=16, pady=(6, 14), sticky="e")

        ctk.CTkButton(
            btn_bar,
            text="Abbrechen",
            width=110,
            fg_color="#3a3f47",
            hover_color="#4b525c",
            command=self.destroy,
        ).grid(row=0, column=0, padx=(0, 8))

        ctk.CTkButton(
            btn_bar,
            text="Backup & Schlüssel löschen",
            width=190,
            fg_color="#dc2626",
            hover_color="#b91c1c",
            command=self._confirm,
        ).grid(row=0, column=1)

    def _confirm(self) -> None:
        self.destroy()
        self._on_confirm()


class AllProgramsApp(ctk.CTk):
    """Hauptfenster der Anwendung."""

    def __init__(self, db_path=DEFAULT_DB_PATH) -> None:
        super().__init__()
        self.db_path = db_path
        self._apps: list[AppRecord] = []
        self._filtered_apps: list[AppRecord] = []
        self._row_map: dict[str, AppRecord] = {}
        self._scanning = False
        self._sort_col: str = "score"
        self._sort_reverse: bool = False
        self._last_scan_label: str = "Kein Scan"

        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.title("allprograms – Programm-Übersicht")
        self.geometry("1320x720")
        self.minsize(1020, 560)

        self._build_ui()
        self._load_latest_scan()

    def _build_ui(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        # Obere Leiste
        top = ctk.CTkFrame(self, corner_radius=8)
        top.grid(row=0, column=0, padx=12, pady=(12, 6), sticky="ew")
        top.grid_columnconfigure(0, weight=1)

        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self._apply_filters())
        self.search_entry = ctk.CTkEntry(
            top,
            textvariable=self.search_var,
            placeholder_text="Suchen (Name, Herausgeber, Pfad, winget-ID)…",
        )
        self.search_entry.grid(row=0, column=0, padx=(10, 8), pady=10, sticky="ew")

        self.status_filter = ctk.CTkSegmentedButton(
            top,
            values=list(STATUS_LABELS.keys()),
            command=lambda _: self._apply_filters(),
        )
        self.status_filter.set("Alle")
        self.status_filter.grid(row=0, column=1, padx=6, pady=10)

        self.scan_btn = ctk.CTkButton(
            top,
            text="Jetzt scannen",
            command=self._start_scan,
            width=125,
        )
        self.scan_btn.grid(row=0, column=2, padx=(6, 4), pady=(10, 6))

        self.csv_btn = ctk.CTkButton(
            top,
            text="CSV",
            command=self._export_csv,
            width=64,
            fg_color="#3a3f47",
            hover_color="#4b525c",
        )
        self.csv_btn.grid(row=0, column=3, padx=4, pady=(10, 6))

        self.json_btn = ctk.CTkButton(
            top,
            text="JSON",
            command=self._export_json,
            width=64,
            fg_color="#3a3f47",
            hover_color="#4b525c",
        )
        self.json_btn.grid(row=0, column=4, padx=(4, 10), pady=(10, 6))

        # Zweite Zeile: Schnellfilter (kompakt, logisch UND-verknüpft)
        filter_bar = ctk.CTkFrame(top, fg_color="transparent")
        filter_bar.grid(row=1, column=0, columnspan=5, padx=10, pady=(0, 8), sticky="ew")

        self.only_updates_var = tk.BooleanVar(value=False)
        self.only_updates_cb = ctk.CTkCheckBox(
            filter_bar,
            text="Nur Updates",
            variable=self.only_updates_var,
            command=self._apply_filters,
        )
        self.only_updates_cb.grid(row=0, column=0, padx=(0, 16), pady=2, sticky="w")

        self.hide_auto_var = tk.BooleanVar(value=sys.platform.startswith("linux"))
        self.hide_auto_cb = ctk.CTkCheckBox(
            filter_bar,
            text="Abhängigkeiten ausblenden",
            variable=self.hide_auto_var,
            command=self._apply_filters,
        )
        self.hide_auto_cb.grid(row=0, column=1, padx=(0, 16), pady=2, sticky="w")
        if not sys.platform.startswith("linux"):
            self.hide_auto_cb.grid_remove()

        self.hide_sys_var = tk.BooleanVar(value=False)
        self.hide_sys_cb = ctk.CTkCheckBox(
            filter_bar,
            text="Systemkomponenten ausblenden",
            variable=self.hide_sys_var,
            command=self._apply_filters,
        )
        self.hide_sys_cb.grid(row=0, column=2, padx=(0, 16), pady=2, sticky="w")

        # Tabellenbereich
        table_frame = ctk.CTkFrame(self, corner_radius=8)
        table_frame.grid(row=1, column=0, padx=12, pady=6, sticky="nsew")
        table_frame.grid_columnconfigure(0, weight=1)
        table_frame.grid_rowconfigure(0, weight=1)

        self._configure_treeview_style()

        col_ids = [c[0] for c in COLUMNS]
        self.tree = ttk.Treeview(
            table_frame,
            columns=col_ids,
            show="headings",
            selectmode="browse",
            style="Dark.Treeview",
        )
        for col_id, heading, width, anchor in COLUMNS:
            self.tree.heading(
                col_id,
                text=heading,
                command=lambda c=col_id: self._sort_by(c),
            )
            self.tree.column(col_id, width=width, minwidth=60, anchor=anchor)

        self.tree.tag_configure("green", foreground="#4ade80")
        self.tree.tag_configure("yellow", foreground="#facc15")
        self.tree.tag_configure("red", foreground="#f87171")
        self.tree.tag_configure("unknown", foreground="#9ca3af")

        vsb = ctk.CTkScrollbar(table_frame, orientation="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)

        self.tree.grid(row=0, column=0, padx=(8, 0), pady=8, sticky="nsew")
        vsb.grid(row=0, column=1, padx=(2, 8), pady=8, sticky="ns")

        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        self.tree.bind("<Button-3>", self._on_right_click)

        # Rechtsklick-Kontextmenü (dunkel gestylt)
        self._context_menu = tk.Menu(
            self,
            tearoff=0,
            bg="#2b2d31",
            fg="#f4f4f5",
            activebackground="#2563eb",
            activeforeground="#ffffff",
            disabledforeground="#71717a",
            relief="flat",
            borderwidth=1,
            font=("Segoe UI", 10),
        )

        # Untere Status-, Detail- & Aktionsleiste
        bottom = ctk.CTkFrame(self, corner_radius=8)
        bottom.grid(row=2, column=0, padx=12, pady=(6, 12), sticky="ew")
        bottom.grid_columnconfigure(0, weight=1)

        self.summary_label = ctk.CTkLabel(
            bottom,
            text="Bereit.",
            anchor="w",
            font=ctk.CTkFont(size=12, weight="bold"),
        )
        self.summary_label.grid(row=0, column=0, padx=12, pady=(8, 2), sticky="ew")

        self.note_label = ctk.CTkLabel(
            bottom,
            text="Hinweis: Eintrag auswählen (oder Rechtsklick), um Details und Aktionen anzuzeigen.",
            anchor="w",
            justify="left",
            text_color="#a1a1aa",
            wraplength=1240,
        )
        self.note_label.grid(row=1, column=0, padx=12, pady=(0, 6), sticky="ew")

        action_bar = ctk.CTkFrame(bottom, fg_color="transparent")
        action_bar.grid(row=2, column=0, padx=10, pady=(0, 8), sticky="ew")
        action_bar.grid_columnconfigure(4, weight=1)

        self.open_loc_btn = ctk.CTkButton(
            action_bar,
            text="Dateispeicherort öffnen",
            width=165,
            height=28,
            fg_color="#3a3f47",
            hover_color="#4b525c",
            state="disabled",
            command=self._action_open_location,
        )
        self.open_loc_btn.grid(row=0, column=0, padx=(2, 6))

        self.uninstall_btn = ctk.CTkButton(
            action_bar,
            text="Deinstallieren...",
            width=135,
            height=28,
            fg_color="#3a3f47",
            hover_color="#4b525c",
            state="disabled",
            command=self._action_uninstall_dialog,
        )
        self.uninstall_btn.grid(row=0, column=1, padx=6)

        self.win_apps_btn = ctk.CTkButton(
            action_bar,
            text="In Windows-Apps öffnen",
            width=175,
            height=28,
            fg_color="#3a3f47",
            hover_color="#4b525c",
            state="disabled",
            command=self._action_open_windows_apps,
        )
        self.win_apps_btn.grid(row=0, column=2, padx=6)
        if sys.platform != "win32":
            self.win_apps_btn.grid_remove()

        self.reg_cleanup_btn = ctk.CTkButton(
            action_bar,
            text="Registry-Rest bereinigen...",
            width=185,
            height=28,
            fg_color="#7f1d1d",
            hover_color="#991b1b",
            state="disabled",
            command=self._action_registry_cleanup_dialog,
        )
        self.reg_cleanup_btn.grid(row=0, column=3, padx=6)
        if sys.platform != "win32":
            self.reg_cleanup_btn.grid_remove()

        self.refresh_hint_btn = ctk.CTkButton(
            action_bar,
            text="↻ Liste neu scannen",
            width=150,
            height=28,
            fg_color="#1d4ed8",
            hover_color="#2563eb",
            command=self._start_scan,
        )
        self.refresh_hint_btn.grid(row=0, column=5, padx=(6, 2), sticky="e")
        self.refresh_hint_btn.grid_remove()

    def _configure_treeview_style(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure(
            "Dark.Treeview",
            background="#1e1f22",
            foreground="#e4e4e7",
            fieldbackground="#1e1f22",
            borderwidth=0,
            rowheight=28,
            font=("Segoe UI", 10),
        )
        style.configure(
            "Dark.Treeview.Heading",
            background="#2b2d31",
            foreground="#f4f4f5",
            relief="flat",
            font=("Segoe UI", 10, "bold"),
        )
        style.map(
            "Dark.Treeview",
            background=[("selected", "#2563eb")],
            foreground=[("selected", "#ffffff")],
        )
        style.map(
            "Dark.Treeview.Heading",
            background=[("active", "#383a40")],
        )

    def _get_selected_app(self) -> Optional[AppRecord]:
        sel = self.tree.selection()
        if not sel:
            return None
        return self._row_map.get(sel[0])

    def _update_action_buttons(self, app: Optional[AppRecord]) -> None:
        if app is None or self._scanning:
            self.open_loc_btn.configure(state="disabled")
            self.uninstall_btn.configure(state="disabled")
            self.win_apps_btn.configure(state="disabled")
            self.reg_cleanup_btn.configure(state="disabled")
            return

        is_win = sys.platform == "win32"
        is_linux = sys.platform.startswith("linux")
        self.open_loc_btn.configure(
            state="normal" if ((is_win or is_linux) and can_open_file_location(app)) else "disabled"
        )
        self.uninstall_btn.configure(state="normal")
        self.win_apps_btn.configure(
            state="normal" if is_win else "disabled"
        )
        self.reg_cleanup_btn.configure(
            state="normal" if (is_win and can_cleanup_registry_entry(app)) else "disabled"
        )

    def _set_status_feedback(self, result: ActionResult, offer_rescan: bool = False) -> None:
        color = "#4ade80" if result.ok else "#f87171"
        self.note_label.configure(text=result.message, text_color=color)
        if offer_rescan and result.ok and not self._scanning:
            self.refresh_hint_btn.grid()

    def _copy_to_clipboard(self, text: str) -> None:
        try:
            self.clipboard_clear()
            self.clipboard_append(text)
            self.update_idletasks()
        except tk.TclError:
            pass

    def _on_right_click(self, event: tk.Event) -> None:
        if self._scanning:
            return
        iid = self.tree.identify_row(event.y)
        if not iid or iid not in self._row_map:
            return

        self.tree.selection_set(iid)
        self.tree.focus(iid)
        self._on_select()

        app = self._row_map.get(iid)
        if app is None:
            return

        is_win = sys.platform == "win32"
        is_linux = sys.platform.startswith("linux")
        self._context_menu.delete(0, "end")
        self._context_menu.add_command(
            label="Dateispeicherort öffnen",
            command=self._action_open_location,
            state="normal" if ((is_win or is_linux) and can_open_file_location(app)) else "disabled",
        )
        self._context_menu.add_command(
            label="Deinstallieren...",
            command=self._action_uninstall_dialog,
            state="normal",
        )
        if is_win:
            self._context_menu.add_command(
                label="In Windows-Apps öffnen (Name kopiert)",
                command=self._action_open_windows_apps,
                state="normal",
            )
            self._context_menu.add_separator()
            self._context_menu.add_command(
                label="Registry-Rest bereinigen...",
                command=self._action_registry_cleanup_dialog,
                state="normal" if can_cleanup_registry_entry(app) else "disabled",
            )

        try:
            self._context_menu.tk_popup(event.x_root, event.y_root)
        finally:
            self._context_menu.grab_release()

    def _action_open_location(self) -> None:
        app = self._get_selected_app()
        if app is None:
            return
        res = open_file_location(app)
        self._set_status_feedback(res, offer_rescan=False)

    def _action_open_windows_apps(self) -> None:
        app = self._get_selected_app()
        if app is None:
            return
        self._copy_to_clipboard(app.name)
        res = open_windows_apps()
        if res.ok:
            res = ActionResult(
                ok=True,
                message=(
                    f"'{app.name}' in die Zwischenablage kopiert und Windows-App-Verwaltung geöffnet. "
                    "Tipp: Dort per Strg+V suchen und nach einer Deinstallation neu scannen."
                ),
            )
        self._set_status_feedback(res, offer_rescan=True)

    def _action_uninstall_dialog(self) -> None:
        app = self._get_selected_app()
        if app is None:
            return

        if sys.platform != "win32":
            res = uninstall_app(app, mode="native")
            self._set_status_feedback(res, offer_rescan=False)
            return

        def _handle_mode(mode: str) -> None:
            if mode == "windows_apps":
                self._copy_to_clipboard(app.name)
                res = open_windows_apps()
                if res.ok:
                    res = ActionResult(
                        ok=True,
                        message=(
                            f"'{app.name}' in die Zwischenablage kopiert und Windows-App-Verwaltung geöffnet. "
                            "Nach Abschluss bitte neu scannen."
                        ),
                    )
                self._set_status_feedback(res, offer_rescan=True)
                return

            res = uninstall_app(app, mode=mode)
            self._set_status_feedback(res, offer_rescan=True)

        UninstallDialog(self, app, on_confirm=_handle_mode)

    def _action_registry_cleanup_dialog(self) -> None:
        app = self._get_selected_app()
        if app is None or not can_cleanup_registry_entry(app):
            return

        def _handle_cleanup() -> None:
            res = cleanup_registry_entry(app)
            self._set_status_feedback(res, offer_rescan=True)

        RegistryCleanupDialog(self, app, on_confirm=_handle_cleanup)

    def _load_latest_scan(self) -> None:
        scans = get_scans(limit=1, db_path=self.db_path)
        if not scans:
            self._apps = []
            self._apply_filters()
            self.summary_label.configure(text="Noch kein gespeicherter Scan vorhanden.")
            self.note_label.configure(
                text="Hinweis: Klicke auf 'Jetzt scannen', um den ersten System-Scan zu starten.",
                text_color="#a1a1aa",
            )
            return

        latest = scans[0]
        self._apps = get_scan_apps(latest["id"], db_path=self.db_path)
        ts = latest["scanned_at"][:19].replace("T", " ")
        self._last_scan_label = f"Letzter Scan: {ts}"
        self._apply_filters()

    def _start_scan(self) -> None:
        if self._scanning:
            return
        self._scanning = True
        self.refresh_hint_btn.grid_remove()
        self.scan_btn.configure(state="disabled", text="Scanne…")
        self.csv_btn.configure(state="disabled")
        self.json_btn.configure(state="disabled")
        self._update_action_buttons(None)
        self.summary_label.configure(text="Scan läuft…")
        self.note_label.configure(text="Systemdaten werden aktualisiert…", text_color="#a1a1aa")

        def worker() -> None:
            try:
                result = run_scan(
                    db_path=self.db_path,
                    progress_cb=lambda msg: self.after(0, self._on_scan_progress, msg),
                )
            except Exception as exc:  # noqa: BLE001
                self.after(0, self._on_scan_error, str(exc))
                return
            self.after(0, self._on_scan_finished, result)

        threading.Thread(target=worker, daemon=True).start()

    def _on_scan_progress(self, msg: str) -> None:
        self.summary_label.configure(text=msg)

    def _on_scan_error(self, error_msg: str) -> None:
        self._scanning = False
        self.scan_btn.configure(state="normal", text="Jetzt scannen")
        self.csv_btn.configure(state="normal")
        self.json_btn.configure(state="normal")
        self._update_action_buttons(self._get_selected_app())
        self.summary_label.configure(text="Scan fehlgeschlagen.")
        self.note_label.configure(text=f"Fehler: {error_msg}", text_color="#f87171")

    def _on_scan_finished(self, result: ScanResult) -> None:
        self._scanning = False
        self.scan_btn.configure(state="normal", text="Jetzt scannen")
        self.csv_btn.configure(state="normal")
        self.json_btn.configure(state="normal")
        self._apps = result.apps
        self._last_scan_label = f"Letzter Scan: {result.scanned_at.strftime('%Y-%m-%d %H:%M:%S')}"
        self._apply_filters()
        orphans = sum(1 for a in result.apps if a.is_orphaned)
        orphan_suffix = f" ({orphans} verwaist)" if orphans else ""
        self.note_label.configure(
            text=(
                f"Scan #{result.scan_id} abgeschlossen und gespeichert: "
                f"{len(result.apps)} Programme{orphan_suffix}."
            ),
            text_color="#a1a1aa",
        )

    def _sync_auto_filter_visibility(self) -> None:
        has_auto = any(a.install_reason == "auto" for a in self._apps)
        if sys.platform.startswith("linux") or has_auto:
            self.hide_auto_cb.grid()
        else:
            self.hide_auto_cb.grid_remove()

    def _apply_filters(self) -> None:
        self._sync_auto_filter_visibility()
        query = self.search_var.get().strip().lower()
        status_target = STATUS_LABELS.get(self.status_filter.get())
        only_updates = self.only_updates_var.get()
        hide_auto = self.hide_auto_var.get()
        hide_sys = self.hide_sys_var.get()

        filtered: list[AppRecord] = []
        for app in self._apps:
            if only_updates and app.version_diff_type not in ("patch", "minor", "major"):
                continue
            if hide_auto and app.install_reason == "auto":
                continue
            if hide_sys and app.is_system_component:
                continue
            if status_target is not None and app.status != status_target:
                continue
            if query:
                haystack = " ".join(
                    filter(
                        None,
                        [
                            app.name,
                            app.publisher,
                            app.install_path,
                            app.install_location,
                            app.executable_path,
                            app.winget_id,
                            app.install_reason,
                            app.recommendation,
                            app.note,
                        ],
                    )
                ).lower()
                if query not in haystack:
                    continue
            filtered.append(app)

        self._filtered_apps = self._sorted_apps(filtered)
        self._update_heading_indicators()
        self._refresh_table()
        self._update_summary()

    def _sorted_apps(self, apps: list[AppRecord]) -> list[AppRecord]:
        col = self._sort_col
        rev = self._sort_reverse

        def key_fn(app: AppRecord):
            if col == "score":
                return (app.score is None, app.score if app.score is not None else 0.0)
            if col == "install_date":
                return (app.install_date is None, app.install_date or datetime.min)
            if col == "last_used":
                return (app.last_used is None, app.last_used or datetime.min)
            if col == "status":
                order = {"red": 0, "yellow": 1, "unknown": 2, "green": 3}
                return order.get(app.status or "", 4)
            val = getattr(app, col, "") or ""
            return str(val).lower()

        return sorted(apps, key=key_fn, reverse=rev)

    def _update_heading_indicators(self) -> None:
        arrow = " ▼" if self._sort_reverse else " ▲"
        for col_id, heading, _width, _anchor in COLUMNS:
            label = f"{heading}{arrow}" if col_id == self._sort_col else heading
            self.tree.heading(col_id, text=label)

    def _sort_by(self, col: str) -> None:
        if self._sort_col == col:
            self._sort_reverse = not self._sort_reverse
        else:
            self._sort_col = col
            self._sort_reverse = False
        self._apply_filters()

    def _refresh_table(self) -> None:
        self.tree.delete(*self.tree.get_children())
        self._row_map.clear()
        self._update_action_buttons(None)

        for idx, app in enumerate(self._filtered_apps):
            iid = f"row_{idx}"
            self._row_map[iid] = app
            status_key = app.status or "unknown"
            values = (
                STATUS_DISPLAY.get(status_key, status_key),
                app.name,
                app.version_installed or "—",
                app.version_available or "—",
                app.version_diff_type or "unknown",
                _format_dt(app.install_date),
                _format_dt(app.last_used),
                f"{app.score:.1f}" if app.score is not None else "—",
                app.recommendation or "OK",
            )
            self.tree.insert("", "end", iid=iid, values=values, tags=(status_key,))

    def _update_summary(self) -> None:
        if not self._apps:
            return
        total = len(self._apps)
        shown = len(self._filtered_apps)
        updates_total = sum(
            1 for a in self._apps if a.version_diff_type in ("patch", "minor", "major")
        )
        green = sum(1 for a in self._apps if a.status == "green")
        yellow = sum(1 for a in self._apps if a.status == "yellow")
        red = sum(1 for a in self._apps if a.status == "red")
        unknown = sum(1 for a in self._apps if a.status == "unknown")
        auto_count = sum(1 for a in self._apps if a.install_reason == "auto")
        orphans = sum(1 for a in self._apps if a.is_orphaned)
        extra_parts: list[str] = []
        if auto_count:
            extra_parts.append(f"Abhängigkeiten: {auto_count}")
        if orphans:
            extra_parts.append(f"Verwaist: {orphans}")
        extra_str = ("  ·  " + "  ·  ".join(extra_parts)) if extra_parts else ""
        self.summary_label.configure(
            text=(
                f"{self._last_scan_label}  |  "
                f"Angezeigt: {shown}/{total}  |  "
                f"Updates: {updates_total}  |  "
                f"Grün: {green}  ·  Gelb: {yellow}  ·  Rot: {red}  ·  Unbekannt: {unknown}{extra_str}"
            )
        )

    @staticmethod
    def _format_category(app: AppRecord) -> str:
        reason_map = {"manual": "manuell", "auto": "Abhängigkeit"}
        reason_lbl = reason_map.get(app.install_reason or "")
        if app.is_system_component:
            return f"Systemkomponente ({reason_lbl})" if reason_lbl else "Systemkomponente"
        if reason_lbl:
            return "Manuell installiert" if app.install_reason == "manual" else "Automatische Abhängigkeit"
        return "Benutzerprogramm"

    def _on_select(self, _event=None) -> None:
        app = self._get_selected_app()
        self._update_action_buttons(app)
        if app is None:
            return
        loc_display = app.executable_path or app.install_location or app.install_path or "—"
        version_text = app.version_installed or "—"
        if app.version_available:
            version_text = f"{version_text} → {app.version_available}"
        score_text = f"{app.score:.1f}" if app.score is not None else "—"
        parts = [
            f"{app.name}",
            f"Kategorie: {self._format_category(app)}",
            f"Version: {version_text}",
            f"Score: {score_text}",
            f"Empfehlung: {app.recommendation or 'OK'}",
            f"Installationsdatum: {_format_dt(app.install_date)}",
            f"Herausgeber: {app.publisher or '—'}",
            f"Quelle: {app.source or '—'}",
        ]
        if app.winget_id:
            parts.append(f"winget: {app.winget_id}")
        parts.append(f"Pfad: {loc_display}")
        parts.append(f"Notiz: {app.note or '—'}")
        self.note_label.configure(text="  |  ".join(parts), text_color="#a1a1aa")

    def _export_csv(self) -> None:
        if not self._filtered_apps:
            self.note_label.configure(
                text="Export übersprungen: Keine Einträge in der aktuellen Ansicht.",
                text_color="#facc15",
            )
            return
        path = export_csv(self._filtered_apps)
        self.note_label.configure(text=f"CSV exportiert: {path}", text_color="#4ade80")

    def _export_json(self) -> None:
        if not self._filtered_apps:
            self.note_label.configure(
                text="Export übersprungen: Keine Einträge in der aktuellen Ansicht.",
                text_color="#facc15",
            )
            return
        path = export_json(self._filtered_apps)
        self.note_label.configure(text=f"JSON exportiert: {path}", text_color="#4ade80")


def launch_ui(db_path=DEFAULT_DB_PATH) -> None:
    """Startet die CustomTkinter-Oberfläche."""
    app = AllProgramsApp(db_path=db_path)
    app.mainloop()
