"""Unit-Tests für LinuxCollector, Versionsvergleich, Nutzungserkennung und Plattform-Guards."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

from collectors.factory import get_collector
from collectors.linux import LinuxCollector, _get_dpkg_install_date, compute_version_diff_type
from core import actions
from core.models import AppRecord
from core.scoring import load_whitelist, score_app


def _completed(args, returncode: int = 0, stdout: str = "", stderr: str = ""):
    return subprocess.CompletedProcess(
        args=args,
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


class TestVersionDiffType(unittest.TestCase):
    def test_standard_semver_and_distro_suffixes(self) -> None:
        self.assertEqual(compute_version_diff_type("1.2.3", "1.2.3"), "none")
        self.assertEqual(compute_version_diff_type("1.2.3", "1.2.4"), "patch")
        self.assertEqual(compute_version_diff_type("1.2.3", "1.3.0"), "minor")
        self.assertEqual(compute_version_diff_type("1.2.3", "2.0.0"), "major")

        # Debian/Ubuntu Distro-Revisionen und Epochs
        self.assertEqual(
            compute_version_diff_type("8.5.0-2ubuntu10.4", "8.5.0-2ubuntu10.6"),
            "patch",
        )
        self.assertEqual(
            compute_version_diff_type("1:2.3.4-1", "1:2.4.0-1"),
            "minor",
        )
        self.assertEqual(
            compute_version_diff_type("1:2.3.4-1", "2:1.0.0-1"),
            "major",
        )
        self.assertEqual(
            compute_version_diff_type("132.0+build1-0ubuntu0.22.04.1", "133.0+build1-0ubuntu0.22.04.1"),
            "major",
        )
        # Arch Kernel-Suffix
        self.assertEqual(
            compute_version_diff_type("6.12.4.arch1-1", "6.12.5.arch1-1"),
            "patch",
        )
        # Debian/Proxmox-Revisionen (Phase 2.6 Edge-Cases aus Debian-/Proxmox-Testsystem)
        self.assertEqual(
            compute_version_diff_type("5.2.37-2+b9", "5.2.37-2+b10"),
            "patch",
        )
        self.assertEqual(
            compute_version_diff_type("0.29-3", "0.29-4~deb13u1"),
            "patch",
        )
        self.assertEqual(
            compute_version_diff_type("3.83-1+b2", "3.83-2~deb13u1"),
            "patch",
        )
        self.assertEqual(
            compute_version_diff_type("1.5.7+dfsg-1", "1.5.7+dfsg-1+deb13u1"),
            "patch",
        )
        # Unbekannt / nicht parsbar
        self.assertEqual(compute_version_diff_type(None, "1.0.0"), "unknown")
        self.assertEqual(compute_version_diff_type("git-abcdef", "git-123456"), "unknown")


class TestLinuxCollectorManagers(unittest.TestCase):
    def test_apt_dpkg_collect_and_updates(self) -> None:
        dpkg_out = (
            "firefox\t132.0+build1-0ubuntu1\tinstall ok installed\tUbuntu Mozilla Team <ubuntu-mozillateam@lists.ubuntu.com>\n"
            "curl\t8.5.0-2ubuntu10.4\tinstall ok installed\tUbuntu Developers <ubuntu-devel@lists.ubuntu.com>\n"
            "libc6\t2.39-0ubuntu8.3\tinstall ok installed\tUbuntu Developers <ubuntu-devel@lists.ubuntu.com>\n"
            "old-removed-pkg\t1.0-1\tdeinstall ok config-files\tSomeone <a@b.org>\n"
        )
        apt_out = (
            "Listing...\n"
            "firefox/noble-updates 133.0+build1-0ubuntu1 amd64 [upgradable from: 132.0+build1-0ubuntu1]\n"
            "curl/noble-security 8.5.0-2ubuntu10.6 amd64 [upgradable from: 8.5.0-2ubuntu10.4]\n"
        )

        def fake_which(tool: str):
            return f"/usr/bin/{tool}" if tool in ("dpkg-query", "apt", "apt-mark") else None

        def fake_run(cmd, **_kwargs):
            if cmd[0] == "dpkg-query":
                return _completed(cmd, 0, dpkg_out)
            if cmd == ["apt-mark", "showmanual"]:
                return _completed(cmd, 0, "firefox\ncurl:amd64\n")
            if cmd[:3] == ["apt", "list", "--upgradable"]:
                return _completed(cmd, 0, apt_out)
            raise AssertionError(f"Unerwarteter Befehl: {cmd}")

        with tempfile.TemporaryDirectory() as empty_dpkg_dir, patch(
            "collectors.linux.shutil.which", side_effect=fake_which
        ), patch("collectors.linux.subprocess.run", side_effect=fake_run), patch(
            "collectors.linux.DPKG_INFO_DIR", Path(empty_dpkg_dir)
        ):
            collector = LinuxCollector()
            apps = collector.collect_apps()
            self.assertEqual(len(apps), 3)  # old-removed-pkg (config-files) gefiltert
            by_name = {a.name: a for a in apps}

            self.assertEqual(by_name["firefox"].source, "apt")
            self.assertEqual(by_name["firefox"].publisher, "Ubuntu Mozilla Team")
            self.assertIsNone(by_name["firefox"].install_date)
            self.assertEqual(by_name["firefox"].install_reason, "manual")
            self.assertEqual(by_name["curl"].install_reason, "manual")
            self.assertEqual(by_name["libc6"].install_reason, "auto")
            self.assertTrue(by_name["libc6"].is_system_component)
            self.assertFalse(by_name["firefox"].is_system_component)

            collector.check_updates(apps)
            self.assertEqual(by_name["firefox"].version_available, "133.0+build1-0ubuntu1")
            self.assertEqual(by_name["firefox"].version_diff_type, "major")
            self.assertEqual(by_name["curl"].version_available, "8.5.0-2ubuntu10.6")
            self.assertEqual(by_name["curl"].version_diff_type, "patch")
            self.assertIsNone(by_name["libc6"].version_available)
            self.assertEqual(by_name["libc6"].version_diff_type, "none")

    def test_pacman_with_checkupdates_and_install_date(self) -> None:
        pacman_q_out = (
            "firefox 132.0-1\n"
            "vlc 3.0.21-1\n"
            "systemd 256.9-1\n"
        )
        pacman_qi_out = (
            "Name            : firefox\n"
            "Version         : 132.0-1\n"
            "Packager        : Jan Alexander Steffens <heftig@archlinux.org>\n"
            "Install Date    : Wed 04 Dec 2024 02:15:30 PM CET\n"
            "\n"
            "Name               : vlc\n"
            "Version            : 3.0.21-1\n"
            "Packer             : Arch Linux Packager <packager@archlinux.org>\n"
            "Installationsdatum : Mi 11 Dez 2024 18:45:00 CET\n"
            "\n"
        )
        checkupdates_out = "firefox 132.0-1 -> 133.0-1\n"

        def fake_which(tool: str):
            return f"/usr/bin/{tool}" if tool in ("pacman", "checkupdates") else None

        def fake_run(cmd, **_kwargs):
            if cmd == ["pacman", "-Q"]:
                return _completed(cmd, 0, pacman_q_out)
            if cmd == ["pacman", "-Qeq"]:
                return _completed(cmd, 0, "firefox\nvlc\n")
            if cmd == ["pacman", "-Qi"]:
                return _completed(cmd, 0, pacman_qi_out)
            if cmd == ["checkupdates"]:
                return _completed(cmd, 0, checkupdates_out)
            raise AssertionError(f"Unerwarteter Befehl: {cmd}")

        with patch("collectors.linux.shutil.which", side_effect=fake_which), patch(
            "collectors.linux.subprocess.run", side_effect=fake_run
        ):
            collector = LinuxCollector()
            apps = collector.collect_apps()
            by_name = {a.name: a for a in apps}

            self.assertEqual(len(apps), 3)
            self.assertEqual(by_name["firefox"].source, "pacman")
            self.assertEqual(by_name["firefox"].install_reason, "manual")
            self.assertEqual(by_name["vlc"].install_reason, "manual")
            self.assertEqual(by_name["systemd"].install_reason, "auto")
            self.assertEqual(by_name["firefox"].install_date, datetime(2024, 12, 4))
            self.assertEqual(by_name["firefox"].publisher, "Jan Alexander Steffens")
            self.assertEqual(by_name["vlc"].install_date, datetime(2024, 12, 11))
            self.assertIsNone(by_name["systemd"].install_date)
            self.assertTrue(by_name["systemd"].is_system_component)

            collector.check_updates(apps)
            self.assertEqual(by_name["firefox"].version_available, "133.0-1")
            self.assertEqual(by_name["firefox"].version_diff_type, "major")
            self.assertEqual(by_name["vlc"].version_diff_type, "none")

    def test_pacman_fallback_to_pacman_qu(self) -> None:
        apps = [
            AppRecord(name="mesa", version_installed="24.2.7-1", source="pacman"),
            AppRecord(name="gimp", version_installed="2.10.38-1", source="pacman"),
        ]

        def fake_which(tool: str):
            # checkupdates fehlt -> Fallback auf pacman -Qu
            return "/usr/bin/pacman" if tool == "pacman" else None

        def fake_run(cmd, **_kwargs):
            if cmd == ["pacman", "-Qu"]:
                return _completed(cmd, 0, "mesa 24.2.7-1 -> 24.3.1-1\n")
            raise AssertionError(f"Unerwarteter Befehl: {cmd}")

        with patch("collectors.linux.shutil.which", side_effect=fake_which), patch(
            "collectors.linux.subprocess.run", side_effect=fake_run
        ):
            collector = LinuxCollector()
            collector.check_updates(apps)
            self.assertEqual(apps[0].version_available, "24.3.1-1")
            self.assertEqual(apps[0].version_diff_type, "minor")
            self.assertEqual(apps[1].version_diff_type, "none")

    def test_dnf_rpm_collect_and_exit_code_100(self) -> None:
        rpm_out = (
            "firefox\t(none)\t132.0-1.fc41\t1733011200\tFedora Project\n"
            "vim-enhanced\t2\t9.1.800-1.fc41\t1733097600\tFedora Project\n"
            "gpg-pubkey\t(none)\t1234abcd-5678ef90\t1733000000\t(none)\n"
        )
        dnf_out = (
            "Last metadata expiration check: 0:15:21 ago on Wed 18 Dec 2026 03:00:00 PM CET.\n"
            "\n"
            "firefox.x86_64                    133.0-1.fc41                     updates\n"
            "vim-enhanced.x86_64               2:9.1.890-1.fc41                 updates\n"
            "\n"
            "Obsoleting Packages\n"
            "new-pkg.x86_64                    1.0-1.fc41                       updates\n"
            "    old-pkg.x86_64                0.9-1.fc41                       @System\n"
        )

        def fake_which(tool: str):
            return f"/usr/bin/{tool}" if tool in ("rpm", "dnf") else None

        def fake_run(cmd, **_kwargs):
            if cmd[0] == "rpm":
                return _completed(cmd, 0, rpm_out)
            if cmd[:3] == ["dnf", "repoquery", "--userinstalled"]:
                return _completed(cmd, 0, "firefox\n")
            if cmd == ["dnf", "check-update"]:
                # Exit-Code 100 = Updates verfügbar (kein Fehler!)
                return _completed(cmd, 100, dnf_out)
            raise AssertionError(f"Unerwarteter Befehl: {cmd}")

        with patch("collectors.linux.shutil.which", side_effect=fake_which), patch(
            "collectors.linux.subprocess.run", side_effect=fake_run
        ):
            collector = LinuxCollector()
            apps = collector.collect_apps()
            self.assertEqual(len(apps), 2)  # gpg-pubkey ignoriert
            by_name = {a.name: a for a in apps}

            self.assertEqual(by_name["firefox"].source, "dnf")
            self.assertEqual(by_name["firefox"].install_reason, "manual")
            self.assertEqual(by_name["vim-enhanced"].install_reason, "auto")
            self.assertEqual(by_name["firefox"].publisher, "Fedora Project")
            self.assertIsNotNone(by_name["firefox"].install_date)
            self.assertEqual(by_name["vim-enhanced"].version_installed, "2:9.1.800-1.fc41")

            collector.check_updates(apps)
            self.assertEqual(by_name["firefox"].version_available, "133.0-1.fc41")
            self.assertEqual(by_name["firefox"].version_diff_type, "major")
            self.assertEqual(by_name["vim-enhanced"].version_available, "2:9.1.890-1.fc41")
            self.assertEqual(by_name["vim-enhanced"].version_diff_type, "patch")

    def test_flatpak_collect_and_updates(self) -> None:
        flatpak_list_out = (
            "Firefox\torg.mozilla.firefox\t132.0.2\n"
            "Spotify\tcom.spotify.Client\t1.2.50.335\n"
        )
        flatpak_updates_out = "org.mozilla.firefox\t133.0\n"

        def fake_which(tool: str):
            return "/usr/bin/flatpak" if tool == "flatpak" else None

        def fake_run(cmd, **_kwargs):
            if cmd[:2] == ["flatpak", "list"]:
                return _completed(cmd, 0, flatpak_list_out)
            if cmd[:2] == ["flatpak", "remote-ls"]:
                return _completed(cmd, 0, flatpak_updates_out)
            raise AssertionError(f"Unerwarteter Befehl: {cmd}")

        with patch("collectors.linux.shutil.which", side_effect=fake_which), patch(
            "collectors.linux.subprocess.run", side_effect=fake_run
        ):
            collector = LinuxCollector()
            apps = collector.collect_apps()
            self.assertEqual(len(apps), 2)
            by_name = {a.name: a for a in apps}

            self.assertEqual(by_name["Firefox"].source, "flatpak")
            self.assertEqual(by_name["Firefox"].package_full_name, "org.mozilla.firefox")
            self.assertEqual(by_name["Firefox"].install_reason, "manual")

            collector.check_updates(apps)
            self.assertEqual(by_name["Firefox"].version_available, "133.0")
            self.assertEqual(by_name["Firefox"].version_diff_type, "major")
            self.assertIsNone(by_name["Spotify"].version_available)
            self.assertEqual(by_name["Spotify"].version_diff_type, "none")

    def test_detect_usage_via_ps_without_root(self) -> None:
        apps = [
            AppRecord(name="firefox", version_installed="133.0-1", source="pacman"),
            AppRecord(
                name="Spotify",
                version_installed="1.2.50",
                package_full_name="com.spotify.Client",
                source="flatpak",
            ),
            AppRecord(
                name="telegram-desktop",
                version_installed="5.8.0-1",
                source="pacman",
            ),
            AppRecord(name="gimp", version_installed="2.10.38-1", source="pacman"),
        ]
        # Kernel-TASK_COMM_LEN kürzt "telegram-desktop" auf 15 Zeichen ("telegram-deskto")
        ps_out = (
            "COMMAND\n"
            "systemd\n"
            "bash\n"
            "firefox\n"
            "spotify\n"
            "telegram-deskto\n"
        )

        with patch(
            "collectors.linux.shutil.which",
            side_effect=lambda t: "/usr/bin/ps" if t == "ps" else None,
        ), patch(
            "collectors.linux.subprocess.run",
            return_value=_completed(["ps", "-eo", "comm"], 0, ps_out),
        ), patch.object(
            sys, "platform", "win32"
        ):
            collector = LinuxCollector()
            usage = collector.detect_usage(apps)

            self.assertIn("firefox", usage)
            self.assertIn("Spotify", usage)
            self.assertIn("telegram-desktop", usage)
            self.assertNotIn("gimp", usage)
            self.assertIsNone(apps[3].last_used)

    def test_missing_tools_and_timeouts_skipped_cleanly(self) -> None:
        with patch("collectors.linux.shutil.which", return_value=None):
            collector = LinuxCollector()
            self.assertEqual(collector.collect_apps(), [])

        with patch(
            "collectors.linux.shutil.which",
            side_effect=lambda t: "/usr/bin/pacman" if t == "pacman" else None,
        ), patch(
            "collectors.linux.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=["pacman", "-Q"], timeout=30),
        ):
            collector = LinuxCollector()
            self.assertEqual(collector.collect_apps(), [])


class TestPlatformGuardsAndWhitelist(unittest.TestCase):
    def test_factory_selects_collector_by_platform(self) -> None:
        with patch.object(sys, "platform", "linux"):
            self.assertIsInstance(get_collector(), LinuxCollector)

        if sys.platform == "win32":
            from collectors.windows import WindowsCollector

            self.assertIsInstance(get_collector(), WindowsCollector)

    def test_actions_return_clean_messages_on_linux(self) -> None:
        sample = AppRecord(
            name="firefox",
            version_installed="133.0-1",
            source="apt",
            registry_key="HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Fake",
        )
        with patch.object(sys, "platform", "linux"):
            r_loc = actions.open_file_location(sample)
            self.assertFalse(r_loc.ok)
            self.assertIn("Linux", r_loc.message)

            r_win = actions.open_windows_apps()
            self.assertFalse(r_win.ok)
            self.assertIn("Linux", r_win.message)

            r_uninst = actions.uninstall_app(sample, mode="native")
            self.assertFalse(r_uninst.ok)
            self.assertIn("Linux", r_uninst.message)

            r_reg = actions.cleanup_registry_entry(sample)
            self.assertFalse(r_reg.ok)
            self.assertIn("Linux", r_reg.message)

            with self.assertRaises(NotImplementedError):
                actions._shell_execute("open", "notepad.exe")

    def test_dpkg_install_date_exact_multiarch_and_missing(self) -> None:
        from collections import namedtuple
        from collectors.linux import _build_dpkg_list_index

        FakeEntry = namedtuple("FakeEntry", ["name", "path"])

        with tempfile.TemporaryDirectory() as tmp:
            info_dir = Path(tmp)
            exact_dt = datetime(2025, 3, 14, 10, 30, 0)
            multi_dt = datetime(2025, 7, 22, 16, 45, 0)

            exact_file = info_dir / "curl.list"
            exact_file.write_text("/usr/bin/curl\n", encoding="utf-8")
            os.utime(exact_file, (exact_dt.timestamp(), exact_dt.timestamp()))

            # NTFS erlaubt keinen Doppelpunkt im Dateinamen; Multiarch-Pfad (<pkg>:amd64.list) per scandir-Mock abbilden
            multi_backing = info_dir / "libssl3t64_amd64.list"
            multi_backing.write_text("/usr/lib/x86_64-linux-gnu/libssl.so.3\n", encoding="utf-8")
            os.utime(multi_backing, (multi_dt.timestamp(), multi_dt.timestamp()))

            class _FakeScandir:
                def __enter__(self_inner):
                    return iter(
                        [
                            FakeEntry("curl.list", str(exact_file)),
                            FakeEntry("libssl3t64:amd64.list", str(multi_backing)),
                            FakeEntry("curl.md5sums", str(info_dir / "curl.md5sums")),
                        ]
                    )

                def __exit__(self_inner, *_args):
                    return False

            with patch("collectors.linux.os.scandir", side_effect=lambda _d: _FakeScandir()):
                idx = _build_dpkg_list_index(info_dir)
                self.assertIn("curl", idx)
                self.assertIn("libssl3t64:amd64", idx)
                self.assertIn("libssl3t64", idx)
                self.assertEqual(
                    _get_dpkg_install_date("curl", info_dir=info_dir, list_index=idx),
                    datetime(2025, 3, 14),
                )
                self.assertEqual(
                    _get_dpkg_install_date("libssl3t64", info_dir=info_dir, list_index=idx),
                    datetime(2025, 7, 22),
                )
                self.assertIsNone(
                    _get_dpkg_install_date("nonexistent-pkg", info_dir=info_dir, list_index=idx)
                )
                self.assertIsNone(
                    _get_dpkg_install_date("../escape", info_dir=info_dir, list_index=idx)
                )

                # Integration über _parse_dpkg_query_output (mit vorab gebautem Index)
                dpkg_out = (
                    "curl\t8.5.0-2ubuntu10.4\tinstall ok installed\tUbuntu Developers\n"
                    "libssl3t64\t3.0.13-0ubuntu3\tinstall ok installed\tUbuntu Developers\n"
                    "missing-meta\t1.0-1\tinstall ok installed\tDebian\n"
                )
                apps = LinuxCollector._parse_dpkg_query_output(dpkg_out, dpkg_info_dir=info_dir)
                by_name = {a.name: a for a in apps}
                self.assertEqual(by_name["curl"].install_date, datetime(2025, 3, 14))
                self.assertEqual(by_name["libssl3t64"].install_date, datetime(2025, 7, 22))
                self.assertIsNone(by_name["missing-meta"].install_date)

            # Standalone-Aufruf ohne Index für exakten Treffer und fehlendes Paket
            self.assertEqual(
                _get_dpkg_install_date("curl", info_dir=info_dir),
                datetime(2025, 3, 14),
            )
            self.assertIsNone(_get_dpkg_install_date("nonexistent-pkg", info_dir=info_dir))

    def test_open_file_location_linux_xdg_open(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app_dir = Path(tmp) / "myapp"
            app_dir.mkdir()
            exe_file = app_dir / "myapp"
            exe_file.write_text("#!/bin/sh\n", encoding="utf-8")

            app_with_file = AppRecord(
                name="myapp",
                version_installed="1.0.0",
                executable_path=str(exe_file),
                source="apt",
            )
            app_with_dir = AppRecord(
                name="myapp",
                version_installed="1.0.0",
                install_location=str(app_dir),
                source="apt",
            )
            app_missing = AppRecord(
                name="ghost",
                version_installed="1.0.0",
                executable_path=str(app_dir / "does-not-exist"),
                source="apt",
            )

            with patch.object(sys, "platform", "linux"):
                # Fehlendes xdg-open -> ok=False
                with patch("core.actions.shutil.which", return_value=None):
                    res_no_xdg = actions.open_file_location(app_with_file)
                    self.assertFalse(res_no_xdg.ok)
                    self.assertIn("xdg-open", res_no_xdg.message)

                # Datei -> öffnet übergeordneten Ordner via Popen
                with patch("core.actions.shutil.which", return_value="/usr/bin/xdg-open"), patch(
                    "core.actions.subprocess.Popen"
                ) as mock_popen:
                    res_file = actions.open_file_location(app_with_file)
                    self.assertTrue(res_file.ok)
                    mock_popen.assert_called_once()
                    args = mock_popen.call_args[0][0]
                    self.assertEqual(args, ["/usr/bin/xdg-open", str(app_dir)])
                    kwargs = mock_popen.call_args[1]
                    self.assertTrue(kwargs.get("start_new_session"))

                # Ordner -> öffnet Ordner direkt
                with patch("core.actions.shutil.which", return_value="/usr/bin/xdg-open"), patch(
                    "core.actions.subprocess.Popen"
                ) as mock_popen:
                    res_dir = actions.open_file_location(app_with_dir)
                    self.assertTrue(res_dir.ok)
                    args = mock_popen.call_args[0][0]
                    self.assertEqual(args, ["/usr/bin/xdg-open", str(app_dir)])

                # Pfad existiert nicht -> ok=False
                with patch("core.actions.shutil.which", return_value="/usr/bin/xdg-open"), patch(
                    "core.actions.subprocess.Popen"
                ) as mock_popen:
                    res_missing = actions.open_file_location(app_missing)
                    self.assertFalse(res_missing.ok)
                    self.assertIn("existiert nicht", res_missing.message)
                    mock_popen.assert_not_called()

    def test_whitelist_backward_compatible_and_linux_patterns(self) -> None:
        wl = load_whitelist()
        now = datetime(2026, 12, 18, 15, 0, 0)

        # Bestehende Windows-Einträge funktionieren unverändert
        win_sys = AppRecord(
            name="Microsoft Visual C++ 2015-2022 Redistributable (x64)",
            version_installed="14.42.34433.0",
            source="registry_hklm",
        )
        score_app(win_sys, now=now, whitelist=wl)
        self.assertTrue(win_sys.is_system_component)
        self.assertEqual(win_sys.status, "green")

        # Windows-Programme werden durch Linux-Muster nicht beeinflusst
        win_docker = AppRecord(
            name="docker-desktop",
            version_installed="4.35.0",
            source="registry_hklm",
        )
        score_app(win_docker, now=now, whitelist=wl)
        self.assertFalse(win_docker.is_system_component)

        # Neue Linux-Systemmuster (inkl. Debian/Proxmox) greifen sauber
        for pkg_name in (
            "libssl3t64",
            "linux-image-6.8.0-49-generic",
            "systemd",
            "glibc",
            "fonts-noto-color-emoji",
            "xorg-xwayland",
            "pipewire-pulse",
            "mesa-vulkan-drivers",
            "proxmox-ve",
            "pve-manager",
            "amd64-microcode",
            "intel-microcode",
            "chrony",
            "docker-ce",
            "docker-ce-cli",
        ):
            rec = AppRecord(
                name=pkg_name,
                version_installed="1.0.0",
                version_diff_type="none",
                source="apt",
            )
            score_app(rec, now=now, whitelist=wl)
            self.assertTrue(rec.is_system_component, f"{pkg_name} sollte Systemkomponente sein")
            self.assertEqual(rec.status, "green")
            self.assertEqual(rec.recommendation, "System / behalten")

        # Echte Desktop-Apps mit Präfix "libre..." bleiben Benutzerprogramme
        libre = AppRecord(
            name="libreoffice",
            version_installed="24.8.3-1",
            version_diff_type="none",
            source="pacman",
        )
        score_app(libre, now=now, whitelist=wl)
        self.assertFalse(libre.is_system_component)
        self.assertIn("Aktuell laut pacman", libre.note)

    def test_no_winreg_needed_on_linux_platform(self) -> None:
        import importlib

        with patch.object(sys, "platform", "linux"), patch.dict(
            sys.modules, {"winreg": None}
        ):
            reloaded_actions = importlib.reload(actions)
            self.assertFalse(hasattr(reloaded_actions, "winreg"))
            collector = get_collector()
            self.assertIsInstance(collector, LinuxCollector)
        importlib.reload(actions)


class TestScoringAndDbPhase26(unittest.TestCase):
    def test_minor_update_without_metadata_is_yellow_not_red(self) -> None:
        wl = load_whitelist()
        now = datetime(2026, 12, 20, 21, 0, 0)
        app = AppRecord(
            name="rsync",
            version_installed="3.4.1+ds1-5+deb13u2",
            version_available="3.5.0+ds1-0+deb13u2",
            version_diff_type="minor",
            publisher="Debian",
            source="apt",
            install_reason="manual",
        )
        score_app(app, now=now, whitelist=wl)
        self.assertEqual(app.status, "yellow")
        self.assertGreaterEqual(app.score, 50.0)
        self.assertEqual(app.recommendation, "Update empfohlen")
        self.assertIn("manuell installiert", app.note)

    def test_system_component_updates_remain_visible(self) -> None:
        wl = load_whitelist()
        now = datetime(2026, 12, 20, 21, 0, 0)

        # Patch-Update -> Gelb
        pve_patch = AppRecord(
            name="pve-firmware",
            version_installed="3.14-1",
            version_available="3.14-2",
            version_diff_type="patch",
            publisher="Proxmox",
            source="apt",
            install_reason="auto",
        )
        score_app(pve_patch, now=now, whitelist=wl)
        self.assertTrue(pve_patch.is_system_component)
        self.assertEqual(pve_patch.status, "yellow")
        self.assertEqual(pve_patch.recommendation, "System-Update (Patch)")

        # Minor-Update -> Gelb
        pve_minor = AppRecord(
            name="proxmox-ve",
            version_installed="9.2.0",
            version_available="9.3.0",
            version_diff_type="minor",
            publisher="Proxmox",
            source="apt",
            install_reason="manual",
        )
        score_app(pve_minor, now=now, whitelist=wl)
        self.assertTrue(pve_minor.is_system_component)
        self.assertEqual(pve_minor.status, "yellow")
        self.assertEqual(pve_minor.recommendation, "System-Update empfohlen")

        # Major-Update -> Rot
        docker_major = AppRecord(
            name="docker-ce",
            version_installed="5:28.1.0-1",
            version_available="5:29.0.0-1",
            version_diff_type="major",
            publisher="Docker",
            source="apt",
            install_reason="manual",
        )
        score_app(docker_major, now=now, whitelist=wl)
        self.assertTrue(docker_major.is_system_component)
        self.assertEqual(docker_major.status, "red")
        self.assertEqual(docker_major.recommendation, "System-Major-Update")

    def test_windows_scoring_backward_compatibility(self) -> None:
        wl = load_whitelist()
        now = datetime(2026, 12, 20, 21, 0, 0)

        # Unbekannt ohne Nutzungsdaten -> unknown / score=None
        unk = AppRecord(name="CustomTool", version_installed="1.0", source="registry_hklm")
        score_app(unk, now=now, whitelist=wl)
        self.assertEqual(unk.status, "unknown")
        self.assertIsNone(unk.score)
        self.assertEqual(unk.recommendation, "Unbekannt")

        # Lange ungenutzt (> 180 Tage) -> red / Deinstallieren prüfen
        old_app = AppRecord(
            name="OldUnusedApp",
            version_installed="1.0",
            version_diff_type="unknown",
            last_used=datetime(2025, 1, 1),
            source="registry_hklm",
        )
        score_app(old_app, now=now, whitelist=wl)
        self.assertEqual(old_app.status, "red")
        self.assertEqual(old_app.recommendation, "Deinstallieren prüfen")

        # Major-Update auch bei heutiger Nutzung -> red
        maj_app = AppRecord(
            name="ActiveMajorApp",
            version_installed="1.0.0",
            version_available="2.0.0",
            version_diff_type="major",
            last_used=now,
            source="registry_hklm",
        )
        score_app(maj_app, now=now, whitelist=wl)
        self.assertEqual(maj_app.status, "red")
        self.assertEqual(maj_app.recommendation, "Major-Update empfohlen")

    def test_db_persists_install_reason(self) -> None:
        from core.db import get_scan_apps, save_scan

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "test.db"
            apps = [
                AppRecord(
                    name="docker-ce",
                    version_installed="5:29.9.2",
                    version_diff_type="none",
                    source="apt",
                    install_reason="manual",
                    status="green",
                    score=90.0,
                ),
                AppRecord(
                    name="libc6",
                    version_installed="2.41",
                    version_diff_type="none",
                    source="apt",
                    install_reason="auto",
                    is_system_component=True,
                    status="green",
                    score=92.0,
                ),
            ]
            scan_id = save_scan(apps, platform="linux", db_path=db_path)
            loaded = {a.name: a for a in get_scan_apps(scan_id, db_path=db_path)}
            self.assertEqual(loaded["docker-ce"].install_reason, "manual")
            self.assertEqual(loaded["libc6"].install_reason, "auto")


if __name__ == "__main__":
    unittest.main()
