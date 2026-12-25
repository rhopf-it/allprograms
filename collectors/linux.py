"""Linux-Collector (ohne Root-/sudo-Rechte): apt/dpkg, pacman/checkupdates, dnf/rpm, flatpak."""
from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

from packaging.version import InvalidVersion, Version

from collectors.base import BaseCollector
from core.models import AppRecord
from core.scoring import is_whitelisted_system_component, load_whitelist

log = logging.getLogger(__name__)

LINUX_SOURCES = ("apt", "pacman", "dnf", "flatpak")

_RPM_ARCH_SUFFIXES = (
    ".x86_64",
    ".noarch",
    ".i686",
    ".i386",
    ".i586",
    ".aarch64",
    ".armv7hl",
    ".ppc64le",
    ".s390x",
    ".riscv64",
    ".src",
)

_APT_UPGRADABLE_RE = re.compile(
    r"^([A-Za-z0-9.+_-]+)(?::[A-Za-z0-9_-]+)?/\S+\s+(\S+)\s+\S+"
)

_EPOCH_RE = re.compile(r"^(\d+):(.+)$")
_LEADING_NUMERIC_VER_RE = re.compile(r"^(\d+(?:\.\d+)*)")
_SAFE_BIN_NAME_RE = re.compile(r"^[a-zA-Z0-9._+-]{3,64}$")

_GENERIC_PROC_NAMES: Set[str] = {
    "command",
    "comm",
    "sh",
    "bash",
    "dash",
    "zsh",
    "fish",
    "ps",
    "cat",
    "sed",
    "awk",
    "grep",
    "sleep",
    "sudo",
    "su",
    "init",
    "systemd",
    "kthreadd",
    "dbus-daemon",
    "dbus-broker",
    "python",
    "python3",
    "perl",
    "ruby",
    "java",
    "node",
    "app",
    "main",
    "client",
    "desktop",
    "linux",
    "launcher",
    "helper",
    "service",
    "daemon",
}

_RDNS_NOISE_TOKENS: Set[str] = {
    "com",
    "org",
    "net",
    "io",
    "de",
    "uk",
    "eu",
    "md",
    "im",
    "dev",
    "app",
    "apps",
    "desktop",
    "client",
    "gtk",
    "qt",
    "kde",
    "gnome",
    "freedesktop",
    "flathub",
    "github",
    "gitlab",
    "Linux",
    "linux",
    "stable",
    "beta",
}

_GERMAN_MONTH_MAP: Dict[str, str] = {
    "jan": "Jan",
    "feb": "Feb",
    "mär": "Mar",
    "maer": "Mar",
    "mrz": "Mar",
    "apr": "Apr",
    "mai": "May",
    "jun": "Jun",
    "jul": "Jul",
    "aug": "Aug",
    "sep": "Sep",
    "okt": "Oct",
    "nov": "Nov",
    "dez": "Dec",
}


def _clean_env() -> Dict[str, str]:
    """Erzwingt englische CLI-Ausgaben/Datumsformate unter Beibehaltung von UTF-8."""
    env = os.environ.copy()
    env["LC_MESSAGES"] = "C"
    env["LC_TIME"] = "C"
    return env


def _run_cmd(
    cmd: Sequence[str],
    timeout: int = 30,
) -> Optional[subprocess.CompletedProcess[str]]:
    """Führt einen Lese-Befehl defensiv ohne Shell/Root mit UTF-8-Decoding aus."""
    try:
        return subprocess.run(
            list(cmd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=_clean_env(),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        log.debug("Befehl fehlgeschlagen (%s): %s", " ".join(cmd), exc)
        return None


def _split_version_parts(raw: Optional[str]) -> Tuple[int, Optional[Version], str]:
    """Zerlegt Linux-Versionsstrings (inkl. Epoch `1:` und Distro-Release `-1ubuntu2`).

    Liefert `(epoch, parsed_upstream_version, release_tail)`.
    """
    if not raw:
        return 0, None, ""
    s = raw.strip()
    if not s or s.lower() in ("unknown", "unbekannt", "-", "(none)"):
        return 0, None, ""

    epoch = 0
    rest = s
    m_epoch = _EPOCH_RE.match(rest)
    if m_epoch:
        epoch = int(m_epoch.group(1))
        rest = m_epoch.group(2).strip()

    rest = rest.lstrip("vV")
    if not rest:
        return epoch, None, ""

    # Upstream-Teil und Distributions-/Build-Suffix trennen (z. B. 2.3.4-1ubuntu2, 133.0+build1-0ubuntu1).
    # Wichtig: Bei vorhandenem Suffix zuerst `upstream_raw` parsen, damit PEP 440 Debian-Revisionen
    # wie `-2+b9` vs `-2+b10` oder `-4~deb13u1` nicht fehlinterpretiert.
    split_match = re.split(r"([-+~])", rest, maxsplit=1)
    upstream_raw = split_match[0]
    release_tail = "".join(split_match[1:]) if len(split_match) > 1 else ""

    candidates = (upstream_raw, rest) if release_tail else (rest,)
    for candidate in candidates:
        if not candidate:
            continue
        try:
            return epoch, Version(candidate), release_tail if candidate == upstream_raw else ""
        except InvalidVersion:
            continue

    # Fallback für Sonderformen wie "6.12.4.arch1-1" oder "1.2.3_p4-1"
    m_num = _LEADING_NUMERIC_VER_RE.match(upstream_raw)
    if m_num:
        num_prefix = m_num.group(1)
        extra_tail = upstream_raw[len(num_prefix) :] + release_tail
        try:
            return epoch, Version(num_prefix), extra_tail
        except InvalidVersion:
            pass

    return epoch, None, release_tail


def _natural_tokens(text: str) -> List[Tuple[int, int | str]]:
    """Erzeugt vergleichbare Token für Distributions-Revisionen wie `-1ubuntu2` vs `-1ubuntu10`."""
    tokens: List[Tuple[int, int | str]] = []
    for part in re.findall(r"\d+|[a-zA-Z]+", text):
        if part.isdigit():
            tokens.append((1, int(part)))
        else:
            tokens.append((0, part.lower()))
    return tokens


def compute_version_diff_type(installed: Optional[str], available: Optional[str]) -> str:
    """Berechnet `version_diff_type` (`none`/`patch`/`minor`/`major`/`unknown`) über `packaging.version`."""
    if not installed or not available:
        return "unknown"
    inst_str = installed.strip()
    avail_str = available.strip()
    if not inst_str or not avail_str:
        return "unknown"

    epoch_a, ver_a, tail_a = _split_version_parts(inst_str)
    epoch_b, ver_b, tail_b = _split_version_parts(avail_str)
    if ver_a is None or ver_b is None:
        return "unknown"

    if inst_str == avail_str:
        return "none"

    if epoch_b < epoch_a:
        return "none"
    if epoch_b > epoch_a:
        return "major"

    if ver_b < ver_a:
        return "none"
    if ver_b > ver_a:
        ra = list(ver_a.release) + [0, 0, 0]
        rb = list(ver_b.release) + [0, 0, 0]
        if rb[0] != ra[0]:
            return "major"
        if rb[1] != ra[1]:
            return "minor"
        return "patch"

    # Gleiche Upstream-Version (z. B. 1.2.3-1ubuntu1 -> 1.2.3-1ubuntu2): Distro-Revision vergleichen
    if tail_a == tail_b:
        return "none"
    tok_a = _natural_tokens(tail_a)
    tok_b = _natural_tokens(tail_b)
    if tok_b > tok_a:
        return "patch"
    return "none"


def _clean_maintainer(raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    s = raw.strip()
    if not s or s.lower() in ("(none)", "none", "unknown", "unknown packager"):
        return None
    if "<" in s:
        before = s.split("<", 1)[0].strip().strip('"')
        if before:
            return before
    return s


def _strip_rpm_arch(pkg_token: str) -> str:
    low = pkg_token.lower()
    for suffix in _RPM_ARCH_SUFFIXES:
        if low.endswith(suffix) and len(pkg_token) > len(suffix):
            return pkg_token[: -len(suffix)]
    return pkg_token


def _parse_pacman_date(raw: Optional[str]) -> Optional[datetime]:
    """Parst `Install Date` aus `pacman -Qi` (englische C-Locale, ISO und deutsche Monatsnamen)."""
    if not raw:
        return None
    s = raw.strip()
    if not s or s.lower() in ("none", "n/a", "-"):
        return None

    # 1. ISO-8601-Varianten (z. B. 2026-11-05T14:22:10+01:00 oder 2026-11-05 14:22:10)
    try:
        dt_iso = datetime.fromisoformat(s)
        if dt_iso.tzinfo is not None:
            dt_iso = dt_iso.astimezone().replace(tzinfo=None)
        if 1995 <= dt_iso.year <= datetime.now().year + 1:
            return datetime(dt_iso.year, dt_iso.month, dt_iso.day)
    except ValueError:
        pass

    # Zeitzonen-Suffix am Ende entfernen (z. B. CET, CEST, UTC, +0100, -0500)
    cleaned = re.sub(r"\s+(?:[A-Z]{2,5}|[+-]\d{2}:?\d{2})$", "", s).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)

    # Führenden Wochentag entfernen (z. B. "Wed ", "Mi ", "Do, ")
    no_weekday = re.sub(r"^[A-Za-zÄÖÜäöü]{2,4},?\s+", "", cleaned)

    # Deutsche Monatskürzel in englische Monatskürzel übersetzen
    tokens = no_weekday.split(" ")
    normalized_tokens: List[str] = []
    for tok in tokens:
        key = tok.rstrip(".").lower()
        normalized_tokens.append(_GERMAN_MONTH_MAP.get(key, tok.rstrip(".")))
    norm_str = " ".join(normalized_tokens)

    for candidate in (norm_str, cleaned):
        for fmt in (
            "%d %b %Y %I:%M:%S %p",
            "%d %b %Y %H:%M:%S",
            "%b %d %H:%M:%S %Y",
            "%b %d %Y %H:%M:%S",
            "%b %d %Y %I:%M:%S %p",
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%d",
            "%d.%m.%Y %H:%M:%S",
            "%d.%m.%Y",
        ):
            try:
                dt = datetime.strptime(candidate, fmt)
                if 1995 <= dt.year <= datetime.now().year + 1:
                    return datetime(dt.year, dt.month, dt.day)
            except ValueError:
                continue
    return None


DPKG_INFO_DIR = Path("/var/lib/dpkg/info")


def _build_dpkg_list_index(info_dir: Path) -> Dict[str, Path]:
    """Liest `/var/lib/dpkg/info/*.list` einmalig für O(1)-Multiarch-Lookups ein."""
    index: Dict[str, Path] = {}
    try:
        with os.scandir(info_dir) as entries:
            for entry in entries:
                name = entry.name
                if not name.endswith(".list"):
                    continue
                stem = name[:-5]
                path = Path(entry.path)
                # Exakter Treffer ohne `:arch` hat Vorrang
                index[stem] = path
                if ":" in stem:
                    base_pkg = stem.split(":", 1)[0]
                    index.setdefault(base_pkg, path)
    except OSError:
        return {}
    return index


def _get_dpkg_install_date(
    pkg_name: str,
    info_dir: Optional[Path] = None,
    list_index: Optional[Dict[str, Path]] = None,
) -> Optional[datetime]:
    """Liest `st_mtime` von `/var/lib/dpkg/info/<pkg>.list` (inkl. `<pkg>:<arch>.list`-Fallback)."""
    if not pkg_name or any(ch in pkg_name for ch in ("/", "\\", "\x00")) or pkg_name in (".", ".."):
        return None

    target: Optional[Path] = None
    if list_index is not None:
        target = list_index.get(pkg_name)
    else:
        if info_dir is None:
            if not sys.platform.startswith("linux"):
                return None
            info_dir = DPKG_INFO_DIR
        exact = info_dir / f"{pkg_name}.list"
        try:
            if exact.is_file():
                target = exact
            elif ":" not in pkg_name and info_dir.is_dir():
                matches = sorted(info_dir.glob(f"{pkg_name}:*.list"))
                if matches:
                    target = matches[0]
        except OSError:
            return None

    if target is None:
        return None

    try:
        st = target.stat()
    except OSError:
        return None

    max_ts = datetime.now().timestamp() + 86400
    min_ts = datetime(1995, 1, 1).timestamp()
    if not (min_ts <= st.st_mtime <= max_ts):
        return None

    try:
        dt = datetime.fromtimestamp(st.st_mtime)
    except (OSError, OverflowError, ValueError):
        return None
    return datetime(dt.year, dt.month, dt.day)


def _resolve_linux_binary(pkg_name: str) -> Optional[str]:
    """Prüft auf echten Linux-Systemen konservativ via `PATH` oder `/usr/bin/<pkg_name>`."""
    if not sys.platform.startswith("linux"):
        return None
    if not _SAFE_BIN_NAME_RE.match(pkg_name):
        return None

    found = shutil.which(pkg_name)
    if found:
        try:
            p = Path(found)
            if p.is_file() and os.access(p, os.X_OK):
                return str(p)
        except OSError:
            pass

    for bin_dir in ("/usr/bin", "/usr/local/bin"):
        candidate = Path(bin_dir) / pkg_name
        try:
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
        except OSError:
            continue
    return None


class LinuxCollector(BaseCollector):
    """Sammelt installierte Pakete, Updates und Nutzungssignale unter Linux ohne Root."""

    def __init__(self) -> None:
        self.whitelist = load_whitelist()
        self.last_raw_source_counts: Dict[str, int] = {}
        self.last_source_counts: Dict[str, int] = {}

    # ------------------------------------------------------------------ apps
    def collect_apps(self) -> List[AppRecord]:
        raw_counts: Dict[str, int] = {}
        collected: List[AppRecord] = []

        if shutil.which("dpkg-query"):
            apt_apps = self._collect_dpkg()
            raw_counts["apt"] = len(apt_apps)
            collected.extend(apt_apps)

        if shutil.which("pacman"):
            pacman_apps = self._collect_pacman()
            raw_counts["pacman"] = len(pacman_apps)
            collected.extend(pacman_apps)

        if shutil.which("rpm"):
            dnf_apps = self._collect_rpm()
            raw_counts["dnf"] = len(dnf_apps)
            collected.extend(dnf_apps)

        if shutil.which("flatpak"):
            flatpak_apps = self._collect_flatpak()
            raw_counts["flatpak"] = len(flatpak_apps)
            collected.extend(flatpak_apps)

        self.last_raw_source_counts = raw_counts

        seen: Set[Tuple[str, str, str]] = set()
        unique: List[AppRecord] = []
        dedup_counts: Dict[str, int] = {k: 0 for k in raw_counts}

        for app in collected:
            dedup_key = (
                app.source,
                (app.package_full_name or app.name).lower(),
                app.version_installed or "",
            )
            if dedup_key in seen:
                continue
            seen.add(dedup_key)
            if is_whitelisted_system_component(app, self.whitelist):
                app.is_system_component = True
            unique.append(app)
            dedup_counts[app.source] = dedup_counts.get(app.source, 0) + 1

        self.last_source_counts = dedup_counts
        unique.sort(key=lambda a: (a.name.lower(), a.source))
        return unique

    def _collect_dpkg(self) -> List[AppRecord]:
        proc = _run_cmd(
            [
                "dpkg-query",
                "-W",
                "-f=${Package}\t${Version}\t${Status}\t${Maintainer}\n",
            ],
            timeout=45,
        )
        if proc is None or proc.returncode != 0 or not proc.stdout:
            return []
        manual_pkgs = self._read_apt_manual_packages()
        return self._parse_dpkg_query_output(proc.stdout, manual_packages=manual_pkgs)

    @staticmethod
    def _read_apt_manual_packages() -> Optional[Set[str]]:
        """Liest manuell installierte Pakete über `apt-mark showmanual` (ohne sudo)."""
        if not shutil.which("apt-mark"):
            return None
        proc = _run_cmd(["apt-mark", "showmanual"], timeout=20)
        if proc is None or proc.returncode != 0:
            return None
        manual: Set[str] = set()
        for raw_line in (proc.stdout or "").splitlines():
            pkg = raw_line.strip().lower()
            if not pkg:
                continue
            manual.add(pkg)
            if ":" in pkg:
                manual.add(pkg.split(":", 1)[0])
        return manual

    @staticmethod
    def _parse_dpkg_query_output(
        stdout: str,
        dpkg_info_dir: Optional[Path] = None,
        manual_packages: Optional[Set[str]] = None,
    ) -> List[AppRecord]:
        info_dir = dpkg_info_dir
        if info_dir is None and sys.platform.startswith("linux"):
            info_dir = DPKG_INFO_DIR
        list_index = _build_dpkg_list_index(info_dir) if info_dir is not None else None

        apps: List[AppRecord] = []
        for raw_line in stdout.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            parts = raw_line.split("\t")
            pkg = parts[0].strip() if len(parts) >= 1 else ""
            ver = parts[1].strip() if len(parts) >= 2 else ""
            if not pkg:
                continue

            publisher: Optional[str] = None
            if len(parts) >= 3:
                col2 = parts[2].strip()
                col2_low = col2.lower()
                is_status_col = (" ok " in col2_low) or (
                    col2_low in ("ii", "rc", "un", "hi", "pn", "ic")
                )
                if is_status_col:
                    if col2_low not in ("ii", "hi") and not col2_low.endswith(" ok installed"):
                        # Deinstallierte Pakete mit verbleibenden Config-Files (rc) überspringen
                        continue
                    if len(parts) >= 4:
                        publisher = _clean_maintainer(parts[3])
                else:
                    publisher = _clean_maintainer(col2)

            exe_path = _resolve_linux_binary(pkg)
            install_date = (
                _get_dpkg_install_date(pkg, info_dir=info_dir, list_index=list_index)
                if list_index is not None
                else None
            )
            install_reason: Optional[str] = None
            if manual_packages is not None:
                pkg_low = pkg.lower()
                base_low = pkg_low.split(":", 1)[0]
                install_reason = (
                    "manual"
                    if (pkg_low in manual_packages or base_low in manual_packages)
                    else "auto"
                )
            apps.append(
                AppRecord(
                    name=pkg,
                    version_installed=ver or None,
                    publisher=publisher,
                    install_date=install_date,
                    executable_path=exe_path,
                    source="apt",
                    install_reason=install_reason,
                )
            )
        return apps

    def _collect_pacman(self) -> List[AppRecord]:
        proc_q = _run_cmd(["pacman", "-Q"], timeout=30)
        if proc_q is None or proc_q.returncode != 0 or not proc_q.stdout:
            return []

        base_entries = self._parse_pacman_q_output(proc_q.stdout)
        if not base_entries:
            return []

        # Explizit installierte Pakete (ohne Root): `pacman -Qeq`
        explicit_pkgs: Optional[Set[str]] = None
        proc_qe = _run_cmd(["pacman", "-Qeq"], timeout=20)
        if proc_qe is not None and proc_qe.returncode == 0:
            explicit_pkgs = {
                line.strip().lower()
                for line in (proc_qe.stdout or "").splitlines()
                if line.strip()
            }

        # Optionale Anreicherung um belastbares Install Date & Packager aus `pacman -Qi`
        qi_meta: Dict[str, Tuple[Optional[datetime], Optional[str]]] = {}
        proc_qi = _run_cmd(["pacman", "-Qi"], timeout=45)
        if proc_qi is not None and proc_qi.returncode == 0 and proc_qi.stdout:
            qi_meta = self._parse_pacman_qi_output(proc_qi.stdout)

        apps: List[AppRecord] = []
        for pkg, ver in base_entries:
            install_date, publisher = qi_meta.get(pkg, (None, None))
            exe_path = _resolve_linux_binary(pkg)
            install_reason: Optional[str] = None
            if explicit_pkgs is not None:
                install_reason = "manual" if pkg.lower() in explicit_pkgs else "auto"
            apps.append(
                AppRecord(
                    name=pkg,
                    version_installed=ver or None,
                    publisher=publisher,
                    install_date=install_date,
                    executable_path=exe_path,
                    source="pacman",
                    install_reason=install_reason,
                )
            )
        return apps

    @staticmethod
    def _parse_pacman_q_output(stdout: str) -> List[Tuple[str, str]]:
        entries: List[Tuple[str, str]] = []
        for raw_line in stdout.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) >= 2:
                entries.append((parts[0].strip(), parts[1].strip()))
        return entries

    @staticmethod
    def _parse_pacman_qi_output(
        stdout: str,
    ) -> Dict[str, Tuple[Optional[datetime], Optional[str]]]:
        meta: Dict[str, Tuple[Optional[datetime], Optional[str]]] = {}
        cur_name: Optional[str] = None
        cur_date: Optional[datetime] = None
        cur_packager: Optional[str] = None

        def _flush() -> None:
            if cur_name:
                meta[cur_name] = (cur_date, cur_packager)

        for raw_line in stdout.splitlines():
            if not raw_line.strip():
                _flush()
                cur_name = None
                cur_date = None
                cur_packager = None
                continue
            if ":" not in raw_line or raw_line.startswith((" ", "\t")):
                continue
            key, val = raw_line.split(":", 1)
            key_norm = key.strip().lower()
            val_clean = val.strip()
            if key_norm == "name":
                if cur_name:
                    _flush()
                    cur_date = None
                    cur_packager = None
                cur_name = val_clean
            elif key_norm in ("install date", "installationsdatum"):
                cur_date = _parse_pacman_date(val_clean)
            elif key_norm in ("packager", "packer"):
                cur_packager = _clean_maintainer(val_clean)

        _flush()
        return meta

    def _collect_rpm(self) -> List[AppRecord]:
        proc = _run_cmd(
            [
                "rpm",
                "-qa",
                "--qf",
                "%{NAME}\t%{EPOCH}\t%{VERSION}-%{RELEASE}\t%{INSTALLTIME}\t%{VENDOR}\n",
            ],
            timeout=45,
        )
        if proc is None or proc.returncode != 0 or not proc.stdout:
            return []
        userinstalled = self._read_dnf_userinstalled_packages()
        return self._parse_rpm_qa_output(proc.stdout, manual_packages=userinstalled)

    @staticmethod
    def _read_dnf_userinstalled_packages() -> Optional[Set[str]]:
        """Liest manuell installierte Pakete über `dnf repoquery --userinstalled` (ohne sudo)."""
        if not shutil.which("dnf"):
            return None
        proc = _run_cmd(
            ["dnf", "repoquery", "--userinstalled", "--qf", "%{name}"],
            timeout=30,
        )
        if proc is None or proc.returncode != 0:
            return None
        manual = {
            line.strip().lower()
            for line in (proc.stdout or "").splitlines()
            if line.strip() and not line.strip().lower().startswith("last metadata")
        }
        return manual or None

    @staticmethod
    def _parse_rpm_qa_output(
        stdout: str,
        manual_packages: Optional[Set[str]] = None,
    ) -> List[AppRecord]:
        apps: List[AppRecord] = []
        max_ts = datetime.now().timestamp() + 86400
        min_ts = datetime(1998, 1, 1).timestamp()

        for raw_line in stdout.splitlines():
            if not raw_line.strip():
                continue
            parts = raw_line.split("\t")
            pkg = parts[0].strip() if parts else ""
            if not pkg or pkg == "gpg-pubkey":
                continue

            ver_str: Optional[str] = None
            install_dt: Optional[datetime] = None
            publisher: Optional[str] = None

            if len(parts) >= 5:
                epoch_raw = parts[1].strip()
                ver_rel = parts[2].strip()
                ts_raw = parts[3].strip()
                vendor_raw = parts[4].strip()

                if ver_rel:
                    if epoch_raw and epoch_raw.lower() not in ("(none)", "none", "0"):
                        ver_str = f"{epoch_raw}:{ver_rel}"
                    else:
                        ver_str = ver_rel

                if ts_raw.isdigit():
                    ts_val = int(ts_raw)
                    if min_ts <= ts_val <= max_ts:
                        dt = datetime.fromtimestamp(ts_val)
                        install_dt = datetime(dt.year, dt.month, dt.day)

                publisher = _clean_maintainer(vendor_raw)
            elif len(parts) >= 2:
                ver_str = parts[1].strip() or None
                if len(parts) >= 3 and parts[2].strip().isdigit():
                    ts_val = int(parts[2].strip())
                    if min_ts <= ts_val <= max_ts:
                        dt = datetime.fromtimestamp(ts_val)
                        install_dt = datetime(dt.year, dt.month, dt.day)
                if len(parts) >= 4:
                    publisher = _clean_maintainer(parts[3])

            exe_path = _resolve_linux_binary(pkg)
            install_reason: Optional[str] = None
            if manual_packages is not None:
                install_reason = "manual" if pkg.lower() in manual_packages else "auto"
            apps.append(
                AppRecord(
                    name=pkg,
                    version_installed=ver_str,
                    publisher=publisher,
                    install_date=install_dt,
                    executable_path=exe_path,
                    source="dnf",
                    install_reason=install_reason,
                )
            )
        return apps

    def _collect_flatpak(self) -> List[AppRecord]:
        proc = _run_cmd(
            ["flatpak", "list", "--app", "--columns=name,application,version"],
            timeout=30,
        )
        if proc is None or proc.returncode != 0 or not proc.stdout:
            return []
        return self._parse_flatpak_list_output(proc.stdout)

    @staticmethod
    def _parse_flatpak_list_output(stdout: str) -> List[AppRecord]:
        apps: List[AppRecord] = []
        for raw_line in stdout.splitlines():
            if not raw_line.strip():
                continue
            if "\t" in raw_line:
                parts = [p.strip() for p in raw_line.split("\t")]
            else:
                parts = [p.strip() for p in re.split(r"\s{2,}", raw_line.strip())]

            if len(parts) < 2:
                continue

            name_col = parts[0]
            app_id = parts[1]
            ver_col = parts[2] if len(parts) >= 3 else ""

            if app_id.lower() in ("application", "application id", "anwendungskennung"):
                continue
            if not app_id and not name_col:
                continue

            display_name = name_col or app_id
            version = ver_col if ver_col and ver_col != "-" else None

            apps.append(
                AppRecord(
                    name=display_name,
                    version_installed=version,
                    package_full_name=app_id or None,
                    install_date=None,
                    source="flatpak",
                    install_reason="manual",
                )
            )
        return apps

    # --------------------------------------------------------------- updates
    def check_updates(self, apps: List[AppRecord]) -> List[AppRecord]:
        if not apps:
            return apps

        sources_present = {a.source for a in apps}

        if "apt" in sources_present and shutil.which("apt"):
            self._apply_apt_updates(apps)

        if "pacman" in sources_present:
            self._apply_pacman_updates(apps)

        if "dnf" in sources_present and shutil.which("dnf"):
            self._apply_dnf_updates(apps)

        if "flatpak" in sources_present and shutil.which("flatpak"):
            self._apply_flatpak_updates(apps)

        return apps

    def _apply_apt_updates(self, apps: List[AppRecord]) -> None:
        proc = _run_cmd(["apt", "list", "--upgradable"], timeout=45)
        if proc is None or proc.returncode != 0:
            return

        updates = self._parse_apt_upgradable_output(proc.stdout or "")
        for app in apps:
            if app.source != "apt":
                continue
            new_ver = updates.get(app.name.lower())
            if new_ver:
                app.version_available = new_ver
                diff = compute_version_diff_type(app.version_installed, new_ver)
                if diff == "none" and app.version_installed and new_ver.strip() != app.version_installed.strip():
                    diff = "patch"
                app.version_diff_type = diff
            else:
                app.version_diff_type = "none"

    @staticmethod
    def _parse_apt_upgradable_output(stdout: str) -> Dict[str, str]:
        updates: Dict[str, str] = {}
        for raw_line in stdout.splitlines():
            line = raw_line.strip()
            if not line or "/" not in line:
                continue
            if line.lower().startswith(("listing", "auflistung", "warning:")):
                continue
            m = _APT_UPGRADABLE_RE.match(line)
            if m:
                pkg_name = m.group(1).strip().lower()
                avail_ver = m.group(2).strip()
                if pkg_name and avail_ver:
                    updates[pkg_name] = avail_ver
        return updates

    def _apply_pacman_updates(self, apps: List[AppRecord]) -> None:
        updates: Optional[Dict[str, str]] = None

        # Bevorzugt `checkupdates` (aus pacman-contrib, synchronisiert ohne Root)
        if shutil.which("checkupdates"):
            proc_cu = _run_cmd(["checkupdates"], timeout=60)
            if proc_cu is not None:
                if proc_cu.returncode == 0:
                    updates = self._parse_pacman_updates_output(proc_cu.stdout or "")
                elif proc_cu.returncode == 2:
                    # Exit-Code 2 bei checkupdates bedeutet: keine Updates vorhanden
                    updates = {}

        # Fallback auf `pacman -Qu` (nur gegen lokale Sync-DB, kein sudo)
        if updates is None and shutil.which("pacman"):
            proc_qu = _run_cmd(["pacman", "-Qu"], timeout=30)
            if proc_qu is not None:
                if proc_qu.returncode == 0:
                    updates = self._parse_pacman_updates_output(proc_qu.stdout or "")
                elif proc_qu.returncode == 1 and not (proc_qu.stderr or "").strip():
                    # Exit-Code 1 ohne Fehlerausgabe bedeutet bei `pacman -Qu`: alles aktuell
                    updates = {}

        if updates is None:
            return

        for app in apps:
            if app.source != "pacman":
                continue
            new_ver = updates.get(app.name.lower())
            if new_ver:
                app.version_available = new_ver
                diff = compute_version_diff_type(app.version_installed, new_ver)
                if diff == "none" and app.version_installed and new_ver.strip() != app.version_installed.strip():
                    diff = "patch"
                app.version_diff_type = diff
            else:
                app.version_diff_type = "none"

    @staticmethod
    def _parse_pacman_updates_output(stdout: str) -> Dict[str, str]:
        updates: Dict[str, str] = {}
        for raw_line in stdout.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("::"):
                continue
            tokens = line.split()
            if len(tokens) < 2:
                continue
            pkg = tokens[0].strip().lower()
            if "->" in tokens:
                arrow_idx = tokens.index("->")
                if arrow_idx + 1 < len(tokens):
                    updates[pkg] = tokens[arrow_idx + 1].strip()
            else:
                updates[pkg] = tokens[1].strip()
        return updates

    def _apply_dnf_updates(self, apps: List[AppRecord]) -> None:
        proc = _run_cmd(["dnf", "check-update"], timeout=60)
        if proc is None:
            return

        # dnf check-update liefert Exit-Code 100, wenn Updates verfügbar sind, und 0, wenn alles aktuell ist!
        if proc.returncode == 0:
            updates: Dict[str, str] = {}
        elif proc.returncode == 100:
            updates = self._parse_dnf_check_update_output(proc.stdout or "")
        else:
            log.debug("dnf check-update beendet mit Fehlercode %d", proc.returncode)
            return

        for app in apps:
            if app.source != "dnf":
                continue
            new_ver = updates.get(app.name.lower())
            if new_ver:
                app.version_available = new_ver
                diff = compute_version_diff_type(app.version_installed, new_ver)
                if diff == "none" and app.version_installed and new_ver.strip() != app.version_installed.strip():
                    diff = "patch"
                app.version_diff_type = diff
            else:
                app.version_diff_type = "none"

    @staticmethod
    def _parse_dnf_check_update_output(stdout: str) -> Dict[str, str]:
        updates: Dict[str, str] = {}
        for raw_line in stdout.splitlines():
            if not raw_line.strip():
                continue
            stripped = raw_line.strip()
            low = stripped.lower()
            if low.startswith(
                (
                    "last metadata expiration check",
                    "updating and loading repositories",
                    "repositories loaded",
                    "security:",
                    "loaded plugins:",
                )
            ):
                continue
            if low.startswith(("obsoleting packages", "veraltete pakete")):
                break
            # Eingerückte Folgezeilen (z. B. unter Obsoletes oder mehrzeiligen Repo-Hinweisen) ignorieren
            if raw_line[0].isspace():
                continue

            tokens = stripped.split()
            if len(tokens) < 3:
                continue

            pkg_token, avail_ver = tokens[0], tokens[1]
            # Plausibilitätsprüfung: Versionsspalte muss mit einer Ziffer beginnen
            if not avail_ver or not avail_ver[0].isdigit():
                continue
            pkg_name = _strip_rpm_arch(pkg_token).strip().lower()
            if pkg_name:
                updates[pkg_name] = avail_ver
        return updates

    def _apply_flatpak_updates(self, apps: List[AppRecord]) -> None:
        proc = _run_cmd(
            ["flatpak", "remote-ls", "--updates", "--columns=application,version"],
            timeout=45,
        )
        if proc is None or proc.returncode != 0:
            return

        updates = self._parse_flatpak_updates_output(proc.stdout or "")
        for app in apps:
            if app.source != "flatpak":
                continue
            lookup_keys = [
                k
                for k in (
                    (app.package_full_name or "").strip().lower(),
                    app.name.strip().lower(),
                )
                if k
            ]
            matched_key = next((k for k in lookup_keys if k in updates), None)
            if matched_key is not None:
                new_ver = updates[matched_key]
                if new_ver:
                    app.version_available = new_ver
                    app.version_diff_type = compute_version_diff_type(
                        app.version_installed, new_ver
                    )
                else:
                    app.version_diff_type = "unknown"
            else:
                app.version_diff_type = "none"

    @staticmethod
    def _parse_flatpak_updates_output(stdout: str) -> Dict[str, Optional[str]]:
        updates: Dict[str, Optional[str]] = {}
        for raw_line in stdout.splitlines():
            if not raw_line.strip():
                continue
            if "\t" in raw_line:
                parts = [p.strip() for p in raw_line.split("\t")]
            else:
                parts = [p.strip() for p in re.split(r"\s{2,}", raw_line.strip())]
                if len(parts) == 1 and " " in parts[0]:
                    parts = [p.strip() for p in parts[0].split(None, 1)]

            app_id = parts[0].strip() if parts else ""
            if not app_id or app_id.lower() in (
                "application",
                "application id",
                "anwendungskennung",
            ):
                continue
            ver_raw = parts[1].strip() if len(parts) >= 2 else ""
            ver = ver_raw if ver_raw and ver_raw != "-" else None
            updates[app_id.lower()] = ver
        return updates

    # ----------------------------------------------------------------- usage
    def detect_usage(self, apps: List[AppRecord]) -> Dict[str, datetime]:
        now = datetime.now()
        usage: Dict[str, datetime] = {}
        if not apps:
            return usage

        running_comms = self._read_running_processes()
        if running_comms:
            for app in apps:
                candidates = self._candidate_proc_names(app)
                if self._matches_running_process(candidates, running_comms):
                    usage[app.name] = now
                    app.last_used = now

        # Konservativer Best-Effort-Fallback über atime echter Binaries (nur direkt unter Linux)
        if sys.platform.startswith("linux"):
            for app in apps:
                if app.name in usage:
                    continue
                atime_dt = self._read_conservative_binary_atime(app, now=now)
                if atime_dt is not None:
                    usage[app.name] = atime_dt
                    app.last_used = atime_dt

        return usage

    @staticmethod
    def _read_running_processes() -> Set[str]:
        if not shutil.which("ps"):
            return set()
        proc = _run_cmd(["ps", "-eo", "comm"], timeout=10)
        if proc is None or proc.returncode != 0 or not proc.stdout:
            return set()

        comms: Set[str] = set()
        for raw_line in proc.stdout.splitlines():
            item = raw_line.strip()
            if not item or item.startswith("["):
                continue
            # Login-Shell-Präfix '-' oder evtl. Pfadanteil entfernen
            item = item.lstrip("-")
            if "/" in item:
                item = item.rsplit("/", 1)[-1]
            # "<defunct>" o. Ä. abschneiden
            item = item.split()[0].strip().lower()
            if len(item) < 3 or item in _GENERIC_PROC_NAMES:
                continue
            comms.add(item)
        return comms

    @staticmethod
    def _candidate_proc_names(app: AppRecord) -> Set[str]:
        candidates: Set[str] = set()
        raw_low = app.name.strip().lower()
        if len(raw_low) >= 3 and raw_low not in _GENERIC_PROC_NAMES:
            candidates.add(raw_low)

        # Paket-Suffixe wie -bin, -esr, -git, -wayland bereinigen (z. B. firefox-esr -> firefox)
        stripped = re.sub(
            r"-(?:bin|esr|git|lts|stable|beta|wayland|x11|gtk|qt)$",
            "",
            raw_low,
        )
        if len(stripped) >= 3 and stripped not in _GENERIC_PROC_NAMES:
            candidates.add(stripped)

        if app.executable_path:
            exe_name = Path(app.executable_path).name.strip().lower()
            if len(exe_name) >= 3 and exe_name not in _GENERIC_PROC_NAMES:
                candidates.add(exe_name)

        # Reverse-DNS-IDs von Flatpak (z. B. org.mozilla.firefox -> firefox, com.spotify.Client -> spotify)
        if app.package_full_name and "." in app.package_full_name:
            segments = [
                seg.strip().lower()
                for seg in app.package_full_name.split(".")
                if seg.strip()
            ]
            meaningful = [
                seg
                for seg in segments
                if len(seg) >= 3
                and seg not in _RDNS_NOISE_TOKENS
                and seg not in _GENERIC_PROC_NAMES
            ]
            if meaningful:
                # Letztes aussagekräftiges Segment bevorzugen (Produktname in Reverse-DNS)
                candidates.add(meaningful[-1])

        return candidates

    @staticmethod
    def _matches_running_process(candidates: Set[str], running_comms: Set[str]) -> bool:
        if not candidates:
            return False
        if candidates & running_comms:
            return True
        # Linux-Kernel kürzt `/proc/<pid>/comm` auf 15 Zeichen (TASK_COMM_LEN = 16)
        truncated_15 = {c[:15] for c in candidates if len(c) > 15}
        if truncated_15 & running_comms:
            return True
        return False

    @staticmethod
    def _read_conservative_binary_atime(
        app: AppRecord,
        now: datetime,
    ) -> Optional[datetime]:
        """Liest `st_atime` nur, wenn sie nachweislich >24h nach Installation/Änderung liegt.

        Verhindert Scheindaten auf `noatime`-Dateisystemen oder unmittelbar nach dem Entpacken.
        """
        bin_str = app.executable_path or _resolve_linux_binary(app.name)
        if not bin_str:
            return None
        try:
            p = Path(bin_str)
            if not p.is_file() or not os.access(p, os.X_OK):
                return None
            st = p.stat()
        except OSError:
            return None

        baseline = max(st.st_mtime or 0.0, st.st_ctime or 0.0)
        if not st.st_atime or st.st_atime <= baseline + 86400:
            return None

        try:
            dt = datetime.fromtimestamp(st.st_atime)
        except (OSError, OverflowError, ValueError):
            return None

        if dt < datetime(2000, 1, 1) or dt > now:
            return None
        return dt
