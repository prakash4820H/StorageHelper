"""Ghost folder detector: leftover AppData folders whose app no longer exists.

Read-only detection. A folder is reported as a ghost only when no installed
app, publisher, install folder, or running program matches its name (or a
child name inside a vendor folder), it is not a Windows/system folder, it is
not a link/junction, and nothing inside it changed during the grace period.

All findings are GREEN under one category so the existing per-category
approval and quarantine flow in `cleaner.clean()` handles deletion.
"""
from __future__ import annotations

import csv
import io
import os
import re
import subprocess
import sys
import time
from pathlib import Path

from .filesystem import allocated_size, is_cloud_placeholder, needs_allocated_lookup
from .models import Finding, InstalledApp, Risk, is_protected_path

GHOST_CATEGORY = "Ghost app data"
DEFAULT_GRACE_DAYS = 7
MAX_FILES_PER_FOLDER = 200_000
MAX_CHILD_FOLDERS = 100
FILE_ATTRIBUTE_REPARSE_POINT = 0x400

# Windows shell / system folders that are never app leftovers.
SYSTEM_FOLDER_NAMES = {
    "microsoft", "windows", "packages", "programs", "temp", "tmp", "crashdumps",
    "connecteddevicesplatform", "publishers", "comms", "tiledatalayer", "history",
    "virtualstore", "systemappdata", "application data", "desktop", "documents",
    "downloads", "cache", "d3dscache", "placeholdertilelogofolder",
    "microsoft", "microsoft corporation", "common files", "internet explorer",
    "chocolatey", "scoop", "winget", "pnpm", "yarn", "cargo", "rustup",
    "gradle", "maven", "jetbrains", "docker", "node-gyp", "go-build", "dart",
    "flutter", "android", "package cache", "nuget",
}
SYSTEM_PREFIXES = (
    "microsoft", "windows", "npm", "pip", "nuget", "dotnet", "python", "node-",
)


def _is_link(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        isjunction = getattr(os.path, "isjunction", None)
        if isjunction is not None and isjunction(path):
            return True
        st = os.lstat(path)
        return bool((getattr(st, "st_file_attributes", 0) or 0)
                    & FILE_ATTRIBUTE_REPARSE_POINT)
    except OSError:
        return False


def _tokens(text: str) -> list[str]:
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text or "")
    s = re.sub(r"[^A-Za-z0-9]+", " ", s).lower()
    return [t for t in s.split() if t]


def _compact(tokens: list[str]) -> str:
    return "".join(tokens)


class _Matcher:
    """Name matcher built from installed apps, publishers, install folders,
    running process names, and known shell folder names."""

    def __init__(self, apps: list[InstalledApp], running_names: set[str] | None = None):
        self.aliases: set[str] = set()
        raw_tokens: list[list[str]] = []
        for name in SYSTEM_FOLDER_NAMES:
            self._add_alias(name, raw_tokens)
        for app in apps or []:
            self._add_alias(app.name, raw_tokens)
            self._add_alias(app.publisher, raw_tokens)
            if app.install_location:
                self._add_alias(Path(app.install_location.strip('"')).name, raw_tokens)
            uninstall = (app.uninstall_string or "").strip()
            if uninstall:
                exe = uninstall.strip('"').split('"')[0]
                self._add_alias(Path(exe).stem, raw_tokens)
        for name in running_names or ():
            self._add_alias(str(name), raw_tokens)
        self.alias_tokens = [set(t) for t in raw_tokens]

    def _add_alias(self, text: str, raw_tokens: list[list[str]]):
        toks = _tokens(text)
        if not toks:
            return
        raw_tokens.append(toks)
        compact = _compact(toks)
        if compact:
            self.aliases.add(compact)

    def matches(self, folder_name: str) -> bool:
        toks = _tokens(folder_name)
        if not toks:
            return True  # unknown/odd name: keep, never flag blindly
        low = folder_name.strip().lower()
        if low in SYSTEM_FOLDER_NAMES or low.startswith(SYSTEM_PREFIXES):
            return True
        compact = _compact(toks)
        if compact in self.aliases:
            return True
        if len(compact) >= 4:
            for alias in self.aliases:
                if len(alias) >= 4 and (compact in alias or alias in compact):
                    return True
        if all(len(t) >= 3 for t in toks) and len(compact) >= 3:
            tset = set(toks)
            for alias_set in self.alias_tokens:
                if tset <= alias_set:
                    return True
        return False

    def matches_with_parent(self, folder_name: str, parent_name: str) -> bool:
        """True when one installed-app alias names both the parent and this
        child, e.g. folder 'Google/Chrome' with app 'Google Chrome'.

        Generic child names like 'Cache' or 'lib' will not qualify.
        """
        toks = set(_tokens(folder_name))
        ptoks = {t for t in _tokens(parent_name) if len(t) >= 3}
        if not toks or not ptoks:
            return False
        if not all(len(t) >= 3 for t in toks):
            return False
        for alias_set in self.alias_tokens:
            if toks <= alias_set and (ptoks & alias_set or
                                      any(p in _compact(list(alias_set)) for p in ptoks)):
                return True
        return False


def _folder_info(path: Path, max_files: int = MAX_FILES_PER_FOLDER
                 ) -> tuple[int, int, float, bool]:
    """Return (size_bytes, file_count, latest_mtime, truncated).

    Walks without following links/junctions. Cloud placeholders are counted as
    0 bytes and never opened (same safety rule as the scanner).
    """
    total = 0
    count = 0
    latest = 0.0
    truncated = False
    try:
        latest = path.stat().st_mtime
    except OSError:
        pass
    stack = [path]
    while stack:
        current = stack.pop()
        try:
            entries = list(os.scandir(current))
        except OSError:
            continue
        for entry in entries:
            if count >= max_files:
                truncated = True
                break
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if st.st_mtime > latest:
                latest = st.st_mtime
            attrs = getattr(st, "st_file_attributes", 0) or 0
            if entry.is_dir(follow_symlinks=False):
                if attrs & FILE_ATTRIBUTE_REPARSE_POINT or entry.is_symlink():
                    continue
                stack.append(Path(entry.path))
                continue
            if not entry.is_file(follow_symlinks=False):
                continue
            count += 1
            if is_cloud_placeholder(entry.path, attrs):
                continue
            size = st.st_size
            alloc = allocated_size(entry.path, size) if needs_allocated_lookup(entry.path, attrs) else size
            total += alloc
        if truncated:
            break
    return total, count, latest, truncated


def _running_process_names() -> set[str]:
    """Best-effort process names; failures return an empty set (conservative
    matching still uses registry, Program Files, and publishers)."""
    if not sys.platform.startswith("win"):
        return set()
    try:
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        r = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True,
                           text=True, timeout=10, creationflags=flags)
        if r.returncode != 0:
            return set()
        names: set[str] = set()
        for row in csv.reader(io.StringIO(r.stdout or "")):
            if row and row[0].strip():
                names.add(Path(row[0].strip()).stem)
        return names
    except (OSError, subprocess.SubprocessError):
        return set()


def _default_roots() -> list[Path]:
    if not sys.platform.startswith("win"):
        return []
    home = Path.home()
    raw = [
        os.environ.get("LOCALAPPDATA", ""),
        os.environ.get("APPDATA", ""),
        os.environ.get("ProgramData", ""),
        str(home / "AppData" / "LocalLow"),
    ]
    roots: list[Path] = []
    seen: set[str] = set()
    for text in raw:
        text = (text or "").strip()
        if not text:
            continue
        p = Path(text)
        key = os.path.normcase(os.path.abspath(str(p)))
        if key in seen:
            continue
        seen.add(key)
        if p.exists() and p.is_dir():
            roots.append(p)
    return roots


def _skip_name(name: str) -> bool:
    low = name.strip().lower()
    return low in SYSTEM_FOLDER_NAMES or low.startswith(SYSTEM_PREFIXES)


GENERIC_REF_NAMES = {
    "cache", "code", "config", "data", "lib", "tools", "logs", "bin", "temp",
    "tmp", "common", "shared", "resources", "plugins", "extensions", "update",
    "updates", "storage", "network", "models", "settings", "backup", "backups",
    "local", "roaming", "system", "user", "users", "program", "programs",
}


class _ReferenceIndex:
    """Text evidence from Windows that an existing program uses a folder."""

    def __init__(self, entries: list[tuple[str, str]] | None = None):
        self.entries: list[tuple[str, str]] = []
        for source, text in entries or []:
            text = (text or "").strip().lower()
            if text:
                self.entries.append((source, text))
        self._cache: dict[str, list[str]] = {}

    def find(self, candidate: Path) -> list[str]:
        name = candidate.name.strip().lower()
        if name in self._cache:
            return self._cache[name]
        if len(name) < 3 or name in GENERIC_REF_NAMES or not self.entries:
            self._cache[name] = []
            return []
        pattern = re.compile(r"(?<![a-z0-9])" + re.escape(name) + r"(?![a-z0-9])")
        hits: list[str] = []
        for source, text in self.entries:
            if name not in text:
                continue
            if pattern.search(text) and source not in hits:
                hits.append(source)
                if len(hits) >= 5:
                    break
        self._cache[name] = hits
        return hits


def _add_ref(entries: list[tuple[str, str]], source: str, text: object) -> None:
    if isinstance(text, str) and text.strip():
        entries.append((source, text))


def _registry_references(entries: list[tuple[str, str]]) -> None:
    if not sys.platform.startswith("win"):
        return
    try:
        import winreg
    except ImportError:
        return

    def values(key) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        try:
            count = winreg.QueryInfoKey(key)[1]
        except OSError:
            return out
        for i in range(count):
            try:
                name, value, _typ = winreg.EnumValue(key, i)
            except OSError:
                continue
            if isinstance(value, str) and value.strip():
                out.append((name or "", value))
        return out

    uninstall_paths = (
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    )
    for hive, path in uninstall_paths:
        try:
            with winreg.OpenKey(hive, path) as key:
                for i in range(winreg.QueryInfoKey(key)[0]):
                    try:
                        sub = winreg.EnumKey(key, i)
                        with winreg.OpenKey(key, sub) as k:
                            vals = values(k)
                    except OSError:
                        continue
                    label = next((v for n, v in vals if n == "DisplayName"), sub)
                    source = f"registry uninstall entry '{label}'"
                    for name, value in vals:
                        _add_ref(entries, source, value)
        except OSError:
            continue

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SYSTEM\CurrentControlSet\Services") as svc:
            for i in range(winreg.QueryInfoKey(svc)[0]):
                try:
                    sub = winreg.EnumKey(svc, i)
                    with winreg.OpenKey(svc, sub) as k:
                        vals = values(k)
                except OSError:
                    continue
                for name, value in vals:
                    if name in ("ImagePath", "Description"):
                        _add_ref(entries, f"Windows service '{sub}'", value)
    except OSError:
        pass

    run_parents = (
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion"),
    )
    for hive, parent in run_parents:
        for run_key in ("Run", "RunOnce"):
            try:
                with winreg.OpenKey(hive, parent + "\\" + run_key) as k:
                    for name, value in values(k):
                        _add_ref(entries, f"startup entry '{name}'", value)
            except OSError:
                continue

    app_paths = (
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"),
    )
    for hive, path in app_paths:
        try:
            with winreg.OpenKey(hive, path) as key:
                for i in range(winreg.QueryInfoKey(key)[0]):
                    try:
                        sub = winreg.EnumKey(key, i)
                        with winreg.OpenKey(key, sub) as k:
                            vals = values(k)
                    except OSError:
                        continue
                    for _name, value in vals:
                        _add_ref(entries, f"registered program '{sub}'", value)
        except OSError:
            continue

    try:
        with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache") as k:
            for name, value in values(k):
                _add_ref(entries, "recently run program", name)
                _add_ref(entries, "recently run program", value)
    except OSError:
        pass


def _printable_strings(data: bytes, limit: int = 500) -> str:
    parts: list[str] = []
    for match in re.findall(rb"[ -~]{4,}", data[:200_000]):
        parts.append(match.decode("ascii", "ignore"))
        if len(parts) >= limit:
            break
    wide = data.decode("utf-16-le", "ignore")
    for match in re.findall(r"[ -~]{4,}", wide):
        parts.append(match)
        if len(parts) >= limit * 2:
            break
    return " ".join(parts)


def _file_references(entries: list[tuple[str, str]]) -> None:
    home = Path.home()
    start_dirs = [
        Path(os.environ.get("ProgramData", r"C:\ProgramData"))
        / "Microsoft/Windows/Start Menu",
        Path(os.environ.get("APPDATA", str(home / "AppData/Roaming")))
        / "Microsoft/Windows/Start Menu",
        Path(os.environ.get("PUBLIC", r"C:\Users\Public")) / "Desktop",
        home / "Desktop",
    ]
    seen = 0
    for base in start_dirs:
        if not base.exists() or not base.is_dir():
            continue
        for path in base.rglob("*"):
            if seen >= 1500:
                break
            if not path.is_file() or path.suffix.lower() not in (".lnk", ".url"):
                continue
            seen += 1
            try:
                data = path.read_bytes()
            except OSError:
                continue
            text = path.stem + " " + _printable_strings(data)
            _add_ref(entries, f"shortcut '{path.name}'", text)

    try:
        from .knowledge import system_windows_dir
        tasks_dir = system_windows_dir() / "System32" / "Tasks"
    except Exception:
        tasks_dir = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/Tasks"
    if tasks_dir.exists() and tasks_dir.is_dir():
        task_count = 0
        for path in tasks_dir.rglob("*"):
            if task_count >= 1000:
                break
            if not path.is_file():
                continue
            task_count += 1
            try:
                data = path.read_bytes()[:400_000]
            except OSError:
                continue
            try:
                rel = str(path.relative_to(tasks_dir))
            except ValueError:
                rel = path.name
            text = _printable_strings(data)
            _add_ref(entries, f"scheduled task '{rel}'", text)


def _environment_references(entries: list[tuple[str, str]]) -> None:
    for name, value in os.environ.items():
        if name.upper() in ("PWD", "OLDPWD", "SHLVL"):
            continue
        _add_ref(entries, f"environment variable '{name}'", value)
    seen = 0
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        folder = folder.strip().strip('"')
        if not folder:
            continue
        path = Path(folder)
        try:
            if not path.is_dir():
                continue
            for child in path.iterdir():
                if seen >= 1500:
                    return
                seen += 1
                _add_ref(entries, f"program on PATH '{child.name}'", child.name)
        except OSError:
            continue


def _running_process_paths() -> list[str]:
    if not sys.platform.startswith("win"):
        return []
    try:
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $_.Path }"],
            capture_output=True, text=True, timeout=12, creationflags=flags)
        if r.returncode != 0:
            return []
        return [line.strip() for line in (r.stdout or "").splitlines()
                if line.strip().lower().endswith((".exe", ".dll", ".com"))]
    except (OSError, subprocess.SubprocessError):
        return []


def _collect_references(apps: list[InstalledApp] | None,
                        running_names: set[str] | None) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    for app in apps or []:
        source = f"installed app '{app.name}'"
        for text in (app.name, app.publisher, app.install_location,
                     app.uninstall_string):
            _add_ref(entries, source, text)
    for name in running_names or ():
        _add_ref(entries, f"running program '{name}'", name)
    if sys.platform.startswith("win"):
        try:
            _registry_references(entries)
        except Exception:
            pass
        try:
            _file_references(entries)
        except Exception:
            pass
        try:
            _environment_references(entries)
        except Exception:
            pass
        for path in _running_process_paths():
            _add_ref(entries, f"running program '{Path(path).name}'", path)
    return entries


def _reason(name: str, age_days: int, parent: Path | None = None,
            reference_entries: int = 0) -> str:
    where = f" inside {parent.name}" if parent is not None else ""
    age = f", unused for {age_days}+ days" if age_days > 0 else ""
    text = (f"No installed app, publisher, install folder, or running program matches "
            f"'{name}'{where}{age}.")
    if reference_entries:
        text += (f" No reference found in {reference_entries} app, registry, startup, "
                 "shortcut, task, PATH, or running-program entries.")
    return text


def find_ghost_folders(apps: list[InstalledApp] | None = None,
                       roots: list[Path] | None = None,
                       grace_days: int | None = None,
                       running_names: set[str] | None = None,
                       stats: dict | None = None,
                       references: list[tuple[str, str]] | None = None) -> list[Finding]:
    """Find AppData folders that belong to no installed or running app.

    `apps` defaults to `inventory_apps()` (all drives + registry).
    `roots` defaults to this user's Local/Roaming/LocalLow AppData and ProgramData.
    `grace_days` defaults to DEFAULT_GRACE_DAYS; folders changed more recently
    are kept because an app may still use them. Pass 0 to disable the check.
    `references` overrides the Windows usage evidence (registry values, startup
    entries, shortcuts, scheduled tasks, environment/PATH, running program
    paths). None collects it automatically for the default machine scan.
    """
    if apps is None:
        from .scanner import inventory_apps
        apps = inventory_apps()
    if grace_days is None:
        grace_days = DEFAULT_GRACE_DAYS
    if running_names is None:
        running_names = _running_process_names()
    if references is None:
        if roots is None:
            references = _collect_references(apps, running_names)
        else:
            references = []
    if roots is None:
        roots = _default_roots()
    roots = [Path(r) for r in roots]
    if stats is None:
        stats = {}
    stats.update({"roots": [str(r) for r in roots], "checked": 0, "ghosts": 0,
                  "matched": 0, "recent": 0, "skipped_system": 0, "links": 0,
                  "truncated": 0, "references": len(references), "referenced": 0,
                  "referenced_details": []})

    matcher = _Matcher(apps, running_names)
    reference_index = _ReferenceIndex(references)
    now = time.time()
    grace_secs = max(0, int(grace_days)) * 86400
    findings: list[Finding] = []

    def record_reference(candidate: Path) -> bool:
        hits = reference_index.find(candidate)
        if not hits:
            return False
        stats["referenced"] += 1
        stats["referenced_details"].append({"path": str(candidate), "sources": hits})
        return True

    def inspect(candidate: Path, parent: Path | None) -> None:
        stats["checked"] += 1
        if record_reference(candidate):
            return
        size, files, latest, truncated = _folder_info(candidate)
        if latest and grace_secs and (now - latest) < grace_secs:
            stats["recent"] += 1
            return
        if truncated:
            stats["truncated"] += 1
        age_days = int((now - latest) / 86400) if latest else 0
        findings.append(Finding(
            GHOST_CATEGORY, str(candidate), size, Risk.GREEN,
            _reason(candidate.name, age_days, parent, len(reference_index.entries)),
            item_count=max(files, 1)))

    for root in roots:
        if not root.exists() or not root.is_dir():
            continue
        try:
            children = sorted(root.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            continue
        for child in children:
            if not child.is_dir():
                continue
            if _is_link(child):
                stats["links"] += 1
                continue
            if _skip_name(child.name) or is_protected_path(child):
                stats["skipped_system"] += 1
                continue
            parent_matched = matcher.matches(child.name)
            # Vendor container? Look one level down before flagging the parent.
            try:
                subs = [c for c in child.iterdir() if c.is_dir()]
            except OSError:
                subs = []
            subs = sorted(subs, key=lambda p: p.name.lower())[:MAX_CHILD_FOLDERS]
            strong_subs = [s for s in subs if matcher.matches_with_parent(s.name, child.name)]
            if strong_subs:
                stats["matched"] += 1
                if record_reference(child):
                    continue
                for s in subs:
                    if (s in strong_subs or _is_link(s) or _skip_name(s.name)
                            or is_protected_path(s) or matcher.matches(s.name)):
                        continue
                    inspect(s, child)
                continue
            if parent_matched:
                stats["matched"] += 1
                continue
            inspect(child, None)

    findings.sort(key=lambda f: (-f.size_bytes, f.path.lower()))
    stats["ghosts"] = len(findings)
    return findings
