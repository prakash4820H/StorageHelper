"""Phase 1: read-only scanner. Never deletes or modifies anything."""
from __future__ import annotations
import os
import sys
from pathlib import Path
from .models import Finding, InstalledApp, Risk, is_protected_path, is_store_path

JUNK_EXTS = {".tmp", ".temp", ".log", ".bak", ".old", ".dmp", ".mdmp"}
INSTALLER_EXTS = {".msi", ".exe", ".msix", ".appx"}


def dir_size(path: Path, limit_files: int = 20000) -> int:
    """Fast scandir-based size. Hardlink-aware: each inode counted once
    (matches Explorer; WinSxS/Installer hardlinks don't inflate totals)."""
    return dir_size_detailed(path, limit_files)[0]


def dir_size_detailed(path: Path, limit_files: int = 20000) -> tuple[int, int, int]:
    """Returns (size_bytes, hardlink_bytes_saved, file_count)."""
    total = saved = count = 0
    seen: set[tuple[int, int]] = set()
    stack = [path]
    while stack and count < limit_files:
        try:
            entries = list(os.scandir(stack.pop()))
        except OSError:
            continue
        for e in entries:
            try:
                if e.is_dir(follow_symlinks=False):
                    stack.append(Path(e.path))
                elif e.is_file(follow_symlinks=False):
                    # NB: Windows DirEntry.stat() reports ino=0 — use Path.stat()
                    st = Path(e.path).stat()
                    count += 1
                    key = (st.st_dev, st.st_ino)
                    if st.st_nlink > 1 and key in seen:
                        saved += st.st_size
                        continue
                    seen.add(key)
                    total += st.st_size
            except OSError:
                continue
    return total, saved, count


def _safe_size(p: Path) -> int:
    try:
        if p.is_file():
            return p.stat().st_size
        if p.is_dir():
            return dir_size(p)
    except OSError:
        pass
    return 0


SYSTEM_ROOT_FOLDERS = {"$recycle.bin", "system volume information", "recovery",
                      "config.msi", "windowsapps", "programdata", "perflogs",
                      "found.000", "program files", "program files (x86)",
                      "windows", "users", "documents and settings"}


def list_drives() -> list[str]:
    """All present drives like ['C:', 'D:', 'E:']. Injectable via env in tests."""
    if sys.platform.startswith("win"):
        try:
            import ctypes
            mask = ctypes.windll.kernel32.GetLogicalDrives()
            return [f"{chr(65+i)}:" for i in range(26) if mask >> i & 1]
        except Exception:
            pass
    return [f"{d}:" for d in "CDEFGHIJ" if Path(f"{d}:\\").exists()] or ["C:"]


def drive_usage(drive: str) -> dict:
    import shutil
    try:
        u = shutil.disk_usage(drive + "\\")
        return {"total": u.total, "used": u.used, "free": u.free}
    except OSError:
        return {"total": 0, "used": 0, "free": 0}


def program_roots_for_drive(drive: str) -> list[tuple[Path, str]]:
    """(root, source) pairs where apps live on a given drive."""
    d = drive.rstrip(":\\/")
    pairs = [
        (Path(f"{d}:\\Program Files"), "folder"),
        (Path(f"{d}:\\Program Files (x86)"), "folder"),
        (Path(f"{d}:\\Steam\\steamapps\\common"), "steam"),
        (Path(f"{d}:\\SteamLibrary\\steamapps\\common"), "steam"),
        (Path(f"{d}:\\Epic Games"), "epic"),
        (Path(f"{d}:\\Games"), "folder"),
        (Path(f"{d}:\\Apps"), "folder"),
        (Path(f"{d}:\\XboxGames"), "folder"),
    ]
    return [(p, s) for p, s in pairs if p.exists()]


def _has_exe(folder: Path, depth: int = 2) -> bool:
    """True if folder (or one sub-level) contains an .exe — likely an app."""
    try:
        for p in folder.iterdir():
            if p.is_file() and p.suffix.lower() == ".exe":
                return True
            if depth > 0 and p.is_dir():
                try:
                    if any(c.is_file() and c.suffix.lower() == ".exe" for c in p.iterdir()):
                        return True
                except OSError:
                    continue
    except OSError:
        return False
    return False


def _root_level_apps(drive: str) -> list[InstalledApp]:
    """Apps installed directly in a drive root (e.g. D:\\VS Code, E:\\Ollama)."""
    root = Path(drive + "\\")
    apps = []
    if not root.exists():
        return apps
    try:
        children = sorted(root.iterdir())
    except OSError:
        return apps
    for child in children:
        if not child.is_dir() or child.name.lower() in SYSTEM_ROOT_FOLDERS:
            continue
        if _has_exe(child):
            apps.append(InstalledApp(name=child.name, install_location=str(child),
                                     size_bytes=_safe_size(child), source="root"))
    return apps


def inventory_drives(drives: list[str] | None = None) -> dict[str, list[InstalledApp]]:
    """Discover apps on every drive, grouped by drive letter."""
    drives = drives or list_drives()
    by_drive: dict[str, list[InstalledApp]] = {d: [] for d in drives}
    added: list[InstalledApp] = []

    def _norm(loc: str) -> str:
        return loc.lower().rstrip("\\/")

    def add(app: InstalledApp):
        if not app.install_location:
            return  # registry component with no path — not a movable app
        key = _norm(app.install_location)
        for existing in added:
            ek = _norm(existing.install_location)
            if key == ek:
                return
            # container vs contained (e.g. D:\\Steam vs D:\\Steam\\...\\Cyberpunk):
            # keep the more specific (longer) path
            if key.startswith(ek + "\\"):
                # new one is inside an existing container — replace container
                added.remove(existing)
                by_drive[existing.drive].remove(existing)
                break
            if ek.startswith(key + "\\"):
                return  # existing is more specific
        added.append(app)
        by_drive.setdefault(app.drive if app.drive != "?" else "?", []).append(app)

    if sys.platform.startswith("win"):
        for a in _registry_apps():
            a.source = a.source or "registry"
            add(a)
    for drive in drives:
        for root, source in program_roots_for_drive(drive):
            for child in sorted(root.iterdir()):
                if child.is_dir():
                    add(InstalledApp(name=child.name, install_location=str(child),
                                     size_bytes=_safe_size(child), source=source,
                                     is_store_app=is_store_path(child)))
        for a in _root_level_apps(drive):
            add(a)
    for d in by_drive:
        by_drive[d].sort(key=lambda a: a.size_bytes, reverse=True)
    return by_drive


def group_by_drive(apps: list[InstalledApp]) -> dict[str, list[InstalledApp]]:
    out: dict[str, list[InstalledApp]] = {}
    for a in apps:
        out.setdefault(a.drive, []).append(a)
    for d in out:
        out[d].sort(key=lambda a: a.size_bytes, reverse=True)
    return out


def inventory_apps(roots: list[Path] | None = None) -> list[InstalledApp]:
    """All apps on all drives (registry + Program Files + Steam/Epic + drive roots).
    Pass explicit `roots` to limit to those folders (used in tests)."""
    if roots is not None:
        apps: list[InstalledApp] = []
        for root in roots:
            if not root.exists():
                continue
            for child in sorted(root.iterdir()):
                if child.is_dir():
                    apps.append(InstalledApp(name=child.name, install_location=str(child),
                                             size_bytes=_safe_size(child), source="folder"))
        return sorted(apps, key=lambda a: a.size_bytes, reverse=True)
    by_drive = inventory_drives()
    apps = [a for lst in by_drive.values() for a in lst]
    return sorted(apps, key=lambda a: a.size_bytes, reverse=True)


def _registry_apps() -> list[InstalledApp]:
    import winreg  # Windows only
    apps = []
    hives = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]
    for hive, key_path in hives:
        try:
            with winreg.OpenKey(hive, key_path) as key:
                for i in range(winreg.QueryInfoKey(key)[0]):
                    try:
                        sub = winreg.EnumKey(key, i)
                    except OSError:
                        continue
                    try:
                        with winreg.OpenKey(key, sub) as k:
                            def get(v, default=""):
                                try:
                                    return str(winreg.QueryValueEx(k, v)[0])
                                except OSError:
                                    return default
                            name = get("DisplayName")
                            if not name:
                                continue
                            loc = get("InstallLocation")
                            apps.append(InstalledApp(
                                name=name,
                                version=get("DisplayVersion"),
                                publisher=get("Publisher"),
                                install_location=loc,
                                uninstall_string=get("UninstallString"),
                                size_bytes=_safe_size(Path(loc.strip('"'))) if loc else 0,
                                is_store_app=is_store_path(loc),
                            ))
                    except OSError:
                        continue
        except OSError:
            continue
    return apps


def _default_program_roots() -> list[Path]:
    if sys.platform.startswith("win"):
        return [Path(r"C:\Program Files"), Path(r"C:\Program Files (x86)"),
                Path(os.environ.get("LOCALAPPDATA", "")) / "Programs"]
    home = Path.home()
    return [home / "Applications", Path("/Applications")]


def _scan_dir(path: Path, category: str, risk: Risk, reason: str,
              findings: list[Finding], max_depth_files: int = 20000) -> None:
    if not path.exists():
        return
    for root, _dirs, files in os.walk(path, onerror=lambda e: None):
        for f in files:
            p = Path(root) / f
            findings.append(Finding(category, str(p), _safe_size(p), risk, reason,
                                    rel_path=str(p.relative_to(path)) if p.is_relative_to(path) else ""))


def scan_junk(user_temp: Path | None = None, win_temp: Path | None = None,
              app_caches: list[Path] | None = None, downloads: Path | None = None,
              min_large_mb: float = 100.0) -> list[Finding]:
    """Find junk. All paths are injectable for testing."""
    if sys.platform.startswith("win"):
        user_temp = user_temp or Path(os.environ.get("TEMP", r"C:\Windows\Temp"))
        win_temp = win_temp or Path(r"C:\Windows\Temp")
        home = Path.home()
        app_caches = app_caches or [
            home / "AppData/Local/Temp",
            home / "AppData/Local/CrashDumps",
            home / "AppData/Local/Microsoft/Windows/INetCache",
        ]
        downloads = downloads or home / "Downloads"
    else:
        user_temp = user_temp or Path("/tmp")
        win_temp = win_temp or Path("/nonexistent-win-temp")
        app_caches = app_caches or []
        downloads = downloads or Path.home() / "Downloads"

    findings: list[Finding] = []
    _scan_dir(user_temp, "User temp files", Risk.GREEN,
              "Temporary files are recreated by apps as needed.", findings)
    _scan_dir(win_temp, "Windows temp files", Risk.GREEN,
              "System temp files; safe to clear.", findings)
    for c in app_caches:
        _scan_dir(c, "App caches", Risk.GREEN,
                  "Cache data; apps rebuild it automatically.", findings)

    # Leftover installers + large files + empty folders in Downloads
    if downloads and downloads.exists():
        seen_sizes: dict[tuple[int, str], list[str]] = {}
        for p in sorted(downloads.rglob("*")):
            if not p.is_file():
                continue
            size = _safe_size(p)
            if p.suffix.lower() in INSTALLER_EXTS:
                findings.append(Finding("Leftover installers", str(p), size, Risk.YELLOW,
                                        "Installer already downloaded; reinstall from the web if needed."))
            elif size >= min_large_mb * 1024 * 1024:
                findings.append(Finding("Large files", str(p), size, Risk.YELLOW,
                                        f"Large file ({size/(1024*1024):.0f} MB) in Downloads."))
            key = (size, p.name)
            if size > 0:
                seen_sizes.setdefault(key, []).append(str(p))
        for key, paths in seen_sizes.items():
            if len(paths) > 1:
                for extra in paths[1:]:
                    findings.append(Finding("Duplicate files", extra, _safe_size(Path(extra)),
                                            Risk.YELLOW,
                                            f"Same name and size as {paths[0]}."))
    return findings


def scan_orphans(appdata: Path | None = None, programdata: Path | None = None,
                 installed_names: set[str] | None = None) -> list[Finding]:
    """Folders in AppData/ProgramData whose name matches no installed app -> possible leftovers."""
    if sys.platform.startswith("win"):
        appdata = appdata or Path(os.environ.get("LOCALAPPDATA", ""))
        programdata = programdata or Path(os.environ.get("ProgramData", r"C:\ProgramData"))
    else:
        appdata = appdata or Path.home() / "AppData/Local"
        programdata = programdata or Path("/nonexistent-programdata")
    installed_names = installed_names or set()
    findings: list[Finding] = []
    for base in (appdata, programdata):
        if not base.exists():
            continue
        for child in sorted(base.iterdir()):
            if not child.is_dir():
                continue
            if child.name.lower() in {n.lower() for n in installed_names}:
                continue
            # Never flag protected/system folders
            if is_protected_path(child):
                findings.append(Finding("Protected folders", str(child), _safe_size(child),
                                        Risk.RED, "System folder — never delete."))
                continue
            findings.append(Finding("Orphaned app data", str(child), _safe_size(child),
                                    Risk.YELLOW,
                                    "No matching installed app found — may be leftover from an uninstalled app."))
    return findings


SKIP_WALK_DIRS = {"system volume information", "windows", "$recycle.bin"}


def _biggest_in_root(root: Path, top: int, max_files: int) -> list[tuple[int, str]]:
    import heapq
    heap: list[tuple[int, str]] = []
    count = 0
    for dirpath, dirs, files in os.walk(root, onerror=lambda e: None):
        dirs[:] = [d for d in dirs if d.lower() not in SKIP_WALK_DIRS]
        for f in files:
            count += 1
            if count > max_files:
                break
            p = Path(dirpath) / f
            try:
                sz = p.stat().st_size
            except OSError:
                continue
            item = (sz, str(p))
            if len(heap) < top:
                heapq.heappush(heap, item)
            elif sz > heap[0][0]:
                heapq.heapreplace(heap, item)
        if count > max_files:
            break
    return heap


def biggest_files(roots: list[Path] | None = None, top: int = 100,
                  max_files_per_root: int = 100000, workers: int = 4) -> list[tuple[int, str]]:
    """Top-N largest files across roots (default: all drives). Read-only.
    Roots are scanned in parallel threads (I/O-bound)."""
    from concurrent.futures import ThreadPoolExecutor
    if roots is None:
        roots = [Path(d + "\\") for d in list_drives()]
    roots = [r for r in roots if r.exists()]
    if workers > 1 and len(roots) > 1:
        with ThreadPoolExecutor(max_workers=min(workers, len(roots))) as ex:
            parts = list(ex.map(lambda r: _biggest_in_root(r, top, max_files_per_root), roots))
    else:
        parts = [_biggest_in_root(r, top, max_files_per_root) for r in roots]
    merged = sorted([item for part in parts for item in part], reverse=True)[:top]
    return merged


def biggest_folders(roots: list[Path] | None = None, top: int = 30) -> list[tuple[int, str]]:
    """Top-N largest top-level folders per root (treemap-lite). Read-only."""
    if roots is None:
        roots = [Path(d + "\\") for d in list_drives()]
    out: list[tuple[int, str]] = []
    for root in roots:
        if not root.exists():
            continue
        try:
            children = sorted(root.iterdir())
        except OSError:
            continue
        for child in children:
            if child.is_dir() and child.name.lower() not in SKIP_WALK_DIRS:
                out.append((_safe_size(child), str(child)))
    return sorted(out, reverse=True)[:top]


def scan_drive_junk(drives: list[str] | None = None) -> list[Finding]:
    """Per-drive temp + Recycle Bin findings (Storage Sense only does C:)."""
    findings: list[Finding] = []
    for drive in (drives or list_drives()):
        d = drive.rstrip(":\\/")
        _scan_dir(Path(f"{d}:\\Temp"), f"Temp files ({d}:)", Risk.GREEN,
                  "Drive temp folder; safe to clear.", findings)
        recycle = Path(f"{d}:\\$Recycle.Bin")
        if recycle.exists():
            _scan_dir(recycle, f"Recycle Bin ({d}:)", Risk.GREEN,
                      "Deleted files in Recycle Bin; safe to empty.", findings)
    return findings


def full_scan(**kwargs) -> tuple[list[InstalledApp], list[Finding]]:
    apps = inventory_apps(kwargs.pop("program_roots", None))
    installed_names = {a.name for a in apps}
    findings = scan_junk(**kwargs) + scan_drive_junk() + scan_orphans(installed_names=installed_names)
    # RED: program folders themselves are informational only
    for a in apps:
        if a.install_location and is_protected_path(a.install_location):
            findings.append(Finding("Installed apps (protected)", a.install_location,
                                    a.size_bytes, Risk.RED,
                                    f"{a.name} — system/protected location, move only via reinstall."))
    return apps, sorted(findings, key=lambda f: f.size_bytes, reverse=True)
