"""Phase 1: read-only scanner. Never deletes or modifies anything."""
from __future__ import annotations
import hashlib
import os
import sys
from pathlib import Path
from .filesystem import allocated_size, file_attributes, is_cloud_placeholder, needs_allocated_lookup
from .models import (Finding, InstalledApp, Risk, is_protected_path, is_store_path,
                     looks_like_project)

INSTALLER_EXTS = {".msi", ".exe", ".msix", ".appx"}
# An installer writes its own uninstaller next to the app. That file is the only
# drive-root evidence we accept that a folder is an installed application.
UNINSTALLER_PREFIXES = ("unins", "uninstall")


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
            if count >= limit_files:
                break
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


def _has_uninstaller(folder: Path) -> bool:
    """Installer evidence at the folder root (`unins000.exe`, `Uninstall X.exe`).

    A bare .exe proves nothing: portable tools, self-built binaries, repos and
    plain data folders all contain one. Only the uninstaller an installer writes
    marks a drive-root folder as an installed application.
    """
    try:
        for p in folder.iterdir():
            if p.is_file() and p.suffix.lower() == ".exe" and \
                    p.name.lower().startswith(UNINSTALLER_PREFIXES):
                return True
    except OSError:
        return False
    return False


def _root_level_apps(drive: str, known_paths: set[str] | None = None) -> list[InstalledApp]:
    """Installs placed directly in a drive root (e.g. D:\\LM Studio).

    Deliberately strict: the folder must carry an installer-written uninstaller
    at its root AND must not look like a project/source tree. A folder that
    merely contains an .exe within two levels (a portable tool, a repo, a data
    folder) is user data, is not an installed app, and is never offered a
    junction move.
    """
    root = Path(drive + "\\")
    apps = []
    if not root.exists():
        return apps
    known = known_paths or set()
    try:
        children = sorted(root.iterdir())
    except OSError:
        return apps
    for child in children:
        if not child.is_dir() or child.name.lower() in SYSTEM_ROOT_FOLDERS:
            continue
        if str(child).lower().rstrip("\\/") in known:
            continue
        if looks_like_project(child) or not _has_uninstaller(child):
            continue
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
    known_paths = {_norm(a.install_location) for a in added}
    for drive in drives:
        for root, source in program_roots_for_drive(drive):
            try:
                children = sorted(root.iterdir())
            except OSError:
                continue
            for child in children:
                if not child.is_dir() or _norm(str(child)) in known_paths:
                    continue  # already covered by the registry (avoids double sizing)
                add(InstalledApp(name=child.name, install_location=str(child),
                                 size_bytes=_safe_size(child), source=source,
                                 is_store_app=is_store_path(child)))
        for a in _root_level_apps(drive, known_paths):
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
    """All apps on all drives (registry + Program Files + Steam/Epic + installer-managed
    drive-root folders). Pass explicit `roots` to limit to those folders (used in tests)."""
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
                            loc = get("InstallLocation").strip('"')
                            # EstimatedSize (KB) avoids walking every install folder.
                            try:
                                est_kb = int(winreg.QueryValueEx(k, "EstimatedSize")[0])
                            except (OSError, TypeError, ValueError):
                                est_kb = 0
                            size = est_kb * 1024 if est_kb > 0 else (
                                _safe_size(Path(loc)) if loc else 0)
                            apps.append(InstalledApp(
                                name=name,
                                version=get("DisplayVersion"),
                                publisher=get("Publisher"),
                                install_location=loc,
                                uninstall_string=get("UninstallString"),
                                size_bytes=size,
                                is_store_app=is_store_path(loc),
                            ))
                    except OSError:
                        continue
        except OSError:
            continue
    return apps


def _scan_dir(path: Path, category: str, risk: Risk, reason: str,
              findings: list[Finding]) -> None:
    if not path.exists():
        return
    for root, _dirs, files in os.walk(path, onerror=lambda e: None):
        for f in files:
            p = Path(root) / f
            try:
                st = os.lstat(p)
            except OSError:
                continue
            attrs = getattr(st, "st_file_attributes", 0)
            if is_cloud_placeholder(p, attrs):
                continue  # never list an online-only cloud file for cleaning
            size = st.st_size
            alloc = allocated_size(p, size) if needs_allocated_lookup(p, attrs) else size
            findings.append(Finding(category, str(p), size, risk, reason,
                                    rel_path=str(p.relative_to(path)) if p.is_relative_to(path) else "",
                                    allocated_bytes=alloc if alloc != size else 0))


def scan_junk(user_temp: Path | None = None, win_temp: Path | None = None,
              app_caches: list[Path] | None = None, downloads: Path | None = None,
              min_large_mb: float = 100.0,
              min_dupe_bytes: int = 64 * 1024) -> list[Finding]:
    """Find junk. All paths are injectable for testing.

    Duplicate detection hashes only files >= `min_dupe_bytes` whose size is
    shared by another file: tiny same-size files (source snippets, icons) are
    noise and would dominate the report for almost no reclaimed space.
    """
    if sys.platform.startswith("win"):
        user_temp = user_temp or Path(os.environ.get("TEMP", r"C:\Windows\Temp"))
        if win_temp is None:
            from .knowledge import system_windows_dir
            win_temp = system_windows_dir() / "Temp"
        home = Path.home()
        # %TEMP% is scanned as user_temp above — scanning it again here would
        # double-count the same files under two categories.
        app_caches = app_caches or [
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

    # Leftover installers + large files + content-verified duplicates in Downloads
    if downloads and downloads.exists():
        by_size: dict[int, list[Path]] = {}
        for p in sorted(downloads.rglob("*")):
            if not p.is_file():
                continue
            attrs = file_attributes(p)
            if is_cloud_placeholder(p, attrs):
                continue  # never open, hash, or offer to delete an online-only file
            size = _safe_size(p)
            alloc = allocated_size(p, size) if needs_allocated_lookup(p, attrs) else size
            if p.suffix.lower() in INSTALLER_EXTS:
                findings.append(Finding("Leftover installers", str(p), size, Risk.YELLOW,
                                        "Installer already downloaded; reinstall from the web if needed.",
                                        allocated_bytes=alloc if alloc != size else 0))
            elif size >= min_large_mb * 1024 * 1024:
                findings.append(Finding("Large files", str(p), size, Risk.YELLOW,
                                        f"Large file ({size/(1024*1024):.0f} MB) in Downloads.",
                                        allocated_bytes=alloc if alloc != size else 0))
            if size and size >= min_dupe_bytes:
                by_size.setdefault(size, []).append(p)
        findings.extend(_duplicate_findings(by_size))
    return findings


def _quick_digest(path: Path, size: int, sample: int = 128 * 1024) -> str | None:
    """Cheap candidate check: size + first/last sample. Full hash confirms."""
    h = hashlib.blake2b(digest_size=16)
    h.update(str(size).encode())
    try:
        with open(path, "rb") as fh:
            h.update(fh.read(sample))
            if size > sample:
                fh.seek(max(0, size - sample))
                h.update(fh.read(sample))
    except OSError:
        return None
    return h.hexdigest()


def _file_digest(path: Path, chunk_size: int = 1024 * 1024) -> str | None:
    """Full content hash, streamed so multi-GB files never load into memory."""
    h = hashlib.blake2b(digest_size=32)
    try:
        with open(path, "rb") as fh:
            while data := fh.read(chunk_size):
                h.update(data)
    except OSError:
        return None
    return h.hexdigest()


def _duplicate_findings(by_size: dict[int, list[Path]]) -> list[Finding]:
    """Flag extra copies only when their content hashes match, not just names/sizes."""
    out: list[Finding] = []
    for size, paths in sorted(by_size.items()):
        if len(paths) < 2:
            continue
        safe_paths = [p for p in paths
                      if not is_cloud_placeholder(p, file_attributes(p))]
        quick: dict[str, list[Path]] = {}
        for p in safe_paths:
            digest = _quick_digest(p, size)
            if digest:
                quick.setdefault(digest, []).append(p)
        for candidates in quick.values():
            if len(candidates) < 2:
                continue
            full: dict[str, list[Path]] = {}
            for p in candidates:
                digest = _file_digest(p)
                if digest:
                    full.setdefault(digest, []).append(p)
            for group in full.values():
                for extra in group[1:]:
                    attrs = file_attributes(extra)
                    alloc = allocated_size(extra, size) if needs_allocated_lookup(extra, attrs) else size
                    out.append(Finding("Duplicate files", str(extra), size, Risk.YELLOW,
                                       f"Identical content (BLAKE2b) to {group[0]}.",
                                       allocated_bytes=alloc if alloc != size else 0))
    return out


def scan_orphans(appdata: Path | None = None, programdata: Path | None = None,
                 installed_names: set[str] | None = None, *,
                 apps: list[InstalledApp] | None = None, roots: list[Path] | None = None,
                 grace_days: int | None = None, running_names: set[str] | None = None,
                 stats: dict | None = None) -> list[Finding]:
    """AppData/ProgramData folders whose app no longer exists (ghost folders).

    `full_scan` passes the full installed-app list (`apps`) and gets the
    conservative ghost detector from `ghosts.find_ghost_folders()`. The legacy
    appdata/programdata/installed_names path stays for direct callers/tests.
    """
    if apps is not None or roots is not None:
        from .ghosts import find_ghost_folders
        return find_ghost_folders(apps=apps, roots=roots, grace_days=grace_days,
                                  running_names=running_names, stats=stats)
    if sys.platform.startswith("win"):
        if appdata is None:
            local_appdata = os.environ.get("LOCALAPPDATA", "").strip()
            appdata = Path(local_appdata) if local_appdata else None
        programdata = programdata or Path(os.environ.get("ProgramData") or r"C:\ProgramData")
    else:
        appdata = appdata or Path.home() / "AppData/Local"
        programdata = programdata or Path("/nonexistent-programdata")
    installed_names = installed_names or set()
    findings: list[Finding] = []
    for base in (appdata, programdata):
        if base is None or not base.exists():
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


def _biggest_in_root(root: Path, top: int, max_files: int
                     ) -> tuple[list[tuple[int, str]], int, bool]:
    import heapq
    heap: list[tuple[int, str]] = []
    count = 0
    truncated = False
    root_key = os.path.normcase(os.path.abspath(root))
    for dirpath, dirs, files in os.walk(root, onerror=lambda e: None):
        if os.path.normcase(os.path.abspath(dirpath)) == root_key:
            dirs[:] = [d for d in dirs if d.lower() not in SKIP_WALK_DIRS]
        for f in files:
            count += 1
            if count > max_files:
                truncated = True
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
        if truncated:
            break
    return heap, min(count, max_files), truncated


def biggest_files(roots: list[Path] | None = None, top: int = 100,
                  max_files_per_root: int = 100000, workers: int = 4,
                  stats: dict | None = None) -> list[tuple[int, str]]:
    """Top-N largest files across roots (default: all drives). Read-only.
    Roots are scanned in parallel threads (I/O-bound). Pass `stats` to learn
    whether the per-root file cap cut the scan short."""
    from concurrent.futures import ThreadPoolExecutor
    if roots is None:
        roots = [Path(d + "\\") for d in list_drives()]
    roots = [r for r in roots if r.exists()]
    if workers > 1 and len(roots) > 1:
        with ThreadPoolExecutor(max_workers=min(workers, len(roots))) as ex:
            parts = list(ex.map(lambda r: _biggest_in_root(r, top, max_files_per_root), roots))
    else:
        parts = [_biggest_in_root(r, top, max_files_per_root) for r in roots]
    merged = sorted([item for part in parts for item in part[0]], reverse=True)[:top]
    if stats is not None:
        stats.update({"truncated": any(t for _, _, t in parts),
                      "files_scanned": sum(c for _, c, _ in parts),
                      "max_files_per_root": max_files_per_root,
                      "roots": [str(r) for r in roots]})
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


def _recycle_bin_finding(drive: str, recycle: Path) -> Finding | None:
    """One aggregated row per Recycle Bin (tens of thousands of files otherwise)."""
    size, _saved, count = dir_size_detailed(recycle, limit_files=10_000_000)
    if not count and not size:
        return None
    return Finding(f"Recycle Bin ({drive}:)", str(recycle), size, Risk.GREEN,
                   f"{count:,} deleted items — emptied with Windows' Clear-RecycleBin.",
                   item_count=max(count, 1))


def scan_drive_junk(drives: list[str] | None = None) -> list[Finding]:
    """Per-drive temp + aggregated Recycle Bin findings (Storage Sense only does C:)."""
    findings: list[Finding] = []
    for drive in (drives or list_drives()):
        d = drive.rstrip(":\\/")
        _scan_dir(Path(f"{d}:\\Temp"), f"Temp files ({d}:)", Risk.GREEN,
                  "Drive temp folder; safe to clear.", findings)
        recycle = Path(f"{d}:\\$Recycle.Bin")
        if recycle.exists():
            row = _recycle_bin_finding(d, recycle)
            if row is not None:
                findings.append(row)
    return findings


def dedupe_findings(findings: list[Finding]) -> list[Finding]:
    """Keep the first finding per path so overlapping roots don't double-count."""
    seen: set[str] = set()
    out: list[Finding] = []
    for f in findings:
        key = f.path.lower().rstrip("\\")
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def full_scan(**kwargs) -> tuple[list[InstalledApp], list[Finding]]:
    apps = inventory_apps(kwargs.pop("program_roots", None))
    installed_names = {a.name for a in apps}
    findings = dedupe_findings(
        scan_junk(**kwargs) + scan_drive_junk()
        + scan_orphans(installed_names=installed_names, apps=apps))
    # RED: program folders themselves are informational only
    for a in apps:
        if a.install_location and is_protected_path(a.install_location):
            findings.append(Finding("Installed apps (protected)", a.install_location,
                                    a.size_bytes, Risk.RED,
                                    f"{a.name} — system/protected location, move only via reinstall."))
    # RED: a previous Windows install is removed only through Disk Cleanup guidance.
    from .knowledge import windows_old_status
    old = windows_old_status()
    if old:
        findings.append(Finding(
            "Windows.old (previous install)", old["path"], old["size"], Risk.RED,
            "Previous Windows install — remove it via Disk Cleanup > Clean up system files "
            "(Previous Windows installations); never delete it by hand."))
    return apps, sorted(findings, key=lambda f: f.size_bytes, reverse=True)
