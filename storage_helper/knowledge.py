"""Explain-this-folder knowledge base + safe actions (P1.2 / P1.3).

Never suggests hand-deleting system folders. Safe actions run the OFFICIAL
Windows tool (DISM / cleanmgr / powercfg), never raw file deletion.
"""
from __future__ import annotations
import os
import subprocess
import sys
from pathlib import Path
from .models import fmt_size

# (substring match on lowercased path, entry)
KNOWLEDGE = [
    (r"\winsxs", {
        "name": "WinSxS (Windows component store)",
        "what": "Hardlinked component cache for Windows updates. Looks huge but is mostly hardlinks — deleting files here can break Windows.",
        "safe": "Never delete by hand.",
        "action": "dism",
        "command": ["DISM.exe", "/Online", "/Cleanup-Image", "/StartComponentCleanup"],
        "note": "Run DISM component cleanup (needs admin).",
    }),
    (r"\windows\installer", {
        "name": "Windows Installer cache",
        "what": "Cached .msi files Windows needs for uninstall/repair/patch.",
        "safe": "Never delete by hand — uninstallers will break.",
        "action": "manual",
        "command": [],
        "note": "Leave alone. Only remove via PatchCleaner if you really know what you're doing.",
    }),
    ("package cache", {
        "name": "ProgramData Package Cache",
        "what": "Installer cache (Visual Studio etc.) needed for modify/repair.",
        "safe": "Never delete by hand.",
        "action": "manual", "command": [], "note": "Leave alone.",
    }),
    (r"\windows.old", {
        "name": "Windows.old",
        "what": "Previous Windows install kept after an upgrade, for rollback.",
        "safe": "Safe to remove via Disk Cleanup after you're sure the new install is fine.",
        "action": "manual", "command": [],
        "note": "Disk Cleanup > Clean up system files > Previous Windows installations "
                "(or run cleanmgr /sageset:1, tick it, then cleanmgr /sagerun:1).",
    }),
    ("hiberfil.sys", {
        "name": "Hibernation file",
        "what": "RAM snapshot for hibernate/fast startup.",
        "safe": "Safe to remove only if you never hibernate.",
        "action": "powercfg",
        "command": ["powercfg.exe", "/h", "off"],
        "note": "powercfg /h off disables hibernation (needs admin).",
    }),
    ("pagefile.sys", {
        "name": "Paging file",
        "what": "Virtual memory overflow on disk.",
        "safe": "Never delete by hand — Windows manages it.",
        "action": "manual", "command": [], "note": "Change size in Advanced System Settings if needed.",
    }),
    (r"\windows\temp", {
        "name": "Windows Temp",
        "what": "Temporary files from Windows and installers.",
        "safe": "Generally safe to delete (files in use are skipped).",
        "action": "delete", "command": [], "note": "StorageHelper cleaner handles this as GREEN.",
    }),
    ("appdata\\local\\temp", {
        "name": "User Temp",
        "what": "Per-user temp files from apps and installers.",
        "safe": "Safe to delete (files in use are skipped).",
        "action": "delete", "command": [], "note": "StorageHelper cleaner handles this as GREEN.",
    }),
    (r"\temp\\", {
        "name": "Temp folder",
        "what": "Temporary files, recreated by apps as needed.",
        "safe": "Safe to delete (files in use are skipped).",
        "action": "delete", "command": [], "note": "StorageHelper cleaner handles this as GREEN.",
    }),
    ("crashdumps", {
        "name": "Crash dumps",
        "what": "Memory dumps written when apps crash.",
        "safe": "Safe to delete unless you're debugging a crash.",
        "action": "delete", "command": [], "note": "StorageHelper cleaner handles this as GREEN.",
    }),
    ("$recycle.bin", {
        "name": "Recycle Bin",
        "what": "Deleted files waiting for permanent removal.",
        "safe": "Safe to empty if you don't need to undo deletions.",
        "action": "manual", "command": [],
        "note": "Use the cleaner's Recycle Bin row (Windows' Clear-RecycleBin) or Explorer.",
    }),
    (r"\downloads\\", {
        "name": "Downloads folder",
        "what": "Files you downloaded — often installers and duplicates pile up here.",
        "safe": "Review first: installers can usually be re-downloaded.",
        "action": "manual", "command": [], "note": "StorageHelper flags leftover installers/duplicates as YELLOW.",
    }),
    ("steamapps", {
        "name": "Steam library",
        "what": "Installed Steam games.",
        "safe": "Move via Steam (Settings > Storage > Move) so appmanifest files move too — don't hand-delete.",
        "action": "manual", "command": [], "note": "Steam's own Move keeps the game working.",
    }),
    ("ollama", {
        "name": "Ollama models/data",
        "what": "Local AI models and data. Models are large (GBs each).",
        "safe": "Delete individual models with `ollama rm <model>` — don't hand-delete folders.",
        "action": "manual", "command": [], "note": "Use `ollama list` to see what's taking space.",
    }),
    ("defender", {
        "name": "Windows Defender data",
        "what": "Antivirus definitions and scan data.",
        "safe": "Never delete by hand.",
        "action": "manual", "command": [], "note": "Leave alone.",
    }),
    ("system volume information", {
        "name": "System Volume Information",
        "what": "Restore points and indexing data.",
        "safe": "Never delete by hand. Adjust via System Protection settings.",
        "action": "manual", "command": [], "note": "Leave alone.",
    }),
]


def explain(path: str | Path) -> dict:
    p = str(path).lower().replace("/", "\\")
    for needle, entry in KNOWLEDGE:
        if needle in p:
            return {"path": str(path), **entry}
    # Folder itself (e.g. E:\Temp, E:\Downloads) rather than a file inside it.
    for suffix, name in (("\\temp", "Temp folder"), ("\\downloads", "Downloads folder")):
        if p.rstrip("\\").endswith(suffix):
            entry = next(e for _, e in KNOWLEDGE if e["name"] == name)
            return {"path": str(path), **entry}
    return {"path": str(path), "name": "Unknown folder",
            "what": "No knowledge entry. If you don't know what it is, don't delete it.",
            "safe": "Review first (YELLOW).",
            "action": "manual", "command": [], "note": "Check the publisher / app that created it."}


def run_safe_action(entry: dict, dry_run: bool = True, _runner=subprocess.run) -> dict:
    """Run the OFFICIAL tool for an explain entry. Never raw-deletes system paths."""
    action, cmd = entry.get("action"), entry.get("command") or []
    if action == "delete":
        return {"ok": False, "note": "Use the cleaner (per-category approval) for temp/cache deletes."}
    if not cmd:
        return {"ok": False, "note": entry.get("note", "No automatic action.")}
    if dry_run:
        return {"ok": True, "dry_run": True, "command": " ".join(cmd), "note": entry.get("note", "")}
    if not sys.platform.startswith("win"):
        return {"ok": False, "error": "Windows-only action"}
    try:
        r = _runner(cmd, capture_output=True, text=True, timeout=1800)
        return {"ok": r.returncode == 0, "command": " ".join(cmd),
                "output_tail": (r.stdout or "")[-500:]}
    except Exception as e:
        return {"ok": False, "error": str(e)[:200]}


SYSTEM_SCAN_FILE_LIMIT = 10_000_000


def _system_size(p: Path) -> int:
    """Full size for system cleanup; the 20k quick-scan cap would undercount WinSxS."""
    from .scanner import dir_size_detailed
    try:
        if p.is_dir():
            return dir_size_detailed(p, limit_files=SYSTEM_SCAN_FILE_LIMIT)[0]
        return p.stat().st_size
    except OSError:
        return 0


def system_windows_dir() -> Path:
    """The real Windows directory — never assume the system drive is C:."""
    for key in ("SystemRoot", "windir"):
        value = os.environ.get(key)
        if value:
            return Path(value)
    return Path(r"C:\Windows")


def windows_old_path(windows_dir: Path | None = None) -> Path:
    r"""Windows.old is a SIBLING of the Windows folder (C:\Windows.old).

    Derived from the Windows directory itself, so a Windows installed on D:\ is
    measured at D:\Windows.old instead of a hardcoded C: path.
    """
    base = Path(windows_dir) if windows_dir else system_windows_dir()
    return base.parent / "Windows.old"


def windows_old_status(windows_dir: Path | None = None) -> dict | None:
    """Measured Windows.old entry, or None when it is absent. Read-only."""
    p = windows_old_path(windows_dir)
    try:
        if not p.is_dir():
            return None
    except OSError:
        return None
    size = _system_size(p)
    return {"name": "Windows.old", "path": str(p), "size": size,
            "size_h": fmt_size(size), "dism": False}


def system_cleanup_status(windows_dir: Path | None = None) -> list[dict]:
    r"""Detect Windows.old / hiberfil / WinSxS sizes for guided cleanup. Read-only.

    Windows.old and hiberfil.sys live next to the Windows folder (C:\Windows.old,
    C:\hiberfil.sys), not inside it. Each path is measured once, without the
    quick 20k-file cap (which would silently undercount WinSxS).
    """
    windows_dir = Path(windows_dir) if windows_dir else system_windows_dir()
    root = windows_dir.parent
    out = []
    old = windows_old_status(windows_dir)
    if old:
        out.append(old)
    for name, p, dism in (("WinSxS", windows_dir / "WinSxS", True),
                          ("SoftwareDistribution\\Download",
                           windows_dir / "SoftwareDistribution" / "Download", True)):
        if p.exists():
            size = _system_size(p)
            out.append({"name": name, "path": str(p), "size": size,
                        "size_h": fmt_size(size), "dism": dism})
    hib = root / "hiberfil.sys"
    if hib.exists():
        size = _system_size(hib)
        out.append({"name": "hiberfil.sys", "path": str(hib), "size": size,
                    "size_h": fmt_size(size), "dism": False})
    return out
