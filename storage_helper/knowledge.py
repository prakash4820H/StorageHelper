"""Explain-this-folder knowledge base + safe actions (P1.2 / P1.3).

Never suggests hand-deleting system folders. Safe actions run the OFFICIAL
Windows tool (DISM / cleanmgr / powercfg), never raw file deletion.
"""
from __future__ import annotations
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
        "action": "cleanmgr",
        "command": ["cleanmgr.exe", "/verylowdisk"],
        "note": "Use Disk Cleanup > Clean up system files > Previous Windows installations.",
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
    (r"\temp", {
        "name": "Temp folder",
        "what": "Temporary files, recreated by apps as needed.",
        "safe": "Safe to delete (files in use are skipped).",
        "action": "delete", "command": [], "note": "StorageHelper cleaner handles this as GREEN.",
    }),
    ("appdata\\local\\temp", {
        "name": "User Temp",
        "what": "Per-user temp files from apps and installers.",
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
        "action": "cleanmgr", "command": ["cleanmgr.exe", "/verylowdisk"],
        "note": "Empty via Explorer or Disk Cleanup.",
    }),
    (r"\downloads", {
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


def system_cleanup_status(windows_dir: Path | None = None) -> list[dict]:
    """Detect Windows.old / hiberfil / WinSxS sizes for guided cleanup. Read-only."""
    from .scanner import _safe_size
    windows_dir = windows_dir or Path(r"C:\Windows")
    out = []
    for name, sub in [("Windows.old", "Windows.old"), ("WinSxS", r"WinSxS"),
                      ("SoftwareDistribution\\Download", r"SoftwareDistribution\Download")]:
        p = windows_dir / sub
        if p.exists():
            out.append({"name": name, "path": str(p), "size": _safe_size(p),
                        "size_h": fmt_size(_safe_size(p))})
    hib = Path(r"C:\hiberfil.sys")
    if hib.exists():
        out.append({"name": "hiberfil.sys", "path": str(hib), "size": _safe_size(hib),
                    "size_h": fmt_size(_safe_size(hib))})
    return out
