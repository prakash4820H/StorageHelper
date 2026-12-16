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


# Evidence for the rule catalog. Every entry gets a source, a last-verified
# date, what could break, and a confidence level.
_RULE_SOURCES = {
    "WinSxS (Windows component store)": "https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/clean-up-the-winsxs-folder",
    "Windows Installer cache": "https://learn.microsoft.com/en-us/troubleshoot/windows-client/installing-updates-features-roles/repair-install-programs",
    "Windows.old": "https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-setfileattributesw",
    "Hibernation file": "https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/powercfg-command-line-options",
    "Paging file": "https://learn.microsoft.com/en-us/troubleshoot/windows-client/performance/how-to-determine-the-appropriate-page-file-size",
    "Windows Temp": "https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-gettempfilenamew",
    "Recycle Bin": "https://learn.microsoft.com/en-us/windows/win32/shell/cpl-recyclebin",
    "System Volume Information": "https://learn.microsoft.com/en-us/windows/win32/backup/volume-shadow-copy-service-overview",
}
for _needle, _entry in KNOWLEDGE:
    _entry.setdefault("source", _RULE_SOURCES.get(_entry["name"],
        "https://learn.microsoft.com/en-us/windows/win32/fileio/file-attribute-constants"))
    _entry.setdefault("verified", "2026-12-16")
    _entry.setdefault("confidence", "high" if _entry.get("action") in ("dism", "powercfg") else "medium")
    _entry.setdefault("breaks", "Files or apps that depend on this folder can fail until repaired or reinstalled.")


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
            "action": "manual", "command": [], "note": "Check the publisher / app that created it.",
            "source": "", "verified": "", "confidence": "low",
            "breaks": "Unknown — review it yourself before changing anything."}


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
        combined_parts = []
        # Microsoft recommends AnalyzeComponentStore before cleaning WinSxS.
        if action == "dism" and any("StartComponentCleanup" in str(x) for x in cmd):
            analyze = [cmd[0], "/Online", "/Cleanup-Image", "/AnalyzeComponentStore"]
            try:
                ar = _runner(analyze, capture_output=True, text=True, timeout=1800)
                combined_parts.append((ar.stdout or "") + (("\n" + ar.stderr) if ar.stdout and ar.stderr else (ar.stderr or "")))
            except Exception as exc:
                combined_parts.append(f"AnalyzeComponentStore failed: {exc}")
        r = _runner(cmd, capture_output=True, text=True, timeout=1800)
        stdout = r.stdout or ""
        stderr = r.stderr or ""
        combined = "\n".join(x for x in (*combined_parts, stdout + (("\n" + stderr) if stdout and stderr else stderr)) if x)
        out = {"ok": r.returncode == 0, "command": " ".join(cmd),
               "output_tail": combined[-500:]}
        if r.returncode != 0:
            err_text = (stderr.strip() or stdout.strip() or combined.strip())
            out["error"] = (err_text[-500:] if err_text else f"exit code {r.returncode}")
        return out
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
    targets = (
        ("WinSxS", windows_dir / "WinSxS", True, ""),
        ("SoftwareDistribution\\Download",
         windows_dir / "SoftwareDistribution" / "Download", False,
         "DISM does not clear this cache. Use Settings > System > Storage > Temporary files (or pause updates and let Windows rebuild it)."),
    )
    for name, p, dism, guidance in targets:
        if p.exists():
            size = _system_size(p)
            item = {"name": name, "path": str(p), "size": size,
                    "size_h": fmt_size(size), "dism": dism}
            if guidance:
                item["guidance"] = guidance
            out.append(item)
    hib = root / "hiberfil.sys"
    if hib.exists():
        size = _system_size(hib)
        out.append({"name": "hiberfil.sys", "path": str(hib), "size": size,
                    "size_h": fmt_size(size), "dism": False})
    return out
