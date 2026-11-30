"""Phase 2: safe cleaner. Only GREEN findings, only per-category approval.

Safety rails:
- Never touches yellow/red, protected paths, program folders, or drive roots
- Dry-run/preview mode (confirm=False) touches nothing
- Restore point attempted before a confirmed clean (failure is reported, not fatal)
- Every action logged to JSONL with quarantine destination, so it can be undone
"""
from __future__ import annotations
import json
import shutil
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from .models import Finding, Risk, is_protected_path


def create_restore_point() -> tuple[bool, str]:
    """Returns (ok, detail). Never raises."""
    if not sys.platform.startswith("win"):
        return False, "not Windows — skipped"
    try:
        r = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command",
             "Enable-ComputerRestore -Drive 'C:\\'; Checkpoint-Computer -Description 'StorageHelper' -RestorePointType 'MODIFY_SETTINGS'"],
            capture_output=True, text=True, timeout=120)
        if r.returncode == 0:
            return True, "restore point created"
        err = (r.stderr or r.stdout or "").strip()[:200]
        return False, f"restore point failed (not admin?): {err}"
    except (OSError, subprocess.SubprocessError) as e:
        return False, f"restore point unavailable: {e}"


def group_by_category(findings: list[Finding]) -> dict[str, list[Finding]]:
    out: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        out[f.category].append(f)
    return dict(out)


def _log(log_path: Path, record: dict) -> None:
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"time": datetime.now(timezone.utc).isoformat(), **record}) + "\n")


def clean(findings: list[Finding], log_path: Path | None = None,
          confirm: bool = False, quarantine: Path | None = None,
          categories: set[str] | None = None, permanent: bool = False) -> dict:
    """Delete GREEN findings only.

    `categories`: if given, only these categories are eligible — the caller
    (CLI/GUI) must have obtained explicit per-category approval for each.
    `confirm=False` = dry run. `quarantine` = move there instead of delete.
    """
    log_path = log_path or Path("clean_log.jsonl")
    result = {"dry_run": not confirm, "deleted": [], "skipped": [], "bytes": 0,
              "categories": sorted(categories) if categories else "all-green"}
    for f in findings:
        if f.risk is not Risk.GREEN:
            result["skipped"].append({"path": f.path, "why": f"risk={f.risk.value}"})
            continue
        if categories is not None and f.category not in categories:
            result["skipped"].append({"path": f.path, "why": "category not approved"})
            continue
        if is_protected_path(f.path):
            result["skipped"].append({"path": f.path, "why": "protected path"})
            continue
        p = Path(f.path)
        # Never delete a drive root or a program-folder child
        if p.parent == p or str(p).lower().rstrip("\\").endswith(":"):
            result["skipped"].append({"path": f.path, "why": "drive root"})
            continue
        if not confirm:
            result["deleted"].append({"path": f.path, "would_quarantine": True})
            result["bytes"] += f.size_bytes
            continue
        try:
            # Recycle-Bin-first: confirmed cleans quarantine by default;
            # permanent deletion requires explicit permanent=True (--delete).
            if not permanent and quarantine is None:
                quarantine = Path("quarantine")
            if quarantine is not None and p.exists():
                stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
                dest = quarantine / f"{stamp}_{p.name}"
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(p), str(dest))
                action, dest_s = "quarantined", str(dest)
            else:
                if p.is_dir():
                    shutil.rmtree(p, ignore_errors=True)
                elif p.exists():
                    p.unlink()
                action, dest_s = "deleted", ""
            result["deleted"].append({"path": f.path, "action": action})
            result["bytes"] += f.size_bytes
            _log(log_path, {"action": action, "path": f.path, "bytes": f.size_bytes,
                            "quarantine_dest": dest_s,
                            "undo": f"move '{dest_s}' back to '{f.path}'" if dest_s else "none (deleted)"})
        except OSError as e:
            result["skipped"].append({"path": f.path, "why": str(e)})
    return result
