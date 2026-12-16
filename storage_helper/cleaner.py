"""Phase 2: safe cleaner. Only GREEN findings, only per-category approval.

Safety rails:
- Never touches yellow/red, protected paths, program folders, or drive roots
- Dry-run/preview mode (confirm=False) touches nothing
- Restore point attempted before a confirmed clean when elevated; a failure is
  one short human line (never fatal, never raw PowerShell error text)
- Every real action logged to JSONL with quarantine destination, so it can be undone
- Recycle Bins are emptied with Windows' own Clear-RecycleBin, never file-by-file
- Quarantined bytes are reported separately from permanently freed bytes
"""
from __future__ import annotations
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from .filesystem import is_cloud_placeholder
from .models import Finding, Risk, is_protected_path

# Only Checkpoint-Computer: enabling System Protection behind the user's back is
# not our call, and it needs admin anyway.
CHECKPOINT_COMMAND = (
    "Checkpoint-Computer -Description 'StorageHelper' "
    "-RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop"
)
_RECYCLE_BIN_CATEGORY = re.compile(r"^Recycle Bin \(([A-Za-z]):\)$")
LOG_NAME = "clean_log.jsonl"
# Quarantine retention policy: anything moved more than 30 days ago, or beyond
# 2 GiB in total (oldest first), is purged automatically. Documented in README.
QUARANTINE_MAX_AGE_DAYS = 30
QUARANTINE_MAX_BYTES = 2 * 1024 ** 3


def _no_window() -> int:
    """Hide the console window that PowerShell would otherwise flash."""
    return getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform.startswith("win") else 0


def is_admin() -> bool:
    """True when this process is elevated (Windows only; False elsewhere)."""
    if not sys.platform.startswith("win"):
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _one_line(text: str, limit: int = 160) -> str:
    """First useful line of a PowerShell error, without the CategoryInfo noise."""
    for line in (text or "").splitlines():
        s = line.strip()
        if not s or s.startswith(("At line:", "+ CategoryInfo", "+ FullyQualifiedErrorId",
                                  "CategoryInfo", "FullyQualifiedErrorId", "+ ")):
            continue
        s = re.sub(r"\s+", " ", s)
        if len(s) > limit:
            s = s[: limit - 1].rstrip() + "…"
        return s
    return "unknown error"


def create_restore_point() -> tuple[bool, str]:
    """Returns (ok, short human message). Never raises, never blocks cleaning."""
    if not sys.platform.startswith("win"):
        return False, "not Windows — skipped"
    if not is_admin():
        return False, "skipped — restore points need administrator rights"
    try:
        r = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", CHECKPOINT_COMMAND],
            capture_output=True, text=True, timeout=120, creationflags=_no_window())
    except subprocess.TimeoutExpired:
        return False, "timed out after 120 s — cleaning can continue"
    except (OSError, subprocess.SubprocessError) as e:
        return False, f"unavailable: {_one_line(str(e))}"
    if r.returncode == 0:
        return True, "created"
    raw = f"{r.stderr or ''}\n{r.stdout or ''}"
    low = raw.lower()
    if "24 hour" in low or "past 24" in low or "frequency" in low:
        return True, "a restore point from the last 24 hours already covers this"
    if "system protection" in low and any(s in low for s in ("disabled", "turned off", "not enabled")):
        return False, "System Protection is off for C: — turn it on in System Properties"
    if "access is denied" in low or "access denied" in low:
        return False, "access denied — run StorageHelper as administrator for restore points"
    if "service cannot be started" in low or "could not start the service" in low:
        return False, ("System Restore is off or its service can't start — enable System "
                       "Protection for C:, or continue without a restore point")
    return False, f"failed: {_one_line(raw)}"


def default_quarantine_root() -> Path:
    """Predictable quarantine location (never the process working directory)."""
    base = os.environ.get("LOCALAPPDATA") if sys.platform.startswith("win") else None
    if base:
        return Path(base) / "StorageHelper" / "quarantine"
    return Path.home() / "StorageHelper-quarantine"


def is_access_denied(exc: BaseException) -> bool:
    """True when Windows refused because the process is not elevated.

    Only ERROR_ACCESS_DENIED (5) is fixed by an administrator token. Python also
    raises PermissionError for a sharing violation (32, file in use) and for a
    read-only attribute, so the numeric code decides: those are never escalated
    to a UAC prompt.
    """
    win = getattr(exc, "winerror", None)
    if win is None:
        m = re.search(r"\[WinError (\d+)\]", str(exc))
        win = int(m.group(1)) if m else None
    if win is not None:
        return win == 5
    if isinstance(exc, PermissionError):
        low = str(exc).lower()
        return not ("used by another process" in low or "sharing violation" in low)
    low = str(exc).lower()
    return "access is denied" in low or "errno 13" in low


def human_reason(text: str) -> str:
    """Short wording for a skip reason, without Windows' duplicated path."""
    low = (text or "").lower()
    if "used by another process" in low:
        return "in use by another program — close it and rescan"
    if "access is denied" in low:
        return "access denied (administrator rights needed)"
    return text or "failed"


def _clear_readonly(p: Path) -> bool:
    """Drop the read-only attribute so DeleteFile can run (True if it was set)."""
    try:
        if p.is_dir() and not p.is_symlink():
            return False
        mode = os.stat(p).st_mode
        if mode & stat.S_IWRITE:
            return False
        os.chmod(p, mode | stat.S_IWRITE)
        return True
    except OSError:
        return False


def delete_one(path: str | Path, *, quarantine: Path | None = None,
               log_path: Path | None = None, stamp: str | None = None,
               size: int = 0) -> dict:
    """Remove or quarantine one already-approved path, reporting the outcome.

    Shared by `clean()` and by the elevated retry child, so both apply the same
    rails (no protected paths, no drive roots, no ignoring errors). Returns
    `{path, ok, action, dest, bytes, error, denied, why}`; `denied` means Windows
    refused for lack of administrator rights.
    """
    p = Path(path)
    rec = {"path": str(path), "ok": False, "action": "", "dest": "", "bytes": 0,
           "error": "", "denied": False, "why": ""}
    if is_protected_path(path):
        rec["why"] = "protected path"
        return rec
    if p.parent == p or str(p).lower().rstrip("\\").endswith(":"):
        rec["why"] = "drive root"
        return rec
    if not p.exists():
        rec["why"] = "not found (already removed)"
        return rec
    if is_cloud_placeholder(p):
        rec["why"] = "cloud-only placeholder — skipped to avoid downloading it"
        return rec
    stamp = stamp or datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")

    def _remove() -> tuple[str, str]:
        if quarantine is not None:
            dest = _unique_dest(quarantine, stamp, p.name)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(p), str(dest))
            return "quarantined", str(dest)
        # No ignore_errors: a partially deleted folder must not count as freed.
        if p.is_dir() and not p.is_symlink():
            shutil.rmtree(p)
        else:
            p.unlink()
        return "deleted", ""

    try:
        action, dest_s = _remove()
    except OSError as exc:
        action, dest_s = "", ""
        if is_access_denied(exc) and _clear_readonly(p):
            try:
                action, dest_s = _remove()
            except OSError as retry_exc:
                exc = retry_exc
        if not action:
            rec["error"] = str(exc) or exc.__class__.__name__
            rec["denied"] = is_access_denied(exc)
            return rec
    moved = int(size or 0)
    if action == "quarantined" and dest_s:
        moved = _entry_size(Path(dest_s))  # what actually landed in quarantine
    rec.update({"ok": True, "action": action, "dest": dest_s, "bytes": moved})
    if log_path is not None:
        err = _log(Path(log_path), {"action": action, "path": str(path), "bytes": rec["bytes"],
                                   "quarantine_dest": dest_s,
                                   "undo": f"move '{dest_s}' back to '{path}'" if dest_s else "none (deleted)"})
        if err:
            # The file was already removed/moved: keep the operation result and
            # report that the undo record could not be written.
            rec["log_error"] = err
            rec["warning"] = err
    return rec


def recycle_bin_drive(category: str) -> str | None:
    """'Recycle Bin (E:)' -> 'E'. Anything else -> None."""
    m = _RECYCLE_BIN_CATEGORY.match(category or "")
    return m.group(1).upper() if m else None


def recycle_bin_command(letter: str) -> str:
    """Run Clear-RecycleBin twice in one session on purpose.

    In Windows PowerShell 5.1 the **first** `-Force` call in a fresh session always
    fails with "The system cannot find the path specified" (PowerShell issue #6743:
    a bogus SHEmptyRecycleBin result), whether or not the bin is empty. The second
    call in the same session is authoritative, so only its outcome is reported.
    """
    return (
        "$ErrorActionPreference = 'Stop';"
        f"function Get-ShBinCount {{ try {{ $p = '{letter}:\\$Recycle.Bin'; "
        "@(Get-ChildItem -LiteralPath $p -Recurse -File -Force -ErrorAction Stop | "
        "Where-Object { $_.Name -ne 'desktop.ini' }).Count } catch { "
        "if ($_.CategoryInfo.Category -eq 'ObjectNotFound') { 0 } else { -1 } } };"
        "$before = Get-ShBinCount; $err = '';"
        f"try {{ Clear-RecycleBin -DriveLetter {letter} -Force }} catch {{ }};"
        f"try {{ Clear-RecycleBin -DriveLetter {letter} -Force }} catch {{ $err = $_.Exception.Message }};"
        "$after = Get-ShBinCount;"
        "if ($after -eq 0) { if ($before -eq 0) { 'SH_EMPTY' } else { 'SH_EMPTIED' } } "
        "elseif ($after -lt 0) { if ($err) { $err } else { 'SH_UNKNOWN' } } "
        "elseif ($err) { $err } else { 'SH_FAILED' }"
    )


def empty_recycle_bins(drives, dry_run: bool = True) -> dict[str, dict]:
    """Empty Recycle Bins with Windows' own Clear-RecycleBin, one drive at a time.

    File-by-file moves/deletes are not used: $Recycle.Bin is a protected path and
    the official command is the safe way to reclaim that space.
    """
    results: dict[str, dict] = {}
    for raw in drives:
        letter = str(raw).strip().rstrip(":\\/").upper()
        if len(letter) != 1 or not letter.isalpha():
            results[str(raw)] = {"ok": False, "message": "invalid drive letter"}
            continue
        command = recycle_bin_command(letter)
        if dry_run:
            results[letter] = {"ok": True, "dry_run": True, "command": command}
            continue
        if not sys.platform.startswith("win"):
            results[letter] = {"ok": False, "message": "Windows-only action"}
            continue
        try:
            r = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                capture_output=True, text=True, timeout=180, creationflags=_no_window())
        except subprocess.TimeoutExpired:
            results[letter] = {"ok": False, "message": "timed out after 180 s"}
            continue
        except (OSError, subprocess.SubprocessError) as e:
            results[letter] = {"ok": False, "message": _one_line(str(e))}
            continue
        lines = [ln.strip() for ln in (r.stdout or "").splitlines() if ln.strip()]
        tail = lines[-1] if lines else ""
        # Our own markers are language-independent, so localized Windows
        # messages ("already empty" in another language) still parse correctly.
        if "SH_EMPTIED" in lines or tail == "emptied":
            results[letter] = {"ok": True, "message": "emptied"}
            continue
        if "SH_EMPTY" in lines or "already empty" in tail.lower():
            results[letter] = {"ok": True, "message": "already empty"}
            continue
        raw_err = "" if tail == "SH_UNKNOWN" else (tail or f"{r.stderr or ''}\n{r.stdout or ''}")
        results[letter] = {"ok": False, "message": _one_line(raw_err) or "recycle bin was not emptied"}
    return results


def group_by_category(findings: list[Finding]) -> dict[str, list[Finding]]:
    out: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        out[f.category].append(f)
    return dict(out)


def _log(log_path: Path, record: dict) -> str:
    """Append one JSON log record. Returns an error text on failure, never raises."""
    try:
        lp = Path(log_path)
        lp.parent.mkdir(parents=True, exist_ok=True)
        with open(lp, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"time": datetime.now(timezone.utc).isoformat(), **record}) + "\n")
        return ""
    except (OSError, TypeError, ValueError) as exc:
        return f"could not write log {log_path}: {exc}"


def _unique_dest(root: Path, stamp: str, name: str) -> Path:
    """Same-second moves of same-named files must never overwrite each other."""
    dest = root / f"{stamp}_{name}"
    n = 2
    while dest.exists():
        dest = root / f"{stamp}_{name}_{n}"
        n += 1
    return dest


def clean(findings: list[Finding], log_path: Path | None = None,
          confirm: bool = False, quarantine: Path | None = None,
          categories: set[str] | None = None, permanent: bool = False) -> dict:
    """Delete GREEN findings only.

    `categories`: if given, only these categories are eligible — the caller
    (CLI/GUI) must have obtained explicit per-category approval for each.
    `confirm=False` = dry run. `quarantine` = move there instead of delete.

    Result keys: `deleted`, `skipped`, `bytes` (total handled), `quarantined_bytes`
    (moved — space returns only when the quarantine is emptied) and `freed_bytes`
    (permanently removed).
    """
    log_path = log_path or Path(LOG_NAME)
    result = {"dry_run": not confirm, "deleted": [], "skipped": [], "bytes": 0,
              "quarantined_bytes": 0, "freed_bytes": 0, "needs_admin": [],
              "warnings": [],
              "permanent": bool(permanent),
              "categories": sorted(categories) if categories else "all-green",
              "quarantine": ""}
    q_root = quarantine
    if confirm and not permanent:
        q_root = q_root or default_quarantine_root()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    for f in findings:
        if f.risk is not Risk.GREEN:
            result["skipped"].append({"path": f.path, "why": f"risk={f.risk.value}"})
            continue
        if categories is not None and f.category not in categories:
            result["skipped"].append({"path": f.path, "why": "category not approved"})
            continue
        if recycle_bin_drive(f.category):
            # Recycle Bins are emptied with Clear-RecycleBin, never file-by-file.
            result["skipped"].append(
                {"path": f.path, "why": "Recycle Bin — emptied via Clear-RecycleBin"})
            continue
        if is_protected_path(f.path):
            result["skipped"].append({"path": f.path, "why": "protected path"})
            continue
        p = Path(f.path)
        # Never delete a drive root or a program-folder child
        if p.parent == p or str(p).lower().rstrip("\\").endswith(":"):
            result["skipped"].append({"path": f.path, "why": "drive root"})
            continue
        # Scan results can be stale: a file already gone is not "freed" again.
        if not p.exists():
            result["skipped"].append({"path": f.path, "why": "not found (already removed)"})
            continue
        if is_cloud_placeholder(p):
            result["skipped"].append(
                {"path": f.path, "why": "cloud-only placeholder — not downloaded or cleaned"})
            continue
        if not confirm:
            result["deleted"].append({"path": f.path, "would_quarantine": not permanent})
            result["bytes"] += f.size_bytes
            result["freed_bytes" if permanent else "quarantined_bytes"] += f.size_bytes
            continue
        rec = delete_one(p, quarantine=q_root, log_path=log_path, stamp=stamp,
                         size=f.size_bytes)
        if rec["ok"]:
            if rec["action"] == "quarantined" and not result["quarantine"]:
                result["quarantine"] = str(q_root)
            entry = {"path": f.path, "action": rec["action"], "bytes": rec["bytes"],
                     "quarantine_name": Path(rec["dest"]).name if rec["dest"] else ""}
            if rec.get("log_error"):
                entry["warning"] = rec["log_error"]
                result["warnings"].append({"path": f.path, "why": rec["log_error"]})
            result["deleted"].append(entry)
            result["bytes"] += rec["bytes"]
            key = "quarantined_bytes" if rec["action"] == "quarantined" else "freed_bytes"
            result[key] += rec["bytes"]
        elif rec["denied"]:
            # Not "skipped": the same item can still be removed with one UAC prompt.
            result["needs_admin"].append({"path": f.path, "size": f.size_bytes,
                                          "why": "administrator rights needed"})
        else:
            result["skipped"].append({"path": f.path,
                                      "why": rec.get("error") or rec.get("why") or "failed"})
    # The app's own quarantine is kept bounded (age, then total size). A caller
    # that supplies its own folder (tests, --quarantine) owns that folder.
    if confirm and not permanent and quarantine is None and q_root is not None:
        result["retention"] = enforce_quarantine_limits(q_root, log_path=log_path,
                                                        dry_run=False)
    return result


def _log_records(log_path: Path | None = None) -> list[dict]:
    log_path = Path(log_path or LOG_NAME)
    try:
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    out = []
    for line in lines:
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(rec, dict):
            out.append(rec)
    return out


def list_quarantine(root: Path | None = None, log_path: Path | None = None) -> list[dict]:
    """Quarantined entries with their original paths (from clean_log.jsonl)."""
    root = Path(root) if root else default_quarantine_root()
    origins: dict[str, dict] = {}
    for rec in _log_records(log_path):
        if rec.get("action") != "quarantined":
            continue
        dest = rec.get("quarantine_dest") or ""
        if dest:
            origins[Path(dest).name] = {"original": rec.get("path", ""), "time": rec.get("time", "")}
    entries: list[dict] = []
    if not root.exists():
        return entries
    try:
        children = list(root.iterdir())
    except OSError:
        return entries
    for p in children:
        meta = origins.get(p.name, {})
        stamp = meta.get("time", "")
        if not stamp:
            try:
                stamp = datetime.fromtimestamp(p.stat().st_mtime, timezone.utc).isoformat()
            except OSError:
                stamp = ""
        entries.append({"name": p.name, "path": str(p), "size": _entry_size(p),
                        "original": meta.get("original", ""), "time": stamp})
    entries.sort(key=lambda e: e["time"], reverse=True)
    return entries


def restore_quarantine(dest: str | Path, log_path: Path | None = None,
                       overwrite: bool = False, root: Path | None = None) -> dict:
    """Move one logged quarantined entry back to its recorded original path.

    `dest` must be the exact full path recorded as `quarantine_dest` (not just a
    file with the same basename) and must resolve inside the quarantine folder.
    The original path is re-checked before anything moves. Overwrite is done by
    renaming the existing target to a backup first and restoring it on error.
    """
    dest = Path(dest)
    log_path = Path(log_path or LOG_NAME)
    try:
        abs_dest = Path(os.path.abspath(dest))
        resolved_dest = dest.resolve(strict=False)
    except OSError as e:
        return {"ok": False, "error": str(e)}
    is_junction = getattr(os.path, "isjunction", None)
    try:
        if dest.is_symlink() or (is_junction is not None and is_junction(dest)):
            return {"ok": False, "error": "refusing to restore a link"}
    except OSError as e:
        return {"ok": False, "error": str(e)}
    record = None
    logged_dest = None
    for rec in reversed(_log_records(log_path)):
        if rec.get("action") != "quarantined":
            continue
        logged = rec.get("quarantine_dest") or ""
        if not logged:
            continue
        try:
            # Exact full logged path only: a same-named file elsewhere is rejected.
            if os.path.normcase(str(Path(os.path.abspath(logged)))) != os.path.normcase(str(abs_dest)):
                continue
            logged_resolved = Path(logged).resolve(strict=False)
            if logged_resolved != resolved_dest:
                continue
            record = rec
            logged_dest = logged_resolved
            break
        except OSError:
            continue
    if record is None or logged_dest is None:
        return {"ok": False, "error": "original path unknown: path does not match a logged quarantine entry"}
    q_root = Path(root).resolve() if root is not None else logged_dest.parent
    try:
        if resolved_dest == q_root or not resolved_dest.is_relative_to(q_root):
            return {"ok": False, "error": "entry is outside the quarantine folder"}
    except ValueError:
        return {"ok": False, "error": "entry is outside the quarantine folder"}
    if not resolved_dest.exists() or resolved_dest == q_root:
        return {"ok": False, "error": f"not found: {dest}"}
    original = str(record.get("path") or "")
    if not original:
        return {"ok": False, "error": "original path unknown (no matching clean_log.jsonl entry)"}
    target = Path(original)
    try:
        resolved_target = target.resolve(strict=False)
    except OSError as e:
        return {"ok": False, "error": str(e)}
    if not target.is_absolute() or str(target).lower().rstrip("\\").endswith(":") \
            or target.parent == target:
        return {"ok": False, "error": f"refusing unsafe original path: {target}"}
    if is_protected_path(resolved_target):
        return {"ok": False, "error": f"refusing protected original path: {target}"}
    try:
        if resolved_target == q_root or resolved_target.is_relative_to(q_root):
            return {"ok": False, "error": f"refusing original path inside quarantine: {target}"}
    except ValueError:
        pass
    if target.exists() and not overwrite:
        return {"ok": False, "error": f"original path already exists: {target}"}
    backup: Path | None = None
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            backup = target.with_name(target.name + ".__storagehelper_restore_backup__")
            n = 2
            while backup.exists():
                backup = target.with_name(f"{target.name}.__storagehelper_restore_backup__{n}")
                n += 1
            target.rename(backup)
        try:
            shutil.move(str(resolved_dest), str(target))
        except OSError:
            # Put the overwritten target back before reporting the failure.
            if backup is not None and backup.exists() and not target.exists():
                try:
                    backup.rename(target)
                except OSError:
                    pass
            raise
        if backup is not None:
            if backup.is_dir() and not backup.is_symlink():
                shutil.rmtree(backup)
            else:
                backup.unlink()
    except OSError as e:
        return {"ok": False, "error": str(e)}
    warning = _log(log_path, {"action": "restored", "path": str(target),
                              "quarantine_dest": str(dest), "bytes": 0, "undo": ""})
    out = {"ok": True, "restored": str(target), "from": str(dest)}
    if warning:
        out["warning"] = warning
    return out


def _entry_size(p: Path) -> int:
    from .scanner import dir_size
    try:
        return p.stat().st_size if p.is_file() else dir_size(p)
    except OSError:
        return 0


def purge_quarantine(entry: str | Path, log_path: Path | None = None,
                     dry_run: bool = True, root: Path | None = None) -> dict:
    """Permanently delete ONE quarantined entry; reports bytes actually removed.

    Only paths inside the quarantine folder are accepted. A failed delete
    reports 0 bytes, never the pre-measured size.
    """
    root = Path(root) if root else default_quarantine_root()
    p = Path(entry)
    if not p.is_absolute():
        p = root / p
    try:
        inside = p.resolve().is_relative_to(root.resolve())
    except OSError:
        inside = False
    if not inside or p.resolve() == root.resolve():
        return {"ok": False, "error": "entry is outside the quarantine folder",
                "path": str(p), "bytes": 0}
    if not p.exists():
        return {"ok": False, "error": f"not found: {p}", "path": str(p), "bytes": 0}
    size = _entry_size(p)
    if dry_run:
        return {"ok": True, "dry_run": True, "path": str(p), "bytes": size, "items": 1}
    try:
        if p.is_dir() and not p.is_symlink():
            shutil.rmtree(p)
        else:
            p.unlink()
    except OSError as e:
        return {"ok": False, "error": str(e), "path": str(p), "bytes": 0}
    warning = _log(Path(log_path or LOG_NAME), {"action": "quarantine_purged", "path": str(p),
                                                "bytes": size, "undo": ""})
    out = {"ok": True, "path": str(p), "bytes": size, "items": 1}
    if warning:
        out["warning"] = warning
    return out


def empty_quarantine(root: Path | None = None, log_path: Path | None = None,
                     dry_run: bool = True) -> dict:
    """Permanently delete every quarantined entry — this is what frees space."""
    root = Path(root) if root else default_quarantine_root()
    entries = list_quarantine(root, log_path)
    total = sum(e["size"] for e in entries)
    if dry_run or not entries:
        return {"ok": True, "dry_run": dry_run, "items": len(entries),
                "bytes": total, "path": str(root)}
    removed = freed = 0
    failed: list[dict] = []
    for e in entries:
        res = purge_quarantine(e["path"], log_path=log_path, dry_run=False, root=root)
        if res["ok"]:
            removed += 1
            freed += res["bytes"]
        else:
            failed.append({"path": e["path"], "error": res.get("error", "failed")})
    warning = _log(Path(log_path or LOG_NAME), {"action": "quarantine_emptied", "path": str(root),
                                                "bytes": freed, "items": removed, "undo": ""})
    out = {"ok": not failed, "items": removed, "bytes": freed, "path": str(root),
           "removed": removed, "failed": failed}
    if warning:
        out["warning"] = warning
    return out


def enforce_quarantine_limits(root: Path | None = None, log_path: Path | None = None,
                              max_age_days: int = QUARANTINE_MAX_AGE_DAYS,
                              max_bytes: int = QUARANTINE_MAX_BYTES,
                              dry_run: bool = False) -> dict:
    """Keep the quarantine bounded: age first, then oldest-first by total size.

    Age is the time the item was moved to quarantine (clean_log.jsonl), falling
    back to the file's timestamp when there is no log record. Purged bytes are
    counted only after the delete succeeds.
    """
    root = Path(root) if root else default_quarantine_root()
    entries = list_quarantine(root, log_path)
    now = datetime.now(timezone.utc)
    expired: set[str] = set()
    if max_age_days and max_age_days > 0:
        for e in entries:
            if not e.get("time"):
                continue
            try:
                when = datetime.fromisoformat(e["time"])
            except ValueError:
                continue
            if when.tzinfo is None:
                when = when.replace(tzinfo=timezone.utc)
            if (now - when).total_seconds() >= max_age_days * 86400:
                expired.add(e["name"])
    planned = [e for e in entries if e["name"] in expired]
    remaining = sum(e["size"] for e in entries) - sum(e["size"] for e in planned)
    if max_bytes and max_bytes > 0 and remaining > max_bytes:
        oldest = sorted((e for e in entries if e["name"] not in expired),
                        key=lambda e: e.get("time") or "")
        for e in oldest:
            if remaining <= max_bytes:
                break
            planned.append(e)
            remaining -= e["size"]
    policy = {"max_age_days": max_age_days, "max_bytes": max_bytes}
    if dry_run:
        return {"ok": True, "dry_run": True, "removed": [e["name"] for e in planned],
                "bytes": sum(e["size"] for e in planned),
                "kept": len(entries) - len(planned), "policy": policy}
    removed: list[str] = []
    failed: list[dict] = []
    freed = 0
    for e in planned:
        res = purge_quarantine(e["path"], log_path=log_path, dry_run=False, root=root)
        if res["ok"]:
            removed.append(e["name"])
            freed += res["bytes"]
        else:
            failed.append({"path": e["path"], "error": res.get("error", "failed")})
    return {"ok": not failed, "removed": removed, "failed": failed, "bytes": freed,
            "kept": len(entries) - len(removed), "policy": policy}
