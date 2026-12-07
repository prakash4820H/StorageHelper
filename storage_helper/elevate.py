"""Retry-only elevation for paths Windows refused with "Access is denied".

The cleaner never widens its safety model: a caller passes paths that already
passed the green / per-category / protected-path checks in `cleaner.clean()`.
This module re-runs the same delete (or quarantine) for exactly those paths in
an administrator copy of this program, after a single UAC prompt, then exits.

No shell string is ever built from a path: the paths and sizes go into a JSON
job file, the command line only carries the job file plus a per-run token, and
the child re-checks protected paths before touching anything.
"""
from __future__ import annotations
import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path
from .cleaner import LOG_NAME, default_quarantine_root, delete_one

SEE_MASK_NOCLOSEPROCESS = 0x00000040
WAIT_TIMEOUT = 0x00000102
ERROR_CANCELLED = 1223
MAX_ELEVATED_PATHS = 50_000
JOB_TTL_SECONDS = 24 * 3600


def _short(exc: BaseException, limit: int = 160) -> str:
    text = " ".join(str(exc).split()) or exc.__class__.__name__
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def default_job_dir() -> Path:
    """Where the parent writes the job/result files (never the project folder)."""
    base = os.environ.get("LOCALAPPDATA") if sys.platform.startswith("win") else None
    if base:
        return Path(base) / "StorageHelper" / "elevate"
    return Path.home() / "StorageHelper-elevate"


def _self_invocation(args: list[str]) -> tuple[str, list[str]]:
    """How to re-run this same program (frozen exe or `python -m storage_helper`)."""
    if getattr(sys, "frozen", False):
        return sys.executable, list(args)
    return sys.executable, ["-m", "storage_helper", *args]


def _self_cwd() -> str:
    if getattr(sys, "frozen", False):
        return str(Path(sys.executable).resolve().parent)
    return str(Path(__file__).resolve().parent.parent)


def _shell_execute_runas(exe: str, argv: list[str], cwd: str,
                         timeout_ms: int = 900_000) -> tuple[bool, int | None, str]:
    """Start `exe` elevated and wait. Returns (launched, exit_code, error).

    A refused UAC prompt is reported as "cancelled", not as a crash.
    """
    if not sys.platform.startswith("win"):
        return False, None, "administrator retry is Windows-only"
    import ctypes
    from ctypes import wintypes

    class SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("fMask", ctypes.c_ulong),
            ("hwnd", wintypes.HWND),
            ("lpVerb", wintypes.LPCWSTR),
            ("lpFile", wintypes.LPCWSTR),
            ("lpParameters", wintypes.LPCWSTR),
            ("lpDirectory", wintypes.LPCWSTR),
            ("nShow", ctypes.c_int),
            ("hInstApp", wintypes.HINSTANCE),
            ("lpIDList", ctypes.c_void_p),
            ("lpClass", wintypes.LPCWSTR),
            ("hkeyClass", wintypes.HKEY),
            ("dwHotKey", wintypes.DWORD),
            ("hIcon", wintypes.HANDLE),
            ("hProcess", wintypes.HANDLE),
        ]

    sei = SHELLEXECUTEINFOW()
    sei.cbSize = ctypes.sizeof(sei)
    sei.fMask = SEE_MASK_NOCLOSEPROCESS
    sei.lpVerb = "runas"
    sei.lpFile = exe
    sei.lpParameters = subprocess.list2cmdline(argv)
    sei.lpDirectory = cwd
    sei.nShow = 1
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(SHELLEXECUTEINFOW)]
    shell32.ShellExecuteExW.restype = wintypes.BOOL
    if not shell32.ShellExecuteExW(ctypes.byref(sei)):
        # GetLastError is not reliable here (it can hold a stale ERROR_CANCELLED);
        # the real SE_ERR_* code lands in hInstApp. 5 = access denied = user said no.
        shell_err = int(sei.hInstApp or 0)
        err = ctypes.get_last_error()
        if shell_err == 5 or (not shell_err and err == ERROR_CANCELLED):
            return False, None, "cancelled at the UAC prompt"
        if shell_err:
            return False, None, f"could not start the administrator process (shell error {shell_err})"
        return False, None, f"could not start the administrator process (error {err})"
    handle = sei.hProcess
    if not handle:
        return True, None, ""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    wait = kernel32.WaitForSingleObject(handle, wintypes.DWORD(timeout_ms))
    code = wintypes.DWORD(0)
    kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
    kernel32.CloseHandle(handle)
    if wait == WAIT_TIMEOUT:
        return True, None, f"the administrator process did not finish within {timeout_ms // 1000} s"
    return True, int(code.value), ""


def _write_result(job: dict, out: dict) -> None:
    target = job.get("result")
    if not target:
        return
    try:
        Path(target).write_text(json.dumps(out), encoding="utf-8")
    except OSError:
        pass


def run_job(job_file: str | Path, token: str = "") -> dict:
    """Child side: delete/quarantine the job's paths, always inside the rails."""
    try:
        job = json.loads(Path(job_file).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "results": [], "error": f"unreadable job file: {_short(exc)}"}
    if token and job.get("token") != token:
        out = {"ok": False, "results": [], "error": "job file did not match the command line"}
        _write_result(job, out)
        return out
    paths = list(job.get("paths") or [])[:MAX_ELEVATED_PATHS]
    q = Path(job["quarantine"]) if job.get("quarantine") else None
    log = Path(job["log"]) if job.get("log") else None
    results = []
    for item in paths:
        results.append(delete_one(item.get("path", ""), quarantine=q, log_path=log,
                                  size=int(item.get("size") or 0)))
    ok = [r for r in results if r.get("ok")]
    out = {"ok": bool(results) and len(ok) == len(results),
           "results": results,
           "quarantine": str(q) if q else "",
           "deleted_bytes": sum(int(r.get("bytes") or 0) for r in ok)}
    _write_result(job, out)
    return out


def _prune(base: Path) -> None:
    """Old job/result files are noise; keep the folder small."""
    cutoff = time.time() - JOB_TTL_SECONDS
    try:
        entries = list(base.iterdir())
    except OSError:
        return
    for p in entries:
        try:
            if p.is_file() and p.stat().st_mtime < cutoff:
                p.unlink()
        except OSError:
            continue


def elevated_delete(paths, *, permanent: bool = False, quarantine: Path | None = None,
                    log_path: Path | str | None = None, runner=None,
                    timeout: int = 900, job_dir: Path | None = None) -> dict:
    """Remove exactly `paths` through one UAC prompt.

    `paths` entries are paths or `{"path", "size"}` dicts (sizes only for the
    undo log). `runner` is injectable for tests: (exe, argv, cwd, timeout_ms)
    -> (launched, exit_code, error). Returns `{ok, results, cancelled, message}`
    plus `quarantine`/`deleted_bytes` from the child.
    """
    items = []
    for entry in paths:
        if isinstance(entry, dict):
            items.append({"path": str(entry.get("path", "")),
                          "size": int(entry.get("size") or 0)})
        else:
            items.append({"path": str(entry), "size": 0})
    items = [i for i in items if i["path"]]
    if not items:
        return {"ok": True, "results": [], "cancelled": False, "message": "nothing to do"}
    if not sys.platform.startswith("win") and runner is None:
        return {"ok": False, "results": [], "cancelled": False,
                "message": "administrator retry is Windows-only"}
    q = None if permanent else (Path(quarantine) if quarantine else default_quarantine_root())
    base = Path(job_dir) if job_dir else default_job_dir()
    try:
        base.mkdir(parents=True, exist_ok=True)
        _prune(base)
    except OSError as exc:
        return {"ok": False, "results": [], "cancelled": False,
                "message": f"cannot prepare the elevation folder: {_short(exc)}"}
    stamp = f"{os.getpid()}-{int(time.time() * 1000)}"
    job_file = base / f"job-{stamp}.json"
    result_file = base / f"result-{stamp}.json"
    token = secrets.token_hex(16)
    job = {"token": token, "paths": items,
           "quarantine": str(q) if q else "",
           "log": str(Path(log_path or LOG_NAME).resolve()),
           "result": str(result_file)}
    try:
        job_file.write_text(json.dumps(job), encoding="utf-8")
    except OSError as exc:
        return {"ok": False, "results": [], "cancelled": False,
                "message": f"cannot write the elevation job: {_short(exc)}"}
    exe, argv = _self_invocation(["elevated-delete", str(job_file), token])
    launcher = runner or _shell_execute_runas
    try:
        launched, code, error = launcher(exe, argv, _self_cwd(), timeout * 1000)
    except Exception as exc:  # a launch helper must never crash the caller
        launched, code, error = False, None, _short(exc)
    if not launched:
        message = error or "the administrator process did not start"
        return {"ok": False, "results": [], "cancelled": "cancel" in message.lower(),
                "message": message}
    try:
        out = json.loads(result_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        code_s = "unknown" if code is None else str(code)
        return {"ok": False, "results": [], "cancelled": False,
                "message": f"the administrator process finished (code {code_s}) "
                           "without reporting a result"}
    out.setdefault("cancelled", False)
    out.setdefault("results", [])
    if error:
        out["message"] = error
    if out.get("ok") and not error:
        for p in (job_file, result_file):
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass
    return out


def _brief_error(err: str, path: str) -> str:
    """Windows repeats the path inside the error; show it once, in human words."""
    low = err.lower()
    if "used by another process" in low:
        return "in use by another program — close it and rescan"
    if path:
        idx = err.find(path)
        if idx > 0:
            err = err[:idx].rstrip(" :'\"")
    return err or "failed"


def format_elevated(res: dict, fmt) -> list[str]:
    """Short human lines for a CLI/GUI summary; `fmt` is fmt_size."""
    if res.get("cancelled"):
        return ["Elevated retry cancelled at the UAC prompt — nothing was deleted."]
    results = res.get("results") or []
    ok = [r for r in results if r.get("ok")]
    lines = []
    if ok:
        moved = res.get("quarantine")
        lines.append(f"Removed {len(ok)} item(s), {fmt(sum(int(r.get('bytes') or 0) for r in ok))} "
                     + (f"moved to {moved}." if moved else "permanently freed."))
    failed = [r for r in results if not r.get("ok")]
    if failed:
        lines.append(f"{len(failed)} item(s) still refused:")
        for r in failed[:8]:
            path = str(r.get("path") or "")
            err = _brief_error(str(r.get("error") or r.get("why") or "failed"), path)
            lines.append(f"  {path}: {err}")
    if not results:
        lines.append(res.get("message") or "The elevated retry did not run.")
    return lines
