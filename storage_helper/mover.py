"""Phase 3: app mover. Reinstall-first, junction fallback, with rollback.

Order of preference (plan spec):
  blocked    -> Windows/drivers/security/Office/licensed engineering software
  store-move -> UWP/Store apps: guide built-in Windows Move
  reinstall  -> uninstall + reinstall to target drive (cleanest, automated only
                via guided steps — the tool never auto-uninstalls)
  manual     -> looks like a project/source folder, not an installed app
  junction   -> copy + mklink /J, launch-verified, rolled back on failure

Junction moves are guarded by a free-space preflight, a running-process check,
a copy that can report progress/cancel, and byte/file-count verification.
"""
from __future__ import annotations
import hashlib
import os
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path
from .models import (InstalledApp, fmt_size, is_blocklisted, is_system_path,
                     is_store_path, looks_like_project)
from .scanner import dir_size, dir_size_detailed

NON_LAUNCHER_HINTS = ("unins", "uninstall", "setup", "update", "install",
                      "helper", "crash", "report", "redist", "vcredist", "dxsetup",
                      "console")


def detect_launcher(app: InstalledApp) -> str | None:
    loc = (app.install_location or "").lower().replace("/", "\\")
    if "steamapps" in loc or "steam" in loc:
        return "steam"
    if "epic games" in loc or app.source == "epic":
        return "epic"
    return None


def _read_text_safe(path: Path, limit: int = 2000) -> str:
    try:
        return path.read_text(errors="ignore")[:limit].lower()
    except OSError:
        return ""


def launcher_move_plan(app: InstalledApp, target: str) -> dict | None:
    """Manifest-aware guided move for Steam/Epic (Reddit: move the manifest too)."""
    launcher = detect_launcher(app)
    if launcher is None:
        return None
    loc = Path(app.install_location.strip('"'))
    if launcher == "steam":
        steamapps = loc.parent.parent if loc.parent.name == "common" else loc.parent
        try:
            acfs = sorted(steamapps.glob("appmanifest_*.acf")) if steamapps.exists() else []
        except OSError:
            acfs = []
        first = app.name.lower().split()[0] if app.name.split() else ""
        matched = [a for a in acfs
                   if first and (first in a.name.lower() or app.name.lower() in _read_text_safe(a))]
        return {"app": app.name, "strategy": "launcher-move", "launcher": "steam",
                "steps": [
                    f"In Steam: Settings > Storage > Add drive ({target})",
                    f"Move '{app.name}' via Steam's own Move (keeps appmanifest files with the game)",
                    "If moving by hand: copy the game folder AND its appmanifest_*.acf, or Steam redownloads it",
                    "Verify the game launches from the new library."],
                "manifest_files": [str(a) for a in matched],
                "warning": "Hand-moving without the .acf makes Steam re-download the game."}
    epic_manifests = Path(r"C:\ProgramData\Epic\EpicGamesLauncher\Data\Manifests")
    try:
        items = sorted(epic_manifests.glob("*.item")) if epic_manifests.exists() else []
    except OSError:
        items = []
    first = app.name.lower().split()[0] if app.name.split() else ""
    matched = [i for i in items if first and first in _read_text_safe(i)]
    return {"app": app.name, "strategy": "launcher-move", "launcher": "epic",
            "steps": [
                f"Move the game folder to {target}",
                "Edit the game's .item manifest: rewrite InstallLocation/ManifestLocation to the new path",
                "Restart Epic Games Launcher and verify the game launches."],
            "manifest_files": [str(i) for i in matched],
            "warning": "Without the .item rewrite, Epic thinks the game is missing."}


def _is_link_dir(p: Path) -> bool:
    """True for symlinks *and* NTFS junctions (Path.is_symlink misses junctions)."""
    try:
        if p.is_symlink():
            return True
        is_junction = getattr(os.path, "isjunction", None)
        if is_junction is not None:
            return bool(is_junction(p))
        attrs = getattr(p.stat(follow_symlinks=False), "st_file_attributes", 0)
        return bool(attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)) and p.is_dir()
    except OSError:
        return False


def _remove_dir_link(p: Path) -> None:
    """Delete a junction/symlink without touching the directory it points to."""
    try:
        os.rmdir(p)            # RemoveDirectoryW drops a directory junction/link only
    except OSError:
        p.unlink()


def remove_junction(path: str | Path) -> dict:
    """One-click: remove a junction created by a move (target data is kept)."""
    p = Path(path)
    try:
        if not _is_link_dir(p):
            return {"ok": False, "error": "not a junction/symlink"}
        _remove_dir_link(p)
        return {"ok": True, "removed": str(p), "note": "junction removed, moved data kept"}
    except OSError as e:
        return {"ok": False, "error": str(e)}


def move_strategy(app: InstalledApp) -> str:
    if app.is_store_app or is_store_path(app.install_location):
        return "store-move"
    if is_blocklisted(app):
        return "blocked"
    if is_system_path(app.install_location):
        return "blocked"
    if not app.install_location:
        return "reinstall"
    if detect_launcher(app):
        return "launcher-move"   # launcher's own move beats generic junction
    if app.uninstall_string:            # installer method available -> reinstall first
        return "reinstall"
    if looks_like_project(app.install_location):
        # A repo/source tree is not an installed app; never junction it.
        return "manual"
    if not Path(app.install_location).exists():
        return "reinstall"
    return "junction"


def store_move_guidance(app: InstalledApp) -> dict:
    return {
        "app": app.name, "strategy": "store-move",
        "steps": [
            "Open Settings → Apps → Installed apps",
            f"Find '{app.name}', click ⋯ → Move",
            "Choose the target drive and confirm.",
            "Windows moves Store apps safely — no junction needed.",
        ],
    }


def reinstall_guidance(app: InstalledApp, target: str = "") -> dict:
    return {
        "app": app.name, "strategy": "reinstall",
        "uninstall": app.uninstall_string or "(use Settings > Apps)",
        "steps": [
            f"Uninstall '{app.name}' (or run: {app.uninstall_string})",
            "Download the installer from the official site",
            f"During setup, choose {target or 'the target drive'} as install location",
            "Verify the app launches and your settings/data are intact",
        ],
    }


def manual_guidance(app: InstalledApp, target: str = "") -> dict:
    return {
        "app": app.name, "strategy": "manual",
        "steps": [
            "This folder looks like a project/source tree, not an installed app.",
            "StorageHelper will not junction it — copy or move it yourself if you want.",
            f"Target: {target or 'choose a drive'}",
            "Keep a backup; tools, backups and updaters may not follow links.",
        ],
        "warning": "Moving a source tree by junction can break builds and version control.",
    }


def _name_key(text: str) -> str:
    return "".join(ch for ch in (text or "").lower() if ch.isalnum())


def find_main_exe(folder: Path, app_name: str = "") -> Path | None:
    """Best-guess launcher, by NAME match — never "the biggest binary".

    Ranking: a file whose name matches the folder or app name wins; a single
    remaining candidate is used; when several unrelated binaries are present we
    return None and launch verification is skipped rather than misjudging an
    app by starting an updater/helper.
    """
    try:
        exes = [p for p in folder.iterdir() if p.is_file() and p.suffix.lower() == ".exe"
                and not any(h in p.name.lower() for h in NON_LAUNCHER_HINTS)]
    except OSError:
        return None
    if not exes:
        return None
    keys = {_name_key(folder.name), _name_key(app_name)} - {""}
    matches = [p for p in exes
               if any(k == _name_key(p.stem) or k in _name_key(p.stem) for k in keys)]
    if matches:
        return max(matches, key=lambda p: p.stat().st_size)
    if len(exes) == 1:
        return exes[0]
    return None


def _default_launcher(exe: Path, wait: float = 8.0, probe=None) -> bool:
    """True when the exe starts and keeps running, or starts something that does.

    A launcher that forks a child and exits (often with a non-zero code) counts
    as success when a process from the folder is still alive; a binary that
    exits non-zero without leaving anything running is reported as not starting.
    """
    cmd = [str(exe)]
    if exe.suffix.lower() in (".cmd", ".bat"):
        cmd = ["cmd.exe", "/c", str(exe)]
    try:
        proc = subprocess.Popen(cmd, cwd=str(exe.parent))
    except OSError:
        return False
    deadline = time.time() + max(0.0, wait)
    while time.time() < deadline and proc.poll() is None:
        time.sleep(0.2)
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        return True
    probe = probe or _probe_running_processes
    # Exit code 0 alone is not proof of launch: a stub/updater can exit cleanly.
    # Require a process from the app folder to still be running.
    return bool(probe(exe.parent))


def _drive_key(path: Path) -> str:
    """Volume identity for the same-drive check (`c:`, `d:` …)."""
    try:
        return Path(path).resolve().drive.lower()
    except OSError:
        return ""


def _target_root(target: str | Path) -> Path:
    """'D:', 'D:\\', 'D:/Apps' -> a real absolute path with a drive.

    Empty, relative and drive-relative ('D:App') targets are rejected.
    """
    raw = str(target or "").strip().strip('"')
    if not raw:
        raise ValueError("no target drive given")
    if len(raw) == 2 and raw[1] == ":":
        raw += "\\"
    p = Path(raw)
    if len(p.drive) != 2 or p.drive[1] != ":" or not p.is_absolute():
        raise ValueError(f"target must be an absolute path with a drive (e.g. D: or D:\\Apps): {target}")
    if p.exists() and p.is_file():
        raise ValueError(f"target is a file, not a folder: {target}")
    return p


def _free_bytes(path: Path) -> int:
    p = path
    while not p.exists() and p != p.parent:
        p = p.parent
    try:
        return shutil.disk_usage(p).free
    except OSError:
        return 0


def _probe_running_processes(root: Path) -> list[str]:
    """Best-effort: paths of processes already running from inside `root`."""
    if not sys.platform.startswith("win"):
        return []
    # A trailing separator gives a real folder boundary: C:\App2 must not match C:\App.
    esc = str(root).rstrip("\\/") + "\\"
    esc = esc.replace("'", "''")
    script = ("(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and "
              f"$_.Path.StartsWith('{esc}', [StringComparison]::OrdinalIgnoreCase) }} | "
              "Select-Object -First 3 -ExpandProperty Path)")
    try:
        r = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, text=True, timeout=20,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        return []
    return [line.strip() for line in (r.stdout or "").splitlines() if line.strip()]


def _walk_error(exc: OSError) -> None:
    """os.walk callback: an unreadable folder must fail the job, not be skipped."""
    raise exc


def _copy_link(sp: Path, dp: Path) -> None:
    """Recreate a file or folder link; failure is an error, never silent."""
    try:
        target = os.readlink(sp)
        if _is_link_dir(sp):
            try:
                dp.symlink_to(target, target_is_directory=True)
            except OSError:
                # Junctions can be recreated by the Win32 helper without a privilege.
                import _winapi
                link_target = (sp.parent / target).resolve() if not Path(target).is_absolute() else Path(target)
                _winapi.CreateJunction(str(link_target), str(dp))
        else:
            dp.symlink_to(target)
    except OSError as exc:
        raise RuntimeError(f"could not copy link {sp}: {exc}") from exc


def _copy_tree(src: Path, dest: Path, progress=None, cancel=None,
               total: int | None = None) -> tuple[int, int]:
    """Copy src -> dest (new dir), recreating links and failing on unreadable dirs."""
    total_bytes = max(1, total or dir_size(src))
    done = files = 0
    dest.mkdir(parents=True, exist_ok=True)
    for root, dirs, filenames in os.walk(src, onerror=_walk_error):
        rel = Path(root).relative_to(src)
        target_root = dest / rel if rel.parts else dest
        target_root.mkdir(parents=True, exist_ok=True)
        # Recreate folder links verbatim, but never walk into them (loops).
        walk_dirs = []
        for d in dirs:
            sp_dir = Path(root) / d
            if _is_link_dir(sp_dir):
                _copy_link(sp_dir, target_root / d)
            else:
                walk_dirs.append(d)
        dirs[:] = walk_dirs
        for name in filenames:
            sp = Path(root) / name
            dp = target_root / name
            if sp.is_symlink() or _is_link_dir(sp):
                _copy_link(sp, dp)
                continue
            shutil.copy2(sp, dp)
            files += 1
            done += sp.stat().st_size
            if cancel is not None and cancel():
                raise RuntimeError("move cancelled by user")
            if progress is not None and files % 25 == 0:
                progress(done, total_bytes)
    if progress is not None:
        progress(done, total_bytes)
    return files, done


def _file_digest(path: Path) -> str | None:
    h = hashlib.blake2b(digest_size=32)
    try:
        with open(path, "rb") as fh:
            while chunk := fh.read(1024 * 1024):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def _verify_tree(src: Path, dest: Path) -> tuple[bool, str]:
    """Byte-for-byte comparison of regular files; links must also exist in dest."""
    if not dest.is_dir():
        return False, f"destination folder missing: {dest}"
    count = links = 0
    errors: list[OSError] = []

    def _onerror(exc: OSError) -> None:
        errors.append(exc)

    for root, dirs, filenames in os.walk(src, onerror=_onerror):
        rel = Path(root).relative_to(src)
        walk_dirs = []
        for d in dirs:
            sp_dir = Path(root) / d
            if _is_link_dir(sp_dir):
                dp_dir = dest / rel / d
                if not (_is_link_dir(dp_dir) and dp_dir.exists()):
                    return False, f"link mismatch: {sp_dir}"
                links += 1
            else:
                walk_dirs.append(d)
        dirs[:] = walk_dirs
        for name in filenames:
            sp = Path(root) / name
            dp = (dest / rel / name) if rel.parts else (dest / name)
            if sp.is_symlink() or _is_link_dir(sp):
                if not (dp.is_symlink() or _is_link_dir(dp)):
                    return False, f"link mismatch: {sp}"
                try:
                    if sp.is_symlink() and dp.is_symlink() and os.readlink(sp) != os.readlink(dp):
                        return False, f"link target mismatch: {sp}"
                except OSError as e:
                    return False, f"unreadable link during verification: {sp} ({e})"
                links += 1
                continue
            count += 1
            try:
                if not dp.is_file() or dp.stat().st_size != sp.stat().st_size:
                    return False, f"size/file mismatch: {sp}"
                if _file_digest(sp) != _file_digest(dp):
                    return False, f"content mismatch: {sp}"
            except OSError as e:
                return False, f"unreadable during verification: {sp} ({e})"
    if errors:
        return False, f"unreadable folder during verification: {errors[0]}"
    detail = f"{count} files byte-identical"
    if links:
        detail += f", {links} links verified"
    return True, detail


def _create_junction(link: Path, target: Path, runner) -> None:
    """Create an NTFS junction without a cmd.exe shell string.

    The production path uses the Win32 helper directly, so path metacharacters
    (`&`, `|`, `(`, `)`, `^`, `%`) can never reach a command interpreter.
    An injected runner is still used by tests that simulate creation failure.
    """
    if runner is not subprocess.run:
        r = runner(["mklink", "/J", str(link), str(target)],
                   capture_output=True, timeout=60)
        if r.returncode != 0:
            err = r.stderr
            if isinstance(err, bytes):
                err = err.decode("utf-8", errors="replace")
            raise RuntimeError(f"junction creation failed: {str(err or '').strip() or 'unknown error'}")
        return
    try:
        import _winapi
        _winapi.CreateJunction(str(target), str(link))
        return
    except (ImportError, AttributeError):
        pass
    except OSError as exc:
        raise RuntimeError(f"junction creation failed: {exc}") from exc
    try:
        os.symlink(str(target), str(link), target_is_directory=True)
    except OSError as exc:
        raise RuntimeError(f"junction creation failed: {exc}") from exc


def junction_move(app: InstalledApp, target_drive: str, dry_run: bool = False,
                  _runner=subprocess.run, _launcher=None, _process_probe=None,
                  progress=None, cancel=None) -> dict:
    """Copy to target drive, junction the original, verify, else roll back.

    Preflight touches nothing: blocked/Store/project folders, a target on the
    same drive (no space would be freed), insufficient free space, a running
    process, an existing destination or backup. The copy reports progress and
    can be cancelled; a cancelled/failed copy is removed, the finished copy is
    verified byte for byte, and any later failure removes the junction and
    restores the original folder.
    """
    strat = move_strategy(app)
    if strat == "blocked":
        return {"ok": False, "error": "blocked: use reinstall for this app"}
    if strat == "store-move":
        return {"ok": False, "error": "store app — use Settings > Apps > Move",
                "guidance": store_move_guidance(app)}
    if strat == "manual":
        return {"ok": False, "error": "looks like a project/source folder — move it yourself",
                "guidance": manual_guidance(app, target_drive)}
    src = Path(app.install_location.strip('"'))
    if not src.exists():
        return {"ok": False, "error": "install location not found"}
    if src.parent == src:
        return {"ok": False, "error": "refusing to move a drive root"}
    try:
        dest_root = _target_root(target_drive)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    same_drive = bool(_drive_key(src)) and _drive_key(src) == _drive_key(dest_root)
    same_place = str(dest_root).lower().rstrip("\\") == str(src.parent).lower().rstrip("\\")
    if same_place:
        return {"ok": False, "error": "target is the same location"}
    if same_drive:
        return {"ok": False, "error": "target is on the same drive as the source — a junction "
                                      "there frees no space; choose another drive"}
    dest = dest_root / src.name
    if dest.is_relative_to(src):
        return {"ok": False, "error": "target is inside the app folder"}
    backup = src.with_name(src.name + ".__storagehelper_backup__")
    if backup.exists():
        return {"ok": False, "error": f"a previous backup exists: {backup} — restore or remove it first"}
    if dest.exists():
        return {"ok": False, "error": f"destination already exists: {dest}"}
    warnings: list[str] = []
    if dry_run:
        out = {"ok": True, "dry_run": True, "from": str(src), "to": str(dest),
               "strategy": "junction",
               "note": "would check free space/processes, copy, junction, verify, then delete backup"}
        if warnings:
            out["warning"] = "; ".join(warnings)
        return out

    src_size, _saved, _src_files = dir_size_detailed(src, limit_files=10_000_000)
    needed = max(src_size, app.size_bytes or 0)
    free = _free_bytes(dest_root)
    margin = max(64 * 1024 * 1024, needed // 50)
    if needed + margin > free:
        return {"ok": False, "needed": needed, "free": free,
                "error": f"not enough free space on {_drive_key(dest_root) or target_drive}: "
                         f"need {fmt_size(needed + margin)}, free {fmt_size(free)}"}
    probe = _process_probe or _probe_running_processes
    running = probe(src)
    if running:
        return {"ok": False, "error": "close the app first — still running: " + ", ".join(running[:3])}

    dest_created = root_created = False
    if not dest_root.exists():
        try:
            dest_root.mkdir(parents=True)
            root_created = True
        except OSError as e:
            return {"ok": False, "error": f"cannot create target folder {dest_root}: {e}"}
    try:
        dest_created = True
        files, copied = _copy_tree(src, dest, progress=progress, cancel=cancel, total=src_size)
        verified, detail = _verify_tree(src, dest)
        if not verified:
            raise RuntimeError(f"copy verification failed: {detail}")
        src.rename(backup)
        _create_junction(src, dest, _runner)
        if not (_is_link_dir(src) and src.exists() and any(src.iterdir())):
            raise RuntimeError("junction verification failed")
        exe = find_main_exe(src, app.name)
        launch_verified = False
        if exe is not None:
            started = _launcher(exe) if _launcher is not None else \
                _default_launcher(exe, probe=probe)
            if not started:
                raise RuntimeError(f"launch verification failed for {exe.name}")
            launch_verified = True
        else:
            warnings.append("no main executable found — launch was not verified")
        backup_size = dir_size(backup)
        backup_removed = True
        try:
            shutil.rmtree(backup)
        except OSError as exc:
            backup_removed = False
            warnings.append(f"backup kept at {backup} — delete it to free the space ({exc})")
        result = {"ok": True, "from": str(src), "to": str(dest), "strategy": "junction",
                  "verified_exe": str(exe) if exe else "", "launch_verified": launch_verified,
                  "files_copied": files,
                  "bytes_copied": copied, "copy_check": detail,
                  "freed_bytes": backup_size if backup_removed else 0}
        if warnings:
            result["warning"] = "; ".join(warnings)
        if not backup_removed:
            result["backup"] = str(backup)
            result["note"] = f"backup kept at {backup} — remove it to free space"
        return result
    except Exception as e:
        problems = _rollback_move(src, dest, backup, dest_root, dest_created, root_created)
        restored = src.exists() and not _is_link_dir(src)
        out = {"ok": False, "error": str(e), "rolled_back": restored}
        if problems:
            out["warning"] = "; ".join(problems)
        if backup.exists():
            out["backup"] = str(backup)
        return out


def _rollback_move(src: Path, dest: Path, backup: Path, dest_root: Path,
                   dest_created: bool, root_created: bool) -> list[str]:
    """Undo in the safest order: drop the link, remove the partial copy, restore.

    Returns human-readable problems; nothing is swallowed with ignore_errors.
    """
    problems: list[str] = []
    try:
        if src.exists() and _is_link_dir(src):
            _remove_dir_link(src)
    except OSError as exc:
        problems.append(f"could not remove junction at {src}: {exc}")
    if dest_created and dest.exists():
        try:
            shutil.rmtree(dest)
        except OSError as exc:
            problems.append(f"partial copy left at {dest}: {exc}")
    try:
        if backup.exists() and not src.exists():
            backup.rename(src)
        elif backup.exists():
            problems.append(f"backup kept at {backup}")
    except OSError as exc:
        problems.append(f"could not restore {backup} to {src}: {exc}")
    if root_created and dest_root.exists():
        try:
            dest_root.rmdir()  # only succeeds when the partial copy is really gone
        except OSError:
            pass
    return problems


def plan_move(app: InstalledApp, target: str = "", ai_plan: dict | None = None) -> dict:
    """Full plan for an app: strategy + steps, never auto-executes anything.
    `ai_plan` (from Phase 4) is advisory only — strategy stays code-resolved."""
    strat = move_strategy(app)
    if ai_plan is not None:
        base = plan_move(app, target)  # code-resolved plan
        base["ai_plan"] = ai_plan
        if ai_plan.get("strategy") == "blocked" or ai_plan.get("rejected"):
            base["ai_note"] = "AI plan rejected/overridden by code safety checks"
        else:
            base["ai_note"] = "AI advice attached — code strategy above still applies"
        return base
    if strat == "blocked":
        return {"app": app.name, "strategy": strat, "error":
                "hard-blocked (Windows/driver/security/Office/licensed engineering) — reinstall only",
                "guidance": reinstall_guidance(app, target)}
    if strat == "store-move":
        return store_move_guidance(app)
    if strat == "launcher-move":
        return launcher_move_plan(app, target) or {"app": app.name, "strategy": strat, "steps": []}
    if strat == "manual":
        return manual_guidance(app, target)
    if strat == "reinstall":
        return reinstall_guidance(app, target)
    return {"app": app.name, "strategy": strat,
            "steps": [f"Copy {app.install_location} to {target or '<target>'}",
                      "Replace original with a junction, launch-verify, roll back on failure."],
            "warning": "Junctions can break app updates/uninstallers. Remove with `move --remove-junction <path>`."}
