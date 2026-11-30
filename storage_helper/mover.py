"""Phase 3: app mover. Reinstall-first, junction fallback, with rollback.

Order of preference (plan spec):
  blocked    -> Windows/drivers/security/Office/licensed engineering software
  store-move -> UWP/Store apps: guide built-in Windows Move
  reinstall  -> uninstall + reinstall to target drive (cleanest, automated only
                via guided steps — the tool never auto-uninstalls)
  junction   -> copy + mklink /J, launch-verified, rolled back on failure
"""
from __future__ import annotations
import shutil
import subprocess
import sys
import time
from pathlib import Path
from .models import InstalledApp, is_blocklisted, is_system_path, is_store_path


def detect_launcher(app: InstalledApp) -> str | None:
    loc = (app.install_location or "").lower().replace("/", "\\")
    if "steamapps" in loc or "steam" in loc:
        return "steam"
    if "epic games" in loc or app.source == "epic":
        return "epic"
    return None


def launcher_move_plan(app: InstalledApp, target: str) -> dict | None:
    """Manifest-aware guided move for Steam/Epic (Reddit: move the manifest too)."""
    launcher = detect_launcher(app)
    if launcher is None:
        return None
    loc = Path(app.install_location.strip('"'))
    if launcher == "steam":
        steamapps = loc.parent.parent if loc.parent.name == "common" else loc.parent
        acfs = sorted(steamapps.glob("appmanifest_*.acf")) if steamapps.exists() else []
        matched = [a for a in acfs if app.name.lower().split()[0] in a.name.lower()
                   or app.name.lower() in a.read_text(errors="ignore").lower()[:2000]] if acfs else []
        return {"app": app.name, "strategy": "launcher-move", "launcher": "steam",
                "steps": [
                    f"In Steam: Settings > Storage > Add drive ({target})",
                    f"Move '{app.name}' via Steam's own Move (keeps appmanifest files with the game)",
                    "If moving by hand: copy the game folder AND its appmanifest_*.acf, or Steam redownloads it",
                    "Verify the game launches from the new library."],
                "manifest_files": [str(a) for a in matched],
                "warning": "Hand-moving without the .acf makes Steam re-download the game."}
    epic_manifests = Path(r"C:\ProgramData\Epic\EpicGamesLauncher\Data\Manifests")
    items = sorted(epic_manifests.glob("*.item")) if epic_manifests.exists() else []
    matched = [i for i in items if app.name.lower().split()[0] in i.read_text(errors="ignore").lower()[:2000]]
    return {"app": app.name, "strategy": "launcher-move", "launcher": "epic",
            "steps": [
                f"Move the game folder to {target}",
                "Edit the game's .item manifest: rewrite InstallLocation/ManifestLocation to the new path",
                "Restart Epic Games Launcher and verify the game launches."],
            "manifest_files": [str(i) for i in matched],
            "warning": "Without the .item rewrite, Epic thinks the game is missing."}


def remove_junction(path: str | Path) -> dict:
    """One-click: remove a junction created by a move (target data is kept)."""
    p = Path(path)
    try:
        if p.is_symlink():
            p.unlink()
            return {"ok": True, "removed": str(p), "note": "junction removed, moved data kept"}
        return {"ok": False, "error": "not a junction/symlink"}
    except OSError as e:
        return {"ok": False, "error": str(e)}


def move_strategy(app: InstalledApp) -> str:
    if app.is_store_app or is_store_path(app.install_location):
        return "store-move"
    if is_blocklisted(app):
        return "blocked"
    if is_system_path(app.install_location):
        return "blocked"
    if detect_launcher(app):
        return "launcher-move"   # launcher's own move beats generic junction
    if app.uninstall_string:            # installer method available -> reinstall first
        return "reinstall"
    if not app.install_location or not Path(app.install_location).exists():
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


def find_main_exe(folder: Path) -> Path | None:
    """Largest .exe in the folder root (the likely launcher), or None."""
    try:
        exes = [p for p in folder.iterdir() if p.is_file() and p.suffix.lower() == ".exe"]
    except OSError:
        return None
    if not exes:
        return None
    return max(exes, key=lambda p: p.stat().st_size if p.exists() else 0)


def _default_launcher(exe: Path, wait: float = 3.0):
    proc = subprocess.Popen([str(exe)], cwd=str(exe.parent))
    time.sleep(wait)
    alive = proc.poll() is None
    if alive:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    return alive


def junction_move(app: InstalledApp, target_drive: str, dry_run: bool = False,
                  _runner=subprocess.run, _launcher=None) -> dict:
    """Copy to target drive, junction the original, launch-verify, else roll back."""
    if move_strategy(app) == "blocked":
        return {"ok": False, "error": "blocked: use reinstall for this app"}
    if move_strategy(app) == "store-move":
        return {"ok": False, "error": "store app — use Settings > Apps > Move",
                "guidance": store_move_guidance(app)}
    src = Path(app.install_location.strip('"'))
    if not src.exists():
        return {"ok": False, "error": "install location not found"}
    dest_root = Path(target_drive)
    # Reject same-drive "moves"
    try:
        same_drive = dest_root.resolve().drive.lower() == src.resolve().drive.lower()
        same_place = str(dest_root).lower().rstrip("\\") == str(src.parent).lower()
        if same_drive and same_place:
            return {"ok": False, "error": "target is the same location"}
    except OSError:
        pass
    dest = dest_root / src.name
    backup = src.with_name(src.name + ".__storagehelper_backup__")
    if is_system_path(src):
        return {"ok": False, "error": "system path — use reinstall instead"}
    if dry_run:
        return {"ok": True, "dry_run": True, "from": str(src), "to": str(dest),
                "strategy": "junction",
                "note": "would copy, junction, launch-verify, then delete backup"}
    try:
        dest_root.mkdir(parents=True, exist_ok=True)
        if dest.exists():
            return {"ok": False, "error": f"destination already exists: {dest}"}
        shutil.copytree(src, dest)
        src.rename(backup)
        r = _runner(["cmd.exe", "/c", "mklink", "/J", str(src), str(dest)],
                    capture_output=True, timeout=60)
        if r.returncode != 0:
            raise RuntimeError(f"mklink failed: {r.stderr!r}")
        if not (src.exists() and any(src.iterdir())):
            raise RuntimeError("junction verification failed")
        # Launch verification (skipped gracefully if no exe found)
        exe = find_main_exe(src)
        if exe is not None:
            launcher = _launcher or _default_launcher
            if not launcher(exe):
                raise RuntimeError(f"launch verification failed for {exe.name}")
        shutil.rmtree(backup, ignore_errors=True)
        return {"ok": True, "from": str(src), "to": str(dest), "strategy": "junction",
                "verified_exe": str(exe) if exe else ""}
    except Exception as e:
        try:
            if src.exists() and not backup.exists():
                # junction (or partial) at src — remove link only, not target
                if src.is_symlink():
                    src.unlink()
        except OSError:
            pass
        try:
            if backup.exists() and not src.exists():
                backup.rename(src)
        except OSError:
            pass
        return {"ok": False, "error": str(e), "rolled_back": True}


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
    if strat == "reinstall":
        return reinstall_guidance(app, target)
    return {"app": app.name, "strategy": strat,
            "steps": [f"Copy {app.install_location} to {target or '<target>'}",
                      "Replace original with a junction, launch-verify, roll back on failure."],
            "warning": "Junctions can break app updates/uninstallers. Remove with `move --remove-junction <path>`."}
