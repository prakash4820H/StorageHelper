"""Data models for StorageHelper."""
from __future__ import annotations
import os
from dataclasses import dataclass
from enum import Enum
from pathlib import Path


class Risk(Enum):
    GREEN = "green"    # safe to delete
    YELLOW = "yellow"  # review first
    RED = "red"        # never touch


@dataclass
class InstalledApp:
    name: str
    version: str = ""
    publisher: str = ""
    install_location: str = ""
    uninstall_string: str = ""
    size_bytes: int = 0
    last_used: str = ""          # ISO date or empty if unknown
    is_store_app: bool = False
    source: str = ""             # registry | folder | steam | epic | root

    @property
    def drive(self) -> str:
        loc = (self.install_location or "").strip('"').replace("/", "\\")
        if len(loc) >= 2 and loc[1] == ":":
            return loc[0].upper() + ":"
        return "?"

    @property
    def movable(self) -> bool:
        return not is_blocklisted(self)


@dataclass
class Finding:
    category: str
    path: str
    size_bytes: int
    risk: Risk
    reason: str
    rel_path: str = ""           # relative path inside category root, if any
    item_count: int = 1          # files inside (Recycle Bins are one aggregated row)
    allocated_bytes: int = 0     # bytes on disk; 0 means same as size_bytes

    @property
    def size_mb(self) -> float:
        return self.size_bytes / (1024 * 1024)

    @property
    def on_disk_bytes(self) -> int:
        """Allocated size when known, otherwise the logical size."""
        return self.allocated_bytes or self.size_bytes


# Apps that must never be moved/deleted by this tool (drivers, security, OS,
# licensed engineering software — reinstall is the only safe option).
BLOCKLIST_KEYWORDS = (
    "windows", "microsoft visual c++", "office", "defender",
    "antivirus", "nvidia", "amd", "intel", "realtek", "broadcom",
    "qualcomm", "driver", "firmware", "bios", "kernel",
    "mcafee", "norton", "kaspersky", "bitdefender", "avast",
    "solidworks", "autocad", "ansys", "matlab", "altium", "creo",
    "inventor", "revit", "labview", "catia", "abaqus", "nx ",
    "adobe", "vmware", "virtualbox", "hyper-v",
)

# Path prefixes (any drive) the cleaner/mover can NEVER touch.
PROTECTED_PREFIXES = (
    r"c:\windows", r"c:\program files\windows", r"c:\programdata\microsoft",
)
PROTECTED_ANY_DRIVE = (
    "\\windows\\", "\\program files\\", "\\program files (x86)\\",
    "\\system volume information\\", "\\$recycle.bin\\", "\\recovery\\",
    "\\config.msi\\", "\\windowsapps\\", "\\windows.old\\",
)


# Source trees / repos must never be treated as movable installed apps.
PROJECT_MARKERS = (
    ".git", ".hg", ".svn", "package.json", "pyproject.toml", "setup.py",
    "cargo.toml", "go.mod", "requirements.txt", "node_modules", ".venv",
    "pom.xml", "build.gradle", "composer.json", "gemfile",
)


def looks_like_project(path: str | Path) -> bool:
    """True for source trees/repos — moving those via junction can destroy work."""
    p = Path(path)
    try:
        if any((p / marker).exists() for marker in PROJECT_MARKERS):
            return True
        return any(c.is_file() and c.suffix.lower() in (".sln", ".csproj")
                   for c in p.iterdir())
    except OSError:
        return False


def is_blocklisted(app: InstalledApp) -> bool:
    name = app.name.lower()
    return any(k in name for k in BLOCKLIST_KEYWORDS)


def _resolved_path(path: str | Path) -> Path:
    """Normalize `..`, separators and links without touching disk."""
    try:
        return Path(path).expanduser().resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        return Path(path)


def _temp_roots() -> list[Path]:
    """Only the real temp folders: %TEMP%, the Windows Temp folder, <drive>:\\Temp."""
    roots: list[Path] = []
    for key in ("TEMP", "TMP"):
        if os.environ.get(key):
            roots.append(_resolved_path(os.environ[key]))
    windows = os.environ.get("SystemRoot") or os.environ.get("windir") or r"C:\Windows"
    roots.append(_resolved_path(Path(windows) / "Temp"))
    return roots


def _is_real_temp_path(p: Path) -> bool:
    """True only inside a real temp root (never any folder merely named 'temp')."""
    for root in _temp_roots():
        try:
            if p == root or p.is_relative_to(root):
                return True
        except (OSError, ValueError):
            continue
    parts = p.parts
    # Drive-root Temp folder, e.g. D:\Temp or D:\Temp\file.tmp.
    if (len(parts) >= 2 and len(parts[0]) == 3 and parts[0][1] == ":"
            and parts[0][2] in "\\/" and parts[1].lower() == "temp"):
        return True
    return False


def is_protected_path(path: str | Path) -> bool:
    resolved = _resolved_path(path)
    if _is_real_temp_path(resolved):
        return False
    norm = str(resolved).lower().replace("/", "\\")
    p = "\\" + norm.strip("\\") + "\\"
    if any(x in p for x in PROTECTED_ANY_DRIVE):
        return True
    return any(norm.startswith(x) for x in PROTECTED_PREFIXES)


SYSTEM_ANY_DRIVE = (
    "\\windows\\", "\\system volume information\\", "\\$recycle.bin\\",
    "\\recovery\\", "\\config.msi\\", "\\windowsapps\\",
    "\\programdata\\microsoft\\",
)


def is_system_path(path: str | Path) -> bool:
    """True system folders — mover must block these (but Program Files apps
    in general are movable via reinstall/junction)."""
    p = "\\" + str(path).lower().replace("/", "\\").strip("\\") + "\\"
    return any(x in p for x in SYSTEM_ANY_DRIVE)


def is_store_path(path: str | Path) -> bool:
    """UWP / Microsoft Store apps live under WindowsApps."""
    return "windowsapps" in str(path).lower().replace("/", "\\")


def fmt_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024
    return f"{n:.1f} GB"  # pragma: no cover
