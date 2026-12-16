"""Small Windows filesystem helpers (stdlib only, safe on other platforms).

These helpers keep StorageHelper from reading cloud placeholders and give a
best-effort size-on-disk value without adding dependencies.
"""
from __future__ import annotations

import ctypes
import os
import sys
from pathlib import Path

# Win32 file attributes. Python's stat module does not expose the recall bits.
FILE_ATTRIBUTE_OFFLINE = 0x00001000
FILE_ATTRIBUTE_SPARSE_FILE = 0x00000200
FILE_ATTRIBUTE_COMPRESSED = 0x00000800
FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x00040000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x00400000
CLOUD_ATTRIBUTES = (
    FILE_ATTRIBUTE_OFFLINE
    | FILE_ATTRIBUTE_RECALL_ON_OPEN
    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
)


def file_attributes(path: str | Path) -> int:
    """Return Win32 file attributes, or 0 when they are unavailable."""
    try:
        st = os.stat(path, follow_symlinks=False)
        return int(getattr(st, "st_file_attributes", 0) or 0)
    except OSError:
        return 0


def is_cloud_placeholder(path: str | Path, attrs: int | None = None) -> bool:
    """True for OneDrive/cloud files whose data is not fully on this disk.

    We read only metadata (attributes). Opening or hashing one of these files
    can make Windows download it and fill the disk.
    """
    flags = file_attributes(path) if attrs is None else int(attrs or 0)
    return bool(flags & CLOUD_ATTRIBUTES)


def allocated_size(path: str | Path, logical_size: int | None = None) -> int:
    """Best-effort bytes used on disk (handles sparse and compressed files).

    Falls back to the logical size where the API is unavailable, for example on
    non-Windows systems or some network shares.
    """
    if logical_size is None:
        try:
            logical_size = os.stat(path, follow_symlinks=False).st_size
        except OSError:
            logical_size = 0
    if not sys.platform.startswith("win"):
        return int(logical_size)
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        fn = kernel32.GetCompressedFileSizeW
        fn.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_ulong)]
        fn.restype = ctypes.c_ulong
        high = ctypes.c_ulong(0)
        low = fn(str(path), ctypes.byref(high))
        if low == 0xFFFFFFFF and ctypes.get_last_error() != 0:
            return int(logical_size)
        value = (int(high.value) << 32) | int(low)
        return value if value > 0 else int(logical_size)
    except Exception:
        return int(logical_size)


def needs_allocated_lookup(path: str | Path, attrs: int | None = None) -> bool:
    """Only sparse/compressed files can differ from their logical size."""
    flags = file_attributes(path) if attrs is None else int(attrs or 0)
    return bool(flags & (FILE_ATTRIBUTE_SPARSE_FILE | FILE_ATTRIBUTE_COMPRESSED))


def is_network_path(path: str | Path) -> bool:
    text = str(path)
    return text.startswith("\\\\") and not text.lower().startswith("\\\\wsl")


def is_wsl_path(path: str | Path) -> bool:
    text = str(path).lower()
    return text.startswith("\\\\wsl.localhost\\") or text.startswith("\\\\wsl$\\")


def path_kind(path: str | Path) -> str:
    """Short label used in reports and warnings."""
    if is_wsl_path(path):
        return "wsl"
    if is_network_path(path):
        return "network"
    return "local"
