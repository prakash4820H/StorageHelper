"""Full-drive duplicate finder: size -> quick sample -> full BLAKE2b hash.

Read-only. Cloud placeholders are never opened or hashed. Hardlinked files are
counted once. The first path in each group is suggested as the keeper, but the
user must approve every deletion.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from .filesystem import allocated_size, is_cloud_placeholder
from .models import is_protected_path
from .scanner import _file_digest, _quick_digest

DEFAULT_MIN_SIZE = 1024 * 1024  # 1 MiB — smaller files are rarely worth review
SKIP_DIRS = {
    "windows", "$recycle.bin", "system volume information", "recovery",
    "programdata", "perflogs", "config.msi", "windowsapps",
}


@dataclass
class DuplicateGroup:
    size_bytes: int
    digest: str
    paths: list[str]
    keeper: str = ""
    allocated_bytes: int = 0
    extra: dict = field(default_factory=dict)

    @property
    def wasted_bytes(self) -> int:
        """Bytes held by extra copies (the keeper is excluded)."""
        per_file = self.allocated_bytes or self.size_bytes
        return per_file * max(0, len(self.paths) - 1)

    def as_dict(self) -> dict:
        return {
            "size_bytes": self.size_bytes,
            "allocated_bytes": self.allocated_bytes,
            "wasted_bytes": self.wasted_bytes,
            "digest": self.digest,
            "keeper": self.keeper,
            "paths": list(self.paths),
        }


def _keep_choice(paths: list[str]) -> str:
    """Prefer the shortest path, then the oldest file, then name order."""
    def key(p: str):
        try:
            st = os.stat(p, follow_symlinks=False)
            mtime = st.st_mtime_ns
        except OSError:
            mtime = 0
        return (len(p), mtime, p.lower())
    return min(paths, key=key)


def _walk_files(root: Path, min_size: int, max_files: int, seen_links: set[tuple[int, int]],
                stats: dict):
    stack = [root]
    count = 0
    while stack:
        current = stack.pop()
        try:
            entries = list(os.scandir(current))
        except OSError:
            continue
        for entry in entries:
            if count >= max_files:
                stats["truncated"] = True
                return
            try:
                if entry.is_dir(follow_symlinks=False):
                    if entry.name.lower() in SKIP_DIRS:
                        continue
                    child = Path(entry.path)
                    if is_protected_path(child):
                        continue
                    stack.append(child)
                    continue
                if not entry.is_file(follow_symlinks=False):
                    continue
                attrs = getattr(entry.stat(follow_symlinks=False), "st_file_attributes", 0)
                if is_cloud_placeholder(entry.path, attrs):
                    stats["cloud_skipped"] += 1
                    continue
                st = Path(entry.path).stat()
                size = st.st_size
                if size < min_size:
                    continue
                if st.st_nlink > 1:
                    key = (st.st_dev, st.st_ino)
                    if key in seen_links:
                        stats["hardlinks_skipped"] += 1
                        continue
                    seen_links.add(key)
                count += 1
                yield size, entry.path, attrs
            except OSError:
                continue


def find_duplicate_groups(roots: list[Path] | None = None,
                          min_size: int = DEFAULT_MIN_SIZE,
                          max_files: int = 200_000,
                          stats: dict | None = None) -> list[DuplicateGroup]:
    """Find content-identical files under `roots` (default: all local drives).

    Phase 1 groups by size. Phase 2 compares a quick first/last sample. Phase 3
    streams a full BLAKE2b hash only for matching candidates.
    """
    if roots is None:
        from .scanner import list_drives
        roots = [Path(d + "\\") for d in list_drives()]
    roots = [Path(r) for r in roots if Path(r).exists()]
    if stats is None:
        stats = {}
    stats.update({"roots": [str(r) for r in roots], "truncated": False,
                  "files_considered": 0, "cloud_skipped": 0, "hardlinks_skipped": 0})

    by_size: dict[int, list[tuple[str, int]]] = {}
    seen_links: set[tuple[int, int]] = set()
    total = 0
    for root in roots:
        for size, path, attrs in _walk_files(root, min_size, max_files - total, seen_links, stats):
            total += 1
            by_size.setdefault(size, []).append((path, attrs))
            if total >= max_files:
                stats["truncated"] = True
                break
        if total >= max_files:
            break
    stats["files_considered"] = total

    groups: list[DuplicateGroup] = []
    for size, items in sorted(by_size.items()):
        if len(items) < 2:
            continue
        quick: dict[str, list[tuple[str, int]]] = {}
        for path, attrs in items:
            if is_cloud_placeholder(path, attrs):
                continue
            digest = _quick_digest(Path(path), size)
            if digest:
                quick.setdefault(digest, []).append((path, attrs))
        for candidates in quick.values():
            if len(candidates) < 2:
                continue
            full: dict[str, list[tuple[str, int]]] = {}
            for path, attrs in candidates:
                if is_cloud_placeholder(path, attrs):
                    continue
                digest = _file_digest(Path(path))
                if digest:
                    full.setdefault(digest, []).append((path, attrs))
            for digest, matched in full.items():
                if len(matched) < 2:
                    continue
                paths = sorted(p for p, _ in matched)
                keeper = _keep_choice(paths)
                on_disk = allocated_size(keeper, size)
                for p, attrs in matched:
                    if p == keeper:
                        on_disk = allocated_size(p, size)
                        break
                groups.append(DuplicateGroup(size_bytes=size, digest=digest,
                                             paths=paths, keeper=keeper,
                                             allocated_bytes=on_disk))
    groups.sort(key=lambda g: (-g.wasted_bytes, -g.size_bytes, g.keeper.lower()))
    return groups
