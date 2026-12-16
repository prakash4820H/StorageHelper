"""P2.5: scan snapshots + 'what grew' diff. Read-only, stdlib only."""
from __future__ import annotations
import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from .models import fmt_size


def save_snapshot(apps, findings, path: Path) -> Path:
    path = Path(path)  # the GUI/CLI file dialogs hand us strings
    data = {
        "time": datetime.now(timezone.utc).isoformat(),
        "apps": [{"name": a.name, "drive": a.drive, "size": a.size_bytes,
                  "location": a.install_location} for a in apps],
        "findings": [{"category": f.category, "path": f.path, "size": f.size_bytes,
                      "allocated": f.allocated_bytes or f.size_bytes,
                      "risk": f.risk.value} for f in findings],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=1), encoding="utf-8")
    return path


def load_snapshot(path: Path) -> dict:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"not a StorageHelper snapshot: {path}")
    for field in ("apps", "findings"):
        value = data.get(field)
        if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
            raise ValueError(f"not a StorageHelper snapshot: {path} ({field} must be a list of objects)")
    return data


def prune_snapshots(directory: Path, keep: int = 12) -> list[Path]:
    """Delete old timestamped snapshots, keeping the newest `keep`."""
    directory = Path(directory)
    if keep < 1 or not directory.exists():
        return []
    files = sorted(directory.glob("snapshot-*.json"), reverse=True)
    removed = []
    for p in files[keep:]:
        try:
            p.unlink()
            removed.append(p)
        except OSError:
            continue
    return removed


def save_snapshot_history(apps, findings, directory: Path, keep: int = 12,
                          latest_name: str = "weekly.json") -> tuple[Path, Path]:
    """Write a timestamped snapshot, prune old ones, and refresh the 'latest' copy."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    path = save_snapshot(apps, findings, directory / f"snapshot-{stamp}.json")
    latest = directory / latest_name
    latest.write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
    prune_snapshots(directory, keep)
    return path, latest


def _top_folder(p: str) -> str:
    parts = Path(p).parts
    if len(parts) >= 3 and len(parts[0]) == 3 and parts[0][1] == ":":  # 'C:\\'
        return f"{parts[0]}{parts[1]}"
    if len(parts) >= 2:
        return parts[1]
    return p


def diff_snapshots(old: dict, new: dict) -> dict:
    """Compare by top folder (apps) and category (findings)."""
    def by_folder(snap):
        out: dict[str, int] = defaultdict(int)
        for a in snap.get("apps", []):
            out[_top_folder(a.get("location") or a.get("name", "?"))] += a.get("size", 0)
        return out
    def by_cat(snap):
        out: dict[str, int] = defaultdict(int)
        for f in snap.get("findings", []):
            out[f.get("category", "?")] += f.get("size", 0)
        return out
    of, nf = by_folder(old), by_folder(new)
    oc, nc = by_cat(old), by_cat(new)
    grew = sorted(
        [{"name": k, "delta": nf.get(k, 0) - of.get(k, 0),
          "before": of.get(k, 0), "after": nf.get(k, 0)}
         for k in set(of) | set(nf) if nf.get(k, 0) - of.get(k, 0) > 0],
        key=lambda r: -r["delta"])
    shrank = sorted(
        [{"name": k, "delta": nf.get(k, 0) - of.get(k, 0)}
         for k in set(of) | set(nf) if nf.get(k, 0) - of.get(k, 0) < 0],
        key=lambda r: r["delta"])
    cat_grew = sorted(
        [{"name": k, "delta": nc.get(k, 0) - oc.get(k, 0)}
         for k in set(oc) | set(nc) if nc.get(k, 0) - oc.get(k, 0) > 0],
        key=lambda r: -r["delta"])
    return {"grew": grew, "shrank": shrank, "categories_grew": cat_grew,
            "old_time": old.get("time", "?"), "new_time": new.get("time", "?")}


def format_diff(d: dict) -> str:
    lines = [f"Snapshot diff: {d['old_time']} -> {d['new_time']}", "", "Grew:"]
    lines += [f"  +{fmt_size(r['delta']):>10}  {r['name']} ({fmt_size(r['before'])} -> {fmt_size(r['after'])})"
              for r in d["grew"][:15]] or ["  (nothing grew)"]
    lines.append("\nShrank:")
    lines += [f"  {fmt_size(-r['delta']):>10}  {r['name']}" for r in d["shrank"][:10]] or ["  (nothing shrank)"]
    lines.append("\nJunk categories that grew:")
    lines += [f"  +{fmt_size(r['delta']):>10}  {r['name']}" for r in d["categories_grew"][:10]] or ["  (none)"]
    return "\n".join(lines)
