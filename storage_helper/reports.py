"""Offline HTML and CSV reports. Uses only the Python standard library."""
from __future__ import annotations

import csv
import html
import json
from datetime import datetime, timezone
from pathlib import Path

from .models import fmt_size


def _app_dict(a) -> dict:
    if isinstance(a, dict):
        return a
    return {"name": getattr(a, "name", ""), "version": getattr(a, "version", ""),
            "publisher": getattr(a, "publisher", ""), "drive": getattr(a, "drive", "?"),
            "size": getattr(a, "size_bytes", 0),
            "location": getattr(a, "install_location", "")}


def _finding_dict(f) -> dict:
    if isinstance(f, dict):
        out = dict(f)
        risk = out.get("risk", "")
        out["risk"] = getattr(risk, "value", risk)
        return out
    return {"category": getattr(f, "category", ""), "path": getattr(f, "path", ""),
            "size": getattr(f, "size_bytes", 0),
            "allocated": getattr(f, "allocated_bytes", 0) or getattr(f, "size_bytes", 0),
            "risk": getattr(getattr(f, "risk", ""), "value", str(getattr(f, "risk", ""))),
            "reason": getattr(f, "reason", "")}


def _group_dict(g) -> dict:
    if isinstance(g, dict):
        return g
    return g.as_dict()


def normalize_report_data(apps=None, findings=None, duplicates=None,
                          drive_usage: dict | None = None,
                          title: str = "StorageHelper Report") -> dict:
    return {
        "title": title,
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "drives": drive_usage or {},
        "apps": [_app_dict(a) for a in (apps or [])],
        "findings": [_finding_dict(f) for f in (findings or [])],
        "duplicates": [_group_dict(g) for g in (duplicates or [])],
    }


def write_csv_report(data: dict, path: str | Path) -> Path:
    """Write findings and duplicate groups to one simple CSV file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    findings = data.get("findings") or []
    duplicates = data.get("duplicates") or []
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.writer(fh)
        if findings or not duplicates:
            writer.writerow(["kind", "risk", "category", "size_bytes", "on_disk_bytes",
                             "path", "reason"])
            for f in findings:
                writer.writerow(["finding", f.get("risk", ""), f.get("category", ""),
                                 f.get("size", 0), f.get("allocated", f.get("size", 0)),
                                 f.get("path", ""), f.get("reason", "")])
        if duplicates:
            writer.writerow([])
            writer.writerow(["kind", "group_size_bytes", "wasted_bytes", "role", "path",
                             "digest"])
            for g in duplicates:
                for p in g.get("paths", []):
                    role = "keeper" if p == g.get("keeper") else "extra"
                    writer.writerow(["duplicate", g.get("size_bytes", 0),
                                     g.get("wasted_bytes", 0), role, p,
                                     g.get("digest", "")])
    return path


def _esc(value) -> str:
    return html.escape(str(value), quote=True)


_CSS = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { margin: 0; background: #fdfdfc; color: #1a1a16;
  font: 14px/1.5 "Geist", "Segoe UI", system-ui, sans-serif; }
main { max-width: 1180px; margin: 0 auto; padding: 28px 20px 60px; }
h1 { font: 700 28px/1.2 Georgia, "Roboto Slab", serif; margin: 0 0 4px; }
h2 { font: 700 18px/1.3 Georgia, "Roboto Slab", serif; margin: 30px 0 10px; }
.muted { color: #6f6f64; }
.cards { display: flex; flex-wrap: wrap; gap: 12px; margin: 18px 0; }
.card { background: #fff; border: 1px solid #ecece9; border-radius: 12px;
  padding: 12px 16px; min-width: 150px; }
.card b { display: block; font-size: 20px; }
table { width: 100%; border-collapse: collapse; background: #fff;
  border: 1px solid #ecece9; border-radius: 12px; overflow: hidden; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #f0f0ec;
  vertical-align: top; overflow-wrap: anywhere; }
th { background: #f7f8f4; color: #6f6f64; font-weight: 600; }
tr:last-child td { border-bottom: 0; }
.num { text-align: right; white-space: nowrap; font-variant-numeric: tabular-nums; }
.pill { display: inline-block; padding: 1px 8px; border-radius: 99px; font-size: 12px; }
.green { background: #eef5e8; color: #365f1e; }
.yellow { background: #fbf3e2; color: #7a4d00; }
.red { background: #fbece7; color: #9e2a0a; }
code { font-size: 12px; color: #6f6f64; }
footer { margin-top: 34px; color: #6f6f64; font-size: 12px; }
@media print { body { background: #fff; } main { padding: 0; } }
"""


def _drive_cards(data: dict) -> str:
    out = []
    for drive, u in sorted((data.get("drives") or {}).items()):
        pct = (u.get("used", 0) / u["total"] * 100) if u.get("total") else 0
        out.append(f'<div class="card"><span class="muted">{_esc(drive)}</span>'
                   f'<b>{_esc(fmt_size(u.get("used", 0)))} / {_esc(fmt_size(u.get("total", 0)))}</b>'
                   f'<span class="muted">{pct:.0f}% used · {_esc(fmt_size(u.get("free", 0)))} free</span></div>')
    return "".join(out)


def write_html_report(data: dict, path: str | Path) -> Path:
    """Write one self-contained HTML file. No network access is needed to view it."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = dict(data or {})
    title = data.get("title") or "StorageHelper Report"
    findings = data.get("findings") or []
    apps = data.get("apps") or []
    duplicates = data.get("duplicates") or []

    totals = {"green": 0, "yellow": 0, "red": 0}
    for f in findings:
        r = f.get("risk", "")
        totals[r] = totals.get(r, 0) + int(f.get("size", 0) or 0)
    wasted = sum(int(g.get("wasted_bytes", 0) or 0) for g in duplicates)
    cards = (
        f'<div class="card"><span class="muted">Safe to clean</span>'
        f'<b>{_esc(fmt_size(totals.get("green", 0)))}</b></div>'
        f'<div class="card"><span class="muted">Review first</span>'
        f'<b>{_esc(fmt_size(totals.get("yellow", 0)))}</b></div>'
        f'<div class="card"><span class="muted">Never touch</span>'
        f'<b>{_esc(fmt_size(totals.get("red", 0)))}</b></div>'
        f'<div class="card"><span class="muted">Duplicate extras</span>'
        f'<b>{_esc(fmt_size(wasted))}</b></div>'
        f'<div class="card"><span class="muted">Installed apps</span><b>{len(apps)}</b></div>'
        + _drive_cards(data)
    )
    parts = [
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width, initial-scale=1'>",
        f"<title>{_esc(title)}</title><style>{_CSS}</style></head><body><main>",
        f"<h1>{_esc(title)}</h1>",
        f"<p class='muted'>Generated {_esc(data.get('generated', ''))} · "
        "Everything in this report stays on this computer.</p>",
        f"<div class='cards'>{cards}</div>",
    ]
    if findings:
        parts.append("<h2>Findings</h2><table><thead><tr><th>Risk</th><th>Category</th>"
                     "<th>Size</th><th>Path</th><th>Reason</th></tr></thead><tbody>")
        for f in findings[:5000]:
            risk = str(f.get("risk", ""))
            parts.append(
                f"<tr><td><span class='pill {_esc(risk)}'>{_esc(risk.title())}</span></td>"
                f"<td>{_esc(f.get('category', ''))}</td>"
                f"<td class='num'>{_esc(fmt_size(int(f.get('size', 0) or 0)))}</td>"
                f"<td>{_esc(f.get('path', ''))}</td><td>{_esc(f.get('reason', ''))}</td></tr>")
        parts.append("</tbody></table>")
    if duplicates:
        parts.append("<h2>Duplicate groups</h2><table><thead><tr><th>Size</th>"
                     "<th>Extra space</th><th>Keep (suggested)</th><th>Other copies</th>"
                     "</tr></thead><tbody>")
        for g in duplicates[:1000]:
            keeper = g.get("keeper", "")
            extras = [p for p in g.get("paths", []) if p != keeper]
            extra_html = "<br>".join(_esc(p) for p in extras)
            parts.append(
                f"<tr><td class='num'>{_esc(fmt_size(int(g.get('size_bytes', 0) or 0)))}</td>"
                f"<td class='num'>{_esc(fmt_size(int(g.get('wasted_bytes', 0) or 0)))}</td>"
                f"<td>{_esc(keeper)}</td><td>{extra_html}</td></tr>")
        parts.append("</tbody></table>")
    if apps:
        parts.append("<h2>Installed apps</h2><table><thead><tr><th>App</th><th>Drive</th>"
                     "<th>Size</th><th>Location</th></tr></thead><tbody>")
        for a in sorted(apps, key=lambda x: -int(x.get("size", 0) or 0))[:2000]:
            parts.append(
                f"<tr><td>{_esc(a.get('name', ''))}</td><td>{_esc(a.get('drive', '?'))}</td>"
                f"<td class='num'>{_esc(fmt_size(int(a.get('size', 0) or 0)))}</td>"
                f"<td>{_esc(a.get('location', ''))}</td></tr>")
        parts.append("</tbody></table>")
    parts.append("<footer>StorageHelper · local, read-only scan · no telemetry</footer></main></body></html>")
    path.write_text("\n".join(parts), encoding="utf-8")
    return path


def report_from_snapshot(snapshot: dict, title: str = "StorageHelper Report") -> dict:
    return normalize_report_data(apps=snapshot.get("apps", []),
                                 findings=snapshot.get("findings", []),
                                 duplicates=snapshot.get("duplicates", []),
                                 title=title)


def dumps(data: dict) -> str:
    return json.dumps(data, indent=2)
