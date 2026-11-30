"""CLI: python -m storage_helper scan | clean | move"""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
from .scanner import full_scan, inventory_apps, inventory_drives, list_drives, drive_usage, group_by_drive
from .cleaner import clean, create_restore_point, group_by_category
from .mover import junction_move, move_strategy, plan_move
from .ai import OllamaClient, plan_move_with_ai, summarize_report, DEFAULT_MODEL
from .scanner import biggest_files
from .knowledge import explain, run_safe_action, system_cleanup_status
from .snapshots import save_snapshot, load_snapshot, diff_snapshots, format_diff
from .mover import remove_junction
from .models import fmt_size, Risk


def _print_apps_by_drive(apps, limit_per_drive: int = 15):
    by = group_by_drive(apps)
    for drive in sorted(by):
        lst = by[drive]
        total = sum(a.size_bytes for a in lst)
        print(f"\n{drive}  — {len(lst)} apps, {fmt_size(total)}")
        for a in lst[:limit_per_drive]:
            print(f"  {a.name}  {a.version}  {fmt_size(a.size_bytes)}  [{a.source}]  {a.install_location}")
        if len(lst) > limit_per_drive:
            print(f"  … and {len(lst)-limit_per_drive} more")


def cmd_drives(args) -> int:
    by = inventory_drives()
    for drive in sorted(by):
        u = drive_usage(drive)
        lst = by[drive]
        total = sum(a.size_bytes for a in lst)
        print(f"{drive}  used {fmt_size(u['used'])} / {fmt_size(u['total'])}  "
              f"(free {fmt_size(u['free'])})  ·  {len(lst)} apps, {fmt_size(total)} in app folders")
        for a in lst[:25]:
            print(f"    {a.name}  {fmt_size(a.size_bytes)}  [{a.source}]  {a.install_location}")
    return 0


def cmd_scan(args) -> int:
    apps, findings = full_scan()
    print(f"Installed apps (all drives): {len(apps)}")
    _print_apps_by_drive(apps)
    totals = {}
    for f in findings:
        totals[f.risk.value] = totals.get(f.risk.value, 0) + f.size_bytes
    print("\nFindings by risk:")
    for k, v in totals.items():
        print(f"  {k}: {fmt_size(v)}")
    print("\nTop findings:")
    for f in findings[:40]:
        print(f"  [{f.risk.value:6}] {fmt_size(f.size_bytes):>10}  {f.category}: {f.path} — {f.reason}")
    if getattr(args, "snapshot", ""):
        save_snapshot(apps, findings, Path(args.snapshot))
        print(f"\nSnapshot saved to {args.snapshot}")
    if args.json:
        Path(args.json).write_text(json.dumps({
            "apps": [a.__dict__ for a in apps],
            "findings": [{**f.__dict__, "risk": f.risk.value} for f in findings],
        }, indent=2), encoding="utf-8")
        print(f"\nFull report written to {args.json}")
    if getattr(args, "ai_summary", False):
        by = group_by_drive(apps)
        lines = [f"{d}: {len(by[d])} apps, {fmt_size(sum(a.size_bytes for a in by[d]))}" for d in sorted(by)]
        text = "Storage scan: " + "; ".join(lines) + f". Reclaimable (green): {fmt_size(totals.get('green', 0))}."
        summary = summarize_report(text, model=args.model)
        print(f"\nAI summary: {summary or '(AI unavailable - Ollama not running?)'}")
    return 0


def cmd_clean(args) -> int:
    _, findings = full_scan()
    green = [f for f in findings if f.risk is Risk.GREEN]
    by_cat = group_by_category(green)
    print("[GREEN] Safe-to-delete items by category (preview - nothing deleted yet):")
    for cat, items in sorted(by_cat.items(), key=lambda kv: -sum(f.size_bytes for f in kv[1])):
        print(f"  {cat}: {len(items)} items, {fmt_size(sum(f.size_bytes for f in items))}")
    # Decide approved categories
    approved: set[str] = set()
    if args.category:
        if args.category not in by_cat:
            print(f"Unknown category: {args.category}. Choose from: {sorted(by_cat)}", file=sys.stderr)
            return 1
        approved = {args.category}
    elif args.yes:
        # --yes alone approves nothing: per-category approval is required.
        print("Refusing blanket --yes: approve per category, e.g. --category \"User temp files\" --yes",
              file=sys.stderr)
        return 1
    elif args.interactive:
        for cat in sorted(by_cat):
            ans = input(f"Delete '{cat}' ({len(by_cat[cat])} items)? [y/N] ").strip().lower()
            if ans == "y":
                approved.add(cat)
    else:
        print("\nDry run only. Approve a category with: --category \"<name>\" --yes")
        print("Or run interactively: clean --interactive")
        res = clean(green, confirm=False)
        print(f"Would quarantine {len(res['deleted'])} items, {fmt_size(res['bytes'])} reclaimable (use --delete for permanent deletion)")
        return 0
    if not approved:
        print("No categories approved — nothing deleted.")
        return 0
    ok, detail = create_restore_point()
    print(f"Restore point: {detail}")
    res = clean(green, confirm=True, categories=approved, permanent=args.delete,
                quarantine=Path(args.quarantine) if args.quarantine else None)
    print(f"Approved categories: {sorted(approved)}")
    print(f"Deleted/quarantined: {len(res['deleted'])}, freed: {fmt_size(res['bytes'])}, log: clean_log.jsonl")
    for s in res["skipped"][:10]:
        print(f"  skipped: {s}")
    return 0


def cmd_move(args) -> int:
    apps = inventory_apps()
    if args.list:
        by = group_by_drive(apps)
        for drive in sorted(by):
            print(f"\n{drive}")
            for a in by[drive]:
                print(f"  {a.name}  [{move_strategy(a)}]  {fmt_size(a.size_bytes)}  {a.install_location}")
        return 0
    if getattr(args, "remove_junction", ""):
        print(json.dumps(remove_junction(args.remove_junction), indent=2))
        return 0
    match = next((a for a in apps if args.app.lower() in a.name.lower()), None)
    if not match:
        print(f"App not found: {args.app}. Use --list to see apps.", file=sys.stderr)
        return 1
    strat = move_strategy(match)
    print(f"{match.name}: strategy = {strat}  (from {match.drive})")
    ai_plan = None
    if getattr(args, "ai", False):
        ai_plan = plan_move_with_ai(match, args.target or "D:",
                                    client=OllamaClient(), model=args.model)
        if ai_plan is None:
            print("AI unavailable (Ollama not running or bad replies) - falling back to rule-based plan.")
        else:
            print(f"AI plan (advisory, model={args.model}):")
            print(json.dumps(ai_plan, indent=2))
    print(json.dumps(plan_move(match, args.target, ai_plan=ai_plan), indent=2))
    if strat != "junction":
        print("No automatic move for this strategy — follow the steps above.")
        return 0
    if not args.target:
        print("Junction move available. Specify --target D: (or D:\\Apps), then --yes to execute.")
        return 0
    if match.drive == args.target.rstrip("\\/")[:2].upper() if len(args.target) >= 2 else False:
        print("Target drive is the same as the current drive.", file=sys.stderr)
        return 1
    res = junction_move(match, args.target, dry_run=not args.yes)
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 1


def cmd_diff(args) -> int:
    old, new = load_snapshot(Path(args.old)), load_snapshot(Path(args.new))
    print(format_diff(diff_snapshots(old, new)))
    return 0


def cmd_biggest(args) -> int:
    from pathlib import Path as _P
    drive = (args.drive if args.drive.endswith(":") else args.drive + ":") if args.drive else ""
    roots = [_P(drive + chr(92))] if drive else None
    print(f"Scanning{' ' + args.drive if args.drive else ' all drives'} for largest files (read-only)...")
    items = biggest_files(roots=roots, top=args.top)
    total = sum(s for s, _ in items)
    print(f"Top {len(items)} files, {fmt_size(total)} combined:\n")
    for sz, p in items:
        e = explain(p)
        print(f"  {fmt_size(sz):>10}  {p}")
        print(f"             -> {e['name']}: {e['safe']}")
    return 0


def cmd_explain(args) -> int:
    e = explain(args.path)
    print(f"{args.path}")
    print(f"  {e['name']}")
    print(f"  What: {e['what']}")
    print(f"  Safe? {e['safe']}")
    if e.get("command"):
        print(f"  Safe action: {' '.join(e['command'])}")
    print(f"  Note: {e['note']}")
    if args.run:
        print(json.dumps(run_safe_action(e, dry_run=False), indent=2))
    return 0


def cmd_system_cleanup(args) -> int:
    print("System cleanup status (read-only detection):")
    for item in system_cleanup_status():
        print(f"  {item['name']}: {item['size_h']}  {item['path']}")
    entry = {"action": "dism",
             "command": ["DISM.exe", "/Online", "/Cleanup-Image", "/StartComponentCleanup"],
             "note": "Official Microsoft component cleanup (needs admin, may take a while)."}
    if args.yes:
        print("Running DISM component cleanup (official tool, not hand-deletion)...")
        print(json.dumps(run_safe_action(entry, dry_run=False), indent=2))
    else:
        print("\nDry run. To run the official cleanup: system-cleanup --yes  (admin required)")
        print("Windows.old is removed via Disk Cleanup > Clean up system files.")
    return 0


def main(argv=None) -> int:
    import sys as _s
    try:
        _s.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    ap = argparse.ArgumentParser(prog="storage_helper", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("drives"); d.set_defaults(fn=cmd_drives)
    b = sub.add_parser("biggest"); b.add_argument("--top", type=int, default=50)
    b.add_argument("--drive", default=""); b.set_defaults(fn=cmd_biggest)
    x = sub.add_parser("explain"); x.add_argument("path"); x.add_argument("--run", action="store_true")
    x.set_defaults(fn=cmd_explain)
    y = sub.add_parser("system-cleanup"); y.add_argument("--yes", action="store_true")
    y.set_defaults(fn=cmd_system_cleanup)
    y2 = sub.add_parser("diff"); y2.add_argument("old"); y2.add_argument("new")
    y2.set_defaults(fn=cmd_diff)
    s = sub.add_parser("scan"); s.add_argument("--json", default="")
    s.add_argument("--snapshot", default="")
    s.add_argument("--ai-summary", action="store_true"); s.add_argument("--model", default=DEFAULT_MODEL)
    s.set_defaults(fn=cmd_scan)
    c = sub.add_parser("clean"); c.add_argument("--yes", action="store_true")
    c.add_argument("--category", default=""); c.add_argument("--interactive", action="store_true")
    c.add_argument("--quarantine", default=""); c.add_argument("--delete", action="store_true",
                     help="permanent delete (default: quarantine first)")
    c.set_defaults(fn=cmd_clean)
    m = sub.add_parser("move"); m.add_argument("--app", default="")
    m.add_argument("--target", default=""); m.add_argument("--list", action="store_true")
    m.add_argument("--yes", action="store_true")
    m.add_argument("--ai", action="store_true"); m.add_argument("--model", default=DEFAULT_MODEL)
    m.add_argument("--remove-junction", default="")
    m.set_defaults(fn=cmd_move)
    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
