"""Tkinter GUI. Run: python -m storage_helper.gui  (or double-click run.bat)"""
from __future__ import annotations
import threading
import tkinter as tk
from tkinter import messagebox, ttk

from .scanner import full_scan
from .cleaner import clean, create_restore_point, group_by_category
from .mover import junction_move, move_strategy, plan_move
from .ai import OllamaClient, plan_move_with_ai, DEFAULT_MODEL
from .scanner import biggest_files, biggest_folders
from .knowledge import explain, run_safe_action
from .snapshots import load_snapshot, diff_snapshots
import json as _json
from .models import fmt_size, Risk


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("StorageHelper — Drive Scanner & Cleaner (no registry cleaner, no telemetry, open source)")
        self.geometry("900x600")
        self.apps, self.findings = [], []
        self._build()

    def _build(self):
        top = ttk.Frame(self, padding=8); top.pack(fill="x")
        ttk.Button(top, text="🔍 Scan my drive", command=self.scan).pack(side="left")
        ttk.Button(top, text="🧹 Clean safe (green) items", command=self.clean_green).pack(side="left", padx=6)
        ttk.Button(top, text="📏 Biggest files", command=self.show_biggest).pack(side="left", padx=6)
        ttk.Button(top, text="🗂 Biggest folders", command=self.show_biggest_folders).pack(side="left", padx=6)
        ttk.Button(top, text="🔀 Diff snapshots", command=self.show_diff).pack(side="left", padx=6)
        ttk.Button(top, text="❓ Explain selected", command=self.explain_selected).pack(side="left", padx=6)
        self.status = ttk.Label(top, text="Scanner is read-only — nothing is deleted until you click Clean.")
        self.status.pack(side="left", padx=10)
        self.tree = ttk.Treeview(self, columns=("risk", "size", "category", "path", "reason"),
                                 show="headings", selectmode="extended")
        for col, w in (("risk", 70), ("size", 90), ("category", 160), ("path", 280), ("reason", 260)):
            self.tree.column(col, width=w)
            self.tree.heading(col, text=col.capitalize())
        self.tree.pack(fill="both", expand=True, padx=8)
        bottom = ttk.Frame(self, padding=8); bottom.pack(fill="x")
        ttk.Button(bottom, text="↪ Move selected app to D: (junction)", command=self.move_selected).pack(side="left")
        ttk.Button(bottom, text="AI plan (optional)", command=self.ai_plan).pack(side="left", padx=6)
        ttk.Label(bottom, text="Apps list is in the report — use CLI `move --list` for details.").pack(side="left", padx=8)

    def scan(self):
        self.status.config(text="Scanning…")
        def run():
            self.apps, self.findings = full_scan()
            self.after(0, self._show)
        threading.Thread(target=run, daemon=True).start()

    def _show(self):
        for i in self.tree.get_children():
            self.tree.delete(i)
        for f in self.findings:
            self.tree.insert("", "end", values=(f.risk.value, fmt_size(f.size_bytes),
                                                f.category, f.path, f.reason))
        green = sum(f.size_bytes for f in self.findings if f.risk is Risk.GREEN)
        self.status.config(text=f"{len(self.findings)} findings · {fmt_size(green)} safe to reclaim")

    def show_biggest(self):
        self.status.config(text="Finding biggest files...")
        def run():
            items = biggest_files(top=100)
            def show():
                for i in self.tree.get_children():
                    self.tree.delete(i)
                for sz, p in items:
                    e = explain(p)
                    self.tree.insert("", "end", values=("biggest", fmt_size(sz), e["name"], p, e["safe"]))
                self.status.config(text=f"Top {len(items)} biggest files across all drives")
            self.after(0, show)
        threading.Thread(target=run, daemon=True).start()

    def show_biggest_folders(self):
        self.status.config(text="Measuring folders...")
        def run():
            items = biggest_folders(top=50)
            def show():
                for i in self.tree.get_children():
                    self.tree.delete(i)
                for sz, p in items:
                    self.tree.insert("", "end", values=("folder", fmt_size(sz), "", p, ""))
                self.status.config(text=f"Top {len(items)} biggest folders")
            self.after(0, show)
        threading.Thread(target=run, daemon=True).start()

    def show_diff(self):
        from tkinter import filedialog
        old_p = filedialog.askopenfilename(title="Older snapshot")
        if not old_p:
            return
        new_p = filedialog.askopenfilename(title="Newer snapshot")
        if not new_p:
            return
        d = diff_snapshots(load_snapshot(old_p), load_snapshot(new_p))
        lines = ["Grew:"] + [f"+{fmt_size(r['delta'])} {r['name']}" for r in d['grew'][:15]]
        lines += ["", "Shrank:"] + [f"-{fmt_size(-r['delta'])} {r['name']}" for r in d['shrank'][:10]]
        messagebox.showinfo("Snapshot diff", "\n".join(lines) or "(no changes)")

    def explain_selected(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Explain", "Select a row first.")
            return
        path = self.tree.item(sel[0], "values")[3]
        e = explain(path)
        msg = f"{e['name']}\n\n{e['what']}\n\nSafe? {e['safe']}\n\n{e['note']}"
        if e.get("command") and messagebox.askyesno("Explain", msg + f"\n\nRun safe action ({' '.join(e['command'])})?"):
            res = run_safe_action(e, dry_run=False)
            messagebox.showinfo("Safe action", str(res)[:800])
        else:
            messagebox.showinfo("Explain", msg)

    def clean_green(self):
        green = [f for f in self.findings if f.risk is Risk.GREEN]
        if not green:
            messagebox.showinfo("Clean", "Scan first — nothing to clean yet.")
            return
        by_cat = group_by_category(green)
        approved = set()
        for cat, items in sorted(by_cat.items()):
            if messagebox.askyesno("Approve category",
                    f"Delete '{cat}'?\n{len(items)} items, {fmt_size(sum(f.size_bytes for f in items))}\n\n"
                    "Yellow/red items are never touched."):
                approved.add(cat)
        if not approved:
            messagebox.showinfo("Clean", "No categories approved — nothing deleted.")
            return
        ok, detail = create_restore_point()
        messagebox.showinfo("Restore point", detail)
        res = clean(green, confirm=True, categories=approved)
        freed = sum(1 for d in res['deleted'] if d.get('action') in ('quarantined', 'deleted'))
        messagebox.showinfo("Done", f"Quarantined/deleted {freed} items, {fmt_size(res['bytes'])}.\nQuarantine folder holds the files for undo.\nLog: clean_log.jsonl")
        self.scan()

    def move_selected(self):
        from tkinter import simpledialog
        name = simpledialog.askstring("App mover", "App name (partial match, e.g. Terraria):")
        if not name:
            return
        target = simpledialog.askstring("Target drive", "Target drive (e.g. D: or E:):", initialvalue="D:") or "D:"
        match = next((a for a in self.apps if name.lower() in a.name.lower()), None)
        if not match:
            messagebox.showerror("App mover", f"App not found: {name}. Scan first.")
            return
        plan = plan_move(match, target)
        msg = f"{match.name}: strategy = {plan['strategy']}\n\n" + "\n".join(plan.get("steps", [plan.get("error", "")]))
        if plan["strategy"] != "junction":
            messagebox.showinfo("Move plan", msg + "\n\nFollow these steps — no automatic move happens.")
            return
        if not messagebox.askyesno("Junction move", msg + "\n\nExecute now? It launch-verifies and rolls back on failure."):
            return
        res = junction_move(match, target, dry_run=False)
        messagebox.showinfo("Move result", str(res))
        self.scan()

    def ai_plan(self):
        from tkinter import simpledialog
        name = simpledialog.askstring("AI plan", "App name (partial match):")
        if not name:
            return
        target = simpledialog.askstring("Target drive", "Target drive:", initialvalue="D:") or "D:"
        match = next((a for a in self.apps if name.lower() in a.name.lower()), None)
        if not match:
            messagebox.showerror("AI plan", f"App not found: {name}. Scan first.")
            return
        self.status.config(text="Asking local AI (Ollama) for a plan...")
        def run():
            plan = plan_move_with_ai(match, target, client=OllamaClient(), model=DEFAULT_MODEL)
            def show():
                self.status.config(text="Ready.")
                if plan is None:
                    messagebox.showinfo("AI plan", "AI unavailable (Ollama not running?) - rule-based plan applies.\n\n" + _json.dumps(plan_move(match, target), indent=1)[:1500])
                else:
                    messagebox.showinfo("AI plan (advisory)", _json.dumps(plan, indent=1)[:2500] + "\n\nCode strategy still applies. Use Move button to execute.")
            self.after(0, show)
        threading.Thread(target=run, daemon=True).start()


def main():
    App().mainloop()


if __name__ == "__main__":
    main()
