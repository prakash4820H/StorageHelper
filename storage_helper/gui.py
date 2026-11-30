"""Tkinter GUI (v1.1 UI). Run: python -m storage_helper.gui (or double-click run.bat)"""
from __future__ import annotations
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from .scanner import full_scan, biggest_files, biggest_folders, list_drives, drive_usage, group_by_drive
from .cleaner import clean, create_restore_point, group_by_category
from .mover import junction_move, move_strategy, plan_move, remove_junction
from .ai import OllamaClient, plan_move_with_ai, DEFAULT_MODEL
from .knowledge import explain, run_safe_action, system_cleanup_status
from .ai import summarize_report
from .snapshots import load_snapshot, diff_snapshots, save_snapshot
import json as _json
from .models import fmt_size, Risk

BG = "#0f172a"          # deep slate
PANEL = "#1e293b"       # card/panel
FG = "#f1f5f9"          # near-white text
MUTED = "#94a3b8"       # secondary text
ACCENT = "#38bdf8"      # sky blue (matches icon)
GOOD = "#22c55e"        # drive <70% full
WARN = "#f59e0b"        # drive 70-90%
BAD = "#ef4444"         # drive >90% full
RISK_COLORS = {"green": "#14532d", "yellow": "#713f12", "red": "#7f1d1d"}


def _usage_color(pct: float) -> str:
    return GOOD if pct < 70 else (WARN if pct < 90 else BAD)


def _size_bar(size: int, max_size: int) -> str:
    if max_size <= 0:
        return fmt_size(size)
    n = min(10, int(10 * size / max_size)) if size else 0
    return f"{'█' * n}{'░' * (10 - n)} {fmt_size(size)}"


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("StorageHelper — Drive Scanner & Cleaner (no registry cleaner, no telemetry, open source)")
        self.geometry("1100x720")
        self.apps, self.findings = [], []
        self._scan_rows: list[tuple] = []   # (risk, size, category, path, reason)
        self._style()
        self._build()

    def _style(self):
        s = ttk.Style()
        s.theme_use("clam")
        s.configure(".", background=BG, foreground=FG, font=("Segoe UI", 10))
        s.configure("TButton", background=PANEL, foreground=FG, padding=6, borderwidth=0)
        s.map("TButton", background=[("active", "#334155"), ("pressed", ACCENT)])
        s.configure("TCheckbutton", background=BG, foreground=FG)
        s.configure("TLabel", background=BG, foreground=FG)
        s.configure("TFrame", background=BG)
        s.configure("TNotebook.Tab", background=PANEL, foreground=MUTED, padding=(14, 7))
        s.map("TNotebook.Tab", background=[("selected", BG), ("active", "#334155")],
                      foreground=[("selected", FG)])
        s.configure("Treeview", background="#0b1220", foreground=FG, fieldbackground="#0b1220",
                    rowheight=26, borderwidth=0, relief="flat")
        s.map("Treeview", background=[("selected", "#155e75")], foreground=[("selected", "white")])
        s.configure("Treeview.Heading", background=PANEL, foreground=FG, relief="flat")
        s.configure("Horizontal.TProgressbar", background=ACCENT, troughcolor="#1e293b", borderwidth=0)
        s.configure("Green.Horizontal.TProgressbar", background=GOOD, troughcolor="#1e293b")
        s.configure("Yellow.Horizontal.TProgressbar", background=WARN, troughcolor="#1e293b")
        s.configure("Red.Horizontal.TProgressbar", background=BAD, troughcolor="#1e293b")

    # ---------- layout ----------
    def _build(self):
        # Header: drive cards
        header = ttk.Frame(self, padding=8); header.pack(fill="x")
        ttk.Label(header, text="StorageHelper", font=("Segoe UI", 16, "bold")).pack(side="left")
        self.drive_cards = {}
        for d in list_drives():
            u = drive_usage(d)
            card = ttk.Frame(header, padding=6)
            card.pack(side="left", padx=6)
            pct = (u["used"] / u["total"] * 100) if u["total"] else 0
            color = _usage_color(pct)
            ttk.Label(card, text=f"{d}  {fmt_size(u['used'])} / {fmt_size(u['total'])}  ({pct:.0f}% used)",
                      font=("Segoe UI", 9, "bold"), foreground=color).pack()
            style = "Green.Horizontal.TProgressbar" if color == GOOD else (
                "Yellow.Horizontal.TProgressbar" if color == WARN else "Red.Horizontal.TProgressbar")
            bar = ttk.Progressbar(card, maximum=100, value=pct, length=180, style=style)
            bar.pack()
            self.drive_cards[d] = bar

        # Notebook tabs
        self.nb = ttk.Notebook(self); self.nb.pack(fill="both", expand=True, padx=8, pady=4)
        self.scan_tab = ttk.Frame(self.nb); self.nb.add(self.scan_tab, text="Scan results")
        self.big_tab = ttk.Frame(self.nb); self.nb.add(self.big_tab, text="Biggest")
        self.apps_tab = ttk.Frame(self.nb); self.nb.add(self.apps_tab, text="Apps by drive")
        self.diff_tab = ttk.Frame(self.nb); self.nb.add(self.diff_tab, text="Diff")

        self._build_scan_tab()
        self._build_big_tab()
        self._build_apps_tab()
        self._build_diff_tab()

        # Explain panel (persistent, bottom)
        panel = ttk.LabelFrame(self, text="Explain", padding=8)
        panel.pack(fill="x", padx=8, pady=4)
        self.explain_text = tk.Text(panel, height=4, bg="#111827", fg=FG, relief="flat", wrap="word")
        self.explain_text.pack(fill="x")
        self.explain_text.insert("1.0", "Select a row and double-click it — or press Explain — to see what it is and whether it's safe.")
        self.explain_text.config(state="disabled")
        self.explain_entry = None
        ttk.Button(panel, text="Run safe action", command=self._run_explain_action).pack(side="right", pady=4)

        # Status bar + progress
        status = ttk.Frame(self, padding=6); status.pack(fill="x")
        self.progress = ttk.Progressbar(status, mode="indeterminate", length=180)
        self.progress.pack(side="left")
        self.status = ttk.Label(status, text="Ready. Scanner is read-only — nothing is deleted until you approve a clean.")
        self.status.pack(side="left", padx=8)

    def _tree(self, parent, cols):
        tree = ttk.Treeview(parent, columns=[c for c, _ in cols], show="headings", selectmode="extended")
        for c, w in cols:
            tree.column(c, width=w)
            tree.heading(c, text=c.capitalize())
        tree.pack(fill="both", expand=True)
        return tree

    def _build_scan_tab(self):
        bar = ttk.Frame(self.scan_tab, padding=6); bar.pack(fill="x")
        ttk.Button(bar, text="Scan my drive", command=self.scan).pack(side="left")
        ttk.Button(bar, text="Save snapshot", command=self.save_snapshot_ui).pack(side="left", padx=6)
        ttk.Button(bar, text="System cleanup", command=self.system_cleanup_ui).pack(side="left", padx=6)
        ttk.Button(bar, text="AI summary", command=self.ai_summary_ui).pack(side="left", padx=6)
        ttk.Button(bar, text="Clean safe items…", command=self.clean_dialog).pack(side="left", padx=6)
        self.search = ttk.Entry(bar, width=22); self.search.pack(side="left", padx=6)
        self.search.bind("<KeyRelease>", lambda e: self._render_scan())
        ttk.Label(bar, text="Risk:").pack(side="left")
        self.risk_filter = ttk.Combobox(bar, values=["All", "green", "yellow", "red"], width=9, state="readonly")
        self.risk_filter.set("All"); self.risk_filter.bind("<<ComboboxSelected>>", lambda e: self._render_scan())
        self.risk_filter.pack(side="left")
        ttk.Label(bar, text="Drive:").pack(side="left", padx=(8, 0))
        self.drive_filter = ttk.Combobox(bar, values=["All"] + list_drives(), width=7, state="readonly")
        self.drive_filter.set("All"); self.drive_filter.bind("<<ComboboxSelected>>", lambda e: self._render_scan())
        self.drive_filter.pack(side="left")
        self.tree = self._tree(self.scan_tab, [("risk", 70), ("size", 170), ("category", 180), ("path", 340), ("reason", 260)])
        for risk, color in RISK_COLORS.items():
            self.tree.tag_configure(risk, background=color, foreground="#f8fafc")
        self.tree.bind("<Double-1>", lambda e: self.explain_selected())

    def _build_big_tab(self):
        bar = ttk.Frame(self.big_tab, padding=6); bar.pack(fill="x")
        ttk.Button(bar, text="Biggest files", command=self.show_biggest).pack(side="left")
        ttk.Button(bar, text="Biggest folders", command=self.show_biggest_folders).pack(side="left", padx=6)
        self.big_tree = self._tree(self.big_tab, [("size", 170), ("name", 220), ("path", 500), ("note", 260)])

    def _build_apps_tab(self):
        bar = ttk.Frame(self.apps_tab, padding=6); bar.pack(fill="x")
        ttk.Button(bar, text="Move selected…", command=self.move_dialog).pack(side="left")
        ttk.Button(bar, text="AI plan (optional)", command=self.ai_plan).pack(side="left", padx=6)
        ttk.Button(bar, text="Remove junction…", command=self.remove_junction_ui).pack(side="left", padx=6)
        ttk.Label(bar, text="Target:").pack(side="left")
        self.target_combo = ttk.Combobox(bar, values=list_drives() or ["D:"], width=7, state="readonly")
        self.target_combo.set("D:" if "D:" in list_drives() else (list_drives() or ["D:"])[0])
        self.target_combo.pack(side="left")
        self.apps_tree = self._tree(self.apps_tab, [("drive", 60), ("app", 280), ("strategy", 130), ("size", 120), ("location", 400)])

    def _build_diff_tab(self):
        bar = ttk.Frame(self.diff_tab, padding=6); bar.pack(fill="x")
        ttk.Button(bar, text="Compare snapshots…", command=self.show_diff).pack(side="left")
        self.diff_tree = self._tree(self.diff_tab, [("change", 120), ("size", 140), ("name", 500)])

    # ---------- scan ----------
    def scan(self):
        self.status.config(text="Scanning…")
        self.progress.start(10)
        def run():
            try:
                self.apps, self.findings = full_scan()
            except Exception as e:
                self.after(0, lambda: self._scan_failed(e))
                return
            self.after(0, lambda: (self.progress.stop(), self._show_scan(), self._show_apps()))
        threading.Thread(target=run, daemon=True).start()

    def _scan_failed(self, e):
        self.progress.stop()
        self.status.config(text=f"Scan failed: {e}")
        messagebox.showerror("Scan failed", f"{e}\n\nTry running as Administrator for a complete scan.")

    def save_snapshot_ui(self):
        if not self.apps:
            messagebox.showinfo("Snapshot", "Scan first, then save the snapshot.")
            return
        path = filedialog.asksaveasfilename(title="Save snapshot", defaultextension=".json",
                                            filetypes=[("Snapshot", "*.json")])
        if not path:
            return
        save_snapshot(self.apps, self.findings, path)
        self.status.config(text=f"Snapshot saved to {path}")

    def _show_scan(self):
        self._scan_rows = [(f.risk.value, f.size_bytes, f.category, f.path, f.reason) for f in self.findings]
        self._render_scan()

    def _render_scan(self):
        for i in self.tree.get_children():
            self.tree.delete(i)
        q = self.search.get().lower() if hasattr(self, "search") else ""
        risk_f = self.risk_filter.get() if hasattr(self, "risk_filter") else "All"
        drive_f = self.drive_filter.get() if hasattr(self, "drive_filter") else "All"
        rows = [r for r in self._scan_rows
                if (risk_f == "All" or r[0] == risk_f)
                and (drive_f == "All" or f"{r[3][:2].upper()}" == drive_f.upper())
                and (not q or q in r[3].lower() or q in r[2].lower())]
        max_sz = max((r[1] for r in rows), default=0)
        for risk, size, cat, path, reason in rows:
            self.tree.insert("", "end", values=(risk, _size_bar(size, max_sz), cat, path, reason), tags=(risk,))
        green = sum(r[1] for r in self._scan_rows if r[0] == "green")
        self.status.config(text=f"{len(rows)}/{len(self._scan_rows)} findings · {fmt_size(green)} safe to reclaim")

    def _show_apps(self):
        for i in self.apps_tree.get_children():
            self.apps_tree.delete(i)
        for drive, lst in sorted(group_by_drive(self.apps).items()):
            self.apps_tree.insert("", "end", values=(drive, f"— {len(lst)} apps —", "", "", ""))
            for a in lst:
                self.apps_tree.insert("", "end", values=(drive, a.name, move_strategy(a),
                                                         fmt_size(a.size_bytes), a.install_location))

    # ---------- biggest ----------
    def show_biggest(self):
        self.nb.select(self.big_tab)
        self.status.config(text="Finding biggest files...")
        def run():
            try:
                items = biggest_files(top=100)
            except Exception as e:
                self.after(0, lambda: messagebox.showerror("Biggest files", str(e)))
                return
            def show():
                for i in self.big_tree.get_children():
                    self.big_tree.delete(i)
                for sz, p in items:
                    e = explain(p)
                    self.big_tree.insert("", "end", values=(fmt_size(sz), e["name"], p, e["safe"]))
            self.after(0, show)
        threading.Thread(target=run, daemon=True).start()

    def show_biggest_folders(self):
        self.nb.select(self.big_tab)
        self.status.config(text="Measuring folders...")
        def run():
            try:
                items = biggest_folders(top=50)
            except Exception as e:
                self.after(0, lambda: messagebox.showerror("Biggest folders", str(e)))
                return
            def show():
                for i in self.big_tree.get_children():
                    self.big_tree.delete(i)
                for sz, p in items:
                    self.big_tree.insert("", "end", values=(fmt_size(sz), "folder", p, ""))
            self.after(0, show)
        threading.Thread(target=run, daemon=True).start()

    # ---------- diff ----------
    def show_diff(self):
        old_p = filedialog.askopenfilename(title="Older snapshot")
        if not old_p:
            return
        new_p = filedialog.askopenfilename(title="Newer snapshot")
        if not new_p:
            return
        d = diff_snapshots(load_snapshot(old_p), load_snapshot(new_p))
        for i in self.diff_tree.get_children():
            self.diff_tree.delete(i)
        for r in d["grew"]:
            self.diff_tree.insert("", "end", values=("grew", fmt_size(r["delta"]), r["name"]))
        for r in d["shrank"]:
            self.diff_tree.insert("", "end", values=("shrank", fmt_size(-r["delta"]), r["name"]))
        self.status.config(text=f"Diff: {len(d['grew'])} grew, {len(d['shrank'])} shrank")

    # ---------- explain panel ----------
    def explain_selected(self, path: str | None = None):
        if path is None:
            sel = self.tree.selection()
            if not sel:
                return
            path = self.tree.item(sel[0], "values")[3]
        e = explain(path)
        self.explain_entry = e
        self.explain_text.config(state="normal")
        self.explain_text.delete("1.0", "end")
        self.explain_text.insert("1.0", f"{e['name']}\n\n{e['what']}\n\nSafe? {e['safe']}\n\n{e['note']}")
        self.explain_text.config(state="disabled")

    def _run_explain_action(self):
        e = self.explain_entry
        if not e or not e.get("command"):
            return
        if messagebox.askyesno("Safe action", f"Run {' '.join(e['command'])}?"):
            res = run_safe_action(e, dry_run=False)
            messagebox.showinfo("Safe action", str(res)[:800])

    # ---------- system cleanup / AI summary ----------
    def system_cleanup_ui(self):
        items = system_cleanup_status()
        lines = [f"{i['name']}: {i['size_h']}" for i in items] or ["Nothing detected."]
        if not messagebox.askyesno("System cleanup",
                "Detected:\n" + "\n".join(lines) + "\n\nRun official DISM component cleanup? (admin, may take a while)"):
            self.status.config(text="System cleanup cancelled.")
            return
        entry = {"action": "dism", "command": ["DISM.exe", "/Online", "/Cleanup-Image", "/StartComponentCleanup"], "note": ""}
        res = run_safe_action(entry, dry_run=False)
        messagebox.showinfo("System cleanup", str(res)[:800])

    def ai_summary_ui(self):
        if not self.apps:
            messagebox.showinfo("AI summary", "Scan first.")
            return
        by = group_by_drive(self.apps)
        text = "; ".join(f"{d}: {len(by[d])} apps, {fmt_size(sum(a.size_bytes for a in by[d]))}" for d in sorted(by))
        self.status.config(text="Asking local AI for a summary...")
        def run():
            summary = summarize_report(text)
            self.after(0, lambda: (self.status.config(text="Ready."),
                                   messagebox.showinfo("AI summary", summary or "AI unavailable (Ollama not running?)")))
        threading.Thread(target=run, daemon=True).start()

    def remove_junction_ui(self):
        from tkinter import simpledialog
        path = simpledialog.askstring("Remove junction", "Junction path to remove (data is kept):")
        if not path:
            return
        res = remove_junction(path)
        messagebox.showinfo("Remove junction", str(res))

    # ---------- clean dialog ----------
    def clean_dialog(self):
        green = [f for f in self.findings if f.risk is Risk.GREEN]
        if not green:
            messagebox.showinfo("Clean", "Scan first — nothing to clean yet.")
            return
        by_cat = group_by_category(green)
        win = tk.Toplevel(self); win.title("Clean safe items — approve categories")
        win.geometry("520x420")
        checks = {}
        for cat, items in sorted(by_cat.items(), key=lambda kv: -sum(f.size_bytes for f in kv[1])):
            var = tk.BooleanVar(value=False)
            checks[cat] = var
            ttk.Checkbutton(win, text=f"{cat}  ({len(items)} items, {fmt_size(sum(f.size_bytes for f in items))})",
                            variable=var).pack(anchor="w", padx=12, pady=2)
        permanent = tk.BooleanVar(value=False)
        ttk.Checkbutton(win, text="Permanent delete (default: quarantine first — undoable)",
                        variable=permanent).pack(anchor="w", padx=12, pady=6)
        def run():
            approved = {c for c, v in checks.items() if v.get()}
            if not approved:
                messagebox.showinfo("Clean", "No categories approved — nothing deleted.")
                return
            ok, detail = create_restore_point()
            messagebox.showinfo("Restore point", detail)
            res = clean(green, confirm=True, categories=approved, permanent=permanent.get())
            n = sum(1 for d in res["deleted"] if d.get("action") in ("quarantined", "deleted"))
            messagebox.showinfo("Done", f"Quarantined/deleted {n} items, {fmt_size(res['bytes'])}.\nLog: clean_log.jsonl")
            win.destroy(); self.scan()
        ttk.Button(win, text="Clean approved categories", command=run).pack(pady=10)

    # ---------- move / AI (selection-based) ----------
    def _selected_app(self):
        sel = self.apps_tree.selection()
        if not sel:
            return None
        name = self.apps_tree.item(sel[0], "values")[1]
        return next((a for a in self.apps if a.name == name), None)

    def move_dialog(self):
        match = self._selected_app()
        if not match:
            messagebox.showinfo("Move", "Select an app in the Apps tab first.")
            return
        target = self.target_combo.get()
        plan = plan_move(match, target)
        win = tk.Toplevel(self); win.title(f"Move plan — {match.name}")
        win.geometry("560x440")
        ttk.Label(win, text=f"{match.name}: strategy = {plan['strategy']}", font=("Segoe UI", 12, "bold")).pack(padx=12, pady=8, anchor="w")
        txt = tk.Text(win, height=14, bg="#111827", fg=FG, relief="flat", wrap="word")
        txt.pack(fill="both", expand=True, padx=12)
        txt.insert("1.0", "\n".join(plan.get("steps", [plan.get("error", "")]))
                   + ("\n\nWarning: " + plan["warning"] if plan.get("warning") else ""))
        txt.config(state="disabled")
        if plan["strategy"] == "junction":
            ttk.Button(win, text="Execute junction move", command=lambda: self._exec_junction(match, target, win)).pack(pady=8)
        ttk.Button(win, text="Remove junction at original path", command=lambda: self._remove_junc(match, win)).pack(pady=4)

    def _exec_junction(self, match, target, win):
        if not messagebox.askyesno("Junction move", "Execute now? Launch-verified, rolls back on failure."):
            return
        res = junction_move(match, target, dry_run=False)
        messagebox.showinfo("Move result", str(res))
        win.destroy(); self.scan()

    def _remove_junc(self, match, win):
        res = remove_junction(match.install_location.strip('"'))
        messagebox.showinfo("Remove junction", str(res))
        win.destroy()

    def ai_plan(self):
        match = self._selected_app()
        if not match:
            messagebox.showinfo("AI plan", "Select an app in the Apps tab first.")
            return
        target = self.target_combo.get()
        self.status.config(text="Asking local AI (Ollama) for a plan...")
        def run():
            plan = plan_move_with_ai(match, target, client=OllamaClient(), model=DEFAULT_MODEL)
            def show():
                self.status.config(text="Ready.")
                body = _json.dumps(plan or plan_move(match, target), indent=1)[:2500]
                messagebox.showinfo("AI plan (advisory)" if plan else "AI unavailable", body)
            self.after(0, show)
        threading.Thread(target=run, daemon=True).start()


def main():
    App().mainloop()


if __name__ == "__main__":
    main()
