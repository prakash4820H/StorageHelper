"""Tkinter GUI (v1.1 UI). Run: python -m storage_helper.gui (or double-click run.bat)"""
from __future__ import annotations
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from .scanner import full_scan, biggest_files, biggest_folders, list_drives, drive_usage, group_by_drive
from .cleaner import (QUARANTINE_MAX_AGE_DAYS, QUARANTINE_MAX_BYTES, clean,
                      create_restore_point, default_quarantine_root, empty_quarantine,
                      empty_recycle_bins, group_by_category, is_admin, list_quarantine,
                      human_reason, purge_quarantine, recycle_bin_drive, restore_quarantine)
from .elevate import elevated_delete, format_elevated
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


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}" + ("" if n == 1 else "s")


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
        self._sort_col: str | None = None
        self._sort_desc = True
        self._render_job = None
        self._quarantine_entries: dict[str, dict] = {}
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
        self.cards_frame = ttk.Frame(header)
        self.cards_frame.pack(side="left")
        self.drive_cards: dict[str, ttk.Progressbar] = {}
        self._draw_drive_cards()

        # Notebook tabs
        self.nb = ttk.Notebook(self); self.nb.pack(fill="both", expand=True, padx=8, pady=4)
        self.scan_tab = ttk.Frame(self.nb); self.nb.add(self.scan_tab, text="Scan results")
        self.big_tab = ttk.Frame(self.nb); self.nb.add(self.big_tab, text="Biggest")
        self.apps_tab = ttk.Frame(self.nb); self.nb.add(self.apps_tab, text="Apps by drive")
        self.diff_tab = ttk.Frame(self.nb); self.nb.add(self.diff_tab, text="Diff")
        self.quarantine_tab = ttk.Frame(self.nb); self.nb.add(self.quarantine_tab, text="Quarantine")

        self._build_scan_tab()
        self._build_big_tab()
        self._build_apps_tab()
        self._build_diff_tab()
        self._build_quarantine_tab()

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

    def _draw_drive_cards(self):
        for w in self.cards_frame.winfo_children():
            w.destroy()
        self.drive_cards = {}
        for d in list_drives():
            u = drive_usage(d)
            card = ttk.Frame(self.cards_frame, padding=6)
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

    def _tree(self, parent, cols, sortable: bool = False):
        tree = ttk.Treeview(parent, columns=[c for c, _ in cols], show="headings", selectmode="extended")
        for c, w in cols:
            tree.column(c, width=w)
            if sortable:
                tree.heading(c, text=c.capitalize(), command=lambda c=c: self._sort_scan(c))
            else:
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
        self.search.bind("<KeyRelease>", self._queue_render)
        ttk.Label(bar, text="Risk:").pack(side="left")
        self.risk_filter = ttk.Combobox(bar, values=["All", "green", "yellow", "red"], width=9, state="readonly")
        self.risk_filter.set("All"); self.risk_filter.bind("<<ComboboxSelected>>", lambda e: self._render_scan())
        self.risk_filter.pack(side="left")
        ttk.Label(bar, text="Drive:").pack(side="left", padx=(8, 0))
        self.drive_filter = ttk.Combobox(bar, values=["All"] + list_drives(), width=7, state="readonly")
        self.drive_filter.set("All"); self.drive_filter.bind("<<ComboboxSelected>>", lambda e: self._render_scan())
        self.drive_filter.pack(side="left")
        self.tree = self._tree(self.scan_tab, [("risk", 70), ("size", 170), ("category", 180), ("path", 340), ("reason", 260)], sortable=True)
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

    def _build_quarantine_tab(self):
        bar = ttk.Frame(self.quarantine_tab, padding=6); bar.pack(fill="x")
        ttk.Button(bar, text="Refresh", command=self.refresh_quarantine).pack(side="left")
        ttk.Button(bar, text="Restore selected", command=self.restore_selected_quarantine).pack(side="left", padx=6)
        ttk.Button(bar, text="Purge selected…", command=self.purge_selected_quarantine).pack(side="left", padx=6)
        ttk.Button(bar, text="Empty quarantine…", command=self.empty_quarantine_ui).pack(side="left", padx=6)
        self.q_label = ttk.Label(bar, text=""); self.q_label.pack(side="left", padx=8)
        self.q_tree = self._tree(self.quarantine_tab, [("name", 300), ("size", 120), ("original", 460), ("when", 190)])

    def refresh_quarantine(self):
        entries = list_quarantine()
        self._quarantine_entries = {e["name"]: e for e in entries}
        for i in self.q_tree.get_children():
            self.q_tree.delete(i)
        for e in entries:
            self.q_tree.insert("", "end", values=(e["name"], fmt_size(e["size"]),
                                                  e["original"] or "(unknown original)", e["time"]))
        self.q_label.config(
            text=f"{len(entries)} entries · {fmt_size(sum(e['size'] for e in entries))} · "
                 f"auto-purge after {QUARANTINE_MAX_AGE_DAYS} days or "
                 f"{fmt_size(QUARANTINE_MAX_BYTES)}")

    def restore_selected_quarantine(self):
        sel = self.q_tree.selection()
        if not sel:
            messagebox.showinfo("Quarantine", "Select an entry first.")
            return
        entry = self._quarantine_entries.get(self.q_tree.item(sel[0], "values")[0])
        if not entry:
            return
        if not messagebox.askyesno("Restore",
                                   f"Restore to {entry['original'] or 'the original path'}?"):
            return
        res = restore_quarantine(entry["path"])
        messagebox.showinfo("Restore", str(res))
        self.refresh_quarantine()

    def purge_selected_quarantine(self):
        sel = self.q_tree.selection()
        if not sel:
            messagebox.showinfo("Quarantine", "Select an entry first.")
            return
        entry = self._quarantine_entries.get(self.q_tree.item(sel[0], "values")[0])
        if not entry:
            return
        if not messagebox.askyesno(
                "Purge entry",
                f"Permanently delete {entry['name']} ({fmt_size(entry['size'])})?\n\n"
                "This cannot be undone — use Restore instead if you want it back."):
            return
        res = purge_quarantine(entry["path"], dry_run=False)
        if res.get("ok"):
            messagebox.showinfo("Quarantine",
                                f"Purged {entry['name']}, freed {fmt_size(res['bytes'])}.")
        else:
            messagebox.showwarning("Quarantine", res.get("error") or "Purge failed.")
        self.refresh_quarantine()

    def empty_quarantine_ui(self):
        preview = empty_quarantine(dry_run=True)
        if not preview["items"]:
            messagebox.showinfo("Quarantine", "Quarantine is already empty.")
            return
        if not messagebox.askyesno("Empty quarantine",
                                   f"Permanently delete {preview['items']} quarantined items, "
                                   f"freeing {fmt_size(preview['bytes'])}?\n\n"
                                   f"Location: {default_quarantine_root()}\nThis cannot be undone."):
            return
        res = empty_quarantine(dry_run=False)
        messagebox.showinfo("Quarantine",
                            f"Removed {res['items']} items, freed {fmt_size(res['bytes'])}.")
        self.refresh_quarantine()

    # ---------- scan ----------
    def scan(self):
        self.status.config(text="Scanning…")
        self.progress.start(10)
        def run():
            try:
                self.apps, self.findings = full_scan()
            except Exception as exc:
                msg = str(exc)
                self.after(0, lambda: self._scan_failed(msg))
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
        self._draw_drive_cards()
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
        if self._sort_col:
            idx = {"risk": 0, "size": 1, "category": 2, "path": 3, "reason": 4}[self._sort_col]
            rows = sorted(rows, key=lambda r: r[idx], reverse=self._sort_desc)
        max_sz = max((r[1] for r in rows), default=0)
        for risk, size, cat, path, reason in rows:
            self.tree.insert("", "end", values=(risk, _size_bar(size, max_sz), cat, path, reason), tags=(risk,))
        green = sum(r[1] for r in self._scan_rows if r[0] == "green")
        self.status.config(text=f"{len(rows)}/{len(self._scan_rows)} findings · {fmt_size(green)} safe to reclaim")

    def _queue_render(self, _event=None):
        if self._render_job is not None:
            self.after_cancel(self._render_job)
        self._render_job = self.after(250, self._render_scan)

    def _sort_scan(self, col: str):
        if self._sort_col == col:
            self._sort_desc = not self._sort_desc
        else:
            self._sort_col = col
            self._sort_desc = col == "size"
        self._render_scan()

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
            stats: dict = {}
            try:
                items = biggest_files(top=100, stats=stats)
            except Exception as exc:
                msg = str(exc)
                self.after(0, lambda: messagebox.showerror("Biggest files", msg))
                return
            def show():
                for i in self.big_tree.get_children():
                    self.big_tree.delete(i)
                for sz, p in items:
                    e = explain(p)
                    self.big_tree.insert("", "end", values=(fmt_size(sz), e["name"], p, e["safe"]))
                if stats.get("truncated"):
                    self.status.config(text=f"Biggest files: hit the {stats['max_files_per_root']:,}-files/root cap — some files not examined")
            self.after(0, show)
        threading.Thread(target=run, daemon=True).start()

    def show_biggest_folders(self):
        self.nb.select(self.big_tab)
        self.status.config(text="Measuring folders...")
        def run():
            try:
                items = biggest_folders(top=50)
            except Exception as exc:
                msg = str(exc)
                self.after(0, lambda: messagebox.showerror("Biggest folders", msg))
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
        if not messagebox.askyesno("Safe action", f"Run {' '.join(e['command'])}?"):
            return
        self.status.config(text=f"Running {' '.join(e['command'])}…")
        self.progress.start(10)
        def work():
            res = run_safe_action(e, dry_run=False)
            def show():
                self.progress.stop(); self.status.config(text="Ready.")
                messagebox.showinfo("Safe action", str(res)[:800])
            self.after(0, show)
        threading.Thread(target=work, daemon=True).start()

    # ---------- system cleanup / AI summary ----------
    def system_cleanup_ui(self):
        # Measuring WinSxS/Windows.old can take seconds — never block the Tk thread.
        self.status.config(text="Checking system cleanup targets…")
        self.progress.start(10)
        def detect():
            try:
                items = system_cleanup_status()
            except Exception as exc:
                msg = str(exc)
                self.after(0, lambda: self._cleanup_failed(msg))
                return
            self.after(0, lambda: self._show_system_cleanup(items))
        threading.Thread(target=detect, daemon=True).start()

    def _cleanup_failed(self, msg):
        self.progress.stop()
        self.status.config(text="Ready.")
        messagebox.showerror("System cleanup", msg)

    def _show_system_cleanup(self, items):
        self.progress.stop()
        self.status.config(text="Ready.")
        if not items:
            messagebox.showinfo("System cleanup",
                                "Nothing detected (Windows.old, WinSxS, update cache, hiberfil).")
            return
        lines = [f"{i['name']}: {i['size_h']}" for i in items]
        detected = "Detected:\n" + "\n".join(lines)
        if not any(i.get("dism") for i in items):
            messagebox.showinfo(
                "System cleanup", detected +
                "\n\nNo DISM component-store cleanup target was detected."
                "\n- Windows.old: Disk Cleanup > Clean up system files."
                "\n- hiberfil.sys: powercfg /h off (only if you never hibernate).")
            return
        if not messagebox.askyesno(
                "System cleanup", detected +
                "\n\nRun official DISM component store cleanup? (admin, may take a while)"
                "\nDISM cleans WinSxS/update cache only — it does not remove Windows.old;"
                " use Disk Cleanup for that."):
            self.status.config(text="System cleanup cancelled.")
            return
        entry = {"action": "dism", "command": ["DISM.exe", "/Online", "/Cleanup-Image", "/StartComponentCleanup"], "note": ""}
        self.status.config(text="Running DISM component cleanup…")
        self.progress.start(10)
        def work():
            res = run_safe_action(entry, dry_run=False)
            def show():
                self.progress.stop(); self.status.config(text="Ready.")
                messagebox.showinfo("System cleanup", str(res)[:800])
            self.after(0, show)
        threading.Thread(target=work, daemon=True).start()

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
        win.geometry("600x500")
        checks = {}
        for cat, items in sorted(by_cat.items(), key=lambda kv: -sum(f.size_bytes for f in kv[1])):
            var = tk.BooleanVar(value=False)
            checks[cat] = var
            suffix = "  · emptied permanently" if recycle_bin_drive(cat) else ""
            count = sum(getattr(f, "item_count", 1) or 1 for f in items)
            ttk.Checkbutton(win, text=f"{cat}  ({count:,} items, {fmt_size(sum(f.size_bytes for f in items))}){suffix}",
                            variable=var).pack(anchor="w", padx=12, pady=2)
        permanent = tk.BooleanVar(value=False)
        ttk.Checkbutton(win, text="Permanent delete files (default: quarantine first — undoable)",
                        variable=permanent).pack(anchor="w", padx=12, pady=6)
        elevate = tk.BooleanVar(value=True)
        ttk.Checkbutton(win, text="If Windows denies a file, offer to retry just it as administrator "
                                   "(one UAC prompt)",
                        variable=elevate).pack(anchor="w", padx=12, pady=(0, 6))
        status = tk.StringVar(value="")
        ttk.Label(win, textvariable=status, foreground=MUTED).pack(anchor="w", padx=12)
        btn = ttk.Button(win, text="Clean approved categories")
        btn.pack(pady=10)

        def run():
            approved = {c for c, v in checks.items() if v.get()}
            if not approved:
                messagebox.showinfo("Clean", "No categories approved — nothing deleted.")
                return
            file_cats = {c for c in approved if recycle_bin_drive(c) is None}
            bin_drives = sorted({d for c in approved if (d := recycle_bin_drive(c))})
            if file_cats and not is_admin():
                if permanent.get():
                    question = ("There is no system restore point and files will be deleted "
                                "permanently.\n\nClean anyway?")
                else:
                    question = ("Creating a restore point needs administrator rights.\n\n"
                                "Quarantine keeps removed files undoable — clean anyway?")
                if not messagebox.askyesno("No restore point", question):
                    return
            btn.config(state="disabled")
            status.set("Working… restore point and cleaning can take a while for large categories.")
            self.progress.start(10)

            def work():
                try:
                    notes, res, bin_results = [], None, {}
                    if file_cats:
                        _ok, detail = create_restore_point()
                        notes.append(f"Restore point: {detail}")
                        # Only the approved categories: everything else would be
                        # reported as "skipped (category not approved)" noise.
                        selected = [f for f in green if f.category in file_cats]
                        res = clean(selected, confirm=True, categories=file_cats,
                                    permanent=permanent.get())
                    for letter, r in empty_recycle_bins(bin_drives, dry_run=False).items():
                        bin_results[f"Recycle Bin ({letter}:)"] = r.get("message") or "done"
                    self.after(0, lambda: self._clean_done(win, btn, notes, res, bin_results,
                                                           elevate.get()))
                except Exception as exc:  # keep this dialog usable on any failure
                    err = str(exc)
                    self.after(0, lambda: self._clean_failed(win, btn, status, err))

            threading.Thread(target=work, daemon=True).start()

        btn.config(command=run)

    def _clean_done(self, win, btn, notes, res, bin_results, allow_elevate=True):
        self.progress.stop()
        btn.config(state="normal")
        lines = []
        denied = (res or {}).get("needs_admin") or []
        if res is not None:
            n = sum(1 for d in res["deleted"] if d.get("action") in ("quarantined", "deleted"))
            lines.append(f"Handled {_count(n, 'item')}.")
            if res.get("freed_bytes"):
                lines.append(f"Permanently freed: {fmt_size(res['freed_bytes'])}.")
            if res.get("quarantined_bytes"):
                lines.append(f"Moved to quarantine: {fmt_size(res['quarantined_bytes'])} — "
                             "space returns when you empty it (Quarantine tab).")
            if res.get("quarantine"):
                lines.append(f"Quarantine: {res['quarantine']}")
            skipped = res.get("skipped") or []
            if skipped:
                reasons = sorted({human_reason(s.get("why", "")) for s in skipped})
                lines.append(f"Skipped {_count(len(skipped), 'item')}: " + "; ".join(reasons[:3]))
            if denied:
                lines.append(f"Needs administrator: {_count(len(denied), 'item')}, "
                             f"{fmt_size(sum(d.get('size', 0) for d in denied))} "
                             "(access denied — still on disk).")
            retention = res.get("retention") or {}
            if retention.get("removed"):
                lines.append(f"Quarantine policy: purged {len(retention['removed'])} old/oversize "
                             f"items, freed {fmt_size(retention.get('bytes', 0))}.")
        for label, msg in (bin_results or {}).items():
            lines.append(f"{label}: {msg}")
        lines.extend(notes)
        self.refresh_quarantine()
        messagebox.showinfo("Cleanup result", "\n".join(lines))
        if denied and allow_elevate:
            size = sum(d.get("size", 0) for d in denied)
            if messagebox.askyesno(
                    "Administrator rights needed",
                    f"{len(denied)} item(s), {fmt_size(size)}, are still there because Windows "
                    "denied access to them.\n\nRetry just these elevated? Windows shows one "
                    "UAC prompt, the same cleanup runs in an administrator process for only "
                    "these paths, then it exits."):
                self._elevated_retry(denied, bool(res.get("permanent")))
                return
        if win is not None:
            win.destroy()
        self.scan()

    def _elevated_retry(self, denied, permanent):
        self.status.config(text="Waiting for administrator approval…")
        self.progress.start(10)

        def work():
            try:
                res = elevated_delete(denied, permanent=permanent)
            except Exception as exc:  # never leave the dialog stuck
                res = {"ok": False, "results": [], "message": str(exc)}
            self.after(0, lambda: self._elevated_done(res))

        threading.Thread(target=work, daemon=True).start()

    def _elevated_done(self, res):
        self.progress.stop()
        self.status.config(text="Ready.")
        lines = format_elevated(res, fmt_size)
        if res.get("cancelled"):
            messagebox.showinfo("Elevated cleanup", "\n".join(lines))
        elif res.get("ok"):
            messagebox.showinfo("Elevated cleanup", "\n".join(lines))
        else:
            messagebox.showwarning("Elevated cleanup", "\n".join(lines))
        self.refresh_quarantine()
        self.scan()

    def _clean_failed(self, win, btn, status, e):
        self.progress.stop()
        btn.config(state="normal")
        status.set(f"Clean failed: {e}")
        messagebox.showerror("Clean failed", str(e))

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
        self.status.config(text=f"Moving {match.name}…")
        self.progress.start(10)
        def work():
            try:
                res = junction_move(
                    match, target, dry_run=False,
                    progress=lambda done, total: self.after(
                        0, lambda: self.status.config(
                            text=f"Copying {match.name}: {fmt_size(done)} / {fmt_size(total)}")))
            except Exception as e:
                res = {"ok": False, "error": str(e)}
            self.after(0, lambda: self._junction_done(res, win))
        threading.Thread(target=work, daemon=True).start()

    def _junction_done(self, res, win):
        self.progress.stop(); self.status.config(text="Ready.")
        messagebox.showinfo("Move result", str(res))
        win.destroy(); self.scan()

    def _remove_junc(self, match, win):
        res = remove_junction(match.install_location.strip('"'))
        messagebox.showinfo("Remove junction", str(res))
        win.destroy(); self.scan()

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
