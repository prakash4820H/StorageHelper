"""Tkinter GUI (v1.1 UI). Run: python -m storage_helper.gui (or double-click run.bat)"""
from __future__ import annotations
import queue
import sys
import threading
import tkinter as tk
from datetime import datetime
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
PANEL_2 = "#172033"     # toolbar / table header
FIELD = "#0b1220"       # inputs and table body
FG = "#f1f5f9"          # near-white text
MUTED = "#a8b6c9"       # secondary text (>= 4.5:1 on BG and PANEL)
ACCENT = "#38bdf8"      # sky blue (matches icon)
ACCENT_DARK = "#0c4a6e"
GOOD = "#22c55e"        # drive <70% full
WARN = "#f59e0b"        # drive 70-90%
BAD = "#ef4444"         # drive >90% full
GOOD_TEXT = "#4ade80"   # lighter variants for text on dark backgrounds
WARN_TEXT = "#fbbf24"
BAD_TEXT = "#f87171"
SELECTED = "#155e75"
RISK_COLORS = {"green": "#0f2a20", "yellow": "#2b230f", "red": "#2b1517"}
RISK_TEXT = {"green": "#86efac", "yellow": "#fcd34d", "red": "#fca5a5"}
MAX_SCAN_ROWS = 3000    # keep the tree responsive on 40k+ finding scans


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}" + ("" if n == 1 else "s")


def _usage_color(pct: float) -> str:
    return GOOD if pct < 70 else (WARN if pct < 90 else BAD)


def _usage_text_color(pct: float) -> str:
    return GOOD_TEXT if pct < 70 else (WARN_TEXT if pct < 90 else BAD_TEXT)


def _fmt_time(stamp: str) -> str:
    try:
        return datetime.fromisoformat(stamp).astimezone().strftime("%Y-%m-%d %H:%M")
    except (TypeError, ValueError):
        return stamp


def _size_bar(size: int, max_size: int) -> str:
    if max_size <= 0:
        return fmt_size(size)
    n = min(10, int(10 * size / max_size)) if size else 0
    return f"{'█' * n}{'·' * (10 - n)} {fmt_size(size)}"


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("StorageHelper — Windows Drive Scanner & Cleaner")
        self.geometry("1160x760")
        self.minsize(1000, 660)
        self._set_icon()
        self.apps, self.findings = [], []
        self._scan_rows: list[tuple] = []   # (risk, size, category, path, reason)
        self._sort_col: str | None = None
        self._sort_desc = True
        self._render_job = None
        self._quarantine_entries: dict[str, dict] = {}
        self._scan_status_text = "Ready — run a scan to see what is taking space."
        self._job = None
        self._ui_queue: queue.Queue = queue.Queue()
        self._poll_job = None
        self._style()
        self._build()

    def _set_icon(self):
        from pathlib import Path
        ico = Path(__file__).with_name("icon.ico")
        if ico.exists():
            try:
                self.iconbitmap(str(ico))
            except tk.TclError:
                pass

    def _style(self):
        s = ttk.Style()
        s.theme_use("clam")
        s.configure(".", background=BG, foreground=FG, font=("Segoe UI", 10))
        s.configure("TButton", background="#22304a", foreground=FG, padding=(10, 5),
                    borderwidth=0, focusthickness=0)
        s.map("TButton",
              background=[("disabled", "#1a2436"), ("pressed", ACCENT_DARK), ("active", "#2e405e")],
              foreground=[("disabled", "#5b6b82"), ("pressed", FG), ("active", FG)])
        s.configure("Accent.TButton", background=ACCENT, foreground="#05202e",
                    font=("Segoe UI", 10, "bold"))
        s.map("Accent.TButton",
              background=[("pressed", "#0ea5e9"), ("active", "#7dd3fc")],
              foreground=[("pressed", "#05202e"), ("active", "#05202e")])
        s.configure("TCheckbutton", background=BG, foreground=FG,
                    indicatorbackground=FIELD, indicatorforeground=ACCENT)
        s.map("TCheckbutton", background=[("active", BG)],
              indicatorbackground=[("selected", FIELD), ("active", "#2e405e")],
              indicatorforeground=[("selected", ACCENT), ("active", ACCENT)],
              foreground=[("disabled", MUTED)])
        s.configure("TLabel", background=BG, foreground=FG)
        s.configure("Muted.TLabel", background=BG, foreground=MUTED)
        s.configure("Card.TLabel", background=PANEL, foreground=FG)
        s.configure("CardMuted.TLabel", background=PANEL, foreground=MUTED)
        s.configure("Toolbar.TLabel", background=PANEL_2, foreground=FG)
        s.configure("TFrame", background=BG)
        s.configure("Card.TFrame", background=PANEL)
        s.configure("Toolbar.TFrame", background=PANEL_2)
        s.configure("TLabelframe", background=BG, bordercolor="#334155", relief="solid", borderwidth=1)
        s.configure("TLabelframe.Label", background=BG, foreground=MUTED,
                    font=("Segoe UI", 9, "bold"))
        s.configure("TNotebook", background=BG, borderwidth=0, tabmargins=(0, 4, 0, 0))
        s.configure("TNotebook.Tab", background=PANEL, foreground=MUTED, padding=(16, 8))
        s.map("TNotebook.Tab", background=[("selected", BG), ("active", "#243449")],
              foreground=[("selected", FG), ("active", FG)])
        s.configure("TEntry", fieldbackground=FIELD, foreground=FG, insertcolor=FG,
                    bordercolor="#334155", lightcolor="#334155", darkcolor="#334155", padding=4)
        s.map("TEntry", fieldbackground=[("disabled", PANEL)], foreground=[("disabled", MUTED)])
        s.configure("TCombobox", fieldbackground=FIELD, background=PANEL, foreground=FG,
                    arrowcolor=MUTED, bordercolor="#334155", padding=4)
        s.map("TCombobox",
              fieldbackground=[("readonly", FIELD), ("disabled", PANEL)],
              foreground=[("readonly", FG), ("disabled", MUTED)],
              selectbackground=[("readonly", FIELD)], selectforeground=[("readonly", FG)],
              background=[("active", "#2e405e")])
        self.option_add("*TCombobox*Listbox.background", FIELD)
        self.option_add("*TCombobox*Listbox.foreground", FG)
        self.option_add("*TCombobox*Listbox.selectBackground", SELECTED)
        self.option_add("*TCombobox*Listbox.selectForeground", "white")
        s.configure("Treeview", background=FIELD, foreground=FG, fieldbackground=FIELD,
                    rowheight=27, borderwidth=0, relief="flat", font=("Consolas", 9))
        s.map("Treeview", background=[("selected", SELECTED)], foreground=[("selected", "white")])
        s.configure("Treeview.Heading", background=PANEL, foreground=FG, relief="flat",
                    padding=(8, 6), font=("Segoe UI", 9, "bold"))
        s.map("Treeview.Heading", background=[("active", "#2e405e")])
        s.configure("Vertical.TScrollbar", background=PANEL, troughcolor=BG, arrowcolor=MUTED,
                    borderwidth=0, width=14, arrowsize=12, gripcount=0)
        s.map("Vertical.TScrollbar", background=[("active", "#334155")])
        s.configure("Horizontal.TScrollbar", background=PANEL, troughcolor=BG, arrowcolor=MUTED,
                    borderwidth=0)
        # Arrow-free rail: the clam arrow buttons render as stacked triangles at
        # small sizes, which looks broken on a dark theme.
        s.layout("Slim.Vertical.TScrollbar", [
            ("Vertical.Scrollbar.trough", {"sticky": "ns", "children": [
                ("Vertical.Scrollbar.thumb", {"expand": "1", "sticky": "nswe"})]})])
        s.configure("Slim.Vertical.TScrollbar", background="#334155", troughcolor=FIELD,
                    borderwidth=0, width=10, relief="flat")
        s.map("Slim.Vertical.TScrollbar", background=[("active", "#475569")])
        s.configure("Horizontal.TProgressbar", background=ACCENT, troughcolor=PANEL,
                    bordercolor=BG, lightcolor=ACCENT, darkcolor=ACCENT, thickness=9)
        for name, color in (("Green", GOOD), ("Yellow", WARN), ("Red", BAD)):
            s.configure(f"{name}.Horizontal.TProgressbar", background=color, troughcolor=PANEL)
            s.configure(f"{name}.Card.Horizontal.TProgressbar", background=color,
                        troughcolor=FIELD, thickness=7)

    # ---------- layout ----------
    def _build(self):
        self.configure(bg=BG)
        header = ttk.Frame(self, padding=(10, 8)); header.pack(fill="x")
        left = ttk.Frame(header); left.pack(side="left", padx=(0, 18))
        ttk.Label(left, text="StorageHelper", font=("Segoe UI", 16, "bold")).pack(anchor="w")
        ttk.Label(left, text="local · read-only until you approve a clean",
                  style="Muted.TLabel", font=("Segoe UI", 9)).pack(anchor="w")
        self.cards_frame = ttk.Frame(header)
        self.cards_frame.pack(side="left", fill="x", expand=True)
        self.drive_cards: dict[str, ttk.Progressbar] = {}
        self._draw_drive_cards()

        # Bottom widgets are packed before the table so a tall table on a short
        # display can never push the Explain panel or status bar off-screen.
        status = ttk.Frame(self, padding=(8, 6)); status.pack(side="bottom", fill="x")
        self.progress = ttk.Progressbar(status, mode="indeterminate", length=150)
        self.status = ttk.Label(status, text="Ready — the scanner is read-only; nothing is deleted until you approve a clean.")
        self.status.pack(side="left", padx=10)
        self.cancel_btn = ttk.Button(status, text="Cancel", command=self.cancel_job,
                                    state="disabled")
        self.cancel_btn.pack(side="right")
        self._build_explain_panel()

        self.nb = ttk.Notebook(self); self.nb.pack(fill="both", expand=True, padx=10, pady=(2, 4))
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

        self.bind("<F5>", lambda e: self.scan())
        self.bind("<Control-f>", lambda e: self.search.focus_set())
        self._last_tab = self.nb.select()
        self.nb.bind("<<NotebookTabChanged>>", self._tab_changed)
        self._poll_job = self.after(50, self._poll_ui)

    # ---------- worker -> UI hand-off ----------
    def _post(self, callback):
        """Queue a UI update. Worker threads must never touch Tk themselves:
        calling `after` off the main thread raises "main thread is not in main loop"."""
        self._ui_queue.put(callback)

    def _poll_ui(self):
        try:
            while True:
                callback = self._ui_queue.get_nowait()
                try:
                    callback()
                except Exception:
                    self.report_callback_exception(*sys.exc_info())
        except queue.Empty:
            pass
        self._poll_job = self.after(50, self._poll_ui)

    def destroy(self):
        try:
            progress = getattr(self, "progress", None)
            if progress is not None:
                progress.stop()
        except tk.TclError:
            pass
        job = getattr(self, "_poll_job", None)
        if job is not None:
            try:
                self.after_cancel(job)
            except tk.TclError:
                pass
        super().destroy()

    def _tab_changed(self, _event=None):
        selected = self.nb.select()
        if not selected or selected == getattr(self, "_last_tab", None):
            return
        self._last_tab = selected
        tab = self.nb.nametowidget(selected)
        hints = {
            self.scan_tab: self._scan_status_text,
            self.big_tab: "Pick Biggest files or Biggest folders — each result is explained in the panel below.",
            self.apps_tab: "Select an app, choose a target drive, then Move selected… to see the plan first.",
            self.diff_tab: "Compare two saved snapshots to see what grew or shrank.",
            self.quarantine_tab: (
                f"Quarantine: {len(self._quarantine_entries)} entries — restore, purge or empty them; "
                f"auto-purge after {QUARANTINE_MAX_AGE_DAYS} days or "
                f"{fmt_size(QUARANTINE_MAX_BYTES)}."),
        }
        self.status.config(text=hints.get(tab, ""))

    def _begin_job(self):
        """Start a cancellable read-only job and return its token."""
        token = object()
        self._job = token
        self.cancel_btn.config(state="normal")
        self._progress_on()
        return token

    def _job_done(self, token) -> bool:
        """False when the job was cancelled (or replaced) — drop its results."""
        if token is not self._job:
            return False
        self._job = None
        self.cancel_btn.config(state="disabled")
        self._progress_off()
        return True

    def cancel_job(self):
        if self._job is None:
            return
        self._job = None
        self.cancel_btn.config(state="disabled")
        self._progress_off()
        self.status.config(text="Cancelled — results from this background step were discarded.")

    def _progress_on(self):
        if not self.progress.winfo_ismapped():
            self.progress.pack(side="left", before=self.status)
        self.progress.start(10)

    def _progress_off(self):
        self.progress.stop()
        self.progress.pack_forget()

    def _build_explain_panel(self):
        panel = ttk.LabelFrame(self, text="Explain", padding=(8, 6))
        panel.pack(side="bottom", fill="x", padx=10, pady=(0, 4))
        head = ttk.Frame(panel); head.pack(fill="x")
        ttk.Label(head, text="What it is · is it safe · the official way to clean it",
                  style="Muted.TLabel", font=("Segoe UI", 9)).pack(side="left")
        self.safe_btn = ttk.Button(head, text="Run safe action",
                                   command=self._run_explain_action, state="disabled")
        self.safe_btn.pack(side="right")
        body = ttk.Frame(panel); body.pack(fill="both", expand=True, pady=(6, 0))
        self.explain_text = tk.Text(body, height=5, bg=FIELD, fg=FG, insertbackground=FG,
                                    relief="flat", wrap="word", padx=10, pady=8,
                                    selectbackground=SELECTED, font=("Segoe UI", 9))
        vsb = ttk.Scrollbar(body, orient="vertical", command=self.explain_text.yview,
                            style="Slim.Vertical.TScrollbar")
        self.explain_text.configure(yscrollcommand=vsb.set)
        self.explain_text.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        self.explain_text.insert("1.0", "Select a row and double-click it (or press Enter) to see what it is and whether it's safe to delete.")
        self.explain_text.config(state="disabled")
        self.explain_entry = None

    def _draw_drive_cards(self):
        for w in self.cards_frame.winfo_children():
            w.destroy()
        self.drive_cards = {}
        for d in list_drives():
            u = drive_usage(d)
            card = ttk.Frame(self.cards_frame, style="Card.TFrame", padding=(9, 6))
            card.pack(side="left", padx=5)
            pct = (u["used"] / u["total"] * 100) if u["total"] else 0
            color = _usage_color(pct)
            ttk.Label(card, text=f"{d}   {fmt_size(u['used'])} / {fmt_size(u['total'])}",
                      style="Card.TLabel", font=("Segoe UI", 9, "bold")).pack(anchor="w")
            ttk.Label(card, text=f"{pct:.0f}% used", style="CardMuted.TLabel",
                      font=("Segoe UI", 8), foreground=_usage_text_color(pct)).pack(anchor="w")
            style = "Green.Card.Horizontal.TProgressbar" if color == GOOD else (
                "Yellow.Card.Horizontal.TProgressbar" if color == WARN
                else "Red.Card.Horizontal.TProgressbar")
            bar = ttk.Progressbar(card, maximum=100, value=pct, length=180, style=style)
            bar.pack(pady=(3, 0))
            self.drive_cards[d] = bar

    def _tree(self, parent, cols, sortable: bool = False):
        frame = ttk.Frame(parent); frame.pack(fill="both", expand=True, padx=6, pady=(0, 6))
        frame.rowconfigure(0, weight=1); frame.columnconfigure(0, weight=1)
        tree = ttk.Treeview(frame, columns=[c for c, _ in cols], show="headings",
                            selectmode="extended")
        vsb = ttk.Scrollbar(frame, orient="vertical", command=tree.yview,
                            style="Slim.Vertical.TScrollbar")
        tree.configure(yscrollcommand=vsb.set)
        tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        for c, w in cols:
            tree.column(c, width=w, minwidth=60, anchor="w",
                        stretch=c in ("path", "reason", "name", "location", "note"))
            if sortable:
                tree.heading(c, text=c.capitalize(), anchor="w",
                             command=lambda c=c: self._sort_scan(c))
            else:
                tree.heading(c, text=c.capitalize(), anchor="w")
        return tree

    def _build_scan_tab(self):
        actions = ttk.Frame(self.scan_tab, style="Toolbar.TFrame", padding=(8, 7))
        actions.pack(fill="x")
        ttk.Button(actions, text="Scan my drive", style="Accent.TButton",
                   command=self.scan).pack(side="left")
        ttk.Button(actions, text="Clean safe items…",
                   command=self.clean_dialog).pack(side="left", padx=(8, 0))
        ttk.Button(actions, text="Save snapshot",
                   command=self.save_snapshot_ui).pack(side="left", padx=(8, 0))
        ttk.Button(actions, text="System cleanup",
                   command=self.system_cleanup_ui).pack(side="left", padx=(8, 0))
        ttk.Button(actions, text="AI summary",
                   command=self.ai_summary_ui).pack(side="left", padx=(8, 0))
        ttk.Label(actions, text="F5 rescans · Ctrl+F searches", style="Toolbar.TLabel",
                  foreground=MUTED, font=("Segoe UI", 8)).pack(side="right")

        bar = ttk.Frame(self.scan_tab, style="Toolbar.TFrame", padding=(8, 6))
        bar.pack(fill="x", pady=(1, 0))
        ttk.Label(bar, text="Search", style="Toolbar.TLabel").pack(side="left")
        self.search = ttk.Entry(bar, width=26); self.search.pack(side="left", padx=(6, 12))
        self.search.bind("<KeyRelease>", self._queue_render)
        self.search.bind("<Escape>", lambda e: (self.search.delete(0, "end"), self._render_scan()))
        ttk.Label(bar, text="Risk", style="Toolbar.TLabel").pack(side="left")
        self.risk_filter = ttk.Combobox(bar, values=["All", "Green", "Yellow", "Red"],
                                        width=9, state="readonly")
        self.risk_filter.set("All")
        self.risk_filter.bind("<<ComboboxSelected>>", lambda e: self._render_scan())
        self.risk_filter.pack(side="left", padx=(6, 12))
        ttk.Label(bar, text="Drive", style="Toolbar.TLabel").pack(side="left")
        drives = [d.rstrip("\\/") for d in list_drives()]
        self.drive_filter = ttk.Combobox(bar, values=["All"] + drives, width=7, state="readonly")
        self.drive_filter.set("All")
        self.drive_filter.bind("<<ComboboxSelected>>", lambda e: self._render_scan())
        self.drive_filter.pack(side="left", padx=(6, 0))
        self.scan_hint = ttk.Label(bar, text="", style="Toolbar.TLabel", foreground=MUTED)
        self.scan_hint.pack(side="right")

        self._scan_labels = {"risk": "Risk", "size": "Size", "category": "Category",
                             "path": "Path", "reason": "Reason"}
        # Widths add up to ~940 px so the Reason text still fits at the 1000 px
        # minimum window; long paths are shown in full in the Explain panel.
        self.tree = self._tree(self.scan_tab,
                               [("risk", 70), ("size", 150), ("category", 155),
                                ("path", 275), ("reason", 290)], sortable=True)
        for risk in RISK_COLORS:
            self.tree.tag_configure(risk, background=RISK_COLORS[risk], foreground=FG)
        self.tree.bind("<Double-1>", lambda e: self.explain_selected())
        self.tree.bind("<Return>", lambda e: self.explain_selected())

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
        self.apps_tree = self._tree(self.apps_tab,
                                    [("drive", 60), ("app", 300), ("strategy", 140),
                                     ("size", 120), ("location", 460)])
        self.apps_tree.tag_configure("group", background=PANEL_2, foreground="#cbd5e1",
                                     font=("Segoe UI", 9, "bold"))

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
        self.refresh_quarantine()

    def refresh_quarantine(self):
        entries = list_quarantine()
        self._quarantine_entries = {e["name"]: e for e in entries}
        for i in self.q_tree.get_children():
            self.q_tree.delete(i)
        for e in entries:
            self.q_tree.insert("", "end", values=(e["name"], fmt_size(e["size"]),
                                                  e["original"] or "(unknown original)",
                                                  _fmt_time(e["time"])))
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
        if self._job is not None:
            self.status.config(text="A background step is still running — wait for it or press Cancel.")
            return
        token = self._begin_job()
        self.status.config(text="Scanning…")
        def run():
            try:
                apps, findings = full_scan()
            except Exception as exc:
                msg = str(exc)
                self._post(lambda: self._scan_failed(msg, token))
                return
            self._post(lambda: self._scan_done(token, apps, findings))
        threading.Thread(target=run, daemon=True).start()

    def _scan_done(self, token, apps, findings):
        if not self._job_done(token):
            return
        self.apps, self.findings = apps, findings
        self._show_scan()
        self._show_apps()

    def _scan_failed(self, e, token=None):
        if token is not None and not self._job_done(token):
            return
        if token is None:
            self._progress_off()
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
        if not hasattr(self, "tree"):
            return
        for i in self.tree.get_children():
            self.tree.delete(i)
        q = self.search.get().lower().strip() if hasattr(self, "search") else ""
        risk_f = (self.risk_filter.get() if hasattr(self, "risk_filter") else "All").lower()
        drive_f = (self.drive_filter.get() if hasattr(self, "drive_filter") else "All").rstrip("\\/").upper()
        rows = [r for r in self._scan_rows
                if (risk_f == "all" or r[0] == risk_f)
                and (drive_f == "ALL" or r[3][:2].rstrip("\\/").upper() == drive_f)
                and (not q or q in r[3].lower() or q in r[2].lower())]
        if self._sort_col:
            idx = {"risk": 0, "size": 1, "category": 2, "path": 3, "reason": 4}[self._sort_col]
            if self._sort_col == "risk":
                order = {"green": 0, "yellow": 1, "red": 2}
                rows = sorted(rows, key=lambda r: order.get(r[0], 3), reverse=self._sort_desc)
            else:
                rows = sorted(rows, key=lambda r: r[idx], reverse=self._sort_desc)
        total = len(rows)
        shown = rows[:MAX_SCAN_ROWS]
        max_sz = max((r[1] for r in shown), default=0)
        for risk, size, cat, path, reason in shown:
            self.tree.insert("", "end",
                             values=(risk.capitalize(), _size_bar(size, max_sz), cat, path,
                                     " " + reason),  # breathing room from the path cell
                             tags=(risk,))
        green = sum(r[1] for r in self._scan_rows if r[0] == "green")
        if total > len(shown):
            text = (f"Showing first {len(shown):,} of {total:,} matches — narrow the search "
                    f"or filters · {fmt_size(green)} green in scan")
        elif self._scan_rows:
            text = f"{total:,}/{len(self._scan_rows):,} findings · {fmt_size(green)} safe to reclaim"
        else:
            text = "Ready — run a scan to see what is taking space."
        self.scan_hint.config(text=f"{total:,} rows" if self._scan_rows else "")
        self._scan_status_text = text
        if not self.nb.select() or self.nb.nametowidget(self.nb.select()) is self.scan_tab:
            self.status.config(text=text)
        self._refresh_headings()

    def _refresh_headings(self):
        for col, label in self._scan_labels.items():
            arrow = ""
            if self._sort_col == col:
                arrow = " ▼" if self._sort_desc else " ▲"
            self.tree.heading(col, text=label + arrow)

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
            self.apps_tree.insert("", "end",
                                  values=(drive, f"— {len(lst)} apps —", "", "", ""),
                                  tags=("group",))
            for a in lst:
                self.apps_tree.insert("", "end", values=(drive, a.name, move_strategy(a),
                                                         fmt_size(a.size_bytes), a.install_location))

    # ---------- biggest ----------
    def show_biggest(self):
        self.nb.select(self.big_tab)
        if self._job is not None:
            self.status.config(text="A background step is still running — wait for it or press Cancel.")
            return
        token = self._begin_job()
        self.status.config(text="Finding biggest files...")
        def run():
            stats: dict = {}
            try:
                items = biggest_files(top=100, stats=stats)
            except Exception as exc:
                msg = str(exc)
                self._post(lambda: self._biggest_failed(msg, token))
                return
            self._post(lambda: self._biggest_done(token, items, stats))
        threading.Thread(target=run, daemon=True).start()

    def _biggest_failed(self, msg, token):
        if not self._job_done(token):
            return
        messagebox.showerror("Biggest files", msg)

    def _biggest_done(self, token, items, stats):
        if not self._job_done(token):
            return
        for i in self.big_tree.get_children():
            self.big_tree.delete(i)
        for sz, p in items:
            e = explain(p)
            self.big_tree.insert("", "end", values=(fmt_size(sz), e["name"], p, e["safe"]))
        if stats.get("truncated"):
            self.status.config(text=f"Biggest files: hit the {stats['max_files_per_root']:,}-files/root cap — some files not examined")

    def show_biggest_folders(self):
        self.nb.select(self.big_tab)
        if self._job is not None:
            self.status.config(text="A background step is still running — wait for it or press Cancel.")
            return
        token = self._begin_job()
        self.status.config(text="Measuring folders...")
        def run():
            try:
                items = biggest_folders(top=50)
            except Exception as exc:
                msg = str(exc)
                self._post(lambda: self._biggest_failed(msg, token))
                return
            self._post(lambda: self._folders_done(token, items))
        threading.Thread(target=run, daemon=True).start()

    def _folders_done(self, token, items):
        if not self._job_done(token):
            return
        for i in self.big_tree.get_children():
            self.big_tree.delete(i)
        for sz, p in items:
            self.big_tree.insert("", "end", values=(fmt_size(sz), "folder", p, ""))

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
        body = [e["name"], str(path), f"Safe? {e['safe']}", "", e["what"], "", e["note"]]
        self.explain_text.insert("1.0", "\n".join(body))
        self.explain_text.config(state="disabled")
        self.safe_btn.config(state="normal" if e.get("command") else "disabled")

    def _run_explain_action(self):
        e = self.explain_entry
        if not e or not e.get("command"):
            self.status.config(text="No automatic safe action for this item — see the Explain text.")
            return
        if not messagebox.askyesno("Safe action", f"Run {' '.join(e['command'])}?"):
            return
        self.status.config(text=f"Running {' '.join(e['command'])}…")
        self._progress_on()
        def work():
            res = run_safe_action(e, dry_run=False)
            def show():
                self._progress_off(); self.status.config(text="Ready.")
                messagebox.showinfo("Safe action", str(res)[:800])
            self._post(show)
        threading.Thread(target=work, daemon=True).start()

    # ---------- system cleanup / AI summary ----------
    def system_cleanup_ui(self):
        # Measuring WinSxS/Windows.old can take seconds — never block the Tk thread.
        self.status.config(text="Checking system cleanup targets…")
        self._progress_on()
        def detect():
            try:
                items = system_cleanup_status()
            except Exception as exc:
                msg = str(exc)
                self._post(lambda: self._cleanup_failed(msg))
                return
            self._post(lambda: self._show_system_cleanup(items))
        threading.Thread(target=detect, daemon=True).start()

    def _cleanup_failed(self, msg):
        self._progress_off()
        self.status.config(text="Ready.")
        messagebox.showerror("System cleanup", msg)

    def _show_system_cleanup(self, items):
        self._progress_off()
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
        self._progress_on()
        def work():
            res = run_safe_action(entry, dry_run=False)
            def show():
                self._progress_off(); self.status.config(text="Ready.")
                messagebox.showinfo("System cleanup", str(res)[:800])
            self._post(show)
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
            self._post(lambda: (self.status.config(text="Ready."),
                                messagebox.showinfo("AI summary", summary or "AI unavailable (Ollama not running?)")))
        threading.Thread(target=run, daemon=True).start()

    def remove_junction_ui(self):
        from tkinter import simpledialog
        path = simpledialog.askstring("Remove junction", "Junction path to remove (data is kept):")
        if not path:
            return
        res = remove_junction(path)
        messagebox.showinfo("Remove junction", str(res))

    # ---------- dialogs ----------
    def _center(self, win):
        win.update_idletasks()
        w, h = win.winfo_width(), win.winfo_height()
        x = self.winfo_rootx() + max(0, (self.winfo_width() - w) // 2)
        y = self.winfo_rooty() + max(0, (self.winfo_height() - h) // 3)
        win.geometry(f"+{x}+{y}")

    # ---------- clean dialog ----------
    def clean_dialog(self):
        green = [f for f in self.findings if f.risk is Risk.GREEN]
        if not green:
            messagebox.showinfo("Clean", "Scan first — nothing to clean yet.")
            return
        by_cat = group_by_category(green)
        win = tk.Toplevel(self); win.title("Clean safe items — approve categories")
        win.geometry("640x560"); win.minsize(560, 440)
        win.configure(bg=BG); win.transient(self)
        ttk.Label(win, text="Choose what to clean. Only safe items are listed, and nothing runs "
                            "until you press Clean.", style="Muted.TLabel",
                  wraplength=600).pack(anchor="w", padx=14, pady=(12, 6))

        list_wrap = ttk.Frame(win); list_wrap.pack(fill="both", expand=True, padx=12)
        canvas = tk.Canvas(list_wrap, bg=BG, highlightthickness=0, bd=0)
        vsb = ttk.Scrollbar(list_wrap, orient="vertical", command=canvas.yview,
                            style="Slim.Vertical.TScrollbar")
        canvas.configure(yscrollcommand=vsb.set)
        canvas.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        inner = ttk.Frame(canvas)
        inner_id = canvas.create_window((0, 0), window=inner, anchor="nw")
        inner.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(inner_id, width=e.width))
        canvas.bind("<MouseWheel>", lambda e: canvas.yview_scroll(int(-e.delta / 120), "units"))

        checks = {}
        for cat, items in sorted(by_cat.items(), key=lambda kv: -sum(f.size_bytes for f in kv[1])):
            var = tk.BooleanVar(value=False)
            checks[cat] = var
            suffix = "  · emptied permanently" if recycle_bin_drive(cat) else ""
            count = sum(getattr(f, "item_count", 1) or 1 for f in items)
            cb = ttk.Checkbutton(
                inner, variable=var,
                text=f"{cat}  ({count:,} items, {fmt_size(sum(f.size_bytes for f in items))}){suffix}")
            cb.pack(anchor="w", padx=6, pady=3, fill="x")
            cb.bind("<MouseWheel>", lambda e: canvas.yview_scroll(int(-e.delta / 120), "units"))

        options = ttk.Frame(win); options.pack(fill="x", padx=14, pady=(8, 0))
        permanent = tk.BooleanVar(value=False)
        ttk.Checkbutton(options, text="Permanently delete files instead of quarantining them",
                        variable=permanent).pack(anchor="w", pady=2)
        elevate = tk.BooleanVar(value=True)
        ttk.Checkbutton(options, text="If Windows denies a file, offer to retry just that one as "
                                       "administrator (one UAC prompt)",
                        variable=elevate).pack(anchor="w", pady=2)
        ttk.Label(options, text="Default is quarantine: files stay undoable in the Quarantine tab "
                                "until you purge them.", style="Muted.TLabel",
                  font=("Segoe UI", 8)).pack(anchor="w", pady=(4, 0))

        status = tk.StringVar(value="")
        ttk.Label(win, textvariable=status, foreground=MUTED).pack(anchor="w", padx=14, pady=(8, 0))
        buttons = ttk.Frame(win); buttons.pack(pady=10)
        ttk.Button(buttons, text="Cancel", command=win.destroy).pack(side="left", padx=6)
        btn = ttk.Button(buttons, text="Clean approved categories")
        btn.pack(side="left", padx=6)
        # Keep the Tk variables alive with the window: collecting them from a
        # worker thread's GC triggers "main thread is not in main loop".
        win._vars = (checks, permanent, elevate, status)
        self._center(win)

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
            self._progress_on()
            permanent_flag = permanent.get()
            allow_elevate = elevate.get()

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
                                    permanent=permanent_flag)
                    for letter, r in empty_recycle_bins(bin_drives, dry_run=False).items():
                        bin_results[f"Recycle Bin ({letter}:)"] = r.get("message") or "done"
                    self._post(lambda: self._clean_done(win, btn, notes, res, bin_results,
                                                        allow_elevate))
                except Exception as exc:  # keep this dialog usable on any failure
                    err = str(exc)
                    self._post(lambda: self._clean_failed(win, btn, status, err))

            threading.Thread(target=work, daemon=True).start()

        btn.config(command=run)

    def _clean_done(self, win, btn, notes, res, bin_results, allow_elevate=True):
        self._progress_off()
        if btn is not None and btn.winfo_exists():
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
        if win is not None and win.winfo_exists():
            win.destroy()
        self.scan()

    def _elevated_retry(self, denied, permanent):
        self.status.config(text="Waiting for administrator approval…")
        self._progress_on()

        def work():
            try:
                res = elevated_delete(denied, permanent=permanent)
            except Exception as exc:  # never leave the dialog stuck
                res = {"ok": False, "results": [], "message": str(exc)}
            self._post(lambda: self._elevated_done(res))

        threading.Thread(target=work, daemon=True).start()

    def _elevated_done(self, res):
        self._progress_off()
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
        self._progress_off()
        if btn is not None and btn.winfo_exists():
            btn.config(state="normal")
        if win is not None and win.winfo_exists() and status is not None:
            status.set(f"Clean failed: {e}")
        messagebox.showerror("Clean failed", str(e))

    # ---------- move / AI (selection-based) ----------
    def _selected_app(self):
        sel = self.apps_tree.selection()
        if not sel:
            return None
        values = self.apps_tree.item(sel[0], "values")
        if len(values) < 5:
            return None
        name, location = str(values[1]), str(values[4])
        return next((a for a in self.apps
                     if a.name == name and a.install_location == location), None)

    def move_dialog(self):
        match = self._selected_app()
        if not match:
            messagebox.showinfo("Move", "Select an app in the Apps tab first.")
            return
        target = self.target_combo.get()
        plan = plan_move(match, target)
        win = tk.Toplevel(self); win.title(f"Move plan — {match.name}")
        win.geometry("620x480"); win.minsize(520, 380)
        win.configure(bg=BG); win.transient(self)
        ttk.Label(win, text=f"{match.name} → {target}",
                  font=("Segoe UI", 13, "bold")).pack(padx=14, pady=(12, 2), anchor="w")
        ttk.Label(win, text=f"Strategy: {plan['strategy']}",
                  style="Muted.TLabel").pack(padx=14, anchor="w")
        body = ttk.Frame(win); body.pack(fill="both", expand=True, padx=14, pady=10)
        txt = tk.Text(body, height=14, bg=FIELD, fg=FG, insertbackground=FG, relief="flat",
                      wrap="word", padx=10, pady=8, selectbackground=SELECTED)
        vsb = ttk.Scrollbar(body, orient="vertical", command=txt.yview,
                            style="Slim.Vertical.TScrollbar")
        txt.configure(yscrollcommand=vsb.set)
        txt.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        txt.insert("1.0", "\n".join(plan.get("steps", [plan.get("error", "")])))
        txt.config(state="disabled")
        if plan.get("warning"):
            ttk.Label(win, text="Warning: " + plan["warning"], style="Muted.TLabel",
                      foreground=WARN_TEXT, wraplength=580).pack(anchor="w", padx=14)
        btns = ttk.Frame(win); btns.pack(fill="x", padx=14, pady=(6, 12))
        if plan["strategy"] == "junction":
            ttk.Button(btns, text="Execute junction move", style="Accent.TButton",
                       command=lambda: self._exec_junction(match, target, win)).pack(side="left")
        ttk.Button(btns, text="Remove junction at original path",
                   command=lambda: self._remove_junc(match, win)).pack(side="left", padx=8)
        ttk.Button(btns, text="Cancel", command=win.destroy).pack(side="right")
        self._center(win)

    def _exec_junction(self, match, target, win):
        if not messagebox.askyesno("Junction move", "Execute now? Launch-verified, rolls back on failure."):
            return
        self.status.config(text=f"Moving {match.name}…")
        self._progress_on()
        def work():
            try:
                res = junction_move(
                    match, target, dry_run=False,
                    progress=lambda done, total: self._post(
                        lambda: self.status.config(
                            text=f"Copying {match.name}: {fmt_size(done)} / {fmt_size(total)}")))
            except Exception as e:
                res = {"ok": False, "error": str(e)}
            self._post(lambda: self._junction_done(res, win))
        threading.Thread(target=work, daemon=True).start()

    def _junction_done(self, res, win):
        self._progress_off(); self.status.config(text="Ready.")
        messagebox.showinfo("Move result", str(res))
        if win is not None and win.winfo_exists():
            win.destroy()
        self.scan()

    def _remove_junc(self, match, win):
        res = remove_junction(match.install_location.strip('"'))
        messagebox.showinfo("Remove junction", str(res))
        if win is not None and win.winfo_exists():
            win.destroy()
        self.scan()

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
            self._post(show)
        threading.Thread(target=run, daemon=True).start()


def _enable_dpi_awareness():
    """Crisp text on scaled displays; harmless everywhere else."""
    if not sys.platform.startswith("win"):
        return
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass


def main():
    _enable_dpi_awareness()
    App().mainloop()


if __name__ == "__main__":
    main()
