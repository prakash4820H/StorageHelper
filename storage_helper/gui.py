"""Tkinter GUI (v1.1 UI). Run: python -m storage_helper.gui (or double-click run.bat)"""
from __future__ import annotations
import queue
import sys
import threading
import tkinter as tk
import tkinter.font as tkfont
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from .scanner import full_scan, biggest_files, biggest_folders, list_drives, drive_usage, group_by_drive
from .cleaner import (QUARANTINE_MAX_AGE_DAYS, QUARANTINE_MAX_BYTES, clean,
                      create_restore_point, default_quarantine_root, empty_quarantine,
                      empty_recycle_bins, group_by_category, is_admin, list_quarantine,
                      human_reason, purge_quarantine, recycle_bin_drive, restore_quarantine)
from .elevate import elevated_delete, format_elevated
from .mover import junction_move, move_strategy, plan_move, remove_junction
from .ai import AIModelError, OllamaClient, plan_move_with_ai
from .knowledge import explain, run_safe_action, system_cleanup_status
from .ai import summarize_report
from .snapshots import load_snapshot, diff_snapshots, save_snapshot
from .duplicates import find_duplicate_groups
from .ghosts import find_ghost_folders, GHOST_CATEGORY
from .reports import normalize_report_data, write_html_report
from .models import fmt_size, Risk

BG = "#fdfdfc"          # warm off-white canvas
PANEL = "#ffffff"       # white card / panel
PANEL_2 = "#f7f8f4"     # pale sage toolbar / sidebar
FIELD = "#ffffff"       # inputs and table body
FG = "#1a1a16"          # near-black ink
MUTED = "#6f6f64"       # secondary text (>= 4.5:1 on BG, PANEL and PANEL_2)
ACCENT = "#1a1a16"      # near-black primary action
ACCENT_DARK = "#000000"
PRIMARY_FG = "#ffffff"
SECONDARY = "#f4f4f0"
SECONDARY_HOVER = "#ecede6"
SECONDARY_PRESSED = "#e2e3db"
BORDER = "#ecece9"
BORDER_STRONG = "#dbdcd5"
GOOD = "#4e842e"        # drive <70% full
WARN = "#c77b00"        # drive 70-90%
BAD = "#c6370c"         # drive >90% full
GOOD_TEXT = "#3c6b22"   # readable variants for text on light backgrounds
WARN_TEXT = "#8a5600"
BAD_TEXT = "#a82d0d"
SELECTED = "#ecede6"
RISK_COLORS = {"green": "#eef5e8", "yellow": "#fbf3e2", "red": "#fbece7"}
RISK_TEXT = {"green": "#365f1e", "yellow": "#7a4d00", "red": "#9e2a0a"}
MAX_SCAN_ROWS = 3000    # keep the tree responsive on 40k+ finding scans
STRATEGY_LABELS = {
    "junction": "Move + link",
    "reinstall": "Reinstall",
    "launcher-move": "Launcher move",
    "store-move": "Windows Settings",
    "blocked": "Blocked — do not move",
    "manual": "Move by hand",
}


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}" + ("" if n == 1 else "s")


def _widget_alive(widget) -> bool:
    if widget is None:
        return False
    try:
        return bool(widget.winfo_exists())
    except (tk.TclError, AttributeError):
        return False


def _strategy_label(strategy: str) -> str:
    return STRATEGY_LABELS.get(strategy, strategy or "Unknown")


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
        self._job_cancellable = False
        self._job_wait_on_cancel = False
        self._job_block_close = False
        self._job_cancel_event = None
        self._clean_win = None
        self._clean_running = False
        self._ui_queue: queue.Queue = queue.Queue()
        self._poll_job = None
        self._pick_fonts()
        self._style()
        self._build()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _set_icon(self):
        from pathlib import Path
        ico = Path(__file__).with_name("icon.ico")
        if ico.exists():
            try:
                self.iconbitmap(str(ico))
            except tk.TclError:
                pass

    def _pick_fonts(self):
        families = set(tkfont.families(self))
        self.font_ui = next((f for f in ("Geist", "Segoe UI Variable Text", "Segoe UI")
                             if f in families), "Segoe UI")
        self.font_slab = next((f for f in ("Roboto Slab", "Rockwell", "Georgia")
                               if f in families), self.font_ui)

    def _style(self):
        s = ttk.Style()
        s.theme_use("clam")
        ui = self.font_ui
        slab = self.font_slab
        s.configure(".", background=BG, foreground=FG, font=(ui, 10),
                    bordercolor=BORDER, lightcolor=BORDER, darkcolor=BORDER)
        s.configure("TFrame", background=BG)
        s.configure("Card.TFrame", background=PANEL, bordercolor=BORDER,
                    lightcolor=BORDER, darkcolor=BORDER, relief="solid", borderwidth=1)
        s.configure("CardInner.TFrame", background=PANEL)
        s.configure("Toolbar.TFrame", background=PANEL_2)
        s.configure("TButton", background=SECONDARY, foreground=FG, padding=(13, 6),
                    borderwidth=1, relief="solid", focusthickness=0,
                    bordercolor=BORDER_STRONG, lightcolor=SECONDARY, darkcolor=SECONDARY,
                    font=(ui, 9))
        s.map("TButton",
              background=[("disabled", SECONDARY), ("pressed", SECONDARY_PRESSED),
                          ("active", SECONDARY_HOVER)],
              foreground=[("disabled", "#9a9a90"), ("pressed", FG), ("active", FG)],
              bordercolor=[("disabled", BORDER), ("pressed", BORDER_STRONG),
                           ("active", BORDER_STRONG)],
              lightcolor=[("pressed", SECONDARY_PRESSED), ("active", SECONDARY_HOVER)],
              darkcolor=[("pressed", SECONDARY_PRESSED), ("active", SECONDARY_HOVER)])
        s.configure("Accent.TButton", background=ACCENT, foreground=PRIMARY_FG,
                    padding=(14, 7), borderwidth=1, relief="solid", focusthickness=0,
                    bordercolor=ACCENT, lightcolor=ACCENT, darkcolor=ACCENT,
                    font=(ui, 9, "bold"))
        s.map("Accent.TButton",
              background=[("disabled", "#cfcfc7"), ("pressed", ACCENT_DARK),
                          ("active", "#33332c")],
              foreground=[("disabled", "#7b7b72"), ("pressed", PRIMARY_FG),
                          ("active", PRIMARY_FG)],
              bordercolor=[("disabled", "#cfcfc7"), ("pressed", ACCENT_DARK),
                           ("active", "#33332c")],
              lightcolor=[("pressed", ACCENT_DARK), ("active", "#33332c")],
              darkcolor=[("pressed", ACCENT_DARK), ("active", "#33332c")])
        s.configure("TCheckbutton", background=BG, foreground=FG,
                    indicatorbackground=FIELD, indicatorforeground=ACCENT, padding=(2, 2))
        s.map("TCheckbutton", background=[("active", BG)],
              indicatorbackground=[("selected", FIELD), ("active", SECONDARY_HOVER)],
              indicatorforeground=[("selected", ACCENT), ("active", ACCENT)],
              foreground=[("disabled", MUTED)])
        s.configure("Card.TCheckbutton", background=PANEL, foreground=FG,
                    indicatorbackground=FIELD, indicatorforeground=ACCENT, padding=(2, 2))
        s.map("Card.TCheckbutton", background=[("active", PANEL)],
              indicatorbackground=[("selected", FIELD), ("active", SECONDARY_HOVER)],
              indicatorforeground=[("selected", ACCENT), ("active", ACCENT)],
              foreground=[("disabled", MUTED)])
        s.configure("TLabel", background=BG, foreground=FG)
        s.configure("Muted.TLabel", background=BG, foreground=MUTED)
        s.configure("Card.TLabel", background=PANEL, foreground=FG)
        s.configure("CardMuted.TLabel", background=PANEL, foreground=MUTED)
        s.configure("Toolbar.TLabel", background=PANEL_2, foreground=FG)
        s.configure("ToolbarMuted.TLabel", background=PANEL_2, foreground=MUTED)
        s.configure("TLabelframe", background=BG, bordercolor=BORDER_STRONG,
                    relief="solid", borderwidth=1)
        s.configure("TLabelframe.Label", background=BG, foreground=MUTED,
                    font=(ui, 9, "bold"))
        s.configure("Card.TLabelframe", background=PANEL, bordercolor=BORDER,
                    lightcolor=BORDER, darkcolor=BORDER, relief="solid", borderwidth=1)
        s.configure("Card.TLabelframe.Label", background=PANEL, foreground=FG,
                    font=(slab, 10, "bold"))
        s.configure("TNotebook", background=BG, borderwidth=0, tabmargins=(0, 4, 0, 0))
        s.configure("TNotebook.Tab", background=PANEL_2, foreground=MUTED,
                    padding=(16, 9), font=(ui, 9),
                    bordercolor=BORDER, lightcolor=BORDER, darkcolor=BORDER)
        s.map("TNotebook.Tab", background=[("selected", PANEL), ("active", SECONDARY_HOVER)],
              foreground=[("selected", FG), ("active", FG)])
        s.configure("TEntry", fieldbackground=FIELD, foreground=FG, insertcolor=FG,
                    bordercolor=BORDER_STRONG, lightcolor=BORDER_STRONG,
                    darkcolor=BORDER_STRONG, padding=5)
        s.map("TEntry", fieldbackground=[("disabled", PANEL_2)],
              foreground=[("disabled", MUTED)],
              bordercolor=[("focus", FG)], lightcolor=[("focus", FG)], darkcolor=[("focus", FG)])
        s.configure("TCombobox", fieldbackground=FIELD, background=SECONDARY, foreground=FG,
                    arrowcolor=FG, bordercolor=BORDER_STRONG, lightcolor=BORDER_STRONG,
                    darkcolor=BORDER_STRONG, padding=5)
        s.map("TCombobox",
              fieldbackground=[("readonly", FIELD), ("disabled", PANEL_2)],
              foreground=[("readonly", FG), ("disabled", MUTED)],
              selectbackground=[("readonly", FIELD)], selectforeground=[("readonly", FG)],
              background=[("active", SECONDARY_HOVER)],
              bordercolor=[("focus", FG)], lightcolor=[("focus", FG)], darkcolor=[("focus", FG)])
        self.option_add("*TCombobox*Listbox.background", PANEL)
        self.option_add("*TCombobox*Listbox.foreground", FG)
        self.option_add("*TCombobox*Listbox.selectBackground", SELECTED)
        self.option_add("*TCombobox*Listbox.selectForeground", FG)
        s.configure("Treeview", background=FIELD, foreground=FG, fieldbackground=FIELD,
                    rowheight=30, borderwidth=0, relief="flat", font=(ui, 9))
        s.map("Treeview", background=[("selected", SELECTED)], foreground=[("selected", FG)])
        s.configure("Treeview.Heading", background=PANEL_2, foreground=MUTED, relief="flat",
                    padding=(10, 8), font=(ui, 9, "bold"))
        s.map("Treeview.Heading", background=[("active", SECONDARY_HOVER)],
              foreground=[("active", FG)])
        s.configure("Vertical.TScrollbar", background=BORDER_STRONG, troughcolor=PANEL,
                    arrowcolor=MUTED, borderwidth=0, width=14, arrowsize=12, gripcount=0)
        s.map("Vertical.TScrollbar", background=[("active", "#c4c5bc")])
        s.configure("Horizontal.TScrollbar", background=BORDER_STRONG, troughcolor=BG,
                    arrowcolor=MUTED, borderwidth=0)
        # Arrow-free rail: the clam arrow buttons render as stacked triangles at
        # small sizes, which looks broken on light panels.
        s.layout("Slim.Vertical.TScrollbar", [
            ("Vertical.Scrollbar.trough", {"sticky": "ns", "children": [
                ("Vertical.Scrollbar.thumb", {"expand": "1", "sticky": "nswe"})]})])
        s.configure("Slim.Vertical.TScrollbar", background=BORDER_STRONG, troughcolor=FIELD,
                    borderwidth=0, width=10, relief="flat")
        s.map("Slim.Vertical.TScrollbar", background=[("active", "#c4c5bc")])
        s.configure("Horizontal.TProgressbar", background=ACCENT, troughcolor=BORDER,
                    bordercolor=BORDER, lightcolor=ACCENT, darkcolor=ACCENT, thickness=8)
        for name, color in (("Green", GOOD), ("Yellow", WARN), ("Red", BAD)):
            s.configure(f"{name}.Horizontal.TProgressbar", background=color, troughcolor=BORDER)
            s.configure(f"{name}.Card.Horizontal.TProgressbar", background=color,
                        troughcolor=BORDER, thickness=6)

    # ---------- layout ----------
    def _build(self):
        self.configure(bg=BG)
        header = ttk.Frame(self, padding=(18, 14, 18, 10)); header.pack(fill="x")
        left = ttk.Frame(header); left.pack(side="left", padx=(0, 24))
        ttk.Label(left, text="StorageHelper",
                  font=(self.font_slab, 19, "bold")).pack(anchor="w")
        ttk.Label(left, text="local · read-only until you approve a clean",
                  style="Muted.TLabel", font=(self.font_ui, 9)).pack(anchor="w", pady=(2, 0))
        self.cards_frame = ttk.Frame(header)
        self.cards_frame.pack(side="left", fill="x", expand=True)
        self.drive_cards: dict[str, ttk.Progressbar] = {}
        self._draw_drive_cards()

        # Bottom widgets are packed before the table so a tall table on a short
        # display can never push the Explain panel or status bar off-screen.
        status = ttk.Frame(self, style="Card.TFrame", padding=(14, 8))
        status.pack(side="bottom", fill="x", padx=14, pady=(0, 10))
        self.progress = ttk.Progressbar(status, mode="indeterminate", length=150)
        self.status = ttk.Label(status, text="Ready — the scanner is read-only; nothing is deleted until you approve a clean.",
                                style="CardMuted.TLabel")
        self.status.pack(side="left", padx=(10, 4))
        self.cancel_btn = ttk.Button(status, text="Cancel", command=self.cancel_job,
                                    state="disabled")
        self.cancel_btn.pack(side="right")
        self._build_explain_panel()

        self.nb = ttk.Notebook(self); self.nb.pack(fill="both", expand=True, padx=12, pady=(0, 6))
        self.scan_tab = ttk.Frame(self.nb); self.nb.add(self.scan_tab, text="Scan results")
        self.big_tab = ttk.Frame(self.nb); self.nb.add(self.big_tab, text="Biggest")
        self.duplicates_tab = ttk.Frame(self.nb); self.nb.add(self.duplicates_tab, text="Duplicates")
        self.ghosts_tab = ttk.Frame(self.nb); self.nb.add(self.ghosts_tab, text="Ghost folders")
        self.apps_tab = ttk.Frame(self.nb); self.nb.add(self.apps_tab, text="Apps by drive")
        self.diff_tab = ttk.Frame(self.nb); self.nb.add(self.diff_tab, text="Diff")
        self.quarantine_tab = ttk.Frame(self.nb); self.nb.add(self.quarantine_tab, text="Quarantine")

        self._build_scan_tab()
        self._build_big_tab()
        self._build_duplicates_tab()
        self._build_ghosts_tab()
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

    def _on_close(self):
        if getattr(self, "_clean_running", False) or (
                self._job is not None and self._job_block_close):
            self.status.config(text=self._busy_text())
            messagebox.showinfo("Still working",
                                "A move or cleanup is still running. Wait for it to finish "
                                "before closing StorageHelper.")
            return
        if self._job is not None:
            self.cancel_job()
        self.destroy()

    def _tab_changed(self, _event=None):
        selected = self.nb.select()
        if not selected or selected == getattr(self, "_last_tab", None):
            return
        self._last_tab = selected
        tab = self.nb.nametowidget(selected)
        hints = {
            self.scan_tab: self._scan_status_text,
            self.big_tab: "Pick Biggest files or Biggest folders — select a result to explain it in the panel below.",
            self.duplicates_tab: "Find duplicates compares file contents. Suggested keeper is only a hint; nothing is deleted automatically.",
            self.ghosts_tab: "Find ghost folders checks AppData for leftovers of uninstalled apps. Delete only what you approve; quarantine first.",
            self.apps_tab: "Select an app, choose a target drive, then Move selected… to see the plan first.",
            self.diff_tab: "Compare two saved snapshots to see what grew or shrank.",
            self.quarantine_tab: (
                f"Quarantine: {len(self._quarantine_entries)} entries — restore, purge or empty them; "
                f"auto-purge after {QUARANTINE_MAX_AGE_DAYS} days or "
                f"{fmt_size(QUARANTINE_MAX_BYTES)}."),
        }
        self.status.config(text=hints.get(tab, ""))

    def _busy(self) -> bool:
        return self._job is not None or self._clean_running

    def _busy_text(self) -> str:
        if self._clean_running:
            return "Cleanup is still running — wait for it to finish."
        if self._job is not None and self._job_cancellable and not self._job_wait_on_cancel:
            return "A background step is still running — wait for it or press Cancel."
        return "A background step is still running — wait for it to finish."

    def _begin_job(self, *, cancellable=True, wait_on_cancel=False, block_close=False,
                   cancel_event=None):
        """Start a job and return its token."""
        token = object()
        self._job = token
        self._job_cancellable = cancellable
        self._job_wait_on_cancel = wait_on_cancel
        self._job_block_close = block_close
        self._job_cancel_event = cancel_event
        self.cancel_btn.config(state="normal" if cancellable else "disabled")
        self._progress_on()
        return token

    def _reset_job_state(self):
        self._job = None
        self._job_cancellable = False
        self._job_wait_on_cancel = False
        self._job_block_close = False
        self._job_cancel_event = None
        self.cancel_btn.config(state="disabled")
        self._progress_off()

    def _job_done(self, token) -> bool:
        """False when the job was cancelled (or replaced) — drop its results."""
        if token is not self._job:
            return False
        self._reset_job_state()
        return True

    def cancel_job(self):
        if self._job is None:
            return
        if not self._job_cancellable:
            self.status.config(text="This step cannot be stopped safely — wait for it to finish.")
            return
        if self._job_cancel_event is not None:
            self._job_cancel_event.set()
        if self._job_wait_on_cancel:
            self.cancel_btn.config(state="disabled")
            self.status.config(text="Cancelling — rolling back the partial copy…")
            return
        self._reset_job_state()
        self.status.config(text="Cancelled — results from this background step were discarded.")

    def _start_guarded_worker(self, work, on_success, *, title="Background step", on_error=None,
                              cancellable=False, wait_on_cancel=False, block_close=True,
                              cancel_event=None):
        """Run `work` in a thread with a job token and a guaranteed UI finish."""
        if self._busy():
            self.status.config(text=self._busy_text())
            return None
        token = self._begin_job(cancellable=cancellable, wait_on_cancel=wait_on_cancel,
                                block_close=block_close, cancel_event=cancel_event)
        def runner():
            out = {"ok": False, "value": None, "error": None}
            try:
                out["value"] = work()
                out["ok"] = True
            except Exception as exc:
                out["error"] = str(exc)
            finally:
                self._post(lambda: self._guarded_done(token, title, out, on_success, on_error))
        threading.Thread(target=runner, daemon=True).start()
        return token

    def _guarded_done(self, token, title, out, on_success, on_error):
        if token is not self._job:
            return False
        if not out["ok"]:
            self._job_done(token)
            self.status.config(text="Ready.")
            if on_error is not None:
                on_error(out["error"] or "Unknown error")
            else:
                messagebox.showerror(title, out["error"] or "Unknown error")
            return False
        if not self._job_done(token):
            return False
        try:
            on_success(out["value"])
        except Exception as exc:
            self.status.config(text="Ready.")
            messagebox.showerror(title, str(exc))
        return True

    def _progress_on(self):
        if not self.progress.winfo_ismapped():
            self.progress.pack(side="left", before=self.status)
        self.progress.start(10)

    def _progress_off(self):
        self.progress.stop()
        self.progress.pack_forget()

    def _build_explain_panel(self):
        panel = ttk.LabelFrame(self, text="Explain", padding=(12, 8),
                               style="Card.TLabelframe")
        panel.pack(side="bottom", fill="x", padx=14, pady=(0, 8))
        head = ttk.Frame(panel, style="CardInner.TFrame"); head.pack(fill="x")
        ttk.Label(head, text="What it is · is it safe · recommended action",
                  style="CardMuted.TLabel", font=(self.font_ui, 9)).pack(side="left")
        self.safe_btn = ttk.Button(head, text="Run recommended action",
                                   command=self._run_explain_action, state="disabled")
        self.safe_btn.pack(side="right")
        body = ttk.Frame(panel, style="CardInner.TFrame")
        body.pack(fill="both", expand=True, pady=(6, 0))
        self.explain_text = tk.Text(body, height=5, bg=FIELD, fg=FG, insertbackground=FG,
                                    relief="flat", highlightthickness=1,
                                    highlightbackground=BORDER, highlightcolor=BORDER_STRONG,
                                    wrap="word", padx=10, pady=8,
                                    selectbackground=SELECTED, selectforeground=FG,
                                    font=(self.font_ui, 9))
        vsb = ttk.Scrollbar(body, orient="vertical", command=self.explain_text.yview,
                            style="Slim.Vertical.TScrollbar")
        self.explain_text.configure(yscrollcommand=vsb.set)
        self.explain_text.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        self.explain_text.insert("1.0", "Select a row to see what it is and whether it's safe to delete.")
        self.explain_text.config(state="disabled")
        self.explain_entry = None

    def _draw_drive_cards(self):
        for w in self.cards_frame.winfo_children():
            w.destroy()
        self.drive_cards = {}
        for d in list_drives():
            u = drive_usage(d)
            card = ttk.Frame(self.cards_frame, style="Card.TFrame", padding=(12, 8))
            card.pack(side="left", padx=5)
            pct = (u["used"] / u["total"] * 100) if u["total"] else 0
            color = _usage_color(pct)
            ttk.Label(card, text=f"{d}   {fmt_size(u['used'])} / {fmt_size(u['total'])}",
                      style="Card.TLabel", font=(self.font_ui, 9, "bold")).pack(anchor="w")
            ttk.Label(card, text=f"{pct:.0f}% used", style="CardMuted.TLabel",
                      font=(self.font_ui, 8), foreground=_usage_text_color(pct)).pack(anchor="w")
            style = "Green.Card.Horizontal.TProgressbar" if color == GOOD else (
                "Yellow.Card.Horizontal.TProgressbar" if color == WARN
                else "Red.Card.Horizontal.TProgressbar")
            bar = ttk.Progressbar(card, maximum=100, value=pct, length=160, style=style)
            bar.pack(pady=(4, 0), fill="x")
            self.drive_cards[d] = bar

    def _tree(self, parent, cols, sortable: bool = False):
        frame = ttk.Frame(parent, style="Card.TFrame")
        frame.pack(fill="both", expand=True, padx=12, pady=(0, 10))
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
        actions = ttk.Frame(self.scan_tab, style="Toolbar.TFrame", padding=(12, 10))
        actions.pack(fill="x", padx=12, pady=(10, 4))
        ttk.Button(actions, text="Scan my drive", style="Accent.TButton",
                   command=self.scan).pack(side="left")
        ttk.Button(actions, text="Clean safe items…", style="Accent.TButton",
                   command=self.clean_dialog).pack(side="left", padx=(8, 0))
        ttk.Button(actions, text="Save snapshot",
                   command=self.save_snapshot_ui).pack(side="left", padx=(8, 0))
        ttk.Button(actions, text="System cleanup",
                   command=self.system_cleanup_ui).pack(side="left", padx=(8, 0))
        ttk.Button(actions, text="AI summary",
                   command=self.ai_summary_ui).pack(side="left", padx=(8, 0))
        ttk.Label(actions, text="F5 rescans · Ctrl+F searches", style="ToolbarMuted.TLabel",
                  font=(self.font_ui, 8)).pack(side="right")

        bar = ttk.Frame(self.scan_tab, style="Toolbar.TFrame", padding=(12, 8))
        bar.pack(fill="x", padx=12, pady=(0, 8))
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
        self.scan_hint = ttk.Label(bar, text="", style="ToolbarMuted.TLabel")
        self.scan_hint.pack(side="right")

        self._scan_labels = {"risk": "Risk", "size": "Size", "category": "Category",
                             "path": "Path", "reason": "Reason"}
        # Widths add up to ~940 px so the Reason text still fits at the 1000 px
        # minimum window; long paths are shown in full in the Explain panel.
        self.tree = self._tree(self.scan_tab,
                               [("risk", 70), ("size", 150), ("category", 155),
                                ("path", 275), ("reason", 290)], sortable=True)
        for risk in RISK_COLORS:
            self.tree.tag_configure(risk, background=RISK_COLORS[risk],
                                    foreground=RISK_TEXT[risk])
        self.tree.bind("<<TreeviewSelect>>", lambda e: self._explain_tree_row(self.tree, 3))
        self.tree.bind("<Double-1>", lambda e: self.explain_selected())
        self.tree.bind("<Return>", lambda e: self.explain_selected())

    def _build_big_tab(self):
        bar = ttk.Frame(self.big_tab, style="Toolbar.TFrame", padding=(12, 8))
        bar.pack(fill="x", padx=12, pady=(10, 4))
        ttk.Button(bar, text="Biggest files", command=self.show_biggest).pack(side="left")
        ttk.Button(bar, text="Biggest folders", command=self.show_biggest_folders).pack(side="left", padx=6)
        self.big_tree = self._tree(self.big_tab,
                                   [("size", 140), ("name", 180), ("path", 380), ("note", 240)])
        self.big_tree.bind("<<TreeviewSelect>>",
                           lambda e: self._explain_tree_row(self.big_tree, 2))
        self.big_tree.bind("<Double-1>",
                           lambda e: self._explain_tree_row(self.big_tree, 2))
        self.big_tree.bind("<Return>",
                           lambda e: self._explain_tree_row(self.big_tree, 2))

    def _build_duplicates_tab(self):
        bar = ttk.Frame(self.duplicates_tab, style="Toolbar.TFrame", padding=(12, 8))
        bar.pack(fill="x", padx=12, pady=(10, 4))
        ttk.Button(bar, text="Find duplicates", command=self.find_duplicates_ui).pack(side="left")
        ttk.Button(bar, text="Export HTML report…",
                   command=self.export_report_ui).pack(side="left", padx=6)
        self.dup_label = ttk.Label(bar, text="", style="ToolbarMuted.TLabel")
        self.dup_label.pack(side="left", padx=8)
        self.duplicates = []
        self.dup_tree = self._tree(self.duplicates_tab,
                                   [("size", 100), ("wasted", 110), ("role", 80),
                                    ("path", 360), ("keeper", 270)])
        self.dup_tree.bind("<<TreeviewSelect>>",
                           lambda e: self._explain_tree_row(self.dup_tree, 3))

    def _build_ghosts_tab(self):
        bar = ttk.Frame(self.ghosts_tab, style="Toolbar.TFrame", padding=(12, 8))
        bar.pack(fill="x", padx=12, pady=(10, 4))
        ttk.Button(bar, text="Find ghost folders", command=self.find_ghosts_ui).pack(side="left")
        ttk.Button(bar, text="Delete selected…", command=self.delete_selected_ghosts).pack(side="left", padx=6)
        self.ghost_label = ttk.Label(bar, text="", style="ToolbarMuted.TLabel")
        self.ghost_label.pack(side="left", padx=8)
        self.ghosts = []
        self.ghost_tree = self._tree(self.ghosts_tab,
                                     [("size", 100), ("path", 420), ("reason", 360)])
        self.ghost_tree.bind("<<TreeviewSelect>>",
                             lambda e: self._explain_tree_row(self.ghost_tree, 1))

    def find_ghosts_ui(self):
        self.nb.select(self.ghosts_tab)
        if self._busy():
            self.status.config(text=self._busy_text())
            return
        self.status.config(text="Finding ghost folders (checking installed apps, registry, startup items, shortcuts, tasks, running programs)…")

        def work():
            stats = {}
            return find_ghost_folders(stats=stats), stats

        def show(result):
            findings, stats = result
            self.ghosts = findings
            for i in self.ghost_tree.get_children():
                self.ghost_tree.delete(i)
            for f in findings:
                self.ghost_tree.insert("", "end", values=(fmt_size(f.size_bytes), f.path, f.reason))
            total = sum(f.size_bytes for f in findings)
            note = f"{len(findings)} ghost folders · {fmt_size(total)}" if findings else "No ghost folders found."
            if stats.get("referenced"):
                note += f" · kept {stats['referenced']} referenced by other software"
            self.ghost_label.config(text=note)
            self.status.config(text=f"Ghost folders: {note}")

        self._start_guarded_worker(work, show,
                                   title="Find ghost folders", cancellable=True, block_close=False)

    def delete_selected_ghosts(self):
        if self._busy():
            self.status.config(text=self._busy_text())
            return
        sel = self.ghost_tree.selection()
        if not sel:
            messagebox.showinfo("Ghost folders", "Select ghost folder rows first.")
            return
        chosen_paths = {str(self.ghost_tree.item(i, "values")[1]) for i in sel}
        chosen = [f for f in self.ghosts if f.path in chosen_paths]
        if not chosen:
            return
        total = sum(f.size_bytes for f in chosen)
        if not messagebox.askyesno(
                "Delete ghost folders",
                f"Move {_count(len(chosen), 'ghost folder')} ({fmt_size(total)}) to quarantine?\n\n"
                "They stay undoable in the Quarantine tab until you purge them."):
            return
        self.status.config(text="Moving ghost folders to quarantine…")

        def show(res):
            self.refresh_quarantine()
            self._ghosts_clean_done(res, chosen_paths)

        self._start_guarded_worker(
            lambda: clean(chosen, confirm=True, categories={GHOST_CATEGORY}),
            show, title="Ghost folder cleanup failed")

    def _ghosts_clean_done(self, res, chosen_paths):
        n = sum(1 for d in res.get("deleted", []) if d.get("action") in ("quarantined", "deleted"))
        lines = [f"Handled {_count(n, 'ghost folder')}."]
        if res.get("quarantined_bytes"):
            lines.append(f"Moved to quarantine: {fmt_size(res['quarantined_bytes'])} — "
                         "space returns when you empty it (Quarantine tab).")
        if res.get("freed_bytes"):
            lines.append(f"Permanently freed: {fmt_size(res['freed_bytes'])}.")
        if res.get("skipped"):
            lines.append(f"Skipped {_count(len(res['skipped']), 'folder')} (still on disk).")
        messagebox.showinfo("Ghost folders", "\n".join(lines))
        self.ghosts = [f for f in self.ghosts if f.path not in chosen_paths]
        for i in self.ghost_tree.get_children():
            values = self.ghost_tree.item(i, "values")
            if str(values[1]) in chosen_paths:
                self.ghost_tree.delete(i)
        self.ghost_label.config(text=f"{len(self.ghosts)} ghost folders left")
        self.status.config(text="Ready.")

    def find_duplicates_ui(self):
        self.nb.select(self.duplicates_tab)
        if self._busy():
            self.status.config(text=self._busy_text())
            return
        token = self._begin_job()
        self.status.config(text="Finding duplicate files (size, sample, then full hash)…")

        def run():
            stats: dict = {}
            try:
                groups = find_duplicate_groups(stats=stats)
            except Exception as exc:
                msg = str(exc)
                self._post(lambda: self._duplicates_failed(msg, token))
                return
            self._post(lambda: self._duplicates_done(token, groups, stats))

        threading.Thread(target=run, daemon=True).start()

    def _duplicates_failed(self, msg, token):
        if not self._job_done(token):
            return
        self.status.config(text="Duplicate search failed.")
        messagebox.showerror("Find duplicates", msg)

    def _duplicates_done(self, token, groups, stats):
        if not self._job_done(token):
            return
        self.duplicates = groups
        for i in self.dup_tree.get_children():
            self.dup_tree.delete(i)
        for g in groups:
            for p in g.paths:
                role = "keep?" if p == g.keeper else "extra"
                self.dup_tree.insert("", "end", values=(
                    fmt_size(g.size_bytes), fmt_size(g.wasted_bytes), role, p, g.keeper))
        wasted = sum(g.wasted_bytes for g in groups)
        note = f"{len(groups)} groups · extra space {fmt_size(wasted)}"
        if stats.get("cloud_skipped"):
            note += f" · skipped {stats['cloud_skipped']} cloud-only"
        if stats.get("truncated"):
            note += " · file cap reached"
        self.dup_label.config(text=note)
        self.status.config(text=f"Duplicates: {note}")

    def export_report_ui(self):
        path = filedialog.asksaveasfilename(title="Save HTML report", defaultextension=".html",
                                             initialfile="storagehelper-report.html",
                                             filetypes=[("HTML report", "*.html")])
        if not path:
            return
        data = normalize_report_data(apps=getattr(self, "apps", []),
                                     findings=getattr(self, "findings", []),
                                     duplicates=getattr(self, "duplicates", []))
        try:
            write_html_report(data, path)
        except Exception as exc:
            messagebox.showerror("Export report", f"Could not write report: {exc}")
            return
        self.status.config(text=f"Report saved: {path}")
        messagebox.showinfo("Export report", f"HTML report saved to:\n{path}")

    def _build_apps_tab(self):
        bar = ttk.Frame(self.apps_tab, style="Toolbar.TFrame", padding=(12, 8))
        bar.pack(fill="x", padx=12, pady=(10, 4))
        ttk.Label(bar, text="Target:", style="Toolbar.TLabel").pack(side="left")
        self.target_combo = ttk.Combobox(bar, values=list_drives() or ["D:"], width=7, state="readonly")
        self.target_combo.set("D:" if "D:" in list_drives() else (list_drives() or ["D:"])[0])
        self.target_combo.pack(side="left", padx=(4, 12))
        ttk.Button(bar, text="Move selected…", command=self.move_dialog).pack(side="left")
        ttk.Button(bar, text="AI plan (optional)", command=self.ai_plan).pack(side="left", padx=6)
        ttk.Button(bar, text="Remove junction…", command=self.remove_junction_ui).pack(side="left", padx=6)
        self.apps_tree = self._tree(self.apps_tab,
                                    [("drive", 60), ("app", 300), ("strategy", 140),
                                     ("size", 120), ("location", 460)])
        self.apps_tree.configure(selectmode="browse")
        self.apps_tree.tag_configure("group", background=PANEL_2, foreground=MUTED,
                                     font=(self.font_ui, 9, "bold"))

    def _build_diff_tab(self):
        bar = ttk.Frame(self.diff_tab, style="Toolbar.TFrame", padding=(12, 8))
        bar.pack(fill="x", padx=12, pady=(10, 4))
        ttk.Button(bar, text="Compare snapshots…", command=self.show_diff).pack(side="left")
        self.diff_tree = self._tree(self.diff_tab, [("change", 120), ("size", 140), ("name", 500)])

    def _build_quarantine_tab(self):
        bar = ttk.Frame(self.quarantine_tab, style="Toolbar.TFrame", padding=(12, 8))
        bar.pack(fill="x", padx=12, pady=(10, 4))
        ttk.Button(bar, text="Refresh", command=self.refresh_quarantine).pack(side="left")
        ttk.Button(bar, text="Restore selected", command=self.restore_selected_quarantine).pack(side="left", padx=6)
        ttk.Button(bar, text="Purge selected…", command=self.purge_selected_quarantine).pack(side="left", padx=6)
        ttk.Button(bar, text="Empty quarantine…", command=self.empty_quarantine_ui).pack(side="left", padx=6)
        self.q_label = ttk.Label(bar, text="", style="ToolbarMuted.TLabel")
        self.q_label.pack(side="left", padx=8)
        self.q_tree = self._tree(self.quarantine_tab, [("name", 300), ("size", 120), ("original", 460), ("when", 190)])
        self.q_tree.configure(selectmode="browse")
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
        if self._busy():
            self.status.config(text=self._busy_text())
            return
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
        self.status.config(text="Restoring quarantined item…")
        def show(res):
            self.refresh_quarantine()
            self.status.config(text="Ready.")
            if isinstance(res, dict) and res.get("ok"):
                messagebox.showinfo("Restore", self._format_restore_result(res))
            elif isinstance(res, dict) and res.get("error"):
                messagebox.showwarning("Restore", res["error"])
            else:
                messagebox.showinfo("Restore", str(res))
        self._start_guarded_worker(lambda: restore_quarantine(entry["path"]), show,
                                   title="Restore failed")

    def purge_selected_quarantine(self):
        if self._busy():
            self.status.config(text=self._busy_text())
            return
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
        self.status.config(text="Purging quarantined item…")
        def show(res):
            self.refresh_quarantine()
            self.status.config(text="Ready.")
            if isinstance(res, dict) and res.get("ok"):
                messagebox.showinfo("Quarantine",
                                    f"Purged {entry['name']}, freed {fmt_size(res.get('bytes', 0))}.")
            elif isinstance(res, dict) and res.get("error"):
                messagebox.showwarning("Quarantine", res["error"])
            else:
                messagebox.showinfo("Quarantine", str(res))
        self._start_guarded_worker(lambda: purge_quarantine(entry["path"], dry_run=False), show,
                                   title="Purge failed")

    def empty_quarantine_ui(self):
        if self._busy():
            self.status.config(text=self._busy_text())
            return
        preview = empty_quarantine(dry_run=True)
        if not preview["items"]:
            messagebox.showinfo("Quarantine", "Quarantine is already empty.")
            return
        if not messagebox.askyesno("Empty quarantine",
                                   f"Permanently delete {preview['items']} quarantined items, "
                                   f"freeing {fmt_size(preview['bytes'])}?\n\n"
                                   f"Location: {default_quarantine_root()}\nThis cannot be undone."):
            return
        self.status.config(text="Emptying quarantine…")
        def show(res):
            self.refresh_quarantine()
            self.status.config(text="Ready.")
            if isinstance(res, dict) and res.get("ok"):
                messagebox.showinfo("Quarantine", self._format_empty_result(res))
            elif isinstance(res, dict) and res.get("error"):
                messagebox.showwarning("Quarantine", res["error"])
            else:
                messagebox.showinfo("Quarantine", str(res))
        self._start_guarded_worker(lambda: empty_quarantine(dry_run=False), show,
                                   title="Empty quarantine failed")

    def _format_restore_result(self, res) -> str:
        text = f"Restored {res.get('restored', 'item')}."
        if res.get("warning"):
            text += f"\nWarning: {res['warning']}"
        return text

    def _format_empty_result(self, res) -> str:
        text = f"Removed {res.get('items', 0)} items, freed {fmt_size(res.get('bytes', 0))}."
        failed = res.get("failed") or []
        if failed:
            text += f"\n{len(failed)} could not be removed."
        if res.get("warning"):
            text += f"\nWarning: {res['warning']}"
        return text

    # ---------- scan ----------
    def scan(self):
        if self._busy():
            self.status.config(text=self._busy_text())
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
        self._clear_explain()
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
        if not self.apps and not self.findings:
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
        rows = [r for r in self._scan_rows if self._matches_filters(r[0], r[3], r[2], r[4])]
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
            if green:
                text += " · Clean safe items… to review"
        else:
            text = "Ready — run a scan to see what is taking space."
        self.scan_hint.config(text=f"{total:,} rows" if self._scan_rows else "")
        self._scan_status_text = text
        if not self.nb.select() or self.nb.nametowidget(self.nb.select()) is self.scan_tab:
            self.status.config(text=text)
        self._refresh_headings()

    def _matches_filters(self, risk: str, path: str, category: str, reason: str) -> bool:
        q = self.search.get().lower().strip() if hasattr(self, "search") else ""
        risk_f = (self.risk_filter.get() if hasattr(self, "risk_filter") else "All").lower()
        drive_f = (self.drive_filter.get() if hasattr(self, "drive_filter") else "All") \
            .rstrip("\\/").upper()
        return ((risk_f == "all" or risk == risk_f)
                and (drive_f == "ALL" or path[:2].rstrip("\\/").upper() == drive_f)
                and (not q or q in path.lower() or q in category.lower()
                     or q in (reason or "").lower()))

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
                self.apps_tree.insert("", "end", values=(drive, a.name,
                                                         _strategy_label(move_strategy(a)),
                                                         fmt_size(a.size_bytes), a.install_location))

    # ---------- biggest ----------
    def show_biggest(self):
        self.nb.select(self.big_tab)
        if self._busy():
            self.status.config(text=self._busy_text())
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
        self.status.config(text="Biggest files failed.")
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
            self.status.config(text=f"Biggest files: {len(items)} found — hit the "
                                    f"{stats['max_files_per_root']:,}-files/root cap; some files not examined")
        else:
            self.status.config(text=f"Biggest files: {len(items)} found.")

    def show_biggest_folders(self):
        self.nb.select(self.big_tab)
        if self._busy():
            self.status.config(text=self._busy_text())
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
            self.big_tree.insert("", "end",
                                 values=(fmt_size(sz), Path(p).name or str(p), p, ""))
        self.status.config(text=f"Biggest folders: {len(items)} found.")

    # ---------- diff ----------
    def show_diff(self):
        old_p = filedialog.askopenfilename(title="Older snapshot")
        if not old_p:
            return
        new_p = filedialog.askopenfilename(title="Newer snapshot")
        if not new_p:
            return
        try:
            old_snap = load_snapshot(old_p)
            new_snap = load_snapshot(new_p)
            if not isinstance(old_snap, dict) or not isinstance(old_snap.get("apps"), list) \
                    or not isinstance(old_snap.get("findings"), list):
                raise ValueError("Older file is not a StorageHelper snapshot.")
            if not isinstance(new_snap, dict) or not isinstance(new_snap.get("apps"), list) \
                    or not isinstance(new_snap.get("findings"), list):
                raise ValueError("Newer file is not a StorageHelper snapshot.")
            d = diff_snapshots(old_snap, new_snap)
        except Exception as exc:
            self.status.config(text=f"Diff failed: {exc}")
            messagebox.showerror("Compare snapshots", f"Could not compare snapshots: {exc}")
            return
        for i in self.diff_tree.get_children():
            self.diff_tree.delete(i)
        for r in d["grew"]:
            self.diff_tree.insert("", "end", values=("grew", fmt_size(r["delta"]), r["name"]))
        for r in d["shrank"]:
            self.diff_tree.insert("", "end", values=("shrank", fmt_size(-r["delta"]), r["name"]))
        self.status.config(text=f"Diff: {len(d['grew'])} grew, {len(d['shrank'])} shrank")

    # ---------- explain panel ----------
    def _clear_explain(self):
        self.explain_entry = None
        if hasattr(self, "explain_text"):
            self.explain_text.config(state="normal")
            self.explain_text.delete("1.0", "end")
            self.explain_text.insert("1.0", "Select a row to see what it is and whether it's safe to delete.")
            self.explain_text.config(state="disabled")
        if hasattr(self, "safe_btn"):
            self.safe_btn.config(state="disabled")

    def _explain_tree_row(self, tree, path_index: int):
        sel = tree.selection()
        if not sel:
            self._clear_explain()
            return
        values = tree.item(sel[0], "values")
        if len(values) <= path_index or not values[path_index]:
            self._clear_explain()
            return
        self._explain_path(str(values[path_index]))

    def explain_selected(self, path: str | None = None):
        if path is None:
            sel = self.tree.selection()
            if not sel:
                self._clear_explain()
                return
            path = self.tree.item(sel[0], "values")[3]
        self._explain_path(str(path))

    def _explain_path(self, path: str):
        e = explain(path)
        self.explain_entry = e
        self.explain_text.config(state="normal")
        self.explain_text.delete("1.0", "end")
        body = [e["name"], str(path), f"Safe? {e['safe']}", "", e["what"], "", e["note"]]
        if e.get("breaks"):
            body += ["", f"Could break: {e['breaks']}"]
        if e.get("source"):
            body += [f"Source: {e['source']} (checked {e.get('verified', '')}, "
                     f"confidence {e.get('confidence', '')})"]
        self.explain_text.insert("1.0", "\n".join(body))
        self.explain_text.config(state="disabled")
        self.safe_btn.config(state="normal" if e.get("command") else "disabled")

    def _format_safe_action(self, res) -> tuple[bool, str]:
        if not isinstance(res, dict):
            return True, str(res)
        ok = res.get("ok") is not False
        lines = []
        if res.get("command"):
            cmd = res["command"]
            lines.append("Command: " + (" ".join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)))
        if res.get("note"):
            lines.append(str(res["note"]))
        if res.get("error"):
            lines.append(f"Error: {res['error']}")
        tail = str(res.get("output_tail") or "").strip()
        if tail:
            lines.append("Output:\n" + tail)
        return ok, ("\n\n".join(lines) or str(res))[:1200]

    def _run_explain_action(self):
        if self._busy():
            self.status.config(text=self._busy_text())
            return
        e = self.explain_entry
        if not e or not e.get("command"):
            self.status.config(text="No automatic safe action for this item — see the Explain text.")
            return
        if not messagebox.askyesno("Recommended action", f"Run {' '.join(e['command'])}?"):
            return
        self.status.config(text=f"Running {' '.join(e['command'])}…")
        def show(res):
            ok, text = self._format_safe_action(res)
            self.status.config(text="Ready." if ok else "Recommended action did not finish.")
            if ok:
                messagebox.showinfo("Recommended action", text)
                self.scan()
            else:
                messagebox.showwarning("Recommended action", text)
        self._start_guarded_worker(lambda: run_safe_action(e, dry_run=False), show,
                                   title="Recommended action failed")

    # ---------- system cleanup / AI summary ----------
    def system_cleanup_ui(self):
        # Measuring WinSxS/Windows.old can take seconds — never block the Tk thread.
        if self._busy():
            self.status.config(text=self._busy_text())
            return
        self.status.config(text="Checking system cleanup targets…")
        self._start_guarded_worker(lambda: system_cleanup_status(),
                                   lambda items: self._show_system_cleanup(items),
                                   title="System cleanup", cancellable=True, block_close=False)

    def _cleanup_failed(self, msg):
        self._progress_off()
        self.status.config(text="Ready.")
        messagebox.showerror("System cleanup", msg)

    def _show_system_cleanup(self, items):
        if self._job is None:
            self._progress_off()
        self.status.config(text="Ready.")
        if not items:
            messagebox.showinfo("System cleanup",
                                "Nothing detected (Windows.old, WinSxS, update cache, hiberfil).")
            return
        lines = [f"{i['name']}: {i['size_h']}" for i in items]
        lines += [f"- {i['name']}: {i['guidance']}" for i in items if i.get("guidance")]
        detected = "Detected:\n" + "\n".join(lines)
        if not any(i.get("dism") for i in items):
            messagebox.showinfo(
                "System cleanup", detected +
                "\n\nNo DISM component-store cleanup target was detected."
                "\n- Windows.old: Disk Cleanup > Clean up system files."
                "\n- Windows Update cache: Settings > System > Storage > Temporary files."
                "\n- hiberfil.sys: powercfg /h off (only if you never hibernate).")
            return
        if not messagebox.askyesno(
                "System cleanup", detected +
                "\n\nRun official DISM component store cleanup? (admin, may take a while)"
                "\nDISM cleans WinSxS only — it does not remove Windows.old or clear"
                " SoftwareDistribution\\Download; use Disk Cleanup / Storage settings for those."):
            self.status.config(text="System cleanup cancelled.")
            return
        entry = {"action": "dism", "command": ["DISM.exe", "/Online", "/Cleanup-Image", "/StartComponentCleanup"], "note": ""}
        self.status.config(text="Running DISM component cleanup…")
        def show(res):
            ok, text = self._format_safe_action(res)
            self.status.config(text="Ready." if ok else "System cleanup did not finish.")
            if ok:
                messagebox.showinfo("System cleanup", text)
            else:
                messagebox.showwarning("System cleanup", text)
        self._start_guarded_worker(lambda: run_safe_action(entry, dry_run=False), show,
                                   title="System cleanup failed")

    def ai_summary_ui(self):
        if not self.apps:
            messagebox.showinfo("AI summary", "Scan first.")
            return
        if self._busy():
            self.status.config(text=self._busy_text())
            return
        by = group_by_drive(self.apps)
        text = "; ".join(f"{d}: {len(by[d])} apps, {fmt_size(sum(a.size_bytes for a in by[d]))}" for d in sorted(by))
        self.status.config(text="Asking local AI for a summary...")
        def show(msg):
            self.status.config(text="Ready.")
            messagebox.showinfo("AI summary", msg or "AI unavailable (Ollama returned no text).")
        self._start_guarded_worker(lambda: summarize_report(text), show,
                                   title="AI summary failed", cancellable=True, block_close=False,
                                   on_error=lambda msg: messagebox.showinfo("AI unavailable", msg))

    def _format_remove_junction(self, res) -> str:
        if not isinstance(res, dict):
            return str(res)
        if res.get("ok"):
            text = "Junction removed. The original folder's data is kept."
            if res.get("note"):
                text += f"\n{res['note']}"
            return text
        return res.get("error") or "Could not remove the junction."

    def remove_junction_ui(self):
        if self._busy():
            self.status.config(text=self._busy_text())
            return
        from tkinter import simpledialog
        path = simpledialog.askstring("Remove junction", "Junction path to remove (data is kept):")
        if not path:
            return
        if not messagebox.askyesno("Remove junction",
                                   f"Remove the junction at {path}?\n\n"
                                   "This removes only the link — the folder's data stays put."):
            return
        res = remove_junction(path)
        if isinstance(res, dict) and res.get("ok"):
            messagebox.showinfo("Remove junction", self._format_remove_junction(res))
            self.scan()
        else:
            messagebox.showwarning("Remove junction", self._format_remove_junction(res))

    # ---------- dialogs ----------
    def _center(self, win):
        win.update_idletasks()
        w, h = win.winfo_width(), win.winfo_height()
        x = self.winfo_rootx() + max(0, (self.winfo_width() - w) // 2)
        y = self.winfo_rooty() + max(0, (self.winfo_height() - h) // 3)
        win.geometry(f"+{x}+{y}")

    # ---------- clean dialog ----------
    def clean_dialog(self):
        if self._busy():
            existing = self._clean_win
            if _widget_alive(existing):
                try:
                    existing.deiconify(); existing.lift(); existing.focus_force()
                except tk.TclError:
                    pass
            self.status.config(text=self._busy_text())
            return
        if _widget_alive(self._clean_win):
            try:
                self._clean_win.deiconify(); self._clean_win.lift()
                self._clean_win.focus_force()
            except tk.TclError:
                pass
            return
        green_all = [f for f in self.findings if f.risk is Risk.GREEN]
        green = [f for f in green_all
                 if self._matches_filters(f.risk.value, f.path, f.category, f.reason)]
        if not green:
            if green_all:
                messagebox.showinfo("Clean", "No safe items match the current filters — "
                                              "change or clear Search, Risk, or Drive.")
            else:
                messagebox.showinfo("Clean", "Scan first — nothing to clean yet.")
            return
        by_cat = group_by_category(green)
        win = tk.Toplevel(self); win.title("Clean safe items — approve categories")
        win.geometry("640x560"); win.minsize(560, 440)
        win.configure(bg=BG); win.transient(self)
        self._clean_win = win
        def on_destroy(event):
            if event.widget == win and self._clean_win is win:
                self._clean_win = None
        win.bind("<Destroy>", on_destroy)
        ttk.Label(win, text="Choose what to clean. Only safe items are listed, and nothing runs "
                            "until you press Clean approved categories.", style="Muted.TLabel",
                  wraplength=600).pack(anchor="w", padx=14, pady=(12, 6))

        select_row = ttk.Frame(win); select_row.pack(fill="x", padx=16, pady=(0, 6))
        preview = tk.StringVar(value="Selected: 0 categories, 0 items")
        checks = {}

        def update_preview():
            chosen = [items for cat, items in by_cat.items() if checks[cat].get()]
            count = sum(sum(getattr(f, "item_count", 1) or 1 for f in items) for items in chosen)
            size = sum(f.size_bytes for items in chosen for f in items)
            preview.set(f"Selected: {_count(len(chosen), 'category')} · "
                        f"{_count(count, 'item')} · {fmt_size(size)}")

        select_all_btn = ttk.Button(select_row, text="Select all")
        clear_btn = ttk.Button(select_row, text="Clear")
        select_all_btn.config(command=lambda: ([(v.set(True)) for v in checks.values()], update_preview()))
        clear_btn.config(command=lambda: ([(v.set(False)) for v in checks.values()], update_preview()))
        select_all_btn.pack(side="left")
        clear_btn.pack(side="left", padx=(6, 0))
        ttk.Label(select_row, textvariable=preview, style="Muted.TLabel").pack(side="right")

        # Reserve the bottom controls first so they stay visible when the
        # category list is long or the window is at its minimum height.
        status = tk.StringVar(value="")
        footer = ttk.Frame(win); footer.pack(side="bottom", fill="x")
        ttk.Label(footer, textvariable=status, style="Muted.TLabel").pack(anchor="w", padx=16,
                                                                          pady=(8, 0))
        buttons = ttk.Frame(footer); buttons.pack(anchor="e", padx=16, pady=10)
        cancel_btn = ttk.Button(buttons, text="Cancel", command=win.destroy)
        cancel_btn.pack(side="left", padx=6)
        btn = ttk.Button(buttons, text="Clean approved categories", style="Accent.TButton")
        btn.pack(side="left", padx=6)

        options = ttk.Frame(win); options.pack(side="bottom", fill="x", padx=16, pady=(8, 0))
        permanent = tk.BooleanVar(value=False)
        permanent_cb = ttk.Checkbutton(options, text="Permanently delete files instead of quarantining them",
                                       variable=permanent)
        permanent_cb.pack(anchor="w", pady=2)
        elevate = tk.BooleanVar(value=True)
        elevate_cb = ttk.Checkbutton(options, text="If Windows denies a file, offer to retry just that one as "
                                                     "administrator (one UAC prompt)",
                                     variable=elevate)
        elevate_cb.pack(anchor="w", pady=2)
        ttk.Label(options, text="Default is quarantine: files stay undoable in the Quarantine tab "
                                "until you purge them.", style="Muted.TLabel",
                  font=(self.font_ui, 8)).pack(anchor="w", pady=(4, 0))

        list_wrap = ttk.Frame(win, style="Card.TFrame", padding=1)
        list_wrap.pack(fill="both", expand=True, padx=16)
        canvas = tk.Canvas(list_wrap, bg=PANEL, highlightthickness=0, bd=0)
        vsb = ttk.Scrollbar(list_wrap, orient="vertical", command=canvas.yview,
                            style="Slim.Vertical.TScrollbar")
        canvas.configure(yscrollcommand=vsb.set)
        canvas.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        inner = ttk.Frame(canvas, style="CardInner.TFrame")
        inner_id = canvas.create_window((0, 0), window=inner, anchor="nw")
        inner.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(inner_id, width=e.width))
        canvas.bind("<MouseWheel>", lambda e: canvas.yview_scroll(int(-e.delta / 120), "units"))

        list_controls = []
        for cat, items in sorted(by_cat.items(), key=lambda kv: -sum(f.size_bytes for f in kv[1])):
            var = tk.BooleanVar(value=False)
            checks[cat] = var
            suffix = "  · emptied permanently" if recycle_bin_drive(cat) else ""
            count = sum(getattr(f, "item_count", 1) or 1 for f in items)
            cb = ttk.Checkbutton(
                inner, variable=var, command=update_preview, style="Card.TCheckbutton",
                text=f"{cat}  ({count:,} items, {fmt_size(sum(f.size_bytes for f in items))}){suffix}")
            cb.pack(anchor="w", padx=10, pady=4, fill="x")
            cb.bind("<MouseWheel>", lambda e: canvas.yview_scroll(int(-e.delta / 120), "units"))
            list_controls.append(cb)

        controls = [*list_controls, permanent_cb, elevate_cb, select_all_btn, clear_btn,
                    cancel_btn, btn]
        win._clean_controls = controls
        # Keep the Tk variables alive with the window: collecting them from a
        # worker thread's GC triggers "main thread is not in main loop".
        win._vars = (checks, permanent, elevate, status, preview)
        self._center(win)

        def guard_close():
            self.status.config(text="Cleanup is still running — wait for it to finish.")
        def run():
            if self._clean_running:
                return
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
            self._clean_running = True
            for w in controls:
                if _widget_alive(w):
                    try:
                        w.config(state="disabled")
                    except tk.TclError:
                        pass
            if _widget_alive(win):
                win.protocol("WM_DELETE_WINDOW", guard_close)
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
        self._clean_running = False
        self._progress_off()
        if _widget_alive(btn):
            try:
                btn.config(state="normal")
            except tk.TclError:
                pass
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
                if _widget_alive(win):
                    win.destroy()
                self._elevated_retry(denied, bool(res.get("permanent")))
                return
        if _widget_alive(win):
            win.destroy()
        if self._job is None:
            self.scan()
        else:
            self.status.config(text="Cleanup finished — refresh when the background step finishes.")

    def _elevated_retry(self, denied, permanent):
        if self._busy():
            self.status.config(text=self._busy_text())
            return
        self.status.config(text="Waiting for administrator approval…")
        self._start_guarded_worker(lambda: elevated_delete(denied, permanent=permanent),
                                   self._elevated_done, title="Elevated cleanup")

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
        if self._job is None:
            self.scan()

    def _clean_failed(self, win, btn, status, e):
        self._clean_running = False
        self._progress_off()
        controls = getattr(win, "_clean_controls", ()) if _widget_alive(win) else ()
        for w in [btn, *controls]:
            if _widget_alive(w):
                try:
                    w.config(state="normal")
                except tk.TclError:
                    pass
        if _widget_alive(win):
            try:
                win.protocol("WM_DELETE_WINDOW", win.destroy)
            except tk.TclError:
                pass
        if _widget_alive(win) and status is not None:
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
        if self._busy():
            self.status.config(text=self._busy_text())
            return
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
                  font=(self.font_slab, 14, "bold")).pack(padx=16, pady=(14, 2), anchor="w")
        ttk.Label(win, text=f"Strategy: {_strategy_label(plan['strategy'])}",
                  style="Muted.TLabel").pack(padx=16, anchor="w")
        body = ttk.Frame(win); body.pack(fill="both", expand=True, padx=16, pady=10)
        txt = tk.Text(body, height=14, bg=FIELD, fg=FG, insertbackground=FG, relief="flat",
                      highlightthickness=1, highlightbackground=BORDER,
                      highlightcolor=BORDER_STRONG, wrap="word", padx=10, pady=8,
                      selectbackground=SELECTED, selectforeground=FG)
        vsb = ttk.Scrollbar(body, orient="vertical", command=txt.yview,
                            style="Slim.Vertical.TScrollbar")
        txt.configure(yscrollcommand=vsb.set)
        txt.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        txt.insert("1.0", "\n".join(plan.get("steps", [plan.get("error", "")])))
        txt.config(state="disabled")
        if plan.get("warning"):
            ttk.Label(win, text="Warning: " + plan["warning"], style="Muted.TLabel",
                      foreground=WARN_TEXT, wraplength=580).pack(anchor="w", padx=16)
        btns = ttk.Frame(win); btns.pack(fill="x", padx=16, pady=(6, 12))
        if plan["strategy"] == "junction":
            ttk.Button(btns, text="Execute junction move", style="Accent.TButton",
                       command=lambda: self._exec_junction(match, target, win)).pack(side="left")
            ttk.Button(btns, text="Remove junction at original path",
                       command=lambda: self._remove_junc(match, win)).pack(side="left", padx=8)
        ttk.Button(btns, text="Cancel", command=win.destroy).pack(side="right")
        self._center(win)

    def _set_dialog_controls(self, win, state: str):
        if not _widget_alive(win):
            return
        stack = list(win.winfo_children())
        while stack:
            w = stack.pop()
            stack.extend(w.winfo_children())
            if isinstance(w, (ttk.Button, ttk.Checkbutton)):
                try:
                    w.config(state=state)
                except tk.TclError:
                    pass

    def _format_move_result(self, res) -> str:
        if not isinstance(res, dict):
            return str(res)
        if res.get("ok") is False:
            err = res.get("error") or "Move failed."
            if res.get("rolled_back"):
                return err + "\n\nThe partial copy was rolled back; the original folder is kept."
            return err
        lines = []
        if res.get("from") and res.get("to"):
            lines.append(f"Moved:\n{res['from']}\n→ {res['to']}")
        else:
            lines.append("Move finished.")
        if res.get("bytes_copied") is not None:
            lines.append(f"Copied {fmt_size(res.get('bytes_copied', 0))} "
                         f"({res.get('files_copied', 0):,} files).")
        if res.get("freed_bytes") is not None:
            lines.append(f"Freed {fmt_size(res['freed_bytes'])} on the original drive.")
        if res.get("launch_verified") is not None:
            lines.append("App launch verified." if res.get("launch_verified")
                         else "App launch was not verified.")
        for key, label in (("warning", "Warning"), ("backup", "Backup"), ("note", "Note")):
            if res.get(key):
                lines.append(f"{label}: {res[key]}")
        return "\n".join(lines)

    def _exec_junction(self, match, target, win):
        if self._busy():
            self.status.config(text=self._busy_text())
            return
        if not messagebox.askyesno("Junction move", "Execute now? Launch-verified, rolls back on failure."):
            return
        cancel_event = threading.Event()
        self.status.config(text=f"Moving {match.name}…")
        if _widget_alive(win):
            win.protocol("WM_DELETE_WINDOW",
                         lambda: self.status.config(
                             text="Move is still running — wait for it or press Cancel."))
            self._set_dialog_controls(win, "disabled")
        def work():
            return junction_move(
                match, target, dry_run=False, cancel=cancel_event.is_set,
                progress=lambda done, total: self._post(
                    lambda: self.status.config(
                        text=f"Copying {match.name}: {fmt_size(done)} / {fmt_size(total)}")))
        self._start_guarded_worker(work, lambda res: self._junction_done(res, win),
                                   title="Move failed", wait_on_cancel=True, block_close=True,
                                   cancel_event=cancel_event,
                                   on_error=lambda msg: self._junction_error(win, msg))

    def _junction_error(self, win, msg):
        self.status.config(text="Ready.")
        if _widget_alive(win):
            self._set_dialog_controls(win, "normal")
            try:
                win.protocol("WM_DELETE_WINDOW", win.destroy)
            except tk.TclError:
                pass
        messagebox.showerror("Move failed", msg)

    def _junction_done(self, res, win):
        self._progress_off(); self.status.config(text="Ready.")
        if isinstance(res, dict) and res.get("ok") is False:
            err = res.get("error") or ""
            if res.get("rolled_back") and "cancel" in err.lower():
                messagebox.showinfo("Move cancelled",
                                    "Move cancelled — partial copy removed; original folder kept.")
            else:
                messagebox.showwarning("Move result", self._format_move_result(res))
        else:
            messagebox.showinfo("Move result", self._format_move_result(res))
        if _widget_alive(win):
            win.destroy()
        if self._job is None:
            self.scan()

    def _remove_junc(self, match, win):
        if self._busy():
            self.status.config(text=self._busy_text())
            return
        if not messagebox.askyesno("Remove junction",
                                   f"Remove the junction at {match.install_location}?\n\n"
                                   "This removes only the link — the folder's data stays put."):
            return
        res = remove_junction(match.install_location.strip('"'))
        if isinstance(res, dict) and res.get("ok") is False:
            messagebox.showwarning("Remove junction", self._format_remove_junction(res))
            return
        messagebox.showinfo("Remove junction", self._format_remove_junction(res))
        if _widget_alive(win):
            win.destroy()
        self.scan()

    def _format_ai_plan(self, plan: dict, target: str) -> str:
        if not isinstance(plan, dict):
            return str(plan)
        lines = []
        if plan.get("app") or plan.get("name"):
            lines.append(f"Plan for {plan.get('app') or plan.get('name')} → "
                         f"{plan.get('target', target)}")
        if plan.get("strategy"):
            lines.append(f"Strategy: {_strategy_label(plan['strategy'])}")
        steps = plan.get("steps") or []
        if isinstance(steps, str):
            steps = [steps]
        if steps:
            lines.append("")
            lines.append("Steps:")
            for i, step in enumerate(steps, 1):
                if isinstance(step, dict):
                    step = step.get("text") or str(step)
                lines.append(f"{i}. {step}")
        risks = plan.get("risks") or []
        if isinstance(risks, str):
            risks = [risks]
        if risks:
            lines.append("")
            lines.append("Risks:")
            for risk in risks:
                lines.append(f"- {risk.get('text', risk) if isinstance(risk, dict) else risk}")
        verify = plan.get("verify_steps") or []
        if isinstance(verify, str):
            verify = [verify]
        if verify:
            lines.append("")
            lines.append("Verify:")
            for step in verify:
                lines.append(f"- {step}")
        if plan.get("confidence") is not None:
            lines.append(f"Confidence: {plan['confidence']}")
        if plan.get("warning"):
            lines.append(f"Warning: {plan['warning']}")
        if plan.get("error"):
            lines.append(f"Error: {plan['error']}")
        if plan.get("model"):
            lines.append(f"Model: {plan['model']}")
        return ("\n".join(lines) or str(plan))[:2500]

    def ai_plan(self):
        if self._busy():
            self.status.config(text=self._busy_text())
            return
        match = self._selected_app()
        if not match:
            messagebox.showinfo("AI plan", "Select an app in the Apps tab first.")
            return
        target = self.target_combo.get()
        self.status.config(text="Asking local AI (Ollama) for a plan...")
        def work():
            try:
                return {"plan": plan_move_with_ai(match, target, client=OllamaClient()), "err": None}
            except AIModelError as exc:
                return {"plan": None, "err": str(exc)}
        def show(out):
            self.status.config(text="Ready.")
            plan, err = out.get("plan"), out.get("err")
            if err:
                messagebox.showinfo("AI unavailable", err)
                return
            if plan:
                messagebox.showinfo("AI plan (advisory)", self._format_ai_plan(plan, target))
            else:
                body = self._format_ai_plan(plan_move(match, target), target)
                messagebox.showinfo("AI unavailable",
                                    "AI returned no plan — showing the built-in move plan instead.\n\n"
                                    + body)
        self._start_guarded_worker(work, show, title="AI plan failed",
                                   cancellable=True, block_close=False)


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
