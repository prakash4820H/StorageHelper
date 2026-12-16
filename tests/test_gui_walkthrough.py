"""Driven walkthrough of the real Tk app: every tab, button, filter, sort,
dialog and cancel path, using fixtures instead of a 40 s live scan.

Run: python -m unittest tests.test_gui_walkthrough -v
"""
import sys
import tempfile
import threading
import time
import tkinter as tk
import unittest
from tkinter import ttk
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

try:
    from storage_helper.gui import App
    HAS_GUI = True
except Exception:  # pragma: no cover - no display
    HAS_GUI = False

from storage_helper.models import Finding, InstalledApp, Risk


def walk(widget):
    for child in widget.winfo_children():
        yield child
        yield from walk(child)


def button(container, text):
    for w in walk(container):
        if isinstance(w, ttk.Button) and w.cget("text") == text:
            return w
    raise AssertionError(f"button {text!r} not found")


def checkbutton(container, fragment):
    for w in walk(container):
        if isinstance(w, ttk.Checkbutton) and fragment in w.cget("text"):
            return w
    raise AssertionError(f"checkbutton containing {fragment!r} not found")


def dialogs(app):
    return [w for w in app.winfo_children() if isinstance(w, tk.Toplevel)]


def pump(app, seconds=3.0, until=None):
    end = time.time() + seconds
    while time.time() < end:
        app.update()
        if until is not None and until():
            return True
        time.sleep(0.01)
    return until() if until is not None else True


@unittest.skipUnless(HAS_GUI, "no tkinter/display")
class WalkthroughTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.app = App()
        self.app.withdraw()
        self.errors = []
        self.app.report_callback_exception = lambda *args: self.errors.append(args)
        self.apps = [InstalledApp(name="Terraria", install_location=r"C:\Games\Terraria",
                                  size_bytes=1_000_000, source="registry"),
                     InstalledApp(name="Steam Game", install_location=r"D:\SteamLibrary\Game",
                                  size_bytes=2_000_000, source="steam")]
        self.findings = [
            Finding("User temp files", str(self.dir / "a.tmp"), 100, Risk.GREEN,
                    "temporary file"),
            Finding("Leftover installers", str(self.dir / "setup.exe"), 50, Risk.GREEN,
                    "old installer"),
            Finding("Recycle Bin (E:)", str(self.dir / "bin"), 200, Risk.GREEN,
                    "33 items", item_count=33),
            Finding("App caches", str(self.dir / "cache.bin"), 300, Risk.YELLOW, "cache"),
            Finding("System", r"C:\Windows\WinSxS", 999, Risk.RED, "component store"),
        ]

    def tearDown(self):
        self.app.destroy()
        self.tmp.cleanup()
        self.assertEqual(self.errors, [], f"Tk callback raised: {self.errors}")

    # ---------- scan ----------
    def test_scan_button_fills_scan_and_apps(self):
        with patch("storage_helper.gui.full_scan", return_value=(self.apps, self.findings)):
            button(self.app.scan_tab, "Scan my drive").invoke()
            self.assertTrue(pump(self.app, until=lambda: bool(self.app.tree.get_children())))
        self.assertEqual(len(self.app.tree.get_children()), len(self.findings))
        self.assertTrue(self.app.apps_tree.get_children())
        self.assertEqual(str(self.app.cancel_btn.cget("state")), "disabled")

    def test_scan_cancel_discards_late_results(self):
        started, release = threading.Event(), threading.Event()

        def slow_scan():
            started.set()
            release.wait(5)
            return self.apps, self.findings

        with patch("storage_helper.gui.full_scan", side_effect=slow_scan):
            button(self.app.scan_tab, "Scan my drive").invoke()
            self.assertTrue(pump(self.app, until=started.is_set))
            self.assertEqual(str(self.app.cancel_btn.cget("state")), "normal")
            self.app.cancel_btn.invoke()
            self.assertIn("Cancelled", self.app.status.cget("text"))
            release.set()
            pump(self.app, 0.7)
        self.assertEqual(self.app.tree.get_children(), ())
        self.assertEqual(str(self.app.cancel_btn.cget("state")), "disabled")

    def test_scan_ignores_second_start_while_running(self):
        release = threading.Event()
        calls = []

        def slow_scan():
            calls.append(1)
            release.wait(5)
            return self.apps, self.findings

        with patch("storage_helper.gui.full_scan", side_effect=slow_scan):
            self.app.scan()
            self.app.scan()
            self.assertIn("still running", self.app.status.cget("text"))
            release.set()
            pump(self.app, 1.0)
        self.assertEqual(len(calls), 1)

    def test_tab_switch_while_scanning_does_not_clobber_hint(self):
        release = threading.Event()

        def slow_scan():
            release.wait(5)
            return self.apps, self.findings

        with patch("storage_helper.gui.full_scan", side_effect=slow_scan):
            self.app.scan()
            self.app.nb.select(self.app.apps_tab)
            self.app.update()
            release.set()
            self.assertTrue(pump(self.app, until=lambda: bool(self.app.apps_tree.get_children())))
        self.assertIn("Select an app", self.app.status.cget("text"))

    def test_every_column_sorts_with_arrow(self):
        self.app._scan_rows = [("green", 10, "c", r"C:\a", "r"),
                               ("red", 30, "c", r"D:\b", "r"),
                               ("yellow", 20, "c", r"C:\c", "r")]
        for col in ("risk", "size", "category", "path", "reason"):
            # Each click toggles direction and the heading arrow must follow it.
            self.app._sort_scan(col)
            self.assertIn("▼" if self.app._sort_desc else "▲",
                          self.app.tree.heading(col, "text"))
            self.app._sort_scan(col)
            self.assertIn("▼" if self.app._sort_desc else "▲",
                          self.app.tree.heading(col, "text"))

    def test_filters_and_search_render(self):
        self.app._scan_rows = [("green", 10, "User temp files", r"C:\a.tmp", "r"),
                               ("red", 30, "System", r"D:\WinSxS", "r")]

        def rows():
            return len(self.app.tree.get_children())

        self.app._render_scan()
        self.assertEqual(rows(), 2)
        self.app.risk_filter.set("Red")
        self.app._render_scan()
        self.assertEqual(rows(), 1)
        self.app.risk_filter.set("All")
        self.app.drive_filter.set("D:")
        self.app._render_scan()
        self.assertEqual(rows(), 1)
        self.app.drive_filter.set("All")
        self.app.search.insert(0, "winsxs")
        self.app._render_scan()
        self.assertEqual(rows(), 1)
        self.app.search.delete(0, "end")
        self.app._render_scan()
        self.assertEqual(rows(), 2)

    def test_keyboard_shortcuts(self):
        self.app.deiconify()
        self.app.update()
        self.app.focus_force()
        self.app.update()
        called = []
        with patch("storage_helper.gui.full_scan", side_effect=lambda: (called.append(1) or ([], []))):
            self.app.event_generate("<F5>")
            self.assertTrue(pump(self.app, until=lambda: bool(called) and self.app._job is None))
        self.app.search.insert(0, "temp")
        self.app.search.focus_force()
        self.app.update()
        self.app.search.event_generate("<Escape>")
        self.app.update()
        self.assertEqual(self.app.search.get(), "")
        self.app._scan_rows = [("green", 1, "c", r"C:\Windows\WinSxS", "r")]
        self.app._render_scan()
        self.app.tree.selection_set(self.app.tree.get_children()[0])
        self.app.tree.focus_set()
        self.app.update()
        self.app.tree.event_generate("<Return>")
        self.app.update()
        self.assertIn("WinSxS", self.app.explain_text.get("1.0", "end"))
        self.app.withdraw()

    # ---------- explain / safe action ----------
    def test_selection_explain_and_safe_action(self):
        with patch("storage_helper.gui.full_scan", return_value=(self.apps, self.findings)):
            self.app.scan()
            pump(self.app, until=lambda: bool(self.app.tree.get_children()))
        rows = self.app.tree.get_children()
        self.app.tree.selection_set(rows[0])
        self.app.explain_selected()
        text = self.app.explain_text.get("1.0", "end")
        self.assertIn(str(self.dir / "a.tmp"), text)
        self.assertEqual(str(self.app.safe_btn.cget("state")), "disabled")
        winsxs = next(r for r in rows
                      if self.app.tree.item(r, "values")[3] == r"C:\Windows\WinSxS")
        self.app.tree.selection_set(winsxs)
        self.app.explain_selected()
        self.assertEqual(str(self.app.safe_btn.cget("state")), "normal")
        self.app.scan = Mock()
        with patch("storage_helper.gui.messagebox.askyesno", return_value=True), \
             patch("storage_helper.gui.messagebox.showinfo") as info, \
             patch("storage_helper.gui.run_safe_action", return_value={"ok": True}) as run:
            self.app.safe_btn.invoke()
            self.assertTrue(pump(self.app, until=lambda: run.called))
            self.assertTrue(pump(self.app, until=lambda: info.called))
        self.assertEqual(run.call_args.kwargs["dry_run"], False)
        self.app.scan.assert_called_once()

    # ---------- clean dialog ----------
    def _open_clean_dialog(self):
        self.app.findings = self.findings
        self.app.scan = Mock()
        self.app.refresh_quarantine = Mock()
        button(self.app.scan_tab, "Clean safe items…").invoke()
        self.app.update()
        return dialogs(self.app)[-1]

    def test_clean_dialog_check_partial_then_run(self):
        win = self._open_clean_dialog()
        checkbutton(win, "User temp files").invoke()
        checkbutton(win, "Recycle Bin (E:)").invoke()
        checkbutton(win, "User temp files").invoke()   # uncheck again
        checkbutton(win, "Leftover installers").invoke()
        result = {"deleted": [{"path": "p", "action": "quarantined", "bytes": 50}],
                  "skipped": [], "bytes": 50, "quarantined_bytes": 50, "freed_bytes": 0,
                  "quarantine": str(self.dir), "permanent": False, "needs_admin": []}
        with patch("storage_helper.gui.is_admin", return_value=False), \
             patch("storage_helper.gui.messagebox.askyesno", return_value=True), \
             patch("storage_helper.gui.messagebox.showinfo"), \
             patch("storage_helper.gui.create_restore_point", return_value=(False, "skipped")), \
             patch("storage_helper.gui.clean", return_value=result) as clean_call, \
             patch("storage_helper.gui.empty_recycle_bins",
                   return_value={"E": {"ok": True, "message": "emptied"}}):
            button(win, "Clean approved categories").invoke()
            self.assertTrue(pump(self.app, until=lambda: clean_call.called))
        cats = clean_call.call_args.kwargs["categories"]
        self.assertIn("Leftover installers", cats)
        self.assertNotIn("User temp files", cats)
        self.assertNotIn("Recycle Bin (E:)", cats)

    def test_clean_dialog_buttons_visible_at_min_height(self):
        self.app.deiconify()
        self.app.geometry("1000x660+20+20")
        self.app.update()
        win = self._open_clean_dialog()
        win.geometry("560x440")
        win.update()
        for text in ("Cancel", "Clean approved categories"):
            b = button(win, text)
            self.assertTrue(b.winfo_ismapped(), text)
            bottom = b.winfo_rooty() - win.winfo_rooty() + b.winfo_height()
            self.assertLessEqual(bottom, win.winfo_height() + 1, text)
        win.destroy()
        self.app.withdraw()

    def test_clean_dialog_nothing_selected_and_cancel(self):
        win = self._open_clean_dialog()
        with patch("storage_helper.gui.messagebox.showinfo") as info, \
             patch("storage_helper.gui.clean") as clean_call:
            button(win, "Clean approved categories").invoke()
            self.app.update()
        self.assertIn("No categories approved", info.call_args.args[1])
        clean_call.assert_not_called()
        button(win, "Cancel").invoke()
        self.app.update()
        self.assertFalse(win.winfo_exists())

    def test_clean_dialog_closed_while_working_does_not_crash(self):
        win = self._open_clean_dialog()
        checkbutton(win, "User temp files").invoke()
        release = threading.Event()

        def slow_clean(*a, **k):
            release.wait(5)
            return {"deleted": [], "skipped": [], "bytes": 0, "quarantined_bytes": 0,
                    "freed_bytes": 0, "quarantine": "", "permanent": False,
                    "needs_admin": []}

        with patch("storage_helper.gui.is_admin", return_value=True), \
             patch("storage_helper.gui.messagebox.showinfo"), \
             patch("storage_helper.gui.create_restore_point", return_value=(True, "ok")), \
             patch("storage_helper.gui.clean", side_effect=slow_clean):
            button(win, "Clean approved categories").invoke()
            self.app.update()
            win.destroy()
            release.set()
            pump(self.app, 0.8)

    # ---------- biggest ----------
    def test_biggest_files_then_cancel(self):
        started, release = threading.Event(), threading.Event()

        def slow_biggest(*a, **k):
            started.set()
            release.wait(5)
            return [(10, r"C:\x.bin")]

        with patch("storage_helper.gui.biggest_files", side_effect=slow_biggest):
            button(self.app.big_tab, "Biggest files").invoke()
            self.assertTrue(pump(self.app, until=started.is_set))
            self.app.cancel_btn.invoke()
            release.set()
            pump(self.app, 0.6)
        self.assertEqual(self.app.big_tree.get_children(), ())
        self.assertIn("Cancelled", self.app.status.cget("text"))

        with patch("storage_helper.gui.biggest_files", return_value=[(10, r"C:\x.bin")]):
            button(self.app.big_tab, "Biggest files").invoke()
            self.assertTrue(pump(self.app, until=lambda: bool(self.app.big_tree.get_children())))
        self.assertEqual(len(self.app.big_tree.get_children()), 1)

    def test_biggest_folders_fills_tree(self):
        with patch("storage_helper.gui.biggest_folders", return_value=[(99, r"C:\big")]):
            button(self.app.big_tab, "Biggest folders").invoke()
            self.assertTrue(pump(self.app, until=lambda: bool(self.app.big_tree.get_children())))
        self.assertEqual(len(self.app.big_tree.get_children()), 1)

    # ---------- apps / move ----------
    def test_move_plan_dialog_scrolls_and_cancels(self):
        self.app.apps = self.apps
        self.app._show_apps()
        self.app.apps_tree.selection_set(self.app.apps_tree.get_children()[1])
        plan = {"strategy": "junction", "steps": [f"step {i}" for i in range(40)],
                "warning": "records paths", "error": ""}
        with patch("storage_helper.gui.plan_move", return_value=plan):
            button(self.app.apps_tab, "Move selected…").invoke()
            self.app.update()
        win = dialogs(self.app)[-1]
        texts = [w for w in walk(win) if isinstance(w, tk.Text)]
        self.assertTrue(texts and str(texts[0].cget("yscrollcommand")))
        button(win, "Cancel").invoke()
        self.app.update()
        self.assertFalse(win.winfo_exists())

    def test_execute_junction_confirm_cancel_and_result(self):
        self.app.scan = Mock()
        self.app.apps = self.apps
        self.app._show_apps()
        self.app.apps_tree.selection_set(self.app.apps_tree.get_children()[1])
        plan = {"strategy": "junction", "steps": ["copy"], "warning": "", "error": ""}
        with patch("storage_helper.gui.plan_move", return_value=plan), \
             patch("storage_helper.gui.junction_move") as move, \
             patch("storage_helper.gui.messagebox.askyesno", return_value=False):
            button(self.app.apps_tab, "Move selected…").invoke()
            self.app.update()
            win = dialogs(self.app)[-1]
            button(win, "Execute junction move").invoke()
            self.app.update()
        move.assert_not_called()
        win.destroy()

        with patch("storage_helper.gui.plan_move", return_value=plan), \
             patch("storage_helper.gui.junction_move", return_value={"ok": True}) as move, \
             patch("storage_helper.gui.messagebox.askyesno", return_value=True), \
             patch("storage_helper.gui.messagebox.showinfo") as info:
            button(self.app.apps_tab, "Move selected…").invoke()
            self.app.update()
            win = dialogs(self.app)[-1]
            button(win, "Execute junction move").invoke()
            self.assertTrue(pump(self.app, until=lambda: move.called))
            pump(self.app, 0.3)
        info.assert_called()

    def test_ai_plan_and_remove_junction(self):
        self.app.scan = Mock()
        self.app.apps = self.apps
        self.app._show_apps()
        self.app.apps_tree.selection_set(self.app.apps_tree.get_children()[1])
        with patch("storage_helper.gui.plan_move_with_ai", return_value={"strategy": "x"}), \
             patch("storage_helper.gui.messagebox.showinfo") as info:
            button(self.app.apps_tab, "AI plan (optional)").invoke()
            self.assertTrue(pump(self.app, until=lambda: info.called))
        with patch("tkinter.simpledialog.askstring", return_value=r"C:\j"), \
             patch("storage_helper.gui.remove_junction", return_value={"ok": True}) as rm, \
             patch("storage_helper.gui.messagebox.askyesno", return_value=True), \
             patch("storage_helper.gui.messagebox.showinfo"):
            button(self.app.apps_tab, "Remove junction…").invoke()
            self.app.update()
        rm.assert_called_once_with(r"C:\j")

    # ---------- diff / quarantine ----------
    def test_diff_shows_grew_and_shrank(self):
        with patch("storage_helper.gui.filedialog.askopenfilename",
                   side_effect=["a.json", "b.json"]), \
             patch("storage_helper.gui.load_snapshot", return_value={"apps": [], "findings": []}), \
             patch("storage_helper.gui.diff_snapshots",
                   return_value={"grew": [{"delta": 10, "name": "x"}],
                                 "shrank": [{"delta": -5, "name": "y"}]}):
            button(self.app.diff_tab, "Compare snapshots…").invoke()
            self.app.update()
        self.assertEqual(len(self.app.diff_tree.get_children()), 2)
        self.assertIn("1 grew", self.app.status.cget("text"))

    def _quarantine_entry(self):
        p = self.dir / "q" / "item.bin"
        p.parent.mkdir(exist_ok=True)
        p.write_bytes(b"x")
        return {"name": "item.bin", "path": str(p), "size": 1,
                "original": r"C:\orig\item.bin",
                "time": datetime.now(timezone.utc).isoformat()}

    def test_quarantine_refresh_restore_purge_empty(self):
        entry = self._quarantine_entry()
        with patch("storage_helper.gui.list_quarantine", return_value=[entry]):
            button(self.app.quarantine_tab, "Refresh").invoke()
        self.app.update()
        self.assertEqual(len(self.app.q_tree.get_children()), 1)
        self.app.refresh_quarantine = Mock()
        self.app.q_tree.selection_set(self.app.q_tree.get_children()[0])
        with patch("storage_helper.gui.messagebox.askyesno", return_value=True), \
             patch("storage_helper.gui.messagebox.showinfo"), \
             patch("storage_helper.gui.restore_quarantine", return_value={"ok": True}) as restore:
            button(self.app.quarantine_tab, "Restore selected").invoke()
            self.assertTrue(pump(self.app, until=lambda: self.app._job is None))
        restore.assert_called_once_with(entry["path"])

        self.app.q_tree.selection_set(self.app.q_tree.get_children()[0])
        with patch("storage_helper.gui.messagebox.askyesno", return_value=True), \
             patch("storage_helper.gui.messagebox.showinfo"), \
             patch("storage_helper.gui.purge_quarantine",
                   return_value={"ok": True, "bytes": 1}) as purge:
            button(self.app.quarantine_tab, "Purge selected…").invoke()
            self.assertTrue(pump(self.app, until=lambda: self.app._job is None))
        self.assertEqual(purge.call_args.kwargs["dry_run"], False)

        preview = {"ok": True, "dry_run": True, "items": 1, "bytes": 1, "path": "q"}
        done = {"ok": True, "items": 1, "bytes": 1, "path": "q"}
        with patch("storage_helper.gui.empty_quarantine",
                   side_effect=lambda dry_run=True: preview if dry_run else done) as empty, \
             patch("storage_helper.gui.messagebox.askyesno", return_value=True), \
             patch("storage_helper.gui.messagebox.showinfo") as info:
            button(self.app.quarantine_tab, "Empty quarantine…").invoke()
            self.assertTrue(pump(self.app, until=lambda: info.called))
            self.assertTrue(pump(self.app, until=lambda: self.app._job is None))
        self.assertIn("Removed 1 items", info.call_args.args[1])
        self.assertEqual([c.kwargs.get("dry_run", c.args[0] if c.args else True)
                          for c in empty.call_args_list], [True, False])

    def test_quarantine_empty_declined_does_nothing(self):
        with patch("storage_helper.gui.empty_quarantine",
                   return_value={"ok": True, "dry_run": True, "items": 2, "bytes": 5}) as empty, \
             patch("storage_helper.gui.messagebox.askyesno", return_value=False), \
             patch("storage_helper.gui.messagebox.showinfo") as info:
            button(self.app.quarantine_tab, "Empty quarantine…").invoke()
            self.app.update()
        self.assertEqual(empty.call_count, 1)  # preview only
        info.assert_not_called()

    # ---------- other buttons ----------
    def test_save_snapshot_writes_file(self):
        self.app.apps = self.apps
        self.app.findings = self.findings
        out = self.dir / "snap.json"
        with patch("storage_helper.gui.filedialog.asksaveasfilename", return_value=str(out)):
            button(self.app.scan_tab, "Save snapshot").invoke()
        self.assertTrue(out.exists())

    def test_ai_summary_and_system_cleanup(self):
        self.app.apps = self.apps
        with patch("storage_helper.gui.summarize_report", return_value="all good"), \
             patch("storage_helper.gui.messagebox.showinfo") as info:
            button(self.app.scan_tab, "AI summary").invoke()
            self.assertTrue(pump(self.app, until=lambda: info.called))
        with patch("storage_helper.gui.system_cleanup_status", return_value=[]), \
             patch("storage_helper.gui.messagebox.showinfo") as info:
            button(self.app.scan_tab, "System cleanup").invoke()
            self.assertTrue(pump(self.app, until=lambda: info.called))
        self.assertIn("Nothing detected", info.call_args.args[1])

    # ---------- layout ----------
    def _bounds(self):
        self.app.deiconify()
        self.app.update_idletasks()
        self.app.update()
        x0, y0 = self.app.winfo_rootx(), self.app.winfo_rooty()
        width, height = self.app.winfo_width(), self.app.winfo_height()
        problems = []
        for w in walk(self.app):
            if not w.winfo_ismapped():
                continue
            wx, wy = w.winfo_rootx() - x0, w.winfo_rooty() - y0
            ww, wh = w.winfo_width(), w.winfo_height()
            if wx < -1 or wy < -1 or wx + ww > width + 1 or wy + wh > height + 1:
                problems.append((str(w), wx, wy, ww, wh))
        return width, height, problems

    def test_minimum_and_tall_window_have_nothing_offscreen(self):
        for size in ("1000x660", "1160x900"):
            self.app.geometry(size)
            self.app.update()
            width, height, problems = self._bounds()
            self.assertEqual(problems, [], f"{size} (client {width}x{height}): {problems}")
            self.app.withdraw()

    def test_reason_column_fits_at_minimum_width(self):
        import tkinter.font as tkfont
        self.app.geometry("1000x660")
        self.app._scan_rows = [("green", 10, "Leftover installers", r"E:\Downloads\Setup.exe",
                                "old installer, safe to remove")]
        self.app._render_scan()
        self.app.deiconify()
        self.app.update()
        font = tkfont.Font(family="Consolas", size=9)
        needed = font.measure("old installer, safe to remove")
        self.assertGreaterEqual(self.app.tree.column("reason", "width"), needed)
        self.assertGreaterEqual(self.app.tree.column("size", "width"),
                                font.measure("█" * 10 + " 896.5 MB"))
        self.assertGreaterEqual(self.app.tree.column("category", "width"),
                                font.measure("Downloads duplicates") + 8)
        self.app.withdraw()

    def test_scan_toolbars_do_not_overlap(self):
        self.app.deiconify()
        self.app.update()
        actions = self.app.scan_tab.winfo_children()[0]
        kids = [w for w in actions.winfo_children() if w.winfo_ismapped()]
        for i, a in enumerate(kids):
            for b in kids[i + 1:]:
                ax, aw = a.winfo_x(), a.winfo_width()
                bx = b.winfo_x()
                self.assertLessEqual(ax + aw, bx + 1, f"{a} overlaps {b}")
        self.app.withdraw()


if __name__ == "__main__":
    unittest.main()
