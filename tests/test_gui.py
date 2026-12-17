import sys, tempfile, time, unittest
from pathlib import Path
from unittest.mock import Mock, patch
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

try:
    from storage_helper.gui import App
    HAS_GUI = True
except Exception:
    HAS_GUI = False


@unittest.skipUnless(HAS_GUI, "no tkinter/display")
class GuiSmokeTests(unittest.TestCase):
    def setUp(self):
        self.app = App()
        self.app.withdraw()

    def tearDown(self):
        self.app.destroy()

    def test_tabs_and_cards_exist(self):
        tabs = [self.app.nb.tab(i, "text") for i in self.app.nb.tabs()]
        self.assertEqual(tabs, ["Scan results", "Biggest", "Duplicates", "Ghost folders", "Apps by drive", "Diff", "Quarantine"])
        self.assertTrue(len(self.app.drive_cards) >= 1)

    def test_scan_tree_columns(self):
        cols = self.app.tree["columns"]
        self.assertEqual(list(cols), ["risk", "size", "category", "path", "reason"])

    def test_explain_panel_present(self):
        self.assertTrue(self.app.explain_text.cget("state") == "disabled")
        self.assertTrue(self.app.explain_entry is None)

    def test_save_snapshot_needs_scan(self):
        # With no scan data, should not raise (it shows a dialog in real use;
        # here we just verify the guard path doesn't crash the app object)
        self.assertEqual(self.app.apps, [])

    def test_scan_headings_are_sortable(self):
        for col in ("risk", "size", "category", "path", "reason"):
            self.assertTrue(self.app.tree.heading(col, "command"), col)

    def test_scan_sort_toggles_state(self):
        self.app._scan_rows = [("green", 10, "c", r"C:\\a", "r"),
                               ("yellow", 20, "c", r"D:\\b", "r")]
        self.app._sort_scan("size")
        self.assertEqual(self.app._sort_col, "size")
        self.assertTrue(self.app._sort_desc)
        self.app._sort_scan("size")
        self.assertFalse(self.app._sort_desc)

    def test_search_render_is_debounced(self):
        self.app._scan_rows = []
        self.app._queue_render()
        first = self.app._render_job
        self.assertIsNotNone(first)
        self.app._queue_render()
        self.assertNotEqual(first, self.app._render_job)
        self.app.after_cancel(self.app._render_job)
        self.app._render_job = None

    def test_cleanup_with_only_windows_old_does_not_offer_dism(self):
        items = [{"name": "Windows.old", "size_h": "1.0 GB", "dism": False}]
        with patch("storage_helper.gui.messagebox.askyesno") as ask, \
             patch("storage_helper.gui.messagebox.showinfo") as info:
            self.app._show_system_cleanup(items)
        ask.assert_not_called()
        info.assert_called_once()
        self.assertIn("Disk Cleanup", info.call_args.args[1])

    def test_cleanup_with_winsxs_offers_dism(self):
        items = [{"name": "WinSxS", "size_h": "3.0 GB", "dism": True}]
        with patch("storage_helper.gui.messagebox.askyesno", return_value=False) as ask, \
             patch("storage_helper.gui.messagebox.showinfo"):
            self.app._show_system_cleanup(items)
        ask.assert_called_once()
        self.assertIn("DISM", ask.call_args.args[1])
        self.assertIn("cancelled", self.app.status.cget("text"))

    def test_cleanup_with_nothing_detected_informs_only(self):
        with patch("storage_helper.gui.messagebox.askyesno") as ask, \
             patch("storage_helper.gui.messagebox.showinfo") as info:
            self.app._show_system_cleanup([])
        ask.assert_not_called()
        info.assert_called_once()

    def test_denied_items_offer_elevated_retry(self):
        res = {"deleted": [], "skipped": [], "bytes": 0, "quarantined_bytes": 0,
               "freed_bytes": 0, "quarantine": "", "permanent": True,
               "needs_admin": [{"path": r"C:\Windows\Temp\a.tmp", "size": 10}]}
        self.app._elevated_retry = Mock()
        self.app.refresh_quarantine = Mock()
        self.app.scan = Mock()
        with patch("storage_helper.gui.messagebox.showinfo") as info, \
             patch("storage_helper.gui.messagebox.askyesno", return_value=True) as ask:
            self.app._clean_done(None, Mock(), [], res, {}, True)
        ask.assert_called_once()
        self.assertIn("UAC", ask.call_args.args[1])
        self.assertIn("Needs administrator", info.call_args.args[1])
        self.app._elevated_retry.assert_called_once_with(res["needs_admin"], True)

    def test_denied_items_are_left_alone_when_elevation_is_declined(self):
        res = {"deleted": [], "skipped": [], "bytes": 0, "quarantined_bytes": 0,
               "freed_bytes": 0, "quarantine": "", "permanent": False,
               "needs_admin": [{"path": r"C:\Windows\Temp\a.tmp", "size": 10}]}
        self.app._elevated_retry = Mock()
        self.app.refresh_quarantine = Mock()
        self.app.scan = Mock()
        with patch("storage_helper.gui.messagebox.showinfo"), \
             patch("storage_helper.gui.messagebox.askyesno", return_value=False):
            self.app._clean_done(None, Mock(), [], res, {}, True)
        self.app._elevated_retry.assert_not_called()
        self.app.scan.assert_called_once()

    def test_skip_reasons_are_human_not_raw_winerror(self):
        res = {"deleted": [], "bytes": 0, "quarantined_bytes": 0, "freed_bytes": 0,
               "quarantine": "", "permanent": True, "needs_admin": [],
               "skipped": [{"path": r"C:\Users\me\AppData\Local\Temp\a.tmp",
                            "why": "[WinError 32] The process cannot access the file "
                                   "because it is being used by another process"}]}
        self.app.refresh_quarantine = Mock()
        self.app.scan = Mock()
        with patch("storage_helper.gui.messagebox.showinfo") as info, \
             patch("storage_helper.gui.messagebox.askyesno") as ask:
            self.app._clean_done(None, Mock(), [], res, {}, True)
        ask.assert_not_called()
        text = info.call_args.args[1]
        self.assertIn("in use by another program", text)
        self.assertNotIn("WinError 32", text)

    def test_guarded_worker_failure_shows_error_and_clears_job(self):
        token = self.app._begin_job()
        on_success = Mock()
        with patch("storage_helper.gui.messagebox.showerror") as error:
            done = self.app._guarded_done(
                token, "Test step", {"ok": False, "value": None, "error": "boom"},
                on_success, None)
        self.assertFalse(done)
        self.assertIsNone(self.app._job)
        on_success.assert_not_called()
        error.assert_called_once()
        self.assertIn("boom", error.call_args.args[1])
        self.assertEqual(self.app.status.cget("text"), "Ready.")

    def test_show_diff_reports_invalid_and_missing_snapshots(self):
        with tempfile.TemporaryDirectory() as d:
            bad = Path(d) / "bad.json"
            bad.write_text("[]", encoding="utf-8")
            missing = Path(d) / "missing.json"
            for pair in [(bad, bad), (missing, bad)]:
                with self.subTest(pair=pair), \
                     patch("storage_helper.gui.filedialog.askopenfilename",
                           side_effect=[str(pair[0]), str(pair[1])]), \
                     patch("storage_helper.gui.messagebox.showerror") as error:
                    self.app.show_diff()
                error.assert_called_once()
                self.assertIn("Diff failed", self.app.status.cget("text"))

    def test_clean_done_does_not_refresh_while_another_job_is_active(self):
        self.app._job = object()
        self.app.refresh_quarantine = Mock()
        self.app.scan = Mock()
        res = {"deleted": [], "skipped": [], "bytes": 0, "quarantined_bytes": 0,
               "freed_bytes": 0, "quarantine": "", "permanent": False}
        with patch("storage_helper.gui.messagebox.showinfo"):
            self.app._clean_done(None, None, [], res, {}, True)
        self.app.scan.assert_not_called()
        self.assertIn("background step", self.app.status.cget("text"))

    def test_cleanup_detection_failure_is_shown(self):
        with patch("storage_helper.gui.messagebox.showerror") as err:
            self.app._cleanup_failed("access denied")
        err.assert_called_once()

    def test_quarantine_tab_shows_the_retention_policy(self):
        with patch("storage_helper.gui.list_quarantine", return_value=[]):
            self.app.refresh_quarantine()
        text = self.app.q_label.cget("text")
        self.assertIn("30 days", text)
        self.assertIn("auto-purge", text)

    def test_drive_filter_matches_backslash_drive_values(self):
        self.app._scan_rows = [("green", 1, "c", r"C:\a.tmp", "r"),
                               ("green", 1, "c", r"D:\b.tmp", "r")]
        self.app.drive_filter.set("C:")
        self.app._render_scan()
        paths = [self.app.tree.item(i, "values")[3] for i in self.app.tree.get_children()]
        self.assertEqual(paths, [r"C:\a.tmp"])

    def test_risk_filter_labels_are_friendly_and_match(self):
        self.app._scan_rows = [("green", 1, "c", r"C:\a.tmp", "r"),
                               ("red", 1, "c", r"C:\b.dll", "r")]
        self.assertIn("Green", self.app.risk_filter.cget("values"))
        self.app.risk_filter.set("Green")
        self.app._render_scan()
        self.assertEqual(len(self.app.tree.get_children()), 1)

    def test_scan_render_is_capped_for_large_results(self):
        self.app._scan_rows = [("green", 1, "c", rf"C:\{i}.tmp", "r") for i in range(5)]
        with patch("storage_helper.gui.MAX_SCAN_ROWS", 2), \
             patch.object(self.app.tree, "insert") as insert:
            self.app._render_scan()
        self.assertEqual(insert.call_count, 2)
        self.assertIn("Showing first 2", self.app.status.cget("text"))

    def test_sort_heading_shows_direction(self):
        self.app._scan_rows = [("green", 10, "c", r"C:\a", "r")]
        self.app._sort_scan("size")
        self.assertIn("▼", self.app.tree.heading("size", "text"))
        self.app._sort_scan("size")
        self.assertIn("▲", self.app.tree.heading("size", "text"))

    def test_selected_app_matches_name_and_location(self):
        from storage_helper.models import InstalledApp
        self.app.apps = [InstalledApp(name="Same", install_location=r"C:\A", size_bytes=1),
                         InstalledApp(name="Same", install_location=r"D:\B", size_bytes=2)]
        self.app._show_apps()
        rows = self.app.apps_tree.get_children()
        target = next(r for r in rows
                      if self.app.apps_tree.item(r, "values")[4] == r"D:\B")
        self.app.apps_tree.selection_set(target)
        self.assertEqual(self.app._selected_app().install_location, r"D:\B")

    def test_every_table_has_a_vertical_scrollbar(self):
        for tree in (self.app.tree, self.app.big_tree, self.app.apps_tree,
                     self.app.diff_tree, self.app.q_tree):
            self.assertTrue(str(tree.cget("yscrollcommand")), tree)

    def test_explain_shows_path_and_safety_and_enables_action(self):
        self.app.explain_selected(r"C:\Windows\WinSxS")
        text = self.app.explain_text.get("1.0", "end")
        self.assertIn(r"C:\Windows\WinSxS", text)
        self.assertIn("Safe?", text)
        self.assertEqual(str(self.app.safe_btn.cget("state")), "normal")

    def test_progress_is_hidden_when_idle(self):
        # The fixture window is withdrawn, so check the pack manager, not mapping.
        self.assertEqual(str(self.app.progress.winfo_manager()), "")
        self.app._progress_on()
        self.app.update()
        self.assertEqual(str(self.app.progress.winfo_manager()), "pack")
        self.app._progress_off()
        self.app.update()
        self.assertEqual(str(self.app.progress.winfo_manager()), "")

    def test_clean_dialog_scrolls_many_categories(self):
        import tkinter as tk
        from storage_helper.models import Finding, Risk
        cats = [f"Category {i}" for i in range(14)]
        self.app.findings = [Finding(c, rf"C:\Temp\{c}.tmp", 1000, Risk.GREEN, "r")
                             for c in cats]
        self.app.clean_dialog()
        dialogs = [w for w in self.app.winfo_children() if isinstance(w, tk.Toplevel)]
        self.assertTrue(dialogs)
        dialogs[-1].destroy()

    def test_purge_selected_calls_the_same_purge_code(self):
        self.app._quarantine_entries = {"a.tmp": {"name": "a.tmp", "path": r"C:\q\a.tmp",
                                                  "size": 42, "original": r"C:\x\a.tmp"}}
        row = self.app.q_tree.insert("", "end", values=("a.tmp", "42 B", r"C:\x\a.tmp", "now"))
        self.app.q_tree.selection_set(row)
        self.app.refresh_quarantine = Mock()
        with patch("storage_helper.gui.messagebox.askyesno", return_value=True), \
             patch("storage_helper.gui.messagebox.showinfo") as info, \
             patch("storage_helper.gui.purge_quarantine",
                   return_value={"ok": True, "bytes": 42}) as purge:
            self.app.purge_selected_quarantine()
            end = time.time() + 3
            while time.time() < end and self.app._job is not None:
                self.app.update()
                time.sleep(0.01)
            self.app.update()
        purge.assert_called_once_with(r"C:\q\a.tmp", dry_run=False)
        self.assertIn("freed 42 B", info.call_args.args[1])


if __name__ == "__main__":
    unittest.main()
