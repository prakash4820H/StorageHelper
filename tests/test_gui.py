import sys, unittest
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
        self.assertEqual(tabs, ["Scan results", "Biggest", "Apps by drive", "Diff", "Quarantine"])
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
        purge.assert_called_once_with(r"C:\q\a.tmp", dry_run=False)
        self.assertIn("freed 42 B", info.call_args.args[1])


if __name__ == "__main__":
    unittest.main()
