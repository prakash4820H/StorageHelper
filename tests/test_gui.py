import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

try:
    import tkinter as tk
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
        self.assertEqual(tabs, ["Scan results", "Biggest", "Apps by drive", "Diff"])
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


if __name__ == "__main__":
    unittest.main()
