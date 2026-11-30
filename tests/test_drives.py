import sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from storage_helper.models import InstalledApp
from storage_helper.scanner import group_by_drive, _has_exe, inventory_drives, program_roots_for_drive


class DriveTests(unittest.TestCase):
    def test_drive_property(self):
        self.assertEqual(InstalledApp(name="X", install_location=r"D:\Steam\common\Game").drive, "D:")
        self.assertEqual(InstalledApp(name="X", install_location=r"E:/Ollama").drive, "E:")
        self.assertEqual(InstalledApp(name="X").drive, "?")

    def test_group_by_drive(self):
        apps = [InstalledApp(name="A", install_location=r"C:\PF\A", size_bytes=10),
                InstalledApp(name="B", install_location=r"D:\Games\B", size_bytes=20),
                InstalledApp(name="C", install_location=r"D:\Games\C", size_bytes=5)]
        by = group_by_drive(apps)
        self.assertEqual(sorted(by), ["C:", "D:"])
        self.assertEqual([a.name for a in by["D:"]], ["B", "C"])  # sorted by size

    def test_has_exe_heuristic(self):
        with tempfile.TemporaryDirectory() as d:
            app = Path(d) / "MyApp"; app.mkdir()
            (app / "app.exe").write_bytes(b"x")
            self.assertTrue(_has_exe(app))
            empty = Path(d) / "Photos"; empty.mkdir()
            self.assertFalse(_has_exe(empty))


if __name__ == "__main__":
    unittest.main()
