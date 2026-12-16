import os, sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from storage_helper.models import InstalledApp
from storage_helper.mover import move_strategy
from storage_helper.scanner import (_biggest_in_root, _registry_apps, _root_level_apps,
                                    dir_size_detailed, group_by_drive, inventory_drives,
                                    scan_junk, scan_orphans)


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

@unittest.skipUnless(sys.platform.startswith("win"), "Windows drive layout")
class DriveRootClassificationTests(unittest.TestCase):
    def test_folder_with_only_an_exe_is_not_an_app(self):
        # A temp dir stands in for a drive root (E:\App\tool.exe, and one two
        # levels down). A bare launcher is not evidence of an install.
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "drive"; root.mkdir()
            app = root / "App"
            (app / "bin").mkdir(parents=True)
            (app / "tool.exe").write_bytes(b"x")
            (app / "bin" / "deeper.exe").write_bytes(b"x")
            self.assertEqual(_root_level_apps(str(root)), [])

    def test_installer_created_root_folder_is_an_app(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "drive"; root.mkdir()
            installed = root / "Installed"; installed.mkdir()
            (installed / "App.exe").write_bytes(b"x")
            (installed / "Uninstall Installed.exe").write_bytes(b"x")
            apps = _root_level_apps(str(root))
            self.assertEqual([a.name for a in apps], ["Installed"])
            self.assertEqual(apps[0].source, "root")

    def test_project_folder_is_not_an_app_even_with_an_uninstaller(self):
        # The E:\StorageHelper shape: source tree with a project marker.
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "drive"; root.mkdir()
            repo = root / "StorageHelper"; (repo / ".git").mkdir(parents=True)
            (repo / "pyproject.toml").write_text("[project]\nname='storagehelper'\n")
            (repo / "tool.exe").write_bytes(b"x")
            (repo / "unins000.exe").write_bytes(b"x")
            self.assertEqual(_root_level_apps(str(root)), [])

    def test_registry_install_in_program_files_is_still_an_app(self):
        with tempfile.TemporaryDirectory() as d:
            pf = Path(d) / "Program Files" / "FakeApp"
            pf.mkdir(parents=True)
            (pf / "app.exe").write_bytes(b"x" * 10)
            entry = InstalledApp(name="FakeApp", install_location=str(pf),
                                 uninstall_string=str(pf / "unins000.exe"),
                                 source="registry")
            with patch("storage_helper.scanner._registry_apps", return_value=[entry]), \
                 patch("storage_helper.scanner.program_roots_for_drive", return_value=[]):
                by = inventory_drives(drives=["Q:"])  # nonexistent drive: no folder scan
            found = [a for lst in by.values() for a in lst]
            self.assertEqual([a.name for a in found], ["FakeApp"])
            self.assertEqual(move_strategy(found[0]), "reinstall")

    @unittest.skipUnless(sys.platform.startswith("win"), "winreg")
    def test_registry_estimated_size_avoids_folder_walk(self):
        class Key:
            def __init__(self, values=None):
                self.values = values or {}
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False

        def fake_open(_hive, path):
            if path == "App":
                return Key({"DisplayName": "FakeApp", "InstallLocation": r"D:\\FakeApp",
                            "EstimatedSize": 1234})
            return Key()

        def fake_value(key, name):
            if name in key.values:
                return key.values[name], 1
            raise OSError

        with patch("winreg.OpenKey", side_effect=fake_open), \
             patch("winreg.QueryInfoKey", return_value=(1, 0, 0)), \
             patch("winreg.EnumKey", return_value="App"), \
             patch("winreg.QueryValueEx", side_effect=fake_value), \
             patch("storage_helper.scanner._safe_size") as folder_size:
            apps = _registry_apps()
        self.assertTrue(apps)
        self.assertEqual(apps[0].size_bytes, 1234 * 1024)
        folder_size.assert_not_called()


    @unittest.skipUnless(sys.platform.startswith("win"), "Windows temp layout")
    def test_scan_junk_windows_temp_follows_system_root(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            win = root / "Win"; (win / "Temp").mkdir(parents=True)
            (win / "Temp" / "junk.tmp").write_text("x")
            empty = root / "empty"; empty.mkdir()
            with patch.dict(os.environ, {"SystemRoot": str(win), "TEMP": str(empty)}):
                out = scan_junk(user_temp=empty, win_temp=None, app_caches=[], downloads=empty)
            self.assertTrue(any(f.path.endswith("junk.tmp") for f in out))

    @unittest.skipUnless(sys.platform.startswith("win"), "Windows appdata layout")
    def test_scan_orphans_skips_when_localappdata_is_unset(self):
        with tempfile.TemporaryDirectory() as d:
            no_pd = Path(d) / "no_pd"
            with patch.dict(os.environ, {"ProgramData": str(no_pd)}):
                os.environ.pop("LOCALAPPDATA", None)
                self.assertEqual(scan_orphans(), [])

    def test_nested_windows_folder_is_not_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            sub = root / "foo" / "windows"; sub.mkdir(parents=True)
            (sub / "data.bin").write_bytes(b"x" * 123)
            top = root / "windows"; top.mkdir()
            (top / "ignored.bin").write_bytes(b"y" * 456)
            items, _count, _trunc = _biggest_in_root(root, 5, 100)
            names = [Path(p).relative_to(root).as_posix() for _sz, p in items]
            self.assertIn("foo/windows/data.bin", names)
            self.assertNotIn("windows/ignored.bin", names)

    def test_dir_size_detailed_respects_limit_files(self):
        with tempfile.TemporaryDirectory() as d:
            for i in range(5):
                (Path(d) / f"f{i}.bin").write_bytes(b"x" * 10)
            total, saved, count = dir_size_detailed(Path(d), limit_files=2)
            self.assertEqual(count, 2)
            self.assertEqual(total, 20)
            self.assertEqual(saved, 0)


if __name__ == "__main__":
    unittest.main()
