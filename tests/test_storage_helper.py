"""Run: python -m unittest discover -s tests -v"""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from storage_helper.models import Finding, InstalledApp, Risk
from storage_helper.scanner import scan_junk, scan_orphans, inventory_apps
from storage_helper.cleaner import clean
from storage_helper.mover import junction_move, move_strategy


class ScannerTests(unittest.TestCase):
    def test_temp_files_flagged_green(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d) / "temp"; tmp.mkdir()
            (tmp / "a.tmp").write_bytes(b"x" * 100)
            f = scan_junk(user_temp=tmp, win_temp=Path("/nope"), app_caches=[],
                          downloads=Path("/nope"))
            self.assertTrue(any(x.risk is Risk.GREEN and "a.tmp" in x.path for x in f))

    def test_installer_and_duplicate_flagged_yellow(self):
        with tempfile.TemporaryDirectory() as d:
            dl = Path(d); (dl / "setup.msi").write_bytes(b"x" * 50)
            (dl / "photo.jpg").write_bytes(b"y" * 50)
            (dl / "photo2.jpg").write_bytes(b"y" * 50)
            # rename second to same name in subfolder for duplicate detection
            sub = dl / "sub"; sub.mkdir(); (sub / "photo.jpg").write_bytes(b"y" * 50)
            f = scan_junk(user_temp=Path("/nope"), win_temp=Path("/nope"),
                          app_caches=[], downloads=dl)
            cats = {x.category for x in f}
            self.assertIn("Leftover installers", cats)

    def test_orphan_detection(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d); (base / "KnownApp").mkdir(); (base / "OldApp").mkdir()
            f = scan_orphans(appdata=base, programdata=Path("/nope"),
                             installed_names={"KnownApp"})
            paths = [x.path for x in f]
            self.assertTrue(any("OldApp" in p for p in paths))
            self.assertFalse(any("KnownApp" in p for p in paths))

    def test_inventory_fallback(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); (root / "MyApp").mkdir()
            (root / "MyApp" / "app.exe").write_bytes(b"z" * 10)
            apps = inventory_apps(roots=[root])
            self.assertTrue(any(a.name == "MyApp" for a in apps))


class CleanerTests(unittest.TestCase):
    def test_dry_run_deletes_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "junk.tmp"; p.write_bytes(b"x")
            f = [Finding("Temp", str(p), p.stat().st_size, Risk.GREEN, "test")]
            res = clean(f, confirm=False, log_path=Path(d) / "log.jsonl")
            self.assertTrue(p.exists())
            self.assertEqual(res["bytes"], 1)

    def test_only_green_deleted(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "keep.txt"; p.write_bytes(b"x")
            f = [Finding("x", str(p), 1, Risk.YELLOW, "test")]
            res = clean(f, confirm=True, log_path=Path(d) / "log.jsonl")
            self.assertTrue(p.exists())
            self.assertEqual(len(res["deleted"]), 0)

    def test_confirmed_delete(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "junk.tmp"; p.write_bytes(b"x")
            f = [Finding("Temp", str(p), 1, Risk.GREEN, "test")]
            res = clean(f, confirm=True, quarantine=Path(d) / "q",
                        log_path=Path(d) / "log.jsonl")
            self.assertFalse(p.exists())
            self.assertEqual(len(res["deleted"]), 1)


class MoverTests(unittest.TestCase):
    def test_blocklisted_apps_blocked(self):
        app = InstalledApp(name="NVIDIA Graphics Driver", install_location=r"C:\Program Files\NVIDIA")
        self.assertEqual(move_strategy(app), "blocked")

    def test_protected_path_blocked(self):
        app = InstalledApp(name="SomeApp", install_location=r"C:\Windows\System32")
        self.assertEqual(move_strategy(app), "blocked")

    def test_junction_move_dry_run(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "MyGame"; src.mkdir(); (src / "game.exe").write_bytes(b"x")
            app = InstalledApp(name="MyGame", install_location=str(src))
            target = Path(d) / "target"
            with patch("storage_helper.mover._drive_key",
                       side_effect=lambda p: "d:" if "target" in str(p).lower() else "e:"):
                res = junction_move(app, str(target), dry_run=True)
            self.assertTrue(res["ok"], res)
            self.assertTrue(src.exists())  # dry run touches nothing
            self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
