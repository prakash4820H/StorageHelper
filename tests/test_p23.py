import json, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from storage_helper.models import Finding, InstalledApp, Risk
from storage_helper.snapshots import save_snapshot, load_snapshot, diff_snapshots
from storage_helper.mover import detect_launcher, launcher_move_plan, move_strategy, remove_junction
from storage_helper.scanner import dir_size_detailed
from storage_helper.cleaner import clean


class SnapshotTests(unittest.TestCase):
    def _snap(self, tmp, apps, findings):
        p = Path(tmp) / "snap.json"
        save_snapshot(apps, findings, p)
        return load_snapshot(p)

    def test_diff_grew(self):
        with tempfile.TemporaryDirectory() as d:
            old = self._snap(d, [InstalledApp(name="A", install_location=r"C:\Games\A", size_bytes=100)], [])
            new = self._snap(d, [InstalledApp(name="A", install_location=r"C:\Games\A", size_bytes=500)],
                             [Finding("App caches", r"C:\x", 200, Risk.GREEN, "t")])
            diff = diff_snapshots(old, new)
            self.assertTrue(any(r["name"].endswith("Games") and r["delta"] == 400 for r in diff["grew"]))
            self.assertTrue(any(r["name"] == "App caches" for r in diff["categories_grew"]))

    def test_load_snapshot_rejects_invalid_shape(self):
        bad = [[], None, {}, {"apps": []},
               {"apps": {}, "findings": []},
               {"apps": ["x"], "findings": []},
               {"apps": [], "findings": [1]}]
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "bad.json"
            for data in bad:
                with self.subTest(data=data):
                    p.write_text(json.dumps(data), encoding="utf-8")
                    with self.assertRaises(ValueError) as cm:
                        load_snapshot(p)
                    self.assertIn("not a StorageHelper snapshot", str(cm.exception))
            p.write_text(json.dumps({"apps": [], "findings": []}), encoding="utf-8")
            self.assertEqual(load_snapshot(p), {"apps": [], "findings": []})

    def test_diff_shrank(self):
        with tempfile.TemporaryDirectory() as d:
            old = self._snap(d, [InstalledApp(name="A", install_location=r"C:\Games\A", size_bytes=900)], [])
            new = self._snap(d, [InstalledApp(name="A", install_location=r"C:\Games\A", size_bytes=100)], [])
            self.assertTrue(diff_snapshots(old, new)["shrank"])


class LauncherTests(unittest.TestCase):
    def test_detect_steam_epic(self):
        self.assertEqual(detect_launcher(InstalledApp(name="G", install_location=r"D:\Steam\steamapps\common\G")), "steam")
        self.assertEqual(detect_launcher(InstalledApp(name="G", install_location=r"D:\Epic Games\G")), "epic")
        self.assertIsNone(detect_launcher(InstalledApp(name="G", install_location=r"C:\Games\G")))

    def test_launcher_strategy_beats_reinstall(self):
        app = InstalledApp(name="Terraria", install_location=r"D:\Steam\steamapps\common\Terraria",
                           uninstall_string="steam://uninstall/105600")
        self.assertEqual(move_strategy(app), "launcher-move")

    def test_steam_plan_mentions_acf(self):
        with tempfile.TemporaryDirectory() as d:
            steamapps = Path(d) / "steamapps"; common = steamapps / "common"; game = common / "MyGame"
            game.mkdir(parents=True)
            (steamapps / "appmanifest_123.acf").write_text('"name" "MyGame"')
            app = InstalledApp(name="MyGame", install_location=str(game), source="steam")
            plan = launcher_move_plan(app, "E:")
            self.assertEqual(plan["launcher"], "steam")
            self.assertTrue(any("appmanifest" in s for s in plan["steps"]))
            self.assertEqual(len(plan["manifest_files"]), 1)

    def test_remove_junction(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "real"; target.mkdir(); (target / "f.txt").write_text("x")
            link = Path(d) / "link"
            try:
                link.symlink_to(target, target_is_directory=True)
            except OSError:
                self.skipTest("symlinks unavailable")
            res = remove_junction(link)
            self.assertTrue(res["ok"])
            self.assertTrue((target / "f.txt").exists())  # data kept

    def test_remove_junction_rejects_real_dir(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertFalse(remove_junction(Path(d))["ok"])


class CleanerDefaultTests(unittest.TestCase):
    def test_confirmed_clean_quarantines_by_default(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "junk.tmp"; p.write_bytes(b"x")
            res = clean([Finding("T", str(p), 1, Risk.GREEN, "t")], confirm=True,
                        quarantine=Path(d) / "q", log_path=Path(d) / "l.jsonl")
            self.assertFalse(p.exists())
            self.assertEqual(res["deleted"][0]["action"], "quarantined")

    def test_permanent_flag_deletes(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "junk.tmp"; p.write_bytes(b"x")
            res = clean([Finding("T", str(p), 1, Risk.GREEN, "t")], confirm=True,
                        permanent=True, log_path=Path(d) / "l.jsonl")
            self.assertEqual(res["deleted"][0]["action"], "deleted")


class HardlinkTests(unittest.TestCase):
    def test_dir_size_counts_once(self):
        with tempfile.TemporaryDirectory() as d:
            a = Path(d) / "a.bin"; a.write_bytes(b"x" * 1000)
            try:
                (Path(d) / "b.bin").hardlink_to(a)
            except OSError:
                self.skipTest("hardlinks unavailable")
            size, saved, count = dir_size_detailed(Path(d))
            self.assertEqual(size, 1000)
            self.assertEqual(saved, 1000)


if __name__ == "__main__":
    unittest.main()
