import sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from storage_helper.models import Finding, InstalledApp, Risk, is_protected_path, is_store_path
from storage_helper.cleaner import clean, group_by_category, create_restore_point
from storage_helper.mover import (junction_move, move_strategy, plan_move, find_main_exe,
                                  store_move_guidance, _target_root)


class CleanerSafetyTests(unittest.TestCase):
    def test_protected_paths_never_deleted(self):
        for p in [r"C:\Windows\System32\evil.dll", r"C:\Program Files\Evil\app.exe",
                  r"D:\Program Files\Game\game.exe", r"C:\ProgramData\Microsoft\data"]:
            self.assertTrue(is_protected_path(p), p)

    def test_windows_temp_allowed(self):
        self.assertFalse(is_protected_path(r"C:\Windows\Temp\scratch.tmp"))

    def test_category_filter(self):
        with tempfile.TemporaryDirectory() as d:
            a = Path(d) / "a.tmp"; a.write_bytes(b"x")
            b = Path(d) / "b.tmp"; b.write_bytes(b"x")
            f = [Finding("User temp files", str(a), 1, Risk.GREEN, "t"),
                 Finding("App caches", str(b), 1, Risk.GREEN, "t")]
            res = clean(f, confirm=True, log_path=Path(d) / "l.jsonl",
                        quarantine=Path(d) / "q", categories={"User temp files"})
            self.assertFalse(a.exists()); self.assertTrue(b.exists())
            self.assertEqual(len(res["deleted"]), 1)

    def test_group_by_category(self):
        f = [Finding("A", "x", 1, Risk.GREEN, "t"), Finding("A", "y", 2, Risk.GREEN, "t")]
        self.assertEqual(len(group_by_category(f)["A"]), 2)

    def test_quarantine_moves_and_logs_undo(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "junk.tmp"; p.write_bytes(b"data")
            q = Path(d) / "quar"
            clean([Finding("T", str(p), 4, Risk.GREEN, "t")], confirm=True,
                  quarantine=q, log_path=Path(d) / "l.jsonl")
            self.assertFalse(p.exists())
            self.assertTrue(any(q.rglob("*junk.tmp")))
            self.assertIn("undo", (Path(d) / "l.jsonl").read_text())

    def test_restore_point_graceful(self):
        ok, detail = create_restore_point()
        self.assertIsInstance(ok, bool); self.assertTrue(detail)


class ProtectedPathRegressionTests(unittest.TestCase):
    ENV = {"TEMP": r"C:\Users\me\AppData\Local\Temp",
           "TMP": r"C:\Users\me\AppData\Local\Temp",
           "SystemRoot": r"C:\Windows"}

    def test_folders_merely_named_temp_stay_protected(self):
        with patch.dict("os.environ", self.ENV):
            for p in [r"C:\Windows\System32\temp\x.tmp",
                      r"C:\Program Files\App\temp\x.tmp",
                      r"C:\ProgramData\Microsoft\temp\x.tmp"]:
                self.assertTrue(is_protected_path(p), p)

    def test_real_temp_roots_are_allowed_after_normalization(self):
        with patch.dict("os.environ", self.ENV):
            for p in [r"C:\Users\me\AppData\Local\Temp\a.tmp",
                      r"C:\Windows\Temp\a.tmp",
                      r"D:\Temp\a.tmp",
                      r"C:\Windows\System32\..\Temp\a.tmp"]:
                self.assertFalse(is_protected_path(p), p)

    def test_dotdot_cannot_hide_a_protected_file(self):
        with patch.dict("os.environ", self.ENV):
            self.assertTrue(is_protected_path(
                r"C:\Windows\System32\..\System32\kernel32.dll"))


class TargetRootRegressionTests(unittest.TestCase):
    def test_empty_relative_and_drive_relative_targets_are_rejected(self):
        for bad in ["", "   ", "Apps", "D:Apps", "D:relative\\sub"]:
            with self.subTest(target=bad):
                with self.assertRaises(ValueError):
                    _target_root(bad)

    def test_absolute_drive_targets_are_accepted(self):
        self.assertEqual(str(_target_root("D:")), "D:\\")
        self.assertEqual(str(_target_root("D:\\")), "D:\\")
        self.assertEqual(str(_target_root("D:/Apps")), "D:\\Apps")
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(_target_root(d), Path(d))

    def test_file_target_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "file.txt"; f.write_text("x")
            with self.assertRaises(ValueError):
                _target_root(f)

    def test_junction_move_rejects_bad_target_before_copying(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "Game"; src.mkdir(); (src / "g.exe").write_bytes(b"x")
            app = InstalledApp(name="Game", install_location=str(src), size_bytes=1)
            res = junction_move(app, "", dry_run=False, _process_probe=lambda p: [])
            self.assertFalse(res["ok"])
            self.assertIn("no target drive", res["error"])
            self.assertTrue((src / "g.exe").exists())


def _cross_drive(p):
    """The temp folder is one volume; pretend the target is another."""
    return "d:" if "target" in str(p).lower() else "e:"


class MoverSafetyTests(unittest.TestCase):
    def test_blocklist_hard_blocked(self):
        for name in ["Microsoft Office Home and Student", "NVIDIA Graphics Driver",
                     "Windows Defender", "SolidWorks 2024", "Autodesk AutoCAD",
                     "McAfee Total Protection", "Intel Driver Update"]:
            app = InstalledApp(name=name, install_location=r"C:\Program Files\X")
            self.assertEqual(move_strategy(app), "blocked", name)

    def test_store_detection(self):
        app = InstalledApp(name="Spotify", install_location=r"C:\Program Files\WindowsApps\Spotify")
        self.assertTrue(is_store_path(app.install_location))
        self.assertEqual(move_strategy(app), "store-move")
        self.assertIn("Settings", store_move_guidance(app)["steps"][0])

    def test_reinstall_preferred_when_uninstaller_exists(self):
        app = InstalledApp(name="Game", install_location=r"C:\Games\Game",
                           uninstall_string=r"C:\Games\Game\uninstall.exe")
        self.assertEqual(move_strategy(app), "reinstall")

    def test_junction_when_no_uninstaller(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "Game"; src.mkdir(); (src / "g.exe").write_bytes(b"x")
            app = InstalledApp(name="Game", install_location=str(src))
            self.assertEqual(move_strategy(app), "junction")

    def test_insufficient_free_space_refused_before_copy(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "Game"; src.mkdir(); (src / "g.exe").write_bytes(b"x")
            app = InstalledApp(name="Game", install_location=str(src), size_bytes=10_000)
            with patch("storage_helper.mover._free_bytes", return_value=0), \
                 patch("storage_helper.mover._drive_key", side_effect=_cross_drive):
                res = junction_move(app, str(Path(d) / "target"), dry_run=False,
                                    _process_probe=lambda p: [])
            self.assertFalse(res["ok"])
            self.assertIn("not enough free space", res["error"])
            self.assertTrue(src.exists())

    def test_running_process_refused(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "Game"; src.mkdir(); (src / "g.exe").write_bytes(b"x")
            app = InstalledApp(name="Game", install_location=str(src), size_bytes=1)
            with patch("storage_helper.mover._drive_key", side_effect=_cross_drive):
                res = junction_move(app, str(Path(d) / "target"), dry_run=False,
                                    _process_probe=lambda p: [r"C:\Game\g.exe"])
            self.assertFalse(res["ok"])
            self.assertIn("close the app", res["error"])

    def test_project_folder_is_manual_never_junction(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "Repo"; src.mkdir()
            (src / "tool.exe").write_bytes(b"x")
            (src / "pyproject.toml").write_text("[project]\nname='repo'\n")
            app = InstalledApp(name="Repo", install_location=str(src))
            self.assertEqual(move_strategy(app), "manual")

    def test_plan_never_autoexecutes_blocked(self):
        app = InstalledApp(name="Office", install_location=r"C:\Program Files\Microsoft Office")
        self.assertEqual(plan_move(app)["strategy"], "blocked")

    def test_find_main_exe_never_guesses_between_unrelated_binaries(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d); (p / "small.exe").write_bytes(b"x"); (p / "big.exe").write_bytes(b"x" * 10)
            self.assertIsNone(find_main_exe(p))  # no name match -> 2 candidates -> no guess
            named = p / "big"; named.mkdir()
            (named / "big.exe").write_bytes(b"x" * 10)
            self.assertEqual(find_main_exe(named).name, "big.exe")

    def test_junction_move_blocked_refused(self):
        app = InstalledApp(name="Office", install_location=r"C:\Program Files\Microsoft Office")
        res = junction_move(app, "D:", dry_run=False)
        self.assertFalse(res["ok"])

    def test_junction_rollback_on_launch_failure(self):
        # Fake runner: mklink succeeds but creates nothing real, so verification
        # fails -> rollback path must run without error.
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "Game"; src.mkdir(); (src / "g.exe").write_bytes(b"x")
            app = InstalledApp(name="Game", install_location=str(src))
            class R: returncode = 0; stderr = b""
            target = Path(d) / "target"
            # runner that does nothing (no junction created) -> verify fails
            with patch("storage_helper.mover._drive_key", side_effect=_cross_drive):
                res = junction_move(app, str(target), _runner=lambda *a, **k: R(),
                                    _process_probe=lambda p: [])
            self.assertFalse(res["ok"])
            self.assertTrue(src.exists())
            self.assertEqual((src / "g.exe").read_bytes(), b"x")
            self.assertFalse(target.exists())
            self.assertFalse((src.parent / "Game.__storagehelper_backup__").exists())


if __name__ == "__main__":
    unittest.main()
