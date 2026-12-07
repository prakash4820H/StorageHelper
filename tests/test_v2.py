import os, shutil, sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from storage_helper.__main__ import main
from storage_helper.cleaner import (clean, empty_quarantine, list_quarantine,
                                    restore_quarantine)
from storage_helper.models import Finding, InstalledApp, Risk
from storage_helper.mover import (_default_launcher, _verify_tree, find_main_exe,
                                  junction_move, remove_junction)
from storage_helper.scanner import _recycle_bin_finding, biggest_files
from storage_helper.snapshots import prune_snapshots, save_snapshot_history


class RecycleAggregationTests(unittest.TestCase):
    def test_one_row_per_bin_with_count(self):
        with tempfile.TemporaryDirectory() as d:
            bin_dir = Path(d) / "$Recycle.Bin"
            bin_dir.mkdir()
            (bin_dir / "a.dat").write_bytes(b"x" * 5)
            (bin_dir / "b.dat").write_bytes(b"x" * 7)
            row = _recycle_bin_finding("Z", bin_dir)
            self.assertIsNotNone(row)
            self.assertEqual(row.item_count, 2)
            self.assertEqual(row.size_bytes, 12)
            self.assertIn("Clear-RecycleBin", row.reason)


class CliRecycleTests(unittest.TestCase):
    def _finding(self):
        return Finding("Recycle Bin (E:)", r"E:\$Recycle.Bin", 123, Risk.GREEN,
                       "deleted items", item_count=5)

    def test_yes_routes_to_clear_recycle_bin_without_restore_point(self):
        with patch("storage_helper.__main__.full_scan", return_value=([], [self._finding()])), \
             patch("storage_helper.__main__.empty_recycle_bins",
                   return_value={"E": {"ok": True, "message": "emptied"}}) as bins, \
             patch("storage_helper.__main__.create_restore_point") as restore_point:
            rc = main(["clean", "--category", "Recycle Bin (E:)", "--yes"])
        self.assertEqual(rc, 0)
        bins.assert_called_once_with(["E"], dry_run=False)
        restore_point.assert_not_called()

    def test_preview_only_dry_runs_the_bin(self):
        with patch("storage_helper.__main__.full_scan", return_value=([], [self._finding()])), \
             patch("storage_helper.__main__.empty_recycle_bins",
                   return_value={"E": {"ok": True, "dry_run": True,
                                       "command": "Clear-RecycleBin -DriveLetter E -Force"}}) as bins:
            rc = main(["clean", "--category", "Recycle Bin (E:)"])
        self.assertEqual(rc, 0)
        bins.assert_called_once_with(["E"])


class CliSelectionTests(unittest.TestCase):
    def test_only_the_approved_category_reaches_clean(self):
        temp = Finding("User temp files", r"C:\Users\me\AppData\Local\Temp\a.tmp", 5,
                       Risk.GREEN, "t")
        cache = Finding("App caches", r"C:\Users\me\AppData\Local\Temp\b.tmp", 7,
                        Risk.GREEN, "t")
        empty = {"deleted": [], "skipped": [], "bytes": 0, "quarantined_bytes": 0,
                 "freed_bytes": 0, "quarantine": "", "needs_admin": []}
        with patch("storage_helper.__main__.full_scan", return_value=([], [temp, cache])), \
             patch("storage_helper.__main__.create_restore_point",
                   return_value=(False, "skipped")), \
             patch("storage_helper.__main__.clean", return_value=empty) as clean_mock:
            rc = main(["clean", "--category", "User temp files", "--yes"])
        self.assertEqual(rc, 0)
        passed = clean_mock.call_args.args[0]
        self.assertEqual([f.path for f in passed], [temp.path])


class CliSystemCleanupTests(unittest.TestCase):
    def test_yes_with_windows_old_only_never_runs_dism(self):
        items = [{"name": "Windows.old", "path": r"C:\Windows.old", "size": 1,
                  "size_h": "1 B", "dism": False}]
        with patch("storage_helper.__main__.system_cleanup_status", return_value=items), \
             patch("storage_helper.__main__.run_safe_action") as run:
            rc = main(["system-cleanup", "--yes"])
        self.assertEqual(rc, 0)
        run.assert_not_called()

    def test_yes_with_winsxs_runs_dism(self):
        items = [{"name": "WinSxS", "path": r"C:\Windows\WinSxS", "size": 1,
                  "size_h": "1 B", "dism": True}]
        with patch("storage_helper.__main__.system_cleanup_status", return_value=items), \
             patch("storage_helper.__main__.run_safe_action",
                   return_value={"ok": True}) as run:
            rc = main(["system-cleanup", "--yes"])
        self.assertEqual(rc, 0)
        run.assert_called_once()


class QuarantineTests(unittest.TestCase):
    def test_quarantined_and_permanently_freed_bytes_are_separate(self):
        with tempfile.TemporaryDirectory() as d:
            q = Path(d) / "q"
            a = Path(d) / "a.tmp"; a.write_bytes(b"x" * 10)
            b = Path(d) / "b.tmp"; b.write_bytes(b"x" * 20)
            moved = clean([Finding("T", str(a), 10, Risk.GREEN, "t")], confirm=True,
                          quarantine=q, log_path=Path(d) / "l1.jsonl")
            self.assertEqual(moved["quarantined_bytes"], 10)
            self.assertEqual(moved["freed_bytes"], 0)
            deleted = clean([Finding("T", str(b), 20, Risk.GREEN, "t")], confirm=True,
                            permanent=True, log_path=Path(d) / "l2.jsonl")
            self.assertEqual(deleted["quarantined_bytes"], 0)
            self.assertEqual(deleted["freed_bytes"], 20)

    def test_restore_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "junk.tmp"; src.write_bytes(b"x" * 10)
            q = Path(d) / "q"; log = Path(d) / "l.jsonl"
            clean([Finding("T", str(src), 10, Risk.GREEN, "t")], confirm=True,
                  quarantine=q, log_path=log)
            entries = list_quarantine(q, log)
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["original"], str(src))
            res = restore_quarantine(entries[0]["path"], log)
            self.assertTrue(res["ok"], res)
            self.assertTrue(src.exists())
            self.assertFalse(list(q.iterdir()))

    def test_empty_quarantine_dry_run_then_real(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "junk.tmp"; src.write_bytes(b"x" * 10)
            q = Path(d) / "q"; log = Path(d) / "l.jsonl"
            clean([Finding("T", str(src), 10, Risk.GREEN, "t")], confirm=True,
                  quarantine=q, log_path=log)
            preview = empty_quarantine(q, log, dry_run=True)
            self.assertEqual(preview["items"], 1)
            self.assertEqual(preview["bytes"], 10)
            self.assertTrue(list(q.iterdir()))
            done = empty_quarantine(q, log, dry_run=False)
            self.assertEqual(done["items"], 1)
            self.assertFalse(list(q.iterdir()))


class BiggestTruncationTests(unittest.TestCase):
    def test_stats_report_the_cap(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for i in range(3):
                (root / f"f{i}.bin").write_bytes(b"x" * (i + 1))
            stats: dict = {}
            items = biggest_files(roots=[root], top=1, max_files_per_root=1, stats=stats)
            self.assertEqual(len(items), 1)
            self.assertTrue(stats["truncated"])
            self.assertEqual(stats["max_files_per_root"], 1)


class SnapshotHistoryTests(unittest.TestCase):
    def test_history_writes_latest_and_prunes(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            path, latest = save_snapshot_history([], [], root, keep=2)
            self.assertTrue(path.exists())
            self.assertTrue(latest.exists())
            for i in range(3):
                (root / f"snapshot-2020010{i}-000000.json").write_text("{}", encoding="utf-8")
            prune_snapshots(root, keep=2)
            self.assertEqual(len(list(root.glob("snapshot-*.json"))), 2)


def _cross_drive(p):
    """Tests move inside one temp folder; pretend the target is another volume."""
    return "d:" if "target" in str(p).lower() else "e:"


@unittest.skipUnless(sys.platform.startswith("win"), "junction tests need Windows")
class RealJunctionTests(unittest.TestCase):
    def _app(self, d):
        src = Path(d) / "Game"; src.mkdir()
        (src / "game.exe").write_bytes(b"x" * 100)
        (src / "data.bin").write_bytes(b"y" * 50)
        return src, InstalledApp(name="Game", install_location=str(src), size_bytes=150)

    def test_junction_move_verify_and_remove(self):
        with tempfile.TemporaryDirectory() as d:
            src, app = self._app(d)
            target = Path(d) / "target"
            backup = src.with_name(src.name + ".__storagehelper_backup__")
            with patch("storage_helper.mover._drive_key", side_effect=_cross_drive):
                res = junction_move(app, str(target), dry_run=False,
                                    _launcher=lambda exe: True,
                                    _process_probe=lambda p: [])
            self.assertTrue(res["ok"], res)
            self.assertTrue(os.path.isjunction(src))
            self.assertTrue((target / "Game" / "data.bin").exists())
            self.assertEqual((src / "data.bin").read_bytes(), b"y" * 50)  # via the junction
            self.assertFalse(backup.exists())
            self.assertNotIn("same drive", res.get("warning", "").lower())
            self.assertIn("byte-identical", res["copy_check"])
            out = remove_junction(src)
            self.assertTrue(out["ok"], out)
            self.assertFalse(src.exists())
            self.assertTrue((target / "Game" / "data.bin").exists())

    def test_same_drive_is_refused_before_touching_disk(self):
        with tempfile.TemporaryDirectory() as d:
            src, app = self._app(d)
            target = Path(d) / "target"
            res = junction_move(app, str(target), dry_run=False,
                                _launcher=lambda exe: True, _process_probe=lambda p: [])
            self.assertFalse(res["ok"])
            self.assertIn("same drive", res["error"])
            self.assertFalse(target.exists())
            self.assertEqual((src / "data.bin").read_bytes(), b"y" * 50)
            self.assertFalse(src.with_name(src.name + ".__storagehelper_backup__").exists())

    def test_insufficient_space_is_refused_before_touching_disk(self):
        with tempfile.TemporaryDirectory() as d:
            src, app = self._app(d)
            target = Path(d) / "target"
            with patch("storage_helper.mover._drive_key", side_effect=_cross_drive), \
                 patch("storage_helper.mover._free_bytes", return_value=10):
                res = junction_move(app, str(target), dry_run=False,
                                    _launcher=lambda exe: True, _process_probe=lambda p: [])
            self.assertFalse(res["ok"])
            self.assertIn("not enough free space", res["error"])
            self.assertFalse(target.exists())
            self.assertTrue((src / "data.bin").exists())

    def test_running_process_is_refused_before_touching_disk(self):
        with tempfile.TemporaryDirectory() as d:
            src, app = self._app(d)
            target = Path(d) / "target"
            with patch("storage_helper.mover._drive_key", side_effect=_cross_drive):
                res = junction_move(app, str(target), dry_run=False,
                                    _launcher=lambda exe: True,
                                    _process_probe=lambda p: [r"C:\Games\Game\game.exe"])
            self.assertFalse(res["ok"])
            self.assertIn("close the app first", res["error"])
            self.assertFalse(target.exists())
            self.assertTrue(src.exists())

    def test_cancel_leaves_no_partial_destination(self):
        with tempfile.TemporaryDirectory() as d:
            src, app = self._app(d)
            target = Path(d) / "target"
            with patch("storage_helper.mover._drive_key", side_effect=_cross_drive):
                res = junction_move(app, str(target), dry_run=False,
                                    _launcher=lambda exe: True, _process_probe=lambda p: [],
                                    cancel=lambda: True)
            self.assertFalse(res["ok"])
            self.assertIn("cancelled", res["error"])
            self.assertTrue(res["rolled_back"])
            self.assertFalse(target.exists())
            self.assertFalse((target / "Game").exists())
            self.assertEqual((src / "data.bin").read_bytes(), b"y" * 50)
            self.assertFalse(src.with_name(src.name + ".__storagehelper_backup__").exists())

    def test_failed_launch_rolls_back_a_real_junction(self):
        with tempfile.TemporaryDirectory() as d:
            src, app = self._app(d)
            target = Path(d) / "target"
            with patch("storage_helper.mover._drive_key", side_effect=_cross_drive):
                res = junction_move(app, str(target), dry_run=False,
                                    _launcher=lambda exe: False, _process_probe=lambda p: [])
            self.assertFalse(res["ok"])
            self.assertIn("launch verification failed", res["error"])
            self.assertTrue(res["rolled_back"], res)
            self.assertTrue(src.exists())
            self.assertFalse(os.path.isjunction(src))
            self.assertEqual((src / "game.exe").read_bytes(), b"x" * 100)
            self.assertFalse(target.exists())
            self.assertFalse(src.with_name(src.name + ".__storagehelper_backup__").exists())

    def test_backup_restored_when_mklink_fails(self):
        with tempfile.TemporaryDirectory() as d:
            src, app = self._app(d)
            class R:
                returncode = 1
                stderr = b"denied"
            with patch("storage_helper.mover._drive_key", side_effect=_cross_drive):
                res = junction_move(app, str(Path(d) / "target"), dry_run=False,
                                    _runner=lambda *a, **k: R(),
                                    _process_probe=lambda p: [])
            self.assertFalse(res["ok"])
            self.assertTrue(res.get("rolled_back"))
            self.assertTrue(src.exists())
            self.assertFalse(os.path.isjunction(src))
            self.assertFalse((Path(d) / "target").exists())

    def test_undeletable_backup_is_surfaced_not_swallowed(self):
        with tempfile.TemporaryDirectory() as d:
            src, app = self._app(d)
            target = Path(d) / "target"
            backup = src.with_name(src.name + ".__storagehelper_backup__")
            real_rmtree = shutil.rmtree

            def fake_rmtree(path, *a, **k):
                if "storagehelper_backup" in str(path).lower():
                    raise OSError("file is in use")
                return real_rmtree(path, *a, **k)

            with patch("storage_helper.mover._drive_key", side_effect=_cross_drive), \
                 patch("storage_helper.mover.shutil.rmtree", side_effect=fake_rmtree):
                res = junction_move(app, str(target), dry_run=False,
                                    _launcher=lambda exe: True, _process_probe=lambda p: [])
            self.assertTrue(res["ok"], res)
            self.assertIn("backup kept", res["warning"])
            self.assertEqual(res["freed_bytes"], 0)
            self.assertTrue(backup.exists())
            self.assertEqual(res["backup"], str(backup))
            remove_junction(src)
            real_rmtree(backup)


class LauncherSelectionTests(unittest.TestCase):
    def test_name_match_beats_the_biggest_binary(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d) / "Gamma"; folder.mkdir()
            (folder / "Gamma.exe").write_bytes(b"x" * 10)
            (folder / "zzz_tool.exe").write_bytes(b"x" * 5000)
            self.assertEqual(find_main_exe(folder, "Gamma").name, "Gamma.exe")

    def test_unrelated_binaries_are_not_guessed(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d) / "Mystery"; folder.mkdir()
            (folder / "aaa.exe").write_bytes(b"x" * 10)
            (folder / "bbb.exe").write_bytes(b"x" * 5000)
            self.assertIsNone(find_main_exe(folder, "Mystery"))

    def test_single_binary_is_used_and_uninstallers_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d) / "Solo"; folder.mkdir()
            (folder / "only.exe").write_bytes(b"x")
            (folder / "unins000.exe").write_bytes(b"x")
            self.assertEqual(find_main_exe(folder, "Solo").name, "only.exe")

    @unittest.skipUnless(sys.platform.startswith("win"), "cmd.exe launchers")
    def test_fork_and_nonzero_exit_with_a_live_child_counts_as_started(self):
        with tempfile.TemporaryDirectory() as d:
            script = Path(d) / "fork.cmd"
            script.write_text('@start "" /b /d "%SystemRoot%" cmd /c "ping -n 4 127.0.0.1 >nul"\r\n'
                               "@exit /b 3\r\n")
            self.assertTrue(_default_launcher(script, wait=1.0,
                                              probe=lambda p: [r"C:\Games\Game\child.exe"]))

    @unittest.skipUnless(sys.platform.startswith("win"), "cmd.exe launchers")
    def test_non_startable_binary_is_reported(self):
        with tempfile.TemporaryDirectory() as d:
            script = Path(d) / "fail.cmd"
            script.write_text("@exit /b 2\r\n")
            self.assertFalse(_default_launcher(script, wait=1.0, probe=lambda p: []))

    def test_missing_executable_is_reported(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertFalse(_default_launcher(Path(d) / "nope.exe", wait=0.2))


class CopyVerificationTests(unittest.TestCase):
    def test_same_size_content_change_is_caught(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "src"; dest = Path(d) / "dest"
            src.mkdir(); dest.mkdir()
            (src / "f.bin").write_bytes(b"abc")
            (dest / "f.bin").write_bytes(b"abd")
            ok, detail = _verify_tree(src, dest)
            self.assertFalse(ok)
            self.assertIn("content mismatch", detail)

    def test_identical_tree_passes(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "src"; dest = Path(d) / "dest"
            (src / "sub").mkdir(parents=True); (dest / "sub").mkdir(parents=True)
            (src / "sub" / "f.bin").write_bytes(b"abc")
            (dest / "sub" / "f.bin").write_bytes(b"abc")
            ok, detail = _verify_tree(src, dest)
            self.assertTrue(ok, detail)
            self.assertIn("1 files byte-identical", detail)

    def test_missing_file_is_caught(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "src"; dest = Path(d) / "dest"
            src.mkdir(); dest.mkdir()
            (src / "f.bin").write_bytes(b"abc")
            ok, detail = _verify_tree(src, dest)
            self.assertFalse(ok)
            self.assertIn("size/file mismatch", detail)


if __name__ == "__main__":
    unittest.main()
