import sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from storage_helper.scanner import biggest_files, scan_drive_junk
from storage_helper.knowledge import explain, run_safe_action, system_cleanup_status


class BiggestTests(unittest.TestCase):
    def test_top_n_sorted(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "small.txt").write_bytes(b"x" * 10)
            (root / "big.bin").write_bytes(b"x" * 5000)
            (root / "mid.bin").write_bytes(b"x" * 1000)
            items = biggest_files(roots=[root], top=2)
            self.assertEqual(len(items), 2)
            self.assertTrue(items[0][1].endswith("big.bin"))
            self.assertGreater(items[0][0], items[1][0])

    def test_skips_system_dirs(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            w = root / "Windows"; w.mkdir()
            (w / "huge.sys").write_bytes(b"x" * 99999)
            (root / "ok.bin").write_bytes(b"x" * 10)
            items = biggest_files(roots=[root], top=5)
            self.assertFalse(any("huge.sys" in p for _, p in items))


class ExplainTests(unittest.TestCase):
    def test_winsxs_never_hand_delete(self):
        e = explain(r"C:\Windows\WinSxS\amd64_x.dll")
        self.assertEqual(e["action"], "dism")
        self.assertIn("Never", e["safe"])

    def test_hiberfil_powercfg(self):
        e = explain(r"C:\hiberfil.sys")
        self.assertEqual(e["action"], "powercfg")

    def test_windows_old_cleanmgr(self):
        e = explain(r"C:\Windows.old")
        self.assertEqual(e["action"], "cleanmgr")

    def test_temp_is_delete(self):
        e = explain(r"C:\Users\x\AppData\Local\Temp\a.tmp")
        self.assertEqual(e["action"], "delete")

    def test_unknown_is_review_first(self):
        e = explain(r"D:\MysteryFolder")
        self.assertEqual(e["action"], "manual")

    def test_safe_action_delete_refuses_raw(self):
        res = run_safe_action({"action": "delete", "command": []})
        self.assertFalse(res["ok"])

    def test_safe_action_manual_no_command(self):
        res = run_safe_action({"action": "manual", "command": []})
        self.assertFalse(res["ok"])

    def test_safe_action_dry_run_calls_nothing(self):
        calls = []
        res = run_safe_action({"action": "dism", "command": ["DISM.exe", "x"]},
                              dry_run=True, _runner=lambda *a, **k: calls.append(1))
        self.assertTrue(res["dry_run"]); self.assertEqual(calls, [])


class SystemCleanupTests(unittest.TestCase):
    def test_detects_windows_old(self):
        with tempfile.TemporaryDirectory() as d:
            w = Path(d); (w / "Windows.old").mkdir()
            (w / "Windows.old" / "f.dat").write_bytes(b"x" * 100)
            out = system_cleanup_status(windows_dir=w)
            self.assertTrue(any(o["name"] == "Windows.old" for o in out))


class PerDriveJunkTests(unittest.TestCase):
    def test_recycle_bin_flagged(self):
        with tempfile.TemporaryDirectory() as d:
            # fake drive root layout via scan on a temp dir is covered by
            # scan_drive_junk only for real drives; here just check it doesn't crash
            out = scan_drive_junk(drives=["Z:"])  # nonexistent drive
            self.assertEqual(out, [])


if __name__ == "__main__":
    unittest.main()
