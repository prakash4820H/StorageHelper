import os, sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from storage_helper.models import Risk, is_protected_path
from storage_helper.scanner import biggest_files, full_scan, scan_drive_junk
from storage_helper.knowledge import (KNOWLEDGE, explain, run_safe_action, system_cleanup_status,
                                      system_windows_dir, windows_old_path, windows_old_status)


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

    def test_windows_old_manual_sageset(self):
        e = explain(r"C:\Windows.old")
        self.assertEqual(e["action"], "manual")
        self.assertIn("sageset", e["note"])

    def test_temp_is_delete(self):
        e = explain(r"C:\Users\x\AppData\Local\Temp\a.tmp")
        self.assertEqual(e["action"], "delete")
        self.assertEqual(e["name"], "User Temp")  # more specific than the generic Temp entry

    def test_specific_temp_paths_beat_the_generic_temp_entry(self):
        self.assertEqual(explain(r"C:\Users\x\AppData\Local\Temp")["name"], "User Temp")
        self.assertEqual(explain(r"C:\Windows\Temp\x.log")["name"], "Windows Temp")
        self.assertEqual(explain(r"D:\Temp")["name"], "Temp folder")
        self.assertEqual(explain(r"C:\Users\x\Downloads")["name"], "Downloads folder")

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


def _drive_with_windows_old(d, total_bytes=1000):
    r"""A temp directory standing in for the drive root (C:\)."""
    root = Path(d)
    win = root / "Windows"; win.mkdir()
    old = root / "Windows.old"
    (old / "Users" / "me").mkdir(parents=True)
    (old / "Users" / "me" / "doc.bin").write_bytes(b"x" * (total_bytes - 300))
    (old / "setup.log").write_bytes(b"y" * 300)
    return root, win, old


class SystemCleanupTests(unittest.TestCase):
    def test_detects_windows_old_next_to_windows(self):
        with tempfile.TemporaryDirectory() as d:
            _root, w, old = _drive_with_windows_old(d, 1000)
            out = system_cleanup_status(windows_dir=w)
            entry = next(o for o in out if o["name"] == "Windows.old")
            self.assertEqual(entry["size"], 1000)
            self.assertEqual(entry["size_h"], "1000 B")
            self.assertEqual(Path(entry["path"]), old)
            self.assertFalse(entry["dism"])  # DISM does not remove Windows.old

    def test_the_buggy_windows_dir_child_is_not_treated_as_windows_old(self):
        with tempfile.TemporaryDirectory() as d:
            w = Path(d) / "Windows"; w.mkdir()
            decoy = w / "Windows.old"  # the old code's wrong path
            decoy.mkdir()
            (decoy / "fake.dat").write_bytes(b"x" * 5)
            out = system_cleanup_status(windows_dir=w)
            self.assertFalse(any(o["name"] == "Windows.old" for o in out))
            self.assertIsNone(windows_old_status(w))

    def test_absent_windows_old_is_reported_cleanly(self):
        with tempfile.TemporaryDirectory() as d:
            w = Path(d) / "Windows"; w.mkdir()
            self.assertEqual(system_cleanup_status(windows_dir=w), [])
            self.assertIsNone(windows_old_status(w))

    def test_default_detection_uses_systemroot_not_a_hardcoded_c_drive(self):
        with tempfile.TemporaryDirectory() as d:
            _root, win, old = _drive_with_windows_old(d, 1000)
            with patch.dict(os.environ, {"SystemRoot": str(win)}, clear=False):
                self.assertEqual(system_windows_dir(), win)
                self.assertEqual(windows_old_path(), old)
                out = system_cleanup_status()  # no windows_dir argument
            entry = next(o for o in out if o["name"] == "Windows.old")
            self.assertEqual(entry["size"], 1000)
            self.assertEqual(Path(entry["path"]), old)

    def test_windows_old_only_result_has_no_dism_target(self):
        with tempfile.TemporaryDirectory() as d:
            _root, win, _old = _drive_with_windows_old(d, 100)
            out = system_cleanup_status(windows_dir=win)
            self.assertTrue(out)
            self.assertFalse(any(o["dism"] for o in out))

    def test_software_distribution_is_never_marked_as_dism(self):
        with tempfile.TemporaryDirectory() as d:
            w = Path(d) / "Windows"; w.mkdir()
            (w / "SoftwareDistribution" / "Download").mkdir(parents=True)
            out = system_cleanup_status(windows_dir=w)
            entry = next(o for o in out if o["name"] == "SoftwareDistribution\\Download")
            self.assertFalse(entry["dism"])
            self.assertIn("DISM does not", entry["guidance"])
            self.assertFalse(any(o["dism"] for o in out))

    def test_winsxs_measured_once_without_the_20k_quick_cap(self):
        with tempfile.TemporaryDirectory() as d:
            w = Path(d) / "Windows"; w.mkdir()
            (w / "WinSxS").mkdir()
            with patch("storage_helper.scanner.dir_size_detailed",
                       return_value=(1234, 0, 1)) as measure:
                out = system_cleanup_status(windows_dir=w)
            winsxs = next(o for o in out if o["name"] == "WinSxS")
            self.assertEqual(winsxs["size"], 1234)
            self.assertTrue(winsxs["dism"])
            measure.assert_called_once()
            self.assertGreaterEqual(measure.call_args.kwargs["limit_files"], 1_000_000)


class WindowsOldGuidanceTests(unittest.TestCase):
    def test_safe_action_keeps_stdout_and_stderr_in_the_result(self):
        class R:
            returncode = 0
            stdout = "progress out"
            stderr = "warning err"
        seen = []

        def runner(cmd, **kw):
            seen.append(cmd)
            return R()

        entry = {"action": "dism", "command": ["DISM.exe", "/Online"]}
        with patch("storage_helper.knowledge.sys.platform", "win32"):
            res = run_safe_action(entry, dry_run=False, _runner=runner)
        self.assertTrue(res["ok"])
        self.assertEqual(seen, [entry["command"]])
        self.assertIn("progress out", res["output_tail"])
        self.assertIn("warning err", res["output_tail"])

    def test_safe_action_is_guidance_only_and_runs_nothing(self):
        e = explain(r"C:\Windows.old")
        self.assertEqual(e["action"], "manual")
        self.assertEqual(e["command"], [])
        calls = []
        res = run_safe_action(e, dry_run=False,
                              _runner=lambda *a, **k: calls.append(a))
        self.assertFalse(res["ok"])
        self.assertIn("Disk Cleanup", res["note"])
        self.assertEqual(calls, [])

    def test_no_knowledge_entry_ever_runs_verylowdisk(self):
        for _needle, entry in KNOWLEDGE:
            text = " ".join(entry.get("command") or []) + " " + entry.get("note", "")
            self.assertNotIn("verylowdisk", text.lower(), entry["name"])

    def test_windows_old_entry_never_has_a_command(self):
        entry = next(e for _n, e in KNOWLEDGE if e["name"] == "Windows.old")
        self.assertEqual(entry["command"], [])
        self.assertIn("sageset", entry["note"])


class WindowsOldScanTests(unittest.TestCase):
    def _scan(self, win):
        with patch.dict(os.environ, {"SystemRoot": str(win)}, clear=False), \
             patch("storage_helper.scanner.inventory_apps", return_value=[]), \
             patch("storage_helper.scanner.scan_junk", return_value=[]), \
             patch("storage_helper.scanner.scan_drive_junk", return_value=[]), \
             patch("storage_helper.scanner.scan_orphans", return_value=[]):
            return full_scan()[1]

    def test_scan_lists_windows_old_as_red_informational(self):
        with tempfile.TemporaryDirectory() as d:
            _root, win, old = _drive_with_windows_old(d, 1000)
            findings = self._scan(win)
            row = next(f for f in findings if f.path == str(old))
            self.assertEqual(row.size_bytes, 1000)
            self.assertIs(row.risk, Risk.RED)
            self.assertIn("Disk Cleanup", row.reason)

    def test_scan_has_no_windows_old_row_when_absent(self):
        with tempfile.TemporaryDirectory() as d:
            win = Path(d) / "Windows"; win.mkdir()
            self.assertEqual(self._scan(win), [])

    def test_cleaner_cannot_delete_anything_inside_windows_old(self):
        self.assertTrue(is_protected_path(r"C:\Windows.old"))
        self.assertTrue(is_protected_path(r"C:\Windows.old\Users\me\file.tmp"))
        self.assertTrue(is_protected_path(r"D:\Windows.old\x.dat"))


class PerDriveJunkTests(unittest.TestCase):
    def test_recycle_bin_flagged(self):
        with tempfile.TemporaryDirectory():
            # fake drive root layout via scan on a temp dir is covered by
            # scan_drive_junk only for real drives; here just check it doesn't crash
            out = scan_drive_junk(drives=["Z:"])  # nonexistent drive
            self.assertEqual(out, [])


if __name__ == "__main__":
    unittest.main()
