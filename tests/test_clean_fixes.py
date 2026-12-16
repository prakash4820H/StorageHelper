import sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from storage_helper.cleaner import (clean, create_restore_point, default_quarantine_root,
                                    empty_recycle_bins, is_admin, recycle_bin_command,
                                    recycle_bin_drive)
from storage_helper.models import Finding, Risk
from storage_helper.scanner import dedupe_findings


class RestorePointMessageTests(unittest.TestCase):
    def test_message_is_short_and_clean(self):
        ok, detail = create_restore_point()
        self.assertIsInstance(ok, bool)
        self.assertTrue(detail)
        self.assertLessEqual(len(detail), 160)
        for noise in ("CategoryInfo", "FullyQualifiedErrorId", "At line:"):
            self.assertNotIn(noise, detail)
        if not is_admin():
            self.assertFalse(ok)
            self.assertIn("administrator", detail.lower())


class CleanCountingTests(unittest.TestCase):
    def test_missing_path_not_counted_or_logged(self):
        with tempfile.TemporaryDirectory() as d:
            missing = Path(d) / "gone.tmp"
            log = Path(d) / "l.jsonl"
            res = clean([Finding("T", str(missing), 500, Risk.GREEN, "t")],
                        confirm=True, permanent=True, log_path=log)
            self.assertEqual(res["deleted"], [])
            self.assertEqual(res["bytes"], 0)
            self.assertEqual(len(res["skipped"]), 1)
            self.assertFalse(log.exists())
            self.assertIn("not found", res["skipped"][0]["why"])

    def test_quarantine_names_unique_same_second(self):
        with tempfile.TemporaryDirectory() as d:
            a = Path(d) / "a" / "junk.tmp"; a.parent.mkdir(); a.write_bytes(b"x")
            b = Path(d) / "b" / "junk.tmp"; b.parent.mkdir(); b.write_bytes(b"x")
            q = Path(d) / "q"
            res = clean([Finding("T", str(a), 1, Risk.GREEN, "t"),
                         Finding("T", str(b), 1, Risk.GREEN, "t")],
                        confirm=True, quarantine=q, log_path=Path(d) / "l.jsonl")
            self.assertFalse(a.exists()); self.assertFalse(b.exists())
            self.assertEqual(len(res["deleted"]), 2)
            self.assertEqual(len(list(q.iterdir())), 2)
            self.assertEqual(res["bytes"], 2)

    def test_recycle_bin_findings_never_moved(self):
        with tempfile.TemporaryDirectory() as d:
            q = Path(d) / "q"
            f = Finding("Recycle Bin (E:)", r"E:\$Recycle.Bin\S-1-5-21\$R123.txt", 999,
                        Risk.GREEN, "t")
            res = clean([f], confirm=True, quarantine=q, log_path=Path(d) / "l.jsonl")
            self.assertEqual(res["deleted"], [])
            self.assertFalse(q.exists())
            self.assertIn("Clear-RecycleBin", res["skipped"][0]["why"])

    def test_default_quarantine_is_absolute(self):
        q = default_quarantine_root()
        self.assertTrue(q.is_absolute())
        self.assertIn("storagehelper", str(q).lower())


class RecycleBinCommandTests(unittest.TestCase):
    def test_dry_run_only_builds_command(self):
        res = empty_recycle_bins(["E:", "D"], dry_run=True)
        self.assertEqual(sorted(res), ["D", "E"])
        for r in res.values():
            self.assertTrue(r["ok"]); self.assertTrue(r["dry_run"])
            self.assertIn("Clear-RecycleBin -DriveLetter", r["command"])
            # The letter is validated A-Z, so nothing user-supplied is appended.
            self.assertNotIn("E:\\;", r["command"])

    def test_invalid_drive_rejected(self):
        bad = "E:\\; Remove-Item C:\\"
        res = empty_recycle_bins([bad], dry_run=True)
        self.assertFalse(res[bad]["ok"])

    def test_dry_run_executes_nothing(self):
        res = empty_recycle_bins(["Z"], dry_run=True)
        self.assertTrue(res["Z"]["ok"])
        self.assertNotIn("message", res["Z"])

    def test_command_retries_the_powershell_first_call_bug(self):
        command = recycle_bin_command("C")
        self.assertEqual(command.count("Clear-RecycleBin -DriveLetter C -Force"), 2)

    def test_spurious_first_call_error_is_not_reported_as_failure(self):
        class R:
            returncode = 0
            stdout = "The system cannot find the path specified\nemptied\n"
            stderr = ""
        with patch("storage_helper.cleaner.subprocess.run", return_value=R()):
            res = empty_recycle_bins(["E"], dry_run=False)
        self.assertTrue(res["E"]["ok"])
        self.assertEqual(res["E"]["message"], "emptied")

    def test_localized_output_uses_language_independent_markers(self):
        for marker, ok, message in [("SH_EMPTIED", True, "emptied"),
                                    ("SH_EMPTY", True, "already empty"),
                                    ("SH_UNKNOWN", False, None),
                                    ("SH_FAILED", False, None)]:
            with self.subTest(marker=marker):
                class R:
                    returncode = 0
                    stdout = marker + "\n"
                    stderr = ""
                with patch("storage_helper.cleaner.sys.platform", "win32"), \
                     patch("storage_helper.cleaner.subprocess.run", return_value=R()):
                    res = empty_recycle_bins(["E"], dry_run=False)
                self.assertEqual(res["E"]["ok"], ok)
                if message:
                    self.assertEqual(res["E"]["message"], message)

    def test_a_real_second_call_error_is_reported(self):
        class R:
            returncode = 0
            stdout = "Access is denied\n"
            stderr = ""
        with patch("storage_helper.cleaner.subprocess.run", return_value=R()):
            res = empty_recycle_bins(["E"], dry_run=False)
        self.assertFalse(res["E"]["ok"])
        self.assertIn("Access is denied", res["E"]["message"])


class CleanerLogResilienceTests(unittest.TestCase):
    def test_log_creates_missing_parent_folders(self):
        with tempfile.TemporaryDirectory() as d:
            from storage_helper.cleaner import _log
            log = Path(d) / "new" / "sub" / "l.jsonl"
            self.assertEqual(_log(log, {"action": "test"}), "")
            self.assertIn("test", log.read_text(encoding="utf-8"))

    def test_unwritable_log_does_not_lose_a_completed_quarantine(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "junk.tmp"; f.write_bytes(b"data")
            q = Path(d) / "q"
            bad_log = Path(d) / "logdir"; bad_log.mkdir()  # a directory, not a file
            res = clean([Finding("T", str(f), 4, Risk.GREEN, "t")], confirm=True,
                        quarantine=q, log_path=bad_log)
            self.assertEqual(len(res["deleted"]), 1)
            self.assertEqual(res["deleted"][0]["action"], "quarantined")
            self.assertTrue(any(q.iterdir()))
            self.assertTrue(res["warnings"])
            self.assertIn("warning", res["deleted"][0])

    def test_unwritable_log_does_not_crash_after_permanent_delete(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "junk.tmp"; f.write_bytes(b"data")
            bad_log = Path(d) / "logdir"; bad_log.mkdir()
            res = clean([Finding("T", str(f), 4, Risk.GREEN, "t")], confirm=True,
                        permanent=True, log_path=bad_log)
            self.assertFalse(f.exists())
            self.assertEqual(res["freed_bytes"], 4)
            self.assertTrue(res["warnings"])


class RestorePointServiceTests(unittest.TestCase):
    def test_disabled_restore_service_gets_a_plain_message(self):
        class R:
            returncode = 1
            stdout = ""
            stderr = ("Checkpoint-Computer : This command cannot be run due to the following "
                      "error: The service cannot be started")
        with patch("storage_helper.cleaner.is_admin", return_value=True), \
             patch("storage_helper.cleaner.subprocess.run", return_value=R()):
            ok, detail = create_restore_point()
        self.assertFalse(ok)
        self.assertIn("System Restore", detail)
        self.assertNotIn("Checkpoint-Computer", detail)
        self.assertLessEqual(len(detail), 160)


class DedupeTests(unittest.TestCase):
    def test_overlapping_paths_counted_once(self):
        a = r"C:\Users\me\AppData\Local\Temp\a.tmp"
        f = [Finding("User temp files", a, 10, Risk.GREEN, "t"),
             Finding("App caches", a.upper(), 10, Risk.GREEN, "t"),
             Finding("App caches", r"C:\Users\me\AppData\Local\Temp\b.tmp", 5, Risk.GREEN, "t")]
        out = dedupe_findings(f)
        self.assertEqual(len(out), 2)
        self.assertEqual(sum(x.size_bytes for x in out), 15)

    def test_recycle_bin_category_parse(self):
        self.assertEqual(recycle_bin_drive("Recycle Bin (E:)"), "E")
        self.assertIsNone(recycle_bin_drive("User temp files"))


if __name__ == "__main__":
    unittest.main()
