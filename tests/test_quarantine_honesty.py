"""Quarantine honesty: truthful bytes, restore, purge, retention cap.

Run: python -m unittest discover -s tests -v
"""
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from storage_helper.cleaner import (QUARANTINE_MAX_BYTES, clean, empty_quarantine,
                                    enforce_quarantine_limits, list_quarantine,
                                    purge_quarantine, restore_quarantine)
from storage_helper.models import Finding, Risk


def finding(path, size):
    return Finding("Test", str(path), size, Risk.GREEN, "User temp files")


def tree_bytes(root):
    root = Path(root)
    if not root.exists():
        return 0
    return sum(p.stat().st_size for p in root.rglob("*") if p.is_file())


def seed(q: Path, log: Path, name: str, size: int, when: datetime) -> Path:
    """Put an entry directly in quarantine with its log record."""
    q.mkdir(parents=True, exist_ok=True)
    p = q / name
    p.write_bytes(b"x" * size)
    with open(log, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"time": when.isoformat(), "action": "quarantined",
                             "path": f"C:\\Original\\{name}", "bytes": size,
                             "quarantine_dest": str(p),
                             "undo": f"move '{p}' back"}) + "\n")
    return p


class TruthfulAccountingTests(unittest.TestCase):
    def test_quarantine_reports_moved_bytes_and_zero_freed(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "junk.bin"; src.write_bytes(b"z" * 1234)
            q = Path(d) / "q"; log = Path(d) / "l.jsonl"
            res = clean([finding(src, 1234)], confirm=True, quarantine=q, log_path=log)
            self.assertEqual(res["quarantined_bytes"], 1234)
            self.assertEqual(res["freed_bytes"], 0)
            self.assertEqual(res["quarantine"], str(q))
            self.assertEqual(res["deleted"][0]["bytes"], 1234)
            self.assertEqual(tree_bytes(q), 1234)
            name = res["deleted"][0]["quarantine_name"]
            self.assertTrue((q / name).exists())

    def test_stale_finding_size_does_not_inflate_quarantined_bytes(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "junk.bin"; src.write_bytes(b"z" * 5)
            q = Path(d) / "q"; log = Path(d) / "l.jsonl"
            res = clean([finding(src, 999_999)], confirm=True, quarantine=q, log_path=log)
            self.assertEqual(res["quarantined_bytes"], 5)
            self.assertEqual(res["freed_bytes"], 0)

    def test_permanent_delete_counts_only_what_was_removed(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "junk.bin"; src.write_bytes(b"z" * 7)
            res = clean([finding(src, 7)], confirm=True, permanent=True,
                        log_path=Path(d) / "l.jsonl")
            self.assertEqual(res["freed_bytes"], 7)
            self.assertEqual(res["quarantined_bytes"], 0)

    def test_log_records_quarantine_and_undo(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "keepme.tmp"; src.write_bytes(b"abc")
            q = Path(d) / "q"; log = Path(d) / "l.jsonl"
            res = clean([finding(src, 3)], confirm=True, quarantine=q, log_path=log)
            name = res["deleted"][0]["quarantine_name"]
            purge_quarantine(name, log_path=log, dry_run=False, root=q)
            records = [json.loads(ln) for ln in log.read_text(encoding="utf-8").splitlines()]
            actions = [r["action"] for r in records]
            self.assertEqual(actions, ["quarantined", "quarantine_purged"])
            self.assertEqual(records[0]["bytes"], 3)
            self.assertIn(str(src), records[0]["undo"])


class RestoreTests(unittest.TestCase):
    def _seed_record(self, q, log, dest, original):
        q.mkdir(parents=True, exist_ok=True)
        dest = Path(dest)
        dest.write_bytes(b"new")
        with open(log, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"time": datetime.now(timezone.utc).isoformat(),
                                 "action": "quarantined", "path": str(original),
                                 "bytes": 3, "quarantine_dest": str(dest),
                                 "undo": "manual"}) + "\n")
        return dest

    def test_same_named_file_outside_quarantine_is_not_restored(self):
        with tempfile.TemporaryDirectory() as d:
            q = Path(d) / "q"; log = Path(d) / "l.jsonl"
            logged = seed(q, log, "photo.jpg", 3, datetime.now(timezone.utc))
            outside = Path(d) / "photo.jpg"; outside.write_bytes(b"other")
            res = restore_quarantine(outside, log, root=q)
            self.assertFalse(res["ok"])
            self.assertTrue(outside.exists())
            self.assertTrue(logged.exists())

    def test_exact_logged_quarantine_path_is_restored(self):
        with tempfile.TemporaryDirectory() as d:
            q = Path(d) / "q"; log = Path(d) / "l.jsonl"
            orig = Path(d) / "orig" / "photo.jpg"
            dest = self._seed_record(q, log, q / "photo.jpg", orig)
            res = restore_quarantine(dest, log, root=q)
            self.assertTrue(res["ok"], res)
            self.assertEqual(orig.read_bytes(), b"new")
            self.assertFalse(dest.exists())

    def test_traversal_outside_quarantine_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            q = Path(d) / "q"; log = Path(d) / "l.jsonl"
            outside = Path(d) / "outside.bin"; outside.write_bytes(b"x")
            orig = Path(d) / "orig.bin"
            with open(log, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"time": datetime.now(timezone.utc).isoformat(),
                                     "action": "quarantined", "path": str(orig),
                                     "bytes": 1, "quarantine_dest": str(outside)}) + "\n")
            res = restore_quarantine(outside, log, root=q)
            self.assertFalse(res["ok"])
            self.assertIn("outside the quarantine", res["error"])
            self.assertFalse(orig.exists())
            self.assertTrue(outside.exists())

    def test_protected_or_root_original_path_is_rejected(self):
        for original in [r"C:\Windows\System32\kernel32.dll", "D:\\"]:
            with self.subTest(original=original):
                with tempfile.TemporaryDirectory() as d:
                    q = Path(d) / "q"; log = Path(d) / "l.jsonl"
                    dest = self._seed_record(q, log, q / "x.bin", original)
                    res = restore_quarantine(dest, log, root=q, overwrite=True)
                    self.assertFalse(res["ok"])
                    self.assertTrue(dest.exists())

    def test_overwrite_replaces_target_and_removes_backup(self):
        with tempfile.TemporaryDirectory() as d:
            q = Path(d) / "q"; log = Path(d) / "l.jsonl"
            target = Path(d) / "a.bin"; target.write_bytes(b"old")
            dest = self._seed_record(q, log, q / "a.bin", target)
            res = restore_quarantine(dest, log, root=q, overwrite=True)
            self.assertTrue(res["ok"], res)
            self.assertEqual(target.read_bytes(), b"new")
            self.assertEqual(list(Path(d).glob("*restore_backup*")) , [])

    def test_failed_overwrite_keeps_the_old_target(self):
        with tempfile.TemporaryDirectory() as d:
            q = Path(d) / "q"; log = Path(d) / "l.jsonl"
            target = Path(d) / "a.bin"; target.write_bytes(b"old")
            dest = self._seed_record(q, log, q / "a.bin", target)
            with patch("storage_helper.cleaner.shutil.move", side_effect=OSError("disk full")):
                res = restore_quarantine(dest, log, root=q, overwrite=True)
            self.assertFalse(res["ok"])
            self.assertEqual(target.read_bytes(), b"old")
            self.assertTrue(dest.exists())
            self.assertEqual(list(Path(d).glob("*restore_backup*")), [])

    def test_restore_recreates_identical_readable_file(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "photo.jpg"
            payload = bytes(range(256)) * 8
            src.write_bytes(payload)
            q = Path(d) / "q"; log = Path(d) / "l.jsonl"
            clean([finding(src, len(payload))], confirm=True, quarantine=q, log_path=log)
            entry = list_quarantine(q, log)[0]
            self.assertEqual(entry["original"], str(src))
            res = restore_quarantine(entry["path"], log)
            self.assertTrue(res["ok"], res)
            self.assertEqual(src.read_bytes(), payload)
            with open(src, "rb") as fh:
                self.assertEqual(fh.read(16), payload[:16])
            self.assertEqual(tree_bytes(q), 0)


class PurgeTests(unittest.TestCase):
    def test_single_purge_reports_actual_bytes_and_reclaims(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "junk.bin"; src.write_bytes(b"x" * 4096)
            q = Path(d) / "q"; log = Path(d) / "l.jsonl"
            clean([finding(src, 4096)], confirm=True, quarantine=q, log_path=log)
            before = tree_bytes(q)
            entry = list_quarantine(q, log)[0]
            res = purge_quarantine(entry["path"], log_path=log, dry_run=False, root=q)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["bytes"], 4096)
            self.assertEqual(res["bytes"], before)
            self.assertEqual(tree_bytes(q), 0)

    def test_purge_dry_run_deletes_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            q = Path(d) / "q"; log = Path(d) / "l.jsonl"
            p = seed(q, log, "a.tmp", 10, datetime.now(timezone.utc))
            res = purge_quarantine(p, log_path=log, dry_run=True, root=q)
            self.assertTrue(res["dry_run"])
            self.assertEqual(res["bytes"], 10)
            self.assertTrue(p.exists())

    def test_purge_refuses_outside_the_quarantine_and_the_root_itself(self):
        with tempfile.TemporaryDirectory() as d:
            q = Path(d) / "q"; q.mkdir()
            keep = Path(d) / "keep.txt"; keep.write_bytes(b"keep")
            outside = purge_quarantine(keep, root=q)
            self.assertFalse(outside["ok"])
            self.assertTrue(keep.exists())
            whole = purge_quarantine(q, root=q)
            self.assertFalse(whole["ok"])

    def test_purge_removes_a_quarantined_directory(self):
        with tempfile.TemporaryDirectory() as d:
            q = Path(d) / "q"; log = Path(d) / "l.jsonl"
            folder = q / "20260101000000_bigfolder"
            (folder / "sub").mkdir(parents=True)
            (folder / "a.bin").write_bytes(b"a" * 100)
            (folder / "sub" / "b.bin").write_bytes(b"b" * 50)
            res = purge_quarantine(folder, log_path=log, dry_run=False, root=q)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["bytes"], 150)
            self.assertFalse(folder.exists())

    def test_empty_quarantine_bytes_match_measured_drop(self):
        with tempfile.TemporaryDirectory() as d:
            q = Path(d) / "q"; log = Path(d) / "l.jsonl"
            seed(q, log, "a.tmp", 10, datetime.now(timezone.utc))
            seed(q, log, "b.tmp", 200, datetime.now(timezone.utc))
            before = tree_bytes(q)
            preview = empty_quarantine(q, log, dry_run=True)
            self.assertEqual(preview["bytes"], 210)
            self.assertEqual(tree_bytes(q), before)
            done = empty_quarantine(q, log, dry_run=False)
            self.assertEqual(done["items"], 2)
            self.assertEqual(done["bytes"], before)
            self.assertEqual(tree_bytes(q), 0)

    def test_partial_failure_reports_only_deleted_bytes(self):
        with tempfile.TemporaryDirectory() as d:
            q = Path(d) / "q"; log = Path(d) / "l.jsonl"
            a = seed(q, log, "a.tmp", 10, datetime.now(timezone.utc))
            b = seed(q, log, "b.tmp", 20, datetime.now(timezone.utc))
            real = Path.unlink

            def flaky(self, *args, **kwargs):
                if self.name == b.name:
                    raise PermissionError("in use")
                return real(self, *args, **kwargs)

            with patch.object(Path, "unlink", flaky):
                res = empty_quarantine(q, log, dry_run=False)
            self.assertEqual(res["items"], 1)
            self.assertEqual(res["bytes"], 10)
            self.assertFalse(res["ok"])
            self.assertEqual([f["path"] for f in res["failed"]], [str(b)])
            self.assertTrue(b.exists())
            self.assertFalse(a.exists())


class RetentionTests(unittest.TestCase):
    def test_failed_purge_is_reported_in_the_policy_result(self):
        with tempfile.TemporaryDirectory() as d:
            q = Path(d) / "q"; log = Path(d) / "l.jsonl"
            now = datetime.now(timezone.utc)
            old = seed(q, log, "old.tmp", 100, now - timedelta(days=40))
            fresh = seed(q, log, "fresh.tmp", 50, now)
            real = Path.unlink

            def flaky(self, *args, **kwargs):
                if self.name == old.name:
                    raise PermissionError("in use")
                return real(self, *args, **kwargs)

            with patch.object(Path, "unlink", flaky):
                res = enforce_quarantine_limits(q, log, max_age_days=30, max_bytes=10 ** 9)
            self.assertFalse(res["ok"])
            self.assertEqual([f["path"] for f in res["failed"]], [str(old)])
            self.assertTrue(old.exists())
            self.assertTrue(fresh.exists())

    def test_entries_older_than_the_age_cap_are_purged(self):
        with tempfile.TemporaryDirectory() as d:
            q = Path(d) / "q"; log = Path(d) / "l.jsonl"
            now = datetime.now(timezone.utc)
            old = seed(q, log, "old.tmp", 100, now - timedelta(days=40))
            fresh = seed(q, log, "fresh.tmp", 50, now)
            dry = enforce_quarantine_limits(q, log, max_age_days=30, max_bytes=10 ** 9,
                                            dry_run=True)
            self.assertEqual(dry["removed"], ["old.tmp"])
            self.assertTrue(old.exists())
            res = enforce_quarantine_limits(q, log, max_age_days=30, max_bytes=10 ** 9)
            self.assertEqual(res["removed"], ["old.tmp"])
            self.assertEqual(res["bytes"], 100)
            self.assertEqual(res["kept"], 1)
            self.assertFalse(old.exists())
            self.assertTrue(fresh.exists())
            self.assertEqual(res["policy"], {"max_age_days": 30, "max_bytes": 10 ** 9})

    def test_size_cap_trims_oldest_until_under_the_limit(self):
        with tempfile.TemporaryDirectory() as d:
            q = Path(d) / "q"; log = Path(d) / "l.jsonl"
            now = datetime.now(timezone.utc)
            oldest = seed(q, log, "a.tmp", 100, now - timedelta(hours=3))
            middle = seed(q, log, "b.tmp", 100, now - timedelta(hours=2))
            newest = seed(q, log, "c.tmp", 100, now - timedelta(hours=1))
            res = enforce_quarantine_limits(q, log, max_age_days=30, max_bytes=250)
            self.assertEqual(res["removed"], ["a.tmp"])
            self.assertEqual(res["bytes"], 100)
            self.assertEqual(res["kept"], 2)
            self.assertFalse(oldest.exists())
            self.assertTrue(middle.exists() and newest.exists())
            self.assertLessEqual(tree_bytes(q), 250)

    def test_size_cap_can_trim_several_entries(self):
        with tempfile.TemporaryDirectory() as d:
            q = Path(d) / "q"; log = Path(d) / "l.jsonl"
            now = datetime.now(timezone.utc)
            for i, hours in enumerate((3, 2, 1)):
                seed(q, log, f"{i}.tmp", 100, now - timedelta(hours=hours))
            res = enforce_quarantine_limits(q, log, max_age_days=30, max_bytes=150)
            self.assertEqual(res["removed"], ["0.tmp", "1.tmp"])
            self.assertEqual(res["bytes"], 200)
            self.assertEqual(tree_bytes(q), 100)

    def test_default_policy_is_documented_in_constants(self):
        self.assertEqual(QUARANTINE_MAX_BYTES, 2 * 1024 ** 3)

    def test_clean_on_default_quarantine_enforces_the_cap(self):
        with tempfile.TemporaryDirectory() as d:
            q = Path(d) / "q"; log = Path(d) / "clean_log.jsonl"
            src = Path(d) / "junk.tmp"; src.write_bytes(b"x" * 5)
            with patch("storage_helper.cleaner.default_quarantine_root", return_value=q), \
                 patch("storage_helper.cleaner.LOG_NAME", log):
                res = clean([finding(src, 5)], confirm=True)
            self.assertIn("retention", res)
            self.assertEqual(res["retention"]["removed"], [])
            self.assertTrue((q / res["deleted"][0]["quarantine_name"]).exists())

    def test_custom_quarantine_folder_is_not_trimmed_by_clean(self):
        with tempfile.TemporaryDirectory() as d:
            q = Path(d) / "q"
            src = Path(d) / "junk.tmp"; src.write_bytes(b"x" * 5)
            res = clean([finding(src, 5)], confirm=True, quarantine=q,
                        log_path=Path(d) / "l.jsonl")
            self.assertNotIn("retention", res)


class CliQuarantineTests(unittest.TestCase):
    def _main(self, argv):
        from storage_helper.__main__ import main
        out = StringIO()
        with redirect_stdout(out):
            rc = main(argv)
        return rc, out.getvalue()

    def test_prune_reports_policy_and_dry_run(self):
        fake = {"ok": True, "dry_run": True, "removed": ["a", "b"], "bytes": 42,
                "kept": 1, "policy": {"max_age_days": 30, "max_bytes": 2 * 1024 ** 3}}
        with patch("storage_helper.__main__.enforce_quarantine_limits", return_value=fake):
            rc, out = self._main(["quarantine", "prune"])
        self.assertEqual(rc, 0)
        self.assertIn("Would purge 2 items", out)
        self.assertIn("quarantine prune --yes", out)

    def test_purge_reports_freed_bytes(self):
        fake = {"ok": True, "path": "q/x", "bytes": 99}
        with patch("storage_helper.__main__.purge_quarantine", return_value=fake):
            rc, out = self._main(["quarantine", "purge", "x", "--yes"])
        self.assertEqual(rc, 0)
        self.assertIn("freed 99 B", out)

    def test_prune_reports_failure_exit_code(self):
        fake = {"ok": False, "dry_run": False, "removed": [], "bytes": 0, "kept": 1,
                "failed": [{"path": "q/a", "error": "in use"}]}
        with patch("storage_helper.__main__.enforce_quarantine_limits", return_value=fake):
            rc, _ = self._main(["quarantine", "prune", "--yes"])
        self.assertEqual(rc, 1)

    def test_empty_reports_failure_exit_code_and_failed_list(self):
        fake = {"ok": False, "dry_run": False, "items": 1, "bytes": 10,
                "failed": [{"path": "q/b", "error": "in use"}]}
        with patch("storage_helper.__main__.empty_quarantine", return_value=fake):
            rc, out = self._main(["quarantine", "empty", "--yes"])
        self.assertEqual(rc, 1)
        self.assertIn("Removed 1 quarantined items", out)

    def test_list_shows_the_policy(self):
        with patch("storage_helper.__main__.list_quarantine", return_value=[]):
            rc, out = self._main(["quarantine", "list"])
        self.assertEqual(rc, 0)
        self.assertIn("auto-purge", out)
        self.assertIn("30 days", out)


if __name__ == "__main__":
    unittest.main()
