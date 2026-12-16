"""Tests for cloud safety, size accounting, full duplicate scan and reports."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from storage_helper.cleaner import clean
from storage_helper.duplicates import find_duplicate_groups
from storage_helper.filesystem import (FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_OFFLINE,
                                       FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
                                       allocated_size, is_cloud_placeholder)
from storage_helper.knowledge import explain, run_safe_action
from storage_helper.models import Finding, Risk
from storage_helper.reports import (normalize_report_data, report_from_snapshot,
                                    write_csv_report, write_html_report)
from storage_helper.__main__ import main


class CloudSafetyTests(unittest.TestCase):
    def test_recall_and_offline_attributes_are_cloud_placeholders(self):
        self.assertTrue(is_cloud_placeholder("x", FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS))
        self.assertTrue(is_cloud_placeholder("x", FILE_ATTRIBUTE_OFFLINE))
        self.assertFalse(is_cloud_placeholder("x", FILE_ATTRIBUTE_COMPRESSED))

    def test_cleaner_skips_cloud_file_and_does_not_open_it(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "online.dat"
            p.write_bytes(b"x" * 20)
            f = [Finding("Large files", str(p), 20, Risk.GREEN, "test")]
            with patch("storage_helper.cleaner.is_cloud_placeholder", return_value=True):
                res = clean(f, confirm=True, quarantine=Path(d) / "q",
                            log_path=Path(d) / "log.jsonl")
            self.assertTrue(p.exists())
            self.assertEqual(res["deleted"], [])
            self.assertIn("cloud", res["skipped"][0]["why"])


class AccountingTests(unittest.TestCase):
    def test_allocated_size_falls_back_to_logical(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "a.bin"
            p.write_bytes(b"x" * 123)
            self.assertEqual(allocated_size(p, 123), 123)

    def test_finding_on_disk_uses_allocated_when_known(self):
        f = Finding("x", "p", 1000, Risk.GREEN, "r", allocated_bytes=400)
        self.assertEqual(f.on_disk_bytes, 400)
        self.assertEqual(Finding("x", "p", 1000, Risk.GREEN, "r").on_disk_bytes, 1000)


class DuplicateTests(unittest.TestCase):
    def test_finds_groups_and_suggests_keeper(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "a").mkdir(); (root / "b" / "deep").mkdir(parents=True)
            (root / "a" / "one.bin").write_bytes(b"z" * 4096)
            (root / "b" / "deep" / "two.bin").write_bytes(b"z" * 4096)
            (root / "unique.bin").write_bytes(b"q" * 4096)
            stats = {}
            groups = find_duplicate_groups(roots=[root], min_size=1024, stats=stats)
            self.assertEqual(len(groups), 1)
            self.assertEqual(len(groups[0].paths), 2)
            self.assertEqual(groups[0].keeper, str(root / "a" / "one.bin"))
            self.assertEqual(groups[0].wasted_bytes, 4096)
            self.assertFalse(stats["truncated"])

    def test_cloud_file_is_not_hashed(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            p = root / "cloud.bin"; p.write_bytes(b"z" * 4096)
            with patch("storage_helper.duplicates.is_cloud_placeholder",
                       side_effect=lambda path, attrs=None: Path(path) == p):
                groups = find_duplicate_groups(roots=[root], min_size=1024)
            self.assertEqual(groups, [])


class ReportTests(unittest.TestCase):
    def _data(self):
        return normalize_report_data(
            apps=[{"name": "App <One>", "drive": "C:", "size": 10, "location": "C:\\App"}],
            findings=[{"category": "Temp", "path": "C:\\Temp\\<x>.tmp", "size": 2048,
                       "risk": "green", "reason": "safe"}],
            duplicates=[{"size_bytes": 4096, "wasted_bytes": 4096, "digest": "abc",
                         "keeper": "C:\\keep.bin", "paths": ["C:\\keep.bin", "C:\\extra.bin"]}],
            drive_usage={"C:": {"total": 1000, "used": 500, "free": 500}},
            title="Test <Report>")

    def test_html_is_self_contained_and_escaped(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "report.html"
            write_html_report(self._data(), out)
            text = out.read_text(encoding="utf-8")
            self.assertIn("<!doctype html>", text)
            self.assertNotIn("http://", text)
            self.assertNotIn("https://", text)
            self.assertIn("App &lt;One&gt;", text)
            self.assertIn("Extra space", text)

    def test_csv_has_finding_and_duplicate_rows(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "report.csv"
            write_csv_report(self._data(), out)
            text = out.read_text(encoding="utf-8-sig")
            self.assertIn("Temp", text)
            self.assertIn("extra", text)

    def test_snapshot_report_works(self):
        data = report_from_snapshot({"apps": [], "findings": [], "duplicates": []})
        self.assertEqual(data["findings"], [])


class CliGapTests(unittest.TestCase):
    def test_duplicates_cli_writes_json_and_html(self):
        import contextlib
        import io
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "data"; root.mkdir()
            (root / "one.bin").write_bytes(b"z" * 4096)
            (root / "two.bin").write_bytes(b"z" * 4096)
            js = Path(d) / "dups.json"; html = Path(d) / "dups.html"
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = main(["duplicates", "--root", str(root), "--min-mb", "0.001",
                           "--json", str(js), "--html", str(html)])
            self.assertEqual(rc, 0)
            self.assertIn('"wasted_bytes"', js.read_text(encoding="utf-8"))
            self.assertIn("Duplicate groups", html.read_text(encoding="utf-8"))

    def test_report_cli_from_snapshot(self):
        import contextlib
        import io
        with tempfile.TemporaryDirectory() as d:
            snap = Path(d) / "snap.json"
            snap.write_text('{"apps": [], "findings": [{"category": "Temp", '
                            '"path": "x", "size": 12, "risk": "green"}]}',
                            encoding="utf-8")
            html = Path(d) / "r.html"; csv = Path(d) / "r.csv"
            with contextlib.redirect_stdout(io.StringIO()):
                rc = main(["report", "--snapshot", str(snap),
                           "--html", str(html), "--csv", str(csv)])
            self.assertEqual(rc, 0)
            self.assertIn("Findings", html.read_text(encoding="utf-8"))
            self.assertIn("Temp", csv.read_text(encoding="utf-8-sig"))


class RuleEvidenceTests(unittest.TestCase):
    def test_entries_have_source_and_breaks(self):
        for path in (r"C:\Windows\WinSxS", r"C:\Windows.old", r"C:\hiberfil.sys",
                     r"D:\UnknownFolder"):
            e = explain(path)
            self.assertIn("source", e)
            self.assertIn("breaks", e)
            self.assertIn("verified", e)

    def test_dism_runs_analyze_before_cleanup(self):
        calls = []

        class R:
            returncode = 0
            stdout = "ok"
            stderr = ""

        def runner(cmd, **kw):
            calls.append(cmd)
            return R()

        entry = {"action": "dism",
                 "command": ["DISM.exe", "/Online", "/Cleanup-Image", "/StartComponentCleanup"],
                 "note": "test"}
        with patch("storage_helper.knowledge.sys.platform", "win32"):
            res = run_safe_action(entry, dry_run=False, _runner=runner)
        self.assertTrue(res["ok"])
        self.assertEqual(len(calls), 2)
        self.assertIn("/AnalyzeComponentStore", calls[0])


if __name__ == "__main__":
    unittest.main()
