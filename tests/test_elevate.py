import contextlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from storage_helper.__main__ import main
from storage_helper.cleaner import clean, delete_one, is_access_denied
from storage_helper.elevate import elevated_delete, format_elevated, run_job
from storage_helper.models import Finding, Risk


def _runner(exe, argv, cwd, timeout_ms):
    """Stand-in for the UAC launch: run the same child command unelevated."""
    r = subprocess.run([exe, *argv], cwd=cwd, capture_output=True, text=True, timeout=120)
    return True, r.returncode, ""


class AccessDeniedTests(unittest.TestCase):
    def test_permission_error_counts(self):
        self.assertTrue(is_access_denied(PermissionError(13, "denied")))

    def test_winerror_5_counts(self):
        exc = OSError(13, "Access is denied")
        exc.winerror = 5
        self.assertTrue(is_access_denied(exc))

    def test_sharing_violation_is_not_admin_fixable(self):
        exc = OSError(32, "The process cannot access the file")
        exc.winerror = 32
        self.assertFalse(is_access_denied(exc))

    def test_permission_error_for_a_sharing_violation_is_not_admin_fixable(self):
        # Python raises PermissionError for WinError 32 as well as 5; only the
        # code can tell them apart, and only 5 is what a UAC prompt fixes.
        exc = PermissionError(13, "The process cannot access the file")
        exc.winerror = 32
        self.assertFalse(is_access_denied(exc))

    def test_sharing_violation_text_is_parsed(self):
        exc = PermissionError("[WinError 32] The process cannot access the file because "
                              "it is being used by another process")
        self.assertFalse(is_access_denied(exc))

    def test_permission_error_is_admin_fixable(self):
        exc = PermissionError(13, "Access is denied")
        exc.winerror = 5
        self.assertTrue(is_access_denied(exc))

    def test_bare_permission_error_without_a_code_is_admin_fixable(self):
        self.assertTrue(is_access_denied(PermissionError(13, "Access is denied")))

    def test_missing_file_is_not_admin_fixable(self):
        self.assertFalse(is_access_denied(FileNotFoundError(2, "gone")))


class CleanNeedsAdminTests(unittest.TestCase):
    def test_denied_path_is_reported_separately_from_skips(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "x.tmp"
            f.write_bytes(b"x")
            denied = {"path": str(f), "ok": False, "denied": True,
                      "error": "[WinError 5] Access is denied", "why": ""}
            with patch("storage_helper.cleaner.delete_one", return_value=denied):
                res = clean([Finding("T", str(f), 4, Risk.GREEN, "t")], confirm=True,
                            permanent=True, log_path=Path(d) / "l.jsonl")
            self.assertEqual(len(res["needs_admin"]), 1)
            self.assertEqual(res["needs_admin"][0]["size"], 4)
            self.assertEqual(res["skipped"], [])
            self.assertEqual(res["deleted"], [])
            self.assertEqual(res["bytes"], 0)
            self.assertTrue(res["permanent"])

    def test_quarantine_mode_marks_permanent_false(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "x.tmp"
            f.write_bytes(b"x")
            res = clean([Finding("T", str(f), 1, Risk.GREEN, "t")], confirm=True,
                        quarantine=Path(d) / "q", log_path=Path(d) / "l.jsonl")
            self.assertFalse(res["permanent"])
            self.assertEqual(res["quarantined_bytes"], 1)


@unittest.skipUnless(sys.platform.startswith("win"), "Windows file attributes")
class InUseFileTests(unittest.TestCase):
    def test_open_file_is_reported_in_use_not_as_administrator(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "locked.tmp"
            with open(f, "wb") as fh:
                fh.write(b"x")
                fh.flush()
                rec = delete_one(f, log_path=Path(d) / "l.jsonl")
            self.assertFalse(rec["ok"])
            self.assertFalse(rec["denied"], rec)
            self.assertIn("WinError 32", rec["error"])
            self.assertTrue(f.exists())

    def test_locked_file_lands_in_skipped_not_needs_admin(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "locked.tmp"
            with open(f, "wb") as fh:
                fh.write(b"x")
                fh.flush()
                res = clean([Finding("User temp files", str(f), 1, Risk.GREEN, "t")],
                            confirm=True, permanent=True, log_path=Path(d) / "l.jsonl")
            self.assertEqual(res["needs_admin"], [])
            self.assertEqual(len(res["skipped"]), 1)
            self.assertIn("WinError 32", res["skipped"][0]["why"])


@unittest.skipUnless(sys.platform.startswith("win"), "Windows file attributes")
class ReadOnlyAttributeTests(unittest.TestCase):
    def test_readonly_file_is_deleted_without_asking_for_admin(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "ro.tmp"
            f.write_bytes(b"x")
            os.chmod(f, stat.S_IREAD)
            try:
                rec = delete_one(f, log_path=Path(d) / "l.jsonl")
            finally:
                if f.exists():
                    os.chmod(f, stat.S_IWRITE)
            self.assertTrue(rec["ok"], rec)
            self.assertFalse(rec["denied"])
            self.assertFalse(f.exists())


class ElevatedDeleteTests(unittest.TestCase):
    def test_job_deletes_just_the_listed_paths(self):
        seen = {}

        def runner(exe, argv, cwd, timeout_ms):
            seen["argv"] = list(argv)
            return _runner(exe, argv, cwd, timeout_ms)

        with tempfile.TemporaryDirectory() as d:
            a = Path(d) / "a.tmp"; a.write_bytes(b"x" * 5)
            b = Path(d) / "b.tmp"; b.write_bytes(b"y" * 7)
            keep = Path(d) / "keep.tmp"; keep.write_bytes(b"z")
            res = elevated_delete(
                [{"path": str(a), "size": 5}, {"path": str(b), "size": 7}],
                permanent=True, log_path=Path(d) / "l.jsonl", runner=runner,
                job_dir=Path(d) / "jobs")
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["deleted_bytes"], 12)
            self.assertFalse(a.exists())
            self.assertFalse(b.exists())
            self.assertTrue(keep.exists())
            joined = " ".join(seen["argv"])
            self.assertNotIn(str(a), joined)
            self.assertNotIn(str(b), joined)
            self.assertIn("elevated-delete", joined)

    def test_quarantine_mode_moves_instead_of_deleting(self):
        with tempfile.TemporaryDirectory() as d:
            a = Path(d) / "a.tmp"; a.write_bytes(b"x" * 5)
            q = Path(d) / "q"
            res = elevated_delete([{"path": str(a), "size": 5}], quarantine=q,
                                  log_path=Path(d) / "l.jsonl", runner=_runner,
                                  job_dir=Path(d) / "jobs")
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["quarantine"], str(q))
            self.assertFalse(a.exists())
            self.assertEqual(len(list(q.iterdir())), 1)

    def test_cancel_at_uac_is_reported_and_changes_nothing(self):
        def runner(exe, argv, cwd, timeout_ms):
            return False, None, "cancelled at the UAC prompt"

        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "a.tmp"; f.write_bytes(b"x")
            res = elevated_delete([str(f)], permanent=True, runner=runner,
                                  job_dir=Path(d) / "jobs")
            self.assertFalse(res["ok"])
            self.assertTrue(res["cancelled"])
            self.assertTrue(f.exists())

    def test_missing_result_file_is_not_reported_as_success(self):
        def runner(exe, argv, cwd, timeout_ms):
            return True, 1, ""

        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "a.tmp"; f.write_bytes(b"x")
            res = elevated_delete([str(f)], permanent=True, runner=runner,
                                  job_dir=Path(d) / "jobs")
            self.assertFalse(res["ok"])
            self.assertIn("without reporting a result", res["message"])
            self.assertTrue(f.exists())

    def test_nothing_to_do_is_a_no_op(self):
        res = elevated_delete([], permanent=True)
        self.assertTrue(res["ok"])
        self.assertEqual(res["results"], [])

    def test_job_files_are_removed_after_success(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "a.tmp"; f.write_bytes(b"x")
            jobs = Path(d) / "jobs"
            res = elevated_delete([str(f)], permanent=True, runner=_runner, job_dir=jobs,
                                  log_path=Path(d) / "l.jsonl")
            self.assertTrue(res["ok"], res)
            self.assertEqual(list(jobs.iterdir()), [])


class ChildRailsTests(unittest.TestCase):
    def _job(self, d, paths, token="tok", extra=None):
        job = Path(d) / "job.json"
        payload = {"token": token, "paths": paths,
                   "log": str(Path(d) / "l.jsonl"),
                   "result": str(Path(d) / "r.json")}
        if extra:
            payload.update(extra)
        job.write_text(json.dumps(payload), encoding="utf-8")
        return job

    def test_token_mismatch_runs_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "a.tmp"; f.write_bytes(b"x")
            job = self._job(d, [{"path": str(f)}], token="right")
            res = run_job(job, "wrong")
            self.assertFalse(res["ok"])
            self.assertIn("did not match", res["error"])
            self.assertTrue(f.exists())

    def test_empty_token_is_rejected_even_when_job_has_empty_token(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "a.tmp"; f.write_bytes(b"x")
            job = self._job(d, [{"path": str(f)}], token="")
            for token in ("", None):
                res = run_job(job, token)
                self.assertFalse(res["ok"])
                self.assertTrue(f.exists())

    def test_protected_path_is_refused_in_the_child_too(self):
        with tempfile.TemporaryDirectory() as d:
            job = self._job(d, [{"path": r"C:\Windows\System32\kernel32.dll"}])
            res = run_job(job, "tok")
            self.assertFalse(res["ok"])
            self.assertEqual(res["results"][0]["why"], "protected path")

    def test_drive_root_is_refused_in_the_child_too(self):
        with tempfile.TemporaryDirectory() as d:
            job = self._job(d, [{"path": "C:\\"}])
            res = run_job(job, "tok")
            self.assertFalse(res["ok"])
            self.assertEqual(res["results"][0]["why"], "drive root")

    def test_unreadable_job_is_a_clean_error(self):
        res = run_job(Path(tempfile.gettempdir()) / "does-not-exist-storagehelper.json")
        self.assertFalse(res["ok"])
        self.assertIn("unreadable job file", res["error"])

    def test_non_dict_item_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            job = self._job(d, ["C:\\some-file.txt"])
            res = run_job(job, "tok")
            self.assertFalse(res["ok"])
            self.assertIn("must be an object", res["error"])

    def test_result_path_outside_job_folder_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            job = self._job(d, [{"path": str(Path(d) / "a.tmp")}],
                            extra={"result": str(Path(d).parent / "outside.json")})
            res = run_job(job, "tok")
            self.assertFalse(res["ok"])
            self.assertIn("inside the job folder", res["error"])

    def test_relative_log_path_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            job = self._job(d, [{"path": str(Path(d) / "a.tmp")}],
                            extra={"log": "relative.jsonl"})
            res = run_job(job, "tok")
            self.assertFalse(res["ok"])
            self.assertIn("unsafe log path", res["error"])


class ElevatedSummaryTests(unittest.TestCase):
    def test_error_text_shows_the_path_once(self):
        path = r"C:\Users\me\AppData\Local\Temp\a.tmp"
        res = {"ok": False, "results": [{
            "ok": False, "path": path,
            "error": f"[WinError 5] Access is denied: '{path}'"}]}
        text = "\n".join(format_elevated(res, str))
        self.assertEqual(text.count(path), 1)
        self.assertIn("Access is denied", text)

    def test_in_use_files_are_explained_not_dumped(self):
        path = r"C:\x\a.tmp"
        res = {"ok": False, "results": [{
            "ok": False, "path": path,
            "error": "[WinError 32] The process cannot access the file because it is "
                     f"being used by another process: '{path}'"}]}
        text = "\n".join(format_elevated(res, str))
        self.assertIn("in use by another program", text)
        self.assertNotIn("WinError 32", text)


class CliElevateTests(unittest.TestCase):
    def _finding(self, d):
        p = Path(d) / "x.tmp"
        p.write_bytes(b"x")
        return Finding("T", str(p), 1, Risk.GREEN, "t")

    def _needs_admin_result(self, d):
        return {"deleted": [], "skipped": [], "bytes": 0, "quarantined_bytes": 0,
                "freed_bytes": 0, "quarantine": "", "permanent": True,
                "needs_admin": [{"path": str(Path(d) / "x.tmp"), "size": 1}]}

    def test_without_flag_prints_the_hint(self):
        with tempfile.TemporaryDirectory() as d:
            out = io.StringIO()
            with patch("storage_helper.__main__.full_scan",
                       return_value=([], [self._finding(d)])), \
                 patch("storage_helper.__main__.clean",
                       return_value=self._needs_admin_result(d)), \
                 patch("storage_helper.__main__.create_restore_point",
                       return_value=(False, "skipped")), \
                 patch("storage_helper.__main__.elevated_delete") as elev, \
                 contextlib.redirect_stdout(out):
                rc = main(["clean", "--category", "T", "--yes"])
            self.assertEqual(rc, 0)
            elev.assert_not_called()
            self.assertIn("Needs administrator", out.getvalue())
            self.assertIn("--elevate", out.getvalue())

    def test_with_flag_retries_only_the_denied_paths(self):
        with tempfile.TemporaryDirectory() as d:
            out = io.StringIO()
            with patch("storage_helper.__main__.full_scan",
                       return_value=([], [self._finding(d)])), \
                 patch("storage_helper.__main__.clean",
                       return_value=self._needs_admin_result(d)), \
                 patch("storage_helper.__main__.create_restore_point",
                       return_value=(False, "skipped")), \
                 patch("storage_helper.__main__.elevated_delete",
                       return_value={"ok": True, "results": [{"ok": True, "bytes": 1}],
                                     "quarantine": ""}) as elev, \
                 contextlib.redirect_stdout(out):
                rc = main(["clean", "--category", "T", "--yes", "--elevate"])
            self.assertEqual(rc, 0)
            elev.assert_called_once()
            paths = elev.call_args.args[0]
            self.assertEqual(len(paths), 1)
            self.assertEqual(paths[0]["size"], 1)
            self.assertIn("Removed 1 item", out.getvalue())

    def test_with_flag_passes_custom_quarantine_to_elevated_child(self):
        with tempfile.TemporaryDirectory() as d:
            out = io.StringIO()
            custom = Path(d) / "custom_q"
            with patch("storage_helper.__main__.full_scan",
                       return_value=([], [self._finding(d)])), \
                 patch("storage_helper.__main__.clean",
                       return_value=self._needs_admin_result(d)), \
                 patch("storage_helper.__main__.create_restore_point",
                       return_value=(False, "skipped")), \
                 patch("storage_helper.__main__.elevated_delete",
                       return_value={"ok": True, "results": [{"ok": True, "bytes": 1}],
                                     "quarantine": str(custom)}) as elev, \
                 contextlib.redirect_stdout(out):
                rc = main(["clean", "--category", "T", "--yes", "--elevate",
                           "--quarantine", str(custom)])
            self.assertEqual(rc, 0)
            self.assertEqual(elev.call_args.kwargs["quarantine"], custom)


if __name__ == "__main__":
    unittest.main()
