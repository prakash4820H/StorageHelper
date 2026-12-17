import io
import json
import os
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from storage_helper.cleaner import clean
from storage_helper.ghosts import GHOST_CATEGORY, find_ghost_folders
from storage_helper.models import Finding, InstalledApp, Risk


def _age(path: Path, days: int = 30) -> None:
    stamp = time.time() - days * 86400
    for root, dirs, files in os.walk(path):
        for name in files:
            try:
                os.utime(Path(root) / name, (stamp, stamp))
            except OSError:
                pass
        try:
            os.utime(root, (stamp, stamp))
        except OSError:
            pass


def _make_app(folder: Path, size: int = 100, name: str = "data.bin") -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_bytes(b"x" * size)
    return folder


class GhostFinderTests(unittest.TestCase):
    def test_flags_ghost_keeps_installed_and_matches_publisher(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            _make_app(root / "OldApp", 120)
            _make_app(root / "KnownApp", 50)
            _make_app(root / "VendorSoft", 70)
            _make_app(root / "RunningTool", 40)
            apps = [InstalledApp(name="KnownApp", publisher="VendorSoft Inc.")]
            out = find_ghost_folders(apps=apps, roots=[root], grace_days=0,
                                     running_names={"RunningTool"})
            names = {Path(f.path).name for f in out}
            self.assertEqual(names, {"OldApp"})
            ghost = out[0]
            self.assertEqual(ghost.category, GHOST_CATEGORY)
            self.assertIs(ghost.risk, Risk.GREEN)
            self.assertEqual(ghost.size_bytes, 120)
            self.assertEqual(ghost.item_count, 1)

    def test_installed_install_location_and_normalized_names_keep_folder(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            _make_app(root / "SpotifyAB")
            _make_app(root / "Code")
            apps = [
                InstalledApp(name="Spotify", install_location=str(root / "SpotifyAB")),
                InstalledApp(name="Visual Studio Code"),
            ]
            out = find_ghost_folders(apps=apps, roots=[root], grace_days=0,
                                     running_names=set())
            self.assertEqual(out, [])

    def test_system_and_microsoft_folders_never_flagged(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            _make_app(root / "Microsoft" / "Windows")
            _make_app(root / "Packages" / "Foo")
            _make_app(root / "Temp")
            _make_app(root / "npm-cache")
            _make_app(root / "chocolatey" / "lib")
            out = find_ghost_folders(apps=[], roots=[root], grace_days=0,
                                     running_names=set())
            self.assertEqual(out, [])

    def test_vendor_container_flags_only_unmatched_children(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            _make_app(root / "Vendor" / "CurrentApp", 30)
            _make_app(root / "Vendor" / "DeadApp", 90)
            apps = [InstalledApp(name="Vendor CurrentApp")]
            out = find_ghost_folders(apps=apps, roots=[root], grace_days=0,
                                     running_names=set())
            self.assertEqual([Path(f.path).name for f in out], ["DeadApp"])
            self.assertEqual(out[0].size_bytes, 90)
            self.assertIn("Vendor", out[0].reason)

    def test_generic_child_name_does_not_split_unmatched_folder(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            _make_app(root / "DeadApp" / "Cache", 20)
            _make_app(root / "DeadApp" / "models", 30)
            out = find_ghost_folders(apps=[], roots=[root], grace_days=0,
                                     running_names=set())
            self.assertEqual([Path(f.path).name for f in out], ["DeadApp"])
            self.assertEqual(out[0].size_bytes, 50)

    def test_recent_folder_is_kept_until_grace_period_passes(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            _make_app(root / "FreshGhost", 10)
            _make_app(root / "OldGhost", 10)
            _age(root / "OldGhost", 30)
            out = find_ghost_folders(apps=[], roots=[root], grace_days=7,
                                     running_names=set())
            self.assertEqual([Path(f.path).name for f in out], ["OldGhost"])

    def test_links_are_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            _make_app(root / "LinkedFolder", 10)
            with patch("storage_helper.ghosts._is_link",
                       side_effect=lambda p: p.name == "LinkedFolder"):
                out = find_ghost_folders(apps=[], roots=[root], grace_days=0,
                                         running_names=set())
            self.assertEqual(out, [])

    def test_cloud_placeholder_not_counted_in_size(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            _make_app(root / "CloudGhost", 500)
            with patch("storage_helper.ghosts.is_cloud_placeholder", return_value=True):
                out = find_ghost_folders(apps=[], roots=[root], grace_days=0,
                                         running_names=set())
            self.assertEqual(len(out), 1)
            self.assertEqual(out[0].size_bytes, 0)

    def test_folder_referenced_by_existing_software_is_kept(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            used = _make_app(root / "OpenAI", 40)
            _make_app(root / "DeadApp", 30)
            stats = {}
            refs = [
                ("scheduled task 'CodexSync'", rf"{used}\state.json"),
                ("shortcut 'Codex.lnk'", "C:\\Tools\\codex.exe --data OpenAI"),
            ]
            out = find_ghost_folders(apps=[], roots=[root], grace_days=0,
                                     running_names=set(), references=refs, stats=stats)
            self.assertEqual([Path(f.path).name for f in out], ["DeadApp"])
            self.assertEqual(stats["referenced"], 1)
            self.assertEqual(stats["referenced_details"][0]["path"], str(used))
            self.assertIn("No reference found in 2", out[0].reason)

    def test_reference_match_uses_whole_words_only(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            _make_app(root / "Glass", 10)
            _make_app(root / "OtherApp", 10)
            refs = [("installed app 'GlassWire'", r"C:\Program Files\GlassWire\GlassWire.exe")]
            out = find_ghost_folders(apps=[], roots=[root], grace_days=0,
                                     running_names=set(), references=refs)
            self.assertEqual({Path(f.path).name for f in out}, {"Glass", "OtherApp"})

    def test_approval_gate_and_quarantine_delete(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            root = base / "Local"
            ghost = _make_app(root / "DeadApp", 64)
            findings = find_ghost_folders(apps=[], roots=[root], grace_days=0,
                                          running_names=set())
            self.assertEqual(len(findings), 1)
            dry = clean(findings, confirm=False, categories={GHOST_CATEGORY},
                        log_path=base / "log.jsonl")
            self.assertTrue(ghost.exists())
            self.assertEqual(len(dry["deleted"]), 1)
            wrong_cat = clean(findings, confirm=True, categories={"Other"},
                              quarantine=base / "q", log_path=base / "log.jsonl")
            self.assertTrue(ghost.exists())
            self.assertEqual(len(wrong_cat["deleted"]), 0)
            res = clean(findings, confirm=True, categories={GHOST_CATEGORY},
                        quarantine=base / "q", log_path=base / "log.jsonl")
            self.assertFalse(ghost.exists())
            self.assertEqual(len(res["deleted"]), 1)
            self.assertEqual(res["quarantined_bytes"], 64)
            self.assertTrue(any((base / "q").iterdir()))

    def test_full_scan_passes_apps_to_scan_orphans(self):
        from storage_helper.scanner import full_scan
        app = InstalledApp(name="Known", install_location=r"D:\Known")
        seen = {}

        def fake_orphans(**kwargs):
            seen.update(kwargs)
            return []

        with patch("storage_helper.scanner.inventory_apps", return_value=[app]), \
             patch("storage_helper.scanner.scan_junk", return_value=[]), \
             patch("storage_helper.scanner.scan_drive_junk", return_value=[]), \
             patch("storage_helper.scanner.scan_orphans", side_effect=fake_orphans) as mocked, \
             patch("storage_helper.knowledge.windows_old_status", return_value=None):
            full_scan()
        mocked.assert_called_once()
        self.assertIn("apps", seen)
        self.assertEqual([a.name for a in seen["apps"]], ["Known"])


class GhostCliTests(unittest.TestCase):
    def test_ghosts_preview_and_clean_requires_yes(self):
        from storage_helper.__main__ import main
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            root = base / "Local"
            ghost = _make_app(root / "DeadApp", 32)
            _age(ghost, 30)
            fake = [Finding(GHOST_CATEGORY, str(ghost), 32, Risk.GREEN, "test")]

            def run(args):
                buf = io.StringIO()
                with patch("storage_helper.__main__.find_ghost_folders", return_value=fake), \
                     redirect_stdout(buf):
                    code = main(args)
                return code, buf.getvalue()

            code, out = run(["ghosts"])
            self.assertEqual(code, 0)
            self.assertIn("Ghost folders: 1", out)
            self.assertIn("DeadApp", out)
            self.assertTrue(ghost.exists())

            code, out = run(["ghosts", "--clean"])
            self.assertEqual(code, 0)
            self.assertIn("Dry run only", out)
            self.assertTrue(ghost.exists())

            fake_res = {"deleted": [{"path": str(ghost), "action": "quarantined",
                                     "bytes": 32, "quarantine_name": "q_DeadApp"}],
                        "skipped": [], "quarantined_bytes": 32, "freed_bytes": 0,
                        "quarantine": str(base / "q")}
            buf = io.StringIO()
            with patch("storage_helper.__main__.find_ghost_folders", return_value=fake), \
                 patch("storage_helper.__main__.create_restore_point", return_value=(False, "skipped")), \
                 patch("storage_helper.__main__.clean", return_value=fake_res) as mocked_clean, \
                 redirect_stdout(buf):
                code = main(["ghosts", "--clean", "--yes"])
            self.assertEqual(code, 0)
            mocked_clean.assert_called_once()
            self.assertEqual(mocked_clean.call_args.kwargs.get("categories"), {GHOST_CATEGORY})
            self.assertIn("Restore point: skipped", buf.getvalue())
            self.assertIn("Handled: 1", buf.getvalue())

    def test_ghosts_json_output(self):
        from storage_helper.__main__ import main
        with tempfile.TemporaryDirectory() as d:
            out_json = Path(d) / "ghosts.json"
            fake = [Finding(GHOST_CATEGORY, r"C:\Users\me\AppData\Local\Old", 12,
                            Risk.GREEN, "test")]
            buf = io.StringIO()
            with patch("storage_helper.__main__.find_ghost_folders", return_value=fake), \
                 patch("storage_helper.__main__.DEFAULT_GRACE_DAYS", 7), \
                 redirect_stdout(buf):
                code = main(["ghosts", "--json", str(out_json)])
            self.assertEqual(code, 0)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(data["category"], GHOST_CATEGORY)
            self.assertEqual(len(data["ghosts"]), 1)
            self.assertEqual(data["ghosts"][0]["risk"], "green")
            self.assertEqual(data["referenced"], [])

    def test_ghosts_cli_shows_referenced_kept_folders(self):
        from storage_helper.__main__ import main
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            fake = [Finding(GHOST_CATEGORY, str(_make_app(root / "Dead", 5)), 5,
                            Risk.GREEN, "test")]

            def fake_find(**kwargs):
                kwargs["stats"].update({
                    "references": 12, "referenced": 1,
                    "referenced_details": [{"path": r"C:\Users\me\AppData\Local\OpenAI",
                                             "sources": ["shortcut 'codex.lnk'"]}],
                })
                return fake

            buf = io.StringIO()
            with patch("storage_helper.__main__.find_ghost_folders", side_effect=fake_find), \
                 redirect_stdout(buf):
                code = main(["ghosts"])
            self.assertEqual(code, 0)
            out = buf.getvalue()
            self.assertIn("Kept 1 folder(s) that existing software references", out)
            self.assertIn("OpenAI", out)
            self.assertIn("shortcut 'codex.lnk'", out)


if __name__ == "__main__":
    unittest.main()
