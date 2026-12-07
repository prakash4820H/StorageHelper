import sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from storage_helper.scanner import scan_junk


def _scan(downloads: Path):
    return scan_junk(user_temp=Path("/nope"), win_temp=Path("/nope"),
                     app_caches=[], downloads=downloads, min_large_mb=1000,
                     min_dupe_bytes=0)


class ContentDuplicateTests(unittest.TestCase):
    def test_renamed_copy_with_identical_content_is_flagged(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "original.bin").write_bytes(b"same-content")
            (root / "renamed.bin").write_bytes(b"same-content")
            (root / "same-size.bin").write_bytes(b"other-contnt")  # 12 bytes, different content
            (root / "one").mkdir(); (root / "two").mkdir()
            (root / "one" / "same.jpg").write_bytes(b"abcdefghij")
            (root / "two" / "same.jpg").write_bytes(b"klmnopqrst")  # same name + size, different content
            dups = [f for f in _scan(root) if f.category == "Duplicate files"]
            names = {Path(f.path).name for f in dups}
            paths = {Path(f.path).as_posix() for f in dups}
            self.assertIn("renamed.bin", names)
            self.assertNotIn("original.bin", names)  # first copy is kept
            self.assertNotIn("same-size.bin", names)  # size alone is not enough
            self.assertFalse(any(p.endswith("one/same.jpg") or p.endswith("two/same.jpg") for p in paths))
            self.assertTrue(all("BLAKE2b" in f.reason for f in dups))

    def test_three_identical_copies_report_two_extras(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for name in ("a.bin", "b.bin", "c.bin"):
                (root / name).write_bytes(b"x" * 4096)
            dups = [f for f in _scan(root) if f.category == "Duplicate files"]
            self.assertEqual(len(dups), 2)

    def test_empty_files_are_never_hashed(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "a.bin").write_bytes(b"")
            (root / "b.bin").write_bytes(b"")
            self.assertEqual([f for f in _scan(root) if f.category == "Duplicate files"], [])

    def test_default_threshold_ignores_tiny_copies(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "a.bin").write_bytes(b"x" * 1024)
            (root / "b.bin").write_bytes(b"x" * 1024)
            rows = scan_junk(user_temp=Path("/nope"), win_temp=Path("/nope"),
                             app_caches=[], downloads=root, min_large_mb=1000)
            self.assertEqual([f for f in rows if f.category == "Duplicate files"], [])

    def test_unique_sizes_skip_hashing_entirely(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "a.bin").write_bytes(b"a")
            (root / "b.bin").write_bytes(b"bb")
            with patch("storage_helper.scanner._quick_digest") as quick:
                _scan(root)
            quick.assert_not_called()


if __name__ == "__main__":
    unittest.main()
