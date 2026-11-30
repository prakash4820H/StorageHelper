import sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from storage_helper.scanner import biggest_files, biggest_folders


class ParallelBiggestTests(unittest.TestCase):
    def test_parallel_matches_sequential(self):
        with tempfile.TemporaryDirectory() as d:
            r1, r2 = Path(d) / "a", Path(d) / "b"
            r1.mkdir(); r2.mkdir()
            (r1 / "x.bin").write_bytes(b"x" * 3000)
            (r2 / "y.bin").write_bytes(b"x" * 2000)
            par = biggest_files(roots=[r1, r2], top=2, workers=2)
            seq = biggest_files(roots=[r1, r2], top=2, workers=1)
            self.assertEqual(par, seq)
            self.assertTrue(par[0][1].endswith("x.bin"))

    def test_biggest_folders(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "Big").mkdir(); (root / "Big" / "f.bin").write_bytes(b"x" * 5000)
            (root / "Small").mkdir(); (root / "Small" / "f.bin").write_bytes(b"x" * 10)
            out = biggest_folders(roots=[root], top=2)
            self.assertEqual(len(out), 2)
            self.assertTrue(out[0][1].endswith("Big"))


if __name__ == "__main__":
    unittest.main()
