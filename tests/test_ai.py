import json, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from storage_helper.models import InstalledApp
from storage_helper.ai import (build_app_manifest, validate_ai_plan,
                               plan_move_with_ai, MAX_MANIFEST_CHARS, MAX_CORRECTION_LOOPS)


class FakeClient:
    def __init__(self, replies):
        self.replies = list(replies); self.calls = 0
    def chat(self, model, messages, temperature=0.2):
        self.calls += 1
        r = self.replies.pop(0) if self.replies else "{}"
        if isinstance(r, Exception):
            raise r
        return r


def game_app(tmp):
    src = Path(tmp) / "Game"; src.mkdir()
    (src / "game.exe").write_bytes(b"x" * 100)
    (src / "config.ini").write_text(f"path={src}\n")
    (src / "save.dat").write_bytes(b"y" * 50)
    return InstalledApp(name="Game", install_location=str(src), size_bytes=150)


class ManifestTests(unittest.TestCase):
    def test_manifest_bounded(self):
        with tempfile.TemporaryDirectory() as d:
            m = build_app_manifest(game_app(d))
            self.assertLess(len(json.dumps(m)), MAX_MANIFEST_CHARS)
            self.assertEqual(m["main_exes"], ["game.exe"])
            self.assertIn("config.ini", m["hardcoded_old_path_hits"])
            self.assertEqual(m["hardcoded_path_risk"], "high")

    def test_manifest_missing_location(self):
        m = build_app_manifest(InstalledApp(name="Ghost", install_location=r"C:\nope\Ghost"))
        self.assertIn("not found", m["note"])


class ValidateTests(unittest.TestCase):
    def test_blocklist_overrides_model(self):
        app = InstalledApp(name="Microsoft Office", install_location=r"C:\Program Files\Microsoft Office")
        plan = {"strategy": "junction", "steps": ["copy it"], "risks": [], "confidence": 0.9}
        out = validate_ai_plan(plan, app)
        self.assertEqual(out["strategy"], "blocked")
        self.assertIn("rejected", out)

    def test_bad_strategy_falls_back(self):
        with tempfile.TemporaryDirectory() as d:
            app = game_app(d)
            out = validate_ai_plan({"strategy": "teleport", "steps": [], "confidence": 2}, app)
            self.assertEqual(out["strategy"], out["code_strategy"])
            self.assertLessEqual(out["confidence"], 1.0)


class PlanLoopTests(unittest.TestCase):
    def test_invalid_json_then_valid(self):
        with tempfile.TemporaryDirectory() as d:
            app = game_app(d)
            # no uninstaller -> junction strategy in code
            client = FakeClient(["not json at all",
                                 '{"strategy":"junction","steps":["copy"],"risks":[],"confidence":0.5}'])
            out = plan_move_with_ai(app, "D:", client=client, log_path=Path(d) / "ai.jsonl")
            self.assertIsNotNone(out)
            self.assertEqual(out["strategy"], "junction")
            self.assertEqual(client.calls, 2)

    def test_ollama_down_returns_none(self):
        with tempfile.TemporaryDirectory() as d:
            app = game_app(d)
            out = plan_move_with_ai(app, "D:", client=FakeClient([OSError("conn refused")]),
                                    log_path=Path(d) / "ai.jsonl")
            self.assertIsNone(out)

    def test_loop_capped(self):
        with tempfile.TemporaryDirectory() as d:
            app = game_app(d)
            client = FakeClient(["junk"] * 10)
            out = plan_move_with_ai(app, "D:", client=client, log_path=Path(d) / "ai.jsonl")
            self.assertIsNone(out)
            self.assertEqual(client.calls, MAX_CORRECTION_LOOPS)

    def test_ai_cannot_move_office(self):
        app = InstalledApp(name="Microsoft Office", install_location=r"C:\Program Files\Microsoft Office")
        client = FakeClient(['{"strategy":"junction","steps":["copy Office to D:"],"risks":[],"confidence":0.9}'])
        with tempfile.TemporaryDirectory() as d:
            out = plan_move_with_ai(app, "D:", client=client, log_path=Path(d) / "ai.jsonl")
        self.assertEqual(out["strategy"], "blocked")


if __name__ == "__main__":
    unittest.main()
