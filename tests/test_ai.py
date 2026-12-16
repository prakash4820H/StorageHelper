import json, sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from storage_helper.models import InstalledApp
from storage_helper.ai import (AIModelError, DEFAULT_MODEL, _extract_json, build_app_manifest,
                               plan_move_with_ai, resolve_model, review_result,
                               summarize_report, validate_ai_plan, MAX_MANIFEST_CHARS,
                               MAX_CORRECTION_LOOPS)


class FakeClient:
    def __init__(self, replies, models=None):
        self.replies = list(replies); self.calls = 0
        self.models = [DEFAULT_MODEL] if models is None else models
        self.models_seen = []
    def list_models(self):
        if isinstance(self.models, Exception):
            raise self.models
        return list(self.models)
    def chat(self, model, messages, temperature=0.2):
        self.calls += 1
        self.models_seen.append(model)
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

    def test_manifest_empty_or_relative_location_never_walks_cwd(self):
        with patch("storage_helper.ai.os.walk") as walk:
            for loc in ["", "   ", ".", "Apps\\X"]:
                m = build_app_manifest(InstalledApp(name="X", install_location=loc))
                self.assertIn("note", m)
                self.assertNotIn("hardcoded_path_risk", m)
        walk.assert_not_called()

    def test_extract_json_scans_prose_and_multiple_objects(self):
        text = 'note {brace} {"a": 1} answer: {"strategy": "junction", "steps": ["copy"]}'
        plan = _extract_json(text)
        self.assertEqual(plan["strategy"], "junction")
        self.assertIsNone(_extract_json("no object here {broken"))


class ValidateTests(unittest.TestCase):
    def test_blocklist_overrides_model(self):
        app = InstalledApp(name="Microsoft Office", install_location=r"C:\Program Files\Microsoft Office")
        plan = {"strategy": "junction", "steps": ["copy it"], "risks": [], "confidence": 0.9}
        out = validate_ai_plan(plan, app)
        self.assertEqual(out["strategy"], "blocked")
        self.assertIn("rejected", out)

    def test_string_instead_of_list_fields_is_rejected(self):
        app = InstalledApp(name="Game", install_location=r"C:\Games\Game")
        for field in ("steps", "risks", "verify_steps"):
            with self.subTest(field=field):
                plan = {"strategy": "junction", "steps": [], "risks": [], "confidence": 0.5}
                plan[field] = "copy it"
                with self.assertRaises(ValueError):
                    validate_ai_plan(plan, app)

    def test_quoted_forward_slash_system_path_is_detected(self):
        app = InstalledApp(name="Game", install_location=r"C:\Games\Game")
        plan = {"strategy": "junction", "confidence": 0.5,
                "steps": ['Move "C:/Windows/Test App" to D:'], "risks": []}
        out = validate_ai_plan(plan, app)
        self.assertEqual(len(out["rejected_steps"]), 1)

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


class SummaryErrorTests(unittest.TestCase):
    def test_review_and_report_summary_raise_on_chat_failure(self):
        with tempfile.TemporaryDirectory() as d:
            app = game_app(d)
            with self.assertRaises(AIModelError):
                review_result(app, {"ok": True}, client=FakeClient([OSError("down")]))
        with self.assertRaises(AIModelError):
            summarize_report("report text", client=FakeClient([OSError("down")]))

    def test_review_and_report_summary_return_empty_for_empty_reply(self):
        with tempfile.TemporaryDirectory() as d:
            app = game_app(d)
            self.assertEqual(review_result(app, {"ok": True}, client=FakeClient([""])), "")
        self.assertEqual(summarize_report("report", client=FakeClient(["   "])), "")


class ModelResolutionTests(unittest.TestCase):
    def test_default_preferred_when_present(self):
        c = FakeClient([], models=["glm-ocr:q8_0", DEFAULT_MODEL, "gemma4:e2b-it-qat"])
        self.assertEqual(resolve_model(c), DEFAULT_MODEL)

    def test_fallback_skips_ocr_model(self):
        c = FakeClient([], models=["glm-ocr:q8_0", "huihui_ai/qwen3.5-abliterated:4B"])
        self.assertEqual(resolve_model(c), "huihui_ai/qwen3.5-abliterated:4B")

    def test_requested_model_used_when_installed(self):
        c = FakeClient([], models=[DEFAULT_MODEL, "gemma4:e2b-it-qat"])
        self.assertEqual(resolve_model(c, "gemma4:e2b-it-qat"), "gemma4:e2b-it-qat")

    def test_requested_missing_falls_back_to_default(self):
        c = FakeClient([], models=[DEFAULT_MODEL, "gemma4:e2b-it-qat"])
        self.assertEqual(resolve_model(c, "not-installed:1b"), DEFAULT_MODEL)

    def test_tagless_name_matches_latest(self):
        c = FakeClient([], models=["mychat:latest"])
        self.assertEqual(resolve_model(c, "mychat"), "mychat:latest")

    def test_only_ocr_model_raises_error_naming_available(self):
        c = FakeClient([], models=["glm-ocr:q8_0"])
        with self.assertRaises(AIModelError) as cm:
            resolve_model(c)
        msg = str(cm.exception)
        self.assertIn("glm-ocr:q8_0", msg)
        self.assertIn("ollama pull", msg)
        self.assertIn(DEFAULT_MODEL, msg)

    def test_no_models_raises_actionable_error(self):
        c = FakeClient([], models=[])
        with self.assertRaises(AIModelError) as cm:
            resolve_model(c)
        msg = str(cm.exception)
        self.assertIn("no models installed", msg)
        self.assertIn("ollama pull", msg)

    def test_unreachable_ollama_raises_clear_error(self):
        c = FakeClient([], models=OSError("connection refused"))
        with self.assertRaises(AIModelError) as cm:
            resolve_model(c)
        msg = str(cm.exception)
        self.assertIn("Cannot reach Ollama", msg)
        self.assertIn("Start Ollama", msg)

    def test_summary_uses_fallback_model(self):
        c = FakeClient(["The report is fine."],
                       models=["glm-ocr:q8_0", "gemma4:e2b-it-qat"])
        out = summarize_report("scan report", client=c)
        self.assertEqual(out, "The report is fine.")
        self.assertEqual(c.models_seen, ["gemma4:e2b-it-qat"])

    def test_summary_raises_when_no_chat_model(self):
        c = FakeClient([], models=["glm-ocr:q8_0"])
        with self.assertRaises(AIModelError) as cm:
            summarize_report("scan report", client=c)
        self.assertIn("glm-ocr:q8_0", str(cm.exception))

    def test_plan_uses_fallback_model_without_explicit_model(self):
        with tempfile.TemporaryDirectory() as d:
            app = game_app(d)
            c = FakeClient(['{"strategy":"junction","steps":["copy"],"risks":[],"confidence":0.5}'],
                           models=["glm-ocr:q8_0", "huihui_ai/qwen3.5-abliterated:4B"])
            out = plan_move_with_ai(app, "D:", client=c, log_path=Path(d) / "ai.jsonl")
            self.assertEqual(c.models_seen, ["huihui_ai/qwen3.5-abliterated:4B"])
            self.assertEqual(out["model"], "huihui_ai/qwen3.5-abliterated:4B")

    def test_plan_raises_when_only_ocr_installed(self):
        with tempfile.TemporaryDirectory() as d:
            app = game_app(d)
            c = FakeClient([], models=["glm-ocr:q8_0"])
            with self.assertRaises(AIModelError) as cm:
                plan_move_with_ai(app, "D:", client=c, log_path=Path(d) / "ai.jsonl")
            self.assertIn("glm-ocr:q8_0", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
