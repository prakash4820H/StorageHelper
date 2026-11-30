"""Phase 4 (optional): local-AI planner via Ollama. Off by default.

The model is advisory ONLY: it reads a bounded one-app manifest, proposes a
JSON plan, and the deterministic code (blocklist, launch-verify, rollback)
decides what actually happens. It never gets shell access.
"""
from __future__ import annotations
import json
import os
import re
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from .models import InstalledApp, fmt_size, is_blocklisted, is_system_path

DEFAULT_MODEL = "qwen3.5:4b-q4_K_M"
OLLAMA_URL = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
MAX_MANIFEST_CHARS = 6000          # ~1.5k tokens hard cap
CONFIG_EXTS = {".ini", ".cfg", ".config", ".json", ".xml", ".txt", ".yaml", ".yml", ".toml"}
MAX_CONFIG_BYTES = 64 * 1024
MAX_PATH_HITS = 20
MAX_CORRECTION_LOOPS = 3

SYSTEM_PROMPT = """You are a Windows storage safety planner. You propose move plans as STRICT JSON only.
Rules: never suggest moving drivers, antivirus, Windows, Office, or licensed engineering software.
Prefer reinstall over junction when an uninstaller exists. Flag hardcoded absolute paths as risks.
Reply with ONLY this JSON shape:
{"strategy": "reinstall"|"junction"|"store-move"|"blocked", "steps": ["..."], "risks": ["..."], "verify_steps": ["..."], "confidence": 0.0}
No markdown, no extra text."""


class OllamaClient:
    """Minimal stdlib client for Ollama's /api/chat. Raises OSError on failure."""

    def __init__(self, base_url: str = OLLAMA_URL, timeout: int = 180):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def chat(self, model: str, messages: list[dict], temperature: float = 0.2) -> str:
        body = json.dumps({"model": model, "messages": messages, "stream": False,
                           "think": False,  # planner JSON doesn't need reasoning traces
                           "options": {"temperature": temperature, "num_predict": 600}}).encode()
        req = urllib.request.Request(f"{self.base_url}/api/chat", data=body,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            data = json.loads(resp.read().decode())
        return data.get("message", {}).get("content", "")

    def available(self, model: str = DEFAULT_MODEL) -> bool:
        try:
            req = urllib.request.Request(f"{self.base_url}/api/tags")
            with urllib.request.urlopen(req, timeout=5) as resp:
                data = json.loads(resp.read().decode())
            return any(m.get("name", "").startswith(model.split(":")[0]) for m in data.get("models", []))
        except Exception:
            return False


def _log_ai(record: dict, log_path: Path | None = None) -> None:
    log_path = log_path or Path("ai_log.jsonl")
    try:
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"time": datetime.now(timezone.utc).isoformat(), **record}) + "\n")
    except OSError:
        pass


def build_app_manifest(app: InstalledApp) -> dict:
    """Bounded, context-cheap summary of ONE app. Never file contents."""
    root = Path(app.install_location.strip('"'))
    manifest: dict = {
        "name": app.name, "version": app.version, "publisher": app.publisher,
        "location": app.install_location, "size": fmt_size(app.size_bytes),
        "has_uninstaller": bool(app.uninstall_string), "is_store_app": app.is_store_app,
        "source": app.source,
    }
    if not root.exists():
        manifest["note"] = "install location not found on disk"
        return manifest
    ext_counts: Counter = Counter()
    top_dirs: list[str] = []
    exes: list[tuple[int, str]] = []
    path_hits: list[str] = []
    old_path = str(root).lower()
    files_seen = 0
    for dirpath, dirs, files in os.walk(root, onerror=lambda e: None):
        if files_seen > 5000:
            break
        level = Path(dirpath).relative_to(root).parts
        if len(level) <= 1:
            top_dirs.extend(dirs[:30])
        for f in files:
            files_seen += 1
            ext_counts[Path(f).suffix.lower() or "(none)"] += 1
            p = Path(dirpath) / f
            try:
                sz = p.stat().st_size
            except OSError:
                continue
            if p.suffix.lower() == ".exe":
                exes.append((sz, p.name))
            if len(path_hits) < MAX_PATH_HITS and p.suffix.lower() in CONFIG_EXTS and sz <= MAX_CONFIG_BYTES:
                try:
                    if old_path in p.read_text(encoding="utf-8", errors="ignore").lower():
                        path_hits.append(str(p.relative_to(root)))
                except OSError:
                    continue
    manifest.update({
        "file_count_sampled": files_seen,
        "top_extensions": dict(ext_counts.most_common(8)),
        "top_folders": sorted(set(top_dirs))[:20],
        "main_exes": [n for _, n in sorted(exes, reverse=True)[:3]],
        "hardcoded_old_path_hits": path_hits,
        "hardcoded_path_risk": "high" if path_hits else "low",
    })
    text = json.dumps(manifest)
    if len(text) > MAX_MANIFEST_CHARS:
        manifest["hardcoded_old_path_hits"] = path_hits[:5]
        manifest["truncated"] = True
    return manifest


def _extract_json(text: str) -> dict | None:
    m = re.search(r"\{.*\}", text, re.DOTALL)
    if not m:
        return None
    try:
        data = json.loads(m.group(0))
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict) or "strategy" not in data or "steps" not in data:
        return None
    return data


def validate_ai_plan(plan: dict, app: InstalledApp) -> dict:
    """Code-side enforcement: blocklist wins, steps scanned for protected paths."""
    from .mover import move_strategy
    verdict = move_strategy(app)
    checked = dict(plan)
    checked["steps"] = [str(s) for s in plan.get("steps", [])][:10]
    checked["risks"] = [str(s) for s in plan.get("risks", [])][:10]
    checked["verify_steps"] = [str(s) for s in plan.get("verify_steps", [])][:10]
    try:
        checked["confidence"] = max(0.0, min(1.0, float(plan.get("confidence", 0))))
    except (TypeError, ValueError):
        checked["confidence"] = 0.0
    # Only path-like tokens (drive letter / backslashes) count as move targets;
    # a step merely mentioning 'Windows' in prose is not a deletion target.
    def _touches_system(step: str) -> bool:
        for tok in re.findall(r"[A-Za-z]:\\[^\s\"']+", step):
            if is_system_path(tok) or is_blocklisted(InstalledApp(name=tok, install_location=tok)):
                return True
        return False
    blocked_steps = [s for s in checked["steps"] if _touches_system(s)]
    if verdict == "blocked":
        checked["strategy"] = "blocked"
        checked["rejected"] = "model plan overridden by hard blocklist"
    elif blocked_steps:
        checked["rejected_steps"] = blocked_steps
    if checked.get("strategy") not in ("reinstall", "junction", "store-move", "blocked"):
        checked["strategy"] = verdict
    checked["code_strategy"] = verdict
    return checked


def plan_move_with_ai(app: InstalledApp, target: str, client=None,
                      model: str = DEFAULT_MODEL, log_path: Path | None = None) -> dict | None:
    """Ask the model for a plan; validate; retry up to MAX_CORRECTION_LOOPS on bad JSON.
    Returns None if Ollama is unavailable (caller falls back to rule-based flow)."""
    client = client or OllamaClient()
    manifest = build_app_manifest(app)
    user_msg = (f"App manifest (one app only):\n{json.dumps(manifest, indent=1)}\n"
                f"Target drive: {target or 'D:'}. Propose a move plan as JSON.")
    messages = [{"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_msg}]
    for attempt in range(MAX_CORRECTION_LOOPS):
        try:
            raw = client.chat(model, messages)
        except Exception as e:
            _log_ai({"app": app.name, "event": "ollama_unavailable", "error": str(e)[:200]}, log_path)
            return None
        plan = _extract_json(raw)
        if plan is not None:
            checked = validate_ai_plan(plan, app)
            _log_ai({"app": app.name, "event": "ai_plan", "model": model,
                     "manifest_chars": len(json.dumps(manifest)), "plan": checked}, log_path)
            return checked
        messages.append({"role": "assistant", "content": raw[:500]})
        messages.append({"role": "user", "content": "That was not valid JSON. Reply with ONLY the JSON object."})
    _log_ai({"app": app.name, "event": "ai_plan_failed"}, log_path)
    return None


def review_result(app: InstalledApp, result: dict, client=None,
                  model: str = DEFAULT_MODEL) -> str:
    """2-3 sentence plain-English summary of a move outcome. '' on failure."""
    client = client or OllamaClient()
    summary = {k: result.get(k) for k in ("ok", "strategy", "error", "rolled_back", "to")}
    try:
        return client.chat(model, [
            {"role": "system", "content": "Summarize a Windows app move outcome in 2-3 plain sentences."},
            {"role": "user", "content": f"App: {app.name}\nOutcome: {json.dumps(summary)}"},
        ]).strip()[:600]
    except Exception:
        return ""


def summarize_report(report_text: str, client=None, model: str = DEFAULT_MODEL) -> str:
    """One-paragraph summary of a scan report (truncated to fit context)."""
    client = client or OllamaClient()
    try:
        return client.chat(model, [
            {"role": "system", "content": "Summarize this storage scan report in one short paragraph. Keep numbers."},
            {"role": "user", "content": report_text[:4000]},
        ]).strip()[:800]
    except Exception:
        return ""
