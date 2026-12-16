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


class AIModelError(RuntimeError):
    """No usable Ollama model was found (or Ollama could not be reached)."""


# Models that cannot serve chat/summary requests (OCR, embeddings, speech).
NON_CHAT_HINTS = ("ocr", "embed", "whisper", "tts", "minilm", "bge-", "nomic-")


class OllamaClient:
    """Minimal stdlib client for Ollama's /api/chat and /api/tags."""

    def __init__(self, base_url: str = OLLAMA_URL, timeout: int = 180):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def list_models(self) -> list[str]:
        req = urllib.request.Request(f"{self.base_url}/api/tags")
        with urllib.request.urlopen(req, timeout=min(self.timeout, 15)) as resp:
            data = json.loads(resp.read().decode())
        return [m["name"] for m in data.get("models", []) if m.get("name")]

    def chat(self, model: str, messages: list[dict], temperature: float = 0.2) -> str:
        body = json.dumps({"model": model, "messages": messages, "stream": False,
                           "think": False,  # planner JSON doesn't need reasoning traces
                           "options": {"temperature": temperature, "num_predict": 600}}).encode()
        req = urllib.request.Request(f"{self.base_url}/api/chat", data=body,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            data = json.loads(resp.read().decode())
        return data.get("message", {}).get("content", "")


def _norm_model(name: str) -> str:
    n = name.strip().lower()
    last = n.rsplit("/", 1)[-1]
    if ":" not in last:
        n += ":latest"
    return n


def _is_chat_model(name: str) -> bool:
    low = name.lower()
    return not any(hint in low for hint in NON_CHAT_HINTS)


def pick_model(available: list[str], requested: str | None = None) -> str | None:
    """Choose an installed model: requested, then DEFAULT_MODEL, then any chat model."""
    by_norm = {_norm_model(m): m for m in available if m}
    for candidate in (requested, DEFAULT_MODEL):
        if candidate:
            hit = by_norm.get(_norm_model(candidate))
            if hit:
                return hit
    chat = sorted(m for m in available if m and _is_chat_model(m))
    return chat[0] if chat else None


def resolve_model(client=None, model: str | None = None) -> str:
    """Return an installed Ollama model, preferring the requested one or DEFAULT_MODEL.

    Raises AIModelError with an actionable message (and the installed model list)
    when Ollama is unreachable or has no usable chat model.
    """
    client = client or OllamaClient()
    if not hasattr(client, "list_models"):  # small test doubles without a model list
        return model or DEFAULT_MODEL
    try:
        available = client.list_models()
    except Exception as e:
        detail = str(e).strip()[:200] or e.__class__.__name__
        base = getattr(client, "base_url", OLLAMA_URL)
        raise AIModelError(
            f"Cannot reach Ollama at {base} ({detail}). Start Ollama and try again."
        ) from e
    picked = pick_model(available, model)
    if picked:
        return picked
    pull = f"ollama pull {DEFAULT_MODEL}"
    if not available:
        raise AIModelError(
            f"Ollama has no models installed. Install a chat model with `{pull}`, then retry."
        )
    names = ", ".join(available)
    raise AIModelError(
        f"No usable chat model is installed in Ollama. Installed models: {names}. "
        f"Install a chat model with `{pull}`, then retry."
    )


def _log_ai(record: dict, log_path: Path | None = None) -> None:
    log_path = log_path or Path("ai_log.jsonl")
    try:
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"time": datetime.now(timezone.utc).isoformat(), **record}) + "\n")
    except OSError:
        pass


def build_app_manifest(app: InstalledApp) -> dict:
    """Bounded, context-cheap summary of ONE app. Never file contents."""
    manifest: dict = {
        "name": app.name, "version": app.version, "publisher": app.publisher,
        "location": app.install_location, "size": fmt_size(app.size_bytes),
        "has_uninstaller": bool(app.uninstall_string), "is_store_app": app.is_store_app,
        "source": app.source,
    }
    raw_location = (app.install_location or "").strip().strip('"').strip()
    if not raw_location:
        manifest["note"] = "install location is empty; nothing scanned"
        return manifest
    root = Path(raw_location)
    try:
        usable = root.is_absolute()
    except (OSError, ValueError):
        usable = False
    if not usable:
        manifest["note"] = "install location is not an absolute path"
        return manifest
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
    dec = json.JSONDecoder()
    idx = 0
    while True:
        start = text.find("{", idx)
        if start < 0:
            return None
        try:
            data, end = dec.raw_decode(text, start)
        except json.JSONDecodeError:
            idx = start + 1
            continue
        if isinstance(data, dict) and "strategy" in data and "steps" in data:
            return data
        idx = max(end, start + 1)


def _string_list(value, field: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise ValueError(f"{field} must be a list of strings")
    return list(value)[:10]


def validate_ai_plan(plan: dict, app: InstalledApp) -> dict:
    """Code-side enforcement: blocklist wins, steps scanned for protected paths."""
    from .mover import move_strategy
    if not isinstance(plan, dict):
        raise ValueError("plan must be a JSON object")
    verdict = move_strategy(app)
    checked = dict(plan)
    checked["steps"] = _string_list(plan.get("steps"), "steps")
    checked["risks"] = _string_list(plan.get("risks"), "risks")
    checked["verify_steps"] = _string_list(plan.get("verify_steps"), "verify_steps")
    try:
        checked["confidence"] = max(0.0, min(1.0, float(plan.get("confidence", 0))))
    except (TypeError, ValueError):
        checked["confidence"] = 0.0
    # Only path-like tokens (drive letter / backslashes) count as move targets;
    # a step merely mentioning 'Windows' in prose is not a deletion target.
    def _path_tokens(text: str):
        for quoted in re.findall(r"\"([^\"]*)\"|'([^']*)'", text):
            cand = (quoted[0] or quoted[1]).strip()
            if re.match(r"(?:[A-Za-z]:[\\/]|\\\\)", cand):
                yield cand.replace("/", "\\")
        for tok in re.findall(r"(?:[A-Za-z]:[\\/]|\\\\)[^\s\"']+", text):
            yield tok.replace("/", "\\").rstrip(".,;:)")

    def _touches_system(step: str) -> bool:
        for tok in _path_tokens(step):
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
                      model: str | None = None, log_path: Path | None = None) -> dict | None:
    """Ask the model for a plan; validate; retry up to MAX_CORRECTION_LOOPS on bad JSON.
    Raises AIModelError when no usable model is available. Returns None if the
    model reply never becomes valid JSON (caller falls back to rule-based flow)."""
    client = client or OllamaClient()
    model = resolve_model(client, model)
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
            try:
                checked = validate_ai_plan(plan, app)
            except ValueError:
                checked = None
            if checked is not None:
                checked["model"] = model
                _log_ai({"app": app.name, "event": "ai_plan", "model": model,
                         "manifest_chars": len(json.dumps(manifest)), "plan": checked}, log_path)
                return checked
        messages.append({"role": "assistant", "content": raw[:500]})
        messages.append({"role": "user", "content": "That was not valid JSON. Reply with ONLY the JSON object."})
    _log_ai({"app": app.name, "event": "ai_plan_failed"}, log_path)
    return None


def review_result(app: InstalledApp, result: dict, client=None,
                  model: str | None = None) -> str:
    """2-3 sentence plain-English summary of a move outcome.

    Raises AIModelError on model/chat failure; returns '' when the model
    replied with no text.
    """
    client = client or OllamaClient()
    summary = {k: result.get(k) for k in ("ok", "strategy", "error", "rolled_back", "to")}
    model = resolve_model(client, model)
    try:
        reply = client.chat(model, [
            {"role": "system", "content": "Summarize a Windows app move outcome in 2-3 plain sentences."},
            {"role": "user", "content": f"App: {app.name}\nOutcome: {json.dumps(summary)}"},
        ])
    except Exception as e:
        detail = str(e).strip()[:200] or e.__class__.__name__
        raise AIModelError(f"Ollama chat failed: {detail}") from e
    return (reply or "").strip()[:600]


def summarize_report(report_text: str, client=None, model: str | None = None) -> str:
    """One-paragraph summary of a scan report (truncated to fit context).

    Raises AIModelError when no usable model is available or chat fails;
    returns '' when the model replied with no text.
    """
    client = client or OllamaClient()
    model = resolve_model(client, model)
    try:
        reply = client.chat(model, [
            {"role": "system", "content": "Summarize this storage scan report in one short paragraph. Keep numbers."},
            {"role": "user", "content": report_text[:4000]},
        ])
    except Exception as e:
        detail = str(e).strip()[:200] or e.__class__.__name__
        raise AIModelError(f"Ollama chat failed: {detail}") from e
    return (reply or "").strip()[:800]
