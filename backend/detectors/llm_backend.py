"""Swappable LLM backend — Claude API / Gemini API / local Ollama.

CFO-lens note (see CLAUDE.md): sending sensitive text to a cloud API to
*detect* sensitivity is a seam a judge will poke. This module keeps that
seam to one function so the whole pipeline flips to a fully local model
(already-installed llama3/mistral via Ollama) with a one-line config change
— the anti-leak tool doesn't itself have to leak to a public AI.

Backend selection (see .env.example):
- LLM_BACKEND=ollama|claude|gemini forces a specific backend.
- Otherwise: GEMINI_API_KEY/GOOGLE_API_KEY present -> gemini; else ANTHROPIC_API_KEY
  present -> claude;
  else -> ollama (local fallback, no key needed).
"""
import json
import os
try:
    from dotenv import load_dotenv
except ImportError:
    load_dotenv = None

if load_dotenv is not None:
    load_dotenv()

OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "llama3")
CLAUDE_MODEL = os.environ.get("CLAUDE_MODEL", "claude-sonnet-5")
GEMINI_MODEL = os.getenv("GEMINI_MODEL") or os.getenv("AI_MODEL") or "gemini-1.5-flash"

_SAFE_EMPTY_RESPONSE = '{"entities": []}'


def _gemini_api_key() -> str | None:
    return os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY") or os.getenv("API_KEY")


def _log_llm_error(backend: str, exc: Exception) -> None:
    print(f"LLM backend error ({backend}): {exc}")


def _backend_choice() -> str:
    forced = os.environ.get("LLM_BACKEND", "").lower()
    if forced == "gemini" and _gemini_api_key():
        return "gemini"
    if forced == "claude" and os.getenv("ANTHROPIC_API_KEY"):
        return "claude"
    if forced == "ollama":
        return forced
    if _gemini_api_key():
        return "gemini"
    if os.getenv("ANTHROPIC_API_KEY"):
        return "claude"
    return "ollama"


def _call_claude(system: str, user: str) -> str:
    import anthropic
    client = anthropic.Anthropic()
    resp = client.messages.create(
        model=CLAUDE_MODEL,
        max_tokens=1024,
        system=system,
        messages=[{"role": "user", "content": user}],
    )
    return resp.content[0].text


def _call_gemini(system: str, user: str) -> str:
    from google import genai
    client = genai.Client(api_key=_gemini_api_key())
    resp = client.models.generate_content(
        model=GEMINI_MODEL,
        contents=f"{system}\n\n{user}",
    )
    return resp.text


def _call_ollama(system: str, user: str) -> str:
    import urllib.request
    payload = {
        "model": OLLAMA_MODEL,
        "prompt": f"{system}\n\n{user}",
        "stream": False,
        "format": "json",
    }
    req = urllib.request.Request(
        "http://localhost:11434/api/generate",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        body = json.loads(resp.read())
    return body.get("response", "")


def classify(system: str, user: str) -> str:
    """Send a classification prompt to whichever backend is active. Returns raw text response."""
    response, _ = classify_with_status(system, user)
    return response


def _fallback_reason(exc: Exception) -> str:
    message = str(exc).lower()
    if "quota" in message or "429" in message or "resource_exhausted" in message:
        return "quota_exceeded"
    return "network_error"


def classify_with_status(system: str, user: str) -> tuple[str, dict]:
    """Return the raw response plus a structured status payload."""
    backend = _backend_choice()
    try:
        if backend == "gemini":
            return _call_gemini(system, user), {"llm_status": "success", "llm_reason": None, "backend": backend}
        if backend == "claude":
            return _call_claude(system, user), {"llm_status": "success", "llm_reason": None, "backend": backend}
        return _call_ollama(system, user), {"llm_status": "success", "llm_reason": None, "backend": backend}
    except Exception as exc:
        _log_llm_error(backend, exc)
        return _SAFE_EMPTY_RESPONSE, {"llm_status": "fallback", "llm_reason": _fallback_reason(exc), "backend": backend}


def active_backend() -> str:
    return _backend_choice()
