"""Document/paragraph-level sensitivity pass — hardening item 1.

Span detection only asks "is this specific string sensitive." It cannot
catch a paragraph describing an unannounced acquisition if that paragraph
contains no regex-matchable pattern and no obviously-secret entity. This
runs once per document (or per page/chunk) and produces a block-level flag,
separate from the per-span placeholder swap. See PDF-Workflow.md
"Detection pipeline hardening" section 1 and CLAUDE.md for full reasoning.
"""
import json

from . import llm_backend

_SYSTEM_PROMPT = """You are a document-level sensitivity classifier for a company's \
outbound AI guard. You are given a full text passage. Your job is NOT to find \
individual sensitive words — a separate system already does that. Your job is to \
judge whether the passage AS A WHOLE discusses a sensitive TOPIC, even if no single \
word or number looks obviously secret.

Flag if the passage discusses any of:
- Material non-public information (unreleased earnings, M&A targets, pending \
layoffs, pricing changes before public announcement)
- Contract or deal terms (pricing, discount rates, exclusivity, valuation)
- Board-level strategy or non-public KPIs
- Privileged legal or audit communication (litigation reserves, audit findings)
- Payroll or compensation data for identifiable people
- Tax structuring rationale (the strategic "why", not just an ID number)
- Draft regulatory filings not yet public

Respond ONLY with JSON: {"flagged": true/false, "categories": ["..."], \
"confidence": "low|medium|high", "reason": "one sentence"}"""


def analyze(text: str) -> dict:
    """Fails open to `{"flagged": False}` on any LLM error — a missed document-level
    flag degrades to span-level-only detection, not a crash."""
    user = f"Text:\n{text}"
    try:
        raw = llm_backend.classify(_SYSTEM_PROMPT, user)
        parsed = json.loads(_extract_json(raw))
        return {
            "flagged": bool(parsed.get("flagged", False)),
            "categories": parsed.get("categories", []),
            "confidence": parsed.get("confidence", "low"),
            "reason": parsed.get("reason", ""),
        }
    except Exception as e:
        return {"flagged": False, "categories": [], "confidence": "low", "reason": f"unavailable: {e}"}


def _extract_json(raw: str) -> str:
    start = raw.find("{")
    end = raw.rfind("}")
    if start == -1 or end == -1:
        raise ValueError("no JSON object found in LLM response")
    return raw[start:end + 1]
