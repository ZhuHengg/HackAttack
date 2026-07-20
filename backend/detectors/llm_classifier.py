"""Business Context Engine: semantic ontology extraction.

This module asks the LLM to identify business concepts and return them as
structured JSON, without assigning risk or making downstream safety decisions.
"""
import json

from . import llm_backend

_SYSTEM_PROMPT = """You are an enterprise information extraction model. Identify all business concepts in the text. Return strictly JSON with a key 'entities' containing a list of objects with 'category' and 'text'. Never infer risk. Never explain. Categories allowed: Pricing Strategy, Financial Forecast, Source Code, Employee Data, Vendor, Credential, PII, PCI_DSS, Internal Roadmap."""

_ALLOWED_CATEGORIES = {
    "Pricing Strategy",
    "Financial Forecast",
    "Source Code",
    "Employee Data",
    "Vendor",
    "Credential",
    "PII",
    "PCI_DSS",
    "Internal Roadmap",
}


def classify_spans(text: str, candidate_spans: list[str] | None = None) -> list[str]:
    """Extract business concept categories from text.

    The historical function name is preserved for compatibility, but the return
    value is now a deduplicated list of ontology categories.
    """
    result = classify_spans_with_metadata(text, candidate_spans=candidate_spans)
    return result["categories"]


def classify_spans_with_metadata(text: str, candidate_spans: list[str] | None = None) -> dict:
    """Extract business concept categories and return fallback metadata."""
    user = f"Text:\n{text}\n\nExtract the business concepts from the text."
    try:
        raw, status = llm_backend.classify_with_status(_SYSTEM_PROMPT, user)
        parsed = json.loads(_extract_json(raw))
        entities = parsed.get("entities", [])
        if not isinstance(entities, list):
            return {"categories": [], **status}

        categories: list[str] = []
        for entity in entities:
            if not isinstance(entity, dict):
                continue
            category = entity.get("category")
            if category in _ALLOWED_CATEGORIES and category not in categories:
                categories.append(category)
        return {"categories": categories, **status}
    except Exception:
        return {"categories": [], "llm_status": "fallback", "llm_reason": "network_error", "backend": llm_backend.active_backend()}


def _extract_json(raw: str) -> str:
    start = raw.find("{")
    end = raw.rfind("}")
    if start == -1 or end == -1:
        raise ValueError("no JSON object found in LLM response")
    return raw[start:end + 1]
