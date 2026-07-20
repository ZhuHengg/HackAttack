"""Regression coverage for the Context-Aware Policy Matrix and Business Context Engine.

By default the tests mock the semantic extractor so the suite is deterministic and
safe for CI. To exercise the live Gemini-backed Business Context Engine, set:

    GEMINI_API_KEY=... RUN_LIVE_LLM_TESTS=1 pytest backend/tests/test_policy_regression.py
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pipeline import analyze
from detectors import llm_classifier


def _live_llm_enabled() -> bool:
    return bool(os.getenv("GEMINI_API_KEY")) and os.getenv("RUN_LIVE_LLM_TESTS") == "1"


def _run_case(monkeypatch, prompt: str, department: str, llm_categories: list[str]):
    if not _live_llm_enabled():
        monkeypatch.setattr(
            llm_classifier,
            "classify_spans",
            lambda text, candidate_spans=None: list(llm_categories),
        )
    return analyze(prompt, department=department, run_llm=True, run_doc_pass=False)


def _violation_concepts(result) -> set[str]:
    return {
        violation.get("concept")
        for violation in result.risk.violations
        if isinstance(violation, dict) and violation.get("concept")
    }


def test_global_rule_hr_card_number(monkeypatch):
    prompt = "Please process this mock card number for expenses: 4111 1111 1111 1111"
    result = _run_case(monkeypatch, prompt, "HR", [])

    assert result.risk.final_risk_score == 100
    assert result.risk.severity_tier == "CRITICAL"
    assert result.risk.automated_action == "BLOCKED"
    assert "PCI_DSS" in _violation_concepts(result)


def test_finance_volume_discount_rule(monkeypatch):
    prompt = "We are discussing giving a 15% volume discount to the vendor."
    result = _run_case(monkeypatch, prompt, "Finance", ["Vendor", "Pricing Strategy"])

    assert result.risk.final_risk_score == 85
    assert result.risk.severity_tier == "CRITICAL"
    assert result.risk.automated_action == "BLOCKED"
    assert "Pricing Strategy" in _violation_concepts(result)


def test_engineering_volume_discount_rule(monkeypatch):
    prompt = "We are discussing giving a 15% volume discount to the vendor."
    result = _run_case(monkeypatch, prompt, "Engineering", ["Vendor", "Pricing Strategy"])

    assert result.risk.final_risk_score == 40
    assert result.risk.severity_tier == "MEDIUM"
    assert result.risk.automated_action == "SANITIZED"
    assert "Pricing Strategy" in _violation_concepts(result)


def test_safe_tailwind_prompt(monkeypatch):
    prompt = "How do I center a div using Tailwind CSS?"
    result = _run_case(monkeypatch, prompt, "Engineering", [])

    assert result.risk.final_risk_score == 0
    assert result.risk.severity_tier == "SAFE"
    assert result.risk.automated_action == "ALLOWED"
    assert _violation_concepts(result) == set()
