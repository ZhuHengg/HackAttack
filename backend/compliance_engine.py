"""Compliance Engine for mandatory-redaction decisions.

This module is intentionally independent from the Business Context Engine and
Policy Engine. It consumes detected findings plus a policy result payload and
answers one question only: is this finding mandatory to redact?
"""

from __future__ import annotations

from typing import Any

IMMUTABLE_CATEGORIES: frozenset[str] = frozenset(
    {
        "Credential",
        "PCI_DSS",
        "API_KEY",
        "ACCESS_TOKEN",
        "SECRET",
        "PRIVATE_KEY",
    }
)

_CATEGORY_ALIASES: dict[str, str] = {
    "PASSWORD": "Credential",
    "PASSWORDS": "Credential",
    "API_KEY": "API_KEY",
    "APIKEY": "API_KEY",
    "TOKEN": "ACCESS_TOKEN",
    "ACCESS_TOKEN": "ACCESS_TOKEN",
    "SECRET": "SECRET",
    "PRIVATE_KEY": "PRIVATE_KEY",
    "PCI_DSS": "PCI_DSS",
}


def _extract_finding_value(finding: Any, key: str, default: str = "") -> str:
    if isinstance(finding, dict):
        value = finding.get(key, default)
        return value if isinstance(value, str) else default
    value = getattr(finding, key, default)
    return value if isinstance(value, str) else default


def _normalize_category(category: str) -> str:
    """Normalize detector and policy labels into compliance categories."""
    if category in IMMUTABLE_CATEGORIES:
        return category
    return _CATEGORY_ALIASES.get(category, category)


def _policy_weight_for(category: str, policy_result: dict) -> int:
    """Return the policy weight that best matches the finding category."""
    violations = policy_result.get("violations", []) or []
    for violation in violations:
        if not isinstance(violation, dict):
            continue
        concept = violation.get("concept") or violation.get("category") or violation.get("policy_category")
        if isinstance(concept, str) and _normalize_category(concept) == category:
            weight = violation.get("weight", 0)
            return int(weight) if isinstance(weight, (int, float)) else 0
    return 0


def _reason_for(category: str, is_mandatory: bool, policy_weight: int) -> str:
    if is_mandatory:
        return "Mandatory by Compliance Policy"
    if policy_weight > 0:
        return "Recommended by Department Policy"
    return "Optional"


def evaluate_compliance(findings: list, policy_result: dict) -> list[dict[str, Any]]:
    """Enrich findings with compliance metadata.

    The output is a list of dictionaries with these keys:
    - text
    - category
    - score
    - department
    - is_mandatory
    - reason
    - policy_weight

    Mandatory status is driven only by the immutable compliance categories,
    not by the overall policy score.
    """
    department = policy_result.get("department") or "Unknown"
    enriched: list[dict[str, Any]] = []

    for finding in findings:
        text = _extract_finding_value(finding, "text")
        raw_category = _extract_finding_value(finding, "category")
        category = _normalize_category(raw_category)
        policy_weight = _policy_weight_for(category, policy_result)
        is_mandatory = category in IMMUTABLE_CATEGORIES

        if is_mandatory:
            score = 100
        else:
            score = policy_weight

        enriched.append(
            {
                "text": text,
                "category": category,
                "score": score,
                "department": department,
                "is_mandatory": is_mandatory,
                "reason": _reason_for(category, is_mandatory, policy_weight),
                "policy_weight": policy_weight,
            }
        )

    return enriched


__all__ = ["IMMUTABLE_CATEGORIES", "evaluate_compliance"]
