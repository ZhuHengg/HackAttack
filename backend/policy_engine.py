"""Deterministic policy engine for business-context concepts.

This module maps extracted concepts to department-specific policy weights and
produces a conservative aggregated risk score.
"""

from __future__ import annotations

from typing import Any

POLICY_MATRIX: dict[str, dict[str, int]] = {
    "Global": {
        "Credential": 100,
        "PCI_DSS": 100,
        "PII": 25,
    },
    "Finance": {
        "Pricing Strategy": 85,
        "Employee Data": 40,
        "Source Code": 10,
        "Financial Forecast": 85,
    },
    "Engineering": {
        "Pricing Strategy": 40,
        "Employee Data": 40,
        "Source Code": 90,
        "Internal Roadmap": 75,
    },
    "HR": {
        "Employee Data": 90,
        "Pricing Strategy": 10,
        "Source Code": 10,
    },
}

_DEFAULT_WEIGHT = 0
_MAX_SCORE = 100


def _extract_concept_name(concept: Any) -> str | None:
    if isinstance(concept, str):
        return concept
    if isinstance(concept, dict):
        value = concept.get("category") or concept.get("concept") or concept.get("text")
        return value if isinstance(value, str) else None
    return None


def _extract_concept_field(concept: Any, key: str, default: Any = None) -> Any:
    if isinstance(concept, dict):
        return concept.get(key, default)
    return default


def _policy_source_label(policy_name: str, department: str) -> str:
    if policy_name == "Global":
        return "Global Compliance"
    return f"{department} Policy"


def _decision_for_weight(weight: int) -> tuple[bool, str]:
    if weight >= 100:
        return True, "Mandatory"
    if weight > 0:
        return False, "Recommended"
    return False, "Optional"


def evaluate_risk(department: str, extracted_concepts: list) -> dict:
    """Evaluate deterministic policy risk for extracted business concepts.

    The function checks Global policies first, then department-specific policies.
    Unknown departments and unmapped concepts fall back to a safe default weight.
    """
    violations: list[dict[str, Any]] = []
    final_score = 0
    department_matrix = POLICY_MATRIX.get(department, {})

    for concept in extracted_concepts:
        concept_name = _extract_concept_name(concept)
        if not concept_name:
            continue

        matched_policy = None
        weight = _DEFAULT_WEIGHT

        if concept_name in POLICY_MATRIX["Global"]:
            matched_policy = "Global"
            weight = POLICY_MATRIX["Global"][concept_name]
        elif concept_name in department_matrix:
            matched_policy = department
            weight = department_matrix[concept_name]

        if matched_policy is None:
            continue

        policy_source = _policy_source_label(matched_policy, department)
        mandatory, decision = _decision_for_weight(weight)
        detected_by = _extract_concept_field(concept, "detected_by", "Unknown Detector")
        text = _extract_concept_field(concept, "text", concept_name)
        reason = f"Matched {policy_source} for {concept_name}"

        violations.append(
            {
                "concept": concept_name,
                "text": text,
                "category": concept_name,
                "detected_by": detected_by,
                "policy": matched_policy,
                "policy_source": policy_source,
                "weight": weight,
                "policy_weight": weight,
                "mandatory": mandatory,
                "reason": reason,
                "decision": decision,
            }
        )
        final_score = min(_MAX_SCORE, final_score + weight)

    return {
        "final_score": final_score,
        "violations": violations,
    }
