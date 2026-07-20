"""Risk aggregation for the deterministic policy engine.

The policy engine now provides the final score and matched violations. This
module keeps the finding-level context, co-occurrence escalation, and the
severity/action mapping derived from that score.
"""
from dataclasses import dataclass, field

_LEVEL_RANK = {"low": 0, "medium": 1, "high": 2}
_RANK_LEVEL = {v: k for k, v in _LEVEL_RANK.items()}

_CO_OCCURRENCE_TRIGGERS = {"ACCOUNT_NUMBER", "TAX_ID", "MONEY", "ADDRESS"}
_PROXIMITY_CHARS = 200  # same sentence/row heuristic


def _score_to_severity_action(final_score: float) -> tuple[str, str]:
    if final_score <= 30:
        return "SAFE", "ALLOWED"
    if final_score <= 70:
        return "MEDIUM", "SANITIZED"
    return "CRITICAL", "BLOCKED"


@dataclass
class Finding:
    text: str
    start: int
    end: int
    category: str
    stage: str
    confidence: float
    risk: str = "low"


@dataclass
class RiskResult:
    level: str
    categories: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    co_occurrence_flags: list[dict] = field(default_factory=list)
    final_risk_score: float = 0.0
    severity_tier: str = "SAFE"
    automated_action: str = "ALLOWED"
    violations: list[dict] = field(default_factory=list)


def _base_risk_for(category: str, stage: str, confidence: float) -> str:
    high_risk_categories = {
        "PASSWORD", "API_KEY", "IBAN", "ACCOUNT_NUMBER", "TAX_ID",
        "PCI_DSS", "FINANCE_CONFIDENTIAL",
    }
    if category in high_risk_categories and confidence >= 0.6:
        return "high" if stage in ("regex", "entropy", "llm") else "medium"
    if confidence >= 0.8:
        return "medium"
    return "low"


def _escalate_co_occurrence(findings: list[Finding], person_context: list[Finding]) -> list[dict]:
    flags = []
    persons = [f for f in findings if f.category == "PERSON_NAME"]
    for person in persons:
        nearby = [
            f for f in findings + person_context
            if f is not person
            and f.category in _CO_OCCURRENCE_TRIGGERS
            and abs(f.start - person.start) <= _PROXIMITY_CHARS
        ]
        distinct_categories = {f.category for f in nearby}
        if len(distinct_categories) >= 2:
            flags.append({
                "anchor": person.text,
                "co_occurring_categories": sorted(distinct_categories),
                "reason": (
                    f"'{person.text}' co-occurs with {len(distinct_categories)} sensitive "
                    "categories nearby (payroll/identity-cluster risk)"
                ),
            })
            for f in nearby:
                if f.risk != "high":
                    f.risk = "high"
            if person.risk != "high":
                person.risk = "high"
    return flags


def aggregate(
    findings: list[Finding],
    policy_result: dict | None = None,
    person_context: list[Finding] | None = None,
) -> RiskResult:
    person_context = person_context or []
    for f in findings:
        f.risk = _base_risk_for(f.category, f.stage, f.confidence)

    co_occurrence_flags = _escalate_co_occurrence(findings, person_context)

    policy_result = policy_result or {}
    final_risk_score = float(policy_result.get("final_score", 0.0) or 0.0)
    severity_tier, automated_action = _score_to_severity_action(final_risk_score)

    if final_risk_score <= 30:
        overall = "low"
    elif final_risk_score <= 70:
        overall = "medium"
    else:
        overall = "high"

    violations = policy_result.get("violations", [])
    categories = sorted({
        violation.get("concept")
        for violation in violations
        if isinstance(violation, dict) and violation.get("concept")
    }) or sorted({f.category for f in findings})

    return RiskResult(
        level=overall,
        categories=categories,
        findings=findings,
        co_occurrence_flags=co_occurrence_flags,
        final_risk_score=final_risk_score,
        severity_tier=severity_tier,
        automated_action=automated_action,
        violations=violations,
    )
