"""Risk aggregation — combines all stage signals into Low/Medium/High + category tags.

Includes co-occurrence escalation (hardening item 2, PDF-Workflow.md): a
PERSON_NAME co-occurring with 2+ of {ACCOUNT_NUMBER, TAX_ID, salary-shaped
MONEY, ADDRESS} in the same sentence/row escalates to High regardless of
individual span scores — payroll leak risk is the combination, not any
single field.
"""
from dataclasses import dataclass, field

_LEVEL_RANK = {"low": 0, "medium": 1, "high": 2}
_RANK_LEVEL = {v: k for k, v in _LEVEL_RANK.items()}

_CO_OCCURRENCE_TRIGGERS = {"ACCOUNT_NUMBER", "TAX_ID", "MONEY", "ADDRESS"}
_PROXIMITY_CHARS = 200  # same sentence/row heuristic

_AISPM_WEIGHTS = {
    "PCI_DSS": 50.0,
    "TAX_ID": 25.0,
    "FINANCE_CONFIDENTIAL": 38.5,
}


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


def calculate_aispm_score(findings: list[Finding]) -> tuple[float, str, str]:
    """Calculate Finance AISPM score/action from weighted finding taxonomies."""
    final_risk_score = min(
        100.0,
        sum(_AISPM_WEIGHTS.get(f.category, 0.0) for f in findings),
    )

    if final_risk_score <= 30:
        return final_risk_score, "SAFE", "ALLOWED"
    if final_risk_score <= 70:
        return final_risk_score, "MEDIUM", "SANITIZED"
    return final_risk_score, "CRITICAL", "BLOCKED"


def aggregate(findings: list[Finding], person_context: list[Finding] | None = None) -> RiskResult:
    person_context = person_context or []
    for f in findings:
        f.risk = _base_risk_for(f.category, f.stage, f.confidence)

    co_occurrence_flags = _escalate_co_occurrence(findings, person_context)

    if not findings:
        overall = "low"
    else:
        overall_rank = max(_LEVEL_RANK[f.risk] for f in findings)
        overall = _RANK_LEVEL[overall_rank]

    categories = sorted({f.category for f in findings})
    final_risk_score, severity_tier, automated_action = calculate_aispm_score(findings)
    return RiskResult(
        level=overall,
        categories=categories,
        findings=findings,
        co_occurrence_flags=co_occurrence_flags,
        final_risk_score=final_risk_score,
        severity_tier=severity_tier,
        automated_action=automated_action,
    )
