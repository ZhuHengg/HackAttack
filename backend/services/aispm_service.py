"""Service layer for Finance AISPM prompt interception and dashboard metrics."""
from collections import Counter, defaultdict
from uuid import uuid4

from backend.db import get_supabase_client
from pipeline import analyze
from sanitize import SanitizationSession

_DEFAULT_PROFILE = {
    "department": "Finance",
    "role_level": "unknown",
    "clearance_tier": "standard",
    "historical_risk_avg": 0,
}

_VIOLATION_WEIGHTS = {
    "PCI_DSS": 50.0,
    "TAX_ID": 25.0,
    "FINANCE_CONFIDENTIAL": 38.5,
}


def _db_error(exc: Exception) -> dict:
    return {"message": str(exc), "type": exc.__class__.__name__}


def _prompt_preview(raw_text: str, max_chars: int = 300) -> str:
    return " ".join(raw_text.split())[:max_chars]


def _fetch_or_create_profile(client, employee_id: str) -> tuple[dict, list[dict]]:
    errors = []
    try:
        response = (
            client.table("business_profiles")
            .select("*")
            .eq("employee_id", employee_id)
            .limit(1)
            .execute()
        )
        rows = response.data or []
        if rows:
            return rows[0], errors
    except Exception as exc:
        errors.append({"operation": "fetch_business_profile", **_db_error(exc)})

    profile = {"employee_id": employee_id, **_DEFAULT_PROFILE}
    try:
        client.table("business_profiles").upsert(
            profile,
            on_conflict="employee_id",
        ).execute()
    except Exception as exc:
        errors.append({"operation": "upsert_default_business_profile", **_db_error(exc)})
    return profile, errors


def _risk_assessment_payload(risk) -> dict:
    return {
        "level": risk.level,
        "final_risk_score": risk.final_risk_score,
        "severity_tier": risk.severity_tier,
        "automated_action": risk.automated_action,
        "categories": risk.categories,
        "total_entities_found": len(risk.findings),
        "co_occurrence_flags": risk.co_occurrence_flags,
    }


def _violation_type_for(category: str) -> str:
    if category == "PCI_DSS":
        return "CREDIT_CARD"
    if category == "TAX_ID":
        return "PII_OR_IDENTITY_NUMBER"
    if category == "FINANCE_CONFIDENTIAL":
        return "BUSINESS_CONFIDENTIAL_TERMS"
    return "SENSITIVE_DATA_EXPOSURE"


def _build_policy_violations(findings, real_to_placeholder: dict[str, str]) -> list[dict]:
    violations = []
    seen = set()
    for finding in findings:
        key = (finding.category, finding.text, finding.stage)
        if key in seen:
            continue
        seen.add(key)
        violations.append({
            "policy_category": finding.category,
            "violation_type": _violation_type_for(finding.category),
            "engine_source": finding.stage,
            "redacted_match": real_to_placeholder.get(finding.text, finding.category),
            "weight": _VIOLATION_WEIGHTS.get(finding.category, 0.0),
        })
    return violations


def process_prompt_intercept(employee_id: str, target_ai_tool: str, raw_text: str) -> dict:
    """Analyze an intercepted prompt, persist telemetry, and return extension payload."""
    scan_id = str(uuid4())
    db_errors = []
    client = None
    profile = {"employee_id": employee_id, **_DEFAULT_PROFILE}

    try:
        client = get_supabase_client()
        profile, profile_errors = _fetch_or_create_profile(client, employee_id)
        db_errors.extend(profile_errors)
    except Exception as exc:
        db_errors.append({"operation": "initialize_supabase", **_db_error(exc)})

    result = analyze(raw_text)
    session = SanitizationSession()
    sanitized = session.sanitize(raw_text, result.risk.findings)
    real_to_placeholder = {real: placeholder for placeholder, real in sanitized.mapping.items()}
    policy_violations = _build_policy_violations(result.risk.findings, real_to_placeholder)

    if client is not None:
        scan_log_inserted = False
        try:
            client.table("ai_scan_logs").insert({
                "scan_id": scan_id,
                "employee_id": employee_id,
                "target_ai_tool": target_ai_tool,
                "final_risk_score": result.risk.final_risk_score,
                "severity_tier": result.risk.severity_tier,
                "automated_action": result.risk.automated_action,
                "raw_prompt_preview": _prompt_preview(raw_text),
                "total_entities_found": len(result.risk.findings),
            }).execute()
            scan_log_inserted = True
        except Exception as exc:
            db_errors.append({"operation": "insert_ai_scan_log", **_db_error(exc)})

        violation_rows = [
            {"scan_id": scan_id, **violation}
            for violation in policy_violations
        ]
        if violation_rows and scan_log_inserted:
            try:
                client.table("policy_violations").insert(violation_rows).execute()
            except Exception as exc:
                db_errors.append({"operation": "insert_policy_violations", **_db_error(exc)})
        elif violation_rows:
            db_errors.append({
                "operation": "insert_policy_violations",
                "message": "skipped because ai_scan_logs insert did not complete",
                "type": "SkippedOperation",
            })

    return {
        "scan_id": scan_id,
        "employee_profile": {
            "employee_id": employee_id,
            "department": profile.get("department", "Finance"),
            "role_level": profile.get("role_level", "unknown"),
            "clearance_tier": profile.get("clearance_tier", "standard"),
            "historical_risk_avg": profile.get("historical_risk_avg", 0),
        },
        "target_ai_tool": target_ai_tool,
        "risk_assessment": _risk_assessment_payload(result.risk),
        "policy_violations": policy_violations,
        "sanitized_prompt": sanitized.sanitized_text,
        "db_errors": db_errors,
    }


def get_dashboard_metrics() -> dict:
    try:
        supabase = get_supabase_client()

        logs_res = supabase.table("ai_scan_logs").select("*").execute()
        violations_res = supabase.table("policy_violations").select("*").execute()

        logs = logs_res.data or []
        violations = violations_res.data or []

        employee_scores = defaultdict(float)
        tool_counts = Counter()

        for log in logs:
            employee_scores[log.get("employee_id")] += log.get("final_risk_score", 0)

            if log.get("automated_action") == "BLOCKED":
                tool_counts[log.get("target_ai_tool")] += 1

        top_employees = sorted(
            employee_scores.items(),
            key=lambda x: x[1],
            reverse=True,
        )[:5]
        top_employees = [
            {"employee_id": k, "total_risk_score": v}
            for k, v in top_employees
        ]
        top_tools = [
            {"tool": k, "blocked_count": v}
            for k, v in tool_counts.most_common(5)
        ]

        violation_counts = Counter([v.get("policy_category") for v in violations])
        violation_breakdown = [
            {"category": k, "count": v}
            for k, v in violation_counts.items()
        ]

        return {
            "top_risky_employees": top_employees,
            "top_unapproved_tools": top_tools,
            "policy_violations_breakdown": violation_breakdown,
        }

    except Exception as e:
        print(f"Dashboard Aggregation Error: {e}")
        return {"error": "Failed to aggregate dashboard metrics"}
