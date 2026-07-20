"""Service layer for Finance AISPM prompt interception and dashboard metrics."""
import base64
import binascii
from collections import Counter, defaultdict
from uuid import uuid4

import fitz

from backend.db import get_supabase_client
from ocr_io import has_text_layer, ocr_words, render_page_image, words_to_text
from pdf_io import extract_text
from pipeline import analyze
from sanitize import SanitizationSession

_VIOLATION_WEIGHTS = {
    "PCI_DSS": 50.0,
    "TAX_ID": 25.0,
    "FINANCE_CONFIDENTIAL": 38.5,
    "UNAPPROVED_TOOL": 100.0,
}

APPROVED_TOOLS = {
    "Finance": ["chatgpt-enterprise", "claude-pro"],
}


def _db_error(exc: Exception) -> dict:
    return {"message": str(exc), "type": exc.__class__.__name__}


def _prompt_preview(raw_text: str, max_chars: int = 300) -> str:
    return " ".join(raw_text.split())[:max_chars]


def _consequences_for(severity_tier: str) -> str | None:
    normalized = _normalize_severity_tier(severity_tier)
    if normalized == "MEDIUM":
        return "Sensitive data was detected and automatically redacted before sending."
    if normalized == "CRITICAL":
        return (
            "Sending this data violates corporate policies (e.g., PCI-DSS/Confidentiality) "
            "and could result in severe penalties or data breaches."
        )
    return None


def _normalize_severity_tier(severity_tier: str) -> str:
    normalized = severity_tier.upper()
    if normalized in ("SAFE", "MEDIUM", "CRITICAL"):
        return normalized
    if normalized.startswith("SAFE"):
        return "SAFE"
    if normalized.startswith("MEDIUM"):
        return "MEDIUM"
    return "CRITICAL"


def _severity_label(final_risk_score: float) -> str:
    if final_risk_score <= 30:
        return "Safe (Low Risk)"
    if final_risk_score <= 70:
        return "Medium (Medium Risk)"
    return "High/Critical (High Risk)"


def _extract_pdf_text(file_bytes: bytes) -> str:
    doc = fitz.open(stream=file_bytes, filetype="pdf")
    try:
        if has_text_layer(doc):
            text, _ = extract_text(doc)
            return text

        text_parts = []
        for page in doc:
            image = render_page_image(page)
            words = ocr_words(image)
            text, _ = words_to_text(words)
            text_parts.append(text)
        return "\n".join(text_parts)
    finally:
        doc.close()


def _extract_attachment_text(file_payload: dict) -> tuple[str | None, dict | None]:
    file_name = file_payload.get("name") or "attachment"
    encoded = file_payload.get("base64") or ""
    if "," in encoded and encoded.split(",", 1)[0].lower().endswith(";base64"):
        encoded = encoded.split(",", 1)[1]
    try:
        file_bytes = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as exc:
        return None, {"file": file_name, "error": f"invalid_base64: {exc}"}

    try:
        if file_name.lower().endswith(".pdf") or file_bytes.startswith(b"%PDF"):
            return _extract_pdf_text(file_bytes), None
        return file_bytes.decode("utf-8"), None
    except Exception as exc:
        return None, {"file": file_name, "error": f"unreadable_attachment: {exc}"}


def _combined_prompt_with_attachments(raw_text: str, files: list[dict] | None) -> tuple[str, list[dict]]:
    combined_parts = [raw_text]
    attachment_errors = []
    for file_payload in files or []:
        if not isinstance(file_payload, dict):
            attachment_errors.append({"file": "unknown", "error": "invalid_file_payload"})
            continue
        extracted_text, error = _extract_attachment_text(file_payload)
        if error:
            attachment_errors.append(error)
            continue
        file_name = file_payload.get("name") or "attachment"
        combined_parts.append(f"--- Attachment: {file_name} ---\n{extracted_text}")
    return "\n\n".join(combined_parts), attachment_errors


def _upsert_profile(client, employee_id: str, department: str) -> list[dict]:
    try:
        client.table("business_profiles").upsert(
            {
                "employee_id": employee_id,
                "department": department,
                "role_level": "unknown",
                "clearance_tier": "standard",
                "historical_risk_avg": 0,
            },
            on_conflict="employee_id",
        ).execute()
        return []
    except Exception as exc:
        return [{"operation": "upsert_business_profile", **_db_error(exc)}]


def _risk_assessment_payload(risk) -> dict:
    return {
        "level": risk.level,
        "final_risk_score": risk.final_risk_score,
        "risk_score": risk.final_risk_score,
        "severity_tier": _severity_label(risk.final_risk_score),
        "decision": risk.automated_action,
        "consequences": _consequences_for(risk.severity_tier),
        "categories": risk.categories,
        "total_entities_found": len(risk.findings),
        "co_occurrence_flags": risk.co_occurrence_flags,
    }


def _violation_type_for(category: str) -> str:
    if category == "UNAPPROVED_TOOL":
        return "UNAPPROVED_TOOL"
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


def _extension_policy_violations(violations: list[dict]) -> list[dict]:
    return [
        {
            "category": violation["policy_category"],
            "trigger_content": violation["violation_type"],
            "matched_text": violation["redacted_match"],
        }
        for violation in violations
    ]


def _is_tool_approved(department: str, target_ai_tool: str) -> bool:
    department_key = next(
        (key for key in APPROVED_TOOLS if key.lower() == department.lower()),
        department,
    )
    allowed_tools = APPROVED_TOOLS.get(department_key, [])
    return target_ai_tool in allowed_tools


def _fast_fail_risk_assessment() -> dict:
    return {
        "level": "high",
        "final_risk_score": 100,
        "risk_score": 100,
        "severity_tier": "High/Critical (High Risk)",
        "decision": "BLOCKED",
        "consequences": "This AI tool is not authorized for your department.",
        "categories": ["UNAPPROVED_TOOL"],
        "total_entities_found": 1,
        "co_occurrence_flags": [],
    }


def _log_scan_and_violations(
    client,
    scan_id: str,
    employee_id: str,
    target_ai_tool: str,
    final_risk_score: float,
    severity_tier: str,
    automated_action: str,
    raw_prompt_preview: str,
    total_entities_found: int,
    policy_violations: list[dict],
) -> list[dict]:
    db_errors = []
    scan_log_inserted = False
    try:
        client.table("ai_scan_logs").insert({
            "scan_id": scan_id,
            "employee_id": employee_id,
            "target_ai_tool": target_ai_tool,
            "final_risk_score": final_risk_score,
            "severity_tier": severity_tier,
            "automated_action": automated_action,
            "raw_prompt_preview": raw_prompt_preview,
            "total_entities_found": total_entities_found,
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
    return db_errors


def _unapproved_tool_payload(
    scan_id: str,
    target_ai_tool: str,
    sanitized_prompt: str,
) -> dict:
    violation = {
        "policy_category": "UNAPPROVED_TOOL",
        "violation_type": "Unapproved Tool",
        "engine_source": "authorization",
        "redacted_match": target_ai_tool,
        "weight": _VIOLATION_WEIGHTS["UNAPPROVED_TOOL"],
    }
    return {
        "scan_id": scan_id,
        "risk_assessment": _fast_fail_risk_assessment(),
        "policy_violations": _extension_policy_violations([violation]),
        "sanitized_prompt": sanitized_prompt,
    }


def process_prompt_intercept(
    employee_id: str,
    target_ai_tool: str,
    raw_text: str,
    department: str = "Finance",
    files: list[dict] | None = None,
) -> dict:
    """Analyze an intercepted prompt, persist telemetry, and return extension payload."""
    scan_id = str(uuid4())
    db_errors = []
    client = None
    department = department or "Finance"

    try:
        client = get_supabase_client()
        db_errors.extend(_upsert_profile(client, employee_id, department))
    except Exception as exc:
        db_errors.append({"operation": "initialize_supabase", **_db_error(exc)})

    if not _is_tool_approved(department, target_ai_tool):
        policy_violations = [{
            "policy_category": "UNAPPROVED_TOOL",
            "violation_type": "Unapproved Tool",
            "engine_source": "authorization",
            "redacted_match": target_ai_tool,
            "weight": _VIOLATION_WEIGHTS["UNAPPROVED_TOOL"],
        }]
        if client is not None:
            db_errors.extend(_log_scan_and_violations(
                client=client,
                scan_id=scan_id,
                employee_id=employee_id,
                target_ai_tool=target_ai_tool,
                final_risk_score=100,
                severity_tier="CRITICAL",
                automated_action="BLOCKED",
                raw_prompt_preview=_prompt_preview(raw_text),
                total_entities_found=1,
                policy_violations=policy_violations,
            ))
        for error in db_errors:
            print(f"AISPM Persistence Error: {error}")
        return _unapproved_tool_payload(scan_id, target_ai_tool, raw_text)

    combined_text, attachment_errors = _combined_prompt_with_attachments(raw_text, files)
    result = analyze(combined_text, department=department)
    session = SanitizationSession()
    sanitized = session.sanitize(combined_text, result.risk.findings)
    real_to_placeholder = {real: placeholder for placeholder, real in sanitized.mapping.items()}
    policy_violations = _build_policy_violations(result.risk.findings, real_to_placeholder)

    if client is not None:
        db_errors.extend(_log_scan_and_violations(
            client=client,
            scan_id=scan_id,
            employee_id=employee_id,
            target_ai_tool=target_ai_tool,
            final_risk_score=result.risk.final_risk_score,
            severity_tier=result.risk.severity_tier,
            automated_action=result.risk.automated_action,
            raw_prompt_preview=_prompt_preview(combined_text),
            total_entities_found=len(result.risk.findings),
            policy_violations=policy_violations,
        ))

    for error in attachment_errors:
        print(f"Attachment Extraction Error: {error}")
    for error in db_errors:
        print(f"AISPM Persistence Error: {error}")

    return {
        "scan_id": scan_id,
        "risk_assessment": _risk_assessment_payload(result.risk),
        "policy_violations": _extension_policy_violations(policy_violations),
        "sanitized_prompt": sanitized.sanitized_text,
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
