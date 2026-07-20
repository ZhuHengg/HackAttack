"""Flask app — full pipeline view and HITL PDF workflow.

The legacy text/PDF endpoints remain in place for compatibility while the new
HITL routes expose preview, preview-redaction, and final redacted PDF export.
"""
import base64
import hashlib
import json
import os
import sys
import tempfile
from datetime import datetime, timezone
from io import BytesIO
from time import perf_counter
from types import SimpleNamespace
from uuid import uuid4

from flask import Flask, jsonify, render_template, request, send_file

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT_DIR = os.path.dirname(BACKEND_DIR)
sys.path.insert(0, ROOT_DIR)
sys.path.insert(0, BACKEND_DIR)

from backend.compliance_engine import evaluate_compliance  # noqa: E402
from backend.services.aispm_service import get_dashboard_metrics, process_prompt_intercept, _consequences_for  # noqa: E402
from detectors import entropy, llm_backend, llm_classifier, ner, regex_rules  # noqa: E402
from pdf_io import PageText, page_count, redact_and_reinsert, render_page_png, extract_text  # noqa: E402
from ocr_io import has_text_layer, ocr_words, render_page_image, sanitize_scanned_pdf, words_to_text  # noqa: E402
from pipeline import analyze, _merge_stage_matches  # noqa: E402
from risk import Finding, aggregate, _score_to_severity_action  # noqa: E402
from sanitize import SanitizationSession  # noqa: E402
from policy_engine import evaluate_risk  # noqa: E402
from detectors import doc_pass  # noqa: E402

import fitz  # noqa: E402

app = Flask(__name__)
UPLOAD_DIR = tempfile.mkdtemp(prefix="aispm_pdf_")
AUDIT_DIR = os.path.join(ROOT_DIR, "audit")
PDF_ANALYSIS_CACHE: dict[str, dict] = {}

_CONCEPT_ALIASES = {
    "PASSWORD": "Credential",
    "API_KEY": "Credential",
    "ACCOUNT_NUMBER": "PII",
    "TAX_ID": "PII",
    "PERSON_NAME": "PII",
    "EMAIL": "PII",
    "PHONE_NUMBER": "PII",
}

_DETECTOR_LABELS = {
    "regex": "Regex Detector",
    "ner": "spaCy NER",
    "entropy": "Entropy Detector",
    "llm_classifier": "Business Context Engine",
    "business_context_engine": "Business Context Engine",
}


def _get_uploaded_pdf_file():
    return request.files.get("file") or request.files.get("pdf")


def _read_pdf_bytes(uploaded_file) -> bytes:
    pdf_bytes = uploaded_file.read()
    if not pdf_bytes:
        raise ValueError("empty_pdf_upload")
    return pdf_bytes


def _extract_pdf_text_and_pages(pdf_bytes: bytes) -> tuple[str, list[PageText]]:
    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    try:
        if has_text_layer(doc):
            return extract_text(doc)

        combined_parts: list[str] = []
        pages: list[PageText] = []
        offset = 0
        for index, page in enumerate(doc):
            image = render_page_image(page)
            words = ocr_words(image)
            text, _ = words_to_text(words)
            pages.append(PageText(page_index=index, text=text, offset=offset))
            combined_parts.append(text)
            offset += len(text)
        return "".join(combined_parts), pages
    finally:
        doc.close()


def _extract_pdf_text(pdf_bytes: bytes) -> str:
    text, _ = _extract_pdf_text_and_pages(pdf_bytes)
    return text


def _pdf_cache_key(pdf_bytes: bytes, department: str, run_llm: bool = True, run_doc_pass: bool = True) -> str:
    digest = hashlib.sha256(pdf_bytes).hexdigest()
    return f"{digest}:{department}:{int(run_llm)}:{int(run_doc_pass)}"


def _analysis_from_cache(pdf_bytes: bytes, department: str, run_llm: bool = True, run_doc_pass: bool = True) -> dict:
    cache_key = _pdf_cache_key(pdf_bytes, department, run_llm, run_doc_pass)
    if cache_key not in PDF_ANALYSIS_CACHE:
        PDF_ANALYSIS_CACHE[cache_key] = _run_hitl_pdf_analysis(
            pdf_bytes,
            department,
            run_llm=run_llm,
            run_doc_pass=run_doc_pass,
        )
    return PDF_ANALYSIS_CACHE[cache_key]


def _normalize_redact_item(item, index: int) -> dict:
    if isinstance(item, str):
        return {"text": item, "category": "USER_SELECTED", "placeholder": f"REDACTED_{index}"}
    if isinstance(item, dict):
        text = item.get("text") or item.get("matched_text") or item.get("redacted_match") or item.get("value") or ""
        category = item.get("category") or item.get("policy_category") or item.get("concept") or "USER_SELECTED"
        normalized = {
            "text": text if isinstance(text, str) else "",
            "category": category if isinstance(category, str) else "USER_SELECTED",
            "placeholder": item.get("placeholder") if isinstance(item.get("placeholder"), str) else f"REDACTED_{index}",
        }
        if "is_mandatory" in item:
            normalized["is_mandatory"] = bool(item.get("is_mandatory"))
        return normalized
    return {"text": "", "category": "USER_SELECTED", "placeholder": f"REDACTED_{index}"}


def _parse_redact_list(raw_redact_list) -> list[dict]:
    if raw_redact_list in (None, "", []):
        return []
    if isinstance(raw_redact_list, str):
        try:
            raw_redact_list = json.loads(raw_redact_list)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid_redact_list: {exc}") from exc
    if not isinstance(raw_redact_list, list):
        raise ValueError("redact_list must be an array")
    return [_normalize_redact_item(item, index + 1) for index, item in enumerate(raw_redact_list)]


def _build_findings_for_redaction(pdf_bytes: bytes, redact_list: list[dict]) -> tuple[list[Finding], dict[str, str]]:
    combined_text, pages = _extract_pdf_text_and_pages(pdf_bytes)
    findings: list[Finding] = []
    mapping_lookup: dict[str, str] = {}
    search_cursor = 0

    for item in redact_list:
        text = item.get("text", "")
        if not text:
            continue
        start = combined_text.find(text, search_cursor)
        if start == -1:
            start = combined_text.find(text)
        if start == -1:
            continue
        end = start + len(text)
        findings.append(
            Finding(
                text=text,
                start=start,
                end=end,
                category=item.get("category", "USER_SELECTED"),
                stage="user_selected",
                confidence=1.0,
            )
        )
        mapping_lookup[text] = item.get("placeholder", f"REDACTED_{len(mapping_lookup) + 1}")
        search_cursor = end

    return findings, mapping_lookup


def _apply_redactions_in_memory(pdf_bytes: bytes, redact_list: list[dict]) -> bytes:
    findings, mapping_lookup = _build_findings_for_redaction(pdf_bytes, redact_list)
    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    try:
        _, pages = _extract_pdf_text_and_pages(pdf_bytes)
        redact_and_reinsert(doc, pages, findings, mapping_lookup)
        return doc.tobytes(deflate=True, garbage=4)
    finally:
        doc.close()


def _build_compliance_result(department: str, analysis_result) -> tuple[dict, list[dict]]:
    policy_result = {
        "department": department,
        "final_score": analysis_result.risk.final_risk_score,
        "violations": analysis_result.risk.violations,
    }
    compliance_findings = evaluate_compliance(analysis_result.risk.findings, policy_result)
    return policy_result, compliance_findings


def _concept_for_finding(finding) -> str:
    return _CONCEPT_ALIASES.get(finding.category, finding.category)


def _concept_dict(concept: str, detected_by: str, text: str | None = None) -> dict:
    return {
        "category": concept,
        "text": text or concept,
        "detected_by": detected_by,
    }


def _dedupe_concepts(concepts: list[dict]) -> list[dict]:
    seen = set()
    deduped = []
    for concept in concepts:
        key = (concept.get("category"), concept.get("text"), concept.get("detected_by"))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(concept)
    return deduped


def _detector_attribution(stage_trace: list[dict], business_context_output: list[dict]) -> dict:
    attribution: dict[str, list[dict]] = {}
    for stage in stage_trace:
        detector = _DETECTOR_LABELS.get(stage.get("stage"), stage.get("stage", "Unknown Detector"))
        items = attribution.setdefault(detector, [])
        for match in stage.get("matches", []):
            if isinstance(match, dict):
                items.append({
                    "text": match.get("text") or match.get("category") or "",
                    "category": match.get("category") or match.get("concept") or "",
                })
    if business_context_output:
        attribution["Business Context Engine"] = [
            {"text": item.get("text", ""), "category": item.get("category", "")}
            for item in business_context_output
        ]
    return attribution


def _policy_trace(violations: list[dict]) -> list[dict]:
    trace = []
    for violation in violations:
        if not isinstance(violation, dict):
            continue
        trace.append({
            "text": violation.get("text") or violation.get("concept") or "",
            "category": violation.get("category") or violation.get("concept") or "",
            "detected_by": violation.get("detected_by", "Unknown Detector"),
            "policy_source": violation.get("policy_source") or violation.get("policy") or "Unknown Policy",
            "policy_weight": violation.get("policy_weight", violation.get("weight", 0)),
            "mandatory": bool(violation.get("mandatory", False)),
            "reason": violation.get("reason", ""),
            "decision": violation.get("decision", "Optional"),
        })
    return trace


def _audit_trail(
    department: str,
    analysis_result,
    compliance_findings: list[dict],
    user_selected_redactions: list[dict],
    telemetry: dict | None = None,
    business_context: list[dict] | None = None,
    policy_trace: list[dict] | None = None,
    document_name: str = "",
) -> dict:
    mandatory_redactions = [finding for finding in compliance_findings if finding.get("is_mandatory")]
    optional_redactions = [finding for finding in compliance_findings if not finding.get("is_mandatory")]
    return {
        "audit_id": uuid4().hex,
        "document_name": document_name,
        "department": department,
        "risk_score": analysis_result.risk.final_risk_score,
        "severity": analysis_result.risk.severity_tier,
        "decision": analysis_result.risk.automated_action,
        "business_context": business_context or [],
        "policy_trace": policy_trace or _policy_trace(analysis_result.risk.violations),
        "mandatory_redactions": mandatory_redactions,
        "optional_redactions": optional_redactions,
        "user_selected_redactions": user_selected_redactions,
        "telemetry": telemetry or {},
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def _pdf_response(pdf_bytes: bytes, filename: str, *, as_attachment: bool, audit_id: str | None = None):
    response = send_file(
        BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=as_attachment,
        download_name=filename,
    )
    if audit_id is not None:
        response.headers["X-Audit-ID"] = audit_id
    return response


def _write_audit_log(audit_log: dict) -> str:
    os.makedirs(AUDIT_DIR, exist_ok=True)
    audit_id = audit_log.get("audit_id") or uuid4().hex
    audit_log["audit_id"] = audit_id
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    filename = f"{timestamp}_{audit_id[:8]}.json"
    path = os.path.join(AUDIT_DIR, filename)
    with open(path, "w", encoding="utf-8") as file_handle:
        json.dump(audit_log, file_handle, indent=2, ensure_ascii=False)
    return audit_id


def _run_hitl_analysis(text: str, department: str, run_llm: bool = True, run_doc_pass: bool = True):
    latency_start = perf_counter()

    regex_start = perf_counter()
    regex_matches = regex_rules.detect(text)
    regex_ms = (perf_counter() - regex_start) * 1000

    ner_start = perf_counter()
    ner_matches, ner_context = ner.detect(text)
    ner_ms = (perf_counter() - ner_start) * 1000

    entropy_start = perf_counter()
    entropy_matches = entropy.detect(text)
    entropy_matches = [
        match for match in entropy_matches
        if not any(not (match.end <= other.start or match.start >= other.end) for other in regex_matches + ner_matches)
    ]
    entropy_ms = (perf_counter() - entropy_start) * 1000

    business_context_start = perf_counter()
    if run_llm:
        business_context_result = llm_classifier.classify_spans_with_metadata(text)
        business_context_categories = business_context_result.get("categories", [])
        llm_status = {
            "llm_status": business_context_result.get("llm_status", "success"),
            "llm_reason": business_context_result.get("llm_reason"),
            "backend": business_context_result.get("backend"),
        }
    else:
        business_context_categories = []
        llm_status = {"llm_status": "skipped", "llm_reason": "fast_mode", "backend": llm_backend.active_backend()}
    business_context_output = [
        _concept_dict(category, "Business Context Engine")
        for category in business_context_categories
    ]
    business_context_ms = (perf_counter() - business_context_start) * 1000

    findings = _merge_stage_matches(regex_matches, ner_matches, entropy_matches)
    deterministic_concepts = [
        _concept_dict(_concept_for_finding(finding), _DETECTOR_LABELS.get(finding.stage, finding.stage), finding.text)
        for finding in findings
    ]
    concepts = _dedupe_concepts([*deterministic_concepts, *business_context_output])

    policy_start = perf_counter()
    policy_result = evaluate_risk(department, concepts)
    policy_ms = (perf_counter() - policy_start) * 1000

    compliance_start = perf_counter()
    compliance_findings = evaluate_compliance(findings, {"department": department, **policy_result})
    compliance_ms = (perf_counter() - compliance_start) * 1000

    document_flag = doc_pass.analyze(text) if run_doc_pass else {"flagged": False, "categories": [], "confidence": "low", "reason": "skipped"}

    person_context = [Finding(m.text, m.start, m.end, m.category, m.stage, m.confidence) for m in ner_context]
    risk_result = aggregate(findings, policy_result=policy_result, person_context=person_context)

    total_ms = (perf_counter() - latency_start) * 1000
    latencies = {
        "pdf_text_extraction_ms": 0.0,
        "regex_ms": round(regex_ms, 2),
        "regex_detector_ms": round(regex_ms, 2),
        "ner_ms": round(ner_ms, 2),
        "spacy_ner_ms": round(ner_ms, 2),
        "entropy_ms": round(entropy_ms, 2),
        "business_context_ms": round(business_context_ms, 2),
        "business_context_engine_ms": round(business_context_ms, 2),
        "policy_engine_ms": round(policy_ms, 2),
        "compliance_ms": round(compliance_ms, 2),
        "compliance_engine_ms": round(compliance_ms, 2),
        "pdf_redaction_ms": 0.0,
        "total_ms": round(total_ms, 2),
        "total_request_ms": round(total_ms, 2),
    }
    document_stats = {
        "pages": 0,
        "findings_count": len(compliance_findings),
        "mandatory_findings": len([finding for finding in compliance_findings if finding.get("is_mandatory")]),
        "optional_findings": len([finding for finding in compliance_findings if not finding.get("is_mandatory")]),
    }
    stage_trace = [
        {"stage": "regex", "matches": [{"text": m.text, "start": m.start, "end": m.end, "category": m.category, "confidence": m.confidence} for m in regex_matches]},
        {"stage": "ner", "matches": [{"text": m.text, "start": m.start, "end": m.end, "category": m.category, "confidence": m.confidence} for m in ner_matches]},
        {"stage": "entropy", "matches": [{"text": m.text, "start": m.start, "end": m.end, "category": m.category, "confidence": m.confidence} for m in entropy_matches]},
        {"stage": "business_context_engine", "matches": business_context_output, **llm_status},
    ]
    detector_attribution = _detector_attribution(stage_trace, business_context_output)
    policy_trace = _policy_trace(risk_result.violations)
    return {
        "result": SimpleNamespace(text=text, stage_trace=stage_trace, risk=risk_result, document_flag=document_flag),
        "stage_trace": stage_trace,
        "risk": risk_result,
        "latencies": latencies,
        "document_stats": document_stats,
        "business_context_output": business_context_output,
        "policy_result": policy_result,
        "policy_trace": policy_trace,
        "detector_attribution": detector_attribution,
        "llm_status": llm_status,
        "compliance_findings": compliance_findings,
        "document_flag": document_flag,
    }


def _run_hitl_pdf_analysis(pdf_bytes: bytes, department: str, run_llm: bool = True, run_doc_pass: bool = True):
    extract_start = perf_counter()
    text, pages = _extract_pdf_text_and_pages(pdf_bytes)
    extract_ms = (perf_counter() - extract_start) * 1000
    analysis = _run_hitl_analysis(text, department, run_llm=run_llm, run_doc_pass=run_doc_pass)
    latencies = analysis["latencies"]
    document_stats = analysis["document_stats"]
    latencies["pdf_extract_ms"] = round(extract_ms, 2)
    latencies["pdf_text_extraction_ms"] = round(extract_ms, 2)
    total_request_ms = extract_ms + latencies.get("total_ms", 0)
    latencies["total_ms"] = round(total_request_ms, 2)
    latencies["total_request_ms"] = round(total_request_ms, 2)
    document_stats["pages"] = len(pages)
    document_stats["findings_count"] = len(analysis["compliance_findings"])
    document_stats["mandatory_findings"] = len([finding for finding in analysis["compliance_findings"] if finding.get("is_mandatory")])
    document_stats["optional_findings"] = len([finding for finding in analysis["compliance_findings"] if not finding.get("is_mandatory")])
    analysis["text"] = text
    analysis["pages"] = pages
    return analysis


def _build_audit_log(
    *,
    timestamp: str,
    department: str,
    target_ai_tool: str,
    analysis_result,
    compliance_findings: list[dict],
    user_selected_redactions: list[dict],
    telemetry: dict | None = None,
    business_context: list[dict] | None = None,
    policy_trace: list[dict] | None = None,
    document_name: str = "",
) -> dict:
    mandatory_redactions = [finding for finding in compliance_findings if finding.get("is_mandatory")]
    optional_redactions = [finding for finding in compliance_findings if not finding.get("is_mandatory")]
    return {
        "audit_id": uuid4().hex,
        "timestamp": timestamp,
        "document_name": document_name,
        "department": department,
        "target_ai_tool": target_ai_tool,
        "risk_score": analysis_result.risk.final_risk_score,
        "severity": analysis_result.risk.severity_tier,
        "decision": analysis_result.risk.automated_action,
        "business_context": business_context or [],
        "policy_trace": policy_trace or _policy_trace(analysis_result.risk.violations),
        "mandatory_redactions": mandatory_redactions,
        "optional_redactions": optional_redactions,
        "user_selected_redactions": user_selected_redactions,
        "telemetry": telemetry or {},
    }


def _trace_to_json(result):
    return {
        "stage_trace": [
            {"stage": s.stage, "matches": s.matches} for s in result.stage_trace
        ],
        "risk": {
            "level": result.risk.level,
            "final_risk_score": result.risk.final_risk_score,
            "severity_tier": result.risk.severity_tier,
            "automated_action": result.risk.automated_action,
            "categories": result.risk.categories,
            "co_occurrence_flags": result.risk.co_occurrence_flags,
            "findings": [
                {
                    "text": f.text, "start": f.start, "end": f.end,
                    "category": f.category, "stage": f.stage,
                    "confidence": f.confidence, "risk": f.risk,
                }
                for f in result.risk.findings
            ],
        },
        "document_flag": result.document_flag,
    }


@app.route("/")
def index():
    return render_template("index.html", backend=llm_backend.active_backend())


@app.route("/analyze", methods=["POST"])
def analyze_text():
    data = request.get_json(force=True)
    text = data.get("text", "")
    if not text.strip():
        return jsonify({"error": "empty text"}), 400
    fast_mode = bool(data.get("fast_mode", False))

    result = analyze(text, run_llm=not fast_mode, run_doc_pass=not fast_mode)
    session = SanitizationSession()
    sanitize_result = session.sanitize(text, result.risk.findings)

    payload = _trace_to_json(result)
    payload["sanitized_text"] = sanitize_result.sanitized_text
    payload["mapping"] = sanitize_result.mapping
    payload["llm_backend"] = llm_backend.active_backend()
    return jsonify(payload)


@app.route("/api/v1/scan-prompt", methods=["POST"])
def scan_prompt():
    data = request.get_json(silent=True) or {}
    employee_id = data.get("employee_id")
    target_ai_tool = data.get("target_ai_tool")
    raw_prompt = data.get("raw_prompt")
    department = data.get("department") or "Finance"
    files = data.get("files") or []

    missing = [
        field for field, value in (
            ("employee_id", employee_id),
            ("target_ai_tool", target_ai_tool),
            ("raw_prompt", raw_prompt),
        )
        if not value
    ]
    if missing:
        return jsonify({"error": "missing_required_fields", "fields": missing}), 400
    if not isinstance(files, list):
        return jsonify({"error": "invalid_files_payload", "message": "files must be an array"}), 400

    try:
        payload = process_prompt_intercept(
            employee_id=employee_id,
            target_ai_tool=target_ai_tool,
            raw_text=raw_prompt,
            department=department,
            files=files,
        )
    except Exception as exc:
        return jsonify({
            "error": "scan_prompt_failed",
            "message": str(exc),
            "type": exc.__class__.__name__,
        }), 500
    return jsonify(payload)


@app.route("/api/v1/scan-prompt-web", methods=["POST"])
def scan_prompt_web():
    data = request.get_json(silent=True) or {}
    raw_prompt = data.get("raw_prompt", "")
    department = data.get("department") or "Finance"
    fast_mode = bool(data.get("fast_mode", False))
    target_ai_tool = data.get("target_ai_tool") or "Prompt Scanner"

    if not raw_prompt.strip():
        return jsonify({"error": "empty text"}), 400

    try:
        analysis = _run_hitl_analysis(raw_prompt, department, run_llm=not fast_mode, run_doc_pass=not fast_mode)
        result = analysis["result"]
        session = SanitizationSession()
        sanitized = session.sanitize(raw_prompt, result.risk.findings)
        audit_log = _build_audit_log(
            timestamp=datetime.now(timezone.utc).isoformat(),
            department=department,
            target_ai_tool=target_ai_tool,
            analysis_result=result,
            compliance_findings=analysis["compliance_findings"],
            user_selected_redactions=[],
            telemetry=analysis["latencies"],
            business_context=analysis["business_context_output"],
            policy_trace=analysis["policy_trace"],
            document_name="Prompt",
        )
        audit_id = _write_audit_log(audit_log)
        payload = {
            "stage_trace": analysis["stage_trace"],
            "risk": {
                "level": result.risk.level,
                "final_risk_score": result.risk.final_risk_score,
                "risk_score": result.risk.final_risk_score,
                "severity_tier": result.risk.severity_tier,
                "decision": result.risk.automated_action,
                "consequences": _consequences_for(result.risk.severity_tier),
                "categories": result.risk.categories,
                "total_entities_found": len(result.risk.findings),
                "co_occurrence_flags": result.risk.co_occurrence_flags,
                "findings": [
                    {
                        "text": f.text,
                        "start": f.start,
                        "end": f.end,
                        "category": f.category,
                        "stage": f.stage,
                        "confidence": f.confidence,
                        "risk": f.risk,
                    }
                    for f in result.risk.findings
                ],
                "violations": result.risk.violations,
            },
            "document_flag": analysis["document_flag"],
            "sanitized_text": sanitized.sanitized_text,
            "mapping": sanitized.mapping,
            "policy_violations": [
                {
                    "category": violation.get("concept"),
                    "trigger_content": violation.get("policy"),
                    "matched_text": violation.get("concept"),
                    "weight": violation.get("weight", 0),
                }
                for violation in result.risk.violations
                if isinstance(violation, dict)
            ],
            "business_context_output": analysis["business_context_output"],
            "detector_attribution": analysis["detector_attribution"],
            "policy_trace": analysis["policy_trace"],
            "policy_match_trace": result.risk.violations,
            "latencies": analysis["latencies"],
            "telemetry": analysis["latencies"],
            "document_stats": analysis["document_stats"],
            "audit_id": audit_id,
            "llm_backend": llm_backend.active_backend(),
            **analysis["llm_status"],
        }
    except Exception as exc:
        return jsonify({
            "error": "scan_prompt_failed",
            "message": str(exc),
            "type": exc.__class__.__name__,
        }), 500
    response = jsonify(payload)
    response.headers["X-Audit-ID"] = audit_id
    return response


@app.route("/api/v1/scan-pdf-preview", methods=["POST"])
def scan_pdf_preview():
    uploaded_file = _get_uploaded_pdf_file()
    if uploaded_file is None:
        return jsonify({"error": "no file uploaded"}), 400

    department = request.form.get("department") or request.values.get("department") or "Finance"

    try:
        pdf_bytes = _read_pdf_bytes(uploaded_file)
        analysis = _analysis_from_cache(pdf_bytes, department)
        analysis_result = analysis["result"]
        audit_trail = _audit_trail(
            department,
            analysis_result,
            analysis["compliance_findings"],
            [],
            telemetry=analysis["latencies"],
            business_context=analysis["business_context_output"],
            policy_trace=analysis["policy_trace"],
            document_name=uploaded_file.filename or "",
        )
        audit_id = _write_audit_log(audit_trail)
    except Exception as exc:
        return jsonify({
            "error": "scan_pdf_preview_failed",
            "message": str(exc),
            "type": exc.__class__.__name__,
        }), 500

    payload = {
        "risk_score": analysis_result.risk.final_risk_score,
        "severity_tier": analysis_result.risk.severity_tier,
        "decision": analysis_result.risk.automated_action,
        "findings": analysis["compliance_findings"],
        "audit_trail": audit_trail,
        "audit_id": audit_id,
        "latencies": analysis["latencies"],
        "telemetry": analysis["latencies"],
        "document_stats": analysis["document_stats"],
        "business_context_output": analysis["business_context_output"],
        "detector_attribution": analysis["detector_attribution"],
        "policy_trace": analysis["policy_trace"],
        "policy_match_trace": analysis_result.risk.violations,
        "stage_trace": analysis["stage_trace"],
        "document_flag": analysis["document_flag"],
        **analysis["llm_status"],
    }
    response = jsonify(payload)
    response.headers["X-Audit-ID"] = audit_id
    return response


@app.route("/api/v1/preview-redacted-pdf", methods=["POST"])
def preview_redacted_pdf():
    uploaded_file = _get_uploaded_pdf_file()
    if uploaded_file is None:
        return jsonify({"error": "no file uploaded"}), 400

    department = request.form.get("department") or request.values.get("department") or "Finance"
    raw_redact_list = request.form.get("redact_list") or request.values.get("redact_list")

    try:
        redact_list = _parse_redact_list(raw_redact_list)
        pdf_bytes = _read_pdf_bytes(uploaded_file)
        analysis = _analysis_from_cache(pdf_bytes, department)
        redaction_start = perf_counter()
        preview_bytes = _apply_redactions_in_memory(pdf_bytes, redact_list)
        telemetry = dict(analysis["latencies"])
        telemetry["pdf_redaction_ms"] = round((perf_counter() - redaction_start) * 1000, 2)
        audit_trail = _audit_trail(
            department,
            analysis["result"],
            analysis["compliance_findings"],
            redact_list,
            telemetry=telemetry,
            business_context=analysis["business_context_output"],
            policy_trace=analysis["policy_trace"],
            document_name=uploaded_file.filename or "",
        )
        audit_id = _write_audit_log(audit_trail)
    except Exception as exc:
        return jsonify({
            "error": "preview_redacted_pdf_failed",
            "message": str(exc),
            "type": exc.__class__.__name__,
        }), 500

    return _pdf_response(
        preview_bytes,
        "preview-redacted.pdf",
        as_attachment=False,
        audit_id=audit_id,
    )


@app.route("/api/v1/generate-redacted-pdf", methods=["POST"])
def generate_redacted_pdf():
    uploaded_file = _get_uploaded_pdf_file()
    if uploaded_file is None:
        return jsonify({"error": "no file uploaded"}), 400

    department = request.form.get("department") or request.values.get("department") or "Finance"
    raw_redact_list = request.form.get("redact_list") or request.values.get("redact_list")

    try:
        redact_list = _parse_redact_list(raw_redact_list)
        pdf_bytes = _read_pdf_bytes(uploaded_file)
        analysis = _analysis_from_cache(pdf_bytes, department)
        analysis_result = analysis["result"]
        redaction_start = perf_counter()
        final_bytes = _apply_redactions_in_memory(pdf_bytes, redact_list)
        telemetry = dict(analysis["latencies"])
        telemetry["pdf_redaction_ms"] = round((perf_counter() - redaction_start) * 1000, 2)
        audit_trail = _audit_trail(
            department,
            analysis_result,
            analysis["compliance_findings"],
            redact_list,
            telemetry=telemetry,
            business_context=analysis["business_context_output"],
            policy_trace=analysis["policy_trace"],
            document_name=uploaded_file.filename or "",
        )
        audit_log = _build_audit_log(
            timestamp=datetime.now(timezone.utc).isoformat(),
            department=department,
            target_ai_tool="Document Scanner",
            analysis_result=analysis_result,
            compliance_findings=analysis["compliance_findings"],
            user_selected_redactions=redact_list,
            telemetry=telemetry,
            business_context=analysis["business_context_output"],
            policy_trace=analysis["policy_trace"],
            document_name=uploaded_file.filename or "",
        )
        audit_id = _write_audit_log(audit_log)
    except Exception as exc:
        return jsonify({
            "error": "generate_redacted_pdf_failed",
            "message": str(exc),
            "type": exc.__class__.__name__,
        }), 500

    return _pdf_response(
        final_bytes,
        "redacted.pdf",
        as_attachment=True,
        audit_id=audit_id,
    )


@app.route("/api/v1/dashboard/rankings", methods=["GET"])
def dashboard_rankings():
    metrics = get_dashboard_metrics()
    if "error" in metrics:
        return jsonify(metrics), 500
    return jsonify(metrics), 200


@app.route("/analyze-pdf", methods=["POST"])
def analyze_pdf():
    if "file" not in request.files:
        return jsonify({"error": "no file uploaded"}), 400
    upload = request.files["file"]
    fast_mode = request.form.get("fast_mode", "false").lower() == "true"
    input_path = os.path.join(UPLOAD_DIR, "input.pdf")
    output_path = os.path.join(UPLOAD_DIR, "output.pdf")
    upload.save(input_path)

    doc = fitz.open(input_path)
    text_based = has_text_layer(doc)
    doc.close()

    if text_based:
        # Path A — text-layer PDF, extract + redact/reinsert in place.
        doc = fitz.open(input_path)
        combined_text, pages = extract_text(doc)
        doc.close()

        result = analyze(combined_text, run_llm=not fast_mode, run_doc_pass=not fast_mode)
        session = SanitizationSession()
        sanitize_result = session.sanitize(combined_text, result.risk.findings)

        value_to_placeholder = {v: k for k, v in sanitize_result.mapping.items()}
        doc = fitz.open(input_path)
        _, pages = extract_text(doc)
        redact_and_reinsert(doc, pages, result.risk.findings, value_to_placeholder)
        doc.save(output_path)
        doc.close()

        payload = _trace_to_json(result)
        payload["sanitized_text"] = sanitize_result.sanitized_text
        payload["mapping"] = sanitize_result.mapping
        payload["path"] = "A (text-layer)"
    else:
        # Path B — scanned/image PDF, OCR fallback. Stretch path, documented
        # limitations in PDF-Workflow.md: no font matching, table/column OCR
        # order can be unreliable, image-only output.
        session = SanitizationSession()
        ocr_result = sanitize_scanned_pdf(
            input_path, output_path,
            pipeline_analyze=lambda text, **kw: analyze(text, run_llm=not fast_mode, **kw),
            sanitize_session=session,
        )
        # doc_pass runs once over the combined OCR'd text across all pages
        # (skipped per-page in ocr_io to avoid one LLM call per page).
        from detectors import doc_pass as doc_pass_module
        document_flag = (
            doc_pass_module.analyze(ocr_result["combined_text"])
            if not fast_mode else
            {"flagged": False, "categories": [], "confidence": "low", "reason": "skipped"}
        )

        # Per-page stage traces exist inside ocr_result["per_page"][i]["result"]
        # but aren't flattened here — Path B's per-span trace is less relevant
        # to the demo than the OCR->redact round trip itself; the findings
        # list below still carries each span's originating stage.
        final_risk_score = min(
            100.0,
            sum(pr["result"].risk.final_risk_score for pr in ocr_result["per_page"]),
        )
        severity_tier, automated_action = _score_to_severity_action(final_risk_score)
        payload = {
            "stage_trace": [
                {"stage": "ocr", "matches": [
                    {"text": f.text, "category": f.category, "confidence": f.confidence}
                    for pr in ocr_result["per_page"] for f in pr["result"].risk.findings
                ]},
            ],
            "risk": {
                "level": _combine_risk_levels(ocr_result["all_findings"]),
                "final_risk_score": final_risk_score,
                "severity_tier": severity_tier,
                "automated_action": automated_action,
                "categories": sorted({f.category for f in ocr_result["all_findings"]}),
                "co_occurrence_flags": [],
                "findings": [
                    {"text": f.text, "start": f.start, "end": f.end, "category": f.category,
                     "stage": f.stage, "confidence": f.confidence, "risk": f.risk}
                    for f in ocr_result["all_findings"]
                ],
            },
            "document_flag": document_flag,
            "sanitized_text": "\n".join(pr["sanitized"].sanitized_text for pr in ocr_result["per_page"]),
            "mapping": ocr_result["mapping"],
            "path": "B (OCR fallback)",
        }

    before_png = render_page_png(input_path, 0)
    after_png = render_page_png(output_path, 0)

    payload["llm_backend"] = llm_backend.active_backend()
    payload["page_count"] = page_count(input_path)
    payload["before_png_b64"] = base64.b64encode(before_png).decode()
    payload["after_png_b64"] = base64.b64encode(after_png).decode()
    return jsonify(payload)


def _combine_risk_levels(findings) -> str:
    if not findings:
        return "low"
    rank = {"low": 0, "medium": 1, "high": 2}
    return max((f.risk for f in findings), key=lambda r: rank.get(r, 0))


if __name__ == "__main__":
    app.run(debug=True, port=5000)
