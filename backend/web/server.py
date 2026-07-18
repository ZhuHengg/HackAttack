"""Flask app — full pipeline view. Paste text or upload a PDF, see the
4-stage trace, risk score, sanitized output, and (for PDF) before/after
page renders. Demo-only: the mapping is shown in the UI for visibility;
production usage keeps it internal per Intro.md."""
import base64
import os
import sys
import tempfile

from flask import Flask, jsonify, render_template, request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from detectors import llm_backend  # noqa: E402
from pdf_io import page_count, redact_and_reinsert, render_page_png, extract_text  # noqa: E402
from ocr_io import has_text_layer, sanitize_scanned_pdf  # noqa: E402
from pipeline import analyze  # noqa: E402
from sanitize import SanitizationSession  # noqa: E402

import fitz  # noqa: E402

app = Flask(__name__)
UPLOAD_DIR = tempfile.mkdtemp(prefix="aispm_pdf_")


def _trace_to_json(result):
    return {
        "stage_trace": [
            {"stage": s.stage, "matches": s.matches} for s in result.stage_trace
        ],
        "risk": {
            "level": result.risk.level,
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
        payload = {
            "stage_trace": [
                {"stage": "ocr", "matches": [
                    {"text": f.text, "category": f.category, "confidence": f.confidence}
                    for pr in ocr_result["per_page"] for f in pr["result"].risk.findings
                ]},
            ],
            "risk": {
                "level": _combine_risk_levels(ocr_result["all_findings"]),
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
