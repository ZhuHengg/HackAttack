"""Orchestrates the four detection stages + document-level pass into one
traceable result. Per Intro.md: "each of the four detection stages should
be traceable in the output... demoable step-by-step, not a black box."
"""
from dataclasses import dataclass, field

from detectors import doc_pass, entropy, llm_classifier, ner, regex_rules
from risk import Finding, RiskResult, aggregate
from taxonomy import CATEGORIES


@dataclass
class StageTrace:
    stage: str
    matches: list[dict] = field(default_factory=list)


@dataclass
class PipelineResult:
    text: str
    stage_trace: list[StageTrace]
    risk: RiskResult
    document_flag: dict


def _overlaps(a_start, a_end, b_start, b_end) -> bool:
    return not (a_end <= b_start or a_start >= b_end)


def _merge_stage_matches(regex_matches, ner_matches, entropy_matches) -> list[Finding]:
    """Regex wins over NER/entropy on overlap (higher precision, fixed shape).
    Then NER. Entropy fills in gaps only (weakest signal, catches unknown-shape secrets)."""
    findings: list[Finding] = []

    for m in regex_matches:
        findings.append(Finding(m.text, m.start, m.end, m.category, m.stage, m.confidence))

    for m in ner_matches:
        if any(_overlaps(m.start, m.end, f.start, f.end) for f in findings):
            continue
        findings.append(Finding(m.text, m.start, m.end, m.category, m.stage, m.confidence))

    for m in entropy_matches:
        if any(_overlaps(m.start, m.end, f.start, f.end) for f in findings):
            continue
        findings.append(Finding(m.text, m.start, m.end, m.category, m.stage, m.confidence))

    findings.sort(key=lambda f: f.start)
    return findings


def analyze(text: str, run_llm: bool = True, run_doc_pass: bool = True) -> PipelineResult:
    stage_trace: list[StageTrace] = []

    ner_matches, ner_context = ner.detect(text)
    stage_trace.append(StageTrace("ner", [
        {"text": m.text, "start": m.start, "end": m.end, "category": m.category, "confidence": m.confidence}
        for m in ner_matches
    ]))

    regex_matches = regex_rules.detect(text)
    stage_trace.append(StageTrace("regex", [
        {"text": m.text, "start": m.start, "end": m.end, "category": m.category, "confidence": m.confidence}
        for m in regex_matches
    ]))

    entropy_matches = entropy.detect(text)
    # entropy candidates that overlap an already-caught regex/NER span add no new info
    already = regex_matches + ner_matches
    entropy_matches = [
        m for m in entropy_matches
        if not any(_overlaps(m.start, m.end, a.start, a.end) for a in already)
    ]
    stage_trace.append(StageTrace("entropy", [
        {"text": m.text, "start": m.start, "end": m.end, "category": m.category, "confidence": m.confidence}
        for m in entropy_matches
    ]))

    findings = _merge_stage_matches(regex_matches, ner_matches, entropy_matches)

    llm_trace = []
    if run_llm and findings:
        span_texts = [f.text for f in findings]
        llm_results = llm_classifier.classify_spans(text, span_texts)
        by_text = {r["text"]: r for r in llm_results if "text" in r}
        kept: list[Finding] = []
        for f in findings:
            verdict = by_text.get(f.text)
            if verdict is None:
                kept.append(f)  # no LLM verdict available — keep, fail open
                continue
            category = verdict.get("category")
            if category in CATEGORIES:
                f.category = category
            llm_trace.append({
                "text": f.text, "confirmed": verdict.get("confirmed", True),
                "category": f.category, "risk": verdict.get("risk", "medium"),
                "reason": verdict.get("reason", ""),
            })
            if verdict.get("confirmed", True):
                kept.append(f)
        findings = kept
    stage_trace.append(StageTrace("llm_classifier", llm_trace))

    person_context = [
        Finding(m.text, m.start, m.end, m.category, m.stage, m.confidence)
        for m in ner_context
    ]
    risk_result = aggregate(findings, person_context=person_context)

    document_flag = {"flagged": False, "categories": [], "confidence": "low", "reason": "skipped"}
    if run_doc_pass:
        document_flag = doc_pass.analyze(text)

    return PipelineResult(text=text, stage_trace=stage_trace, risk=risk_result, document_flag=document_flag)
