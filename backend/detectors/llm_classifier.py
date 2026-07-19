"""Stage 4 — LLM Classifier: semantic pass over what survives stages 1-3.

Per Intro.md stage 4: understands context pattern-matching can't ("our
production database password" is dangerous regardless of value strength).
Also the false-positive filter for the deterministic stages.

System prompt enumerates the full CFO category list from CLAUDE.md, not
just "flag sensitive stuff" — closes hardening gap 4 (see PDF-Workflow.md).
"""
import json

from . import llm_backend

_SYSTEM_PROMPT = """You are a financial data sensitivity classifier for a company's \
outbound AI guard. Given a short text passage and a list of candidate spans already \
flagged by earlier detectors (NER/regex/entropy), confirm or reject each span, and \
assign a risk contribution.

Judge sensitivity using this full category list, not just the obvious ones:
- Credentials & secrets (passwords, API keys, tokens)
- Banking details (account numbers, IBAN/SWIFT, routing numbers)
- Identity numbers (tax ID, SSN, company registration numbers)
- Invoice fields (vendor/customer identity, bank details on the invoice)
- Internal references (project codenames, internal hostnames/IPs)
- Customer PII inside financial documents
- Material non-public information (unreleased earnings, M&A targets, pending \
layoffs, pre-announcement pricing)
- Contract/deal terms (pricing, discount rates, exclusivity clauses)
- FINANCE_CONFIDENTIAL: business confidential pricing, margins, volume discounts, \
non-public customer rates, or negotiated commercial terms
- Internal financial model assumptions (forecasts, budget variance, margins)
- Privileged legal/audit communication
- Board-level strategy or non-public KPIs
- Payroll data (salary + bank + identity co-occurring for one person)
- Employee compensation data
- Tax structuring rationale (not just the ID, the strategic reasoning)
- Draft regulatory filings

For each candidate span, output whether it's a true positive, the best matching taxonomy \
category when one applies, its risk contribution (low/medium/high), and a one-phrase \
reason. Use FINANCE_CONFIDENTIAL for business-confidential pricing, margins, or \
volume-discount terms. Reject spans that are clearly not sensitive (e.g. a public \
company name mentioned generically, a placeholder example value). Respond ONLY with \
JSON: {"spans": [{"text": "...", "confirmed": true/false, "category": "...", \
"risk": "low|medium|high", "reason": "..."}]}"""


def classify_spans(text: str, candidate_spans: list[str]) -> list[dict]:
    """Confirm/reject candidate spans with context-aware risk. Fails open (keeps all
    candidates at medium risk) if the LLM call errors or returns unparseable output —
    detection should degrade gracefully, not silently drop findings."""
    if not candidate_spans:
        return []
    user = (
        f"Text:\n{text}\n\n"
        f"Candidate spans: {json.dumps(candidate_spans)}\n\n"
        "Classify each span per the instructions."
    )
    try:
        raw = llm_backend.classify(_SYSTEM_PROMPT, user)
        parsed = json.loads(_extract_json(raw))
        return parsed.get("spans", [])
    except Exception:
        return [
            {"text": s, "confirmed": True, "risk": "medium", "reason": "llm_unavailable_fail_open"}
            for s in candidate_spans
        ]


def _extract_json(raw: str) -> str:
    start = raw.find("{")
    end = raw.rfind("}")
    if start == -1 or end == -1:
        raise ValueError("no JSON object found in LLM response")
    return raw[start:end + 1]
