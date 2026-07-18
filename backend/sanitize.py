"""Phase 2 — masking/sanitization. Span -> type-aware placeholder, with a
reversible mapping. Same real value always maps to the same placeholder
within one session/document (Intro.md "Sanitization output format").

Amount/line-item preservation is invoice-specific behavior (hardening item
5, PDF-Workflow.md): numeric amounts stay intact only when document_type is
"invoice". If the document-level pass flags MNPI, that assumption doesn't
apply generally — this module only handles span-level placeholder swap;
the invoice-amount-exception is enforced by callers simply not passing
MONEY/DATE spans into `findings` for non-invoice documents.
"""
from dataclasses import dataclass, field

from risk import Finding
from taxonomy import placeholder


@dataclass
class SanitizeResult:
    sanitized_text: str
    mapping: dict[str, str]  # placeholder -> real value


class SanitizationSession:
    """Holds placeholder assignments so the same real value maps to the same
    placeholder across multiple calls (multi-page PDF, multi-turn text)."""

    def __init__(self):
        self._value_to_placeholder: dict[tuple[str, str], str] = {}
        self._counters: dict[str, int] = {}
        self.mapping: dict[str, str] = {}

    def _assign(self, category: str, value: str) -> str:
        key = (category, value)
        if key in self._value_to_placeholder:
            return self._value_to_placeholder[key]
        self._counters[category] = self._counters.get(category, 0) + 1
        ph = placeholder(category, self._counters[category])
        self._value_to_placeholder[key] = ph
        self.mapping[ph] = value
        return ph

    def sanitize(self, text: str, findings: list[Finding]) -> SanitizeResult:
        ordered = sorted(findings, key=lambda f: f.start)
        out = []
        cursor = 0
        for f in ordered:
            if f.start < cursor:
                continue  # overlapping finding already consumed
            out.append(text[cursor:f.start])
            out.append(self._assign(f.category, f.text))
            cursor = f.end
        out.append(text[cursor:])
        return SanitizeResult(sanitized_text="".join(out), mapping=dict(self.mapping))
