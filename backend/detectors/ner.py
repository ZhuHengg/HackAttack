"""Stage 1 — NER: candidate entities (person, org, location, money, date).

Per Intro.md stage 1: first pass at "what kind of thing is this". PERSON/ORG
map straight to PERSON_NAME/ORG_NAME. GPE/LOC (locations) map to ADDRESS.
MONEY/DATE are surfaced as context only — not redacted by default, since
invoice amounts/dates must stay intact for the output to remain usable.
"""
from dataclasses import dataclass

_nlp = None


@dataclass
class Match:
    text: str
    start: int
    end: int
    category: str
    stage: str = "ner"
    confidence: float = 0.75


_LABEL_MAP = {
    "PERSON": "PERSON_NAME",
    "ORG": "ORG_NAME",
    "GPE": "ADDRESS",
    "LOC": "ADDRESS",
    "FAC": "ADDRESS",
}

# Surfaced for context (e.g. co-occurrence / doc-pass reasoning) but not
# redacted on their own — see risk.py co-occurrence logic and Intro.md's
# "amounts and line-item structure stay intact" rule.
_CONTEXT_ONLY_LABELS = {"MONEY", "DATE"}


def _get_nlp():
    global _nlp
    if _nlp is None:
        import spacy
        try:
            _nlp = spacy.load("en_core_web_sm")
        except OSError as e:
            raise RuntimeError(
                "spaCy model 'en_core_web_sm' not found. Run: "
                "python -m spacy download en_core_web_sm"
            ) from e
    return _nlp


import re

_DATE_RANGE_JUNK = re.compile(r"^\d{1,2}/\d{1,2}/\d{2,4}\s*-\s*\d{1,2}/\d{1,2}/\d{2,4}$")
_BOILERPLATE_JUNK = re.compile(r"\b(generated|powered by|invoice|page \d)\b", re.I)


def _is_obvious_ner_junk(ent_text: str) -> bool:
    """spaCy's small model reliably mislabels a couple of shapes as ORG on
    document headers/footers (date ranges, 'PDF Generated' boilerplate).
    Filter the obvious structural cases here; anything subtler is left for
    the LLM Classifier stage's false-positive filter (Intro.md stage 4)."""
    stripped = ent_text.strip()
    if _DATE_RANGE_JUNK.match(stripped):
        return True
    if _BOILERPLATE_JUNK.search(stripped):
        return True
    return False


def detect(text: str) -> tuple[list[Match], list[Match]]:
    """Returns (redactable_matches, context_matches)."""
    nlp = _get_nlp()
    doc = nlp(text)
    redactable: list[Match] = []
    context: list[Match] = []
    for ent in doc.ents:
        if _is_obvious_ner_junk(ent.text):
            continue
        if ent.label_ in _LABEL_MAP:
            redactable.append(Match(
                text=ent.text, start=ent.start_char, end=ent.end_char,
                category=_LABEL_MAP[ent.label_],
            ))
        elif ent.label_ in _CONTEXT_ONLY_LABELS:
            context.append(Match(
                text=ent.text, start=ent.start_char, end=ent.end_char,
                category=ent.label_,
            ))
    return redactable, context
