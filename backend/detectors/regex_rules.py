"""Stage 2 — Regex: deterministic, high-precision matches for fixed-shape data.

Per Intro.md stage 2: IBAN/account numbers, credit card numbers, tax IDs,
password=/api_key= style key-value pairs, IP addresses. Extended with
phone numbers and email (Intro.md taxonomy additions).
"""
import re
from dataclasses import dataclass
from datetime import date


@dataclass
class Match:
    text: str
    start: int
    end: int
    category: str
    stage: str = "regex"
    confidence: float = 0.95


def _iban_checksum_valid(iban: str) -> bool:
    iban = iban.replace(" ", "").upper()
    if len(iban) < 15 or len(iban) > 34:
        return False
    rearranged = iban[4:] + iban[:4]
    numeric = ""
    for ch in rearranged:
        if ch.isdigit():
            numeric += ch
        elif ch.isalpha():
            numeric += str(ord(ch) - ord("A") + 10)
        else:
            return False
    return int(numeric) % 97 == 1


def _luhn_valid(card: str) -> bool:
    digits = [int(d) for d in card if d.isdigit()]
    if len(digits) < 12:
        return False
    checksum = 0
    parity = len(digits) % 2
    for i, d in enumerate(digits):
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def _malaysian_ic_valid(value: str) -> bool:
    digits = re.sub(r"\D", "", value)
    if len(digits) != 12:
        return False

    yy = int(digits[0:2])
    mm = int(digits[2:4])
    dd = int(digits[4:6])
    place_code = int(digits[6:8])
    current_yy = date.today().year % 100
    century = 2000 if yy <= current_yy else 1900
    try:
        date(century + yy, mm, dd)
    except ValueError:
        return False

    valid_place_code = 1 <= place_code <= 16 or 21 <= place_code <= 59 or place_code == 82
    return valid_place_code


_PATTERNS = [
    # key=value style credentials — password/api_key/token/secret
    (re.compile(r"\b(?:db_)?(?:password|passwd|pwd)\s*=\s*\S+", re.I), "PASSWORD"),
    (re.compile(r"\b(?:api[_-]?key|api[_-]?token|secret[_-]?key|access[_-]?token)\s*[:=]\s*\S+", re.I), "API_KEY"),
    # IBAN — 2 letters + 2 digits + up to 30 alnum
    (re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"), "IBAN"),
    # Routing / account numbers (labelled)
    (re.compile(r"\b(?:routing|aba|swift|bic)\s*(?:\(ABA\))?\s*[:#]?\s*(\d{6,11}|[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)", re.I), "ACCOUNT_NUMBER"),
    (re.compile(r"\b(?:account|acct)\s*(?:no\.?|number|#)\s*[:#]?\s*\d{6,17}\b", re.I), "ACCOUNT_NUMBER"),
    # Credit card — 13-19 digits, spaced or dashed, validated with Luhn.
    (re.compile(r"\b\d(?:[ -]?\d){12,18}\b"), "PCI_DSS"),
    # Legacy account-number fallback for card-shaped strings; PCI_DSS wins
    # overlap dedupe when Luhn validation succeeds.
    (re.compile(r"\b\d(?:[ -]?\d){12,18}\b"), "ACCOUNT_NUMBER"),
    # Tax ID / VAT / EIN / SSN-shaped / Malaysian IC.
    (re.compile(r"\b(?:tax\s*id|vat\s*(?:no\.?|number)?|ein|ssn)\s*[:#]?\s*[A-Z0-9-]{6,15}\b", re.I), "TAX_ID"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "TAX_ID"),
    (re.compile(r"\b\d{6}-?\d{2}-?\d{4}\b"), "TAX_ID"),
    # Email
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "EMAIL"),
    # IPv4
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "IP_ADDRESS"),
    # Phone — international format (+countrycode) or explicit "Phone:" label.
    # A bare digit run is NOT treated as a phone number on its own — too easy
    # to collide with invoice numbers, account numbers, etc.
    (re.compile(r"\+\d{1,3}[ -]?\(?\d{2,4}\)?[ -]?\d{3,4}[ -]?\d{3,5}\b"), "PHONE_NUMBER"),
    (re.compile(r"(?:phone|tel|mobile|contact)\s*[:#]?\s*\+?\(?\d[\d \-()]{6,14}\d\b", re.I), "PHONE_NUMBER"),
]


def detect(text: str) -> list[Match]:
    matches: list[Match] = []
    for pattern, category in _PATTERNS:
        for m in pattern.finditer(text):
            value = m.group(0)
            if category == "IBAN" and not _iban_checksum_valid(value):
                continue
            if category in ("ACCOUNT_NUMBER", "PCI_DSS") and re.fullmatch(r"\d(?:[ -]?\d){12,18}", value):
                if not _luhn_valid(value):
                    continue
            if category == "TAX_ID" and re.fullmatch(r"\d{6}-?\d{2}-?\d{4}", value):
                if not _malaysian_ic_valid(value):
                    continue
            confidence = 0.99 if category in ("PCI_DSS", "TAX_ID") else 0.95
            matches.append(Match(text=value, start=m.start(), end=m.end(), category=category, confidence=confidence))
    return _dedupe_overlaps(matches)


def _dedupe_overlaps(matches: list[Match]) -> list[Match]:
    """Longer/earlier match wins on overlap (e.g. phone regex vs account number)."""
    matches.sort(key=lambda m: (m.start, -(m.end - m.start)))
    kept: list[Match] = []
    for m in matches:
        if any(not (m.end <= k.start or m.start >= k.end) for k in kept):
            continue
        kept.append(m)
    return kept
