"""Canonical worked examples from Intro.md — the credential example and
invoice-style fields. Run with LLM_BACKEND unset/ollama for offline CI,
or with ANTHROPIC_API_KEY set for the Claude path."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pipeline import analyze
from sanitize import SanitizationSession


def test_credential_example():
    text = "Here's our production database password.\ndb_password=abc123"
    result = analyze(text, run_llm=False, run_doc_pass=False)
    categories = {f.category for f in result.risk.findings}
    assert "PASSWORD" in categories, f"expected PASSWORD in {categories}"

    session = SanitizationSession()
    sanitized = session.sanitize(text, result.risk.findings)
    assert "abc123" not in sanitized.sanitized_text
    assert "PASSWORD_1" in sanitized.sanitized_text
    print("OK: credential example ->", sanitized.sanitized_text)


def test_invoice_fields():
    text = (
        "From\nSaldo Apps\nJohn Smith\nwiz@saldoapps.com\n80296979597\n"
        "First str.,28-32, Chicago, USA\n\n"
        "Bill to\nShepard corp.\nshepard@mail.com\n"
        "Bank Transfer\nRouting (ABA): 061120084"
    )
    result = analyze(text, run_llm=False, run_doc_pass=False)
    categories = {f.category for f in result.risk.findings}
    print("Detected categories:", categories)
    assert "EMAIL" in categories
    assert "PERSON_NAME" in categories or "ORG_NAME" in categories

    session = SanitizationSession()
    sanitized = session.sanitize(text, result.risk.findings)
    assert "wiz@saldoapps.com" not in sanitized.sanitized_text
    print("OK: invoice example ->\n", sanitized.sanitized_text)


def test_entropy_catches_stripe_style_token():
    text = "Transaction ID: ch_9CdwKtEDJAI2k4ZEVqkl0xQr amount USD $37.50"
    result = analyze(text, run_llm=False, run_doc_pass=False)
    texts = {f.text for f in result.risk.findings}
    assert any("ch_9CdwKtEDJAI2k4ZEVqkl0xQr" in t or t in "ch_9CdwKtEDJAI2k4ZEVqkl0xQr" for t in texts), texts
    print("OK: entropy example -> caught", texts)


if __name__ == "__main__":
    test_credential_example()
    test_invoice_fields()
    test_entropy_catches_stripe_style_token()
    print("\nAll canonical tests passed.")
