# Sensitive Data Detection & Sanitization Engine — Job Brief

## Where this fits

This is one focused piece of a larger project, **AISPM (AI Governance & Security Posture Management)** — specifically the **Detection Engine + Tokenization Engine** inside AISPM's Outbound Guard module. You do not need the rest of AISPM to do this job. Everything you need to know is below.

## What this job actually is

Given a piece of **text** or a **document**, find every sensitive span inside it, score how risky it is, tag what kind of sensitive data it is, and produce a **sanitized version** with a reversible mapping.

Input in → sensitive spans found → each span scored and categorized → spans replaced with type-aware placeholders → sanitized output + mapping returned.

Nothing about browser UI, chat interception, or reverse-mapping the answer back on screen belongs to this job — see **Out of Scope** at the bottom.

## Domain focus: Finance

Prioritize the sensitive data a finance team actually produces and pastes into AI tools: credentials pasted while debugging internal systems, and — the centerpiece — **financial documents**. The demo case is an **invoice**.

## Two input channels

1. **Free text** — an employee types or pastes a prompt (debugging a script, drafting an email that quotes a document, etc.)
2. **PDF documents** — an employee uploads a financial document. Demo case: an invoice. This channel needs text extraction first (with OCR fallback for scanned/image invoices), then feeds the same pipeline as free text.

Both channels converge on the same detection pipeline once you have raw text.

## The detection pipeline

Four detection stages feed one aggregated score:

```
Text or PDF
    ↓
NER  →  Regex  →  Entropy Detection  →  LLM Classifier
    ↓
Risk Score + Category Tags
```

**1. NER (Named Entity Recognition)**
Pulls out candidate entities — person names, organizations, monetary amounts, dates, locations. First pass at "what kind of thing is this."

**2. Regex**
Deterministic, high-precision matches for anything with a fixed shape: IBAN / account numbers, credit card numbers, tax IDs, `password=` / `api_key=` style key-value pairs, IP addresses.

**3. Entropy Detection**
Catches high-randomness strings that don't match any known pattern — the net for "this is obviously a secret, but an unfamiliar shape" (generated passwords, tokens, keys). Note: a weak/low-entropy value like `abc123` will *not* trigger this stage on its own — it still needs to be caught by regex (key name) or the LLM classifier (context). Don't rely on entropy alone.

**4. LLM Classifier**
A semantic pass over what survives the first three stages. Understands context that pattern-matching can't: *"our production database password"* is dangerous the moment you read the sentence, independent of what the value looks like. Also acts as the false-positive filter for the deterministic stages.

**5. Risk Score**
Combine all four signals into one score (e.g., Low / Medium / High) plus the specific category tags that fired.

## Worked example (canonical — from the original spec)

**Input:**
```
Here's our production database password.
db_password=abc123
```

**Pipeline trace:**
- NER → flags "database" context
- Regex → matches the `db_password=` key-value pattern
- Entropy → low (weak value) — this alone would not flag it; regex + LLM carry this case
- LLM Classifier → confirms "production database password" is a credential-disclosure sentence regardless of value strength

**Result:** High Risk
**Tags:** Password · Credential · Internal Project · Customer Data

**Sanitized output:**
```
Here's our production database password.
db_password=[CREDENTIAL_1]
```

## Worked example (finance / PDF — demo case)

An **invoice** typically contains:
- Vendor name & address
- Customer name & address
- Invoice number & date
- Line items & amounts
- Tax ID / VAT number
- Bank account / IBAN for payment
- Total due

Pipeline: PDF → text extraction (OCR if scanned) → same four-stage pipeline as above → sanitized invoice text + mapping, with vendor/customer identity, banking details, and tax IDs replaced by typed placeholders while amounts and line-item structure stay intact (so the output is still usable/readable).

## Sanitization output format

Every flagged span gets replaced with a type-aware placeholder, drawn from a fixed taxonomy so the same real value always maps to the same placeholder within one session/document (keeps multi-turn or multi-page context coherent):

`PASSWORD_n` · `API_KEY_n` · `ACCOUNT_NUMBER_n` · `IBAN_n` · `TAX_ID_n` · `PROJECT_ID_n` · `PERSON_NAME_n` · `ORG_NAME_n` · `IP_ADDRESS_n` · `EMAIL_n` · `PHONE_NUMBER_n` · `ADDRESS_n`

`PHONE_NUMBER_n` and `ADDRESS_n` added after reviewing a real Malaysia invoice template — both appear as standard fields (From/Bill-to phone numbers, sender/recipient street address) with no home in the original 10-category list. Phone → Regex (fixed shape). Address → NER (LOCATION/GPE entity).

A local mapping (placeholder → real value) is returned alongside the sanitized text so a downstream step can reverse it — the mapping itself should never leave this component.

## Priority sensitive categories (finance-weighted)

- Credentials & secrets — passwords, API keys, tokens
- Banking details — account numbers, IBAN/SWIFT, routing numbers
- Identity numbers — tax ID, SSN, company registration numbers
- Invoice-specific fields — vendor/customer names, invoice numbers, line-item amounts, payment terms, bank details printed on the invoice
- Internal references — project codenames, internal hostnames/IPs
- Customer PII appearing inside financial documents
- Phone numbers — sender/recipient contact numbers printed on invoice
- Physical addresses — sender/recipient street address

## Known limitation

Pipeline operates on extracted text only. Non-text image content on a document (handwritten signatures, stamps, logos with embedded text) is not detected or sanitized — flag as out of scope rather than a miss unless a separate image-analysis stage is added later.

## What "done" looks like for a first prototype

- Given a text string → return risk score, matched categories, sanitized text, and a reversible mapping.
- Given a PDF (test against a sample invoice) → extract text, run the same pipeline, return the same output shape.
- Each of the four detection stages should be traceable in the output (which stage flagged which span) — this should be demoable step-by-step like the pipeline diagram above, not a black box.

## Out of scope for this job

- Browser DOM interception / the intervention modal UI
- Reverse-mapping the response back onto the employee's screen
- Enterprise proxy / provider failover routing
- Sandbox approval workflow / compliance dashboard

Those are separate pieces of AISPM. This job is the detection + sanitization engine only.