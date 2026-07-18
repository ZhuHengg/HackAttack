# CFO Lens — What a Company Actually Wants Kept Out of Public AI

Persistent frame for this project: think like a CFO whose finance team pastes things into ChatGPT/Claude/Gemini daily. The obvious leaks (passwords, IBANs) are already covered by the existing taxonomy. This file captures the less obvious, higher-blast-radius categories a CFO would flag first if asked "what should never leave this building via a public AI prompt."

## Categories beyond current taxonomy

1. **Material non-public information (MNPI)** — unreleased earnings, M&A target names, pending layoffs, pricing changes pre-announcement. Leak risk here isn't privacy, it's insider-trading / securities-regulator exposure.
2. **Contract terms** — customer/vendor pricing, discount rates, payment terms, exclusivity clauses. Exposure = negotiating leverage lost to competitor or counterparty.
3. **Internal financial model assumptions** — forecasts, budget variance commentary, cost structure, margin by product line. This is strategy, not just numbers — harder to pattern-match than an account number.
4. **Privileged communication** — anything tied to audit findings, litigation reserves, legal exposure. Third-party AI exposure can waive privilege.
5. **Board deck content** — strategic plans, non-public KPIs, executive comp discussion.
6. **M&A / deal terms** — due diligence figures, valuation, deal structure pre-signing.
7. **Payroll data** — SSN + salary + bank account together. Distinct from a standalone invoice bank detail — higher sensitivity because multiple PII types co-occur.
8. **Employee compensation data** — salary bands, bonus pool, individual comp figures. High blast radius: legal + morale, not just financial.
9. **Tax strategy detail** — not just the tax ID itself, but *why* a structure was chosen. Reveals aggressive tax positions if logged by a third-party model provider.
10. **Draft regulatory filings** — pre-submission 10-K/10-Q language, anything not yet public.

## Why this matters for the detection pipeline

Most of the above are **contextual/semantic**, not fixed-shape — regex and NER can't catch "this paragraph describes an unannounced acquisition." This is squarely the LLM Classifier stage's job (per [Intro.md](Intro.md)'s four-stage design: NER → Regex → Entropy → LLM). The taxonomy placeholders (`PASSWORD_n`, `IBAN_n`, etc.) work for structured/fixed-shape data; this list is a reminder that the LLM stage needs prompt coverage for *document-type and topic* sensitivity, not just span-level entity sensitivity — e.g. classifying "this whole paragraph is MNPI" even when no individual span matches a category.

Keep this list in view when writing LLM Classifier prompts and when demoing — a judge asking "what about board deck content?" should get an answer that points here, not a blank look.
