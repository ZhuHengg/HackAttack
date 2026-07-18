# PDF Input/Output Workflow — Sanitization Engine

## Goal

Take invoice PDF in → detect sensitive spans → output sanitized PDF that keeps original layout, fonts, tables, logo — only sensitive values swapped for placeholders. Not a reflowed/reformatted document, an in-place edit.

## Two extraction paths

### Path A — Text-based PDF (primary path, build this first)

PDF has a real text layer (not scanned image). Most invoices generated from software (Xero, QuickBooks, Word/Excel export) are this.

**Tool:** PyMuPDF (`fitz`)

**Steps:**
1. Extract text + per-span metadata via `page.get_text("dict")` — this gives text content AND font name, font size, color, bounding box together, per span. No separate coordinate-recovery step needed.
2. Run detection pipeline (NER → Regex → Entropy → LLM Classifier) on extracted text to find sensitive spans.
3. For each flagged span, find its bounding box:
   - `page.search_for(exact_original_string)` → returns `Rect` — search on raw original substring (not cleaned/normalized text used for NER), otherwise match fails.
   - Multi-line spans (e.g. address wrapping 2 lines) → search per line separately.
4. Redact + replace:
   - `page.add_redact_annot(rect, fill=white)` then `page.apply_redactions()` — this actually deletes the underlying text object, not just visually covers it (important — a cosmetic white box over real text is not real sanitization, text is still extractable).
   - Insert placeholder text at same rect using the **original span's own font/size/color** pulled from step 1 (`fontname=span["font"], fontsize=span["size"], color=span["color"]`) — not a guessed built-in font. Gets font-fidelity close to what iLovePDF-style editors do (true in-place text edit), rather than a generic Helvetica substitute.
5. Handle length mismatch: placeholder string (`PERSON_NAME_1`) rarely matches original string length exactly.
   - Check fit with `fitz.get_text_length(placeholder, fontname, fontsize)` against rect width.
   - Auto-shrink fontsize slightly if overflowing; otherwise keep as-is (empty space in box is fine, overflow/clipping is not).
6. Save new PDF (`doc.save(...)`) — this is the sanitized output artifact.

**Result:** same layout, table lines, logo, colors, positions — only flagged values replaced in place. Font match close but not guaranteed pixel-perfect if original uses a subset-embedded proprietary font PyMuPDF can't load.

### Path B — Scanned/image PDF (OCR fallback, secondary/stretch)

No real text layer to search or edit. Different technique, budget separately — this is the harder path, don't let it block Path A demo readiness.

**Tool:** Tesseract via `pytesseract.image_to_data` (gives word-level text + bounding boxes together, same "coords for free" property as Path A's `get_text("dict")`).

**Steps:**
1. Render PDF page to image (PyMuPDF `page.get_pixmap()` or `pdf2image`).
2. OCR the image → word-level text + bounding boxes.
3. Run detection pipeline on OCR'd text.
4. For flagged spans, draw redaction box + placeholder text directly onto the image (Pillow: `ImageDraw.rectangle` + `ImageDraw.text`) at the OCR'd word's bounding box.
5. Re-embed edited image as PDF page (`img2pdf` or reportlab).

**Known limitations:** invoice tables/columns can confuse OCR word order; digit misreads (0/O, 1/l) affect regex matching accuracy; font-matching not possible at all since output is now a flat image — placeholder just needs to be legible, not visually seamless. Treat this as "good enough to demo a scanned case exists," not production quality.

## Detection pipeline hardening (CFO-lens gaps, closed)

Span-level detection (regex/NER matching a fixed pattern) misses whole categories a CFO actually worries about — MNPI, deal terms, payroll co-occurrence risk. See [CLAUDE.md](CLAUDE.md) for full category reasoning. Concrete fixes below, applied on top of the four-stage pipeline in [Intro.md](Intro.md).

### 1. Document/paragraph-level pass (new, runs alongside span detection)

Span detection only asks "is this specific string sensitive." It cannot catch a paragraph describing an unannounced acquisition if that paragraph contains no regex-matchable pattern and no named entity that looks obviously secret. Add a second LLM pass, separate from the per-span LLM Classifier:

- **Input:** full extracted text (or per-page chunk), not individual spans.
- **Question:** "Does this text discuss any of: MNPI (unreleased earnings, M&A, pending layoffs, pre-announcement pricing), contract/deal terms, board-level strategy, privileged legal/audit content, draft regulatory filings, tax structuring rationale?"
- **Output:** block-level flag (not a placeholder swap) — e.g. `DOCUMENT_FLAG: contains MNPI (confidence: high)`, surfaced alongside the span-level results, not silently swapped inline. A CFO wants to know "this whole doc shouldn't go to a public AI" even when no single word triggers a placeholder.
- Runs once per document/page, cheap relative to per-span LLM calls.

### 2. Co-occurrence risk escalation (risk scoring change)

Current risk scoring treats each span independently. Payroll leak risk isn't "SSN found" (Medium) + "salary found" (Medium) as two separate findings — it's High because they're the *same person*. Add a co-occurrence check in the risk aggregation step:

- Group flagged spans by proximity (same row/sentence/table-cell) and shared entity (same `PERSON_NAME` anchor).
- If a person-anchor co-occurs with 2+ of: `ACCOUNT_NUMBER`, `TAX_ID`, a salary-shaped `MONEY` value, `ADDRESS` → escalate combined risk to High regardless of individual span scores.
- Tag the finding as `category: "co-occurrence"` in the trace output so it's visibly distinct from a single-span match (keeps stage-by-step demoability intact).

### 3. Document-type baseline (documented as future work, not built)

Different document types (board deck vs. invoice vs. payroll export) should ideally set different sensitivity thresholds before span detection runs. Out of scope for hackathon build — state explicitly as a next step in the pitch so it reads as a deliberate scope cut, not a blind spot.

### 4. LLM Classifier prompt — explicit category coverage

The per-span LLM Classifier stage (from [Intro.md](Intro.md) stage 4) needs the CFO category list from [CLAUDE.md](CLAUDE.md) written directly into its system prompt — "flag sensitive stuff" alone will only catch generically-obvious cases and miss MNPI/privilege/deal-terms framing. System prompt should explicitly enumerate: credentials, banking, identity numbers, MNPI, contract terms, financial model assumptions, privileged communication, board content, M&A terms, payroll, compensation, tax strategy rationale, draft filings. Same list drives both the per-span classifier and the document-level pass in item 1.

### 5. Amount/total redaction rule — scoped, not universal

Spec's "amounts and line-item structure stay intact" rule is correct for the invoice demo case but wrong as a general rule — an unreleased quarterly revenue figure is exactly the kind of amount that SHOULD be redacted. Document this explicitly as **invoice-specific behavior**: numeric amounts are preserved only when the document-type context is "invoice/line-item financial document." The document-level pass (item 1) is what would catch the case where a number is itself the sensitive fact (earnings figure, deal valuation) — if that pass fires, amount-preservation is overridden for that block. Keeps the rule from looking like an oversight when the product handles other document types.

## Output shape (both paths)

- Sanitized PDF file (visually near-identical to input, values redacted in place).
- Sanitized text + reversible mapping (placeholder → real value) — same as text-channel output, kept internal, never leaves this component per spec.
- Per-span stage trace (which of NER/Regex/Entropy/LLM flagged it) — needed for demoability per job brief.

## Build order (plain text first, PDF last)

Detection pipeline is the core IP both input channels depend on (per [Intro.md](Intro.md): "both channels converge on the same detection pipeline once you have raw text"). PDF handling is a presentation layer on top of it — build in this order, each stage demoable/testable on plain text before touching PDF at all:

**Phase 1 — Detection/prediction (plain text in, spans out)**
1. NER → Regex → Entropy → LLM Classifier, each stage traceable, on raw text strings.
2. LLM Classifier prompt with explicit CFO category coverage (hardening item 4) — cheap, just prompt text, closes the biggest detection gap, do it while building the stage, not after.
3. Risk score aggregation, including co-occurrence escalation (hardening item 2).
4. Document-level MNPI pass (hardening item 1) — second LLM call, separate from per-span classifier.

**Phase 2 — Masking/sanitization (plain text in, sanitized text + mapping out)**
5. Span → type-aware placeholder swap (`PERSON_NAME_1`, etc.), consistent numbering per session.
6. Reversible mapping store (placeholder → real value), kept internal per spec.
7. Validate against canonical worked examples in [Intro.md](Intro.md) (credential example + invoice example) before moving on.

**Phase 3 — PDF side (built last, wraps Phase 1+2 unchanged)**
8. Path A extraction (`get_text("dict")`) → feed raw text straight into Phase 1+2 pipeline, no pipeline changes needed.
9. Coordinate mapping (`search_for`) + redact + reinsert with real font/size (font-fidelity upgrade).
10. Length-mismatch handling (auto-shrink fontsize to fit rect).
11. **Path B (OCR fallback) — built.** `ocr_io.py`: `has_text_layer()` checks combined extractable text across pages (< 20 chars → treat as scanned); if triggered, `server.py`'s `/analyze-pdf` route switches to `sanitize_scanned_pdf()` automatically, no manual toggle needed. Uses `pytesseract.image_to_data` for word-level boxes (Tesseract binary hardcoded to `C:\Program Files\Tesseract-OCR\tesseract.exe`, not on PATH on this machine), draws redaction box + placeholder directly on the rendered page image (Pillow), re-embeds as a new PDF page. Verified against a synthetic zero-text-layer PDF (sample invoice re-rendered as image-only) — confirms known limitations from the original spec: no font matching (flat image), OCR-order artifacts (name + address ran together with no space since OCR drops line breaks), a couple of table-header false positives (ORG_NAME) that Path A's junk filter doesn't catch because it depends on line-break structure OCR text lacks. Documented as real behavior, not silently hidden — UI shows a "Path A / Path B" badge on the PDF result so it's visible which path ran.

**Not building — future work only:**
- Document-type baseline thresholds (hardening item 3).
