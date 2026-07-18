"""Phase 3 Path B — OCR fallback for scanned/image PDFs (no real text layer).

Per PDF-Workflow.md Path B: no searchable text objects to hook into, so
word-level bounding boxes come from Tesseract directly (pytesseract.image_to_data)
instead of PyMuPDF's get_text("dict"). Detection pipeline runs on the OCR'd
text; redaction is drawn straight onto the rendered page image, then the
edited image is re-embedded as a PDF page.

Known limitations (documented, not hidden): table/column layouts can
confuse OCR word order; digit misreads affect regex accuracy; no font
matching possible since output is a flat image — placeholder just needs to
be legible, not visually seamless. This is "good enough to demo a scanned
case exists," not production quality — see PDF-Workflow.md.
"""
import os
from dataclasses import dataclass

import fitz  # PyMuPDF
import pytesseract
from PIL import Image, ImageDraw, ImageFont

from risk import Finding

_TESSERACT_CANDIDATES = [
    r"C:\Program Files\Tesseract-OCR\tesseract.exe",
    r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe",
]


def _configure_tesseract() -> None:
    if pytesseract.pytesseract.tesseract_cmd and os.path.exists(pytesseract.pytesseract.tesseract_cmd):
        return
    for path in _TESSERACT_CANDIDATES:
        if os.path.exists(path):
            pytesseract.pytesseract.tesseract_cmd = path
            return
    # else: leave default "tesseract" and hope it's on PATH


_configure_tesseract()


@dataclass
class OcrWord:
    text: str
    left: int
    top: int
    width: int
    height: int


def has_text_layer(doc: fitz.Document, min_chars: int = 20) -> bool:
    """Heuristic: if the combined extractable text across all pages is
    below a trivial threshold, treat the PDF as scanned/image-only and
    route to Path B instead of Path A."""
    total = sum(len(page.get_text().strip()) for page in doc)
    return total >= min_chars


def render_page_image(page: fitz.Page, zoom: float = 2.0) -> Image.Image:
    pix = page.get_pixmap(matrix=fitz.Matrix(zoom, zoom))
    return Image.frombytes("RGB", (pix.width, pix.height), pix.samples)


def ocr_words(image: Image.Image) -> list[OcrWord]:
    data = pytesseract.image_to_data(image, output_type=pytesseract.Output.DICT)
    words: list[OcrWord] = []
    for i, text in enumerate(data["text"]):
        if not text.strip():
            continue
        words.append(OcrWord(
            text=text, left=data["left"][i], top=data["top"][i],
            width=data["width"][i], height=data["height"][i],
        ))
    return words


def words_to_text(words: list[OcrWord]) -> tuple[str, list[tuple[int, int, OcrWord]]]:
    """Joins OCR'd words into one text blob (space-separated) and returns
    the (start, end) char offset of each word within that blob, so pipeline
    findings (which operate on char offsets) can be mapped back to the
    originating word's pixel bounding box."""
    parts = []
    offsets: list[tuple[int, int, OcrWord]] = []
    cursor = 0
    for w in words:
        parts.append(w.text)
        offsets.append((cursor, cursor + len(w.text), w))
        cursor += len(w.text) + 1  # +1 for the space joining words
    return " ".join(parts), offsets


def _words_for_finding(f: Finding, offsets: list[tuple[int, int, OcrWord]]) -> list[OcrWord]:
    return [w for (start, end, w) in offsets if not (f.end <= start or f.start >= end)]


def redact_image(image: Image.Image, findings: list[Finding], offsets: list[tuple[int, int, OcrWord]],
                  mapping_lookup: dict[str, str]) -> Image.Image:
    """Draws a filled box + placeholder text over each flagged span's
    OCR'd word(s). No font-matching (flat image, per Path B limitations) —
    uses a default font sized to roughly match the redacted word height."""
    edited = image.copy()
    draw = ImageDraw.Draw(edited)
    for f in findings:
        placeholder_text = mapping_lookup.get(f.text)
        if placeholder_text is None:
            continue
        words = _words_for_finding(f, offsets)
        if not words:
            continue
        x0 = min(w.left for w in words)
        y0 = min(w.top for w in words)
        x1 = max(w.left + w.width for w in words)
        y1 = max(w.top + w.height for w in words)
        draw.rectangle([x0, y0, x1, y1], fill="white")
        font_size = max(10, min(w.height for w in words))
        try:
            font = ImageFont.truetype("arial.ttf", font_size)
        except Exception:
            font = ImageFont.load_default()
        draw.text((x0, y0), placeholder_text, fill="black", font=font)
    return edited


def sanitize_scanned_pdf(input_path: str, output_path: str, pipeline_analyze, sanitize_session) -> dict:
    """End-to-end Path B: for each page, render -> OCR -> run pipeline on
    OCR'd text -> sanitize -> redact image -> collect pages -> save as new
    PDF. Returns combined findings/risk info in the same shape callers
    expect from the Path A route, plus per-page OCR'd text for the
    document-level pass.

    pipeline_analyze: pipeline.analyze function (injected to avoid import
    cycle — pdf_io/ocr_io both sit below pipeline.py in the dependency graph
    conceptually, but pipeline.py doesn't need to know about either).
    sanitize_session: a sanitize.SanitizationSession instance (shared across
    pages so placeholder numbering stays consistent document-wide, matching
    Path A's combined-text behavior).
    """
    src = fitz.open(input_path)
    combined_text_parts = []
    per_page_results = []

    for page in src:
        image = render_page_image(page)
        words = ocr_words(image)
        text, offsets = words_to_text(words)
        combined_text_parts.append(text)
        result = pipeline_analyze(text, run_doc_pass=False)
        sanitized = sanitize_session.sanitize(text, result.risk.findings)
        value_to_placeholder = {v: k for k, v in sanitized.mapping.items()}
        edited_image = redact_image(image, result.risk.findings, offsets, value_to_placeholder)
        per_page_results.append({
            "text": text, "result": result, "sanitized": sanitized, "image": edited_image,
        })

    out_doc = fitz.open()
    for pr in per_page_results:
        img = pr["image"]
        img_path = output_path + f".page{len(out_doc)}.png"
        img.save(img_path)
        rect = fitz.Rect(0, 0, img.width, img.height)
        pdf_page = out_doc.new_page(width=img.width, height=img.height)
        pdf_page.insert_image(rect, filename=img_path)
        os.remove(img_path)
    out_doc.save(output_path)
    out_doc.close()
    src.close()

    all_findings = [f for pr in per_page_results for f in pr["result"].risk.findings]
    combined_text = "\n".join(combined_text_parts)
    return {
        "combined_text": combined_text,
        "all_findings": all_findings,
        "mapping": sanitize_session.mapping,
        "per_page": per_page_results,
    }
