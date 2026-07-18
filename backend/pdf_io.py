"""Phase 3 — PDF extraction + in-place redaction/reinsertion.

Path A only (text-based PDF, no OCR) per PDF-Workflow.md. Wraps the
Phase 1+2 pipeline unchanged: extract raw text, run analyze()+sanitize(),
then map findings back onto PDF coordinates and edit in place.
"""
from dataclasses import dataclass

import fitz  # PyMuPDF

from risk import Finding


@dataclass
class PageText:
    page_index: int
    text: str
    offset: int  # start offset of this page's text within the combined document text


def extract_text(doc: fitz.Document) -> tuple[str, list[PageText]]:
    """Concatenate all pages into one text blob (pipeline runs on the whole
    document at once so cross-page context/doc_pass works), tracking each
    page's offset so findings can be mapped back to the right page."""
    pages: list[PageText] = []
    combined = []
    offset = 0
    for i, page in enumerate(doc):
        text = page.get_text()
        pages.append(PageText(page_index=i, text=text, offset=offset))
        combined.append(text)
        offset += len(text)
    return "".join(combined), pages


def _page_for_offset(pages: list[PageText], start: int) -> PageText:
    candidate = pages[0]
    for p in pages:
        if p.offset <= start:
            candidate = p
        else:
            break
    return candidate


def _merge_rects(rects: list[fitz.Rect], gap_tolerance: float = 2.0) -> list[fitz.Rect]:
    """PyMuPDF's search_for() can return one rect per internal text-run
    fragment for a single logical match (e.g. mixed baselines within one
    font) rather than one rect per occurrence. Merge rects that are
    horizontally adjacent and vertically overlapping into a single bounding
    box so each real occurrence gets exactly one redaction, not several
    overlapping placeholder insertions."""
    if not rects:
        return []
    rects = sorted(rects, key=lambda r: r.x0)
    merged = [rects[0]]
    for r in rects[1:]:
        last = merged[-1]
        vertically_overlaps = not (r.y1 < last.y0 - gap_tolerance or r.y0 > last.y1 + gap_tolerance)
        horizontally_adjacent = r.x0 <= last.x1 + gap_tolerance
        if vertically_overlaps and horizontally_adjacent:
            merged[-1] = fitz.Rect(
                min(last.x0, r.x0), min(last.y0, r.y0),
                max(last.x1, r.x1), max(last.y1, r.y1),
            )
        else:
            merged.append(r)
    return merged


def _span_font_info(page: fitz.Page, rect: fitz.Rect) -> dict:
    """Pull the real font name/size/color for text at this rect, so the
    reinserted placeholder matches the original as closely as possible
    (PDF-Workflow.md step 4: font-fidelity upgrade over guessed Helvetica)."""
    info = page.get_text("dict", clip=rect)
    for block in info.get("blocks", []):
        for line in block.get("lines", []):
            for span in line.get("spans", []):
                return {
                    "font": span.get("font", "helv"),
                    "size": span.get("size", 10),
                    "color": span.get("color", 0),
                }
    return {"font": "helv", "size": 10, "color": 0}


_FONT_FALLBACKS = ("helv", "Helvetica", "cour", "tiro")


def _safe_fontname(name: str) -> str:
    base = fitz.Font  # noqa: F841 (documents intent — PyMuPDF has no direct "is loadable" check)
    for candidate in (name, *_FONT_FALLBACKS):
        try:
            fitz.Font(candidate)
            return candidate
        except Exception:
            continue
    return "helv"


def redact_and_reinsert(doc: fitz.Document, pages: list[PageText], findings: list[Finding], mapping_lookup: dict[str, str]) -> None:
    """Mutates doc in place: for each finding, find its bounding box on the
    correct page, redact (deletes underlying text object), reinsert the
    placeholder using the original span's own font/size/color.

    findings: list of Finding with .text/.start/.end/.category
    mapping_lookup: real value -> placeholder (inverse of sanitize mapping)
    """
    # Same real value can appear as multiple findings (repeated across pages,
    # or the pipeline running on combined multi-page text) — search_for()
    # already returns every occurrence on a page in one call, so process each
    # distinct (page, text) combination exactly once to avoid re-redacting/
    # stacking placeholder text on top of itself.
    seen: set[tuple[int, str]] = set()
    for f in findings:
        page_info = _page_for_offset(pages, f.start)
        key = (page_info.page_index, f.text)
        if key in seen:
            continue
        seen.add(key)

        page = doc[page_info.page_index]
        placeholder_text = mapping_lookup.get(f.text)
        if placeholder_text is None:
            continue
        rects = page.search_for(f.text)
        if not rects:
            continue  # extracted text didn't exact-match page text (whitespace normalization) — skip rather than guess
        rects = _merge_rects(rects)

        font_infos = [_span_font_info(page, rect) for rect in rects]
        for rect in rects:
            page.add_redact_annot(rect, fill=(1, 1, 1))
        page.apply_redactions()

        for rect, font_info in zip(rects, font_infos):
            fontname = _safe_fontname(font_info["font"])
            fontsize = font_info["size"]
            text_width = fitz.get_text_length(placeholder_text, fontname=fontname, fontsize=fontsize)
            min_fontsize = max(5.0, fontsize * 0.6)
            while text_width > rect.width and fontsize > min_fontsize:
                fontsize -= 0.5
                text_width = fitz.get_text_length(placeholder_text, fontname=fontname, fontsize=fontsize)
            color = font_info["color"]
            rgb = ((color >> 16) & 255) / 255, ((color >> 8) & 255) / 255, (color & 255) / 255
            page.insert_text(
                (rect.x0, rect.y1 - 2),
                placeholder_text,
                fontname=fontname,
                fontsize=fontsize,
                color=rgb,
            )


def sanitize_pdf(input_path: str, output_path: str, findings: list[Finding], value_to_placeholder: dict[str, str]) -> None:
    doc = fitz.open(input_path)
    _, pages = extract_text(doc)
    redact_and_reinsert(doc, pages, findings, value_to_placeholder)
    doc.save(output_path)
    doc.close()


def render_page_png(path: str, page_index: int = 0, zoom: float = 1.5) -> bytes:
    """Renders a page to PNG bytes for before/after display in the web UI."""
    doc = fitz.open(path)
    page = doc[page_index]
    pix = page.get_pixmap(matrix=fitz.Matrix(zoom, zoom))
    png_bytes = pix.tobytes("png")
    doc.close()
    return png_bytes


def page_count(path: str) -> int:
    doc = fitz.open(path)
    n = doc.page_count
    doc.close()
    return n
