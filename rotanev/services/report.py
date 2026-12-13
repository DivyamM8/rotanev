"""PDF findings report (ReportLab).

The report is self-contained for court or handover: case details, every
evidence item with hashes, integrity status re-checked at generation time,
key metadata, anomaly flags, investigator notes, the full custody log with
its verification result, the methodology used, and a signature block.

A document cannot contain its own hash, so the report instead pins the
custody chain (the hash of the last event it covers). Rotanev records the
report's SHA-256 in the database and in the custody log right after writing it.
"""
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (CondPageBreak, KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer,
                                Table, TableStyle)

from ..utils import fmt_detail, fmt_dt, human_size

INK = colors.HexColor("#0f1b2d")
MUTED = colors.HexColor("#5a6475")
RULE = colors.HexColor("#d5dbe6")
HEAD_BG = colors.HexColor("#eef2f8")
SEVERITY_COLORS = {"high": colors.HexColor("#b02a37"), "warning": colors.HexColor("#b26a00"),
                   "info": colors.HexColor("#0a6c8f")}
INTEGRITY_TEXT = {"intact": ("INTACT", colors.HexColor("#157347")),
                  "mismatch": ("HASH MISMATCH", colors.HexColor("#b02a37")),
                  "missing": ("FILE MISSING", colors.HexColor("#b02a37"))}

# Unicode TrueType fonts so non-Latin names render; first match wins.
FONT_CANDIDATES = [
    ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
     "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"),
    ("/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf", "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans-Bold.ttf",
     "/usr/share/fonts/dejavu-sans-mono-fonts/DejaVuSansMono.ttf"),
    ("/usr/share/fonts/liberation-sans-fonts/LiberationSans-Regular.ttf",
     "/usr/share/fonts/liberation-sans-fonts/LiberationSans-Bold.ttf",
     "/usr/share/fonts/liberation-mono-fonts/LiberationMono-Regular.ttf"),
    ("/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
     "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
     "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf"),
]


# Fonts for scripts the main font lacks (characters are switched per run).
# Rendered with HarfBuzz shaping (uharfbuzz) so vowel signs are placed correctly.
FALLBACK_FONT_CANDIDATES = [
    "/usr/share/fonts/truetype/noto/NotoSansDevanagari-Regular.ttf",  # Debian/Ubuntu (fonts-noto-core)
    "/usr/share/fonts/google-noto-vf/NotoSansDevanagari[wght].ttf",  # Fedora
    "/usr/share/fonts/google-noto/NotoSansDevanagari-Regular.ttf",
    "/usr/share/fonts/google-droid-sans-fonts/DroidSansDevanagari-Regular.ttf",
]

_main_chars: set[int] = set(range(32, 256))  # Helvetica: Latin-1
_fallbacks: list[tuple[str, set[int]]] = []


def _register_fonts() -> tuple[str, str, str]:
    global _main_chars
    names = ("Helvetica", "Helvetica-Bold", "Courier")  # Latin-1 only
    for regular, bold, mono in FONT_CANDIDATES:
        if all(Path(p).exists() for p in (regular, bold, mono)):
            if "RT-Sans" not in pdfmetrics.getRegisteredFontNames():
                pdfmetrics.registerFont(TTFont("RT-Sans", regular))
                pdfmetrics.registerFont(TTFont("RT-Sans-Bold", bold))
                pdfmetrics.registerFont(TTFont("RT-Mono", mono))
                pdfmetrics.registerFontFamily("RT-Sans", normal="RT-Sans", bold="RT-Sans-Bold",
                                              italic="RT-Sans", boldItalic="RT-Sans-Bold")
            sans, mono_font = pdfmetrics.getFont("RT-Sans"), pdfmetrics.getFont("RT-Mono")
            _main_chars = set(sans.face.charToGlyph) & set(mono_font.face.charToGlyph)
            names = ("RT-Sans", "RT-Sans-Bold", "RT-Mono")
            break
    if not _fallbacks:
        for i, path in enumerate(p for p in FALLBACK_FONT_CANDIDATES if Path(p).exists()):
            name = f"RT-Fallback{i}"
            try:
                font = TTFont(name, path)
            except Exception:  # unreadable font file: skip it
                continue
            pdfmetrics.registerFont(font)
            _fallbacks.append((name, set(font.face.charToGlyph)))
            break  # one font per script is enough; extend the list for more scripts
    return names


def _font_for(ch: str) -> str | None:
    """None if the main font can draw ch, else the name of a fallback font."""
    code = ord(ch)
    if code in _main_chars or ch in "\n\t":
        return None
    for name, chars in _fallbacks:
        if code in chars:
            return name
    return None  # nothing covers it; the main font shows a placeholder box


def _txt(text) -> str:
    """Escape text for a Paragraph and switch font for runs of characters the
    main font cannot draw (e.g. Devanagari file names)."""
    out, run, run_font = [], [], None

    def flush():
        if run:
            chunk = xml_escape("".join(run))
            out.append(f'<font name="{run_font}">{chunk}</font>' if run_font else chunk)
            run.clear()

    for ch in str(text):
        font = _font_for(ch)
        # combining marks and joiners stay with the run they belong to
        if font != run_font and not (run and ch in "\u200c\u200d"):
            flush()
            run_font = font
        run.append(ch)
    flush()
    return "".join(out)


@dataclass
class ReportContext:
    label: str
    case: object
    evidence: list
    events: list
    chain_valid: bool
    chain_reason: str | None
    chain_head: str
    generated_by: object
    generated_at: datetime
    tools: dict
    app_version: str


class _Styles:
    def __init__(self):
        sans, bold, mono = _register_fonts()
        base = getSampleStyleSheet()
        self.mono_font = mono
        self.body = ParagraphStyle("body", parent=base["BodyText"], fontName=sans, fontSize=9, leading=12)
        self.small = ParagraphStyle("small", parent=self.body, fontSize=7.5, leading=9.5)
        self.muted = ParagraphStyle("muted", parent=self.small, textColor=MUTED)
        self.mono = ParagraphStyle("mono", parent=self.small, fontName=mono, fontSize=7, leading=9)
        self.h1 = ParagraphStyle("h1", parent=self.body, fontName=bold, fontSize=14, leading=18,
                                 textColor=INK, spaceBefore=10, spaceAfter=6)
        self.h2 = ParagraphStyle("h2", parent=self.body, fontName=bold, fontSize=11, leading=14,
                                 textColor=INK, spaceBefore=10, spaceAfter=4)
        self.title = ParagraphStyle("title", parent=self.h1, fontSize=22, leading=28, alignment=TA_CENTER)
        self.center = ParagraphStyle("center", parent=self.body, alignment=TA_CENTER)
        self.cell_bold = ParagraphStyle("cellb", parent=self.small, fontName=bold)
        self.bold_font = bold


def _p(text, style) -> Paragraph:
    return Paragraph(_txt(str(text if text is not None else "—")), style)


def _ml(text, style) -> Paragraph:
    """Paragraph that keeps the line breaks of user-entered text."""
    return Paragraph(_txt(str(text or "—")).replace("\n", "<br/>"), style)


def _hash(value: str, s: _Styles) -> Paragraph:
    """64-char hashes do not wrap on their own; split in two halves."""
    value = value or "—"
    return Paragraph(_txt(value[:32]) + ("<br/>" + _txt(value[32:]) if len(value) > 32 else ""), s.mono)


def _kv_table(rows, s: _Styles, widths=(45 * mm, 129 * mm)) -> Table:
    data = [[_p(k, s.cell_bold), v if not isinstance(v, str) else _p(v, s.small)] for k, v in rows]
    t = Table(data, colWidths=widths, hAlign="LEFT")
    t.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 0), (-1, -1), 0.25, RULE),
        ("TOPPADDING", (0, 0), (-1, -1), 2.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5),
    ]))
    return t


def _grid(header, rows, widths, s: _Styles) -> Table:
    data = [[_p(h, s.cell_bold) for h in header]] + rows
    t = Table(data, colWidths=widths, repeatRows=1, hAlign="LEFT")
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), HEAD_BG),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 0), (-1, -1), 0.25, RULE),
        ("TOPPADDING", (0, 0), (-1, -1), 2.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5),
        ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3),
    ]))
    return t


def _integrity(item, s: _Styles) -> Paragraph:
    text, color = INTEGRITY_TEXT.get(item.integrity_status, (item.integrity_status, MUTED))
    return Paragraph(f'<font color="{color.hexval()}"><b>{text}</b></font>', s.small)


def _cover(ctx: ReportContext, s: _Styles) -> list:
    case = ctx.case
    failures = sum(1 for e in ctx.evidence if e.integrity_status != "intact")
    flagged = sum(1 for e in ctx.evidence if e.flag_count("high") or e.flag_count("warning"))
    status_line = (f'<font color="#157347"><b>All {len(ctx.evidence)} evidence items verified intact</b></font>'
                   if not failures else f'<font color="#b02a37"><b>{failures} evidence item(s) FAILED integrity verification</b></font>')
    chain_line = ('<font color="#157347"><b>Custody log verified: chain intact</b></font>' if ctx.chain_valid
                  else f'<font color="#b02a37"><b>CUSTODY LOG TAMPERING DETECTED: {_txt(ctx.chain_reason or "")}</b></font>')
    return [
        Spacer(1, 30 * mm),
        Paragraph("Digital Evidence Examination Report", s.title),
        Spacer(1, 4 * mm),
        _p(f"{case.case_number} · {case.title}", s.center),
        Spacer(1, 14 * mm),
        _kv_table([
            ("Report reference", ctx.label),
            ("Generated", fmt_dt(ctx.generated_at)),
            ("Generated by", f"{ctx.generated_by.full_name} ({ctx.generated_by.username})"),
            ("Case status", case.status),
            ("Evidence items", str(len(ctx.evidence))),
            ("Items with flags", str(flagged)),
            ("Integrity at generation", Paragraph(status_line, s.small)),
            ("Custody log", Paragraph(chain_line, s.small)),
            ("Custody chain head", _hash(ctx.chain_head, s)),
        ], s),
        Spacer(1, 10 * mm),
        Paragraph("The SHA-256 of this PDF is recorded by Rotanev at the moment of generation. To confirm a copy "
                  "is unaltered, use <i>Verify a report</i> in Rotanev or compare its SHA-256 with the custody log entry "
                  "REPORT_GENERATED for this reference.", s.muted),
        PageBreak(),
    ]


def _case_section(ctx: ReportContext, s: _Styles) -> list:
    case = ctx.case
    return [
        Paragraph("1. Case summary", s.h1),
        _kv_table([
            ("Case number", case.case_number),
            ("Title", case.title),
            ("Opened", f"{fmt_dt(case.created_at)} by {case.created_by.full_name}"),
            ("Assigned investigators", ", ".join(u.full_name for u in case.investigators) or "—"),
            ("Description", _ml(case.description, s.small)),
        ], s),
    ]


def _evidence_summary(ctx: ReportContext, s: _Styles) -> list:
    rows = [[_p(e.label, s.small), _p(e.original_filename, s.small), _p(e.detected_type, s.small),
             _p(human_size(e.size_bytes), s.small), _hash(e.sha256, s), _integrity(e, s)] for e in ctx.evidence]
    return [
        Paragraph("2. Evidence summary", s.h1),
        Paragraph("Integrity status reflects a fresh re-hash of every stored original performed while generating this report.", s.muted),
        Spacer(1, 2 * mm),
        _grid(["Item", "Original filename", "Detected type", "Size", "SHA-256", "Integrity"], rows,
              [14 * mm, 42 * mm, 30 * mm, 17 * mm, 50 * mm, 21 * mm], s) if rows else _p("No evidence items.", s.body),
    ]


def _evidence_detail(item, s: _Styles) -> list:
    facts = item.meta.get("key_facts", {})
    transfer = {None: "Not performed", True: "Browser-computed SHA-256 matched server", False: "MISMATCH between browser and server hash"}
    gps = f"{item.gps_lat:.6f}, {item.gps_lon:.6f}" + (f" (alt {item.gps_alt} m)" if item.gps_alt is not None else "") if item.has_gps else None
    captured = None
    if facts.get("captured_raw"):
        captured = facts["captured_raw"] + ("" if facts.get("captured_tz_known") else " (device-local, timezone unknown)")
        captured += f"  [{facts.get('captured_source')}]"

    rows = [
        ("Original filename", item.original_filename),
        ("SHA-256", _hash(item.sha256, s)),
        ("MD5 (legacy)", _hash(item.md5, s)),
        ("Size", f"{human_size(item.size_bytes)} ({item.size_bytes:,} bytes)"),
        ("Detected type", f"{item.detected_type} ({item.mime_type})"),
        ("Integrity", _integrity(item, s)),
        ("Last verified", fmt_dt(item.last_verified_at or item.acquired_at)),
        ("Transfer check", transfer[item.transfer_verified]),
        ("Acquired", f"{fmt_dt(item.acquired_at)} by {item.acquired_by.full_name}"),
        ("Source", _ml(item.source, s.small)),
        ("File last modified (submitter)", fmt_dt(item.client_last_modified)),
    ]
    facts_rows = [(k, v) for k, v in (
        ("Device", facts.get("device")), ("Created / captured", captured), ("GPS position", gps),
        ("Software", " · ".join(facts.get("software") or []) or None), ("Author", facts.get("author")),
        ("Last modified by", facts.get("last_modified_by")), ("Dimensions", facts.get("dimensions")),
        ("Duration", f"{facts['duration_seconds']:.2f} s" if facts.get("duration_seconds") else None),
        ("Streams", "; ".join(facts.get("codecs") or []) or None),
    ) if v]
    rows += facts_rows or [("Embedded metadata", "No key metadata found")]

    out = [CondPageBreak(60 * mm),
           Paragraph(f"{_txt(item.label)} · {_txt(item.original_filename)}", s.h2),
           _kv_table(rows, s)]

    if item.flags:
        flag_rows = [[Paragraph(f'<font color="{SEVERITY_COLORS[f["severity"]].hexval()}"><b>{f["severity"].upper()}</b></font>', s.small),
                      Paragraph(f"<b>{_txt(f['title'])}</b><br/>{_txt(f['detail'])}", s.small)] for f in item.flags]
        out += [Spacer(1, 2 * mm), _p("Anomaly flags", s.cell_bold), _grid(["Severity", "Observation"], flag_rows, [20 * mm, 154 * mm], s)]
    else:
        out += [Spacer(1, 2 * mm), _p("Anomaly flags: none raised by the automatic checks.", s.small)]

    if item.notes:
        note_rows = [[_ml(f"{fmt_dt(n.created_at)}\n{n.author.full_name}", s.small), _ml(n.body, s.small)] for n in item.notes]
        out += [Spacer(1, 2 * mm), _p("Investigator notes", s.cell_bold), _grid(["Recorded", "Note"], note_rows, [40 * mm, 134 * mm], s)]
    return out


def _custody_section(ctx: ReportContext, s: _Styles) -> list:
    rows = []
    for ev in ctx.events:
        details = ev.details_dict
        summary = "; ".join(f"{k}: {fmt_detail(v)}" for k, v in details.items() if k not in ("text",))[:300]
        rows.append([_p(ev.id, s.small), _p(fmt_dt(ev.timestamp).replace(" UTC", ""), s.small), _p(ev.action, s.small),
                     _p(ev.actor, s.small), _p(ev.evidence.label if ev.evidence else "", s.small),
                     _p(summary, s.small), Paragraph(_txt(ev.entry_hash[:10]) + "…", s.mono)])
    verdict = ("Every entry matched its recorded hash and linked to its predecessor." if ctx.chain_valid
               else f"VERIFICATION FAILED: {ctx.chain_reason}.")
    return [
        PageBreak(),
        Paragraph("4. Chain of custody", s.h1),
        _p(f"{len(ctx.events)} events. {verdict}", s.body),
        Spacer(1, 2 * mm),
        _grid(["#", "Time (UTC)", "Action", "Actor", "Item", "Details", "Entry hash"], rows,
              [9 * mm, 28 * mm, 36 * mm, 24 * mm, 11 * mm, 46 * mm, 20 * mm], s),
    ]


def _method_section(ctx: ReportContext, s: _Styles) -> list:
    tools = ", ".join(f"{k} {v}" for k, v in ctx.tools.items() if v) or "none available"
    paras = [
        "<b>Preservation.</b> Each file was received as a byte stream and written once to a write-protected evidence vault. "
        "SHA-256 (primary) and MD5 (legacy compatibility only) were computed over the bytes as they were received. "
        "Uploads whose length differed from the announced length were rejected. Where the browser could, it independently "
        "computed SHA-256 before transfer, and the two values were compared.",
        "<b>Integrity verification.</b> Integrity is established by re-computing SHA-256 of the stored original and comparing it with the "
        "value recorded at acquisition. This was done for every item when this report was generated.",
        "<b>Custody log.</b> Every action is recorded with user, time (UTC) and details. Each entry includes the SHA-256 of "
        "the previous entry, forming a hash chain; altering, removing or reordering any entry breaks the chain and is detected.",
        f"<b>Metadata.</b> Embedded metadata was read (never written) using: {_txt(tools)}. Fields describing storage "
        "within Rotanev (vault file name, permissions, access times) are excluded. Embedded times without a timezone are "
        "reported as device-local time and are not converted.",
        "<b>Anomaly flags.</b> Automatic checks highlight indicators such as editing software, inconsistent dates, extension/content "
        "mismatch and missing camera metadata. They are investigative leads, not conclusions; each may have an innocent explanation "
        "and should be assessed by the examiner.",
        f"<b>Software.</b> Rotanev {_txt(ctx.app_version)}. All times are UTC unless stated otherwise.",
    ]
    return [Paragraph("5. Methodology and limitations", s.h1)] + [Paragraph(p, s.body) for p in paras]


def _signature(ctx: ReportContext, s: _Styles) -> list:
    t = Table([[_p("Examiner", s.cell_bold), _p("Signature", s.cell_bold), _p("Date", s.cell_bold)],
               [_p(ctx.generated_by.full_name, s.small), "", ""]],
              colWidths=[60 * mm, 70 * mm, 44 * mm], rowHeights=[None, 16 * mm], hAlign="LEFT")
    t.setStyle(TableStyle([("LINEBELOW", (0, 1), (-1, 1), 0.5, INK), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    return [KeepTogether([Spacer(1, 10 * mm), Paragraph("6. Declaration", s.h1),
                          Paragraph("I confirm that this report accurately reflects the evidence examined and the actions recorded "
                                    "in the custody log at the time of generation.", s.body), Spacer(1, 6 * mm), t])]


def build_pdf(path: Path, ctx: ReportContext) -> None:
    s = _Styles()
    story = _cover(ctx, s) + _case_section(ctx, s) + _evidence_summary(ctx, s)
    story += [PageBreak(), Paragraph("3. Evidence detail", s.h1)]
    for item in ctx.evidence:
        story += _evidence_detail(item, s)
    if not ctx.evidence:
        story.append(_p("No evidence items.", s.body))
    story += _custody_section(ctx, s) + [PageBreak()] + _method_section(ctx, s) + _signature(ctx, s)

    def decorate(canvas, doc):
        canvas.saveState()
        canvas.setFont(s.bold_font, 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(18 * mm, A4[1] - 12 * mm, "CONFIDENTIAL · DIGITAL EVIDENCE REPORT")
        canvas.drawRightString(A4[0] - 18 * mm, A4[1] - 12 * mm, ctx.label)
        canvas.setStrokeColor(RULE)
        canvas.line(18 * mm, 14 * mm, A4[0] - 18 * mm, 14 * mm)
        canvas.setFont(s.body.fontName, 7.5)
        canvas.drawString(18 * mm, 10 * mm, f"{ctx.case.case_number} · generated {fmt_dt(ctx.generated_at)} by Rotanev {ctx.app_version}")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(str(path), pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=18 * mm, bottomMargin=20 * mm, title=f"{ctx.label} · {ctx.case.case_number}",
                            author=ctx.generated_by.full_name, subject="Digital evidence examination report",
                            creator=f"Rotanev {ctx.app_version}")
    doc.build(story, onFirstPage=decorate, onLaterPages=decorate)
