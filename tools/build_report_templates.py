"""Generate executive-ready Thai and English Word (.docx) Report Skeletons for Forensic Analyzer.

Produces two standalone, upload-ready `.docx` templates under `report-templates/`
using ALL 34 tags from `app/services/report/report_skeleton.py:TAGS`:

  1. report-templates/forensic-report-template-th.docx
     Thai formal DFIR report (with English technical terms in brackets),
     TH SarabunPSK typography, Buddhist Era dates (`{{ date_be }}`),
     Cover + Front Matter + 9 Sections + ภาคผนวก ก/ข/ค.
  2. report-templates/forensic-report-template-en.docx
     English Executive & Technical Digital Forensics & Incident Response Report,
     Segoe UI typography, Cover + Front Matter + 9 Sections + Appendices A/B/C.

Usage (inside the container where python-docx & docxtpl are installed):

    python tools/build_report_templates.py [--out-dir report-templates]

Every generated `.docx` enforces strict ECMA-376 Part 1 child element ordering in
`w:rPr`, `w:pPr`, `w:tblPr`, `w:trPr`, `w:tcPr`, and `w:settings`, contains zero
external relationships or linked fields, and self-verifies via
`report_skeleton.check()` and OOXML schema-order inspection.
"""
from __future__ import annotations

import argparse
import io
import sys
import zipfile
from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor
from lxml import etree

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

# --- Modern Corporate Navy/Slate Palette ------------------------------------
HEX_NAVY_DARK = "0F2537"     # Cover band, primary accent
HEX_NAVY = "1B365D"          # H1 headings, table headers
HEX_STEEL = "2B5B84"         # H2 subheadings, accent borders
HEX_ICE = "F1F5F9"           # KPI cards, zebra rows, callout/table accents
HEX_ICE_ALT = "F8FAFC"       # Subtle label fill / figure frame background
HEX_BORDER = "CBD5E1"        # Soft slate table borders
HEX_BODY = "1E293B"          # Primary body text
HEX_MUTED = "475569"         # Captions, headers/footers, secondary labels
HEX_AI_BG = "FEF9C3"         # AI draft callout background
HEX_AI_BORDER = "D97706"     # AI draft callout left border
HEX_AI_TEXT = "92400E"       # AI draft callout header label
HEX_BADGE_BG = "E2E8F0"      # Classification pill / neutral accent
HEX_WHITE = "FFFFFF"

RGB_NAVY_DARK = RGBColor(0x0F, 0x25, 0x37)
RGB_NAVY = RGBColor(0x1B, 0x36, 0x5D)
RGB_STEEL = RGBColor(0x2B, 0x5B, 0x84)
RGB_BODY = RGBColor(0x1E, 0x29, 0x3B)
RGB_MUTED = RGBColor(0x47, 0x55, 0x69)
RGB_AI_TEXT = RGBColor(0x92, 0x40, 0x0E)
RGB_WHITE = RGBColor(0xFF, 0xFF, 0xFF)

# --- Strict ECMA-376 Part 1 child element ordering --------------------------
W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"

PPR_ORDER = [
    "pStyle", "keepNext", "keepLines", "pageBreakBefore", "framePr",
    "widowControl", "numPr", "suppressLineNumbers", "pBdr", "shd", "tabs",
    "suppressAutoHyphens", "kinsoku", "wordWrap", "overflowPunct",
    "topLinePunct", "autoSpaceDE", "autoSpaceDN", "bidi", "adjustRightInd",
    "snapToGrid", "spacing", "ind", "contextualSpacing", "mirrorIndents",
    "suppressOverlap", "jc", "textDirection", "textAlignment",
    "textboxTightWrap", "outlineLvl", "divId", "cnfStyle", "rPr", "sectPr",
    "pPrChange",
]

RPR_ORDER = [
    "rStyle", "rFonts", "b", "bCs", "i", "iCs", "caps", "smallCaps",
    "strike", "dstrike", "outline", "shadow", "emboss", "imprint", "noProof",
    "snapToGrid", "vanish", "webHidden", "color", "spacing", "w", "kern",
    "position", "sz", "szCs", "highlight", "u", "effect", "bdr", "shd",
    "fitText", "vertAlign", "rtl", "cs", "em", "lang", "eastAsianLayout",
    "specVanish", "oMath", "rPrChange",
]

TBLPR_ORDER = [
    "tblStyle", "tblpPr", "tblOverlap", "bidiVisual", "tblStyleRowBandSize",
    "tblStyleColBandSize", "tblW", "jc", "tblCellSpacing", "tblInd",
    "tblBorders", "shd", "tblLayout", "tblCellMar", "tblLook", "tblCaption",
    "tblDescription", "tblPrChange",
]

TRPR_ORDER = [
    "cnfStyle", "divId", "gridBefore", "gridAfter", "wBefore", "wAfter",
    "cantSplit", "trHeight", "tblHeader", "tblCellSpacing", "jc", "hidden",
    "ins", "del", "trPrChange",
]

TCPR_ORDER = [
    "cnfStyle", "tcW", "gridSpan", "hMerge", "vMerge", "tcBorders", "shd",
    "noWrap", "tcMar", "textDirection", "tcFitText", "vAlign", "hideMark",
    "headers", "cellIns", "cellDel", "cellMerge", "tcPrChange",
]

SETTINGS_ORDER = [
    "writeProtection", "view", "zoom", "removePersonalInformation",
    "removeDateAndTime", "doNotDisplayPageBoundaries",
    "displayBackgroundShape", "printPostScriptOverText",
    "printFractionalCharacterWidth", "printFormsData", "embedTrueTypeFonts",
    "embedSystemFonts", "saveSubsetFonts", "saveFormsData", "mirrorMargins",
    "alignBordersAndEdges", "bordersDoNotSurroundHeader",
    "bordersDoNotSurroundFooter", "gutterAtTop", "hideSpellingErrors",
    "hideGrammaticalErrors", "activeWritingStyle", "proofState",
    "formsDesign", "attachedTemplate", "linkStyles", "stylePaneFormatFilter",
    "stylePaneSortMethod", "documentType", "mailMerge", "revisionView",
    "trackRevisions", "doNotTrackMoves", "doNotTrackFormatting",
    "documentProtection", "autoFormatOverride", "styleLockTheme",
    "styleLockQFSet", "defaultTabStop", "autoHyphenation",
    "consecutiveHyphenLimit", "hyphenationZone", "doNotHyphenateCaps",
    "showEnvelope", "summaryLength", "clickAndTypeStyle", "defaultTableStyle",
    "evenAndOddHeaders", "bookFoldRevPrinting", "bookFoldPrinting",
    "bookFoldPrintingSheets", "drawingGridHorizontalSpacing",
    "drawingGridVerticalSpacing", "displayHorizontalDrawingGridEvery",
    "displayVerticalDrawingGridEvery", "doNotUseMarginsForDrawingGridOrigin",
    "drawingGridHorizontalOrigin", "drawingGridVerticalOrigin",
    "doNotShadeFormData", "noPunctuationKerning", "characterSpacingControl",
    "printTwoOnOne", "strictFirstAndLastChars", "noLineBreaksAfter",
    "noLineBreaksBefore", "savePreviewPicture", "doNotValidateAgainstSchema",
    "saveInvalidXml", "ignoreMixedContent", "alwaysShowPlaceholderText",
    "doNotDemarcateInvalidXml", "saveXmlDataOnly", "useXSLTWhenSaving",
    "saveThroughXslt", "showXMLTags", "alwaysMergeEmptyNamespace",
    "updateFields", "hdrShapeDefaults", "footnotePr", "endnotePr", "compat",
    "docVars", "rsids", "mathPr", "attachedSchema", "themeFontLang",
    "clrSchemeMapping", "doNotIncludeSubdocsInStats",
    "doNotAutoCompressPictures", "forceUpgrade", "captions",
    "readModeInkLockDown", "smartTagType", "schemaLibrary", "shapeDefaults",
    "doNotEmbedSmartTags", "decimalSymbol", "listSeparator",
]

SCHEMA_ORDERS: dict[str, list[str]] = {
    "pPr": PPR_ORDER,
    "rPr": RPR_ORDER,
    "tblPr": TBLPR_ORDER,
    "trPr": TRPR_ORDER,
    "tcPr": TCPR_ORDER,
}


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _insert_ordered(parent, child, order: list[str]) -> None:
    """Insert `child` into `parent` at its exact ECMA-376 schema rank, replacing
    any existing child with the same local tag."""
    target_loc = _local(child.tag)
    rank = {name: i for i, name in enumerate(order)}
    target_rank = rank.get(target_loc, len(order))
    for existing in list(parent):
        if isinstance(existing.tag, str) and _local(existing.tag) == target_loc:
            parent.remove(existing)
    for idx, existing in enumerate(list(parent)):
        if not isinstance(existing.tag, str):
            continue
        cur_rank = rank.get(_local(existing.tag), len(order))
        if cur_rank > target_rank:
            parent.insert(idx, child)
            return
    parent.append(child)


def _reorder_children(el, order: list[str]) -> None:
    """Normalize child element order in place to match `order`."""
    rank = {name: i for i, name in enumerate(order)}
    children = list(el)
    indexed = [
        (rank.get(_local(c.tag), len(order)) if isinstance(c.tag, str) else len(order), i, c)
        for i, c in enumerate(children)
    ]
    indexed.sort(key=lambda item: (item[0], item[1]))
    for c in children:
        el.remove(c)
    for _, _, c in indexed:
        el.append(c)


def _normalize_ooxml_order(doc: Document) -> None:
    """Enforce ECMA-376 child ordering across all XML parts of the document."""
    for part in doc.part.package.iter_parts():
        partname = str(part.partname)
        if not (partname.startswith("/word/") and partname.endswith(".xml")):
            continue
        el = getattr(part, "_element", None)
        if el is None:
            continue
        for node in el.iter():
            if not isinstance(node.tag, str):
                continue
            loc = _local(node.tag)
            if loc in SCHEMA_ORDERS:
                _reorder_children(node, SCHEMA_ORDERS[loc])


def validate_ooxml_order(docx_bytes: bytes) -> list[str]:
    """Verify every w:pPr, w:rPr, w:tblPr, w:trPr, w:tcPr in `word/*.xml` follows
    strict ECMA-376 child element order. Returns a list of violations (empty = clean)."""
    violations: list[str] = []
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)
    with zipfile.ZipFile(io.BytesIO(docx_bytes)) as zf:
        for info in sorted(zf.infolist(), key=lambda i: i.filename):
            if not (info.filename.startswith("word/") and info.filename.endswith(".xml")):
                continue
            root = etree.fromstring(zf.read(info.filename), parser=parser)
            for node in root.iter():
                if not isinstance(node.tag, str):
                    continue
                loc = _local(node.tag)
                order = SCHEMA_ORDERS.get(loc)
                if not order:
                    continue
                rank = {name: i for i, name in enumerate(order)}
                last_rank = -1
                last_name = ""
                for child in node:
                    if not isinstance(child.tag, str):
                        continue
                    cname = _local(child.tag)
                    crank = rank.get(cname)
                    if crank is None:
                        continue
                    if crank < last_rank:
                        violations.append(
                            f"{info.filename}: <w:{loc}> has <w:{cname}> after <w:{last_name}>"
                        )
                    last_rank = crank
                    last_name = cname
    return violations


# --- Low-level OOXML styling primitives -------------------------------------
def _set_run_props(
    run,
    *,
    font_name: str,
    size_pt: float,
    bold: bool = False,
    italic: bool = False,
    color_hex: str | None = HEX_BODY,
    lang: str | None = None,
) -> None:
    rPr = run._r.get_or_add_rPr()
    rFonts = OxmlElement("w:rFonts")
    rFonts.set(qn("w:ascii"), font_name)
    rFonts.set(qn("w:hAnsi"), font_name)
    rFonts.set(qn("w:cs"), font_name)
    rFonts.set(qn("w:eastAsia"), font_name)
    _insert_ordered(rPr, rFonts, RPR_ORDER)

    if bold:
        _insert_ordered(rPr, OxmlElement("w:b"), RPR_ORDER)
        _insert_ordered(rPr, OxmlElement("w:bCs"), RPR_ORDER)
    if italic:
        _insert_ordered(rPr, OxmlElement("w:i"), RPR_ORDER)
        _insert_ordered(rPr, OxmlElement("w:iCs"), RPR_ORDER)
    if color_hex:
        col = OxmlElement("w:color")
        col.set(qn("w:val"), color_hex)
        _insert_ordered(rPr, col, RPR_ORDER)
    half_pts = str(int(round(size_pt * 2)))
    sz = OxmlElement("w:sz")
    sz.set(qn("w:val"), half_pts)
    _insert_ordered(rPr, sz, RPR_ORDER)
    szCs = OxmlElement("w:szCs")
    szCs.set(qn("w:val"), half_pts)
    _insert_ordered(rPr, szCs, RPR_ORDER)
    if lang:
        lg = OxmlElement("w:lang")
        lg.set(qn("w:val"), "en-US" if lang == "en" else "en-US")
        if lang == "th":
            lg.set(qn("w:bidi"), "th-TH")
        _insert_ordered(rPr, lg, RPR_ORDER)


def _set_para_props(
    para,
    *,
    space_before_pt: float | None = None,
    space_after_pt: float | None = None,
    line_rule_mult: float | None = None,
    align: WD_ALIGN_PARAGRAPH | None = None,
    keep_with_next: bool = False,
    keep_together: bool = False,
    left_indent_cm: float | None = None,
    hanging_cm: float | None = None,
    outline_lvl: int | None = None,
    bottom_border_hex: str | None = None,
    bottom_border_sz: int = 8,
    left_border_hex: str | None = None,
    left_border_sz: int = 24,
    shd_hex: str | None = None,
) -> None:
    pPr = para._p.get_or_add_pPr()
    if keep_with_next:
        _insert_ordered(pPr, OxmlElement("w:keepNext"), PPR_ORDER)
    if keep_together:
        _insert_ordered(pPr, OxmlElement("w:keepLines"), PPR_ORDER)
    if bottom_border_hex or left_border_hex:
        pBdr = OxmlElement("w:pBdr")
        if left_border_hex:
            left = OxmlElement("w:left")
            left.set(qn("w:val"), "single")
            left.set(qn("w:sz"), str(left_border_sz))
            left.set(qn("w:space"), "8")
            left.set(qn("w:color"), left_border_hex)
            pBdr.append(left)
        if bottom_border_hex:
            bot = OxmlElement("w:bottom")
            bot.set(qn("w:val"), "single")
            bot.set(qn("w:sz"), str(bottom_border_sz))
            bot.set(qn("w:space"), "4")
            bot.set(qn("w:color"), bottom_border_hex)
            pBdr.append(bot)
        _insert_ordered(pPr, pBdr, PPR_ORDER)
    if shd_hex:
        shd = OxmlElement("w:shd")
        shd.set(qn("w:val"), "clear")
        shd.set(qn("w:color"), "auto")
        shd.set(qn("w:fill"), shd_hex)
        _insert_ordered(pPr, shd, PPR_ORDER)
    if space_before_pt is not None or space_after_pt is not None or line_rule_mult is not None:
        sp = OxmlElement("w:spacing")
        if space_before_pt is not None:
            sp.set(qn("w:before"), str(int(round(space_before_pt * 20))))
        if space_after_pt is not None:
            sp.set(qn("w:after"), str(int(round(space_after_pt * 20))))
        if line_rule_mult is not None:
            sp.set(qn("w:line"), str(int(round(line_rule_mult * 240))))
            sp.set(qn("w:lineRule"), "auto")
        _insert_ordered(pPr, sp, PPR_ORDER)
    if left_indent_cm is not None or hanging_cm is not None:
        ind = OxmlElement("w:ind")
        if left_indent_cm is not None:
            ind.set(qn("w:left"), str(int(round(left_indent_cm * 567))))
        if hanging_cm is not None:
            ind.set(qn("w:hanging"), str(int(round(hanging_cm * 567))))
        _insert_ordered(pPr, ind, PPR_ORDER)
    if align is not None:
        para.alignment = align
    if outline_lvl is not None:
        ol = OxmlElement("w:outlineLvl")
        ol.set(qn("w:val"), str(outline_lvl))
        _insert_ordered(pPr, ol, PPR_ORDER)


def _set_cell_shading(cell, hex_color: str) -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_color)
    _insert_ordered(tcPr, shd, TCPR_ORDER)


def _set_cell_margins(cell, top: int = 80, bottom: int = 80, left: int = 110, right: int = 110) -> None:
    """Margins in dxa (1 pt = 20 dxa)."""
    tcPr = cell._tc.get_or_add_tcPr()
    tcMar = OxmlElement("w:tcMar")
    for side, val in (("top", top), ("left", left), ("bottom", bottom), ("right", right)):
        el = OxmlElement(f"w:{side}")
        el.set(qn("w:w"), str(val))
        el.set(qn("w:type"), "dxa")
        tcMar.append(el)
    _insert_ordered(tcPr, tcMar, TCPR_ORDER)


def _set_cell_borders(
    cell,
    *,
    top: tuple[str, int, str] | None = None,
    bottom: tuple[str, int, str] | None = None,
    left: tuple[str, int, str] | None = None,
    right: tuple[str, int, str] | None = None,
) -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    tcBdr = OxmlElement("w:tcBorders")
    for side, spec in (("top", top), ("left", left), ("bottom", bottom), ("right", right)):
        if spec is None:
            continue
        val, sz, color = spec
        el = OxmlElement(f"w:{side}")
        el.set(qn("w:val"), val)
        el.set(qn("w:sz"), str(sz))
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), color)
        tcBdr.append(el)
    _insert_ordered(tcPr, tcBdr, TCPR_ORDER)


def _set_cell_width_cm(cell, width_cm: float) -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    tcW = OxmlElement("w:tcW")
    tcW.set(qn("w:w"), str(int(round(width_cm * 567))))
    tcW.set(qn("w:type"), "dxa")
    _insert_ordered(tcPr, tcW, TCPR_ORDER)


def _set_table_borders(table, border_hex: str = HEX_BORDER, *, outer_hex: str | None = None, inside_v: bool = True) -> None:
    tblPr = table._tbl.tblPr
    tblBdr = OxmlElement("w:tblBorders")
    outer = outer_hex or border_hex
    specs = [
        ("top", "single", 6, outer),
        ("left", "single", 4, outer),
        ("bottom", "single", 6, outer),
        ("right", "single", 4, outer),
        ("insideH", "single", 4, border_hex),
        ("insideV", "single" if inside_v else "none", 4 if inside_v else 0, border_hex),
    ]
    for side, val, sz, color in specs:
        el = OxmlElement(f"w:{side}")
        el.set(qn("w:val"), val)
        el.set(qn("w:sz"), str(sz))
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), color)
        tblBdr.append(el)
    _insert_ordered(tblPr, tblBdr, TBLPR_ORDER)


def _set_table_no_borders(table) -> None:
    tblPr = table._tbl.tblPr
    tblBdr = OxmlElement("w:tblBorders")
    for side in ("top", "left", "bottom", "right", "insideH", "insideV"):
        el = OxmlElement(f"w:{side}")
        el.set(qn("w:val"), "none")
        el.set(qn("w:sz"), "0")
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), "auto")
        tblBdr.append(el)
    _insert_ordered(tblPr, tblBdr, TBLPR_ORDER)


def _set_table_fixed_width(table, width_cm: float, col_widths_cm: list[float]) -> None:
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    tblPr = table._tbl.tblPr
    tblW = OxmlElement("w:tblW")
    tblW.set(qn("w:w"), str(int(round(width_cm * 567))))
    tblW.set(qn("w:type"), "dxa")
    _insert_ordered(tblPr, tblW, TBLPR_ORDER)
    layout = OxmlElement("w:tblLayout")
    layout.set(qn("w:type"), "fixed")
    _insert_ordered(tblPr, layout, TBLPR_ORDER)
    # Set tblGrid accurately so Word honors exact column proportions.
    tblGrid = table._tbl.tblGrid
    if tblGrid is not None:
        for child in list(tblGrid):
            tblGrid.remove(child)
        for w in col_widths_cm:
            gc = OxmlElement("w:gridCol")
            gc.set(qn("w:w"), str(int(round(w * 567))))
            tblGrid.append(gc)


def _mark_row_header(row) -> None:
    trPr = row._tr.get_or_add_trPr()
    _insert_ordered(trPr, OxmlElement("w:cantSplit"), TRPR_ORDER)
    _insert_ordered(trPr, OxmlElement("w:tblHeader"), TRPR_ORDER)


def _mark_row_cant_split(row) -> None:
    trPr = row._tr.get_or_add_trPr()
    _insert_ordered(trPr, OxmlElement("w:cantSplit"), TRPR_ORDER)


def _enable_update_fields(doc: Document) -> None:
    """Add <w:updateFields w:val='true'/> to word/settings.xml in ECMA-376 order."""
    settings = doc.settings.element
    uf = OxmlElement("w:updateFields")
    uf.set(qn("w:val"), "true")
    _insert_ordered(settings, uf, SETTINGS_ORDER)


def _add_zebra_table_style(doc: Document, style_id: str = "ForensicTable") -> str:
    """Register a clean Word table style with Navy firstRow and Ice Slate zebra banding."""
    styles_el = doc.styles.element
    for existing in list(styles_el):
        if existing.get(qn("w:styleId")) == style_id:
            return style_id

    st = OxmlElement("w:style")
    st.set(qn("w:type"), "table")
    st.set(qn("w:styleId"), style_id)

    name = OxmlElement("w:name")
    name.set(qn("w:val"), "Forensic Table")
    st.append(name)

    based = OxmlElement("w:basedOn")
    based.set(qn("w:val"), "TableNormal")
    st.append(based)

    tblPr = OxmlElement("w:tblPr")
    rband = OxmlElement("w:tblStyleRowBandSize")
    rband.set(qn("w:val"), "1")
    tblPr.append(rband)
    st.append(tblPr)

    # Odd body rows: subtle Ice Slate zebra fill
    band = OxmlElement("w:tblStylePr")
    band.set(qn("w:type"), "band1Horz")
    tcPr = OxmlElement("w:tcPr")
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), HEX_ICE)
    tcPr.append(shd)
    band.append(tcPr)
    st.append(band)

    styles_el.append(st)
    return style_id


def _apply_table_style(table, style_id: str) -> None:
    tblPr = table._tbl.tblPr
    ts = OxmlElement("w:tblStyle")
    ts.set(qn("w:val"), style_id)
    _insert_ordered(tblPr, ts, TBLPR_ORDER)
    look = OxmlElement("w:tblLook")
    look.set(qn("w:val"), "04A0")
    look.set(qn("w:firstRow"), "1")
    look.set(qn("w:lastRow"), "0")
    look.set(qn("w:firstColumn"), "0")
    look.set(qn("w:lastColumn"), "0")
    look.set(qn("w:noHBand"), "0")
    look.set(qn("w:noVBand"), "1")
    _insert_ordered(tblPr, look, TBLPR_ORDER)


def _add_field(para, instr: str, placeholder: str, *, font_name: str, size_pt: float, color_hex: str, italic: bool = False) -> None:
    """Insert a Word complex field (e.g. PAGE, NUMPAGES, TOC) cleanly."""
    r_begin = para.add_run()
    _set_run_props(r_begin, font_name=font_name, size_pt=size_pt, color_hex=color_hex)
    fc_begin = OxmlElement("w:fldChar")
    fc_begin.set(qn("w:fldCharType"), "begin")
    r_begin._r.append(fc_begin)

    r_instr = para.add_run()
    _set_run_props(r_instr, font_name=font_name, size_pt=size_pt, color_hex=color_hex)
    it = OxmlElement("w:instrText")
    it.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
    it.text = f" {instr} "
    r_instr._r.append(it)

    r_sep = para.add_run()
    _set_run_props(r_sep, font_name=font_name, size_pt=size_pt, color_hex=color_hex)
    fc_sep = OxmlElement("w:fldChar")
    fc_sep.set(qn("w:fldCharType"), "separate")
    r_sep._r.append(fc_sep)

    r_ph = para.add_run(placeholder)
    _set_run_props(r_ph, font_name=font_name, size_pt=size_pt, color_hex=color_hex, italic=italic)

    r_end = para.add_run()
    _set_run_props(r_end, font_name=font_name, size_pt=size_pt, color_hex=color_hex)
    fc_end = OxmlElement("w:fldChar")
    fc_end.set(qn("w:fldCharType"), "end")
    r_end._r.append(fc_end)


# --- High-level document builder --------------------------------------------
class TemplateBuilder:
    USABLE_WIDTH_CM = 17.4  # A4 (21.0cm) - 1.8cm left - 1.8cm right

    def __init__(self, lang: str) -> None:
        self.lang = lang
        self.is_th = lang == "th"
        self.font = "TH SarabunPSK" if self.is_th else "Segoe UI"
        # TH SarabunPSK renders optically smaller than Segoe UI, so sizes are tuned per script.
        self.sz_body = 14.0 if self.is_th else 10.0
        self.sz_table = 12.0 if self.is_th else 8.5
        self.sz_table_hdr = 12.5 if self.is_th else 8.5
        self.sz_small = 11.5 if self.is_th else 8.0
        self.sz_h1 = 18.0 if self.is_th else 14.5
        self.sz_h2 = 15.5 if self.is_th else 11.5
        self.sz_title = 28.0 if self.is_th else 23.0
        self.sz_subtitle = 17.0 if self.is_th else 12.5
        self.sz_kpi_val = 22.0 if self.is_th else 17.0
        self.sz_kpi_lbl = 11.5 if self.is_th else 8.0

        self.doc = Document()
        self.table_style_id = _add_zebra_table_style(self.doc)
        self._configure_base_styles()
        _enable_update_fields(self.doc)

    def _configure_base_styles(self) -> None:
        normal = self.doc.styles["Normal"]
        rPr = normal.element.get_or_add_rPr()
        rFonts = OxmlElement("w:rFonts")
        for attr in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
            rFonts.set(qn(attr), self.font)
        _insert_ordered(rPr, rFonts, RPR_ORDER)
        half_pts = str(int(round(self.sz_body * 2)))
        sz = OxmlElement("w:sz")
        sz.set(qn("w:val"), half_pts)
        _insert_ordered(rPr, sz, RPR_ORDER)
        szCs = OxmlElement("w:szCs")
        szCs.set(qn("w:val"), half_pts)
        _insert_ordered(rPr, szCs, RPR_ORDER)
        col = OxmlElement("w:color")
        col.set(qn("w:val"), HEX_BODY)
        _insert_ordered(rPr, col, RPR_ORDER)

        for level, (pt, color_hex) in ((1, (self.sz_h1, HEX_NAVY)), (2, (self.sz_h2, HEX_STEEL))):
            st = self.doc.styles[f"Heading {level}"]
            srPr = st.element.get_or_add_rPr()
            rf = OxmlElement("w:rFonts")
            for attr in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
                rf.set(qn(attr), self.font)
            _insert_ordered(srPr, rf, RPR_ORDER)
            _insert_ordered(srPr, OxmlElement("w:b"), RPR_ORDER)
            _insert_ordered(srPr, OxmlElement("w:bCs"), RPR_ORDER)
            sc = OxmlElement("w:color")
            sc.set(qn("w:val"), color_hex)
            _insert_ordered(srPr, sc, RPR_ORDER)
            hp = str(int(round(pt * 2)))
            ssz = OxmlElement("w:sz")
            ssz.set(qn("w:val"), hp)
            _insert_ordered(srPr, ssz, RPR_ORDER)
            sszCs = OxmlElement("w:szCs")
            sszCs.set(qn("w:val"), hp)
            _insert_ordered(srPr, sszCs, RPR_ORDER)
            spPr = st.element.get_or_add_pPr()
            _insert_ordered(spPr, OxmlElement("w:keepNext"), PPR_ORDER)
            _insert_ordered(spPr, OxmlElement("w:keepLines"), PPR_ORDER)
            ol = OxmlElement("w:outlineLvl")
            ol.set(qn("w:val"), str(level - 1))
            _insert_ordered(spPr, ol, PPR_ORDER)

    def _setup_a4_section(self, section, *, first_page_blank: bool = False, with_chrome: bool = True, classification_short: str = "") -> None:
        section.page_width = Cm(21.0)
        section.page_height = Cm(29.7)
        section.left_margin = Cm(1.8)
        section.right_margin = Cm(1.8)
        section.top_margin = Cm(2.0)
        section.bottom_margin = Cm(2.0)
        section.header_distance = Cm(1.0)
        section.footer_distance = Cm(1.0)
        section.different_first_page_header_footer = first_page_blank

        if not with_chrome:
            section.header.is_linked_to_previous = False
            section.footer.is_linked_to_previous = False
            return

        section.header.is_linked_to_previous = False
        section.footer.is_linked_to_previous = False

        # Running Header: Project | Customer with thin steel bottom rule
        hp = section.header.paragraphs[0]
        hp.text = ""
        _set_para_props(
            hp,
            space_before_pt=0,
            space_after_pt=4,
            align=WD_ALIGN_PARAGRAPH.RIGHT,
            bottom_border_hex=HEX_BORDER,
            bottom_border_sz=4,
        )
        r1 = hp.add_run("{{ project }}")
        _set_run_props(r1, font_name=self.font, size_pt=self.sz_small, bold=True, color_hex=HEX_NAVY, lang=self.lang)
        r2 = hp.add_run("  |  ")
        _set_run_props(r2, font_name=self.font, size_pt=self.sz_small, color_hex=HEX_BORDER, lang=self.lang)
        r3 = hp.add_run("{{ customer }}")
        _set_run_props(r3, font_name=self.font, size_pt=self.sz_small, color_hex=HEX_MUTED, lang=self.lang)

        # Running Footer: 2-column borderless layout (Classification left | Page X of Y right)
        fp = section.footer.paragraphs[0]
        fp.text = ""
        _set_para_props(fp, space_before_pt=0, space_after_pt=0)
        ftbl = section.footer.add_table(rows=1, cols=2, width=Cm(self.USABLE_WIDTH_CM))
        _set_table_no_borders(ftbl)
        _set_table_fixed_width(ftbl, self.USABLE_WIDTH_CM, [11.4, 6.0])
        c_left, c_right = ftbl.rows[0].cells
        _set_cell_width_cm(c_left, 11.4)
        _set_cell_width_cm(c_right, 6.0)
        _set_cell_borders(c_left, top=("single", 4, HEX_BORDER))
        _set_cell_borders(c_right, top=("single", 4, HEX_BORDER))
        _set_cell_margins(c_left, top=60, bottom=0, left=0, right=40)
        _set_cell_margins(c_right, top=60, bottom=0, left=40, right=0)

        pl = c_left.paragraphs[0]
        _set_para_props(pl, space_before_pt=0, space_after_pt=0, align=WD_ALIGN_PARAGRAPH.LEFT)
        rl = pl.add_run(classification_short)
        _set_run_props(rl, font_name=self.font, size_pt=self.sz_small, bold=True, color_hex=HEX_MUTED, lang=self.lang)

        pr = c_right.paragraphs[0]
        _set_para_props(pr, space_before_pt=0, space_after_pt=0, align=WD_ALIGN_PARAGRAPH.RIGHT)
        lbl_page = "หน้า " if self.is_th else "Page "
        lbl_of = " จาก " if self.is_th else " of "
        r_p1 = pr.add_run(lbl_page)
        _set_run_props(r_p1, font_name=self.font, size_pt=self.sz_small, color_hex=HEX_MUTED, lang=self.lang)
        _add_field(pr, "PAGE", "1", font_name=self.font, size_pt=self.sz_small, color_hex=HEX_NAVY)
        r_p2 = pr.add_run(lbl_of)
        _set_run_props(r_p2, font_name=self.font, size_pt=self.sz_small, color_hex=HEX_MUTED, lang=self.lang)
        _add_field(pr, "NUMPAGES", "1", font_name=self.font, size_pt=self.sz_small, color_hex=HEX_NAVY)

    def add_h1(self, text: str, *, page_break_before: bool = False) -> None:
        p = self.doc.add_paragraph(style="Heading 1")
        _set_para_props(
            p,
            space_before_pt=14 if not page_break_before else 0,
            space_after_pt=6,
            keep_with_next=True,
            keep_together=True,
            outline_lvl=0,
            bottom_border_hex=HEX_NAVY,
            bottom_border_sz=10,
        )
        if page_break_before:
            _insert_ordered(p._p.get_or_add_pPr(), OxmlElement("w:pageBreakBefore"), PPR_ORDER)
        r = p.add_run(text)
        _set_run_props(r, font_name=self.font, size_pt=self.sz_h1, bold=True, color_hex=HEX_NAVY, lang=self.lang)

    def add_h2(self, text: str) -> None:
        p = self.doc.add_paragraph(style="Heading 2")
        _set_para_props(
            p,
            space_before_pt=10,
            space_after_pt=4,
            keep_with_next=True,
            keep_together=True,
            outline_lvl=1,
        )
        r = p.add_run(text)
        _set_run_props(r, font_name=self.font, size_pt=self.sz_h2, bold=True, color_hex=HEX_STEEL, lang=self.lang)

    def add_body(self, text: str, *, bold: bool = False, italic: bool = False, color_hex: str = HEX_BODY, space_after_pt: float = 5.0, align: WD_ALIGN_PARAGRAPH = WD_ALIGN_PARAGRAPH.LEFT) -> None:
        p = self.doc.add_paragraph()
        _set_para_props(p, space_before_pt=0, space_after_pt=space_after_pt, line_rule_mult=1.18, align=align)
        r = p.add_run(text)
        _set_run_props(r, font_name=self.font, size_pt=self.sz_body, bold=bold, italic=italic, color_hex=color_hex, lang=self.lang)

    def add_kv_paragraphs(self, pairs: list[tuple[str, str]]) -> None:
        """Compact 2-column metadata / key-value table with Ice Slate label column."""
        tbl = self.doc.add_table(rows=len(pairs), cols=2)
        _set_table_borders(tbl, HEX_BORDER, outer_hex=HEX_STEEL)
        widths = [5.4, 12.0]
        _set_table_fixed_width(tbl, self.USABLE_WIDTH_CM, widths)
        for row, (label, val) in zip(tbl.rows, pairs):
            _mark_row_cant_split(row)
            c0, c1 = row.cells
            _set_cell_width_cm(c0, widths[0])
            _set_cell_width_cm(c1, widths[1])
            _set_cell_shading(c0, HEX_ICE)
            _set_cell_margins(c0, top=70, bottom=70, left=110, right=100)
            _set_cell_margins(c1, top=70, bottom=70, left=110, right=100)
            c0.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            c1.vertical_alignment = WD_ALIGN_VERTICAL.CENTER

            p0 = c0.paragraphs[0]
            _set_para_props(p0, space_before_pt=0, space_after_pt=0, line_rule_mult=1.12)
            r0 = p0.add_run(label)
            _set_run_props(r0, font_name=self.font, size_pt=self.sz_table, bold=True, color_hex=HEX_NAVY, lang=self.lang)

            p1 = c1.paragraphs[0]
            _set_para_props(p1, space_before_pt=0, space_after_pt=0, line_rule_mult=1.12)
            r1 = p1.add_run(val)
            _set_run_props(r1, font_name=self.font, size_pt=self.sz_table, color_hex=HEX_BODY, lang=self.lang)

        sp = self.doc.add_paragraph()
        _set_para_props(sp, space_before_pt=0, space_after_pt=4)

    def add_loop_table(
        self,
        headers: list[str],
        col_widths_cm: list[float],
        loop_var: str,
        collection_expr: str,
        cell_exprs: list[str],
        *,
        alignments: list[WD_ALIGN_PARAGRAPH] | None = None,
    ) -> None:
        """Create a repeating-header corporate table using docxtpl {%tr for ... %} rows."""
        assert len(headers) == len(col_widths_cm) == len(cell_exprs)
        total_w = round(sum(col_widths_cm), 2)
        assert abs(total_w - self.USABLE_WIDTH_CM) <= 0.15, f"col widths {total_w} != {self.USABLE_WIDTH_CM}"
        ncols = len(headers)
        tbl = self.doc.add_table(rows=4, cols=ncols)
        _apply_table_style(tbl, self.table_style_id)
        _set_table_borders(tbl, HEX_BORDER, outer_hex=HEX_NAVY)
        _set_table_fixed_width(tbl, self.USABLE_WIDTH_CM, col_widths_cm)

        # Row 0: Navy header row (repeats on page break)
        hdr_row = tbl.rows[0]
        _mark_row_header(hdr_row)
        for idx, (cell, text, w) in enumerate(zip(hdr_row.cells, headers, col_widths_cm)):
            _set_cell_width_cm(cell, w)
            _set_cell_shading(cell, HEX_NAVY)
            _set_cell_margins(cell, top=85, bottom=85, left=80, right=80)
            cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            p = cell.paragraphs[0]
            al = alignments[idx] if alignments else WD_ALIGN_PARAGRAPH.LEFT
            _set_para_props(p, space_before_pt=0, space_after_pt=0, line_rule_mult=1.08, align=al)
            r = p.add_run(text)
            _set_run_props(r, font_name=self.font, size_pt=self.sz_table_hdr, bold=True, color_hex=HEX_WHITE, lang=self.lang)

        # Row 1: {%tr for <var> in <collection> %} (stripped by docxtpl)
        open_row = tbl.rows[1]
        for idx, (cell, w) in enumerate(zip(open_row.cells, col_widths_cm)):
            _set_cell_width_cm(cell, w)
            p = cell.paragraphs[0]
            _set_para_props(p, space_before_pt=0, space_after_pt=0)
            if idx == 0:
                r = p.add_run(f"{{%tr for {loop_var} in {collection_expr} %}}")
                _set_run_props(r, font_name=self.font, size_pt=self.sz_table, color_hex=HEX_MUTED)

        # Row 2: Data row (repeated per item; cantSplit keeps each row intact)
        data_row = tbl.rows[2]
        _mark_row_cant_split(data_row)
        for idx, (cell, expr, w) in enumerate(zip(data_row.cells, cell_exprs, col_widths_cm)):
            _set_cell_width_cm(cell, w)
            _set_cell_margins(cell, top=65, bottom=65, left=80, right=80)
            cell.vertical_alignment = WD_ALIGN_VERTICAL.TOP
            p = cell.paragraphs[0]
            al = alignments[idx] if alignments else WD_ALIGN_PARAGRAPH.LEFT
            _set_para_props(p, space_before_pt=0, space_after_pt=0, line_rule_mult=1.10, align=al)
            r = p.add_run(expr)
            _set_run_props(r, font_name=self.font, size_pt=self.sz_table, color_hex=HEX_BODY, lang=self.lang)

        # Row 3: {%tr endfor %} (stripped by docxtpl)
        close_row = tbl.rows[3]
        for idx, (cell, w) in enumerate(zip(close_row.cells, col_widths_cm)):
            _set_cell_width_cm(cell, w)
            p = cell.paragraphs[0]
            _set_para_props(p, space_before_pt=0, space_after_pt=0)
            if idx == 0:
                r = p.add_run("{%tr endfor %}")
                _set_run_props(r, font_name=self.font, size_pt=self.sz_table, color_hex=HEX_MUTED)

        sp = self.doc.add_paragraph()
        _set_para_props(sp, space_before_pt=0, space_after_pt=4)

    def add_placeholder_table(
        self,
        headers: list[str],
        col_widths_cm: list[float],
        rows: list[list[str]],
        *,
        alignments: list[WD_ALIGN_PARAGRAPH] | None = None,
    ) -> None:
        """Create a pre-formatted editable placeholder table for the analyst to fill in Word."""
        assert len(headers) == len(col_widths_cm)
        total_w = round(sum(col_widths_cm), 2)
        assert abs(total_w - self.USABLE_WIDTH_CM) <= 0.15, f"col widths {total_w} != {self.USABLE_WIDTH_CM}"
        ncols = len(headers)
        tbl = self.doc.add_table(rows=1 + len(rows), cols=ncols)
        _apply_table_style(tbl, self.table_style_id)
        _set_table_borders(tbl, HEX_BORDER, outer_hex=HEX_NAVY)
        _set_table_fixed_width(tbl, self.USABLE_WIDTH_CM, col_widths_cm)

        # Row 0: Navy header row (repeats on page break)
        hdr_row = tbl.rows[0]
        _mark_row_header(hdr_row)
        for idx, (cell, text, w) in enumerate(zip(hdr_row.cells, headers, col_widths_cm)):
            _set_cell_width_cm(cell, w)
            _set_cell_shading(cell, HEX_NAVY)
            _set_cell_margins(cell, top=85, bottom=85, left=80, right=80)
            cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            p = cell.paragraphs[0]
            al = alignments[idx] if alignments else WD_ALIGN_PARAGRAPH.LEFT
            _set_para_props(p, space_before_pt=0, space_after_pt=0, line_rule_mult=1.08, align=al)
            r = p.add_run(text)
            _set_run_props(r, font_name=self.font, size_pt=self.sz_table_hdr, bold=True, color_hex=HEX_WHITE, lang=self.lang)

        for r_idx, row_vals in enumerate(rows, 1):
            assert len(row_vals) == ncols
            trow = tbl.rows[r_idx]
            _mark_row_cant_split(trow)
            for idx, (cell, val, w) in enumerate(zip(trow.cells, row_vals, col_widths_cm)):
                _set_cell_width_cm(cell, w)
                _set_cell_margins(cell, top=65, bottom=65, left=80, right=80)
                cell.vertical_alignment = WD_ALIGN_VERTICAL.TOP
                p = cell.paragraphs[0]
                al = alignments[idx] if alignments else WD_ALIGN_PARAGRAPH.LEFT
                _set_para_props(p, space_before_pt=0, space_after_pt=0, line_rule_mult=1.10, align=al)
                if val:
                    is_hint = val.startswith("[") and val.endswith("]")
                    r = p.add_run(val)
                    _set_run_props(
                        r,
                        font_name=self.font,
                        size_pt=self.sz_table,
                        italic=is_hint,
                        color_hex=HEX_MUTED if is_hint else HEX_BODY,
                        lang=self.lang,
                    )

        sp = self.doc.add_paragraph()
        _set_para_props(sp, space_before_pt=0, space_after_pt=4)

    def add_ai_callout_loop(self, title: str, notice: str, loop_var: str, collection_expr: str, *, bullet: bool = False) -> None:
        """Warm amber-bordered AI Draft Callout Box containing a {%p for ... %} loop.
        The notice paragraph always remains inside the cell even if the collection is empty,
        ensuring valid OOXML (<w:tc> always contains >= 1 <w:p>)."""
        tbl = self.doc.add_table(rows=1, cols=1)
        _set_table_no_borders(tbl)
        _set_table_fixed_width(tbl, self.USABLE_WIDTH_CM, [self.USABLE_WIDTH_CM])
        cell = tbl.rows[0].cells[0]
        _set_cell_width_cm(cell, self.USABLE_WIDTH_CM)
        _set_cell_shading(cell, HEX_AI_BG)
        _set_cell_margins(cell, top=110, bottom=110, left=160, right=140)
        _set_cell_borders(
            cell,
            top=("single", 4, HEX_AI_BORDER),
            bottom=("single", 4, HEX_AI_BORDER),
            right=("single", 4, HEX_AI_BORDER),
            left=("single", 24, HEX_AI_BORDER),
        )

        # Banner title inside callout
        p_hdr = cell.paragraphs[0]
        _set_para_props(p_hdr, space_before_pt=0, space_after_pt=3, keep_with_next=True)
        r_hdr = p_hdr.add_run(title)
        _set_run_props(r_hdr, font_name=self.font, size_pt=self.sz_table_hdr, bold=True, color_hex=HEX_AI_TEXT, lang=self.lang)

        # Notice paragraph (always preserved)
        p_note = cell.add_paragraph()
        _set_para_props(p_note, space_before_pt=0, space_after_pt=6, line_rule_mult=1.12)
        r_note = p_note.add_run(notice)
        _set_run_props(r_note, font_name=self.font, size_pt=self.sz_small, italic=True, color_hex=HEX_MUTED, lang=self.lang)

        # {%p for ... %}
        p_open = cell.add_paragraph()
        _set_para_props(p_open, space_before_pt=0, space_after_pt=0)
        r_open = p_open.add_run(f"{{%p for {loop_var} in {collection_expr} %}}")
        _set_run_props(r_open, font_name=self.font, size_pt=self.sz_small, color_hex=HEX_MUTED)

        # Item paragraph
        p_item = cell.add_paragraph()
        if bullet:
            _set_para_props(p_item, space_before_pt=1, space_after_pt=4, line_rule_mult=1.18, left_indent_cm=0.5, hanging_cm=0.3)
            r_item = p_item.add_run(f"•  {{{{ {loop_var} }}}}")
        else:
            _set_para_props(p_item, space_before_pt=1, space_after_pt=5, line_rule_mult=1.18)
            r_item = p_item.add_run(f"{{{{ {loop_var} }}}}")
        _set_run_props(r_item, font_name=self.font, size_pt=self.sz_body, color_hex=HEX_BODY, lang=self.lang)

        # {%p endfor %}
        p_close = cell.add_paragraph()
        _set_para_props(p_close, space_before_pt=0, space_after_pt=0)
        r_close = p_close.add_run("{%p endfor %}")
        _set_run_props(r_close, font_name=self.font, size_pt=self.sz_small, color_hex=HEX_MUTED)

        sp = self.doc.add_paragraph()
        _set_para_props(sp, space_before_pt=0, space_after_pt=5)

    def add_bullet_loop(self, loop_var: str, collection_expr: str) -> None:
        p_open = self.doc.add_paragraph()
        _set_para_props(p_open, space_before_pt=0, space_after_pt=0)
        r_open = p_open.add_run(f"{{%p for {loop_var} in {collection_expr} %}}")
        _set_run_props(r_open, font_name=self.font, size_pt=self.sz_small, color_hex=HEX_MUTED)

        p_item = self.doc.add_paragraph()
        _set_para_props(p_item, space_before_pt=1, space_after_pt=4, line_rule_mult=1.16, left_indent_cm=0.65, hanging_cm=0.35)
        r_item = p_item.add_run(f"•  {{{{ {loop_var} }}}}")
        _set_run_props(r_item, font_name=self.font, size_pt=self.sz_body, color_hex=HEX_BODY, lang=self.lang)

        p_close = self.doc.add_paragraph()
        _set_para_props(p_close, space_before_pt=0, space_after_pt=4)
        r_close = p_close.add_run("{%p endfor %}")
        _set_run_props(r_close, font_name=self.font, size_pt=self.sz_small, color_hex=HEX_MUTED)

    def add_kpi_strip(self, cards: list[tuple[str, str]]) -> None:
        """4-column Ice Slate executive KPI summary strip."""
        n = len(cards)
        w = round(self.USABLE_WIDTH_CM / n, 2)
        widths = [w] * (n - 1) + [round(self.USABLE_WIDTH_CM - w * (n - 1), 2)]
        tbl = self.doc.add_table(rows=1, cols=n)
        _set_table_borders(tbl, HEX_WHITE, outer_hex=HEX_BORDER)
        _set_table_fixed_width(tbl, self.USABLE_WIDTH_CM, widths)
        row = tbl.rows[0]
        _mark_row_cant_split(row)
        for cell, (value_expr, label), cw in zip(row.cells, cards, widths):
            _set_cell_width_cm(cell, cw)
            _set_cell_shading(cell, HEX_ICE)
            _set_cell_margins(cell, top=110, bottom=110, left=90, right=90)
            _set_cell_borders(
                cell,
                top=("single", 18, HEX_NAVY),
                bottom=("single", 4, HEX_BORDER),
                left=("single", 6, HEX_WHITE),
                right=("single", 6, HEX_WHITE),
            )
            cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER

            pv = cell.paragraphs[0]
            _set_para_props(pv, space_before_pt=0, space_after_pt=2, align=WD_ALIGN_PARAGRAPH.CENTER)
            rv = pv.add_run(value_expr)
            _set_run_props(rv, font_name=self.font, size_pt=self.sz_kpi_val, bold=True, color_hex=HEX_NAVY_DARK, lang=self.lang)

            pl = cell.add_paragraph()
            _set_para_props(pl, space_before_pt=0, space_after_pt=0, line_rule_mult=1.08, align=WD_ALIGN_PARAGRAPH.CENTER)
            rl = pl.add_run(label)
            _set_run_props(rl, font_name=self.font, size_pt=self.sz_kpi_lbl, bold=True, color_hex=HEX_MUTED, lang=self.lang)

        sp = self.doc.add_paragraph()
        _set_para_props(sp, space_before_pt=0, space_after_pt=6)

    def add_info_box(self, title: str, body_text: str) -> None:
        tbl = self.doc.add_table(rows=1, cols=1)
        _set_table_no_borders(tbl)
        _set_table_fixed_width(tbl, self.USABLE_WIDTH_CM, [self.USABLE_WIDTH_CM])
        cell = tbl.rows[0].cells[0]
        _set_cell_width_cm(cell, self.USABLE_WIDTH_CM)
        _set_cell_shading(cell, HEX_ICE)
        _set_cell_margins(cell, top=100, bottom=100, left=150, right=140)
        _set_cell_borders(
            cell,
            top=("single", 4, HEX_BORDER),
            bottom=("single", 4, HEX_BORDER),
            right=("single", 4, HEX_BORDER),
            left=("single", 20, HEX_STEEL),
        )
        p0 = cell.paragraphs[0]
        _set_para_props(p0, space_before_pt=0, space_after_pt=3, keep_with_next=True)
        r0 = p0.add_run(title)
        _set_run_props(r0, font_name=self.font, size_pt=self.sz_table_hdr, bold=True, color_hex=HEX_NAVY, lang=self.lang)

        p1 = cell.add_paragraph()
        _set_para_props(p1, space_before_pt=0, space_after_pt=0, line_rule_mult=1.15)
        r1 = p1.add_run(body_text)
        _set_run_props(r1, font_name=self.font, size_pt=self.sz_table, color_hex=HEX_BODY, lang=self.lang)

        sp = self.doc.add_paragraph()
        _set_para_props(sp, space_before_pt=0, space_after_pt=5)

    def add_figure_container(self, image_expr: str, caption: str) -> None:
        """Centered container sized cleanly for a 160mm InlineImage inside A4 1.8cm margins."""
        tbl = self.doc.add_table(rows=1, cols=1)
        _set_table_no_borders(tbl)
        _set_table_fixed_width(tbl, self.USABLE_WIDTH_CM, [self.USABLE_WIDTH_CM])
        row = tbl.rows[0]
        _mark_row_cant_split(row)
        cell = row.cells[0]
        _set_cell_width_cm(cell, self.USABLE_WIDTH_CM)
        _set_cell_shading(cell, HEX_ICE_ALT)
        _set_cell_margins(cell, top=120, bottom=100, left=80, right=80)
        _set_cell_borders(
            cell,
            top=("single", 6, HEX_BORDER),
            bottom=("single", 6, HEX_BORDER),
            left=("single", 6, HEX_BORDER),
            right=("single", 6, HEX_BORDER),
        )
        p_img = cell.paragraphs[0]
        _set_para_props(p_img, space_before_pt=0, space_after_pt=6, align=WD_ALIGN_PARAGRAPH.CENTER, keep_with_next=True)
        r_img = p_img.add_run(image_expr)
        _set_run_props(r_img, font_name=self.font, size_pt=self.sz_small, color_hex=HEX_MUTED, lang=self.lang)

        p_cap = cell.add_paragraph()
        _set_para_props(p_cap, space_before_pt=0, space_after_pt=0, align=WD_ALIGN_PARAGRAPH.CENTER)
        r_cap = p_cap.add_run(caption)
        _set_run_props(r_cap, font_name=self.font, size_pt=self.sz_small, italic=True, color_hex=HEX_MUTED, lang=self.lang)

        sp = self.doc.add_paragraph()
        _set_para_props(sp, space_before_pt=0, space_after_pt=6)

    def build_cover(self, copy: dict) -> None:
        sec1 = self.doc.sections[0]
        self._setup_a4_section(sec1, first_page_blank=True, with_chrome=False)

        # Top Deep Navy Accent Bar
        bar = self.doc.add_table(rows=1, cols=1)
        _set_table_no_borders(bar)
        _set_table_fixed_width(bar, self.USABLE_WIDTH_CM, [self.USABLE_WIDTH_CM])
        bc = bar.rows[0].cells[0]
        _set_cell_width_cm(bc, self.USABLE_WIDTH_CM)
        _set_cell_shading(bc, HEX_NAVY_DARK)
        _set_cell_margins(bc, top=90, bottom=90, left=140, right=140)
        bp = bc.paragraphs[0]
        _set_para_props(bp, space_before_pt=0, space_after_pt=0, align=WD_ALIGN_PARAGRAPH.LEFT)
        br = bp.add_run(copy["cover_kicker"])
        _set_run_props(br, font_name=self.font, size_pt=self.sz_small, bold=True, color_hex=HEX_WHITE, lang=self.lang)

        sp = self.doc.add_paragraph()
        _set_para_props(sp, space_before_pt=12, space_after_pt=8)

        # Framed Logo / Letterhead Placeholder Box (zero external images)
        logo = self.doc.add_table(rows=1, cols=1)
        _set_table_no_borders(logo)
        _set_table_fixed_width(logo, 7.6, [7.6])
        logo.alignment = WD_TABLE_ALIGNMENT.LEFT
        lc = logo.rows[0].cells[0]
        _set_cell_width_cm(lc, 7.6)
        _set_cell_shading(lc, HEX_ICE_ALT)
        _set_cell_margins(lc, top=220, bottom=220, left=140, right=140)
        _set_cell_borders(
            lc,
            top=("dashed", 6, HEX_BORDER),
            bottom=("dashed", 6, HEX_BORDER),
            left=("dashed", 6, HEX_BORDER),
            right=("dashed", 6, HEX_BORDER),
        )
        lp = lc.paragraphs[0]
        _set_para_props(lp, space_before_pt=0, space_after_pt=0, align=WD_ALIGN_PARAGRAPH.CENTER)
        lr = lp.add_run(copy["logo_placeholder"])
        _set_run_props(lr, font_name=self.font, size_pt=self.sz_small, italic=True, color_hex=HEX_MUTED, lang=self.lang)

        sp2 = self.doc.add_paragraph()
        _set_para_props(sp2, space_before_pt=28, space_after_pt=6)

        # Report Title + Subtitle
        pt = self.doc.add_paragraph()
        _set_para_props(pt, space_before_pt=0, space_after_pt=6, line_rule_mult=1.12)
        rt = pt.add_run(copy["cover_title"])
        _set_run_props(rt, font_name=self.font, size_pt=self.sz_title, bold=True, color_hex=HEX_NAVY_DARK, lang=self.lang)

        ps = self.doc.add_paragraph()
        _set_para_props(ps, space_before_pt=0, space_after_pt=18, bottom_border_hex=HEX_STEEL, bottom_border_sz=12)
        rs = ps.add_run(copy["cover_subtitle"])
        _set_run_props(rs, font_name=self.font, size_pt=self.sz_subtitle, color_hex=HEX_STEEL, lang=self.lang)

        # Highlighted Customer & Project Block
        cp = self.doc.add_table(rows=2, cols=2)
        _set_table_borders(cp, HEX_BORDER, outer_hex=HEX_NAVY)
        widths = [5.0, 12.4]
        _set_table_fixed_width(cp, self.USABLE_WIDTH_CM, widths)
        for row, (lbl, val, val_bold, val_color) in zip(
            cp.rows,
            [
                (copy["lbl_customer"], "{{ customer }}", True, HEX_NAVY_DARK),
                (copy["lbl_project"], "{{ project }}", True, HEX_STEEL),
            ],
        ):
            _mark_row_cant_split(row)
            c0, c1 = row.cells
            _set_cell_width_cm(c0, widths[0])
            _set_cell_width_cm(c1, widths[1])
            _set_cell_shading(c0, HEX_NAVY)
            _set_cell_shading(c1, HEX_ICE)
            _set_cell_margins(c0, top=110, bottom=110, left=130, right=110)
            _set_cell_margins(c1, top=110, bottom=110, left=140, right=120)
            c0.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            c1.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            p0 = c0.paragraphs[0]
            _set_para_props(p0, space_before_pt=0, space_after_pt=0)
            r0 = p0.add_run(lbl)
            _set_run_props(r0, font_name=self.font, size_pt=self.sz_body, bold=True, color_hex=HEX_WHITE, lang=self.lang)
            p1 = c1.paragraphs[0]
            _set_para_props(p1, space_before_pt=0, space_after_pt=0)
            r1 = p1.add_run(val)
            _set_run_props(r1, font_name=self.font, size_pt=self.sz_h2, bold=val_bold, color_hex=val_color, lang=self.lang)

        sp3 = self.doc.add_paragraph()
        _set_para_props(sp3, space_before_pt=18, space_after_pt=6)

        # Cover Metadata Table (Version, Date B.E., Prepared by)
        self.add_kv_paragraphs([
            (copy["lbl_version"], "{{ version }}"),
            (copy["lbl_date"], "{{ date_be }}"),
            (copy["lbl_prepared_by"], "{{ author.name }}"),
            (copy["lbl_status"], copy["cover_draft_status"]),
        ])

        sp4 = self.doc.add_paragraph()
        _set_para_props(sp4, space_before_pt=46, space_after_pt=0)

        # Bottom Classification Banner
        cb = self.doc.add_table(rows=1, cols=1)
        _set_table_no_borders(cb)
        _set_table_fixed_width(cb, self.USABLE_WIDTH_CM, [self.USABLE_WIDTH_CM])
        cc = cb.rows[0].cells[0]
        _set_cell_width_cm(cc, self.USABLE_WIDTH_CM)
        _set_cell_shading(cc, HEX_NAVY_DARK)
        _set_cell_margins(cc, top=100, bottom=100, left=120, right=120)
        ccp = cc.paragraphs[0]
        _set_para_props(ccp, space_before_pt=0, space_after_pt=0, align=WD_ALIGN_PARAGRAPH.CENTER)
        ccr = ccp.add_run(copy["classification_banner"])
        _set_run_props(ccr, font_name=self.font, size_pt=self.sz_table_hdr, bold=True, color_hex=HEX_WHITE, lang=self.lang)

    def build_front_matter(self, copy: dict) -> None:
        sec2 = self.doc.add_section(WD_SECTION.NEW_PAGE)
        self._setup_a4_section(sec2, first_page_blank=False, with_chrome=True, classification_short=copy["classification_short"])

        # Confidentiality Notice
        self.add_info_box(copy["conf_title"], copy["conf_body"])

        # Document Version Control Table
        self.add_h2(copy["h_version_control"])
        self.add_loop_table(
            headers=copy["version_headers"],
            col_widths_cm=[2.2, 2.8, 4.4, 8.0],
            loop_var="v",
            collection_expr="versions",
            cell_exprs=["{{ v.version }}", "{{ v.date_be }}", "{{ v.editor }}", "{{ v.details }}"],
            alignments=[WD_ALIGN_PARAGRAPH.CENTER, WD_ALIGN_PARAGRAPH.CENTER, WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.LEFT],
        )

        # Document Governance / People Table
        self.add_h2(copy["h_people"])
        ptbl = self.doc.add_table(rows=4, cols=3)
        _apply_table_style(ptbl, self.table_style_id)
        _set_table_borders(ptbl, HEX_BORDER, outer_hex=HEX_NAVY)
        pwidths = [4.4, 6.5, 6.5]
        _set_table_fixed_width(ptbl, self.USABLE_WIDTH_CM, pwidths)
        _mark_row_header(ptbl.rows[0])
        for cell, txt, w in zip(ptbl.rows[0].cells, copy["people_headers"], pwidths):
            _set_cell_width_cm(cell, w)
            _set_cell_shading(cell, HEX_NAVY)
            _set_cell_margins(cell, top=80, bottom=80, left=90, right=90)
            p = cell.paragraphs[0]
            _set_para_props(p, space_before_pt=0, space_after_pt=0)
            r = p.add_run(txt)
            _set_run_props(r, font_name=self.font, size_pt=self.sz_table_hdr, bold=True, color_hex=HEX_WHITE, lang=self.lang)

        people_rows = [
            (copy["role_author"], "{{ author.name }}", "{{ author.position }}"),
            (copy["role_approver"], "{{ approver.name }}", "{{ approver.position }}"),
            (copy["role_coordinator"], "{{ coordinator.name }}", "{{ coordinator.position }}"),
        ]
        for row, vals in zip(ptbl.rows[1:], people_rows):
            _mark_row_cant_split(row)
            for idx, (cell, val, w) in enumerate(zip(row.cells, vals, pwidths)):
                _set_cell_width_cm(cell, w)
                _set_cell_margins(cell, top=70, bottom=70, left=90, right=90)
                p = cell.paragraphs[0]
                _set_para_props(p, space_before_pt=0, space_after_pt=0)
                r = p.add_run(val)
                _set_run_props(r, font_name=self.font, size_pt=self.sz_table, bold=(idx == 0), color_hex=HEX_NAVY if idx == 0 else HEX_BODY, lang=self.lang)

        sp = self.doc.add_paragraph()
        _set_para_props(sp, space_before_pt=0, space_after_pt=6)

        # Foreword (authentic DFIR draft foreword)
        self.add_h2(copy["h_foreword"])
        for para_text in copy["foreword_paragraphs"]:
            self.add_body(para_text)

        # Table of Contents on a fresh page before Section 1
        p_toc_hdr = self.doc.add_paragraph()
        _set_para_props(
            p_toc_hdr,
            space_before_pt=0,
            space_after_pt=8,
            keep_with_next=True,
            bottom_border_hex=HEX_NAVY,
            bottom_border_sz=10,
        )
        _insert_ordered(p_toc_hdr._p.get_or_add_pPr(), OxmlElement("w:pageBreakBefore"), PPR_ORDER)
        r_th = p_toc_hdr.add_run(copy["h_toc"])
        _set_run_props(r_th, font_name=self.font, size_pt=self.sz_h1, bold=True, color_hex=HEX_NAVY, lang=self.lang)

        p_toc_note = self.doc.add_paragraph()
        _set_para_props(p_toc_note, space_before_pt=0, space_after_pt=6)
        r_tn = p_toc_note.add_run(copy["toc_hint"])
        _set_run_props(r_tn, font_name=self.font, size_pt=self.sz_small, italic=True, color_hex=HEX_MUTED, lang=self.lang)

        p_toc = self.doc.add_paragraph()
        _set_para_props(p_toc, space_before_pt=4, space_after_pt=8)
        _add_field(
            p_toc,
            'TOC \\o "1-2" \\h \\z \\u',
            copy["toc_placeholder"],
            font_name=self.font,
            size_pt=self.sz_body,
            color_hex=HEX_MUTED,
            italic=True,
        )

    def build_body(self, copy: dict) -> None:
        sec3 = self.doc.add_section(WD_SECTION.NEW_PAGE)
        self._setup_a4_section(sec3, first_page_blank=False, with_chrome=True, classification_short=copy["classification_short"])

        # --- Section 1: Executive Summary -----------------------------------
        self.add_h1(copy["s1_title"])
        self.add_kpi_strip([
            ("{{ confirmed_count }}", copy["kpi_confirmed"]),
            ("{{ suggestion_count }}", copy["kpi_suggestions"]),
            ("{{ dwell }}", copy["kpi_dwell"]),
            ("{{ evidence_count }} / {{ case_count }}", copy["kpi_evidence"]),
        ])
        self.add_ai_callout_loop(
            title=copy["s1_ai_title"],
            notice=copy["s1_ai_notice"],
            loop_var="p",
            collection_expr="exec_summary",
            bullet=False,
        )
        self.add_h2(copy["s1_figures_h2"])
        self.add_kv_paragraphs([
            (copy["lbl_question"], "{{ question }}"),
            (copy["lbl_first_confirmed"], "{{ first_confirmed }}"),
            (copy["lbl_last_confirmed"], "{{ last_confirmed }}"),
            (copy["lbl_dwell"], "{{ dwell }}"),
            (copy["lbl_tactics"], "{{ tactics }}"),
            (copy["lbl_evidence_span"], "{{ period_from }} – {{ period_to }}"),
        ])

        # --- Section 2: Scope & Investigation Question ----------------------
        self.add_h1(copy["s2_title"])
        self.add_body(copy["s2_intro"])
        self.add_kv_paragraphs([
            (copy["lbl_customer"], "{{ customer }}"),
            (copy["lbl_project"], "{{ project }}"),
            (copy["lbl_question"], "{{ question }}"),
            (copy["lbl_case_count"], "{{ case_count }}"),
            (copy["lbl_evidence_count"], "{{ evidence_count }}"),
            (copy["lbl_evidence_span"], "{{ period_from }} – {{ period_to }}"),
        ])
        self.add_h2(copy["s2_coverage_h2"])
        self.add_loop_table(
            headers=copy["s2_coverage_headers"],
            col_widths_cm=[5.2, 3.4, 3.2, 3.2, 2.4],
            loop_var="e",
            collection_expr="evidence",
            cell_exprs=["{{ e.name }}", "{{ e.product }}", "{{ e.first }}", "{{ e.last }}", "{{ e.silent_days }}"],
            alignments=[WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.CENTER, WD_ALIGN_PARAGRAPH.CENTER, WD_ALIGN_PARAGRAPH.CENTER],
        )

        # --- Section 3: Standards, Methodology & Reproducibility ------------
        self.add_h1(copy["s3_title"])
        self.add_body(copy["s3_intro"])
        self.add_h2(copy["s3_standards_h2"])
        self.add_loop_table(
            headers=copy["s3_standards_headers"],
            col_widths_cm=[5.8, 11.6],
            loop_var="s",
            collection_expr="standards",
            cell_exprs=["{{ s.name }}", "{{ s.used_for }}"],
        )
        self.add_h2(copy["s3_tools_h2"])
        self.add_loop_table(
            headers=copy["s3_tools_headers"],
            col_widths_cm=[5.8, 11.6],
            loop_var="t",
            collection_expr="tools",
            cell_exprs=["{{ t.name }}", "{{ t.value }}"],
        )

        # --- Section 4: Evidence & Chain of Custody -------------------------
        self.add_h1(copy["s4_title"])
        self.add_body(copy["s4_intro"])
        self.add_loop_table(
            headers=copy["s4_headers"],
            col_widths_cm=[2.8, 1.8, 1.2, 1.9, 2.3, 1.2, 1.2, 1.7, 1.7, 1.6],
            loop_var="e",
            collection_expr="evidence",
            cell_exprs=[
                "{{ e.name }}", "{{ e.product }}", "{{ e.size }}", "{{ e.sha256_short }}",
                "{{ e.read_as }}", "{{ e.rows_read }}", "{{ e.rows_not_read }}",
                "{{ e.verified }}", "{{ e.received }}", "{{ e.received_by }}",
            ],
            alignments=[
                WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.RIGHT,
                WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.RIGHT,
                WD_ALIGN_PARAGRAPH.RIGHT, WD_ALIGN_PARAGRAPH.CENTER, WD_ALIGN_PARAGRAPH.CENTER,
                WD_ALIGN_PARAGRAPH.LEFT,
            ],
        )

        # --- Section 5: Attack Timeline -------------------------------------
        self.add_h1(copy["s5_title"])
        self.add_body(copy["s5_intro"])
        self.add_loop_table(
            headers=copy["s5_headers"],
            col_widths_cm=[1.1, 2.4, 2.2, 4.1, 2.0, 2.5, 1.9, 1.2],
            loop_var="s",
            collection_expr="attack_timeline",
            cell_exprs=[
                "{{ s.ref }}", "{{ s.time }}", "{{ s.tactic }}", "{{ s.finding }}",
                "{{ s.src }}", "{{ s.log_source }}", "{{ s.account }}", "{{ s.events }}",
            ],
            alignments=[
                WD_ALIGN_PARAGRAPH.CENTER, WD_ALIGN_PARAGRAPH.CENTER, WD_ALIGN_PARAGRAPH.LEFT,
                WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.LEFT,
                WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.RIGHT,
            ],
        )

        # --- Section 5.1: Suspicious / Malicious Commands Placeholder -------
        self.add_h2(copy["s5_cmds_h2"])
        self.add_body(copy["s5_cmds_intro"])
        self.add_placeholder_table(
            headers=copy["s5_cmds_headers"],
            col_widths_cm=[1.0, 2.5, 2.3, 2.0, 6.0, 3.6],
            rows=copy["s5_cmds_rows"],
            alignments=[
                WD_ALIGN_PARAGRAPH.CENTER, WD_ALIGN_PARAGRAPH.CENTER, WD_ALIGN_PARAGRAPH.LEFT,
                WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.LEFT,
            ],
        )

        # --- Section 6: Attack Path -----------------------------------------
        self.add_h1(copy["s6_title"])
        self.add_body(copy["s6_intro"])
        self.add_figure_container("{{ attack_path_image }}", copy["s6_caption"])
        self.add_h2(copy["s6_edges_h2"])
        self.add_loop_table(
            headers=copy["s6_edges_headers"],
            col_widths_cm=[3.4, 3.4, 4.6, 4.2, 1.8],
            loop_var="x",
            collection_expr="edges",
            cell_exprs=["{{ x.src }}", "{{ x.dst }}", "{{ x.technique }}", "{{ x.accounts }}", "{{ x.events }}"],
            alignments=[
                WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.LEFT,
                WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.RIGHT,
            ],
        )

        # --- Section 7: Confirmed & Rejected Findings -----------------------
        self.add_h1(copy["s7_title"])
        self.add_h2(copy["s7_confirmed_h2"])
        self.add_body(copy["s7_confirmed_intro"])
        self.add_loop_table(
            headers=copy["s7_confirmed_headers"],
            col_widths_cm=[1.0, 1.7, 3.1, 1.2, 2.2, 1.9, 1.9, 1.1, 1.1, 2.2],
            loop_var="f",
            collection_expr="confirmed",
            cell_exprs=[
                "{{ f.ref }}", "{{ f.fd }}", "{{ f.rule }}", "{{ f.level }}", "{{ f.entity }}",
                "{{ f.first }}", "{{ f.last }}", "{{ f.events }}", "{{ f.admiralty }}", "{{ f.note }}",
            ],
            alignments=[
                WD_ALIGN_PARAGRAPH.CENTER, WD_ALIGN_PARAGRAPH.CENTER, WD_ALIGN_PARAGRAPH.LEFT,
                WD_ALIGN_PARAGRAPH.CENTER, WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.CENTER,
                WD_ALIGN_PARAGRAPH.CENTER, WD_ALIGN_PARAGRAPH.RIGHT, WD_ALIGN_PARAGRAPH.CENTER,
                WD_ALIGN_PARAGRAPH.LEFT,
            ],
        )

        self.add_h2(copy["s7_rejected_h2"])
        self.add_body(copy["s7_rejected_intro"])
        self.add_loop_table(
            headers=copy["s7_rejected_headers"],
            col_widths_cm=[2.4, 5.2, 4.0, 5.8],
            loop_var="f",
            collection_expr="rejected",
            cell_exprs=["{{ f.fd }}", "{{ f.rule }}", "{{ f.entity }}", "{{ f.reason }}"],
            alignments=[WD_ALIGN_PARAGRAPH.CENTER, WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.LEFT],
        )

        # --- Section 8: Limitations & Coverage Gaps -------------------------
        self.add_h1(copy["s8_title"])
        self.add_body(copy["s8_intro"])
        self.add_bullet_loop("item", "limitations")

        # --- Section 9: Recommendations & Logging Improvements --------------
        self.add_h1(copy["s9_title"])
        self.add_ai_callout_loop(
            title=copy["s9_ai_title"],
            notice=copy["s9_ai_notice"],
            loop_var="item",
            collection_expr="recommendations",
            bullet=True,
        )
        self.add_h2(copy["s9_logging_h2"])
        self.add_body(copy["s9_logging_intro"])
        self.add_bullet_loop("item", "logging_improvements")

        # --- Appendix A: Full SHA-256 Evidence Register ---------------------
        self.add_h1(copy["app_a_title"], page_break_before=True)
        self.add_body(copy["app_a_intro"])
        self.add_loop_table(
            headers=copy["app_a_headers"],
            col_widths_cm=[3.2, 1.5, 6.2, 2.2, 2.1, 2.2],
            loop_var="e",
            collection_expr="evidence",
            cell_exprs=["{{ e.name }}", "{{ e.size }}", "{{ e.sha256 }}", "{{ e.received }}", "{{ e.received_by }}", "{{ e.verified }}"],
            alignments=[
                WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.RIGHT, WD_ALIGN_PARAGRAPH.LEFT,
                WD_ALIGN_PARAGRAPH.CENTER, WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.CENTER,
            ],
        )

        # --- Appendix B: Detection Rules Executed ---------------------------
        self.add_h1(copy["app_b_title"], page_break_before=True)
        self.add_body(copy["app_b_intro"])
        self.add_loop_table(
            headers=copy["app_b_headers"],
            col_widths_cm=[2.8, 5.4, 1.8, 4.2, 3.2],
            loop_var="r",
            collection_expr="rules",
            cell_exprs=["{{ r.id }}", "{{ r.title }}", "{{ r.level }}", "{{ r.source }}", "{{ r.techniques }}"],
            alignments=[
                WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.CENTER,
                WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.LEFT,
            ],
        )

        # --- Appendix C: Analyst Decision Log -------------------------------
        self.add_h1(copy["app_c_title"], page_break_before=True)
        self.add_body(copy["app_c_intro"])
        self.add_loop_table(
            headers=copy["app_c_headers"],
            col_widths_cm=[3.0, 3.2, 2.8, 2.4, 6.0],
            loop_var="d",
            collection_expr="decisions",
            cell_exprs=["{{ d.time }}", "{{ d.actor }}", "{{ d.fd }}", "{{ d.decision }}", "{{ d.reason }}"],
            alignments=[
                WD_ALIGN_PARAGRAPH.CENTER, WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.CENTER,
                WD_ALIGN_PARAGRAPH.CENTER, WD_ALIGN_PARAGRAPH.LEFT,
            ],
        )

    def render_bytes(self, copy: dict) -> bytes:
        self.build_cover(copy)
        self.build_front_matter(copy)
        self.build_body(copy)
        _normalize_ooxml_order(self.doc)
        buf = io.BytesIO()
        self.doc.save(buf)
        return buf.getvalue()


# --- Localized Copy Decks (Thai & English) ----------------------------------
COPY_TH = {
    "cover_kicker": "DIGITAL FORENSICS & INCIDENT RESPONSE  |  รายงานการตรวจพิสูจน์หลักฐานดิจิทัล",
    "logo_placeholder": "[ ใส่โลโก้หน่วยงาน / หัวจดหมายองค์กร (Insert Company Logo / Letterhead) ]",
    "cover_title": "รายงานผลการตรวจพิสูจน์หลักฐานดิจิทัล\nและการวิเคราะห์เหตุการณ์ภัยคุกคามทางไซเบอร์",
    "cover_subtitle": "Digital Forensics & Incident Response (DFIR) Investigation Report",
    "lbl_customer": "หน่วยงาน / ลูกค้า (Customer)",
    "lbl_project": "ชื่องานสืบสวน (Investigation / Project)",
    "lbl_version": "รุ่นเอกสาร (Version)",
    "lbl_date": "วันที่จัดทำ (พ.ศ. / Date B.E.)",
    "lbl_prepared_by": "ผู้จัดทำรายงาน (Prepared By)",
    "lbl_status": "สถานะเอกสาร (Document Status)",
    "cover_draft_status": "ฉบับร่างเพื่อการสอบทานโดยนักวิเคราะห์ (Analyst Review Draft)",
    "classification_banner": "เอกสารลับ — ใช้ภายในองค์กรเท่านั้น  |  CONFIDENTIAL — INTERNAL USE ONLY",
    "classification_short": "เอกสารลับ — ใช้ภายในองค์กรเท่านั้น (CONFIDENTIAL)",
    "conf_title": "คำชี้แจงเรื่องการรักษาความลับ (Confidentiality Notice)",
    "conf_body": (
        "เอกสารฉบับนี้จัดทำขึ้นเพื่อการสืบสวนและตอบสนองต่อเหตุการณ์ภัยคุกคามทางไซเบอร์ "
        "เนื้อหาภายในประกอบด้วยข้อมูลระบบ ข้อมูลบัญชีผู้ใช้งาน และหลักฐานบันทึกเหตุการณ์ (Log Evidence) "
        "ห้ามเผยแพร่ ทำซ้ำ หรือส่งต่อให้บุคคลภายนอกโดยไม่ได้รับอนุญาตเป็นลายลักษณ์อักษรจากเจ้าของข้อมูล"
    ),
    "h_version_control": "ประวัติการแก้ไขเอกสาร (Document Version Control)",
    "version_headers": ["รุ่น (Version)", "วันที่ (พ.ศ.)", "ผู้จัดทำ / แก้ไข", "รายละเอียดการเปลี่ยนแปลง (Details)"],
    "h_people": "ผู้รับผิดชอบและผู้ลงนามเอกสาร (Document Governance)",
    "people_headers": ["บทบาท (Role)", "ชื่อ-นามสกุล (Name)", "ตำแหน่ง (Position)"],
    "role_author": "ผู้จัดทำรายงาน (Author)",
    "role_approver": "ผู้อนุมัติรายงาน (Approver)",
    "role_coordinator": "ผู้ประสานงาน (Coordinator)",
    "h_foreword": "คำนำ (Foreword)",
    "foreword_paragraphs": [
        "รายงานฉบับนี้เป็นฉบับร่างที่ระบบ Forensic Analyzer รวบรวมขึ้นโดยอัตโนมัติจากหลักฐานบันทึกเหตุการณ์ (Log Evidence) "
        "และผลการพิจารณาตัดสินของนักวิเคราะห์ (Analyst Decisions) โดยยึดหลักการแยกข้อเท็จจริงที่พิสูจน์ได้จากหลักฐานออกจากข้อสังเกต "
        "หรือข้อเสนอแนะเชิงความเห็น (Fact vs. Opinion Separation) ตามมาตรฐานการตรวจพิสูจน์หลักฐานดิจิทัล",
        "ข้อตรวจพบทุกข้อในรายงานนี้จำกัดเฉพาะรายการที่นักวิเคราะห์ตรวจสอบและยืนยันแล้ว (Confirmed Findings) พร้อมการอ้างอิงรหัส "
        "F1..Fn และค่าแฮช SHA-256 ของหลักฐานต้นฉบับ เพื่อให้สามารถตรวจสอบย้อนกลับและทำซ้ำผลการวิเคราะห์ได้ (Reproducibility) "
        "สำหรับข้อความในกล่องสีเหลืองที่ระบุว่าสร้างโดย AI เป็นเพียงฉบับร่างตั้งต้นซึ่งนักวิเคราะห์ต้องตรวจสอบความถูกต้องก่อนเผยแพร่ฉบับสมบูรณ์",
    ],
    "h_toc": "สารบัญ (Table of Contents)",
    "toc_hint": "หมายเหตุ: หากเลขหน้าไม่ตรงหลังแก้ไขเอกสาร ให้คลิกขวาที่สารบัญและเลือก Update Field",
    "toc_placeholder": "[ คลิกขวาแล้วเลือก Update Field เพื่อสร้าง/อัปเดตสารบัญอัตโนมัติ ]",
    "s1_title": "1. บทสรุปผู้บริหาร (Executive Summary)",
    "kpi_confirmed": "ข้อตรวจพบที่ยืนยันแล้ว\n(Confirmed)",
    "kpi_suggestions": "ข้อเสนอจากระบบทั้งหมด\n(Suggestions)",
    "kpi_dwell": "ระยะเวลาการคงอยู่\n(Dwell Time)",
    "kpi_evidence": "ไฟล์หลักฐาน / รายการ\n(Files / Uploads)",
    "s1_ai_title": "ฉบับร่างบทสรุปผู้บริหารโดย AI (AI-Generated Draft) — โมเดล: {{ ai_model }}",
    "s1_ai_notice": (
        "ข้อความด้านล่างนี้ร่างขึ้นโดยระบบ AI จากเฉพาะข้อตรวจพบที่นักวิเคราะห์ยืนยันแล้ว พร้อมเลขอ้างอิง [F..] "
        "นักวิเคราะห์ต้องสอบทานถ้อยคำ ความครบถ้วน และบริบททางธุรกิจก่อนอนุมัติเผยแพร่รายงานฉบับสมบูรณ์"
    ),
    "s1_figures_h2": "1.1 สรุปตัวเลขสำคัญของเหตุการณ์ (Key Incident Figures)",
    "lbl_question": "คำถามหลักของการสืบสวน (Investigation Question)",
    "lbl_first_confirmed": "เวลาเหตุการณ์ยืนยันครั้งแรก (First Confirmed, GMT+7)",
    "lbl_last_confirmed": "เวลาเหตุการณ์ยืนยันครั้งสุดท้าย (Last Confirmed, GMT+7)",
    "lbl_dwell": "ระยะเวลาตั้งแต่พบครั้งแรกถึงครั้งสุดท้าย (Dwell Time)",
    "lbl_tactics": "กลยุทธ์ MITRE ATT&CK ที่ตรวจพบ (Tactics Observed)",
    "lbl_evidence_span": "ช่วงเวลาของหลักฐานทั้งหมด (Evidence Time Span)",
    "s2_title": "2. ขอบเขตและคำถามการสืบสวน (Scope & Investigation Question)",
    "s2_intro": "ส่วนนี้ระบุขอบเขตของงานสืบสวน คำถามที่ต้องการหาคำตอบ และช่วงเวลาที่ไฟล์บันทึกเหตุการณ์แต่ละรายการครอบคลุม",
    "lbl_case_count": "จำนวนชุดหลักฐานที่นำเข้า (Uploaded Evidence Items)",
    "lbl_evidence_count": "จำนวนไฟล์บันทึกเหตุการณ์ย่อย (Evidence Files)",
    "s2_coverage_h2": "2.1 สรุปช่วงเวลาและช่องว่างของหลักฐาน (Evidence Time Coverage)",
    "s2_coverage_headers": ["ชื่อไฟล์หลักฐาน (File)", "แหล่งข้อมูล / ผลิตภัณฑ์ (Product)", "เวลาเริ่มต้น (First)", "เวลาสิ้นสุด (Last)", "วันที่ไม่มีข้อมูล (Silent Days)"],
    "s3_title": "3. มาตรฐาน วิธีการตรวจพิสูจน์ และความสามารถในการทำซ้ำ (Standards, Methodology & Reproducibility)",
    "s3_intro": "การวิเคราะห์ดำเนินตามมาตรฐานสากลและบันทึกองค์ประกอบเครื่องมือ/กฎตรวจจับทั้งหมดเพื่อให้สามารถทำซ้ำผลการตรวจพิสูจน์ได้",
    "s3_standards_h2": "3.1 มาตรฐานและกรอบอ้างอิงที่ใช้ (Standards & Frameworks)",
    "s3_standards_headers": ["มาตรฐาน / เอกสารอ้างอิง (Standard)", "การใช้งานในขั้นตอนตรวจพิสูจน์ (Used For)"],
    "s3_tools_h2": "3.2 บันทึกเครื่องมือและรุ่นที่ใช้ในการวิเคราะห์ (Tools & Reproducibility Record)",
    "s3_tools_headers": ["องค์ประกอบ (Component)", "รายละเอียด / รุ่น / ค่าแฮช (Version / Provenance)"],
    "s4_title": "4. หลักฐานและห่วงโซ่การครอบครอง (Evidence & Chain of Custody)",
    "s4_intro": (
        "หลักฐานทุกไฟล์ถูกคำนวณค่าแฮช SHA-256 ทันทีเมื่อนำเข้าและตรวจสอบซ้ำก่อนการวิเคราะห์ "
        "(ค่าแฮช SHA-256 ฉบับเต็มแสดงในภาคผนวก ก)"
    ),
    "s4_headers": [
        "ชื่อไฟล์ (File)", "ผลิตภัณฑ์ (Product)", "ขนาด (Size)", "SHA-256 (ย่อ)",
        "รูปแบบการอ่าน (Read As)", "อ่านได้ (Rows)", "อ่านไม่ได้ (Skipped)",
        "ตรวจซ้ำเมื่อ (Verified)", "รับเมื่อ (Received)", "ผู้รับ (By)",
    ],
    "s5_title": "5. ลำดับเหตุการณ์การโจมตี (Attack Timeline)",
    "s5_intro": (
        "ตารางนี้เรียงลำดับเฉพาะข้อตรวจพบ (F1..Fn) และเหตุการณ์จากการติดตามร่องรอย (E1..En) ที่นักวิเคราะห์ยืนยันแล้ว "
        "เวลาทั้งหมดถูกปรับมาตรฐานเป็นเขตเวลา GMT+7 (+07:00)"
    ),
    "s5_headers": ["อ้างอิง", "เวลา (GMT+7)", "กลยุทธ์ (Tactic)", "ข้อตรวจพบ / เหตุการณ์ (Finding)", "ต้นทาง (Src)", "แหล่งข้อมูล (Log source)", "บัญชี (Account)", "จำนวน"],
    "s5_cmds_h2": "5.1 คำสั่งอันตราย / น่าสงสัยที่ตรวจพบ (Suspicious / Malicious Commands)",
    "s5_cmds_intro": (
        "ตารางสำหรับนักวิเคราะห์บันทึกคำสั่งอันตรายหรือคำสั่งที่น่าสงสัยที่ตรวจพบระหว่างการสอบสวน "
        "(เช่น จากเครื่องมือ Suspicious commands หรือผลถอดรหัส PowerShell / Base64) "
        "หากไม่พบคำสั่งอันตรายสามารถระบุ 'ไม่พบ' หรือลบหัวข้อย่อยนี้ก่อนส่งมอบรายงาน"
    ),
    "s5_cmds_headers": ["ลำดับ", "เวลา (GMT+7)", "เครื่อง (Log source)", "บัญชี (Account)", "คำสั่งที่ตรวจพบ (Command Line)", "วัตถุประสงค์ / หมายเหตุ (Analysis)"],
    "s5_cmds_rows": [
        ["C1", "[YYYY-MM-DD HH:MM:SS]", "[ชื่อเครื่อง]", "[ชื่อบัญชี]", "[ระบุคำสั่งอันตราย / ผลถอดรหัสที่ตรวจพบ]", "[ระบุวัตถุประสงค์ / เทคนิค MITRE ATT&CK]"],
        ["C2", "", "", "", "", ""],
        ["C3", "", "", "", "", ""],
    ],
    "s6_title": "6. เส้นทางการโจมตี (Attack Path)",
    "s6_intro": "แผนภาพและตารางความเชื่อมโยงด้านล่างสร้างขึ้นจากข้อตรวจพบที่นักวิเคราะห์ยืนยันแล้วเท่านั้น",
    "s6_caption": "ภาพที่ 1: แผนภาพเส้นทางการโจมตี (Attack Path) จากเหตุการณ์ที่ยืนยันแล้ว",
    "s6_edges_h2": "6.1 ตารางความเชื่อมโยงระหว่างโหนดในเส้นทางการโจมตี (Attack Path Edges)",
    "s6_edges_headers": ["ต้นทาง (Source)", "ปลายทาง (Destination)", "เทคนิค MITRE ATT&CK (Technique)", "บัญชีที่เกี่ยวข้อง (Accounts)", "จำนวนเหตุการณ์"],
    "s7_title": "7. ผลการตรวจพบที่ยืนยันแล้วและรายการที่ปฏิเสธ (Confirmed & Rejected Findings)",
    "s7_confirmed_h2": "7.1 ข้อตรวจพบที่ยืนยันแล้ว (Confirmed Findings)",
    "s7_confirmed_intro": "รายการทั้งหมดด้านล่างผ่านการตรวจสอบจากนักวิเคราะห์พร้อมเกรดความเชื่อมั่นตาม Admiralty Scale",
    "s7_confirmed_headers": [
        "อ้างอิง", "รหัส FD", "กฎตรวจจับ (Rule)", "ระดับ (Level)", "เอนทิตี (Entity)",
        "ครั้งแรก (First)", "ครั้งสุดท้าย (Last)", "จำนวน", "Admiralty", "หมายเหตุนักวิเคราะห์ (Note)",
    ],
    "s7_rejected_h2": "7.2 ข้อเสนอจากระบบที่นักวิเคราะห์ปฏิเสธ (Rejected Suggestions)",
    "s7_rejected_intro": "แสดงรายการข้อเสนอที่พิจารณาแล้วว่าไม่ใช่การโจมตีหรือหลักฐานไม่เพียงพอ พร้อมเหตุผลเพื่อความโปร่งใสในการสอบทาน",
    "s7_rejected_headers": ["รหัส FD", "กฎตรวจจับ (Rule)", "เอนทิตี (Entity)", "เหตุผลที่ปฏิเสธ (Rejection Reason)"],
    "s8_title": "8. ข้อจำกัดของการตรวจพิสูจน์และช่องว่างของข้อมูล (Limitations & Coverage Gaps)",
    "s8_intro": "ข้อจำกัดด้านข้อมูลหลักฐาน ช่องว่างของเวลา และข้อสมมติฐานทางเทคนิคที่ต้องคำนึงถึงเมื่อตีความผลในรายงานฉบับนี้:",
    "s9_title": "9. ข้อเสนอแนะและการปรับปรุงการบันทึกข้อมูล (Recommendations & Logging Improvements)",
    "s9_ai_title": "ฉบับร่างข้อเสนอแนะเชิงป้องกันและแก้ไขโดย AI (AI-Generated Draft) — โมเดล: {{ ai_model }}",
    "s9_ai_notice": "ข้อเสนอแนะด้านล่างนี้ร่างขึ้นโดยระบบ AI จากข้อตรวจพบที่ยืนยันแล้ว นักวิเคราะห์ควรปรับให้สอดคล้องกับสถาปัตยกรรมและนโยบายขององค์กร",
    "s9_logging_h2": "9.1 ข้อเสนอแนะในการปรับปรุงการบันทึกเหตุการณ์ (Logging Improvements)",
    "s9_logging_intro": "การเปิดบันทึกเหตุการณ์เพิ่มเติมในหัวข้อต่อไปนี้จะช่วยลดช่องว่างของการมองเห็น (Visibility Gaps) ในอนาคต:",
    "app_a_title": "ภาคผนวก ก: ทะเบียนหลักฐานและค่าแฮช SHA-256 ฉบับเต็ม (Evidence Register — Full SHA-256)",
    "app_a_intro": "บันทึกค่าแฮช SHA-256 ครบทั้ง 64 ตัวอักษรและรายละเอียดห่วงโซ่การครอบครองสำหรับหลักฐานทุกไฟล์",
    "app_a_headers": ["ชื่อไฟล์หลักฐาน (File)", "ขนาด (Size)", "ค่าแฮช SHA-256 (Full Digest)", "เวลารับเข้า (Received)", "ผู้รับเข้า (By)", "ตรวจซ้ำเมื่อ (Verified)"],
    "app_b_title": "ภาคผนวก ข: รายการกฎตรวจจับที่ทำงาน (Detection Rules Executed)",
    "app_b_intro": "รายละเอียดกฎตรวจจับทั้งที่พัฒนาเอง (In-house) และกฎจาก SigmaHQ ที่ตรงกับข้อตรวจพบในรายงานนี้",
    "app_b_headers": ["รหัสกฎ (Rule ID)", "ชื่อกฎตรวจจับ (Title)", "ระดับ (Level)", "แหล่งที่มา (Source)", "เทคนิค ATT&CK (Techniques)"],
    "app_c_title": "ภาคผนวก ค: บันทึกการพิจารณาตัดสินของนักวิเคราะห์ (Analyst Decision Log)",
    "app_c_intro": "บันทึกการยืนยันและปฏิเสธข้อเสนอทุกครั้งตามลำดับเวลาเพื่อความโปร่งใสในการตรวจสอบย้อนหลัง (Audit Trail)",
    "app_c_headers": ["เวลาตัดสิน (GMT+7)", "นักวิเคราะห์ (Actor)", "รหัส FD / รายการ", "ผลการตัดสิน (Decision)", "เหตุผลและบันทึก (Reason / Note)"],
}

COPY_EN = {
    "cover_kicker": "DIGITAL FORENSICS & INCIDENT RESPONSE  |  CONFIDENTIAL REPORT",
    "logo_placeholder": "[ Insert Company Logo / Letterhead ]",
    "cover_title": "Digital Forensics & Incident Response\nInvestigation Report",
    "cover_subtitle": "Executive Summary, Attack Reconstruction & Technical Evidence Analysis",
    "lbl_customer": "Customer / Organization",
    "lbl_project": "Investigation / Project",
    "lbl_version": "Document Version",
    "lbl_date": "Report Date (B.E. dd/mm/yy)",
    "lbl_prepared_by": "Prepared By",
    "lbl_status": "Document Status",
    "cover_draft_status": "Analyst Review Draft (System-Generated)",
    "classification_banner": "CONFIDENTIAL — INTERNAL USE ONLY",
    "classification_short": "CONFIDENTIAL — INTERNAL USE ONLY",
    "conf_title": "Confidentiality & Handling Notice",
    "conf_body": (
        "This document contains sensitive digital forensics evidence, security findings, and operational details "
        "prepared solely for authorized incident response personnel and leadership of the named customer. "
        "Do not distribute, reproduce, or disclose outside authorized channels without written approval."
    ),
    "h_version_control": "Document Version Control",
    "version_headers": ["Version", "Date (B.E.)", "Editor", "Change Summary / Details"],
    "h_people": "Document Governance & Sign-Off",
    "people_headers": ["Role", "Full Name", "Position / Title"],
    "role_author": "Lead Analyst / Author",
    "role_approver": "Approver / Reviewer",
    "role_coordinator": "Incident Coordinator",
    "h_foreword": "Foreword",
    "foreword_paragraphs": [
        "This draft report was compiled by Forensic Analyzer directly from preserved digital log evidence and "
        "recorded analyst adjudication decisions. In accordance with forensic reporting standards, established "
        "facts derived from verified evidence are strictly separated from analytical interpretations and "
        "remediation recommendations.",
        "Only findings explicitly confirmed by an analyst are included in the attack timeline, attack path, and "
        "executive conclusions. Every citation (F1..Fn) traces back to underlying log records and SHA-256 "
        "evidence hashes to support independent verification and reproducibility. Sections marked in amber "
        "callout boxes are AI-assisted starting drafts and require human analyst review prior to final release.",
    ],
    "h_toc": "Table of Contents",
    "toc_hint": "Tip: Right-click the table of contents and select 'Update Field' in Word to refresh page numbers.",
    "toc_placeholder": "[ Right-click and choose Update Field to populate page numbers ]",
    "s1_title": "1. Executive Summary",
    "kpi_confirmed": "Confirmed Findings",
    "kpi_suggestions": "Total Suggestions",
    "kpi_dwell": "Observed Dwell Time",
    "kpi_evidence": "Evidence Files / Uploads",
    "s1_ai_title": "AI-Assisted Executive Summary Draft — Model: {{ ai_model }}",
    "s1_ai_notice": (
        "Drafted automatically from analyst-confirmed findings only with [F..] evidence citations. "
        "An analyst must review accuracy, completeness, and business context before issuing the final report."
    ),
    "s1_figures_h2": "1.1 Key Incident Figures",
    "lbl_question": "Investigation Question",
    "lbl_first_confirmed": "First Confirmed Activity (GMT+7)",
    "lbl_last_confirmed": "Last Confirmed Activity (GMT+7)",
    "lbl_dwell": "Observed Dwell Time",
    "lbl_tactics": "MITRE ATT&CK Tactics Observed",
    "lbl_evidence_span": "Overall Evidence Time Span",
    "s2_title": "2. Scope & Investigation Question",
    "s2_intro": "This section defines the investigation scope, primary question, and temporal coverage of all analyzed evidence files.",
    "lbl_case_count": "Uploaded Evidence Items (Cases)",
    "lbl_evidence_count": "Analyzed Log Files",
    "s2_coverage_h2": "2.1 Evidence Time Coverage & Silent Days",
    "s2_coverage_headers": ["Evidence File", "Log Source / Product", "First Event", "Last Event", "Silent Days"],
    "s3_title": "3. Standards, Methodology & Reproducibility",
    "s3_intro": "Analysis followed documented forensic standards with full tool, rule, and threat-intelligence provenance recorded for reproducibility.",
    "s3_standards_h2": "3.1 Forensic Standards & References",
    "s3_standards_headers": ["Standard / Reference", "Applied To"],
    "s3_tools_h2": "3.2 Analytical Environment & Provenance",
    "s3_tools_headers": ["Component", "Version / Provenance Record"],
    "s4_title": "4. Evidence & Chain of Custody",
    "s4_intro": (
        "All evidence files were SHA-256 hashed at acquisition and re-verified prior to processing. "
        "Complete 64-character SHA-256 digests are listed in Appendix A."
    ),
    "s4_headers": [
        "Evidence File", "Product", "Size", "SHA-256 (Short)", "Parsed As",
        "Rows Read", "Skipped", "Verified (GMT+7)", "Received (GMT+7)", "Received By",
    ],
    "s5_title": "5. Attack Timeline",
    "s5_intro": (
        "Chronological reconstruction of analyst-confirmed findings (F1..Fn) and tracked lead events (E1..En). "
        "All timestamps are normalized to GMT+7 (+07:00)."
    ),
    "s5_headers": ["Ref", "Time (GMT+7)", "Tactic", "Confirmed Finding / Event", "Source", "Log source", "Account", "Events"],
    "s5_cmds_h2": "5.1 Suspicious / Malicious Commands Observed",
    "s5_cmds_intro": (
        "Placeholder table for the analyst to record malicious or suspicious commands observed during the investigation "
        "(e.g., from the Suspicious commands analyzer or decoded PowerShell/Base64 payloads). "
        "If none were observed, note 'None observed' or remove this subsection prior to final release."
    ),
    "s5_cmds_headers": ["#", "Time (GMT+7)", "Log source", "Account", "Command Line", "Intent / Analyst Note"],
    "s5_cmds_rows": [
        ["C1", "[YYYY-MM-DD HH:MM:SS]", "[Hostname]", "[Account]", "[Paste malicious command / decoded payload]", "[Intent / MITRE ATT&CK technique]"],
        ["C2", "", "", "", "", ""],
        ["C3", "", "", "", "", ""],
    ],
    "s6_title": "6. Attack Path",
    "s6_intro": "The diagram and edge summary below represent lateral movement and attack progression built solely from confirmed findings.",
    "s6_caption": "Figure 1: Reconstructed Attack Path derived from confirmed findings.",
    "s6_edges_h2": "6.1 Attack Path Connections (Edges)",
    "s6_edges_headers": ["Source Node", "Destination Node", "MITRE ATT&CK Technique(s)", "Accounts Observed", "Events"],
    "s7_title": "7. Confirmed & Rejected Findings",
    "s7_confirmed_h2": "7.1 Confirmed Findings",
    "s7_confirmed_intro": "Every finding below was reviewed and confirmed by an analyst, with Admiralty confidence grading.",
    "s7_confirmed_headers": [
        "Ref", "FD ID", "Detection Rule", "Severity", "Entity",
        "First Seen", "Last Seen", "Events", "Admiralty", "Analyst Note",
    ],
    "s7_rejected_h2": "7.2 Rejected Suggestions",
    "s7_rejected_intro": "System suggestions evaluated and rejected by analysts are documented below with their rationale for audit transparency.",
    "s7_rejected_headers": ["FD ID", "Detection Rule", "Entity", "Rejection Rationale"],
    "s8_title": "8. Limitations & Coverage Gaps",
    "s8_intro": "The following evidence gaps, timestamp assumptions, and analytical constraints apply to the conclusions in this report:",
    "s9_title": "9. Recommendations & Logging Improvements",
    "s9_ai_title": "AI-Assisted Remediation Recommendations Draft — Model: {{ ai_model }}",
    "s9_ai_notice": "Generated as a starting draft from confirmed findings; analysts should tailor controls to the target environment.",
    "s9_logging_h2": "9.1 Logging & Telemetry Improvements",
    "s9_logging_intro": "Enabling the following telemetry sources will close visibility gaps observed during this investigation:",
    "app_a_title": "Appendix A: Evidence Register (Full SHA-256)",
    "app_a_intro": "Complete 64-character cryptographic digests and custody timestamps for every evidence file included in this investigation.",
    "app_a_headers": ["Evidence File", "Size", "Full SHA-256 Digest", "Received (GMT+7)", "Received By", "Verified (GMT+7)"],
    "app_b_title": "Appendix B: Detection Rules Executed",
    "app_b_intro": "In-house and SigmaHQ detection rules that produced confirmed findings in this report.",
    "app_b_headers": ["Rule ID", "Rule Title", "Severity", "Rule Source", "ATT&CK Techniques"],
    "app_c_title": "Appendix C: Analyst Decision Log",
    "app_c_intro": "Chronological audit trail of analyst accept/reject decisions recorded during case review.",
    "app_c_headers": ["Decision Time (GMT+7)", "Analyst", "FD ID / Key", "Decision", "Reason & Notes"],
}


def build_template(lang: str) -> bytes:
    copy = COPY_TH if lang == "th" else COPY_EN
    return TemplateBuilder(lang).render_bytes(copy)


def verify_template(docx_bytes: bytes, label: str) -> None:
    from app.services.report import report_skeleton

    problems, used = report_skeleton.check(docx_bytes)
    if problems:
        raise RuntimeError(f"{label}: report_skeleton.check() failed: {problems}")
    all_tags = set(report_skeleton.TAGS)
    missing = sorted(all_tags - used)
    extra = sorted(used - all_tags)
    if missing or extra:
        raise RuntimeError(f"{label}: tag mismatch (missing={missing}, extra={extra})")
    violations = validate_ooxml_order(docx_bytes)
    if violations:
        raise RuntimeError(f"{label}: OOXML schema order violations ({len(violations)}): {violations[:5]}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build Thai and English Forensic Analyzer .docx report templates.")
    ap.add_argument("--out-dir", type=Path, default=REPO / "report-templates")
    args = ap.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    targets = [
        ("th", args.out_dir / "forensic-report-template-th.docx"),
        ("en", args.out_dir / "forensic-report-template-en.docx"),
    ]
    for lang, out_path in targets:
        data = build_template(lang)
        verify_template(data, out_path.name)
        tmp = out_path.with_suffix(".docx.tmp")
        try:
            tmp.write_bytes(data)
            tmp.replace(out_path)
        finally:
            tmp.unlink(missing_ok=True)
        print(f"ok  {out_path} ({len(data):,} bytes, 34/34 tags, 0 check() problems, 0 OOXML order violations)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
