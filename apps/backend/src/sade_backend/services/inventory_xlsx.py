"""The Inventory as an Excel workbook (issue #119): the CSV's rows and columns, laid out to read.

A minimal Office Open XML writer on the standard library (zipfile), so no new dependency. Three sheets, in tab
order: a Summary (APIs per grade, the missing data that holds back the most APIs), the APIs by management priority
(`inventory_priority`), then the Inventory with the CSV's columns. Table sheets have a bold shaded header row that
stays on top with filter buttons, column widths that fit the text, checks centred, counts as numbers and the grade
as a coloured tag. Values come from `inventory_csv.values` and `inventory_priority`, so the files always agree.
Cells are plain text or numbers, never formulas.
"""

import io
import re
import unicodedata
import zipfile
from collections.abc import Iterable, Mapping
from typing import Any
from xml.sax.saxutils import escape

from sade_backend.services import inventory_csv, inventory_priority
from sade_backend.services.inventory_csv import Lang

MEDIA_TYPE = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
SHEET_NAME = {"en": "Inventory", "ko": "인벤토리"}
MIN_WIDTH, MAX_WIDTH = 8, 60

# Style indexes into cellXfs below.
_TEXT, _HEADER, _CHECK, _NUMBER, _GRADE = 0, 1, 2, 3, 4
_TITLE, _NOTE, _BOLD, _BOLD_NUMBER = 9, 10, 11, 12
# A completed P5 uses the neutral grade style.
GRADE_STYLE = {"P1": 5, "P2": 6, "P3": 7, "P4": 8, "P5": _GRADE}
# Characters XML 1.0 does not allow.
_BAD_XML = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f￾￿]")
_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_XML = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'


def _col(i: int) -> str:
    """Column letters for a 0-based index: 0 -> A, 26 -> AA."""
    out = ""
    i += 1
    while i:
        i, r = divmod(i - 1, 26)
        out = chr(65 + r) + out
    return out


def _width(text: str) -> float:
    """Display width: wide (Korean) characters count twice."""
    return sum(2 if unicodedata.east_asian_width(ch) in "WF" else 1 for ch in text)


def _cell(ref: str, value: str | int | None, style: int) -> str:
    if value is None or value == "":
        return f'<c r="{ref}" s="{style}"/>' if style != _TEXT else ""
    if isinstance(value, int):
        return f'<c r="{ref}" s="{style}"><v>{value}</v></c>'
    text = escape(_BAD_XML.sub("", str(value)))
    return f'<c r="{ref}" s="{style}" t="inlineStr"><is><t xml:space="preserve">{text}</t></is></c>'


def _styles(en: tuple[str, ...], checks: frozenset[str], numbers: frozenset[str], grade: str | None = None) -> list[int]:
    """A style per column from its English name."""
    return [_GRADE if name == grade else _CHECK if name in checks else _NUMBER if name in numbers else _TEXT for name in en]


def _style_of(style: int, value: str | int | None) -> int:
    return GRADE_STYLE.get(str(value), _GRADE) if style == _GRADE else style


def _cols(widths: list[float]) -> str:
    return "".join(
        f'<col min="{i + 1}" max="{i + 1}" width="{min(max(w, MIN_WIDTH), MAX_WIDTH):.1f}" customWidth="1"/>'
        for i, w in enumerate(widths)
    )


def _sheet(header: tuple[str, ...], rows: list[list[str | int | None]], styles: list[int]) -> str:
    widths = [_width(h) + 4 for h in header]  # room for the filter button
    for r in rows:
        for i, v in enumerate(r):
            if v not in (None, ""):
                widths[i] = max(widths[i], _width(f"{v:,}" if isinstance(v, int) else str(v)) + 2)
    head = "".join(_cell(f"{_col(i)}1", h, _HEADER) for i, h in enumerate(header))
    body = "".join(
        f'<row r="{n}">' + "".join(_cell(f"{_col(i)}{n}", v, _style_of(styles[i], v)) for i, v in enumerate(r)) + "</row>"
        for n, r in enumerate(rows, start=2)
    )
    last = f"{_col(len(header) - 1)}{len(rows) + 1}"
    return (
        f'{_XML}<worksheet xmlns="{_NS}">'
        f'<dimension ref="A1:{last}"/>'
        '<sheetViews><sheetView workbookViewId="0">'
        '<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>'
        '<selection pane="bottomLeft" activeCell="A2" sqref="A2"/></sheetView></sheetViews>'
        '<sheetFormatPr defaultRowHeight="18"/>'
        f"<cols>{_cols(widths)}</cols>"
        f'<sheetData><row r="1" ht="22" customHeight="1">{head}</row>{body}</sheetData>'
        f'<autoFilter ref="A1:{last}"/>'
        "</worksheet>"
    )


def _summary_sheet(payloads: list[Mapping[str, Any]], lang: Lang, priority_version: str | None, observations: int = 0) -> str:
    """Two small tables: APIs per grade, then the missing data and how many APIs it could change."""
    w = inventory_priority.SUMMARY_WORDS[lang]
    s = inventory_priority.summary(payloads, lang, priority_version)
    if s["v4"] or s["v5"]:
        w = {**w, "where": "Source" if lang == "en" else "출처",
             "none": "No unknown inputs" if lang == "en" else "미확인 입력 없음",
             "helps": "API count per unknown input" if lang == "en" else "미확인 입력별 API 수",
             "highest": "Unknown inputs are recorded for this run." if lang == "en" else "분석 시점의 미확인 입력입니다.",
             "calls": "Comparable call counts order APIs within a grade." if lang == "en" else "같은 등급에서는 관측 기간이 같은 호출 수를 정렬에 사용합니다."}
    if s["v5"]:
        w["calls"] = ("P1 uses distinct events and their latest observation. P2-P5 use evidence, calls, dependencies and recency."
                      if lang == "en" else "P1은 고유 이벤트 수와 최근 관측, P2~P5는 판정 근거, 호출량, 의존 수, 최근 호출로 정렬합니다.")
    lines: list[list[tuple[str | int | None, int]]] = [
        [(w["title"], _TITLE)],
        [],
        [(w["grade"], _HEADER), (w["meaning"], _HEADER), (w["apis"], _HEADER)],
        *[[(g, GRADE_STYLE.get(g, _GRADE)), (meaning, _TEXT), (n, _NUMBER)] for g, meaning, n in s["grades"]],
        [(w["total"], _BOLD), (None, _TEXT), (s["total"], _BOLD_NUMBER)],
        [],
        [(w["data"], _HEADER), (w["where"], _HEADER), (w["apis"], _HEADER)],
        *([[(tag, _BOLD), (where, _TEXT), (n, _NUMBER)] for tag, where, n in s["data"]] or [[(w["none"], _NOTE)]]),
        [],
        [(w["helps"], _NOTE)],
        [(w["highest"], _NOTE)],
        [(w["calls"], _NOTE)],
    ]
    if observations:
        lines.append([("Other observations" if lang == "en" else "기타 관측", _BOLD), (None, _TEXT),
                      (observations, _BOLD_NUMBER)])
    tall = ' ht="26" customHeight="1"'  # the title row
    body = "".join(
        f'<row r="{n}"{tall if n == 1 else ""}>'
        + "".join(_cell(f"{_col(i)}{n}", v, st) for i, (v, st) in enumerate(line)) + "</row>"
        for n, line in enumerate(lines, start=1)
    )
    wide = max([_width(str(m)) for _, m, _ in s["grades"]] + [_width(str(d)) for _, d, _ in s["data"]])
    first = max([_width(w["grade"]), _width(w["data"])] + [_width(t) for t, _, _ in s["data"]])
    return (
        f'{_XML}<worksheet xmlns="{_NS}">'
        f'<dimension ref="A1:C{len(lines)}"/>'
        '<sheetViews><sheetView tabSelected="1" showGridLines="0" workbookViewId="0"/></sheetViews>'
        '<sheetFormatPr defaultRowHeight="20"/>'
        f"<cols>{_cols([first + 3, wide + 2, max(_width(w['apis']), 8) + 4])}</cols>"
        f"<sheetData>{body}</sheetData>"
        "</worksheet>"
    )


def _fill(rgb: str) -> str:
    return f'<fill><patternFill patternType="solid"><fgColor rgb="FF{rgb}"/><bgColor indexed="64"/></patternFill></fill>'


def _xf(num: int, font: int, fill: int, border: int = 0, center: bool = False) -> str:
    align = '<alignment horizontal="center" vertical="center"/>' if center else '<alignment vertical="center"/>'
    return (f'<xf numFmtId="{num}" fontId="{font}" fillId="{fill}" borderId="{border}" xfId="0" applyNumberFormat="1" '
            f'applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1">{align}</xf>')


# Fonts: 0 normal, 1 bold, 2 title, 3 grey note. Fills: 2 header, 3 to 6 the grades P1 to P4.
_STYLES = (
    f'{_XML}<styleSheet xmlns="{_NS}">'
    '<fonts count="4"><font><sz val="10"/><name val="맑은 고딕"/><family val="2"/></font>'
    '<font><b/><sz val="10"/><name val="맑은 고딕"/><family val="2"/></font>'
    '<font><b/><sz val="14"/><name val="맑은 고딕"/><family val="2"/></font>'
    '<font><sz val="10"/><color rgb="FF6B7280"/><name val="맑은 고딕"/><family val="2"/></font></fonts>'
    '<fills count="7"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>'
    + _fill("EEF1F5") + _fill("FBD5D5") + _fill("FDE3C8") + _fill("FCF1C2") + _fill("DDEFE3") + "</fills>"
    '<borders count="2"><border><left/><right/><top/><bottom/><diagonal/></border>'
    '<border><left/><right/><top/><bottom style="thin"><color rgb="FFC9D1DB"/></bottom><diagonal/></border></borders>'
    '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
    '<cellXfs count="13">'
    + _xf(49, 0, 0)                      # 0 text
    + _xf(49, 1, 2, 1, center=True)      # 1 header
    + _xf(49, 0, 0, center=True)         # 2 check
    + _xf(3, 0, 0)                       # 3 number
    + _xf(49, 1, 0, center=True)         # 4 grade without a fill (unassessed)
    + _xf(49, 1, 3, center=True)         # 5 P1
    + _xf(49, 1, 4, center=True)         # 6 P2
    + _xf(49, 1, 5, center=True)         # 7 P3
    + _xf(49, 1, 6, center=True)         # 8 P4
    + _xf(49, 2, 0)                      # 9 title
    + _xf(49, 3, 0)                      # 10 note
    + _xf(49, 1, 0)                      # 11 bold text
    + _xf(3, 1, 0)                       # 12 bold number
    + "</cellXfs>"
    '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>'
    "</styleSheet>"
)


def render(payloads: Iterable[Mapping[str, Any]], lang: Lang = "en", utc_offset: int = 0,
           *, priority_version: str | None = None) -> bytes:
    """The workbook bytes. It opens on the Summary; the Priority rows go by grade, the Inventory keeps the order given."""
    inventory_rows, observations = [], []
    for payload in payloads:
        kind = payload.get("sade.row_kind")
        if kind == "observation" or (kind is None and payload.get("sade.observation_reason")
                                      and not payload.get("sade.external_target")):
            observations.append(payload)
        else:
            inventory_rows.append(payload)
    payloads = inventory_rows
    header = inventory_csv.HEADER[lang]
    rows = [inventory_csv.values(p, lang, utc_offset) for p in payloads]
    p_header = inventory_priority.HEADER[lang]
    p_rows = [inventory_priority.values(p, lang) for p in inventory_priority.ordered(payloads)]
    # Tab order: Summary, Priority, Inventory. The Inventory keeps sheet1.xml.
    tabs = [
        (inventory_priority.SUMMARY_NAME[lang], "sheet3.xml", "rId4", None),
        (inventory_priority.SHEET_NAME[lang], "sheet2.xml", "rId3", (len(p_header), len(p_rows))),
        (SHEET_NAME[lang], "sheet1.xml", "rId1", (len(header), len(rows))),
    ]
    if observations:
        tabs.append(("Other observations" if lang == "en" else "기타 관측", "sheet4.xml", "rId5",
                     (len(header) + 1, len(observations))))
    sheet_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"
    files = {
        "[Content_Types].xml": (
            f'{_XML}<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/workbook.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            + "".join(f'<Override PartName="/xl/worksheets/{f}" ContentType="{sheet_type}"/>' for _, f, _, _ in tabs)
            + '<Override PartName="/xl/styles.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
            "</Types>"
        ),
        "_rels/.rels": (
            f'{_XML}<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            f'<Relationship Id="rId1" Type="{_REL}/officeDocument" Target="xl/workbook.xml"/></Relationships>'
        ),
        "xl/workbook.xml": (
            f'{_XML}<workbook xmlns="{_NS}" xmlns:r="{_REL}">'
            '<bookViews><workbookView activeTab="0"/></bookViews><sheets>'
            + "".join(f'<sheet name="{escape(name)}" sheetId="{n}" r:id="{rid}"/>' for n, (name, _, rid, _) in enumerate(tabs, 1))
            + "</sheets><definedNames>"
            + "".join(
                f'<definedName name="_xlnm._FilterDatabase" localSheetId="{i}" hidden="1">'
                f"'{escape(name)}'!$A$1:${_col(size[0] - 1)}${size[1] + 1}</definedName>"
                for i, (name, _, _, size) in enumerate(tabs) if size
            )
            + "</definedNames></workbook>"
        ),
        "xl/_rels/workbook.xml.rels": (
            f'{_XML}<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            + "".join(f'<Relationship Id="{rid}" Type="{_REL}/worksheet" Target="worksheets/{f}"/>' for _, f, rid, _ in tabs)
            + f'<Relationship Id="rId2" Type="{_REL}/styles" Target="styles.xml"/></Relationships>'
        ),
        "xl/styles.xml": _STYLES,
        "xl/worksheets/sheet1.xml": _sheet(header, rows, _styles(
            inventory_csv.HEADER["en"], inventory_csv.CHECK_COLUMNS, inventory_csv.NUMBER_COLUMNS)),
        "xl/worksheets/sheet2.xml": _sheet(p_header, p_rows, _styles(
            inventory_priority.HEADER["en"], inventory_priority.CHECK_COLUMNS, inventory_priority.NUMBER_COLUMNS,
            inventory_priority.GRADE_COLUMN)),
        "xl/worksheets/sheet3.xml": _summary_sheet(payloads, lang, priority_version, len(observations)),
    }
    if observations:
        reasons = {
            "only_404_405": ("Only 404 or 405 responses", "404·405 응답만 관측"),
            "unsupported_method": ("Unsupported method observed", "미지원 메서드 요청"),
            "scanner_probe": ("Probe pattern observed", "탐색 패턴 요청"),
            "static_file": ("Static file request", "정적 파일 요청"),
            "static_mount": ("Static web content", "정적 웹 콘텐츠"),
            "framework_doc": ("Framework documentation", "프레임워크 문서"),
        }
        other_rows = [[*inventory_csv.values(p, lang, utc_offset), reasons.get(p.get("sade.observation_reason"), ("—", "—"))[lang == "ko"]]
                      for p in observations]
        styles = _styles(inventory_csv.HEADER["en"], inventory_csv.CHECK_COLUMNS, inventory_csv.NUMBER_COLUMNS)
        files["xl/worksheets/sheet4.xml"] = _sheet((*header, "Reason" if lang == "en" else "분류 근거"),
                                                  other_rows, [*styles, _TEXT])
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in files.items():
            z.writestr(name, text)
    return out.getvalue()
