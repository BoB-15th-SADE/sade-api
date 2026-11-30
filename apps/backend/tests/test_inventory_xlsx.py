"""The Inventory Excel workbook (issue #119): read back with the standard library."""

import io
import zipfile
from xml.etree import ElementTree as ET

from sade_backend.services import inventory_csv, inventory_xlsx


def payload(**over):
    base = {
        "http.request.method": "GET",
        "sade.path_template": "/api/users/{userId}",
        "sade.service": "user-service",
        "sade.sources": {"code": True, "spec": False, "log": True},
        "sade.base_urls": [{"url": "https://shop.acme.example.com", "from": "settings", "calls": None}],
        "sade.external": "public",
        "sade.exposure_from": ["log_service"],
        "sade.status": "not_in_spec",
        "sade.mismatch": [],
        "sade.sensitive_labels": ["EMAIL"],
        "sade.usage": {"calls": 3, "first_seen": None, "last_seen": "2026-11-10T01:02:03+00:00", "status_counts": {"200": 3}},
        "sade.gateway_bypass": False,
        "sade.external_paths": [],
        "sade.hosts": ["app-01"],
        "sade.code": {"file": "src/UserController.java", "line": 40, "handler": "UserController.get"},
    }
    return {**base, **over}

NS = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}


def open_book(data: bytes) -> tuple[zipfile.ZipFile, ET.Element]:
    book = zipfile.ZipFile(io.BytesIO(data))
    return book, ET.fromstring(book.read("xl/worksheets/sheet1.xml"))


def table(sheet: ET.Element) -> list[list[str]]:
    """Cell values row by row, filling gaps with "" (empty cells are left out of the XML)."""
    out = []
    for row in sheet.findall("m:sheetData/m:row", NS):
        cells: dict[int, str] = {}
        for c in row.findall("m:c", NS):
            ref = c.get("r", "")
            col = 0
            for ch in ref.rstrip("0123456789"):
                col = col * 26 + ord(ch) - 64
            text = c.find("m:is/m:t", NS)
            v = c.find("m:v", NS)
            cells[col - 1] = text.text if text is not None else v.text if v is not None else ""
        out.append([cells.get(i, "") for i in range(max(cells, default=-1) + 1)])
    return out


def test_a_workbook_with_the_csv_rows_and_columns():
    data = inventory_xlsx.render([payload(), payload()], lang="ko", utc_offset=540)
    book, sheet = open_book(data)
    assert {"[Content_Types].xml", "xl/workbook.xml", "xl/styles.xml", "xl/worksheets/sheet1.xml"} <= set(book.namelist())
    rows = table(sheet)
    assert rows[0] == list(inventory_csv.HEADER["ko"])
    assert len(rows) == 3
    want = [str(v) if v is not None else "" for v in inventory_csv.values(payload(), "ko", 540)]
    assert rows[1][: len(want)] == want[: len(rows[1])]
    assert "인벤토리" in book.read("xl/workbook.xml").decode()


def test_laid_out_to_read_header_on_top_with_filters_widths_and_numbers():
    _, sheet = open_book(inventory_xlsx.render([payload()]))
    pane = sheet.find("m:sheetViews/m:sheetView/m:pane", NS)
    assert pane is not None and pane.get("state") == "frozen" and pane.get("ySplit") == "1"
    assert sheet.find("m:autoFilter", NS).get("ref") == f"A1:{inventory_xlsx._col(len(inventory_csv.COLUMNS) - 1)}2"
    widths = [float(c.get("width")) for c in sheet.findall("m:cols/m:col", NS)]
    assert len(widths) == len(inventory_csv.COLUMNS)
    assert all(inventory_xlsx.MIN_WIDTH <= w <= inventory_xlsx.MAX_WIDTH for w in widths)
    header = inventory_csv.HEADER["en"]
    # The long Base URL column is wider than the Method column.
    assert widths[header.index("Base URL")] > widths[header.index("Method")]
    cells = {c.get("r"): c for c in sheet.findall("m:sheetData/m:row/m:c", NS)}
    calls = cells[f"{inventory_xlsx._col(header.index('Calls'))}2"]
    assert calls.get("t") is None and calls.find("m:v", NS).text == "3"  # a number, not text
    assert cells[f"{inventory_xlsx._col(header.index('Code'))}2"].get("s") == "2"  # the check is centred
    assert cells["A1"].get("s") == "1"  # the header style


def test_text_is_never_a_formula_and_bad_xml_characters_are_dropped():
    _, sheet = open_book(inventory_xlsx.render([payload(**{"sade.service": "=1+1\x07", "sade.path_template": "<a&b>"})]))
    rows = table(sheet)
    assert rows[1][2] == "=1+1"
    assert rows[1][1] == "<a&b>"
    assert sheet.find(".//m:f", NS) is None


def test_columns_past_z_get_two_letters():
    assert [inventory_xlsx._col(i) for i in (0, 25, 26, 27, 51, 52)] == ["A", "Z", "AA", "AB", "AZ", "BA"]


def _priority(grade, rules, **signals):
    import copy
    import json
    from pathlib import Path
    examples = Path(__file__).resolve().parents[3] / "docs/contracts/api_priority_examples.json"
    p = copy.deepcopy(json.loads(examples.read_text(encoding="utf-8"))["stored_examples"]["qualified_observation"])
    p.update(grade=grade, matched_rules=rules)
    p["signals"].update(signals)
    return p


def sheets(data: bytes) -> list[tuple[str, list[list[str]]]]:
    """(name, rows) per sheet, in the workbook's tab order."""
    book = zipfile.ZipFile(io.BytesIO(data))
    workbook = ET.fromstring(book.read("xl/workbook.xml"))
    rels = ET.fromstring(book.read("xl/_rels/workbook.xml.rels"))
    target = {r.get("Id"): r.get("Target") for r in rels}
    rid = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"
    return [(s.get("name"), table(ET.fromstring(book.read("xl/" + target[s.get(rid)]))))
            for s in workbook.findall("m:sheets/m:sheet", NS)]


def _apis():
    return [
        payload(**{"sade.path_template": "/legacy"}),
        payload(**{"sade.path_template": "/p3", "sade.priority": _priority("P3", ["P3_SENSITIVE"], O=False, E=False)}),
        payload(**{"sade.path_template": "/p1", "sade.priority": _priority("P1", ["P1_EXTERNAL_HTTP_SENSITIVE"])}),
        payload(**{"sade.path_template": "/p3b", "sade.priority": _priority("P3", ["P3_SENSITIVE"], O=False, E=False)}),
    ]


def test_it_opens_on_a_summary_then_the_apis_by_grade_then_the_inventory():
    from sade_backend.services import inventory_priority
    tabs = sheets(inventory_xlsx.render(_apis(), lang="ko"))
    assert [name for name, _ in tabs] == ["요약", "우선순위", "인벤토리"]
    rows, inventory = tabs[1][1], tabs[2][1]
    assert rows[0] == list(inventory_priority.HEADER["ko"])
    # By grade, the list's order kept inside a grade; unassessed last. The Inventory sheet keeps the list's order.
    assert [r[1] for r in rows[1:]] == ["GET /p1", "GET /p3", "GET /p3b", "GET /legacy"]
    assert [r[1] for r in inventory[1:]] == ["/legacy", "/p3", "/p1", "/p3b"]
    assert rows[1][:6] == ["P1", "GET /p1", "user-service", "외부 HTTP, 민감정보", "—", "—"]
    # Only the unknown items that could lift P3 to P2 are named, as the data to add.
    assert rows[2][3:7] == ["민감 분류", "P2", "요청 경로/쿼리, OpenAPI 명세, 인증 선언", "코드, 로그"]
    assert rows[4][:6] == ["미평가", "GET /legacy", "user-service", "이 결과에는 우선순위 평가가 없음. 다시 분석 필요", "—", "—"]


def test_inventory_and_priority_sheets_use_the_scope_of_each_stored_api():
    rows = [payload(**{"sade.access_scope": scope}) for scope in ("public", "partner", "internal", "unknown", None)]
    rows.append(payload())  # historic row with external=public
    tabs = sheets(inventory_xlsx.render(rows))
    for _, (header, *items) in tabs[1:]:
        column = header.index("Access Scope")
        assert [item[column] for item in items] == ["Public", "Partner", "Internal", "—", "—", "—"]


def test_the_summary_counts_grades_and_the_missing_data_once():
    summary = sheets(inventory_xlsx.render(_apis(), lang="ko"))[0][1]
    assert summary[0] == ["API 관리 우선순위 요약"]
    assert summary[2] == ["등급", "뜻", "API 수"]
    assert [(r[0], r[2]) for r in summary[3:9]] == [("P1", "1"), ("P2", "0"), ("P3", "2"), ("P4", "0"), ("미평가", "1"), ("합계", "4")]
    assert summary[10] == ["빠진 자료", "채우는 방법", "API 수"]
    assert summary[11:14] == [["OpenAPI 명세", "OpenAPI 명세 연결", "2"], ["요청 경로/쿼리", "로그의 요청 경로/쿼리", "2"],
                              ["인증 선언", "코드 또는 명세의 인증 선언", "2"]]
    assert "호출 수는 참고용이며 등급에 반영하지 않음" in [r[0] for r in summary if r]


def test_the_priority_sheet_reads_as_a_table_with_numbers_and_a_coloured_grade():
    from sade_backend.services import inventory_priority
    data = inventory_xlsx.render(_apis())
    sheet = ET.fromstring(zipfile.ZipFile(io.BytesIO(data)).read("xl/worksheets/sheet2.xml"))
    header = inventory_priority.HEADER["en"]
    cells = {c.get("r"): c for c in sheet.findall("m:sheetData/m:row/m:c", NS)}
    assert [cells[f"A{n}"].get("s") for n in range(2, 6)] == ["5", "7", "7", "4"]  # P1, P3, P3, unassessed
    calls = cells[f"{inventory_xlsx._col(header.index('Calls (not in grade)'))}2"]
    assert calls.get("t") is None and calls.find("m:v", NS).text == "3"
    assert sheet.find("m:autoFilter", NS).get("ref") == f"A1:{inventory_xlsx._col(len(header) - 1)}5"
    assert sheet.find(".//m:f", NS) is None


def test_could_go_higher_only_names_items_that_change_the_grade():
    from sade_backend.models import read_priority
    from sade_backend.services import inventory_priority
    p2 = read_priority(_priority("P2", ["P2_SENSITIVE_EXTERNAL"], O=None, H=None, D=None, M=None, U=None))
    assert inventory_priority.raisers(p2) == (1, ["O"])
    assert inventory_priority.needs(p2, "en") == ["url.scheme"]
    p1 = read_priority(_priority("P1", ["P1_EXTERNAL_HTTP_SENSITIVE"]))
    assert inventory_priority.raisers(p1) == (None, [])


def test_v4_export_and_chat_show_the_decisive_floor_and_keep_internal_access():
    from sade_backend import api_ref
    from sade_backend.dev.fake_results import api
    from sade_backend.models import ApiDetail
    from sade_backend.services import ai_assessments, ai_chat

    rules = ["V4_MATRIX", "P1_URL_LONG_CREDENTIAL"]
    p = _priority("P1", rules)
    p.update(rule_version="api-priority-v4", missing_inputs=["db_write_unconfirmed"], assessment={
        "impact": "medium", "reachability": "unknown", "matrix_rank": "P3", "applied_rules": rules,
        "unknowns": ["db_write_unconfirmed"], "evidence": [], "auth_conflict_direction": None,
        "code_anonymous": None, "spec_anonymous": None, "sensitive_response": [],
        "management": {"registration_gap": None, "field_mismatch": None},
        "sort": {"db_write": None, "calls": None, "dependency_count": None, "last_called_at": None},
        "environment": None, "deployment_version": None,
    })
    raw = api("user-service", "GET", "/example", status="documented", sources="code")
    raw.update({"sade.priority": p, "sade.access_scope": "internal", "sade.exposure": "unknown"})
    detail = ApiDetail.model_validate({**raw, "api_ref": api_ref.encode(raw["sade.api_key"])})
    facts = ai_assessments.evidence_projection([detail.model_dump(mode="json")])[0]["facts"]
    by_name = {fact["field"]: fact["value"] for fact in facts}
    assert by_name["priority"]["reachability"] == "unknown"
    assert by_name["exposure"]["scope"] == "internal"

    tabs = dict(sheets(inventory_xlsx.render([raw], lang="ko")))
    row = tabs["우선순위"][1]
    primary = ai_chat._priority_candidate(detail)["review_reason"]
    assert primary == "URL, 장기 자격증명"
    assert row[3] == f"{primary}, 중간 × 미확인 → P3"
    assert row[5] == "API에 연결된 DB 쓰기"
    assert ["P4", "이전 v4 분석에서 부여하지 않는 등급", "0"] in tabs["요약"]
