"""The Inventory CSV (issue #119): pure rendering. The endpoint is checked in test_results_db.py."""

import csv
import io

import pytest

from sade_backend.services import inventory_csv


def payload(**over):
    base = {
        "http.request.method": "GET",
        "sade.path_template": "/api/users/{userId}",
        "sade.service": "user-service",
        "sade.sources": {"code": True, "spec": False, "log": True},
        "sade.base_urls": [
            {"url": "https://shop.acme.com", "from": "settings", "calls": None},
            {"url": "https://api.acme.com", "from": "log", "calls": 31402},
        ],
        "sade.external": "public",
        "sade.access_scope": "public",
        "sade.exposure": "public",
        "sade.exposure_from": ["log_service", "code_route"],
        "sade.status": "not_in_spec",
        "sade.mismatch": [{"kind": "not_in_spec"}, {"kind": "type_differs"}],
        "sade.sensitive_labels": ["EMAIL", "PHONE"],
        "sade.usage": {
            "calls": 3, "first_seen": "2026-11-01T00:00:00+00:00", "last_seen": "2026-11-10T01:02:03+00:00",
            "reason": "ok", "status_counts": {"500": 1, "200": 2990},
        },
        "sade.gateway_bypass": False,
        "sade.external_paths": [{"path": "/shop/api/users/{userId}", "from": "code_route"}],
        "sade.hosts": ["app-01", "app-02"],
        "sade.code": {"file": "src/UserController.java", "line": 40, "handler": "UserController.get"},
    }
    return {**base, **over}


def read(text):
    assert text.startswith(inventory_csv.BOM)
    return list(csv.reader(io.StringIO(text.removeprefix(inventory_csv.BOM), newline="")))


def cells(row, lang="en"):
    return dict(zip(inventory_csv.HEADER[lang], row, strict=True))


def test_the_list_columns_come_first_in_the_list_order_then_the_panel():
    assert inventory_csv.HEADER["ko"][:10] == (
        "메서드", "API", "서비스", "코드", "Spec", "로그", "Base URL", "접근 범위", "접근 범위 근거", "상태",
    )
    assert inventory_csv.HEADER["ko"][11] == "호출 수"
    assert len(inventory_csv.HEADER["en"]) == len(inventory_csv.HEADER["ko"]) == len(inventory_csv.COLUMNS)


def test_one_row_per_api_with_everything_the_inventory_shows():
    rows = read(inventory_csv.render([payload(), payload(**{"sade.sources": {"code": False, "spec": True, "log": False}})]))
    assert rows[0] == list(inventory_csv.HEADER["en"])
    assert len(rows) == 3
    assert cells(rows[1]) == {
        "Method": "GET", "API": "/api/users/{userId}", "Service": "user-service",
        "Code": "✓", "Spec": "", "Log": "✓",
        "Base URL": "https://shop.acme.com (Settings); https://api.acme.com (Logs, 31,402 calls)",
        "Access Scope": "Public", "Access Scope Evidence": "source IPs of the service in logs, gateway routes in code",
        "State": "Shadow", "Spec Differences": "2", "Calls": "3",
        "First Seen": "2026-11-01 00:00", "Last Seen": "2026-11-10 01:02", "Status Codes": "200 (2,990), 500 (1)",
        "Sensitive Data": "EMAIL, PHONE", "Gateway": "Via Gateway",
        "External Paths": "/shop/api/users/{userId} (Gateway route in code)", "Server": "app-01; app-02",
        "Handler": "UserController.get", "Code Location": "src/UserController.java:40",
        "Priority": "", "Priority Status": "unassessed", "Priority Reasons": "LEGACY_PRIORITY_MISSING",
        "Priority Rule Version": "",
    }
    assert rows[2][3:6] == ["", "✓", ""]


def test_korean_uses_the_screen_words_and_the_viewer_time_zone():
    row = cells(read(inventory_csv.render([payload()], lang="ko", utc_offset=9 * 60))[1], "ko")
    assert row["상태"] == "Shadow"  # called, in the code, not in the spec of a service with one
    assert row["접근 범위"] == "공개"
    assert row["접근 범위 근거"] == "로그의 서비스 출발지 IP, 코드의 게이트웨이 라우트"
    assert row["Base URL"] == "https://shop.acme.com (설정); https://api.acme.com (로그, 호출 31,402회)"
    assert row["최근 확인"] == "2026-11-10 10:02"
    assert row["게이트웨이"] == "경유"
    assert row["외부 경로"] == "/shop/api/users/{userId} (코드의 게이트웨이 라우트)"
    words = {s: cells(inventory_csv.row(payload(**{"sade.status": s}), "ko"), "ko")["상태"] for s in ("documented", "shadow", "unknown")}
    assert words == {"documented": "—", "shadow": "Shadow", "unknown": "—"}
    assert cells(inventory_csv.row(payload(**{"sade.gateway_bypass": True}), "ko"), "ko")["게이트웨이"] == "우회"


def test_not_knowing_is_the_dash_and_no_call_is_zero():
    row = cells(read(inventory_csv.render([payload(**{
        "sade.status": "unknown", "sade.access_scope": "unknown", "sade.exposure_from": [], "sade.sensitive_labels": [],
        "sade.base_urls": [], "sade.mismatch": None, "sade.gateway_bypass": None, "sade.external_paths": [],
        "sade.hosts": [], "sade.usage": {"calls": None, "last_seen": None, "first_seen": None, "status_counts": {},
                                         "reason": "no_logs_for_service"},
        "sade.code": None,
    })]))[1])
    assert row["State"] == "—"  # no logs for the service: neither Shadow nor Zombie
    assert row["Access Scope"] == row["Gateway"] == "—"
    assert row["Calls"] == "0"
    blank = ("Base URL", "Access Scope Evidence", "Spec Differences", "First Seen", "Last Seen", "Status Codes",
             "Sensitive Data", "External Paths", "Server", "Handler", "Code Location")
    assert {k: row[k] for k in blank} == dict.fromkeys(blank, "")
    assert cells(inventory_csv.row(payload(**{"sade.code": {"file": "a.py", "line": None}})))["Code Location"] == "a.py"


@pytest.mark.parametrize(("scope", "english", "korean"), [
    ("public", "Public", "공개"), ("partner", "Partner", "파트너"), ("internal", "Internal", "내부"),
    ("unknown", "—", "—"), (None, "—", "—"),
])
def test_access_scope_matches_inventory_words(scope, english, korean):
    item = payload(**{"sade.access_scope": scope})
    assert cells(inventory_csv.row(item))["Access Scope"] == english
    assert cells(inventory_csv.row(item, "ko"), "ko")["접근 범위"] == korean
    item.pop("sade.access_scope")
    assert cells(inventory_csv.row(item))["Access Scope"] == "—"


def test_excel_opens_it_as_utf8_with_crlf_rows_and_quoted_commas():
    text = inventory_csv.render([payload(**{"sade.service": "주문, 결제"})])
    assert text.encode("utf-8").startswith(b"\xef\xbb\xbf")
    assert text.count("\r\n") == 2
    assert '"주문, 결제"' in text
    assert read(text)[1][2] == "주문, 결제"


def test_a_cell_that_would_run_as_a_formula_gets_a_quote_in_front():
    rows = read(inventory_csv.render([payload(**{"sade.service": "=HYPERLINK(\"http://x\")", "sade.path_template": "@x"})]))
    assert rows[1][2] == "'=HYPERLINK(\"http://x\")"
    assert rows[1][1] == "'@x"
    assert inventory_csv.render([]) == inventory_csv.BOM + ",".join(inventory_csv.HEADER["en"]) + "\r\n"
