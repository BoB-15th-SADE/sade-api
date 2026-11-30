"""Run-pinned priority reads, whole-run counts and server pagination/export on the dedicated test DB."""
import copy
import csv
import io
import json
import os
import zipfile
from collections import Counter
from pathlib import Path
from uuid import uuid4
from xml.etree import ElementTree as ET

import pytest
import psycopg
from psycopg.types.json import Jsonb

from sade_backend import api_ref, cursor
from sade_backend.dev.fake_results import api, fake_services, insert_run
from sade_backend.models import read_priority
from sade_backend.services.results import ApiFilters

pytestmark = pytest.mark.skipif(not os.environ.get("SADE_TEST_DATABASE_URL"), reason="dedicated test DB required")
EXAMPLES = json.loads((Path(__file__).resolve().parents[3] / "docs/contracts/api_priority_examples.json").read_text(encoding="utf-8"))["stored_examples"]


def stored_priority(grade, status="evaluated"):
    value = copy.deepcopy(EXAMPLES["legacy_response"])
    value.update(grade=grade, status=status, provisional=status == "provisional",
                 rule_version="api-priority-v1", evidence_version="priority-evidence-v1")
    if grade:
        value["signals"].update(S=grade != "P4", E=grade in ("P1", "P2"), O=grade == "P1", H=False, U=False, M=False, D=False)
        if status == "provisional":
            value["signals"]["O" if grade == "P2" else "E"] = None
        rule = {"P1": "P1_EXTERNAL_HTTP_SENSITIVE", "P2": "P2_SENSITIVE_EXTERNAL",
                "P3": "P3_SENSITIVE", "P4": "P4_EVALUATED_NEGATIVE"}[grade]
        value["matched_rules"] = [rule]
    value["reasons"] = [{"code": "STORED_SYNTHETIC_CONTRACT_EXAMPLE", "signals": [], "evidence_ids": []}]
    return value


@pytest.fixture(scope="module")
def priority_run(conn):
    suffix = uuid4().hex
    run_id, old_run = "priority-read-" + suffix, "priority-old-" + suffix
    previous = conn.execute("SELECT run_id FROM result.run WHERE is_latest").fetchone()
    variants = [("P1", "evaluated"), ("P2", "evaluated"), ("P2", "provisional"),
                ("P3", "evaluated"), ("P3", "provisional"), ("P4", "evaluated"),
                (None, "unassessed"), "missing", "null"]
    apis, priorities = [], {}
    for i in range(1003):
        path = f"/priority/{suffix}/{i:05d}" if i < 1002 else f"/priority/{suffix}/긴:경로/" + "한글" * 40
        payload = api("user-service" if i % 3 else "order-service", "GET" if i % 2 else "POST", path,
                      status="documented", sources="code")
        apis.append(payload)
        variant = variants[i % len(variants)]
        priorities[payload["sade.api_key"]] = (None if variant in ("missing", "null") else stored_priority(*variant))
    with conn.transaction():
        insert_run(conn, run_id, apis, fake_services(), latest=True)
        insert_run(conn, old_run, [apis[0]], fake_services(), latest=False)
        conn.execute("UPDATE result.run SET priority_rule_version='api-priority-v1',rule_version='sensitive-existing' WHERE run_id=%s", (run_id,))
        for i, payload in enumerate(apis):
            priority = priorities[payload["sade.api_key"]]
            if variants[i % len(variants)] == "missing":
                continue
            conn.execute("UPDATE result.inventory SET payload=jsonb_set(payload,'{sade.priority}',%s),"
                         " priority_grade=%s,priority_status=%s WHERE run_id=%s AND api_key=%s",
                         (Jsonb(priority), priority["grade"] if priority else None,
                          priority["status"] if priority else "unassessed", run_id, payload["sade.api_key"]))
    yield {"run": run_id, "old": old_run, "priorities": priorities, "apis": apis}
    with conn.transaction():
        conn.execute("DELETE FROM ops.api_history WHERE api_key=ANY(%s)", (list(priorities),))
        conn.execute("DELETE FROM result.run WHERE run_id=ANY(%s)", ([run_id, old_run],))
        if previous:
            conn.execute("UPDATE result.run SET is_latest=true WHERE run_id=%s", (previous[0],))


def request(client, path, run, **query):
    response = client.get("/api/v1" + path, params={"run_id": run, **query})
    assert response.status_code == 200, response.text
    assert response.headers["SADE-Run-Id"] == run
    return response.json()


def all_pages(client, run, **query):
    rows, token = [], None
    while True:
        page = request(client, "/apis", run, **query, **({"cursor": token} if token else {}))
        rows += page["items"]
        token = page["next_cursor"]
        if token is None:
            assert len(rows) == page["total"]
            return rows


@pytest.mark.parametrize("sort", ["priority", "-priority"])
def test_priority_cursor_offset_and_whole_export_order_have_no_gaps_or_duplicates(client, priority_run, sort):
    run = priority_run["run"]
    rows = all_pages(client, run, sort=sort, limit=137)
    assert len(rows) == len({p["api_key"] for p in rows}) == 1003
    grades = [p["priority"]["grade"] for p in rows]
    order = ["P1", "P2", "P3", "P4"] if sort == "priority" else ["P4", "P3", "P2", "P1"]
    assert grades == sorted(grades, key=lambda g: order.index(g) if g else 4)
    for grade in [*order, None]:
        keys = [p["api_key"] for p in rows if p["priority"]["grade"] == grade]
        assert keys == sorted(keys)  # ASC ties also in descending priority order
    offset_keys = []
    for offset in range(0, 1003, 137):
        page = request(client, "/apis", run, sort=sort, offset=offset, limit=137)
        assert page["total"] == 1003
        offset_keys += [p["api_key"] for p in page["items"]]
    assert offset_keys == [p["api_key"] for p in rows]
    exported = client.get("/api/v1/apis/export", params={"run_id": run, "sort": sort})
    assert exported.status_code == 200, exported.text
    csv_rows = list(csv.DictReader(io.StringIO(exported.text.lstrip("\ufeff"))))
    assert [(p["Service"], p["Method"], p["API"]) for p in csv_rows] == [(p["service"], p["method"], p["path_template"]) for p in rows]
    assert [p["Priority"] for p in csv_rows] == [p["priority"]["grade"] or "" for p in rows]
    assert [p["Priority Status"] for p in csv_rows] == [p["priority"]["status"] for p in rows]
    assert [p["Priority Reasons"] for p in csv_rows] == ["; ".join(r["code"] for r in p["priority"]["reasons"]) for p in rows]


def test_default_order_and_flow_whole_api_list_use_the_exact_stored_object(client, priority_run):
    run = priority_run["run"]
    default = request(client, "/apis", run, limit=137)
    assert default == request(client, "/apis", run, limit=137, sort="priority")
    # Flows consumes this same endpoint with limit500, not a second calculation or endpoint.
    rows = all_pages(client, run, limit=500)
    for item in rows:
        expected = priority_run["priorities"][item["api_key"]] or EXAMPLES["legacy_response"]
        assert item["priority"] == expected
        assert api_ref.decode(item["api_ref"]) == item["api_key"]
    for status in ("evaluated", "provisional", "unassessed"):
        item = next(p for p in rows if p["priority"]["status"] == status)
        detail = request(client, "/apis/" + item["api_ref"], run)
        assert detail["priority"] == item["priority"]
        assert api_ref.decode(item["api_ref"]) == item["api_key"]
    long_key = priority_run["apis"][-1]["sade.api_key"]
    assert request(client, "/apis/" + api_ref.encode(long_key), run)["priority"] == priority_run["priorities"][long_key]


def test_combined_grade_status_filters_use_or_within_and_between_and_csv_matches(client, priority_run):
    query = {"priority_grade": "P3,P2,P2", "priority_status": "provisional,evaluated", "service": "user-service", "method": "GET"}
    rows = all_pages(client, priority_run["run"], limit=29, **query)
    expected = [p for p in priority_run["apis"] if p["sade.service"] == "user-service" and p["http.request.method"] == "GET"
                and (priority_run["priorities"][p["sade.api_key"]] or {}).get("grade") in ("P2", "P3")]
    assert len(rows) == len(expected) > 1
    assert {p["api_key"] for p in rows} == {p["sade.api_key"] for p in expected}
    first = request(client, "/apis", priority_run["run"], limit=29, **query)
    equivalent = {**query, "priority_grade": "P2,P3", "priority_status": "evaluated,provisional"}
    assert request(client, "/apis", priority_run["run"], limit=29, cursor=first["next_cursor"], **equivalent)
    export = client.get("/api/v1/apis/export", params={"run_id": priority_run["run"], **query})
    exported = list(csv.DictReader(io.StringIO(export.text.lstrip("\ufeff"))))
    assert export.status_code == 200 and len(exported) == len(rows)
    assert [p["API"] for p in exported] == [p["path_template"] for p in rows]
    assert all(p["priority"]["grade"] in ("P2", "P3") for p in rows)


def test_status_dimensions_count_the_whole_selected_run_and_versions_stay_independent(client, conn, priority_run):
    run = priority_run["run"]
    all_rows = all_pages(client, run, limit=500)
    filtered = request(client, "/apis", run, priority_grade="P1", limit=1)
    assert filtered["total"] < len(all_rows)
    status = request(client, "/status", run)
    expected_grades = Counter(p["priority"]["grade"] or "unassessed" for p in all_rows)
    expected_grades.setdefault("P5", 0)  # historical runs still expose a zero for the new grade
    expected_status = Counter(p["priority"]["status"] for p in all_rows)
    assert status["counts"]["by_priority"] == dict(expected_grades)
    assert status["counts"]["by_priority_status"] == dict(expected_status)
    assert sum(status["counts"]["by_priority"].values()) == sum(status["counts"]["by_priority_status"].values()) == status["counts"]["apis"] == 1003
    assert status["run"]["priority_rule_version"] == "api-priority-v1"
    assert conn.execute("SELECT rule_version FROM result.run WHERE run_id=%s", (run,)).fetchone()[0] == "sensitive-existing"
    old = request(client, "/status", priority_run["old"])
    assert old["run"]["priority_rule_version"] is None
    assert old["counts"]["by_priority"] == {"P1": 0, "P2": 0, "P3": 0, "P4": 0, "P5": 0, "unassessed": 1}


def test_old_run_and_later_history_do_not_rewrite_the_priority_snapshot(client, conn, priority_run):
    payload = priority_run["apis"][0]
    key, ref = payload["sade.api_key"], api_ref.encode(payload["sade.api_key"])
    before = request(client, "/apis/" + ref, priority_run["run"])["priority"]
    assert request(client, "/apis/" + ref, priority_run["old"])["priority"] == EXAMPLES["legacy_response"]
    conn.execute("INSERT INTO ops.api_history(api_key,service,method,path_template,first_found_at,last_found_at,last_called_at,last_run_id)"
                 " VALUES (%s,%s,%s,%s,now(),now(),now(),%s)",
                 (key, payload["sade.service"], payload["http.request.method"], payload["sade.path_template"], priority_run["run"]))
    after = request(client, "/apis/" + ref, priority_run["run"])
    assert after["priority"] == before
    assert after["history"]["last_called_at"] is not None and after["priority"]["reference"]["last_called_at"] is None


@pytest.mark.parametrize("change", [
    {"priority_grade": "P2"}, {"priority_status": "provisional"}, {"sort": "-priority"}, {"service": "order-service"},
])
def test_cursor_rejects_changed_filters_and_sort(client, priority_run, change):
    page = request(client, "/apis", priority_run["run"], limit=1)
    response = client.get("/api/v1/apis", params={"run_id": priority_run["run"], "cursor": page["next_cursor"], **change})
    assert response.status_code == 400


def test_run_change_and_old_default_cursor_cannot_silently_change_order(client, priority_run):
    page = request(client, "/apis", priority_run["run"], sort="path", limit=1)
    for changed in ({"run_id": priority_run["old"], "sort": "path"}, {"run_id": priority_run["run"]}):
        assert client.get("/api/v1/apis", params={**changed, "cursor": page["next_cursor"]}).status_code == 400
    # Existing explicit path cursors without new filters remain compatible.
    parsed = cursor.decode(page["next_cursor"])
    assert parsed.filters == ApiFilters().as_dict() and "priority_grade" not in parsed.filters
    assert request(client, "/apis", priority_run["run"], sort="path", cursor=page["next_cursor"])


@pytest.mark.parametrize("query", [
    {"priority_grade": "P0"}, {"priority_grade": "p1"}, {"priority_grade": "P1,"}, {"priority_grade": "P1,,P2"},
    {"priority_grade": '["P1"]'}, {"priority_grade": "null"}, {"priority_grade": ""},
    {"priority_status": "pending"}, {"priority_status": "evaluated,unknown"}, {"priority_status": ""},
])
def test_invalid_filter_enum_or_csv_shape_is_422_for_list_and_export(client, query):
    for path in ("/api/v1/apis", "/api/v1/apis/export"):
        response = client.get(path, params=query)
        assert response.status_code == 422, response.text
        assert response.headers["content-type"] == "application/problem+json"


@pytest.mark.parametrize("key,values", [("priority_grade", ("P1", "P2")), ("priority_status", ("evaluated", "provisional"))])
def test_repeated_filter_parameters_are_not_silently_reduced_to_the_last_value(client, key, values):
    for path in ("/api/v1/apis", "/api/v1/apis/export"):
        assert client.get(path, params=[(key, value) for value in values]).status_code == 422


def test_xlsx_uses_the_same_priority_filter_and_appended_plain_text_columns(client, priority_run):
    query = {"priority_grade": "P2", "priority_status": "provisional"}
    rows = all_pages(client, priority_run["run"], **query)
    response = client.get("/api/v1/apis/export", params={"run_id": priority_run["run"], "format": "xlsx", **query})
    assert response.status_code == 200
    ns = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
    with zipfile.ZipFile(io.BytesIO(response.content)) as book:
        sheet = ET.fromstring(book.read("xl/worksheets/sheet1.xml"))
    cells = {cell.get("r"): cell.findtext("m:is/m:t", default="", namespaces=ns) for cell in sheet.findall(".//m:c", ns)}
    assert [cells[f"{col}1"] for col in "VWXY"] == ["Priority", "Priority Status", "Priority Reasons", "Priority Rule Version"]
    assert len(sheet.findall("m:sheetData/m:row", ns)) == len(rows) + 1
    for n in range(2, len(rows) + 2):
        assert cells[f"V{n}"] == "P2" and cells[f"W{n}"] == "provisional"
        assert cells[f"Y{n}"] == "api-priority-v1"
    assert sheet.find(".//m:f", ns) is None


def test_invalid_new_priority_is_a_safe_data_state_error_on_all_read_paths(client, conn, priority_run, caplog):
    payload = priority_run["apis"][1]
    key = payload["sade.api_key"]
    malformed = copy.deepcopy(priority_run["priorities"][key])
    malformed["private_raw_value"] = "sentinel-must-not-leak"
    conn.execute("UPDATE result.inventory SET payload=jsonb_set(payload,'{sade.priority}',%s) WHERE run_id=%s AND api_key=%s",
                 (Jsonb(malformed), priority_run["run"], key))
    try:
        for path in ("/apis", "/apis/" + api_ref.encode(key), "/apis/export"):
            response = client.get("/api/v1" + path, params={"run_id": priority_run["run"], "q": payload["sade.path_template"]})
            assert response.status_code == 409, response.text
            assert "stored_priority_invalid" in response.text and "sentinel-must-not-leak" not in response.text
        assert "sentinel-must-not-leak" not in caplog.text
    finally:
        conn.execute("UPDATE result.inventory SET payload=jsonb_set(payload,'{sade.priority}',%s) WHERE run_id=%s AND api_key=%s",
                     (Jsonb(priority_run["priorities"][key]), priority_run["run"], key))


def test_v4_priority_ties_match_cursor_csv_xlsx_and_detail(client, conn):
    run = f"priority-v4-{uuid4().hex}"
    # Expected order; give the strongest rows the lexically *last* keys.
    cases = [
        ("high", "unknown", True, 4, 2, "2026-01-02T00:00:00Z"),
        ("high", "unknown", True, 4, 2, "2026-01-01T00:00:00Z"),
        ("high", "unknown", True, 4, 2, None),
        ("high", "unknown", True, 4, None, None),
        ("high", "unknown", True, None, 4, None),
        ("high", "unknown", None, None, None, None),
        ("medium", "partner", None, 0, None, None),
        ("medium", "unknown", True, 3, None, None),
        ("low", "public", None, None, None, None),
        ("unknown", "public", None, None, None, None),
        ("unknown", "public", None, None, None, None),
        ("unknown", "unknown", None, None, None, None),
    ]
    payloads = []
    for index, (impact, scope, write, calls, deps, last) in enumerate(cases):
        p = api("user-service", "GET", f"/v4/{len(cases)-index:02d}", status="documented", sources="code")
        grade = None if scope == impact == "unknown" else "P3"
        rules = ["V4_MATRIX"] if grade else []
        priority = stored_priority(grade, "evaluated" if grade else "unassessed")
        priority.update(rule_version="api-priority-v4", matched_rules=rules, missing_inputs=["deployment_version"], assessment={
            "impact": impact, "reachability": scope, "matrix_rank": grade, "sort": {
                "db_write": write, "calls": calls, "dependency_count": deps, "last_called_at": last},
            "applied_rules": rules, "unknowns": ["deployment_version"], "evidence": [],
            "auth_conflict_direction": None, "spec_anonymous": None, "code_anonymous": None,
            "sensitive_response": [], "management": {"registration_gap": None, "field_mismatch": None},
            "environment": None, "deployment_version": None,
        })
        p["sade.priority"] = priority
        payloads.append(p)
    with conn.transaction():
        insert_run(conn, run, [{k:v for k,v in p.items() if k != "sade.priority"} for p in payloads], fake_services(), latest=False)
        conn.execute("UPDATE result.run SET priority_rule_version='api-priority-v4' WHERE run_id=%s", (run,))
        for p in payloads:
            q = p["sade.priority"]
            conn.execute("UPDATE result.inventory SET priority_grade=%s,priority_status=%s,"
                         "payload=jsonb_set(payload,'{sade.priority}',%s) WHERE run_id=%s AND api_key=%s",
                         (q["grade"], q["status"], Jsonb(q), run, p["sade.api_key"]))
    try:
        expected = [p["sade.path_template"] for p in payloads]
        expected[-3:-1] = sorted(expected[-3:-1])  # stable api_key for equal stored facts
        rows = []
        page = request(client, "/apis", run, limit=2)
        while True:
            rows.extend(page["items"])
            if not page["next_cursor"]:
                break
            page = request(client, "/apis", run, cursor=page["next_cursor"], limit=2)
        assert [p["path_template"] for p in rows] == expected
        # V4 cannot persist a P4 even if a writer also supplies consistent search copies.
        with pytest.raises(psycopg.errors.CheckViolation), conn.transaction():
            conn.execute("UPDATE result.inventory SET priority_grade='P4',"
                         "payload=jsonb_set(payload,'{sade.priority,grade}',to_jsonb('P4'::text))"
                         " WHERE run_id=%s AND api_key=%s", (run, rows[0]["api_key"]))
        detail = request(client, "/apis/" + rows[0]["api_ref"], run)
        assert detail["priority"] == rows[0]["priority"] == payloads[0]["sade.priority"]
        assert request(client, "/status", run)["counts"]["by_priority"]["P4"] == 0
        csv_rows = list(csv.DictReader(io.StringIO(client.get("/api/v1/apis/export", params={
            "run_id": run}).text.lstrip("\ufeff"))))
        assert [r["API"] for r in csv_rows] == expected
        assert csv_rows[0]["Priority Reasons"] == "V4_MATRIX (high × unknown → P3)"
        assert csv_rows[-1]["Priority"] == "—"
        workbook = client.get("/api/v1/apis/export", params={"run_id": run, "format": "xlsx"})
        with zipfile.ZipFile(io.BytesIO(workbook.content)) as book:
            for sheet, column, expected_cells in (("sheet1", "B", expected), ("sheet2", "B", ["GET "+p for p in expected])):
                root = ET.fromstring(book.read(f"xl/worksheets/{sheet}.xml"))
                cells = [root.find(f".//{{*}}c[@r='{column}{n}']/{{*}}is/{{*}}t").text for n in range(2,len(expected)+2)]
                assert cells == expected_cells
    finally:
        conn.execute("DELETE FROM result.run WHERE run_id=%s", (run,))


def test_ladder_priority_filters_and_ties_match_detail_and_exports(client, conn):
    run = f"priority-ladder-{uuid4().hex}"
    # Rows with otherwise stronger traffic must not outrank a qualified P1 event or a decisive observation.
    older, newer = "2026-01-01T01:00:00Z", "2026-01-01T02:00:00Z"
    cases = [
        ("P1", 3, older, None, None, None, None),
        ("P1", 2, newer, None, None, None, None),
        ("P1", 2, older, None, 90, None, None),
        ("P1", None, None, None, 999, None, None),
        ("P3", None, None, "observation", 1, 3, newer),
        ("P3", None, None, "observation", 1, 3, older),
        ("P3", None, None, "observation", 1, 3, None),
        ("P3", None, None, "observation", 1, None, newer),
        ("P3", None, None, "observation", 0, 1, None),
        ("P3", None, None, "observation", None, 99, None),
        ("P3", None, None, "declaration", 999, 10, newer),
        ("P3", None, None, "inference", 999, 99, newer),
        ("P3", None, None, None, None, None, None),
        ("P5", None, None, "declaration", None, None, None),
        (None, None, None, None, None, None, None),
    ]
    payloads = []
    for index, (grade, count, last_event, basis, calls, deps, last_call) in enumerate(cases):
        p = api("user-service", "GET", f"/ladder/{len(cases)-index:02d}", status="documented", sources="code", calls=120)
        rules = {"P1":["P1_EXTERNAL_HTTP_SENSITIVE"], "P3":["P3_EXTERNAL_HTTP"] if basis == "observation"
                 else ["P3_MAINTENANCE"], "P5":["P5_CHECKS_COMPLETE"], None:[]}[grade]
        q = stored_priority(None, "unassessed")
        q.update(grade=grade, status="evaluated" if grade else "unassessed", evidence_version="priority-evidence-v2",
                 rule_version="api-priority-v5", matched_rules=rules, assessment={
                     "data_level":"none", "impact":"low", "sensitive_write":None, "checks":[],
                     "matrix_rank":None, "reachability":"public", "applied_rules":rules,
                     "unknowns":q["missing_inputs"], "evidence":[], "auth_conflict_direction":None,
                     "code_anonymous":False, "spec_anonymous":None, "sensitive_response":[],
                     "management":{"registration_gap":None,"field_mismatch":None},
                     "environment":"test", "deployment_version":None,
                     "sort":{"db_write":False,"calls":calls,"dependency_count":deps,"last_called_at":last_call,
                             "o_event_count":count,"o_last_seen_at":last_event,"evidence_basis":basis},
                 })
        p["sade.priority"] = q
        payloads.append(p)
    with conn.transaction():
        insert_run(conn, run, [{k:v for k,v in p.items() if k != "sade.priority"} for p in payloads],
                   fake_services(), latest=False)
        conn.execute("UPDATE result.run SET priority_rule_version='api-priority-v5' WHERE run_id=%s", (run,))
        for p in payloads:
            q = p["sade.priority"]
            conn.execute("UPDATE result.inventory SET priority_grade=%s,priority_status=%s,"
                         "payload=jsonb_set(payload,'{sade.priority}',%s) WHERE run_id=%s AND api_key=%s",
                         (q["grade"], q["status"], Jsonb(q), run, p["sade.api_key"]))
    try:
        expected = [p["sade.path_template"] for p in payloads]
        ordered = all_pages(client, run, sort="priority", limit=2)
        assert [p["path_template"] for p in ordered] == expected
        assert [p["path_template"] for p in all_pages(client, run, sort="-priority", limit=2)] == (
            [expected[-2]] + expected[4:-2] + expected[:4] + [expected[-1]])
        filtered = request(client, "/apis", run, priority_grade="P5")
        assert filtered["total"] == 1 and filtered["items"][0]["path_template"] == expected[-2]
        p5 = filtered["items"][0]
        assert p5["usage"]["calls"] == 120 and p5["priority"]["assessment"]["sort"]["calls"] is None
        assert request(client, "/apis/"+p5["api_ref"], run)["priority"] == p5["priority"]
        assert request(client, "/overview/assets", run)["counts"]["by_priority"] == {
            "P1":4, "P2":0, "P3":9, "P4":0, "P5":1, "unassessed":1}
        for fmt in ("csv", "xlsx"):
            reply = client.get("/api/v1/apis/export",params={"run_id":run,"format":fmt,"sort":"priority"})
            assert reply.status_code == 200
            if fmt == "csv":
                records=list(csv.DictReader(io.StringIO(reply.text.lstrip("﻿"))))
                assert [r["API"] for r in records] == expected
                assert records[-2]["Calls"] == "120"
                assert records[-2]["Priority"] == "P5" and records[-2]["Priority Reasons"] == "P5_CHECKS_COMPLETE"
            else:
                with zipfile.ZipFile(io.BytesIO(reply.content)) as book:
                    for sheet, prefix in (("sheet1",""),("sheet2","GET ")):
                        root = ET.fromstring(book.read(f"xl/worksheets/{sheet}.xml"))
                        cells = [root.find(f".//{{*}}c[@r='B{n}']/{{*}}is/{{*}}t").text for n in range(2,len(expected)+2)]
                        assert cells == [prefix+path for path in expected]
                        # The inventory and priority sheets show the same calls as GET /apis.
                        header = "Calls" if sheet == "sheet1" else "Calls (not in grade)"
                        ref = next(c.get("r") for c in root.findall(".//{*}row[@r='1']/{*}c")
                                   if c.findtext("{*}is/{*}t") == header)
                        assert root.findtext(f".//{{*}}c[@r='{ref[:-1]}{len(expected)}']/{{*}}v") == "120"
        empty = client.get("/api/v1/apis/export",params={"run_id":run,"format":"xlsx","q":"no-such-api"})
        with zipfile.ZipFile(io.BytesIO(empty.content)) as book:
            summary = book.read("xl/worksheets/sheet3.xml").decode()
            assert ">P5<" in summary and "Applicable checks completed" in summary
        # An old version cannot assign P5, even if it supplies a matching denormalized grade.
        with pytest.raises(psycopg.errors.CheckViolation), conn.transaction():
            conn.execute("""UPDATE result.inventory SET payload=jsonb_set(payload,'{sade.priority,rule_version}',
                         to_jsonb('api-priority-v1'::text)) WHERE run_id=%s AND api_key=%s""",(run,p5["api_key"]))
    finally:
        conn.execute("DELETE FROM result.run WHERE run_id=%s", (run,))
