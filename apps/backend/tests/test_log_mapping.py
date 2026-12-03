import importlib.util
import json
import pathlib
import re

import pytest

from sade_backend.services import log_mapping, vector_client

SCHEMA = pathlib.Path(__file__).parents[3] / "docs" / "contracts" / "vector_output_schema.json"


VECTOR_TEST = pathlib.Path(__file__).parents[3] / "deploy" / "vector-tests" / "detections_test.yaml"
COLUMNS_TEST = pathlib.Path(__file__).parents[3] / "deploy" / "vector-tests" / "csv_columns_test.yaml"


def test_fields_match_the_vector_output_schema():
    # sade.detections comes from backend's detection, log.source from the input's mapping transform and content_hash
        # from normalize, not from a CSV column, so none of them is a mapping field.
    schema = [name for name in json.loads(SCHEMA.read_text(encoding="utf-8"))
                  if name not in ("sade.detections", "sade.priority_evidence", "log.source", "content_hash", "url.query.names")]
    assert sorted(log_mapping.FIELD_NAMES) == sorted(schema)
    assert len(log_mapping.FIELD_NAMES) == len(set(log_mapping.FIELD_NAMES))


def test_schema_has_the_input_kind():
    assert json.loads(SCHEMA.read_text(encoding="utf-8"))["log.source"] in ("csv", "syslog", "kafka")


def test_schema_has_detections_as_a_list_of_codes():
    detections = json.loads(SCHEMA.read_text(encoding="utf-8"))["sade.detections"]
    assert isinstance(detections, list) and all(isinstance(code, str) for code in detections)


def test_vector_test_uses_the_generated_identity_transform():
    generated = "\n".join("      " + line for line in log_mapping.vrl(log_mapping.identity()).splitlines())
    assert generated in VECTOR_TEST.read_text(encoding="utf-8"), (
        "deploy/vector-tests/detections_test.yaml has an old copy of csv_mapping; paste log_mapping.vrl(identity())")


def test_vrl_moves_detections_and_checks_the_type():
    text = log_mapping.vrl(log_mapping.identity())
    assert text.splitlines()[:5] == ["row = object(.row) ?? {}", "detections = .detections", "priority_evidence = .priority_evidence", "access_context = .access_context", '. = {"log.source": "csv"}']
    assert '."sade.detections" = labels' in text and "!is_string(v)" in text
    # detections are added after the empty-row check, so they never make an empty row look filled
    assert text.index("abort") < text.index('."sade.detections" = labels')


def test_lines_carry_the_profile_and_the_codes_next_to_the_row():
    rows = [{"body": '{"email": "x"}', "path": "/a"}, {"body": "", "path": "/b"}]
    sent = [json.loads(line) for line in vector_client.lines(rows, "p1", ["body"]).splitlines()]
    from sade_backend.services import log_detection
    for item in sent:
        assert item.pop("priority_evidence") == log_detection.priority_row(item["row"], ["body"])
    assert sent == [{"row": rows[0], "profile": "p1", "detections": ["email"]},
                    {"row": rows[1], "profile": "p1", "detections": []}]


def test_csv_access_context_requires_explicit_provenance_and_direct_peer_column():
    columns = ["client_ip", "x_forwarded_for", "upstream_status"]
    assert log_mapping.csv_access_context({}, columns) == (None, None)
    common = {"access_environment": "prod", "access_role": "gateway", "access_target_service": "shop-api",
              "access_source_ip_column": "client_ip", "access_upstream_status_column": "upstream_status"}
    context, err = log_mapping.csv_access_context(common, columns)
    assert err is None and context == {"environment": "prod", "role": "gateway", "target_service": "shop-api",
                                        "source_ip_column": "client_ip", "upstream_status_column": "upstream_status"}
    assert log_mapping.csv_access_context({**common, "access_source_ip_column": "x_forwarded_for"}, columns)[1]
    forwarded, err = log_mapping.csv_access_context({**common, "access_source_ip_column": "x_forwarded_for",
                                                      "access_verified_forwarded": "true"}, columns)
    assert err is None and forwarded["verified_forwarded"] is True
    assert log_mapping.csv_access_context({**common, "access_upstream_status_column": "missing"}, columns)[1]
    assert log_mapping.csv_access_context({**common, "access_target_service": "other service"}, columns)[1]
    assert log_mapping.csv_access_context({"access_environment": "prod"}, columns)[1]


def test_validate_keeps_known_rules_and_drops_unmapped_fields():
    clean = log_mapping.validate({
        "url.path": {"kind": "column", "column": "uri"},
        "service.name": {"kind": "path_prefix"},
        "@timestamp": {"kind": "join", "column": "date", "column2": "time"},
        "host.name": {"kind": "fixed", "value": "pc1"},
        "trace.id": None,
    })
    assert clean == {"url.path": {"kind": "column", "column": "uri"}, "service.name": {"kind": "path_prefix"},
                     "@timestamp": {"kind": "join", "column": "date", "column2": "time"},
                     "host.name": {"kind": "fixed", "value": "pc1"}}


@pytest.mark.parametrize("mapping", [
    {"unknown.field": {"kind": "column", "column": "a"}},
    {"url.path": {"kind": "shell", "column": "a"}},
    {"url.path": {"kind": "path_prefix"}},
    {"service.name": {"kind": "column", "column": "a\nb"}},
    {"service.name": {"kind": "fixed", "value": "x" * 300}},
    {"service.name": {"kind": "column", "column": ""}},
])
def test_validate_rejects_bad_rules(mapping):
    with pytest.raises(log_mapping.MappingError):
        log_mapping.validate(mapping)


def test_vrl_quotes_customer_text():
    text = log_mapping.vrl({"service.name": {"kind": "fixed", "value": 'a" + del(.) + "b\\'},
                            "url.path": {"kind": "column", "column": 'p"x'}})
    assert '."service.name" = "a\\" + del(.) + \\"b\\\\"' in text
    assert 'get(row, ["p\\"x"])' in text


def test_vrl_keeps_dollar_signs_away_from_vector_env_interpolation():
    text = log_mapping.vrl({"service.type": {"kind": "fixed", "value": "${CLICKHOUSE_PASSWORD}"},
                            "url.path": {"kind": "column", "column": "$path"}})
    # $$ keeps vector from reading its environment, \{ keeps VRL from reading a template: the text stays as typed.
    assert '."service.type" = "$$\\{CLICKHOUSE_PASSWORD}"' in text
    assert 'get(row, ["$$path"])' in text


def test_transform_is_written_atomically(tmp_path):
    path = log_mapping.write_transform(log_mapping.identity(), str(tmp_path))
    assert path == tmp_path / "transforms" / f"{log_mapping.transform_id(log_mapping.identity())}.yaml"
    body = path.read_text(encoding="utf-8")
    assert body.startswith("# Generated by backend") and "  - csv_upload" in body
    assert [p.name for p in tmp_path.rglob("*") if p.is_file()] == [path.name]


def test_new_rules_get_a_new_component_id_and_replace_the_old_transform(tmp_path):
    # vector's API lists component IDs, so the ID tells backend which rules vector runs (issue #48).
    transforms = tmp_path / "transforms"
    transforms.mkdir()
    (transforms / "csv_mapping.yaml").write_text("old name before #48", encoding="utf-8")
    (transforms / "kafka_mapping.yaml").write_text("not a CSV transform", encoding="utf-8")
    first = log_mapping.write_transform(log_mapping.identity(), str(tmp_path))
    second = log_mapping.write_transform({"url.path": {"kind": "column", "column": "uri"}}, str(tmp_path))
    assert first.name != second.name and log_mapping.transform_id(log_mapping.identity()) + ".yaml" == first.name
    assert re.fullmatch(r"csv_[0-9a-f]{10}_mapping\.yaml", second.name)
    assert sorted(p.name for p in transforms.iterdir()) == sorted([second.name, "kafka_mapping.yaml"])
    # the same rules give the same ID
    assert log_mapping.write_transform({"url.path": {"kind": "column", "column": "uri"}}, str(tmp_path)) == second


def _column_case():
    path = pathlib.Path(__file__).with_name("column_names_case.py")
    spec = importlib.util.spec_from_file_location("column_names_case", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_vector_test_of_column_names_uses_the_generated_transform():
    """deploy/vector-tests/csv_columns_test.yaml runs these column names through vector (issue #48)."""
    case = _column_case()
    expected = case.test_yaml(log_mapping.vrl(case.MAPPING))
    assert COLUMNS_TEST.read_text(encoding="utf-8") == expected, (
        "regenerate: uv run python apps/backend/tests/column_names_case.py > deploy/vector-tests/csv_columns_test.yaml")


def test_column_names_are_read_as_one_name_each():
    text = log_mapping.vrl(_column_case().MAPPING)
    for column in ("@timestamp", "service.name", "Source IP", "http_method", "요청 경로", 'user\\"agent', "path/raw", "a.b.c"):
        assert f'get(row, ["{column}"])' in text
    assert ".service.name" not in text and "row.service" not in text


def test_read_csv_handles_bom_quotes_and_blank_lines():
    header, rows, read = vector_client.read_csv('﻿svc,body\r\ncart,"{""a"": 1}"\r\n\r\nbff,"line1\nline2"\r\n'.encode())
    assert header == ["svc", "body"]
    assert rows == [{"svc": "cart", "body": '{"a": 1}'}, {"svc": "bff", "body": "line1\nline2"}]
    assert read == {"encoding": "utf-8", "delimiter": ","}


def test_read_csv_needs_a_header():
    with pytest.raises(ValueError):
        vector_client.read_csv(b"")


def test_read_csv_reads_korean_excel_files_and_other_separators():
    # Excel on Korean Windows saves "CSV" as CP949; exports from other tools use tabs, ";" or "|".
    header, rows, read = vector_client.read_csv("서비스\t경로\n주문\t/orders/1\n".encode("cp949"))
    assert header == ["서비스", "경로"] and rows == [{"서비스": "주문", "경로": "/orders/1"}]
    assert read == {"encoding": "cp949", "delimiter": "\t"}
    _, rows, read = vector_client.read_csv(b'svc;path\n"a;b";/x\n')
    assert rows == [{"svc": "a;b", "path": "/x"}] and read["delimiter"] == ";"
    assert vector_client.read_csv(b"svc|path\ncart|/c\n")[2]["delimiter"] == "|"


def test_read_csv_refuses_text_that_is_neither_utf8_nor_cp949():
    with pytest.raises(ValueError, match="UTF-8"):
        vector_client.read_csv(b"svc\n\xff\xfe\xfd\n")


def test_profile_id_is_the_same_for_the_same_columns_in_any_order_or_case():
    assert log_mapping.profile_id(["svc", "Path ", "status"]) == log_mapping.profile_id(["STATUS", "path", "svc"])
    assert log_mapping.profile_id(["svc", "path"]) != log_mapping.profile_id(["svc", "uri"])


def test_request_line_is_only_for_method_and_path():
    rule = {"kind": "request_line", "column": "request"}
    assert log_mapping.validate({"url.path": rule, "http.request.method": rule}) == {"url.path": rule, "http.request.method": rule}
    with pytest.raises(log_mapping.MappingError):
        log_mapping.validate({"service.name": rule})


def test_vrl_applies_the_mapping_saved_for_each_header_shape():
    a, b = log_mapping.profile_id(["svc", "request"]), log_mapping.profile_id(["app", "uri"])
    text = log_mapping.vrl({
        a: {"service.name": {"kind": "column", "column": "svc"}, "url.path": {"kind": "request_line", "column": "request"}},
        b: {"service.name": {"kind": "column", "column": "app"}, "url.path": {"kind": "column", "column": "uri"}},
    })
    assert f'if profile == "{a}" {{' in text and f'}} else if profile == "{b}" {{' in text
    assert 'get(row, ["svc"])' in text and 'get(row, ["app"])' in text
    assert "rl_path[1]" in text
    # a row none of whose mapped columns had a value is dropped instead of stored empty
    # (before sade.detections is added, so detections alone never make a row look filled)
    assert "if length(compact(.)) <= 1 { abort }" in text
    assert text.index("if length(compact(.)) <= 1 { abort }") < text.index('."sade.detections" = labels')


def test_one_mapping_without_profiles_applies_to_every_row():
    text = log_mapping.vrl(log_mapping.identity())
    assert "profile ==" not in text and 'get(row, ["service.name"])' in text


def test_join_trims_so_two_empty_columns_give_no_time():
    text = log_mapping.vrl({"@timestamp": {"kind": "join", "column": "date", "column2": "time"}})
    assert '."@timestamp" = strip_whitespace(' in text


@pytest.mark.parametrize("value, expected", [
    ("2026-11-07T10:00:01+09:00", 1794013201.0),
    ("2026-11-07T01:00:01Z", 1794013201.0),
    ("2026-11-07 01:00:01", 1794013201.0),
    ("2026/11/07 01:00:01", 1794013201.0),
    ("07/Nov/2026:10:00:01 +0900", 1794013201.0),
    ("1794013201", 1794013201.0),
    ("1794013201000", 1794013201.0),
    ("1794013201000000", 1794013201.0),  # microseconds
    ("1794013201000000000", 1794013201.0),  # OpenTelemetry timeUnixNano
    ("2026-11-07 01:00:01,000", 1794013201.0),  # logback, log4j
    ("not a time", None),
    ("", None),
])
def test_parse_time_reads_the_formats_vector_reads(value, expected):
    assert log_mapping.parse_time(value) == expected


def test_rows_with_no_mapped_value_are_counted_before_sending():
    mapping = {"service.name": {"kind": "column", "column": "svc"},
               "@timestamp": {"kind": "join", "column": "d", "column2": "t"}}
    rows = [{"svc": "cart"}, {"svc": " ", "d": ""}, {"t": "10:00"}, {}]
    assert log_mapping.count_empty(mapping, rows) == 2
    assert log_mapping.count_empty({**mapping, "host.name": {"kind": "fixed", "value": "pc1"}}, rows) == 0
    assert log_mapping.count_empty(None, rows) == 0


def test_rows_past_the_retention_are_counted_before_sending():
    # ClickHouse drops them as they are written (TTL), so the person is told how many will be missing.
    now = log_mapping.parse_time("2026-11-08T00:00:00Z")
    rows = [{"d": "2026-11-07", "t": "10:00:00"}, {"d": "2026-09-01", "t": "09:00:00"}, {"d": "", "t": ""}]
    assert log_mapping.count_older({"kind": "join", "column": "d", "column2": "t"}, rows, 30, now) == 1
    assert log_mapping.count_older({"kind": "column", "column": "d"}, rows, 30, now) == 1
    assert log_mapping.count_older(None, rows, 30, now) == 0


def test_vrl_strings_are_not_read_as_templates():
    # VRL reads {{ name }} inside a string as a template: a column named "a{{ x }}" must stay text.
    text = log_mapping.vrl({"service.name": {"kind": "fixed", "value": "x{{ nope }}"}, "url.path": {"kind": "column", "column": "a{{"}})
    assert r'."service.name" = "x\{\{ nope }}"' in text and r'get(row, ["a\{\{"])' in text


def test_traceparent_is_read_with_no_mapping_and_passed_on_unstored():
    """Issue #169: CSV and syslog/Kafka hand a traceparent column or key to normalize, whatever was mapped."""
    lines = "\n".join(log_mapping.traceparent_lines("row", '."sade.traceparent"'))
    assert log_mapping.vrl({"url.path": {"kind": "column", "column": "uri"}}).count(lines) == 1
    assert log_mapping.stream_vrl({}, "kafka").count('out."sade.traceparent" = tp_value') == 1
    assert "sade.traceparent" not in log_mapping.FIELD_NAMES
