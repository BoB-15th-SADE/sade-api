"""CSV log body detection (services/log_detection.py). All values here are made up."""

import base64
import json
import pathlib

import pytest

from sade_backend.services import log_detection
from sade_backend.services.log_detection import detect, detect_row

ORIGINAL = (pathlib.Path(__file__).parents[3] / "apps" / "code-worker" / "src" / "sade_code_worker" / "analysis"
            / "sensitive" / "types.py")


def _b64(obj) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


FAKE_JWT = f"{_b64({'alg': 'HS256', 'typ': 'JWT'})}.{_b64({'sub': 'test-user'})}.c2lnbmF0dXJl"


def test_type_defs_are_the_19_types():
    assert len(log_detection.TYPE_DEFS) == 19
    assert len(set(log_detection.LABELS)) == 19


def test_labels_are_type_ids_like_code_findings():
    """Code and spec findings label `email`, `card_number`; log detections use the same ids, never `EMAIL`, `CARD_NO`."""
    assert detect('{"phoneNumber": "x"}') == {"phone"}
    assert detect('{"memo": "a@b.co"}') == {"email"}
    assert detect('{"memo": "4111 1111 1111 1111"}') == {"card_number"}
    assert set(log_detection.NAME_LABELS.values()) == set(log_detection.LABELS)
    assert all(label.islower() for label in log_detection.LABELS)


def test_type_defs_come_from_the_one_original():
    """No copies left: backend and code-worker both read sade_common.sensitive (builtin.json)."""
    from sade_common import sensitive
    types = pytest.importorskip("sade_code_worker.analysis.sensitive.types")
    assert "('email', 'EMAIL'" not in ORIGINAL.read_text(encoding="utf-8")  # not a pasted list
    shared = [(t["id"], t["label"], t["category"], t["sensitivity"], " ".join(t["fields"]))
              for t in sensitive.builtin()["types"]]
    assert log_detection.TYPE_DEFS == types.TYPE_DEFS == shared


@pytest.mark.parametrize("key", ["phoneNumber", "phone_number", "PHONE-NUMBER", "Phone_Number"])
def test_field_name_spellings_are_the_same(key):
    assert detect(json.dumps({key: "x"})) == {"phone"}


def test_field_name_in_nested_objects_and_arrays():
    body = {"order": {"items": [{"cardNo": "x"}]}, "user": {"customerName": "x", "apiKey": "x"}}
    assert detect(json.dumps(body)) == {"card_number", "name", "api_key"}


def test_email_value():
    assert detect('{"memo": "a@b.co"}') == {"email"}


@pytest.mark.parametrize("value", ["010-1234-5678", "01012345678", "+82 10 1234 5678", "02-123-4567", "031-1234-5678", "1588-0000"])
def test_phone_values(value):
    assert detect(json.dumps({"memo": value})) == {"phone"}


def test_card_number_needs_luhn():
    assert detect('{"memo": "4111 1111 1111 1111"}') == {"card_number"}
    assert detect('{"memo": "4111111111111112"}') == set()
    assert detect('{"memo": 4111111111111111}') == {"card_number"}


def test_rrn_and_foreign_id_need_a_real_date():
    assert detect('{"memo": "900101-1234567"}') == {"rrn"}
    assert detect('{"memo": "010203-3234567"}') == {"rrn"}
    assert detect('{"memo": "900101-5234567"}') == {"foreign_id"}
    assert detect('{"memo": "901301-1234567"}') == set()  # month 13
    assert detect('{"memo": "900101-9234567"}') == set()  # 9 is not a valid first digit


def test_jwt_shape():
    assert detect(json.dumps({"memo": f"Bearer {FAKE_JWT}"})) == {"access_token"}
    assert detect('{"memo": "eyJhbGciOi.not-a-token"}') == set()


def test_text_that_is_not_json_is_one_value():
    assert detect("call me at 010-9876-5432 please") == {"phone"}
    assert detect("user=a@b.co&card=4111111111111111") == {"email", "card_number"}


def test_json_scalar_is_read_as_a_value():
    assert detect('"a@b.co"') == {"email"}


@pytest.mark.parametrize("body", [None, "", "   ", '{"orderId": 123, "status": "PAID", "total": 15000}', "plain text", "[]",
                                  '{"createdAt": "2026-11-08T12:00:00Z", "id": "3f2b9c1e-4d5a-4b6c-8e7f-1a2b3c4d5e6f"}'])
def test_nothing_sensitive(body):
    assert detect(body) == set()


def test_name_codes_ignore_values_of_other_keys():
    # The key alone decides; the value is not needed.
    assert detect('{"password": ""}') == {"password"}


def test_detect_row_reads_only_body_columns_and_sorts():
    row = {"req": '{"email": "x"}', "res": '{"memo": "010-1234-5678"}', "path": "/users/a@b.co"}
    assert detect_row(row, ["req", "res"]) == ["email", "phone"]
    assert detect_row(row, []) == []


def test_body_columns_come_from_column_rules():
    mapping = {"http.request.body.content": {"kind": "column", "column": "req"},
               "http.response.body.content": {"kind": "fixed", "value": "{}"},
               "url.path": {"kind": "column", "column": "path"}}
    assert log_detection.body_columns(mapping) == ["req"]
    same = {f: {"kind": "column", "column": "body"} for f in log_detection.BODY_FIELDS}
    assert log_detection.body_columns(same) == ["body"]


def test_deep_json_does_not_crash():
    deep = "[" * 100000 + "]" * 100000
    assert detect(deep) == set()


# ── Kafka and syslog: the same labels from the mapping transform (log_detection.vrl_lines) ──

def test_stream_test_yaml_is_up_to_date():
    """deploy/vector-tests/stream_test.yaml runs the VRL copy against labels from detect(); regenerate it when either
    changes (tests/stream_detection_case.py)."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("stream_detection_case", pathlib.Path(__file__).with_name("stream_detection_case.py"))
    stream_detection_case = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(stream_detection_case)
    path = pathlib.Path(__file__).parents[3] / "deploy" / "vector-tests" / "stream_test.yaml"
    assert path.read_text(encoding="utf-8").replace("\r\n", "\n") == stream_detection_case.test_yaml()


def test_stream_transform_finds_types_before_it_replaces_the_event():
    from sade_backend.services import log_mapping

    for source in ("kafka", "syslog"):
        vrl = log_mapping.stream_vrl({}, source)
        assert vrl.index('out."http.response.body.content" = res') < vrl.index("dtext = ") < vrl.index(
            'out."sade.detections" = det') < vrl.index(". = merge(compact(_d), out)")
        # after the merge only the defaults that need the merged row: the topic as service name, the original line
        assert vrl.rstrip().endswith('."sade.line" = sha2(line, variant: "SHA-256")')


def test_stream_vrl_regexes_have_no_look_around():
    """VRL (Rust regex) has no look-around: a copied Python pattern would not compile."""
    text = "\n".join(log_detection.vrl_lines())
    assert "(?<" not in text.replace("(?P<", "") and "(?=" not in text and "(?!" not in text
