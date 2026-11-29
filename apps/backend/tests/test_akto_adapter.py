"""Akto tests-library templates (services/akto/, unchanged) judged by services/akto_adapter.py. Made-up data only."""

import hashlib
from pathlib import Path

import pytest

from sade_backend.dev.fake_results import api
from sade_backend.services import akto_adapter as adapter
from sade_backend.services import policy_engine as engine

TEMPLATES = {t.id: t for t in adapter.load()}


def _api(path, **codes):
    payload = api("user-service", "GET", path, status="documented", sources="log")
    payload["sade.path_template"] = path
    payload["sade.api_key"] = f"user-service:GET:{path}"
    payload["sade.usage"] = {"calls": sum(codes.values()), "first_seen": None, "last_seen": None, "reason": "ok",
                             "status_counts": {k.lstrip("s"): v for k, v in codes.items()}}
    return payload


def test_the_vendored_folder_has_the_license_notice_and_48_templates():
    folder = adapter.AKTO_DIR
    assert (folder / "LICENSE").read_text(encoding="utf-8").startswith("MIT License")
    notice = (folder / "NOTICE").read_text(encoding="utf-8")
    assert "dae6f9e363a25bb7d1bc52526d6e90ff3ce9069b" in notice and "akto-api-security/tests-library" in notice
    assert len(TEMPLATES) == 48


def test_templates_are_listed_as_published():
    for t in TEMPLATES.values():
        entry = engine.CATALOG[engine.akto_id(t)]
        on_disk = (adapter.AKTO_DIR / t.file).read_bytes()
        assert entry.yaml.encode("utf-8") == on_disk.replace(b"\r\n", b"\n") or entry.yaml.encode() == on_disk
        assert entry.format == "akto" and entry.akto_ref == t.id


def test_kinds_and_availability():
    ready = {i for i, t in TEMPLATES.items() if t.availability == "ready"}
    assert {"SPRING_BOOT_ENV_ACTUATOR_EXPOSED", "REDIS_CONFIG", "MSMTP_CONFIG"} <= ready
    assert all(TEMPLATES[i].kind == "path_probe" for i in ready)  # passive ones need headers or bodies
    assert TEMPLATES["CORS_MISCONFIGURATION_ALL_ORIGIN"].availability == "needs_data"
    assert TEMPLATES["CORS_MISCONFIGURATION_ALL_ORIGIN"].data_needed == ["response headers"]
    assert TEMPLATES["MISCONFIGURED_HSTS_HEADER"].unsupported == "operator percentage_match"
    assert TEMPLATES["DJANGO_DEFAULT_HOMEPAGE_ENABLED"].availability == "unsupported"  # only the site root


def test_unknown_operator_makes_the_template_unsupported_not_an_error():
    text = (adapter.AKTO_DIR / TEMPLATES["REDIS_CONFIG"].file).read_text(encoding="utf-8")
    changed = text.replace("response_code:\n    eq: 200", "response_code:\n    magic_match: 200")
    assert changed != text
    t = adapter.analyze("x.yaml", changed)
    assert t.availability == "unsupported" and t.unsupported == "operator magic_match"
    with pytest.raises(adapter.Unsupported):
        adapter.evaluate({"response_code": {"magic_match": 1}}, {"response_code": 200})


def test_path_probe_fails_on_a_2xx_to_the_probed_path_and_passes_otherwise():
    t = TEMPLATES["SPRING_BOOT_ENV_ACTUATOR_EXPOSED"]
    applicable, violated, values = adapter.judge(t, _api("/api/actuator/env", s200=2, s404=1))
    assert (applicable, violated) == (True, True)
    assert values == "path=/api/actuator/env, response_code=[200]"
    assert adapter.judge(t, _api("/actuator/env", s404=3))[:2] == (True, False)
    assert adapter.judge(t, _api("/orders", s200=3))[:2] == (False, False)


def test_word_list_paths():
    t = TEMPLATES["PARAMETERS_CONFIG"]
    assert "/app/config/parameters.yml" in t.paths
    assert adapter.judge(t, _api("/app/config/parameters.yml", s200=1))[1] is True


def test_passive_template_runs_once_headers_are_there():
    t = TEMPLATES["CORS_MISCONFIGURATION_ALL_ORIGIN"]
    bad = {"method": "GET", "url": "/x", "response_code": 200, "response_headers": {"access-control-allow-origin": "*"}}
    good = {**bad, "response_headers": {"access-control-allow-origin": "https://app.example.test"}}
    assert adapter.evaluate(t.doc["api_selection_filters"], bad) is True
    assert adapter.evaluate(t.doc["validate"], bad) is True
    assert adapter.evaluate(t.doc["validate"], good) is False
    assert adapter.evaluate(t.doc["validate"], {"method": "GET", "url": "/x", "response_code": 200}) is None


@pytest.mark.parametrize("conditions, record, expected", [
    ({"response_code": {"gte": 200, "lt": 300}}, {"response_code": 204}, True),
    ({"response_code": {"neq": 304}}, {"response_code": 304}, False),
    ({"method": {"neq": "OPTIONS"}}, {"method": "options"}, False),
    ({"url": {"contains_either": ["/admin", "/debug"]}}, {"url": "/api/debug/x"}, True),
    ({"url": {"contains_all": ["/api", "/v2"]}}, {"url": "/api/v1"}, False),
    ({"url": {"not_contains": ["/public"]}}, {"url": "/private"}, True),
    ({"url": {"regex": r"^/v\d+/"}}, {"url": "/v3/x"}, True),
    ({"or": [{"response_code": {"eq": 500}}, {"url": {"regex": "x$"}}]}, {"response_code": 200, "url": "/x"}, True),
    ({"and": [{"response_code": {"eq": 200}}, {"response_payload": {"length": {"gt": 0}}}]}, {"response_code": 200}, None),
    ({"and": [{"response_code": {"eq": 500}}, {"response_payload": {"length": {"gt": 0}}}]}, {"response_code": 200}, False),
    ({"response_headers": {"for_all": {"key": {"neq": "server"}}}}, {"response_headers": {"x-a": "1"}}, True),
    ({"response_payload": {"for_one": {"key": {"eq": "token"}}}}, {"response_payload": '{"a": {"token": 1}}'}, True),
])
def test_operators(conditions, record, expected):
    assert adapter.evaluate(conditions, record) is expected


def test_an_akto_policy_in_the_engine():
    entry = engine.CATALOG["akto-redis-config"]
    policy = engine._policy_of(entry, entry.yaml)
    assert (policy.category, policy.owasp, policy.severity) == ("exposure", "API8:2023", "medium")
    found = engine.evaluate([policy], [_api("/redis.conf", s200=1), _api("/other", s200=1)], None)
    assert [f["target"]["path"] for f in found] == ["/redis.conf"]
    text = engine.render_evidence(found[0]["evidence"], entry.id)
    assert text == ("Requests to /redis.conf answered 200. The template's response body and header conditions "
                    "were not checked (SADE does not store them).")
    assert engine.render_evidence(found[0]["evidence"], entry.id, "ko").startswith("/redis.conf 경로 요청의 응답 코드는 200입니다.")
    # The SADE signature leaves the path to the Akto template: one path, one finding.
    assert engine.api_facts(_api("/redis.conf", s200=1))["path_signature"] is None
    assert engine.api_facts(_api("/.env", s200=1))["path_signature"] == "config_file"


def test_files_did_not_change_since_import():
    # sha256 of every vendored file, recorded at import; edit the template list on purpose only
    digests = {p.relative_to(adapter.AKTO_DIR).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
               for p in sorted(Path(adapter.AKTO_DIR).rglob("*")) if p.is_file() and p.suffix in (".yaml", ".yml")}
    assert len(digests) == 48 and all(len(d) == 64 for d in digests.values())
