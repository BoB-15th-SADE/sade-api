"""Policy tab core (services/policy_engine.py) and the Data Types rules in CSV detection. No database.

The copies in policy_engine are checked against their originals in the workers, which the uv workspace installs
for the tests (the backend image does not). All values are made up.
"""

import copy
import json

import yaml
from datetime import datetime, timedelta, timezone

import pytest

from sade_backend.dev.fake_results import api
from sade_backend.services import log_detection, policy_engine as engine, vector_client

PATTERNS = [
    "ORD-[0-9]{6}", r"\d{6}-?[1-4]\d{6}", "[A-Z]{2}[0-9]+", "a|b|c", "^x.*$", "(a+)+$", "(?=a)a", r"(a)\1",
    "[0-9]+[a-z]+", "a{2000}", "", "x" * 301, "[", "(ab)*", r"\bword\b", "[^0-9]{3,5}",
]


def _outcome(fn, pattern):
    try:
        return ("ok", fn(pattern).pattern)
    except ValueError as e:
        return ("error", str(e))


def test_compile_pattern_copy_matches_the_code_worker_original():
    rulebook = pytest.importorskip("sade_code_worker.analysis.sensitive.rulebook")
    for pattern in PATTERNS:
        assert _outcome(engine.compile_pattern, pattern) == _outcome(rulebook.compile_pattern, pattern), pattern


IP_CASES = [[], ["10.1.2.3"], ["203.0.113.7"], ["198.51.100.9"], ["10.0.0.1", "198.51.100.9"],
            ["198.51.100.9", "203.0.113.7"], ["::1"], ["2001:db8::1"], ["not-an-ip"], ["172.20.0.1", "192.168.1.1"]]
NETWORKS = [(["10.0.0.0/8"], ["198.51.100.0/24"]), (list(engine.DEFAULT_INTERNAL), []), ([], ["203.0.113.0/24"])]


def test_classify_copy_matches_the_analysis_worker_original():
    exposure = pytest.importorskip("sade_analysis_worker.mapping.exposure")
    assert engine.DEFAULT_INTERNAL == exposure.DEFAULT_INTERNAL
    for internal, partner in NETWORKS:
        judge = type("Judge", (), {})()
        judge.internal, judge.partner = exposure._networks(internal), exposure._networks(partner)
        for ips in IP_CASES:
            ours = engine.classify(ips, engine._networks(internal), engine._networks(partner))
            assert ours == exposure.ExposureJudge.classify(judge, ips), (internal, partner, ips)


# ---- Access Scope


SETTINGS = {"internal_networks": ["10.0.0.0/8"], "partner_ips": [{"name": "pg", "cidr": "198.51.100.0/24"}]}


@pytest.mark.parametrize("client_ip, forwarded, expect", [
    ("10.1.2.3", None, {"scope": "internal", "matched": "10.0.0.0/8", "effective_ip": "10.1.2.3"}),
    ("10.1.2.3", ["203.0.113.7", "10.0.0.1"], {"scope": "public", "matched": None, "effective_ip": "203.0.113.7"}),
    ("10.1.2.3", ["junk", "198.51.100.4"], {"scope": "partner", "matched": "198.51.100.0/24", "effective_ip": "198.51.100.4"}),
])
def test_scope_test_uses_forwarded_address_first(client_ip, forwarded, expect):
    assert engine.scope_test(SETTINGS, client_ip, forwarded) == expect


def test_scope_test_without_internal_networks_uses_the_defaults():
    assert engine.scope_test({}, "192.168.0.5", None)["matched"] == "192.168.0.0/16"


def test_scope_test_needs_an_ip():
    with pytest.raises(engine.InputError) as e:
        engine.scope_test(SETTINGS, "nope", ["also-nope"])
    assert e.value.loc == ["body", "client_ip"]


# ---- Data Types


def test_catalog_lists_the_19_types_with_builtin_and_custom_rules():
    payload = engine.clean_rules([t for t in engine.TYPE_IDS if t != "ci"], [
        {"type_id": "email", "mode": "field", "names": ["cust_eml", " cust_eml "], "pattern": None, "enabled": True}])
    body = engine.catalog(2, payload)
    assert body["version"] == 2 and body["read_only"] is False and len(body["types"]) == 19
    types = {t["id"]: t for t in body["types"]}
    assert types["ci"]["enabled"] is False and types["email"]["enabled"] is True
    assert [r["id"] for r in types["email"]["rules"]] == ["builtin:email:field", "builtin:email:value", "rule_1"]
    assert types["email"]["rules"][2] == {"id": "rule_1", "mode": "field", "names": ["cust_eml"], "pattern": None,
                                          "enabled": True, "exact": False, "builtin": False}
    assert [r["mode"] for r in types["name"]["rules"]] == ["field"]  # no value check for names
    assert types["card_number"]["label"] == "CARD_NO" and types["card_number"]["category"] == "financial"


def test_an_exact_field_rule_is_stored_only_when_on_and_reaches_the_catalog():
    rules = [{"type_id": "email", "mode": "field", "names": ["gayoung"], "exact": True},
             {"type_id": "email", "mode": "field", "names": ["ga_mail"], "exact": False},
             {"type_id": "email", "mode": "value", "pattern": r"MAIL-\d{4}", "exact": True}]   # value rules ignore it
    payload = engine.clean_rules(engine.TYPE_IDS, rules,
                                 builtin_overrides={"builtin:phone:field": {"names": ["phone"], "exact": True}})
    assert [r.get("exact") for r in payload["custom_rules"]] == [True, None, None]
    assert payload["builtin_overrides"]["builtin:phone:field"] == {"names": ["phone"], "pattern": None,
                                                                   "enabled": True, "exact": True}
    types = {t["id"]: t for t in engine.catalog(2, payload)["types"]}
    assert [r["exact"] for r in types["email"]["rules"]] == [False, False, True, False, False]
    assert types["phone"]["rules"][0]["exact"] is True and types["phone"]["rules"][0]["modified"]
    # a payload without exact rules is stored as before
    plain = engine.clean_rules(engine.TYPE_IDS, [{"type_id": "email", "mode": "field", "names": ["gayoung"]}])
    assert plain["custom_rules"] == [{"type_id": "email", "mode": "field", "names": ["gayoung"], "pattern": None,
                                      "enabled": True}]


@pytest.mark.parametrize("enabled, rules, loc", [
    (["email", "email"], [], ["body", "enabled_types"]),
    (["nope"], [], ["body", "enabled_types"]),
    (["email"], [{"type_id": "nope", "mode": "field", "names": ["x"]}], ["body", "custom_rules", 0, "type_id"]),
    (["email"], [{"type_id": "email", "mode": "field", "names": []}], ["body", "custom_rules", 0, "names"]),
    (["email"], [{"type_id": "email", "mode": "field", "names": ["x"], "pattern": "x"}], ["body", "custom_rules", 0, "pattern"]),
    (["email"], [{"type_id": "email", "mode": "value", "names": []}], ["body", "custom_rules", 0, "pattern"]),
    (["email"], [{"type_id": "email", "mode": "value", "pattern": "(a+)+$"}], ["body", "custom_rules", 0, "pattern"]),
])
def test_clean_rules_refuses(enabled, rules, loc):
    with pytest.raises(engine.InputError) as e:
        engine.clean_rules(enabled, rules)
    assert e.value.loc == loc


def test_impacts_keep_only_changes_and_reach_the_catalog():
    payload = engine.clean_rules(engine.TYPE_IDS, [], {"email": "high", "rrn": "high", "name": "low"})
    assert payload["impacts"] == {"name": "low", "email": "high"}  # rrn is high by default
    types = {t["id"]: t for t in engine.catalog(2, payload)["types"]}
    assert types["email"]["impact"] == "high" and types["email"]["default_impact"] == "medium"
    assert types["name"]["impact"] == "low" and types["rrn"]["impact"] == types["rrn"]["default_impact"] == "high"
    assert "impacts" not in engine.clean_rules(engine.TYPE_IDS, [], {"email": "medium"})
    old = engine.catalog(1, engine.DEFAULT_RULES)  # a payload saved before impacts
    assert all(t["impact"] == t["default_impact"] for t in old["types"])


@pytest.mark.parametrize("impacts", [{"nope": "high"}, {"email": "critical"}])
def test_clean_rules_refuses_impacts(impacts):
    with pytest.raises(engine.InputError) as e:
        engine.clean_rules(["email"], [], impacts)
    assert e.value.loc == ["body", "impacts", next(iter(impacts))]


def test_rule_test_field_names_are_compared_like_log_detection():
    assert engine.rule_test("field", ["cust_eml"], None, '{"a": {"CustEml": "x"}, "b": 1}') == {"matched": True, "matches": ["CustEml"]}
    assert engine.rule_test("field", ["cust-eml"], None, "CUST_EML") == {"matched": True, "matches": ["CUST_EML"]}
    assert engine.rule_test("field", ["cust_eml"], None, '{"email": "x"}') == {"matched": False, "matches": []}


def test_rule_test_value_pattern_matches_whole_values():
    sample = json.dumps({"memo": "ORD-123456", "note": "see ORD-123456 here", "n": [{"v": "ORD-000001"}]})
    out = engine.rule_test("value", None, "ORD-[0-9]{6}", sample)
    assert out["matched"] and sorted(out["matches"]) == ["ORD-000001", "ORD-123456"]
    assert engine.rule_test("value", None, "[0-9]{4}", "1234") == {"matched": True, "matches": ["1234"]}


@pytest.mark.parametrize("pattern", ["(a+)+$", "(?=a)a", r"(a)\1", "[0-9]+[a-z]+", "["])
def test_rule_test_refuses_dangerous_or_broken_patterns(pattern):
    with pytest.raises(engine.InputError) as e:
        engine.rule_test("value", None, pattern, "a" * 50)
    assert e.value.loc == ["body", "pattern"]


# ---- Data Types rules in CSV detection (P1)


def _rules(enabled=None, custom=()):
    return log_detection.user_rules(engine.clean_rules(engine.TYPE_IDS if enabled is None else enabled, list(custom)))


BODIES = [None, "", '{"phoneNumber": "x"}', '{"memo": "a@b.co", "n": 4111111111111111}', "call 010-9876-5432",
          '"a@b.co"', "[" * 1000 + "]" * 1000, '{"orderId": 1}', '{"cust_eml": "x", "memo": "ACC-00007731"}']


@pytest.mark.parametrize("body", BODIES)
def test_without_custom_rules_detection_is_unchanged(body):
    assert log_detection.detect(body, _rules()) == log_detection.detect(body) == log_detection.detect(body, None)


def test_custom_field_and_value_rules_add_types():
    rules = _rules(custom=[
        {"type_id": "email", "mode": "field", "names": ["cust_eml"], "pattern": None, "enabled": True},
        {"type_id": "account_number", "mode": "value", "names": [], "pattern": "ACC-[0-9]{8}", "enabled": True},
        {"type_id": "passport", "mode": "field", "names": ["pp_no"], "pattern": None, "enabled": False},
    ])
    assert log_detection.detect('{"custEml": "x", "memo": "ACC-00007731", "pp_no": "x"}', rules) == {"email", "account_number"}
    assert log_detection.detect("ACC-00007731", rules) == {"account_number"}  # not JSON: the whole text is one value
    assert log_detection.detect('{"memo": "see ACC-00007731"}', rules) == set()  # whole values only


def test_types_turned_off_are_not_reported():
    rules = _rules(enabled=[t for t in engine.TYPE_IDS if t != "phone"])
    assert log_detection.detect('{"phone": "010-1234-5678", "email": "x"}', rules) == {"email"}


def test_rules_reach_detect_row_through_vector_client_unchanged():
    rules = _rules(custom=[{"type_id": "email", "mode": "field", "names": ["cust_eml"], "pattern": None, "enabled": True}])
    mapping = {"http.request.body.content": {"kind": "column", "column": "req"}}
    columns = log_detection.body_columns(mapping, rules)
    assert columns == ["req"] and columns.rules is rules
    line = json.loads(vector_client.lines([{"req": '{"cust_eml": "x"}'}], "p", columns))
    assert line["detections"] == ["email"]
    assert log_detection.body_columns(mapping).rules is None


# ---- Policies


OWASP_BY_CATEGORY = {"auth": "API2:2023", "data": "API3:2023", "inventory": "API9:2023", "exposure": "API8:2023",
                     "headers": "API8:2023", "availability": "API4:2023", "egress": None}


def test_catalog_policies_parse_and_are_named_by_their_id():
    sade = [e for e in engine.CATALOG.values() if e.format == "sade"]
    akto = [e for e in engine.CATALOG.values() if e.format == "akto"]
    assert len(sade) == 23 and len(akto) == 48
    for entry in engine.CATALOG.values():
        policy = engine._policy_of(entry, entry.yaml)
        assert policy.id == entry.id and policy.category in engine.CATEGORY_LABELS
        assert policy.owasp == OWASP_BY_CATEGORY[policy.category], entry.id
        assert (entry.availability == "ready") == (not entry.data_needed and not entry.unsupported_reason), entry.id
        assert entry.name.isascii(), entry.id  # English is the original; Korean lives in policy_catalog.ko.yaml
    assert all(engine.parse_policy(e.yaml).assert_ for e in sade if e.availability == "ready")


def test_yaml_category_and_owasp_match_the_listed_fields():
    for item in engine.catalog_items({}):
        if item["format"] == "sade":
            info = yaml.safe_load(item["yaml"])["info"]
            assert (info["category"], info.get("owasp")) == (item["category"], item["owasp"]), item["id"]
            assert info["name"] == engine.CATALOG[item["id"]].name


def _problems(text):
    with pytest.raises(engine.PolicyInvalid) as e:
        engine.parse_policy(text)
    return e.value.problems


def test_policy_errors_point_at_their_line():
    text = ("id: p1\n"
            "info:\n"
            "  name: test\n"
            "  severity: urgent\n"
            "  category: access\n"
            "scope:\n"
            "  colour: red\n"
            "assert:\n"
            "  auth: maybe\n")
    assert _problems(text) == [
        {"line": 4, "msg": "info.severity: one of critical, high, medium, low, info"},
        {"line": 7, "msg": "scope.colour: unknown field for target api; use one of " + ", ".join(engine.FIELDS["api"])},
        {"line": 9, "msg": "assert.auth: one of required, none, mismatch, unknown"},
    ]


@pytest.mark.parametrize("text, line, start", [
    ("id: p1\ninfo: {name: a, severity: low, category: c}\nassert:\n  status: shadow\n  status: documented\n", 5, "duplicate key"),
    ("id: p1\ninfo: [\n", 3, "YAML"),
    ("!!python/object/apply:os.system ['echo hi']\n", 1, "YAML"),
    ("- a\n- b\n", 1, "a policy is a mapping"),
    ("id: p1\ninfo: {name: a, severity: low, category: c}\nassert: {}\n", 3, "assert needs"),
    ("id: p1\ninfo: {name: a, severity: low, category: c}\ntarget: flow\nassert:\n  external: public\n", 5, "assert.external"),
    ("id: p1\ninfo: {name: a, severity: low, category: c}\nassert:\n  sensitive_types: [email, cvv]\n", 4, "assert.sensitive_types"),
    ("id: p1\ninfo: {name: a, severity: low, category: c}\nassert:\n  sensitive: [true]\n", 4, "assert.sensitive: true or false"),
    ("id: p1\ninfo: {name: a, severity: low, category: c}\nassert:\n  status: {any: shadow}\n", 4, "assert.status: the only operator"),
    ("id: P 1\ninfo: {name: a, severity: low, category: c}\nassert: {status: shadow}\nextra: 1\n", 1, "id:"),
    ("id: p1\ninfo: {name: a, severity: low, category: c}\nassert: {status: shadow}\nextra: 1\n", 4, "unknown key: extra"),
])
def test_policy_problems(text, line, start):
    problems = _problems(text)
    assert any(p["line"] == line and p["msg"].startswith(start) for p in problems), problems


def _api(**changes):
    payload = api("user-service", "GET", "/users/{id}", status="documented", sources="code+spec")
    for key, value in changes.items():
        if key == "auth":
            payload["sade.access"]["auth_summary"] = value
        else:
            payload[key] = value
    return payload


def _response_field(label):
    return {"direction": "response", "part": "body", "field_path": ["email"], "name": "email", "type": "str",
            "status_code": "200", "mime_type": "application/json", "in": {"code": True, "spec": True, "log": False},
            "sensitive": {"labels": [label], "field_matched": True, "value_matched": False},
            "sensitive_from": {"code": True, "spec": False, "log": False}}


def _field(direction, part, label):
    return {**_response_field(label), "direction": direction, "part": part}


def _codes(**counts):
    return {"calls": sum(counts.values()), "last_seen": None, "first_seen": None, "reason": "ok",
            "status_counts": {k.lstrip("s"): v for k, v in counts.items()}}


def _edge(source, target, labels=()):
    return {"id": f"{source}->{target}#http", "source": source, "target": target, "kind": "http", "observed": True,
            "apis": [{"from_api": None, "to_api": None, "request_labels": list(labels), "response_labels": [],
                      "estimated": False}]}


def _path(path, **changes):
    return _api(**{"sade.path_template": path, "sade.api_key": f"user-service:GET:{path}", **changes})


def _log_only(method, key, path_key):
    return _api(**{"http.request.method": method, "sade.api_key": key, "sade.path_key": path_key,
                   "sade.sources": {"code": False, "spec": False, "log": True}})


PUBLIC = {"sade.external": "public"}
# policy id -> (rows that break it, rows that pass it). The broken target is the first API or edge.
CASES = {
    "auth-public-no-auth": ([_api(**PUBLIC, auth="none")], [_api(**PUBLIC, auth="required")]),
    "auth-credential-in-url": ([_api(**{"sade.fields": [_field("request", "query", "access_token")]})],
                               [_api(**{"sade.fields": [_field("request", "body", "access_token")]})]),
    "auth-unneeded-method": ([_api(**{"http.request.method": "TRACE"})], [_api()]),
    "auth-mutation-public-no-auth": ([_api(**PUBLIC, **{"http.request.method": "DELETE"}, auth="none")],
                                     [_api(**PUBLIC, **{"http.request.method": "DELETE"}, auth="required")]),
    "data-sensitive-over-public": ([_api(**PUBLIC, **{"sade.fields": [_field("response", "body", "email")]})],
                                   [_api(**PUBLIC, **{"sade.fields": [_field("request", "body", "email")]})]),
    "data-sensitive-in-url": ([_api(**{"sade.fields": [_field("request", "path", "rrn")]})],
                              [_api(**{"sade.fields": [_field("request", "query", "api_key")]})]),
    "data-credential-in-response": ([_api(**{"sade.fields": [_field("response", "body", "password")]})],
                                    [_api(**{"sade.fields": [_field("response", "body", "email")]})]),
    "inv-shadow-api": ([_api(**{"sade.state_value": "shadow"})], [_api(**{"sade.status": "shadow"})]),
    "inv-zombie-api": ([_api(**{"sade.state_value": "zombie"})],
                       [_api(**{"sade.usage": {**_codes(), "reason": "not_called"}})]),
    "inv-old-version-live": (
        [_path("/v1/orders", **{"sade.usage": _codes(s200=2)}), _path("/v2/orders", **{"sade.usage": _codes(s200=9)})],
        [_path("/v1/orders", **{"sade.usage": _codes(s200=2)}), _path("/v2/orders", **{"sade.usage": _codes(s404=9)})]),
    "inv-undocumented-method": ([_log_only("POST", "user-service:POST:/users/{}", "/users/{}"), _api()],
                                [_log_only("POST", "user-service:POST:/other", "/other"), _api()]),
    "exp-actuator-debug": ([_path("/actuator/heapdump", **{"sade.usage": _codes(s200=1)})],
                           [_path("/actuator/heapdump", **{"sade.usage": _codes(s404=5)})]),
    "exp-config-file": ([_path("/.git/config", **{"sade.usage": _codes(s200=1)})],
                        [_path("/.git/config", **{"sade.usage": _codes(s403=1)})]),
    "exp-admin-console": ([_path("/manager/html", **{"sade.usage": _codes(s200=1)})],
                          [_path("/managers", **{"sade.usage": _codes(s200=1)})]),
    "exp-server-status": ([_path("/server-status", **{"sade.usage": _codes(s200=1)})],
                          [_path("/server-status", **{"sade.usage": _codes(s401=1)})]),
    "exp-api-docs": ([_path("/api/v3/api-docs", **{"sade.usage": _codes(s200=1)})],
                     [_path("/api/docs", **{"sade.usage": _codes(s200=1)})]),
    "err-5xx-public": ([_api(**PUBLIC, **{"sade.usage": _codes(s200=10, s500=15)})],
                       [_api(**PUBLIC, **{"sade.usage": _codes(s200=100, s500=1)})]),
    "egress-sensitive-external": ([_edge("svc:order", "ext:pay.example.test", ["card_number"])],
                                  [_edge("svc:order", "ext:pay.example.test")]),
    "egress-direct-external": ([_edge("svc:order", "ext:pay.example.test")],
                               [_edge("client:clients", "ext:pay.example.test")]),
    "egress-gateway-bypass": ([_api(**{"sade.gateway_bypass": True})], [_api(**{"sade.gateway_bypass": False})]),
}
NODES = [{"id": "svc:order", "type": "service", "label": "order-service"},
         {"id": "ext:pay.example.test", "type": "external", "label": "pay.example.test"},
         {"id": "client:clients", "type": "clients", "label": "Clients"}]
READY = [e for e in engine.CATALOG.values() if e.availability == "ready" and e.format == "sade"]


def _run_one(policy_id, rows):
    entry = engine.CATALOG[policy_id]
    policy = engine._policy_of(entry, entry.yaml)
    if policy.target == "flow":
        return engine.evaluate([policy], [], {"nodes": NODES, "edges": rows})
    return engine.evaluate([policy], rows, None)


def test_every_ready_policy_has_a_case():
    assert set(CASES) == {e.id for e in READY}


@pytest.mark.parametrize("policy_id", sorted(CASES))
def test_policy_breaks_and_passes(policy_id):
    broken, passing = CASES[policy_id]
    found = _run_one(policy_id, broken)
    first = broken[0]
    ref = first["id"] if "source" in first else engine.api_refs.encode(first["sade.api_key"])
    assert [f["target"]["ref"] for f in found] == [ref], found
    assert "=" in found[0]["evidence"]  # the values the verdict used
    assert _run_one(policy_id, passing) == []


def test_findings_carry_the_contract_fields():
    no_auth = _api(**PUBLIC, **{"sade.usage": _codes(s200=3, s401=1)}, auth="none")
    flow = {"nodes": NODES, "edges": [_edge("svc:order", "ext:pay.example.test", ["email"])]}
    found = engine.evaluate([engine._policy_of(e, e.yaml) for e in READY], [no_auth], flow)
    by_policy = {f["policy_id"]: f for f in found}
    f = by_policy["auth-public-no-auth"]
    assert f["evidence"] == "external=public, auth=none"  # stored as values; rendered per language on read
    assert engine.render_evidence(f["evidence"], f["policy_id"]) == "Public API with no authentication declared in the spec or the code."
    assert engine.render_evidence(f["evidence"], f["policy_id"], "ko") == "접근 범위가 Public인 API이고, 명세와 코드 어디에도 인증 설정이 없습니다."
    assert f["target"] == {"kind": "api", "ref": engine.api_refs.encode(no_auth["sade.api_key"]), "method": "GET",
                           "path": "/users/{id}", "label": "GET /users/{id}"}
    assert f["response_codes"] == [200, 401] and f["category"] == "auth" and f["owasp"] == "API2:2023"
    edge = by_policy["egress-sensitive-external"]
    assert edge["target"]["label"] == "order-service → pay.example.test" and edge["target"]["method"] is None
    assert edge["response_codes"] == [] and edge["severity"] == "critical"
    severities = [x["severity"] for x in found]
    assert severities == sorted(severities, key=engine.SEVERITY_ORDER.index)


def test_number_conditions():
    assert engine._check_condition("api", "calls", {"gte": 20}) is None
    assert engine._check_condition("api", "calls", 20) == "{gte|gt|lte|lt: number}"
    assert engine._check_condition("api", "calls", {"gte": True}) == "{gte|gt|lte|lt: number}"
    assert engine._matches("number", None, {"gte": 0}) is False
    assert engine._matches("number", 0.05, {"gte": 0.05}) is True


def _items(lang="en"):
    return engine.catalog_items({}, lang)


def test_checks_on_one_api_count_only_pass_and_fail():
    payload = _api(**PUBLIC, **{"sade.usage": _codes(s200=30)}, auth="none")
    ref = engine.api_refs.encode(payload["sade.api_key"])
    out = engine.check_api(_items(), [payload, _path("/other")], payload["sade.api_key"],
                           {engine.finding_id("auth-public-no-auth", "api", ref)})
    by_id = {c["policy_id"]: c for c in out["items"]}
    assert by_id["auth-public-no-auth"]["status"] == "fail" and by_id["auth-public-no-auth"]["finding_id"]
    assert by_id["auth-public-no-auth"]["evidence"] == "Public API with no authentication declared in the spec or the code."
    assert by_id["data-sensitive-over-public"]["status"] == "pass"
    assert by_id["data-sensitive-over-public"]["evidence"] is None and by_id["data-sensitive-over-public"]["finding_id"] is None
    assert by_id["exp-actuator-debug"]["status"] == "disabled"  # off by default
    assert by_id["auth-mutation-public-no-auth"]["status"] == "not_applicable"  # GET
    assert by_id["egress-sensitive-external"]["status"] == "disabled"  # off by default (a flow policy anyway)
    assert by_id["akto-misconfigured-csp-policy"]["status"] == "needs_data"  # unsupported: not evaluated
    assert by_id["akto-cors-misconfiguration-all-origin"]["status"] == "needs_data"  # needs response headers
    assert by_id["akto-redis-config"]["status"] == "disabled"  # path probes are off by default
    statuses = [c["status"] for c in out["items"]]
    assert {"pass", "fail", "not_applicable", "needs_data"} <= set(statuses)
    assert out["passed"] == statuses.count("pass")
    assert out["total"] == statuses.count("pass") + statuses.count("fail") < len(statuses)
    assert statuses == sorted(statuses, key=["fail", "pass", "not_applicable", "disabled", "needs_data"].index)
    fails = [c["severity"] for c in out["items"] if c["status"] == "fail"]
    assert fails == sorted(fails, key=engine.SEVERITY_ORDER.index)
    assert out["api"] == {"ref": ref, "method": "GET", "path": "/users/{id}", "label": "GET /users/{id}"}
    assert engine.check_api(_items(), [payload], "nope", set()) is None


def _at(day, hour=1):
    return datetime(2026, 11, day, hour, tzinfo=timezone.utc)


def test_summary_rebuilds_days_from_first_seen_and_resolution():
    end = datetime(2026, 11, 9, 12, tzinfo=timezone.utc)
    a, b = _api(), _path("/b", **{"sade.sensitive_labels": ["email", "phone"]})
    ref_a, ref_b = (engine.api_refs.encode(p["sade.api_key"]) for p in (a, b))
    findings = [
        {"policy_id": "auth-public-no-auth", "owasp": "API2:2023", "target_kind": "api", "target_ref": ref_a,
         "category": "auth", "severity": "high", "status": "open", "first_seen": _at(7), "status_changed_at": None},
        {"policy_id": "exp-config-file", "owasp": "API8:2023", "target_kind": "api", "target_ref": ref_b,
         "category": "exposure", "severity": "critical", "status": "resolved", "first_seen": _at(7),
         "status_changed_at": _at(8)},
        {"policy_id": "egress-direct-external", "owasp": None, "target_kind": "flow", "target_ref": "e1",
         "category": "egress", "severity": "medium", "status": "acknowledged", "first_seen": _at(9),
         "status_changed_at": _at(9, 2)},
    ]
    out = engine.summary(findings, [a, b], end - timedelta(days=2), end, _items())
    assert out["days"] == ["2026-11-07", "2026-11-08", "2026-11-09"]
    assert out["score"] == {"compliant": 1, "total": 2, "percent": 50}
    assert out["kpis"]["non_compliant_apis"] == {"value": 1, "series": [2, 1, 1]}
    assert out["kpis"]["compliant_apis"] == {"value": 1, "series": [0, 1, 1]}
    assert out["kpis"]["open_findings"] == {"value": 2, "series": [2, 1, 2]}
    assert out["kpis"]["closed_findings"] == {"value": 1, "series": [0, 1, 0]}
    assert out["detected_vs_closed"]["detected"] == 3 and out["detected_vs_closed"]["closed"] == 1
    assert out["detected_vs_closed"]["series"][1] == {"date": "2026-11-08", "detected": 0, "closed": 1}
    assert [r["key"] for r in out["by_category"]] == ["auth", "egress"]
    assert out["by_category"][0] == {"key": "auth", "label": "Authentication & access control", "owasp": "API2:2023",
                                     "counts": {"critical": 0, "high": 1, "medium": 0, "low": 0}, "total": 1}
    assert out["by_category"][1]["owasp"] is None  # egress has no OWASP API Top 10 item
    assert out["datatypes"] == [{"type": "email", "apis": 1}, {"type": "phone", "apis": 1}]
    assert [r["owasp"] for r in out["by_owasp"]] == [f"API{i}:2023" for i in range(1, 11)]
    rows = {r["owasp"]: r for r in out["by_owasp"]}
    assert rows["API2:2023"] == {"owasp": "API2:2023", "title": "Broken Authentication", "policies": 5,
                                 "counts": {"critical": 0, "high": 1, "medium": 0, "low": 0}, "total": 1}
    assert rows["API8:2023"]["total"] == 0 and rows["API8:2023"]["policies"] == 50  # the exposure finding is resolved
    assert rows["API1:2023"]["policies"] == 0  # SADE checks nothing there
    assert out["unmapped"] == {"policies": 3, "counts": {"critical": 0, "high": 0, "medium": 1, "low": 0}, "total": 1}


def test_summary_without_apis_or_findings_is_empty():
    end = datetime(2026, 11, 9, tzinfo=timezone.utc)
    out = engine.summary([], [], end - timedelta(days=30), end, _items())
    assert out["score"] == {"compliant": 0, "total": 0, "percent": None}
    assert out["days"] == [] and out["kpis"]["open_findings"] == {"value": 0, "series": []}
    assert out["by_category"] == [] and out["datatypes"] == [] and out["detected_vs_closed"]["series"] == []
    assert len(out["by_owasp"]) == 10 and all(r["total"] == 0 for r in out["by_owasp"])
    assert out["unmapped"]["total"] == 0


def test_every_policy_explains_itself():
    for entry in engine.CATALOG.values():
        for key, text in entry.texts().items():
            assert len(text) > 10 and text.isascii(), (entry.id, key)
        if entry.format == "sade":
            assert all(len(t) < 300 for t in entry.texts().values()), entry.id


def test_conditions_lists_not_and_labels():
    policy = engine.parse_policy(
        "id: p1\ninfo: {name: a, severity: low, category: c}\n"
        "scope:\n  status: [documented, shadow]\n  method: {not: [DELETE]}\n"
        "assert:\n  sensitive_types: [card_number, email]\n  in_log: false\n")
    hit = _api(**{"sade.sensitive_labels": ["email"]})
    miss_labels = _api(**{"sade.sensitive_labels": ["name"], "sade.api_key": "k2"})
    miss_method = _api(**{"sade.sensitive_labels": ["email"], "http.request.method": "DELETE", "sade.api_key": "k3"})
    assert [f["target"]["ref"] for f in engine.evaluate([policy], [hit, miss_labels, miss_method], None)] == [
        engine.api_refs.encode(hit["sade.api_key"])]


def test_unjudged_values_match_nothing():
    policy = engine.parse_policy("id: p1\ninfo: {name: a, severity: low, category: c}\nassert:\n  reachable: false\n")
    assert engine.evaluate([policy], [_api(**{"sade.reachable": None})], None) == []


def test_evaluate_does_not_change_its_input():
    rows = [_api(**{"sade.external": "public"}, auth="none")]
    before = copy.deepcopy(rows)
    engine.evaluate([engine.parse_policy(e.yaml) for e in READY], rows,
                    {"nodes": NODES, "edges": [_edge("svc:order", "ext:pay.example.test", ["email"])]})
    assert rows == before


@pytest.mark.parametrize("bucket, span, seconds", [
    ("auto", 0, 60), ("auto", 3 * 3600, 60), ("auto", 3 * 3600 + 1, 3600), ("auto", 7 * 86400, 3600),
    ("auto", 7 * 86400 + 1, 86400), ("minute", 10 ** 9, 60), ("day", 1, 86400),
])
def test_bucket_seconds(bucket, span, seconds):
    assert engine.bucket_seconds(bucket, span) == seconds


# ---- Overview cards


def _usage_api(path, **codes):
    return _path(path, **{"sade.usage": _codes(**codes)})


def test_top_apis_by_calls_and_errors():
    rows = [_usage_api("/a", s200=50), _usage_api("/b", s200=10, s500=5, s503=1), _usage_api("/c", s200=30, s502=2),
            _usage_api("/d"), _usage_api("/e", s200=20)]
    ref_b = engine.api_refs.encode(rows[1]["sade.api_key"])
    top = engine.top_apis(rows, {ref_b: 2}, "calls", 3)
    assert [r["path"] for r in top] == ["/a", "/c", "/e"]  # /d has no calls
    errors = engine.top_apis(rows, {ref_b: 2}, "errors", 5)
    assert [(r["path"], r["errors_5xx"]) for r in errors] == [("/b", 6), ("/c", 2)]  # APIs without a 5xx are left out
    assert errors[0]["error_rate"] == 0.375 and errors[0]["open_findings"] == 2 and errors[0]["service"] == "user-service"
    assert engine.top_apis([], {}, "calls", 5) == [] and engine.top_apis([_usage_api("/ok", s200=3)], {}, "errors", 5) == []


@pytest.mark.parametrize("values, expected", [([1, 1, 1], [34, 33, 33]), ([0, 0, 0], [0, 0, 0]), ([2, 0, 1], [67, 0, 33]),
                                              ([999, 1, 0], [100, 0, 0])])
def test_percents_add_up_to_100(values, expected):
    out = engine.percents(values)
    assert out == expected and (sum(out) == 100 or sum(values) == 0)


def test_traffic_by_scope_boundaries():
    settings = {"internal_networks": ["10.0.0.0/8"], "partner_ips": [{"name": "pg", "cidr": "198.51.100.0/24"}]}
    pairs = [("10.255.255.255", 7), ("11.0.0.0", 3), ("198.51.100.0", 4), ("198.51.100.255", 2), ("198.51.101.0", 1),
             ("2001:db8::1", 5), ("10.0.0.1", 1)]
    out = engine.traffic_by_scope(pairs, settings)
    assert out["total_calls"] == 23
    assert out["scopes"] == [{"scope": "public", "calls": 9, "percent": 39}, {"scope": "partner", "calls": 6, "percent": 26},
                             {"scope": "internal", "calls": 8, "percent": 35}]
    assert [c["ip"] for c in out["top_clients"]] == ["10.255.255.255", "2001:db8::1", "198.51.100.0", "11.0.0.0", "198.51.100.255"]
    assert out["top_clients"][2]["partner_name"] == "pg" and out["top_clients"][1]["scope"] == "public"


def test_traffic_by_scope_without_logs_and_defaults():
    assert engine.traffic_by_scope([], {}) == {"total_calls": 0, "scopes": [
        {"scope": "public", "calls": 0, "percent": 0}, {"scope": "partner", "calls": 0, "percent": 0},
        {"scope": "internal", "calls": 0, "percent": 0}], "top_clients": []}
    assert engine.traffic_by_scope([("192.168.1.1", 2)], {})["scopes"][2]["calls"] == 2  # default private ranges


def test_every_policy_has_korean_texts():
    for entry in engine.CATALOG.values():
        ko = engine.KO["policies"].get(entry.id) or {}
        assert all(ko.get(k) for k in ("name", "summary", "impact", "remediation")), entry.id
        assert all(ko[k].endswith("다.") for k in ("summary", "impact", "remediation")), entry.id


def test_evidence_is_a_sentence_in_both_languages():
    sample = {"external": "public", "auth": "none", "method": "TRACE", "url_sensitive_types": "[email]",
              "response_sensitive_types": "[password]", "response_sensitive": "true", "status": "shadow",
              "in_log": "false", "deployment_state": "shadow", "usage_reason": "not_called", "has_2xx": "true", "older_version_live": "true",
              "undocumented_method": "true", "path_signature": "api_docs", "calls": "35", "error_rate_5xx": "0.2",
              "destination": "external", "request_sensitive": "true", "kind": "http", "source_type": "service",
              "gateway_bypass": "true", "path": "/redis.conf", "response_code": "[200, 403]"}
    for entry in engine.CATALOG.values():
        fields = engine._expected_fields(entry)
        if entry.availability != "ready" or not fields:
            continue
        values = ", ".join(f"{f}={sample[f]}" for f in fields)
        for lang in ("en", "ko"):
            text = engine.render_evidence(values, entry.id, lang)
            assert not text.startswith(engine.EVIDENCE[lang]["fallback"]), (entry.id, lang)  # its own template
            assert "=" not in text and "{" not in text and text.endswith("."), (entry.id, lang, text)
    assert engine.render_evidence("external=public, calls=35, error_rate_5xx=0.2", "err-5xx-public", "ko") ==         "접근 범위가 Public인 API이고, 호출 35회 중 20%가 5xx로 응답했습니다."
    # An edited policy stores other fields: one phrase per field. Text not in the stored form is shown as is.
    assert engine.render_evidence("calls=35, auth=none", "err-5xx-public", "ko") == "판정에 쓴 값: 호출 수 35, 인증 없음."
    assert engine.render_evidence("odd text", "err-5xx-public") == "Values used: odd text"


def test_korean_unsupported_reasons_and_owasp_titles():
    for entry in engine.CATALOG.values():
        if entry.unsupported_reason:
            assert entry.unsupported_reason_in("ko") != entry.unsupported_reason, entry.id
    titles = [r["title"] for r in engine.by_owasp([], [], "ko")["by_owasp"]]
    assert titles[1] == "인증 미흡" and all(not t.isascii() for t in titles)


def test_missing_korean_falls_back_to_english(monkeypatch):
    entry = engine.CATALOG["akto-redis-config"]
    monkeypatch.setitem(engine.KO["policies"], entry.id, {"name": "Redis 설정 파일 노출"})
    assert entry.name_in("ko") == "Redis 설정 파일 노출"
    assert entry.texts("ko") == entry.texts("en")  # summary, impact, remediation in English
    monkeypatch.delitem(engine.KO["policies"], entry.id)
    assert entry.name_in("ko") == entry.name



# ---- auto close (engine.auto_close_plan)


def _open(i, kind="api", ref=None):
    return {"id": f"f{i}", "target_kind": kind, "target_ref": ref or f"ref{i}"}


def test_auto_close_tells_removed_targets_from_cleared_conditions():
    present = _path("/here")
    ref = engine.api_refs.encode(present["sade.api_key"])
    flow = {"edges": [{"id": "e1"}]}
    rows = [_open(1, ref=ref), _open(2), _open(3, "flow", "e1"), _open(4, "flow", "e9")]
    closes, skipped = engine.auto_close_plan(rows, 20, object(), [present], flow)
    assert skipped is None
    assert closes == [("f1", "no_longer_detected"), ("f2", "target_removed"), ("f3", "no_longer_detected"),
                      ("f4", "target_removed")]


@pytest.mark.parametrize("run, inventory, flow", [(None, [], None), (object(), [], None), (object(), [], {"edges": []})])
def test_auto_close_needs_analysis_input(run, inventory, flow):
    closes, skipped = engine.auto_close_plan([_open(1)], 1, run, inventory, flow)
    assert closes == [] and skipped.startswith("no analysis input")


def test_auto_close_stops_when_too_many_would_close():
    rows = [_open(i) for i in range(6)]
    closes, skipped = engine.auto_close_plan(rows, 10, object(), [_path("/x")], None)
    assert closes == [] and skipped.startswith("6 of 10 open findings")
    assert len(engine.auto_close_plan(rows, 12, object(), [_path("/x")], None)[0]) == 6  # exactly half: closes
    few = [_open(i) for i in range(4)]
    assert len(engine.auto_close_plan(few, 4, object(), [_path("/x")], None)[0]) == 4  # under AUTO_CLOSE_MIN
    assert engine.auto_close_plan([], 4, None, [], None) == ([], None)


# ---- weak-evidence policies are off by default (11-10)


def test_weak_evidence_policies_are_off_by_default_with_a_reason():
    items = {i["id"]: i for i in engine.catalog_items({})}
    sade_off = {"exp-actuator-debug", "exp-config-file", "exp-admin-console", "exp-server-status", "exp-api-docs",
                "egress-sensitive-external", "egress-direct-external"}
    off = {i for i, it in items.items() if it["availability"] == "ready" and not it["enabled"]}
    assert off == sade_off | {i for i, it in items.items() if it["format"] == "akto" and it["availability"] == "ready"}
    assert all(not items[i]["default_enabled"] and items[i]["off_reason"] for i in off)
    assert items["exp-config-file"]["off_reason"].startswith("Off by default: it judges only whether the path got a 2xx")
    ko = {i["id"]: i for i in engine.catalog_items({}, "ko")}
    assert ko["egress-direct-external"]["off_reason"].startswith("기본으로 꺼져 있습니다.")
    assert items["auth-public-no-auth"]["default_enabled"] and items["auth-public-no-auth"]["off_reason"] is None
    assert sum(it["enabled"] for it in items.values()) == 13


def test_a_stored_choice_beats_the_default():
    items = {i["id"]: i for i in engine.catalog_items({"exp-config-file": {"enabled": True, "yaml": None},
                                                       "auth-public-no-auth": {"enabled": False, "yaml": None}})}
    assert items["exp-config-file"]["enabled"] and not items["auth-public-no-auth"]["enabled"]
    assert items["exp-config-file"]["off_reason"]  # the reason stays: it explains the default


# ---- Codex review: YAML aliases, target type, database edges


@pytest.mark.parametrize("text", [
    "id: &loop {self: *loop}\n",
    "a: &a [x, x]\nb: &b [*a, *a]\nc: &c [*b, *b]\nd: &d [*c, *c]\ne: [*d, *d]\n",
    "id: p1\ninfo: &i {name: a, severity: low, category: c}\nassert: {status: shadow}\nx: *i\n",
    "a: " + "[" * 40 + "]" * 40 + "\n",
])
def test_yaml_aliases_and_deep_nesting_are_refused_fast(text):
    import time
    started = time.monotonic()
    with pytest.raises(engine.PolicyInvalid):
        engine.parse_policy(text)
    assert time.monotonic() - started < 0.5


@pytest.mark.parametrize("target", ["[]", "{}", "[api]", "{a: 1}", "3"])
def test_target_of_the_wrong_type_is_a_problem_not_a_crash(target):
    problems = _problems(f"id: p1\ninfo: {{name: a, severity: low, category: c}}\ntarget: {target}\nassert: {{status: shadow}}\n")
    assert {"line": 3, "msg": "target: api or flow"} in problems


def _db_edge(labels):
    return {"id": "svc:order->db:orders#database", "source": "svc:order", "target": "db:orders", "kind": "database",
            "observed": False, "apis": [], "labels": labels, "labels_estimated": True}


DB_NODES = [{"id": "svc:order", "type": "service", "label": "order-service"},
            {"id": "db:orders", "type": "database", "label": "orders"}]


def test_database_edges_are_judged_by_their_labels():
    facts = engine.edge_facts(_db_edge(["card_number", "email"]), {n["id"]: n for n in DB_NODES})
    assert facts["sensitive"] is True and facts["sensitive_types"] == ["card_number", "email"]
    assert facts["request_sensitive"] is None and facts["response_sensitive_types"] is None
    flow = {"nodes": DB_NODES, "edges": [_db_edge(["card_number"]), {**_db_edge([]), "id": "e-empty"}]}
    by_labels = engine.parse_policy("id: p1\ninfo: {name: a, severity: low, category: c}\ntarget: flow\n"
                                    "scope: {destination: database}\nassert: {sensitive_types: [card_number]}\n")
    assert [f["target"]["ref"] for f in engine.evaluate([by_labels], [], flow)] == ["svc:order->db:orders#database"]
    # A direction is unknown on a database edge: neither true, false nor {not: ...} matches it.
    for condition in ("request_sensitive: true", "request_sensitive: false", "request_sensitive_types: {not: [email]}"):
        policy = engine.parse_policy("id: p1\ninfo: {name: a, severity: low, category: c}\ntarget: flow\n"
                                     f"assert: {{{condition}}}\n")
        assert engine.evaluate([policy], [], flow) == [], condition


def test_flow_policies_can_select_request_host_edges():
    # Flow draws clients -> host -> gateway since PR #3; a policy can name the new node type on either end.
    nodes = [{"id": "client:public", "type": "clients", "label": "Public"},
             {"id": "host:shop.example.com", "type": "host", "label": "shop.example.com"},
             {"id": "svc:nginx", "type": "service", "label": "nginx"}]
    edge = {"id": "host:shop.example.com->svc:nginx#http", "source": "host:shop.example.com", "target": "svc:nginx",
            "kind": "http", "observed": True, "apis": [], "labels": [], "labels_estimated": False}
    policy = engine.parse_policy("id: p1\ninfo: {name: a, severity: low, category: c}\ntarget: flow\n"
                                 "scope: {source_type: host}\nassert: {kind: http}\n")
    assert [f["target"]["ref"] for f in engine.evaluate([policy], [], {"nodes": nodes, "edges": [edge]})] == [edge["id"]]
