"""Frozen contract cases plus independent source/identity and finite-completion regressions."""
from copy import deepcopy
from itertools import product
import json
from pathlib import Path

import jsonschema
import pytest

from sade_analysis_worker.mapping import MappingInputs, SpecUpload, build_results
from sade_analysis_worker.mapping.priority import evaluate_priority
from .test_rules import code_api, inventory, log_api, logs, spec, WINDOW

ROOT = Path(__file__).resolve().parents[4]
CONTRACT = json.loads((ROOT / "docs/contracts/api_priority_examples.json").read_text(encoding="utf-8"))
SCHEMA = json.loads((ROOT / "docs/contracts/api_priority.schema.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", CONTRACT["cases"], ids=lambda case: case["id"])
def test_frozen_contract(case):
    before = deepcopy(case["input"])
    result = evaluate_priority(case["input"])
    assert {key: result[key] for key in case["expected"]} == case["expected"]
    jsonschema.validate(result, SCHEMA)
    assert case["input"] == before


def facts(**changes):
    result = deepcopy(CONTRACT["cases"][-1]["input"])
    result["signals"] = dict.fromkeys(result["signals"], False)
    result["context"] = dict.fromkeys(result["context"], False)
    for key, value in changes.items():
        (result["signals"] if key in result["signals"] else result["context"])[key] = value
    return result


@pytest.mark.parametrize("bad", [dict(S=False, U=True), dict(S=None, O=True),
    dict(M=True, E=True, public_access=True, anonymous_allowed=True, W=False),
    dict(M=False, E=True, public_access=True, anonymous_allowed=True, W=True),
    dict(E=False, public_access=True), dict(S=1), dict(E="unknown")])
def test_contradictory_or_non_tri_state_facts_are_rejected(bad):
    with pytest.raises(ValueError):
        evaluate_priority(facts(**bad))


def test_impossible_upper_completion_does_not_make_known_d_provisional():
    result = evaluate_priority(facts(D=True, U=None, O=None, M=None))
    assert (result["grade"], result["status"]) == ("P3", "evaluated")
    assert result["signals"]["O"] is None
    result = evaluate_priority(facts(U=None, O=None, M=None, T=None, F=None))
    assert (result["grade"], result["status"]) == ("P4", "evaluated")


def test_complete_valid_truth_table_and_positive_monotonicity():
    checked = 0
    for s, e, h, u, o, d, public, anonymous, write in product((False, True), repeat=9):
        if (u or o) and not s or public and not e:
            continue
        m = public and anonymous and write
        result = evaluate_priority(facts(S=s, E=e, H=h, U=u, O=o, D=d, M=m,
            public_access=public, anonymous_allowed=anonymous, W=write))
        expected = "P1" if o else "P2" if s and e or u or m or h and (s or e) else "P3" if s or e or h or d else "P4"
        assert result["grade"] == expected and result["status"] == "evaluated"
        if s or e or h:
            more = facts(S=s, E=e, H=h, U=u, O=o, D=True, M=m,
                public_access=public, anonymous_allowed=anonymous, W=write)
            assert evaluate_priority(more)["grade"] <= expected
        checked += 1
    assert checked > 100


def declaration(name="PermitAll", args=None, scope="handler_method"):
    return dict(name=name, arguments=[] if args is None else args, scope=scope,
        source={"file": "Api.java", "line": 2}, declared_at={"file": "Api.java", "line": 4})


def declared_api(method="DELETE", declarations=None, path="/items"):
    api = deepcopy(code_api("shop", method, path))
    api["code"]["access_declarations"] = dict(schema_version="code-access-declarations-v1",
        items=[declaration()] if declarations is None else declarations)
    return api


def summary(**values):
    names = ("sensitive", "url_credential", "observed_http", "external_http_sensitive", "confirmed_url_credential")
    if values.get("external_http_sensitive"):
        values.setdefault("sensitive", True)
        values.setdefault("observed_http", True)
    if values.get("confirmed_url_credential"):
        values.setdefault("sensitive", True)
        values.setdefault("url_credential", True)
    return dict(schema_version="priority-evidence-v1", event_count=1,
        facts={key: dict(true_count=int(values.get(key) is True), false_count=int(values.get(key) is False), unknown_count=int(values.get(key) is None)) for key in names},
        examples=[], examples_truncated=False, scope=dict(window=WINDOW, input_refs=["clickhouse:logs:csv"], observation_points=[]))


def log_row(method="DELETE", ip="203.0.113.1", **extra):
    return log_api("shop", method, "/items", **{"sade.priority_evidence": summary(**extra),
        "sade.access_observations": [access_observation(ip)],
        "sade.client_ips": dict(ips=[ip], truncated=False, all_ips=[ip], all_ips_complete=True, unattributed_count=0)})


def access_observation(ip, *, environment="poc", outcome="reached", response_from="app", status=200):
    return dict(environment=environment, ip=ip, outcome=outcome, response_from=response_from, status=status)


def priority(**kwargs):
    result, _ = build_results(MappingInputs("r", settings_version=2, **kwargs))
    assert len(result["sade.apis"]) == 1
    value = result["sade.apis"][0]["sade.priority"]
    jsonschema.validate(value, SCHEMA)
    assert {e for reason in value["reasons"] for e in reason["evidence_ids"]} <= {e["id"] for e in value["evidence"]}
    return value


@pytest.mark.parametrize(("mode", "anonymous"), [
    ("required", False), ("optional", True), ("anonymous", True), ("unknown", None),
])
def test_fastify_auth_and_response_evidence_reach_inventory_and_priority(mode, anonymous):
    code = code_api("shop", "DELETE", "/items")
    source = {"file": "routes.ts", "line": 2}
    evidence = {
        "mode": mode,
        "conditions": ["credential_branch_skipped"],
        "declarations": [{"name": "tier", "values": ["guest"], "source": source}],
        "checks": [{"kind": "401" if mode == "required" else "credential_read", **source}]
        if mode in ("required", "optional") else [],
    }
    code["code"]["auth_evidence"] = evidence
    responses = [{"basis": "conditional", "source": source, "responses": code["fields"]["responses"],
                  "conditions": ["runtimeSelection"]}]
    code["fields"] = {**code["fields"], "response_evidence": responses}
    scan = inventory(code, status="partial", issues=[{"code": "TYPE_UNRESOLVED"},
                                                       {"code": "RESPONSE_STATUS_UNRESOLVED"}])
    result, _ = build_results(MappingInputs("r", code_inventory=scan))
    api = result["sade.apis"][0]
    assert api["sade.auth_evidence"] == evidence
    assert api["sade.response_evidence"] == responses
    result_priority = api["sade.priority"]
    jsonschema.validate(result_priority, SCHEMA)
    assert result_priority["context"]["anonymous_allowed"] is anonymous
    assert any(item["pointer"] == "/apis/0/code/auth_evidence" and item["kind"] == "inference"
               for item in result_priority["evidence"])


HARMLESS = [{"code": "TYPE_UNRESOLVED", "at": "/$defs/Other/properties/x"}, {"code": "COMMIT_UNKNOWN", "at": "/repo/commit"},
            {"code": "SERVICE_NAME_FALLBACK", "at": "/apis"}]


@pytest.mark.parametrize(("issues", "anonymous"), [
    (HARMLESS, True),
    ([{"code": "TYPE_UNRESOLVED", "at": "/apis/0/fields/responses"}], True),            # this API's types only
    # a file, plugin or wrapper the scan could not read may install a guard for every API
    ([{"code": "JS_PARSE", "at": "/apis"}], None),
    ([{"code": "API_MAPPING_UNRESOLVED", "at": "/apis", "detail": "External Fastify plugin registration"}], None),
    ([{"code": "ACCESS_DECLARATION_UNRESOLVED", "at": "/apis/1/code/access"}], None),   # may be a shared wrapper
    ([{"code": "ACCESS_DECLARATION_UNRESOLVED", "at": "/apis/0/code/access"}], None),
    # the path another Spring profile sets differently may fall under another security rule there
    ([{"code": "MAPPING_PROFILE_DEPENDENT", "at": "/apis/0/path"}], None),
    ([{"code": "MAPPING_PROFILE_DEPENDENT", "at": "/apis/1/path"}], True),
])
def test_anyone_may_call_needs_nothing_unread_that_may_hold_a_guard(issues, anonymous):
    open_api = code_api("shop", "GET", "/items")
    source = {"file": "routes.ts", "line": 2}
    open_api["code"]["auth_evidence"] = {"mode": "anonymous", "conditions": ["credential_branch_skipped"],
        "declarations": [{"name": "tier", "values": ["guest"], "source": source}], "checks": []}
    other = code_api("shop", "GET", "/other")
    result, _ = build_results(MappingInputs("r", code_inventory=inventory(open_api, other, status="partial", issues=issues)))
    value = next(a for a in result["sade.apis"] if a["sade.path_template"] == "/items")["sade.priority"]
    jsonschema.validate(value, SCHEMA)
    assert value["context"]["anonymous_allowed"] is anonymous
    assert ("code_authentication" in value["missing_inputs"]) is (anonymous is None)


@pytest.mark.parametrize(("declarations", "issues", "anonymous"), [
    ([declaration("RolesAllowed", ["'ADMIN'"])], [{"code": "ACCESS_ARGUMENTS_UNRESOLVED", "at": "/apis/0/code/x"}], False),
    ([declaration()], HARMLESS, True),
    ([declaration()], [{"code": "JS_PARSE", "at": "/apis"}], None),
    ([declaration()], [{"code": "ACCESS_ARGUMENTS_UNRESOLVED", "at": "/apis/0/code/x"}], None),
])
def test_declarations_of_a_partial_scan_are_used(declarations, issues, anonymous):
    result, _ = build_results(MappingInputs("r", code_inventory=inventory(
        declared_api(declarations=declarations), status="partial", issues=issues)))
    assert result["sade.apis"][0]["sade.priority"]["context"]["anonymous_allowed"] is anonymous


@pytest.mark.parametrize(("classified_apis", "covered"), [(["/apis/0"], True), (["/apis/1"], False), (None, False)])
def test_an_apis_fields_count_as_classified_per_api_even_when_the_scan_missed_other_files(classified_apis, covered):
    analysis = {"status": "partial", **({"classified_apis": classified_apis} if classified_apis is not None else {})}
    result, _ = build_results(MappingInputs("r", code_inventory=inventory(
        code_api("shop", "GET", "/items"), code_api("shop", "GET", "/other"), status="partial",
        issues=[{"code": "JS_PARSE", "at": "/apis"}]), code_sensitive=[], code_analysis=analysis))
    api = next(a for a in result["sade.apis"] if a["sade.path_template"] == "/items")
    assert ("sensitive_field_coverage" not in api["sade.priority"]["missing_inputs"]) is covered
    assert "classified_apis" not in api["sade.sensitive_analysis"]["code"]


def test_a_path_another_profile_sets_differently_leaves_every_field_read():
    from sade_analysis_worker.mapping.classified import _unread_here
    issue = {"code": "MAPPING_PROFILE_DEPENDENT", "at": "/apis/0/path", "detail": "/api/v1/items uses ..."}
    assert not _unread_here([issue], 0)
    assert _unread_here([{**issue, "code": "MAPPING_CONFIG_UNRESOLVED"}], 0)


@pytest.mark.parametrize(("conditions", "issues", "anonymous"), [
    (["request_ends_without_credential"], [{"code": "COMMIT_UNKNOWN"}, {"code": "PLAIN_PHP_MAPPING"}], False),
    ([], [{"code": "COMMIT_UNKNOWN"}], None),                         # a check that does not end the request
    # a login check found in the handler holds whatever else the scan could not read
    (["request_ends_without_credential"], [{"code": "API_MAPPING_UNRESOLVED", "at": "/apis"}], False),
    (["request_ends_without_credential"], [{"code": "API_MAPPING_UNRESOLVED", "at": "/apis/0"}], False),
])
def test_a_session_check_that_ends_the_request_requires_login(conditions, issues, anonymous):
    code = code_api("web", "GET", "/admin/users.php")
    source = {"file": "www/includes/auth.php", "line": 9}
    code["code"]["auth_evidence"] = {"mode": "required", "conditions": conditions,
                                     "declarations": [{"name": "$_SESSION", "values": ["user_id"], "source": source}],
                                     "checks": [{"kind": "credential_check", **source}]}
    result, _ = build_results(MappingInputs("r", code_inventory=inventory(code, status="partial", issues=issues)))
    value = result["sade.apis"][0]["sade.priority"]
    jsonschema.validate(value, SCHEMA)
    assert value["context"]["anonymous_allowed"] is anonymous


def test_public_declared_delete_with_permitall_needs_write_or_sensitive_response_for_floor():
    value = priority(code_inventory=inventory(declared_api()), log_inventory=logs(log_row()))
    assert value["signals"]["M"] is None and value["context"]["W"] is True
    assert value["grade"] == "P4" and value["matched_rules"] == ["P4_CHECK_WRITE", "P4_CHECK_DATA"]


@pytest.mark.parametrize("method", ["POST", "GET"])
def test_post_and_log_only_methods_are_not_write_evidence(method):
    value = priority(code_inventory=inventory(declared_api(method)), log_inventory=logs(log_row(method)))
    assert value["context"]["W"] is None and value["signals"]["M"] is None
    assert value["grade"] == "P4"
    value = priority(log_inventory=logs(log_row("DELETE")))
    assert value["context"]["W"] is None


def test_partner_is_external_but_not_public_and_settings_are_run_pinned():
    value = priority(code_inventory=inventory(declared_api()), log_inventory=logs(log_row()),
        settings={"partner_ips": [{"name": "Test boundary", "cidr": "203.0.113.0/24"}]})
    assert value["signals"]["E"] is True and value["context"]["public_access"] is False
    assert value["signals"]["M"] is None and value["grade"] == "P4"
    assert value["quality"]["settings_version"] == "2"


def test_internal_observation_with_unknown_config_does_not_make_e_false():
    value = priority(log_inventory=logs(log_row(ip="10.0.0.1", sensitive=True,
        external_http_sensitive=False, confirmed_url_credential=False, url_credential=False)))
    assert value["signals"]["E"] is None and value["status"] == "unassessed"


def test_joint_counters_not_independent_http_and_sensitive_and_not_examples():
    value = priority(log_inventory=logs(log_row(sensitive=True, observed_http=True)))
    assert value["signals"]["O"] is None and value["grade"] == "P4"
    value = priority(log_inventory=logs(log_row(sensitive=True, external_http_sensitive=True)))
    assert value["grade"] == "P1" and value["status"] == "evaluated" and value["evidence"]
    assert value["matched_rules"] == ["P1_EXTERNAL_HTTP_SENSITIVE"]
    value = priority(log_inventory=logs(log_row(sensitive=True, confirmed_url_credential=True)))
    assert value["matched_rules"] == ["P1_URL_LONG_CREDENTIAL"]


@pytest.mark.parametrize("declarations", [[], [declaration("PreAuthorize", [])],
    [declaration("Secured", ["ROLE_USER"], "handler_class"), declaration()],
    [declaration(), declaration("Secured", ["ROLE_USER"], "callee_method")]])
def test_missing_or_conflicting_scope_is_not_flattened_to_permitall(declarations):
    value = priority(code_inventory=inventory(declared_api(declarations=declarations)), log_inventory=logs(log_row()))
    assert value["context"]["anonymous_allowed"] is None and value["signals"]["M"] is None


def test_same_family_override_and_customer_spec_conflict_and_generated_not_independent():
    code = declared_api(declarations=[declaration("PreAuthorize", ["isAuthenticated()"], "handler_class"),
        declaration("PreAuthorize", ["permitAll()"], "handler_method")])
    doc = spec({"/items": {"delete": {"security": [{"bearer": []}], "responses": {}}}},
        components={"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}})
    value = priority(code_inventory=inventory(code), spec_uploads=[SpecUpload("shop", doc)])
    assert value["signals"]["H"] is True and value["context"]["anonymous_allowed"] is None
    value = priority(code_inventory=inventory(code), generated_specs=[doc])
    assert value["signals"]["H"] is None and value["context"]["anonymous_allowed"] is True


@pytest.mark.parametrize("security,anonymous", [([], True), ([{}], True),
    ([{"a": [], "b": []}], False), ([{"a": []}, {}], True)])
def test_customer_security_override_and_and_or(security, anonymous):
    doc = spec({"/items": {"delete": {"security": security, "responses": {}}}}, security=[{"a": []}],
        components={"securitySchemes": {"a": {"type": "http"}, "b": {"type": "apiKey"}}})
    value = priority(spec_uploads=[SpecUpload("shop", doc)])
    assert value["context"]["anonymous_allowed"] is anonymous


def test_ambiguous_path_split_never_duplicates_whole_template_joint_evidence():
    row = log_row("GET", sensitive=True, external_http_sensitive=True)
    row["sade.path_template"] = "/items/{id}"
    code = inventory(code_api("shop", "GET", "/items/2024"), code_api("shop", "GET", "/items/{id}"))
    def counts(**kwargs):
        stats = {"calls": 1, "status_counts": {"200": 1}, "first_seen": None, "last_seen": None}
        return {"exact": {path: stats for path in kwargs["exact_paths"]}, "other": stats}
    result, _ = build_results(MappingInputs("r", code_inventory=code, log_inventory=logs(row), settings_version=2), counts)
    for api in result["sade.apis"]:
        assert api["sade.priority"]["signals"]["O"] is None
        assert "ambiguous_log_api_identity" in api["sade.priority"]["missing_inputs"]


def test_full_source_ip_beyond_preview_is_used():
    row = log_row(sensitive=True)
    row["sade.client_ips"] = dict(ips=["10.0.0.1"] * 100, truncated=True,
        all_ips=["10.0.0.1", "203.0.113.1"], all_ips_complete=True, unattributed_count=0)
    row["sade.access_observations"] = [access_observation("10.0.0.1")] * 100 + [access_observation("203.0.113.1")]
    value = priority(log_inventory=logs(row))
    assert value["signals"]["E"] is True and value["grade"] == "P4"


def test_internal_only_logs_do_not_supply_external_negative_for_p4():
    code = declared_api("GET", [declaration("PreAuthorize", ["isAuthenticated()"] )])
    doc = spec({"/items": {"get": {"security": [{"a": []}], "x-internal": True,
        "responses": {"200": {"description": "no body"}}}}},
        components={"securitySchemes": {"a": {"type": "http", "scheme": "bearer"}}})
    value = priority(code_inventory=inventory(code), code_sensitive=[], code_analysis={"status": "completed"},
        spec_uploads=[SpecUpload("shop", doc, [], {"status": "completed"})],
        log_inventory=logs(log_row("GET", ip="10.0.0.1", sensitive=False, url_credential=False)))
    assert value["signals"]["S"] is False and value["signals"]["E"] is None
    assert value["context"]["T"] is None and value["context"]["F"] is None
    assert value["grade"] != "P4"
    assert value["quality"]["sources"]["log"] == "partial"


def test_unclassified_or_unresolved_fields_do_not_establish_sensitive_negative():
    code = declared_api("GET")
    code["fields"]["request"]["body"] = {"state": "unresolved"}
    value = priority(code_inventory=inventory(code), code_sensitive=[], code_analysis={"status": "completed"})
    assert value["signals"]["S"] is None
    assert value["grade"] is None


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_explicit_linked_write_supports_w_but_other_api_write_does_not(method):
    code = declared_api(method)
    edge = {"kind": "database_access", "from": "s", "to": None, "resolution": "unresolved",
        "entry_api": {"method": method, "path": "/items"}, "database": {"operation": "write"}}
    flow = {"scan": {"id": "s1"}, "nodes": {"s": {"kind": "service", "name": "shop"}}, "edges": [edge]}
    value = priority(code_inventory=inventory(code), code_flow=flow, log_inventory=logs(log_row(method)))
    assert value["context"]["W"] is True and value["assessment"]["sort"]["db_write"] is True
    edge["entry_api"]["path"] = "/other"
    value = priority(code_inventory=inventory(code), code_flow=flow, log_inventory=logs(log_row(method)))
    assert value["context"]["W"] is None


def test_source_sensitive_refs_and_json_pointers_are_resolvable_not_representative_guesses():
    code = declared_api("GET")
    labels = [{"service": "shop", "method": "GET", "path": "/other", "part": "query", "labels": ["email"]},
        {"service": "shop", "method": "GET", "path": "/items", "part": "query", "labels": ["password"],
         "direction": "request", "field_path": ["secret"], "mime_type": None, "status_code": None}]
    value = priority(code_inventory=inventory(code), code_sensitive=labels, code_sensitive_input_ref="file:judgments.json")
    positives = [e for e in value["evidence"] if e["signal"] in ("S", "U") and e["value"] is True]
    assert positives and all(e["input_ref"] == "file:judgments.json" and e["pointer"] == "/1" for e in positives)
    assert value["signals"]["U"] is True
    assert value["signals"]["O"] is None


def test_legacy_preview_and_missing_settings_never_establish_e_negative():
    row = log_row(ip="10.0.0.1")
    row["sade.client_ips"] = {"ips": ["10.0.0.1"], "truncated": False}
    assert priority(log_inventory=logs(row))["signals"]["E"] is None
    result, _ = build_results(MappingInputs("r", log_inventory=logs(log_row()), settings_version=None))
    assert result["sade.apis"][0]["sade.priority"]["signals"]["E"] is None


@pytest.mark.parametrize("damage", ["count", "window", "contradiction", "raw_example"])
def test_malformed_new_log_provenance_fails_build_instead_of_becoming_a_negative(damage):
    row = log_row(sensitive=True)
    data = row["sade.priority_evidence"]
    if damage == "count":
        data["facts"]["sensitive"]["true_count"] = True
    elif damage == "window":
        data["scope"]["window"] = {"from": None, "to": None}
    elif damage == "contradiction":
        data["facts"]["sensitive"] = dict(true_count=0, false_count=1, unknown_count=0)
        data["facts"]["external_http_sensitive"] = dict(true_count=1, false_count=0, unknown_count=0)
    else:
        data["examples"] = [{"raw_body": "must not reach output"}]
    with pytest.raises(ValueError):
        priority(log_inventory=logs(row))


def test_reference_and_unrelated_facts_reuse_finite_completion_cache():
    from sade_analysis_worker.mapping.priority import _possible_rank
    _possible_rank.cache_clear()
    for calls in range(200):
        item = facts(S=True, E=None, O=None, F=bool(calls % 2), T=None)
        item["reference"]["calls"] = calls
        assert evaluate_priority(item)["grade"] == "P3"
    assert _possible_rank.cache_info().misses == 1
    assert _possible_rank.cache_info().hits == 199


def test_all_10003_addresses_and_whole_counter_positive_survive_empty_representatives():
    import ipaddress
    row = log_row(sensitive=True, external_http_sensitive=True)
    addresses = [str(ipaddress.IPv4Address("10.0.0.0") + i) for i in range(10002)] + ["203.0.113.1"]
    row["sade.client_ips"] = dict(ips=addresses[:100], truncated=True, all_ips=addresses,
        all_ips_complete=True, unattributed_count=0)
    row["sade.access_observations"] = [access_observation(ip) for ip in addresses]
    data = row["sade.priority_evidence"]
    data["event_count"] = 10003
    for counter in data["facts"].values():
        counter["unknown_count"] += 10002
    data["examples_truncated"] = True
    value = priority(log_inventory=logs(row))
    assert value["signals"]["E"] is True and value["context"]["public_access"] is True
    assert value["grade"] == "P1" and value["status"] == "evaluated"


def test_unrelated_sensitive_and_http_facts_do_not_override_negative_joint_counters():
    value = priority(log_inventory=logs(log_row(sensitive=True, observed_http=True,
        external_http_sensitive=False, confirmed_url_credential=False, url_credential=False)))
    assert value["signals"]["O"] is False
    assert (value["grade"], value["status"]) == ("P4", "evaluated")


def test_per_api_legacy_preview_without_scoped_reachability_stays_unknown():
    row = log_row()
    del row["sade.priority_evidence"]
    del row["sade.access_observations"]
    row["sade.client_ips"] = {"ips": ["203.0.113.1"], "truncated": True}
    value = priority(log_inventory=logs(row))
    assert value["signals"]["E"] is None and value["context"]["public_access"] is None
    assert value["signals"]["O"] is None and value["quality"]["sources"]["log"] == "unknown"


def test_unsupported_aggregate_version_is_unknown_not_a_negative():
    row = log_row()
    row["sade.priority_evidence"]["schema_version"] = "future-unsupported-version"
    value = priority(log_inventory=logs(row))
    assert value["signals"]["O"] is None and value["signals"]["S"] is None
    assert "unsupported_log_priority_evidence_version" in value["missing_inputs"]
    assert value["quality"]["sources"]["log"] == "unsupported"


@pytest.mark.parametrize("version", [True, 0, -1, "2", 1.5])
def test_log_only_priority_rejects_invalid_settings_snapshot_version(version):
    with pytest.raises(ValueError, match="settings snapshot version"):
        build_results(MappingInputs("r", log_inventory=logs(log_row()), settings_version=version))


def test_every_positive_source_reference_and_pointer_resolves_in_selected_inputs():
    code_doc = inventory(declared_api())
    spec_doc = spec({"/items": {"delete": {"security": [], "responses": {}}}})
    classified = [{"service": "shop", "method": "DELETE", "path": "/items", "direction": "request",
        "part": "query", "field_path": ["secret"], "status_code": None, "mime_type": None, "labels": ["password"]}]
    log_doc = logs(log_row(sensitive=True, external_http_sensitive=True))
    selected = {"file:code.json": code_doc, "file:spec.json": spec_doc,
        "file:classified.json": classified, "file:log.json": log_doc}
    value = priority(code_inventory=code_doc, code_sensitive=classified,
        code_input_ref="file:code.json", code_sensitive_input_ref="file:classified.json",
        spec_uploads=[SpecUpload("shop", spec_doc, input_ref="file:spec.json")],
        log_inventory=log_doc, log_input_ref="file:log.json")
    checked_sources = set()
    for evidence in value["evidence"]:
        if evidence["value"] is not True or evidence["source"] == "mapping":
            continue
        assert evidence["input_ref"] in selected
        assert evidence["pointer"] is not None
        target = selected[evidence["input_ref"]]
        for token in evidence["pointer"].lstrip("/").split("/"):
            target = target[int(token)] if isinstance(target, list) else target[token.replace("~1", "/").replace("~0", "~")]
        assert target is not None
        checked_sources.add(evidence["source"])
    assert checked_sources == {"code", "spec", "log"}
    assert "P1_EXTERNAL_HTTP_SENSITIVE" in value["matched_rules"]
    assert not any(reason["code"] == "PUBLIC_ANONYMOUS_MUTATION_CONJUNCTION" for reason in value["reasons"])


def test_failed_classification_is_preserved_without_erasing_valid_declaration_positive():
    value = priority(code_inventory=inventory(declared_api()), code_analysis={"status": "failed"},
        log_inventory=logs(log_row()))
    assert value["quality"]["sources"]["code"] == "failed"
    assert value["signals"]["S"] is None
    assert value["signals"]["M"] is None and value["grade"] == "P4"


def test_explicit_request_binary_is_auxiliary_and_preserves_grade():
    doc = spec({"/upload": {"post": {"requestBody": {"content": {"multipart/form-data": {
        "schema": {"type": "object", "properties": {"file": {"type": "string", "format": "binary"}}}}}},
        "responses": {}}}})
    before = deepcopy(doc)
    before["paths"]["/upload"]["post"]["requestBody"]["content"]["multipart/form-data"]["schema"]["properties"]["file"].pop("format")
    baseline = priority(spec_uploads=[SpecUpload("shop", before)])
    value = priority(spec_uploads=[SpecUpload("shop", doc, input_ref="file:upload.json")])
    assert value["context"]["F"] is True
    assert (value["grade"], value["status"], value["signals"]) == (baseline["grade"], baseline["status"], baseline["signals"])
    evidence = next(e for e in value["evidence"] if e["signal"] == "F")
    assert evidence["source"] == "spec" and evidence["input_ref"] == "file:upload.json"
    target = doc
    for token in evidence["pointer"].lstrip("/").split("/"):
        target = target[int(token)] if isinstance(target, list) else target[token.replace("~1", "/").replace("~0", "~")]
    assert target["format"] == "binary"


@pytest.mark.parametrize("counts", [
    {"sensitive": 1, "url_credential": 2},
    {"sensitive": 3, "url_credential": 1, "confirmed_url_credential": 2},
    {"sensitive": 1, "observed_http": 3, "external_http_sensitive": 2},
    {"sensitive": 3, "observed_http": 1, "external_http_sensitive": 2},
])
def test_joint_counter_implications_reject_nonzero_but_insufficient_parents(counts):
    row = log_row()
    data = row["sade.priority_evidence"]
    data["event_count"] = 3
    for name in data["facts"]:
        value = counts.get(name, 0)
        data["facts"][name] = dict(true_count=value, false_count=3-value, unknown_count=0)
    with pytest.raises(ValueError, match="Contradictory qualified log evidence"):
        priority(log_inventory=logs(row))


@pytest.mark.parametrize("counts", [dict.fromkeys(("sensitive", "url_credential", "confirmed_url_credential", "observed_http", "external_http_sensitive"), 3),
    dict(sensitive=3, url_credential=2, confirmed_url_credential=1, observed_http=2, external_http_sensitive=1)])
def test_valid_joint_counter_equality_and_strict_subset_preserve_p1(counts):
    row = log_row()
    data = row["sade.priority_evidence"]
    data["event_count"] = 3
    for name, value in counts.items():
        data["facts"][name] = dict(true_count=value, false_count=3-value, unknown_count=0)
    value = priority(log_inventory=logs(row))
    assert (value["grade"], value["status"]) == ("P1", "evaluated")


def test_request_file_follows_requestbody_and_nested_schema_refs_without_donating_other_api():
    doc = spec({
        "/upload": {"post": {"requestBody": {"$ref": "#/components/requestBodies/Upload"}, "responses": {}}},
        "/other": {"post": {"requestBody": {"content": {"multipart/form-data": {
            "schema": {"type": "object", "properties": {"file": {"type": "string"}}}}}}, "responses": {}}},
    }, components={"requestBodies": {"Upload": {"content": {"multipart/form-data": {
        "schema": {"$ref": "#/components/schemas/Files"}}}}}, "schemas": {
            "Files": {"allOf": [{"type": "object", "properties": {"files": {"type": "array", "items": {"$ref": "#/components/schemas/File"}}}}]},
            "File": {"type": "string", "format": "binary"}}})
    result, _ = build_results(MappingInputs("r", spec_uploads=[SpecUpload("shop", doc)]))
    values = {api["sade.path_template"]: api["sade.priority"] for api in result["sade.apis"]}
    assert values["/upload"]["context"]["F"] is True
    assert values["/other"]["context"]["F"] is None
    file_proof = next(e for e in values["/upload"]["evidence"] if e["signal"] == "F")
    assert file_proof["api_key"] == "shop:POST:/upload"
    assert file_proof["pointer"] == "/components/schemas/File"


@pytest.mark.parametrize("source", ["spec", "code"])
def test_response_only_binary_does_not_qualify_request_file(source):
    if source == "spec":
        doc = spec({"/download": {"get": {"responses": {"200": {"description": "download",
            "content": {"application/octet-stream": {"schema": {"type": "string", "format": "binary"}}}}}}}})
        value = priority(spec_uploads=[SpecUpload("shop", doc)])
    else:
        code = deepcopy(declared_api("GET"))
        code["fields"]["responses"][0]["body"] = {"content": [{"media_type": "application/octet-stream",
            "schema": {"type": "string", "format": "binary"}}]}
        value = priority(code_inventory=inventory(code))
    assert value["context"]["F"] is None


@pytest.mark.parametrize("schema", [{"type": "string", "format": "binary"}, {"type": "file"}])
def test_code_request_file_uses_same_api_source_schema_and_reference(schema):
    code = deepcopy(declared_api("POST"))
    code["fields"]["request"]["body"] = {"content": [{"media_type": "multipart/form-data", "schema": {
        "type": "object", "properties": {"attachment": schema}}}]}
    value = priority(code_inventory=inventory(code), code_input_ref="file:code_inventory.json")
    assert value["context"]["F"] is True
    proof = next(e for e in value["evidence"] if e["signal"] == "F")
    assert proof["source"] == "code" and proof["input_ref"] == "file:code_inventory.json"
    assert proof["location"] == "body" and proof["pointer"] == "/apis/0/fields/request/body/content/0/schema/properties/attachment"


@pytest.mark.parametrize("schema", [
    {"type": "object", "properties": {"file": {"type": "string"}}},
    {"type": "string", "format": "byte"},
    {"type": "string", "format": "binary", "state": "unresolved"},
    {"$ref": "#/components/schemas/Missing"},
    {"$ref": "https://example.invalid/external-schema"},
    {"$ref": "#/components/schemas/Cycle"},
])
def test_missing_or_unsupported_file_declaration_remains_unknown(schema):
    doc = spec({"/upload": {"post": {"requestBody": {"content": {"multipart/form-data": {"schema": schema}}},
        "responses": {}}}}, components={"schemas": {"Cycle": {"$ref": "#/components/schemas/Cycle"}}})
    assert priority(spec_uploads=[SpecUpload("shop", doc)])["context"]["F"] is None
