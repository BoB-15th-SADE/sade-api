import json

import pytest

from sade_analysis_worker.log_analysis import aggregate, priority_evidence as pe

WINDOW = {"from": "2026-11-15T10:00:00Z", "to": "2026-11-15T10:00:01Z"}


def observation(*, sensitive=True, kind="external_http", scheme="http", point="edge", direction="request"):
    return {"point_id": point, "point_kind": kind, "direction": direction, "scheme": scheme,
            "scheme_basis": "observed", "external": kind == "external_http",
            "sensitive": [{"type_id": "email", "location": "body", "detection": "value", "value_present": True,
                           "credential_kind": "not_credential", "context_confirmed": None}] if sensitive else []}


def metadata(*obs, complete=False):
    return {"schema_version": pe.VERSION, "coverage": dict.fromkeys(pe.COVERAGE, "complete" if complete else "unknown"),
            "observations": list(obs)}


def test_qualified_joint_fact_requires_one_observation_not_trace_or_event_union():
    assert pe.event(metadata(observation()))[0]["external_http_sensitive"] is True
    incoming = observation(scheme="https")
    outgoing = observation(sensitive=False, kind="service_http", point="app")
    facts = pe.event(metadata(incoming, outgoing))[0]
    assert facts["sensitive"] is True and facts["observed_http"] is True
    assert facts["external_http_sensitive"] is not True
    assert pe.event(metadata(observation(kind="service_http", point="app")))[0]["external_http_sensitive"] is False
    unknown = observation(point=None)
    assert pe.event(metadata(unknown))[0]["external_http_sensitive"] is None
    declared = observation(); declared["scheme_basis"] = "declared"
    assert pe.event(metadata(declared))[0]["external_http_sensitive"] is None


def test_url_credential_name_is_not_confirmed_long_credential_context():
    obs = observation()
    mark = obs["sensitive"][0]
    mark.update(type_id="password", location="query", detection="name", credential_kind="password", context_confirmed=None)
    facts = pe.event(metadata(obs))[0]
    assert facts["url_credential"] is True and facts["confirmed_url_credential"] is None
    mark["context_confirmed"] = True
    assert pe.event(metadata(obs))[0]["confirmed_url_credential"] is True
    mark["value_present"] = False
    assert pe.event(metadata(obs))[0]["confirmed_url_credential"] is False
    mark.update(value_present=True, credential_kind="short_lived", type_id="access_token")
    assert pe.event(metadata(obs))[0]["confirmed_url_credential"] is False


@pytest.mark.parametrize("type_id", ["email", "phone", "card_number"])
@pytest.mark.parametrize("subtype", ["unknown", "password", "long_lived", "short_lived", "not_credential"])
def test_noncredential_type_cannot_be_relabelled_as_a_url_credential(type_id, subtype):
    obs = observation(scheme="https")
    obs["sensitive"][0].update(type_id=type_id, location="query", credential_kind=subtype, context_confirmed=True)
    facts, safe, _ = pe.event(metadata(obs, complete=True))
    assert facts["sensitive"] is True and safe == [obs]
    assert facts["url_credential"] is False and facts["confirmed_url_credential"] is False
    # This independent branch legitimately applies to noncredential sensitive information.
    obs["scheme"] = "http"
    facts = pe.event(metadata(obs, complete=True))[0]
    assert facts["external_http_sensitive"] is True
    assert facts["url_credential"] is False and facts["confirmed_url_credential"] is False


@pytest.mark.parametrize("type_id,subtype,expected", [
    ("password", "password", True), ("api_key", "long_lived", True),
    ("access_token", "long_lived", True), ("access_token", "short_lived", False),
    ("access_token", "unknown", None), ("api_key", "password", None),
])
def test_credential_category_and_supported_subtype_qualify_url_confirmation(type_id, subtype, expected):
    obs = observation(scheme="https")
    obs["sensitive"][0].update(type_id=type_id, location="query", credential_kind=subtype, context_confirmed=True)
    facts = pe.event(metadata(obs, complete=True))[0]
    assert facts["sensitive"] is True and facts["url_credential"] is True
    assert facts["confirmed_url_credential"] is expected
    obs["sensitive"][0]["context_confirmed"] = None
    assert pe.event(metadata(obs, complete=True))[0]["confirmed_url_credential"] is not True


@pytest.mark.parametrize("type_id", ["jwt", "custom_credential"])
@pytest.mark.parametrize("subtype", ["unknown", "password", "long_lived", "not_credential"])
def test_type_without_authoritative_category_stays_unknown_for_url_credential(type_id, subtype):
    obs = observation(scheme="https")
    obs["sensitive"][0].update(type_id=type_id, location="query", credential_kind=subtype, context_confirmed=True)
    facts = pe.event(metadata(obs, complete=True))[0]
    assert facts["sensitive"] is True
    assert facts["url_credential"] is None and facts["confirmed_url_credential"] is None


def test_qualification_is_preserved_in_whole_event_counters():
    obs = observation(scheme="https")
    obs["sensitive"][0].update(location="query", credential_kind="long_lived", context_confirmed=True)
    summary = summary_for([(json.dumps(metadata(obs, complete=True)), "email-relabelled", "csv", WINDOW["from"], "198.51.100.1")])["sade.priority_evidence"]
    assert summary["facts"]["sensitive"]["true_count"] == 1
    assert summary["facts"]["url_credential"] == {"true_count": 0, "false_count": 1, "unknown_count": 0}
    assert summary["facts"]["confirmed_url_credential"] == {"true_count": 0, "false_count": 1, "unknown_count": 0}


@pytest.mark.parametrize("raw", [None, "", "{}", "not JSON", [], {"schema_version": "future"},
                                 {"raw_body": "do not retain"}, {"schema_version": pe.VERSION, "coverage": []}])
def test_malformed_legacy_metadata_is_unknown_and_not_copied(raw):
    facts, examples, coverage = pe.event(raw)
    assert all(value is None for value in facts.values()) and examples == []
    assert set(coverage.values()) == {"unknown"}


def summary_for(events):
    row = {"service": "s", "method": "POST", "path": "/a", "status": "200", "calls": len(events),
           "first_seen": WINDOW["from"], "last_seen": WINDOW["to"], "priority_events": events}
    doc = aggregate.inventory("j", WINDOW, [row])
    pe.attach(doc, [row], {}, set(), {"s:POST:/a": ["198.51.100.1"]})
    return doc["sade.apis"][0]


def test_partial_sensitive_inspection_is_directional_and_precedes_example_sampling():
    message = metadata(observation(direction="response", sensitive=False, scheme="https"), complete=True)
    message["coverage"]["request_body"] = "partial"
    events = [(json.dumps(message), f"row-{i}", "csv", WINDOW["from"], "") for i in range(20)]
    clean = summary_for(events)["sade.priority_evidence"]
    assert "partial_sensitive_environments" not in clean
    message["coverage"]["response_body"] = "partial"
    events.append((json.dumps(message), "row-20", "csv", WINDOW["to"], ""))
    partial = summary_for(events)["sade.priority_evidence"]
    assert partial["partial_sensitive_environments"] == [None] and partial["examples_truncated"]
    for invalid in (True, [], ["stage", "stage"], ["e" * 201], [5]):
        with pytest.raises(ValueError, match="partial sensitive inspection"):
            pe.validate({**partial, "partial_sensitive_environments": invalid}, WINDOW)
    negative = metadata(observation(direction="response", sensitive=False, scheme="https"), complete=True)
    complete = summary_for([(json.dumps(negative), "done", "csv", WINDOW["to"], "")])["sade.priority_evidence"]
    with pytest.raises(ValueError, match="partial sensitive inspection"):
        pe.validate({**complete, "partial_sensitive_environments": [None]}, WINDOW)


def test_whole_event_facts_examples_cap_legacy_and_no_cross_event_combination():
    events = [(json.dumps(metadata(observation(scheme="https"))), "sensitive-A", "csv", WINDOW["from"], "198.51.100.1"),
              (json.dumps(metadata(observation(sensitive=False))), "http-B", "kafka", WINDOW["to"], "")]
    events += [("", f"legacy-{i}", "syslog", WINDOW["to"], "198.51.100.1") for i in range(130)]
    events += [(json.dumps(metadata(observation())), "positive-beyond-preview", "csv", WINDOW["to"], "198.51.100.1")]
    api = summary_for(events)
    summary = api["sade.priority_evidence"]
    assert summary["event_count"] == 133
    assert summary["facts"]["external_http_sensitive"]["true_count"] == 1
    assert summary["facts"]["sensitive"]["true_count"] == 2
    for counters in summary["facts"].values():
        assert sum(counters.values()) == 133
    assert len(summary["examples"]) <= 20
    assert api["sade.client_ips"]["unattributed_count"] == 1
    assert api["sade.client_ips"]["all_ips_complete"] is False
    assert summary_for(events + events)["sade.priority_evidence"]["event_count"] == 133


def test_more_than_100_examples_do_not_cap_facts_or_valid_ip_population():
    events = [(json.dumps(metadata(observation())), f"event-{i}", "csv", WINDOW["from"], f"198.18.{i//256}.{i%256}") for i in range(501)]
    row = {"service": "s", "method": "POST", "path": "/a", "status": "200", "calls": 501,
           "first_seen": WINDOW["from"], "last_seen": WINDOW["to"], "priority_events": events}
    ips = {"s:POST:/a": [e[-1] for e in events]}
    doc = aggregate.inventory("j", WINDOW, [row], ips=ips)
    pe.attach(doc, [row], {}, set(), ips)
    api = doc["sade.apis"][0]
    assert api["sade.priority_evidence"]["facts"]["external_http_sensitive"]["true_count"] == 501
    assert len(api["sade.priority_evidence"]["examples"]) == 20 and api["sade.priority_evidence"]["examples_truncated"]
    assert len(api["sade.client_ips"]["ips"]) == 100 and api["sade.client_ips"]["truncated"]
    assert len(api["sade.client_ips"]["all_ips"]) == 501 and api["sade.client_ips"]["all_ips_complete"]


@pytest.mark.parametrize("bad", [True, -1, 1.5, "1"])
def test_invalid_counter_types_and_sums_fail_closed(bad):
    summary = summary_for([])["sade.priority_evidence"]
    summary["event_count"] = bad
    with pytest.raises(ValueError):
        pe.validate(summary, WINDOW)


def test_period_and_scope_mismatch_rejected():
    with pytest.raises(ValueError):
        summary_for([("", "event", "csv", "2026-11-14T00:00:00Z", "")])
    summary = summary_for([])["sade.priority_evidence"]
    other = {**WINDOW, "to": "2026-11-16T00:00:00Z"}
    with pytest.raises(ValueError):
        pe.validate(summary, other)
    summary["facts"]["sensitive"]["true_count"] = 1
    with pytest.raises(ValueError):
        pe.validate(summary, WINDOW)
    with pytest.raises(ValueError):
        summary_for([("", "same-event", "csv", WINDOW["from"], ""),
                     ("", "same-event", "csv", WINDOW["to"], "")])


def test_plaintext_and_o_union_are_scoped_to_observation_and_distinct_event():
    both = observation()
    both["sensitive"][0].update(type_id="password", location="query", credential_kind="password", context_confirmed=True)
    split = metadata(observation(scheme="https"), observation(kind="service_http", sensitive=False), complete=True)
    def record(raw, identifier, time):
        return json.dumps(raw), identifier, "csv", time, ""
    seen = record(metadata(both, complete=True), "both", "2026-11-15 10:00:00.500")
    plain = record(metadata(observation(sensitive=False), complete=True), "plain", WINDOW["to"])
    mixed = record(split, "split", WINDOW["from"])
    summary = summary_for([plain, seen, seen, mixed])["sade.priority_evidence"]
    assert summary["schema_version"] == pe.SUMMARY_VERSION
    assert summary["facts"]["external_http"]["true_count"] == 2
    assert summary["o_events"] == {"count": 1, "last_seen_at": "2026-11-15T10:00:00.500000Z"}
    assert summary_for([mixed])["sade.priority_evidence"]["facts"]["external_http"]["false_count"] == 1
    assert summary_for([mixed])["sade.priority_evidence"]["o_events"] == {"count": 0, "last_seen_at": None}
    assert summary_for([seen, record({}, "legacy", WINDOW["to"])])["sade.priority_evidence"]["o_events"]["count"] is None
    summary["o_events"]["count"] = 3
    with pytest.raises(ValueError):
        pe.validate(summary, WINDOW)
