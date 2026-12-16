import json
from unittest.mock import MagicMock, Mock

import pytest

from sade_analysis_worker.log_analysis import aggregate, incremental, priority_evidence as pe, run

WINDOW = {"from": "2026-11-15T10:00:00Z", "to": "2026-11-15T10:00:01Z"}
METADATA = json.dumps({
    "schema_version": pe.VERSION, "coverage": dict.fromkeys(pe.COVERAGE, "complete"),
    "observations": [{"point_id": "edge", "point_kind": "external_http", "direction": "request",
                      "scheme": "http", "scheme_basis": "observed", "external": True,
                      "sensitive": [{"type_id": "email", "location": "body", "detection": "value",
                                     "value_present": True, "credential_kind": "not_credential",
                                     "context_confirmed": None}]}],
})


def _sample(i):
    return [f"event-{i}", f"2026-11-15 10:00:00.{i:03}"]


def _group(first, last, **overrides):
    return {"service": "order", "method": "POST", "path": "/orders", "status": "200",
            "route_service": "order", "route_version": "v1",
            "environment": "test", "ip": "192.0.2.8", "valid_ip": 1, "host": "host1", "writer": "host1",
            "stype": "fastapi", "det": ["email"], "auth_seen": "credential", "metadata": METADATA,
            "log_source": "csv", "calls": str(last - first + 1), "digest": str(last - first + 1),
            "first_seen": _sample(first)[1], "last_seen": _sample(last)[1], "newest": _sample(last)[0],
            "samples": [_sample(i) for i in range(first, min(first + 21, last + 1))], **overrides}


def _check(n, previous=0, **overrides):
    return [{"eligible": 1, "n": str(n), "high_ms": str(n), "digest": str(n),
             "old_n": str(previous), "old_digest": str(previous), **overrides}]


def _inventory(rows):
    ips = aggregate.client_ips(rows)
    doc = aggregate.inventory("job", WINDOW, rows, aggregate.label_rows(rows), ips)
    pe.attach(doc, rows, {}, set(), ips)
    return doc


@pytest.mark.parametrize("n", [1, 20, 21, 22, 299])
@pytest.mark.parametrize("ip,metadata", [("192.0.2.8", METADATA), ("", METADATA), ("", "{}")])
def test_grouped_priority_keeps_exact_counts_latest_and_real_examples(n, ip, metadata):
    group = _group(1, n, ip=ip, valid_ip=int(bool(ip)), metadata=metadata)
    snap = incremental.Snapshot(n, n, n, incremental._merge({}, [group]))
    full = {"service": "order", "method": "POST", "path": "/orders", "status": "200", "environment": "test",
            "calls": n, "labels": [["email"], [n]], "ips": [ip] if ip else [], "auth_credential": n,
            "first_seen": _sample(1)[1], "last_seen": _sample(n)[1], "priority_events": [
                (metadata, _sample(i)[0], "csv", _sample(i)[1], ip, "test") for i in range(1, n + 1)]}
    assert _inventory(snap.inventory_rows()) == _inventory([full])


def test_incremental_reuses_only_unchanged_prefix_and_merges_clients():
    cp = incremental.Checkpoint()
    query = Mock(side_effect=[_check(30), [_group(1, 30)], _check(60, 30),
                              [_group(31, 50), _group(51, 60, ip="", valid_ip=0, host="host2", writer="host2")],
                              _check(60, 60)])
    first = cp.collect(query, "guard", 30)
    second = cp.collect(query, "guard", 60)
    assert query.call_args.args == (incremental.GROUP_SQL, {"cutoff": 30, "high": 60})
    assert first.inventory_rows()[0]["calls"] == 30
    assert cp.collect(query, "guard", 60) is second
    assert query.call_count == 5
    api = _inventory(second.inventory_rows())["sade.apis"][0]
    assert api["sade.calls"] == 60
    assert api["sade.priority_evidence"]["o_events"] == {"count": 60, "last_seen_at": "2026-11-15T10:00:00.060000Z"}
    hosts, types, entries = second.flow_rows()
    assert types == [{"service": "order", "types": ["fastapi"]}]
    flow = aggregate.flow("job", WINDOW, hosts, [], [], entries, [], types)
    assert flow["sade.services"] == [{"sade.service": "order", "hosts": ["host1", "host2"]}]
    assert flow["sade.clients"][0]["unattributed_count"] == 10
    assert flow["sade.clients"][0]["ip_counts"] == [{"ip": "192.0.2.8", "count": 50}]


def test_route_counts_merge_across_status_and_client_but_keep_deployment_identity():
    pod = "order-7d9f8b6c4-x2kqp"
    groups = incremental._merge({}, [_group(1, 2), _group(3, 4, route_version="v2")])
    groups = incremental._merge(groups, [
        _group(5, 6), _group(7, 8, status="201", ip="192.0.2.9"),
        _group(9, 9, route_service=pod), _group(10, 10, route_service="", route_version=""),
    ])
    rows = incremental.Snapshot(10, 10, 10, groups).route_observations()
    assert [(r["service"], r["version"], r["log_entries"]) for r in rows] == [
        (pod, "v1", 1), ("order", "v1", 6), ("order", "v2", 2)]
    assert (rows[1]["first_seen"], rows[1]["last_seen"]) == (_sample(1)[1], _sample(8)[1])


def test_checkpoint_run_uses_validated_bounds_and_never_rereads_routes(monkeypatch):
    # The window query saw two earlier rows, replaced before the guard. A later
    # read of logs could now also include route templates from an egress batch.
    stale = [{"n": 2, "first": _sample(0)[1], "last": _sample(0)[1]}]
    ready = [{"ready": 1}]
    query = Mock(side_effect=[stale, ready, ready, ready, _check(2), [_group(1, 2)]])
    monkeypatch.setenv("SADE_LOG_INCREMENTAL", "1")
    monkeypatch.setattr(run, "_INGRESS", incremental.Checkpoint())
    monkeypatch.setattr(run, "query", query)
    monkeypatch.setattr(run, "refresh", Mock())
    monkeypatch.setattr(run, "next_job_id", lambda conn: "job")
    conn = MagicMock()
    assert run.run(conn) == "job"
    assert query.call_args.args[0] == incremental.GROUP_SQL
    inventory, flow = [call.args[1][-1].obj for call in conn.execute.call_args_list
                       if call.args[0].startswith("INSERT INTO staging.log_")]
    assert inventory["sade.window"] == flow["sade.window"] == {
        "from": aggregate.iso_utc(_sample(1)[1]), "to": aggregate.iso_utc(_sample(2)[1])}
    assert inventory["sade.route_observations"][0]["log_entries"] == inventory["sade.apis"][0]["sade.calls"] == 2


@pytest.mark.parametrize("old_n,old_digest", [(1, 1), (2, 777), (3, 3)])
def test_deleted_replaced_or_late_prefix_rebuilds(old_n, old_digest):
    cp = incremental.Checkpoint()
    query = Mock(side_effect=[_check(2), [_group(1, 2)],
                              _check(3, old_n, old_digest=old_digest), [_group(1, 3, status="404")]])
    cp.collect(query, "guard", 2)
    corrected = cp.collect(query, "guard", 3)
    assert query.call_args.args[1]["cutoff"] < 0
    assert [row["status"] for row in corrected.inventory_rows()] == ["404"]


@pytest.mark.parametrize("responses", [
    [_check(3, 2, eligible=0)], [_check(4, 2)], [_check(3, 2), [_group(3, 3, digest=777)]],
    [_check(3, 2), []], [TimeoutError()],
])
def test_ineligible_or_concurrent_change_clears_checkpoint(responses):
    cp = incremental.Checkpoint()
    query = Mock(side_effect=[_check(2), [_group(1, 2)], *responses])
    assert cp.collect(query, "guard", 2)
    assert cp.collect(query, "guard", 3) is cp.snapshot is None


@pytest.mark.parametrize("limit", ["MAX_CHECKPOINT_BYTES", "MAX_GROUPS"])
def test_checkpoint_limit_applies_to_all_appends(monkeypatch, limit):
    cp = incremental.Checkpoint()
    query = Mock(side_effect=[_check(1), [_group(1, 1)], _check(2, 1), [_group(2, 2, status="404")]])
    monkeypatch.setattr(incremental, limit, 1 if limit == "MAX_GROUPS" else len(json.dumps(_group(1, 1))))
    assert cp.collect(query, "guard", 1)
    assert cp.collect(query, "guard", 2) is cp.snapshot is None


@pytest.mark.parametrize("changed", [{"environment": "prod"}, {"metadata": "{}"}])
def test_mixed_sensitive_observations_keep_original_sample_selection(changed):
    cp = incremental.Checkpoint()
    query = Mock(side_effect=[_check(22), [_group(1, 22)], _check(23, 22), [_group(23, 23, **changed)]])
    assert cp.collect(query, "guard", 22)
    assert cp.collect(query, "guard", 23) is cp.snapshot is None


def test_large_guard_uses_two_bounded_exact_groups_and_omits_empty_ids():
    assert "uniqExact" not in run._INGRESS_LARGE_GUARD
    check = _check(4, event_digest="42", request_n="2", request_digest="19")
    query = Mock(side_effect=[check, [{"distinct_n": "4", "largest": "1", "digest": "42"}],
                              [{"distinct_n": "2", "largest": "1", "digest": "19"}], [_group(1, 4)]])
    assert incremental.Checkpoint().collect(query, run._INGRESS_LARGE_GUARD, 4).n == 4
    event, request = [call.args[0] for call in query.call_args_list[1:3]]
    assert "event_id AS id_value" in event and "WHERE `http.request.id` != ''" in request
    for sql in (event, request):
        assert "GROUP BY id_value" in sql and "max_bytes_before_external_group_by" in sql


@pytest.mark.parametrize("invalid", [{"largest": 2}, {"distinct_n": 3}, {"digest": "41"}])
def test_large_guard_duplicate_or_changed_keys_fall_back(invalid):
    check = _check(4, event_digest="42", request_n="0", request_digest="0")
    query = Mock(side_effect=[check, [{"distinct_n": "4", "largest": "1", "digest": "42", **invalid}]])
    assert incremental.Checkpoint().collect(query, run._INGRESS_LARGE_GUARD, 4) is None
    assert query.call_count == 2


def test_verified_ingress_clears_helpers_without_joining_requests(monkeypatch):
    execute = Mock()
    monkeypatch.setattr(run.clickhouse, "execute", execute)
    run.refresh(ingress_only=True)
    calls = [call.args[0] for call in execute.call_args_list]
    assert all(f"TRUNCATE TABLE {table}" in calls for table in run.HELPER_TABLES)
    assert not any("INSERT INTO" in call for call in calls)
