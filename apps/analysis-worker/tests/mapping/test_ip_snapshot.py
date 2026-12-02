"""Full address snapshots stay outside graph JSON and publish atomically with their run."""

import copy
import ipaddress
import json
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from sade_analysis_worker.mapping import build_results
from sade_analysis_worker.mapping.ip_spool import OriginAddressSpool
from sade_analysis_worker.mapping.model import OriginAddress
from sade_analysis_worker.mapping.priority import RULE_VERSION
from .test_client_origins import PARTNER, client, counts, inputs, origins


def snapshot(node):
    return node["client_origin"]["ip_snapshot"]


def many(n=5001):
    return inputs(client(ips={str(ipaddress.IPv4Address("198.18.0.0") + i): 1 for i in range(n)}), settings={})


@pytest.mark.parametrize("size", [5001, 10003])
def test_full_addresses_do_not_enter_graph_json_and_two_tuple_stays(size):
    rows = []
    result = build_results(many(size), origin_address_sink=rows.append)
    assert isinstance(result, tuple) and len(result) == 2
    node = origins(result[1])["client:public"]
    assert len(node["ips"]) == 100 and node["client_origin"]["ip_count"] == size
    assert snapshot(node) == {"status": "complete", "total": size, "unattributed_count": 0,
                              "reanalysis_required": False}
    assert len(rows) == size and sum(r.count for r in rows) == size
    assert all(isinstance(r, OriginAddress) for r in rows)
    assert rows[-1].ip not in json.dumps(result)
    assert len(json.dumps(result[1])) < 5000


def test_no_collector_never_claims_available_full_snapshot():
    node = origins(build_results(many())[1])["client:public"]
    assert snapshot(node) == {"status": "not_available", "total": None, "unattributed_count": None,
                              "reanalysis_required": None}


def test_same_address_multiple_targets_rows_keep_exact_calls_and_unique_manifest():
    rows = []
    _, graph = build_results(inputs(client("a", {"203.0.113.1": 2}), client("b", {"203.0.113.1": 3})),
                             origin_address_sink=rows.append)
    assert rows == [OriginAddress(PARTNER, "203.0.113.1", 2), OriginAddress(PARTNER, "203.0.113.1", 3)]
    assert snapshot(origins(graph)[PARTNER])["total"] == 1
    assert counts(graph, "svc:a") == {PARTNER: 2} and counts(graph, "svc:b") == {PARTNER: 3}


def test_old_capped_known_rows_and_unknown_remainder_remain_capped():
    rows = []
    _, graph = build_results(inputs(client(ips={"203.0.113.1": 4}, remainder=900, complete=False)),
                             origin_address_sink=rows.append)
    assert rows == [OriginAddress(PARTNER, "203.0.113.1", 4)]
    assert snapshot(origins(graph)[PARTNER]) == {
        "status": "capped", "total": 1, "unattributed_count": 0, "reanalysis_required": True}
    assert snapshot(origins(graph)["client:unknown"]) == {
        "status": "capped", "total": 0, "unattributed_count": 900, "reanalysis_required": True}
    assert origins(graph)["client:unknown"]["client_origin"]["ip_count"] is None


def test_legacy_has_no_indexed_rows_even_with_valid_preview():
    rows = []
    _, graph = build_results(inputs({"to": "a", "ips": ["203.0.113.1"], "count": 9}),
                             origin_address_sink=rows.append)
    assert rows == []
    assert snapshot(origins(graph)["client:clients"]) == {
        "status": "legacy", "total": None, "unattributed_count": 9, "reanalysis_required": True}


def test_legacy_unreconciled_entry_does_not_claim_zero_unattributed_calls():
    _, graph = build_results(inputs({"to": "a", "ips": ["203.0.113.1"], "count": 9}, calls=[]))
    assert snapshot(origins(graph)["client:clients"])["unattributed_count"] is None


def test_settings_unavailable_still_indexes_valid_addresses_under_unknown():
    rows = []
    _, graph = build_results(inputs(client(remainder=1), version=None), origin_address_sink=rows.append)
    assert {r.node_id for r in rows} == {"client:unknown"}
    assert sum(r.count for r in rows) == 12
    assert snapshot(origins(graph)["client:unknown"]) == {
        "status": "complete", "total": 3, "unattributed_count": 1, "reanalysis_required": False}


def test_zero_valid_addresses_is_complete_zero_not_unavailable():
    rows = []
    _, graph = build_results(inputs(client(ips={}, remainder=13)), origin_address_sink=rows.append)
    assert rows == []
    assert snapshot(origins(graph)["client:unknown"]) == {
        "status": "complete", "total": 0, "unattributed_count": 13, "reanalysis_required": False}


def test_zone_id_is_rejected_and_sink_failure_stops_the_build():
    with pytest.raises(ValueError):
        build_results(inputs(client(ips={"fe80::1%eth0": 1})), origin_address_sink=lambda row: None)
    with pytest.raises(OSError, match="disk full"):
        build_results(inputs(client()), origin_address_sink=Mock(side_effect=OSError("disk full")))


def test_spool_roundtrip_once_and_closed_on_failure():
    with OriginAddressSpool() as spool:
        spool(OriginAddress(PARTNER, "2001:db8::1", 8))
        assert list(spool) == [OriginAddress(PARTNER, "2001:db8::1", 8)]
        with pytest.raises(RuntimeError):
            list(spool)
        with pytest.raises(RuntimeError):
            spool(OriginAddress(PARTNER, "203.0.113.1", 2))
    assert spool.file.closed
    with pytest.raises(ValueError):
        with OriginAddressSpool() as failed:
            raise ValueError("build refused")
    assert failed.file.closed


def test_main_worker_forwards_sink_and_only_flushes_inside_lease_publish(monkeypatch):
    from contextlib import nullcontext
    from sade_analysis_worker.mapping import worker
    source = inputs(client())
    loaded = SimpleNamespace(inputs=source, used={}, settings_version=1)
    monkeypatch.setattr(worker, "read_main", lambda *a, **kw: loaded)
    monkeypatch.setattr(worker, "start_run", lambda *a, **kw: None)
    monkeypatch.setattr(worker.mapping_jobs, "lock_inputs", lambda conn: None)
    monkeypatch.setattr(worker, "_renew", lambda *a: None)
    flushed = []
    in_publish = False

    def save(conn, run, inventory, flow, before_save=None, *, origin_address_rows=None):
        assert in_publish
        before_save(conn)
        flushed.extend(origin_address_rows)

    def finish(conn, *a, write_result, **kw):
        nonlocal in_publish
        in_publish = True
        write_result(conn)
        return True

    monkeypatch.setattr(worker, "save_results", save)
    monkeypatch.setattr(worker.jobs, "finish", finish)
    conn = SimpleNamespace(transaction=nullcontext)
    result = worker.run_mapping_job(conn, {"id": "job", "lease_token": "token"}, heartbeat_conn=object())
    assert result["status"] == "done" and sum(r.count for r in flushed) == 12


def test_explicit_staged_publish_uses_same_run_local_spool(monkeypatch):
    from contextlib import nullcontext
    from sade_analysis_worker.mapping import staging
    loaded = SimpleNamespace(inputs=inputs(client()), used={}, settings_version=1)
    monkeypatch.setattr(staging, "read_staged", lambda *a, **kw: loaded)
    flushed = []

    def run(conn, run_id, used, version, window, build, *, before_save, origin_address_rows, **kw):
        inventory, graph = build()
        before_save(conn)
        flushed.extend(origin_address_rows)
        assert snapshot(origins(graph)[PARTNER])["status"] == "complete"
        return True

    monkeypatch.setattr(staging, "run_mapping", run)
    assert staging.map_staged(SimpleNamespace(autocommit=True, transaction=nullcontext), "id", "rules", run_id="r") == ("r", True)
    assert sum(r.count for r in flushed) == 12


def test_folder_entry_publish_uses_same_run_local_spool(monkeypatch):
    from sade_analysis_worker.mapping import entry
    source = inputs(client())
    loaded = SimpleNamespace(inputs=source, count_calls_by_path=None, used={"log": {}}, log_window=None)
    monkeypatch.setattr(entry, "read_settings", lambda conn: (source.settings, 1))
    monkeypatch.setattr(entry, "read_data_impacts", lambda conn: ({}, None))
    monkeypatch.setattr(entry, "read_folder", lambda *a, **kw: loaded)
    flushed = []

    def run(conn, run_id, used, version, window, build, *, origin_address_rows, priority_rule_version, before_save):
        assert priority_rule_version == RULE_VERSION
        build()
        flushed.extend(origin_address_rows)
        return True

    monkeypatch.setattr(entry, "run_mapping", run)
    assert entry.map_available_inputs(object(), None, logs="folder").latest
    assert sum(r.count for r in flushed) == 12


# These fixtures guard current_database() == sade_test before schema recreation.
from .test_store_db import conn, clean  # noqa: E402,F401


def publish(connection, source, *, run_id="new", before_save=None):
    from sade_analysis_worker.mapping.store import run_mapping
    with OriginAddressSpool() as spool:
        return run_mapping(connection, run_id, {}, source.settings_version, None,
            lambda: build_results(replace(source, run_id=run_id), origin_address_sink=spool),
            before_save=before_save, origin_address_rows=spool)


@pytest.mark.parametrize("size", [5001, 10003])
def test_db_full_rows_preview100_and_distinct_target_summing(clean, size):
    publish(clean, many(size))
    assert clean.execute("SELECT count(*),sum(count) FROM result.flow_client_ip WHERE run_id='new'").fetchone() == (size, size)
    graph = clean.execute("SELECT payload FROM result.flow WHERE run_id='new'").fetchone()[0]
    assert len(origins(graph)["client:public"]["ips"]) == 100
    publish(clean, inputs(client("a", {"203.0.113.1": 2}), client("b", {"203.0.113.1": 3})), run_id="next")
    assert clean.execute("SELECT host(ip),count FROM result.flow_client_ip WHERE run_id='next'").fetchall() == [("203.0.113.1", 5)]
    # New run does not alter old pinned rows.
    assert clean.execute("SELECT count(*) FROM result.flow_client_ip WHERE run_id='new'").fetchone()[0] == size


@pytest.mark.parametrize("n", [1000, 1001])
def test_db_batch_boundary(clean, n):
    publish(clean, many(n))
    assert clean.execute("SELECT count(*),sum(count) FROM result.flow_client_ip").fetchone() == (n, n)


def test_db_old_capped_legacy_and_zero_valid_snapshots(clean):
    source = inputs(client("capped", {"203.0.113.1": 3}, remainder=900, complete=False),
                    {"to": "old", "ips": ["198.51.100.1"], "count": 5}, client("invalid", {}, remainder=7))
    publish(clean, source)
    graph = clean.execute("SELECT payload FROM result.flow WHERE run_id='new'").fetchone()[0]
    assert snapshot(origins(graph)[PARTNER])["status"] == "capped"
    assert snapshot(origins(graph)["client:clients"])["unattributed_count"] == 5
    assert snapshot(origins(graph)["client:unknown"])["unattributed_count"] == 907
    assert clean.execute("SELECT count(*),sum(count) FROM result.flow_client_ip").fetchone() == (1, 3)


def test_db_midbatch_failure_rolls_back_every_result_and_preserves_latest(clean):
    from sade_analysis_worker.mapping.store import run_mapping
    publish(clean, inputs(client()), run_id="old")
    rows = []
    source = many(1001)
    inventory, graph = build_results(replace(source, run_id="bad"), origin_address_sink=rows.append)
    rows[-1] = OriginAddress("missing-node", rows[-1].ip, 1)
    with pytest.raises(ValueError):
        run_mapping(clean, "bad", {}, 1, None, lambda: (inventory, graph), origin_address_rows=rows)
    assert clean.execute("SELECT run_id FROM result.run WHERE is_latest").fetchone() == ("old",)
    assert clean.execute("SELECT status FROM result.run WHERE run_id='bad'").fetchone() == ("failed",)
    for table in ("inventory", "service", "flow", "flow_client_ip"):
        assert clean.execute(f"SELECT count(*) FROM result.{table} WHERE run_id='bad'").fetchone() == (0,)


@pytest.mark.parametrize("damage", ["missing_collector", "missing_rows", "wrong_total", "wrong_unattributed", "overflow",
                                   "wrong_version", "wrong_coverage", "wrong_known_total"])
def test_db_manifest_disagreement_never_publishes_partial_index(clean, damage):
    from sade_analysis_worker.mapping.store import run_mapping
    rows = []
    inventory, graph = build_results(inputs(client()), origin_address_sink=rows.append)
    if damage == "missing_collector":
        rows = None
    elif damage == "missing_rows":
        rows = []
    elif damage == "wrong_total":
        snapshot(origins(graph)[PARTNER])["total"] += 1
    elif damage == "wrong_unattributed":
        snapshot(origins(graph)[PARTNER])["unattributed_count"] += 1
    elif damage == "wrong_version":
        origins(graph)[PARTNER]["client_origin"]["settings_version"] = 2
    elif damage == "wrong_coverage":
        origins(graph)[PARTNER]["client_origin"]["complete"] = False
    elif damage == "wrong_known_total":
        origins(graph)[PARTNER]["client_origin"]["ip_count"] += 1
    else:
        rows[0] = rows[0]._replace(count=2**63)
    with pytest.raises(Exception):
        run_mapping(clean, "bad", {}, 1, None, lambda: (inventory, graph), origin_address_rows=rows)
    assert clean.execute("SELECT count(*) FROM result.flow_client_ip").fetchone() == (0,)
    assert clean.execute("SELECT count(*) FROM result.run WHERE is_latest").fetchone() == (0,)


def test_db_input_recheck_failure_publishes_no_addresses(clean):
    from sade_analysis_worker.mapping import MappingRetryableError
    publish(clean, inputs(client()), run_id="old")

    def changed(conn):
        raise MappingRetryableError("settings changed")

    with pytest.raises(MappingRetryableError):
        publish(clean, many(), run_id="bad", before_save=changed)
    assert clean.execute("SELECT count(*) FROM result.flow_client_ip WHERE run_id='bad'").fetchone() == (0,)
    assert clean.execute("SELECT run_id FROM result.run WHERE is_latest").fetchone() == ("old",)


@pytest.mark.parametrize("lost_lease,changed", [(False, False), (True, False), (False, True)])
def test_db_worker_job_and_index_publish_only_with_valid_lease_and_inputs(clean, monkeypatch, lost_lease, changed):
    from sade_analysis_worker.mapping import worker
    from sade_common import jobs
    publish(clean, inputs(client()), run_id="old")
    clean.execute("DELETE FROM ops.jobs")
    identifier = jobs.enqueue(clean, "mapping", {}, created_by="flow22-test")
    job = jobs.claim(clean, ["mapping"], "flow22-test")
    assert str(job["id"]) == identifier
    monkeypatch.setattr(worker, "new_run_id", lambda: "job-run")
    monkeypatch.setattr(worker, "_renew", lambda *a: None)
    source = replace(many(1001), run_id="job-run")
    used = {}
    monkeypatch.setattr(worker, "read_main", lambda *a, **kw: SimpleNamespace(
        inputs=source, used=copy.deepcopy(used), settings_version=1))

    def build(source, count, **kwargs):
        result = build_results(source, count, **kwargs)
        if lost_lease:
            clean.execute("UPDATE ops.jobs SET lease_until=now()-interval '1 second' WHERE id=%s", (identifier,))
        if changed:
            used["settings"] = 2
        return result

    result = worker.run_mapping_job(clean, job, heartbeat_conn=object(), build=build)
    if lost_lease or changed:
        assert result["status"] == ("lost_lease" if lost_lease else "error")
        assert clean.execute("SELECT count(*) FROM result.flow_client_ip WHERE run_id='job-run'").fetchone() == (0,)
        assert clean.execute("SELECT run_id FROM result.run WHERE is_latest").fetchone() == ("old",)
        assert clean.execute("SELECT status FROM ops.jobs WHERE id=%s", (identifier,)).fetchone()[0] != "done"
    else:
        assert result["status"] == "done"
        assert clean.execute("SELECT count(*),sum(count) FROM result.flow_client_ip WHERE run_id='job-run'").fetchone() == (1001, 1001)
        assert clean.execute("SELECT status,result_ref FROM ops.jobs WHERE id=%s", (identifier,)).fetchone() == ("done", "job-run")
        assert clean.execute("SELECT run_id FROM result.run WHERE is_latest").fetchone() == ("job-run",)


def test_db_rename_preserves_old_partner_index_and_complete_empty_keeps_unattributed(clean):
    publish(clean, inputs(client(ips={"203.0.113.1": 8})), run_id="before")
    renamed = {"partner_ips": [{"name": "New Partner", "cidr": "203.0.113.0/24"}]}
    publish(clean, inputs(client(ips={"203.0.113.1": 4}), settings=renamed, version=2), run_id="after")
    before = clean.execute("SELECT payload FROM result.flow WHERE run_id='before'").fetchone()[0]
    assert origins(before)[PARTNER]["client_origin"]["partner_name"] == "Partner A"
    assert origins(before)[PARTNER]["client_origin"]["settings_version"] == 1
    assert clean.execute("SELECT node_id,host(ip),count FROM result.flow_client_ip WHERE run_id='before'").fetchone() == (
        PARTNER, "203.0.113.1", 8)
    publish(clean, inputs(client(ips={}, remainder=13)), run_id="no-valid-ips")
    graph = clean.execute("SELECT payload FROM result.flow WHERE run_id='no-valid-ips'").fetchone()[0]
    assert snapshot(origins(graph)["client:unknown"]) == {
        "status": "complete", "total": 0, "unattributed_count": 13, "reanalysis_required": False}
    assert clean.execute("SELECT count(*) FROM result.flow_client_ip WHERE run_id='no-valid-ips'").fetchone() == (0,)
