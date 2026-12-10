"""FLOW-CLIENT-ORIGIN-v1: exact retained attribution, bounded preview and opaque legacy totals."""

import base64
import copy
import ipaddress
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from sade_analysis_worker.mapping import MappingInputs, build_results
from .conftest import without_priority


ORIGIN_KEYS = {"scope", "partner_name", "partner_cidrs", "settings_version", "ip_count",
               "ips_truncated", "complete", "reasons", "ip_snapshot"}
UNAVAILABLE = {"status": "not_available", "total": None, "unattributed_count": None, "reanalysis_required": None}
SETTINGS = {"partner_ips": [{"name": "Partner A", "cidr": "203.0.113.0/24"}], "internal_networks": []}


def client(target="gw", ips=None, *, remainder=0, complete=True):
    ips = {"198.51.100.1": 7, "203.0.113.1": 3, "10.0.0.1": 2} if ips is None else ips
    return {"to": target, "count": sum(ips.values()) + remainder, "ips": list(ips)[:100],
            "ip_counts": [{"ip": ip, "count": n} for ip, n in ips.items()],
            "ip_counts_complete": complete, "unattributed_count": remainder}


def inputs(*clients, settings=None, version=1, calls=None):
    if calls is None:
        calls = [{"from": "clients", "to": c["to"], "to_type": "service", "count": c["count"]} for c in clients]
    return MappingInputs("origins", settings=copy.deepcopy(SETTINGS if settings is None else settings),
        settings_version=version, log_flow={"sade.services": [], "sade.clients": list(clients), "sade.calls": calls})


def build(*clients, **kwargs):
    return build_results(inputs(*clients, **kwargs))[1]


def origins(flow):
    return {n["id"]: n for n in flow["nodes"] if n["type"] == "clients"}


def counts(flow, target="svc:gw"):
    return {e["source"]: e["count"] for e in flow["edges"] if e["target"] == target}


PARTNER = "client:partner:" + base64.urlsafe_b64encode(b"Partner A").decode().rstrip("=")


def test_thirteen_calls_conserved_without_mixed_edge_and_origins_in_log_layer():
    flow = build(client(remainder=1))
    assert counts(flow) == {"client:public": 7, PARTNER: 3, "client:internal": 2, "client:unknown": 1}
    assert sum(counts(flow).values()) == 13
    nodes = origins(flow)
    assert "client:clients" not in nodes and "client:legacy" not in nodes
    assert nodes[PARTNER]["label"] == "Partner A"
    assert nodes[PARTNER]["client_origin"] == {
        "scope": "partner", "partner_name": "Partner A", "partner_cidrs": ["203.0.113.0/24"],
        "settings_version": 1, "ip_count": 1, "ips_truncated": False, "complete": True, "reasons": [],
        "ip_snapshot": UNAVAILABLE,
    }
    assert nodes["client:unknown"]["client_origin"] == {
        "scope": "unknown", "partner_name": None, "partner_cidrs": [], "settings_version": 1,
        "ip_count": 0, "ips_truncated": False, "complete": True, "reasons": ["missing_or_invalid_ip"],
        "ip_snapshot": UNAVAILABLE,
    }
    assert next(n for n in flow["nodes"] if n["id"] == "svc:gw")["exposed"] is False
    for node in nodes.values():
        assert set(node["client_origin"]) == ORIGIN_KEYS
        assert node["sources"] == {"code": False, "spec": False, "log": True}
        assert node["hosts"] == [] and node["system"] is None
        assert not node["sensitive"] and not node["exposed"] and not node["bypass"]
        assert node["id"] in flow["layers"]["log"]["nodes"]
        assert node["id"] not in flow["layers"]["code"]["nodes"]
        assert node["id"] not in flow["layers"]["spec"]["nodes"]
    for edge in flow["edges"]:
        assert edge["kind"] == "http" and edge["code"] is None and edge["observed"] is True
        assert edge["apis"] == edge["tables"] == edge["labels"] == []
        assert edge["labels_estimated"] is False and edge["id"] in flow["layers"]["log"]["edges"]


def test_overlapping_same_name_once_distinct_names_unknown_and_ipv6_family():
    settings = {"partner_ips": [
        {"name": "Partner A", "cidr": "203.0.113.0/24"},
        {"name": "Partner A", "cidr": "203.0.113.0/25"},
        {"name": "Partner B", "cidr": "203.0.113.128/25"},
        {"name": "Partner A", "cidr": "2001:db8::/32"},
    ]}
    flow = build(client(ips={"203.0.113.1": 2, "203.0.113.200": 3, "2001:db8::1": 4,
                             "fd00::1": 5, str(ipaddress.ip_address("::ffff:cb00:7101")): 6}), settings=settings)
    assert counts(flow) == {PARTNER: 6, "client:unknown": 3, "client:internal": 5, "client:public": 6}
    nodes = origins(flow)
    assert nodes[PARTNER]["client_origin"]["partner_cidrs"] == ["2001:db8::/32", "203.0.113.0/24", "203.0.113.0/25"]
    unknown = nodes["client:unknown"]["client_origin"]
    assert unknown["reasons"] == ["ambiguous_partner"] and unknown["complete"]
    assert unknown["partner_name"] is None and unknown["partner_cidrs"] == []
    assert unknown["ip_count"] == 1


@pytest.mark.parametrize("settings", [
    {"internal_networks": ["bad"]}, {"internal_networks": [1]}, {"internal_networks": "10.0.0.0/8"},
    {"partner_ips": [{"name": "A", "cidr": "bad"}]}, {"partner_ips": [{"name": " A", "cidr": "0.0.0.0/0"}]},
    {"partner_ips": [{"name": "", "cidr": "0.0.0.0/0"}]}, {"partner_ips": None},
])
def test_invalid_attribution_settings_refuse_public_classification(settings):
    with pytest.raises(ValueError):
        build(client(), settings=settings)


def test_partner_precedes_internal_and_only_configured_internal_ranges_apply():
    settings = {"internal_networks": ["203.0.113.0/24"], "partner_ips": SETTINGS["partner_ips"]}
    assert counts(build(client(ips={"203.0.113.1": 1, "10.0.0.1": 2}), settings=settings)) == {
        PARTNER: 1, "client:public": 2}


def test_preview_bound_and_exact_known_ip_count_above_one_hundred():
    ips = {str(ipaddress.IPv4Address("198.18.0.0") + i): 1 for i in range(151)}
    flow = build(client(ips=ips), settings={})
    node = origins(flow)["client:public"]
    assert counts(flow) == {"client:public": 151}
    assert node["ips"] == sorted(ips)[:100]
    assert node["client_origin"]["ip_count"] == 151
    assert node["client_origin"]["ips_truncated"] is True and node["client_origin"]["complete"] is True


def test_5000_source_ips_retains_4096_exact_counts_and_904_unknown_remainder():
    # Fixed producer-contract input: no producer implementation is needed for mapper validation.
    all_ips = sorted(str(ipaddress.IPv4Address("198.18.0.0") + i) for i in range(5000))
    flow = build(client(ips=dict.fromkeys(all_ips[:4096], 1), remainder=904, complete=False), settings={})
    assert counts(flow) == {"client:public": 4096, "client:unknown": 904}
    nodes = origins(flow)
    assert nodes["client:public"]["client_origin"] == {
        "scope": "public", "partner_name": None, "partner_cidrs": [], "settings_version": 1,
        "ip_count": 4096, "ips_truncated": True, "complete": False, "reasons": ["incomplete_ip_counts"],
        "ip_snapshot": UNAVAILABLE,
    }
    assert nodes["client:unknown"]["client_origin"]["ip_count"] is None
    assert nodes["client:unknown"]["client_origin"]["ips_truncated"] is True
    assert nodes["client:unknown"]["ips"] == []
    assert len(nodes["client:public"]["ips"]) == 100


def test_capped_partner_is_not_legacy_or_complete_and_unknown_merges_reasons():
    settings = {"partner_ips": [*SETTINGS["partner_ips"], {"name": "B", "cidr": "203.0.113.128/25"}]}
    flow = build(client(ips={"203.0.113.1": 3, "203.0.113.200": 2}, remainder=9, complete=False), settings=settings)
    assert counts(flow) == {PARTNER: 3, "client:unknown": 11}
    assert origins(flow)[PARTNER]["client_origin"]["complete"] is False
    unknown = origins(flow)["client:unknown"]
    assert unknown["ips"] == ["203.0.113.200"]
    assert unknown["client_origin"]["ip_count"] is None
    assert unknown["client_origin"]["reasons"] == ["ambiguous_partner", "incomplete_ip_counts"]


def test_same_ip_two_targets_and_alias_merge_conserve_without_cross_product():
    settings = {**SETTINGS, "service_aliases": [{"alias": "alias", "service": "gw"}]}
    flow = build(client("gw", {"203.0.113.1": 3}), client("other", {"203.0.113.1": 7}),
                 client("alias", {"203.0.113.1": 2}), settings=settings)
    # Display name for two log aliases is the existing alphabetical choice.
    assert counts(flow, "svc:alias") == {PARTNER: 5}
    assert counts(flow, "svc:other") == {PARTNER: 7}
    assert origins(flow)[PARTNER]["client_origin"]["ip_count"] == 1


def test_rename_new_run_does_not_rewrite_previous_result_or_snapshot():
    snapshot = copy.deepcopy(SETTINGS)
    before = inputs(client(), settings=snapshot, version=7)
    first = build_results(before)[1]
    settings = {"partner_ips": [{"name": "새 이름", "cidr": "203.0.113.0/24"}]}
    second = build_results(replace(before, settings=settings, settings_version=8))[1]
    assert origins(first)[PARTNER]["client_origin"]["settings_version"] == 7
    new_partner = next(n for n in origins(second).values() if n["client_origin"]["scope"] == "partner")
    assert new_partner["label"] == "새 이름" and new_partner["id"] != PARTNER
    assert new_partner["client_origin"]["settings_version"] == 8
    assert build_results(before)[1] == first and snapshot == SETTINGS


@pytest.mark.parametrize("complete,remainder", [(True, 1), (False, 8)])
def test_unversioned_snapshot_retains_known_ips_but_all_calls_unknown(complete, remainder):
    flow = build(client(remainder=remainder, complete=complete), version=None)
    assert counts(flow) == {"client:unknown": 12 + remainder}
    node = origins(flow)["client:unknown"]
    assert node["client_origin"]["settings_version"] is None
    assert node["client_origin"]["complete"] is complete
    assert node["client_origin"]["ip_count"] == (3 if complete else None)
    assert "settings_unavailable" in node["client_origin"]["reasons"]


def test_mixed_legacy_complete_capped_inputs_and_unusual_legacy_topology():
    legacy = {"to": "old", "ips": ["203.0.113.1"] * 2, "count": 20}
    data = inputs(client(), client("partial", {"203.0.113.1": 4}, remainder=6, complete=False), legacy)
    data.log_flow["sade.calls"] += [
        {"from": "clients", "to": "other-old", "to_type": "service", "count": 8},
        {"from": "clients", "to": "external.invalid", "to_type": "external", "count": 9},
        {"from": "clients", "to": "old-db", "to_type": "database", "db_system": "mysql", "count": 10},
    ]
    flow = build_results(data)[1]
    assert counts(flow, "svc:old") == {"client:clients": 20}
    assert counts(flow, "svc:other-old") == {"client:clients": 8}
    assert counts(flow, "ext:external.invalid") == {"client:clients": 9}
    assert counts(flow, "db:log/clients/mysql/old-db") == {"client:clients": 10}
    assert counts(flow, "svc:partial") == {PARTNER: 4, "client:unknown": 6}
    node = origins(flow)["client:clients"]
    assert node["label"] == "clients"
    assert node["ips"] == ["203.0.113.1"]
    assert node["client_origin"]["ip_count"] is None and node["client_origin"]["ips_truncated"] is None
    assert node["client_origin"]["complete"] is False and node["client_origin"]["reasons"] == ["legacy_input"]
    assert origins(flow)[PARTNER]["client_origin"]["complete"] is False


def test_legacy_preview_is_never_reclassified_and_is_bounded():
    ips = [str(ipaddress.IPv4Address("203.0.113.0") + i) for i in range(150)]
    flow = build({"to": "gw", "count": 4, "ips": ips})
    assert counts(flow) == {"client:clients": 4}
    assert origins(flow)["client:clients"]["ips"] == sorted(ips)[:100]


@pytest.mark.parametrize("change", [
    {"ip_counts": None}, {"ip_counts_complete": None}, {"ip_counts_complete": 1},
    {"unattributed_count": True}, {"unattributed_count": -1}, {"unattributed_count": 0.5},
    {"count": True}, {"count": -1}, {"count": 3.5}, {"count": 999},
    {"ip_counts_complete": False},
    {"ip_counts": [{"ip": "not-ip", "count": 12}]},
    {"ip_counts": [{"ip": "2001:0db8::1", "count": 12}]},
    {"ip_counts": [{"ip": "203.0.113.1", "count": True}]},
    {"ip_counts": [{"ip": "203.0.113.1", "count": 0}]},
    {"ip_counts": [{"ip": "203.0.113.1", "count": 1.5}]},
    {"ip_counts": [{"ip": "203.0.113.1", "count": -1}]},
    {"ip_counts": [{"ip": "203.0.113.1", "count": 6}] * 2},
    {"ip_counts": [{"ip": "203.0.113.1", "count": 12, "extra": True}]},
    {"ip_counts": [{"ip": str(ipaddress.IPv4Address("198.18.0.0") + i), "count": 1} for i in range(4097)]},
])
def test_malformed_extension_fails_mapping(change):
    bad = {**client(), **change}
    with pytest.raises(ValueError):
        build(bad)


@pytest.mark.parametrize("field", ["ip_counts", "ip_counts_complete", "unattributed_count"])
def test_partial_extension_is_never_legacy(field):
    bad = client()
    del bad[field]
    with pytest.raises(ValueError, match="Incomplete client origin extension"):
        build(bad)


@pytest.mark.parametrize("calls", [[],
    [{"from": "clients", "to": "gw", "to_type": "service", "count": 13}],
    [{"from": "clients", "to": "gw", "to_type": "service", "count": True}],
    [{"from": "clients", "to": "gw", "to_type": "external", "count": 12}],
    [{"from": "clients", "to": "gw", "to_type": "service", "count": 12}] * 2,
])
def test_companion_root_call_missing_mismatched_or_duplicate_refuses(calls):
    with pytest.raises(ValueError, match="matching root call"):
        build(client(), calls=calls)


def test_duplicate_target_extension_refuses_even_with_legacy_entry():
    with pytest.raises(ValueError, match="Duplicate client origin target"):
        build(client(), {"to": "gw", "count": 1, "ips": []})


def test_inventory_exposure_bypass_unchanged_when_only_extension_is_added(inputs, counts):
    original_inventory, _ = build_results(inputs, counts)
    changed = copy.deepcopy(inputs.log_flow)
    by_target = {}
    for row in changed["sade.clients"]:
        combined = by_target.setdefault(row["to"], {"to": row["to"], "ips": set(), "count": 0})
        combined["ips"].update(row["ips"])
        combined["count"] += row["count"]
    changed["sade.clients"] = list(by_target.values())
    for row in changed["sade.clients"]:
        row["ips"] = sorted(row["ips"])
        row.update(ip_counts=[], ip_counts_complete=True, unattributed_count=row["count"])
    updated_inventory, _ = build_results(replace(inputs, log_flow=changed, settings_version=1), counts)
    assert without_priority(updated_inventory) == without_priority(original_inventory)


def test_failure_does_not_call_save_or_replace_previous_latest(monkeypatch):
    from sade_analysis_worker.mapping import store
    previous = {"latest": "old"}
    start, fail = Mock(), Mock()
    save = Mock(side_effect=lambda *a: previous.update(latest="new"))
    monkeypatch.setattr(store, "start_run", start)
    monkeypatch.setattr(store, "save_results", save)
    monkeypatch.setattr(store, "fail_run", fail)
    connection = SimpleNamespace(info=SimpleNamespace(transaction_status=store.psycopg.pq.TransactionStatus.IDLE))
    with pytest.raises(ValueError):
        store.run_mapping(connection, "new", {}, 1, None, lambda: build_results(inputs({**client(), "count": 99})))
    assert previous["latest"] == "old"
    save.assert_not_called()
    fail.assert_called_once_with(connection, "new")


def test_entry_passes_exact_settings_version_to_build_and_result_run(monkeypatch):
    from sade_analysis_worker.mapping import entry
    source = inputs(client(), version=None)
    loaded = SimpleNamespace(inputs=source, count_calls_by_path=None, used={"log": {}}, log_window=None)
    monkeypatch.setattr(entry, "read_settings", lambda conn: (source.settings, 17))
    monkeypatch.setattr(entry, "read_data_types", lambda conn: (None, None))
    monkeypatch.setattr(entry, "read_folder", lambda *a, **kw: loaded)
    built = Mock(return_value=({}, {}))
    monkeypatch.setattr(entry, "build_results", built)

    def run(conn, run_id, record, version, window, build, **kwargs):
        assert version == 17
        build()
        return True

    monkeypatch.setattr(entry, "run_mapping", run)
    entry.map_available_inputs(object(), None, logs="folder", run_id="origins")
    assert built.call_args.args[0].settings_version == 17
    assert built.call_args.args[0].settings == source.settings


def test_main_staging_carries_the_same_snapshot_version(monkeypatch):
    from sade_analysis_worker.mapping import staging
    from sade_common import mapping_jobs
    monkeypatch.setattr(mapping_jobs, "selected_scans", lambda conn: [])
    monkeypatch.setattr(staging, "read_settings", lambda conn: (SETTINGS, 21))
    monkeypatch.setattr(staging, "read_data_types", lambda conn: (None, None))
    conn = Mock()
    conn.execute.return_value = Mock()
    conn.execute.return_value.__iter__ = lambda self: iter([])
    conn.execute.return_value.fetchone.return_value = None
    loaded = staging.read_main(conn, run_id="r")
    assert loaded.inputs.settings_version == loaded.settings_version == 21
    assert loaded.inputs.settings == SETTINGS


@pytest.mark.parametrize("version", [0, -1, True, 1.5, "1"])
def test_non_numbered_settings_version_fails_closed(version):
    with pytest.raises(ValueError, match="settings snapshot version"):
        build(client(), version=version)


@pytest.mark.parametrize("large", [False, True])
def test_completed_producer_to_mapper_conserves_known_and_missing_counts(large):
    from sade_analysis_worker.log_analysis.aggregate import flow as log_flow

    def row(ip, n, target="gw"):
        return {"svc": target, "ip": ip, "n": n, "has_trace": True, "has_parent": False}

    entries = [row("198.51.100.1", 7), row("203.0.113.1", 3), row("10.0.0.1", 2), row("bad-ip", 1)]
    if large:
        entries = [row(str(ipaddress.IPv4Address("198.18.0.0") + i), 1) for i in range(5000)]
    produced = log_flow("job", {}, [{"service": "gw", "hosts": []}], [], [], entries)
    source = MappingInputs("r", log_flow=produced, settings=SETTINGS, settings_version=1)
    graph = build_results(source)[1]
    assert sum(counts(graph).values()) == sum(r["n"] for r in entries)
    assert "client:clients" not in origins(graph) and "client:legacy" not in origins(graph)
    if large:
        assert counts(graph) == {"client:public": 5000}
        assert origins(graph)["client:public"]["client_origin"]["ip_count"] == 5000
    else:
        assert counts(graph) == {"client:public": 7, PARTNER: 3, "client:internal": 2, "client:unknown": 1}
        assert "bad-ip" not in str(origins(graph))


def test_completed_producer_ipv6_canonicalization_and_target_isolation():
    from sade_analysis_worker.log_analysis.aggregate import flow as log_flow
    entries = [
        {"svc": target, "ip": ip, "n": n, "has_trace": True, "has_parent": False}
        for target, ip, n in [("gw", "2001:0DB8::1", 3), ("gw", "2001:db8::1", 4),
                              ("other", "2001:db8::1", 9), ("other", "", 2)]
    ]
    produced = log_flow("job", {}, [{"service": s, "hosts": []} for s in ("gw", "other")], [], [], entries)
    settings = {"partner_ips": [{"name": "Partner A", "cidr": "2001:db8::/32"}]}
    graph = build_results(MappingInputs("r", log_flow=produced, settings=settings, settings_version=1))[1]
    assert counts(graph, "svc:gw") == {PARTNER: 7}
    assert counts(graph, "svc:other") == {PARTNER: 9, "client:unknown": 2}
    assert origins(graph)[PARTNER]["ips"] == ["2001:db8::1"]


def test_explicit_staging_carries_settings_version(monkeypatch):
    from sade_analysis_worker.mapping import staging

    class Cursor:
        def __init__(self, row):
            self.row = row

        def fetchone(self):
            return self.row

        def __iter__(self):
            return iter([])

    class Connection:
        def execute(self, sql, params):
            if "source_ref" in sql:
                return Cursor(({},))
            if "code_flow" in sql:
                return Cursor(("flow-id",))
            return Cursor(None)

    bundle = {"inventory": {"scan": {"id": "s"}, "apis": []}, "flow": {}, "openapi": {}}
    monkeypatch.setattr(staging, "read_bundle", lambda *a, **kw: bundle)
    monkeypatch.setattr(staging, "_judgment", lambda *a, **kw: (None, {}, None))
    monkeypatch.setattr(staging, "read_settings", lambda conn: (SETTINGS, 22))
    monkeypatch.setattr(staging, "read_data_types", lambda conn: (None, None))
    loaded = staging.read_staged(Connection(), "inventory-id", "rules", run_id="r")
    assert loaded.inputs.settings_version == loaded.settings_version == 22


def test_estimated_ingress_is_shown_as_unknown_origin():
    flow = build({**client(ips={}, remainder=11), "estimated_count": 11})
    assert counts(flow) == {"client:unknown": 11}
    assert origins(flow)["client:unknown"]["client_origin"]["reasons"] == ["untraced_ingress_estimate"]
