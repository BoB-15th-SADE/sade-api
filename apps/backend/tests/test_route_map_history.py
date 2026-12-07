"""Route histories retain empty latest results and distinguish scan scopes."""
from copy import deepcopy

from sade_backend import code_sources
from sade_backend.management_models import CodeInventoriesView


def flow(scan, count, *, branch="main", root=None, options=None, source="github-1", repo="acme/partner", status="completed"):
    return (scan, scan, "2026-12-07T00:00:00Z",
            {"repo": {"name": repo, "commit": scan, "url": f"https://github.com/{repo}"},
             "edges": [{"kind": "route"}] * count}, None,
            {"source_id": source, "repo": repo, "branch": branch, "scan_root": root, "commit": scan},
            options or {}, status)


def test_empty_latest_scan_remains_in_a_route_history_without_adding_unrelated_repositories():
    rows = [flow("latest", 0), flow("other", 0, repo="acme/plain-service"), flow("old", 1)]
    before = deepcopy(rows)
    routes = code_sources._route_map_views(rows)
    assert [r["scan_id"] for r in routes] == ["latest", "old"]
    assert routes[0]["count"] == 0
    assert routes[0]["group_key"] == routes[1]["group_key"]
    assert routes[0]["repo"]["name"] == "acme/partner"
    assert rows == before
    assert len(CodeInventoriesView.model_validate({"items": [], "routes": routes}).routes) == 2


def test_scan_scope_separates_branches_roots_connections_and_requested_configuration():
    rows = [flow("main", 1), flow("new-commit", 1), flow("dev", 1, branch="dev"),
            flow("module", 1, root="services/partner"), flow("source", 1, source="github-2"),
            flow("profile", 1, options={"profiles": {"partner": ["prod"]}}),
            flow("routing", 1, options={"routing_declaration": "version: 1"}),
            flow("config", 1, options={"config": {"repo": "acme/config", "ref": "main", "path": "partner"}})]
    routes = code_sources._route_map_views(rows)
    assert routes[0]["group_key"] == routes[1]["group_key"]
    assert len({r["group_key"] for r in routes}) == 7
    assert routes[2]["scope_label"] == "dev"
    assert "services/partner" in routes[3]["scope_label"]
    assert "prod" in routes[5]["scope_label"]
    assert "sade-routing.yml" in routes[6]["scope_label"]


def test_configuration_revisions_share_history_but_profile_activation_order_does_not():
    a = {"config": {"repo": "acme/config", "ref": "main", "commit": "a"}, "profiles": {"partner": ["base", "prod"]}}
    b = {**a, "config": {**a["config"], "commit": "b"}}
    c = {**a, "profiles": {"partner": ["prod", "base"]}}
    routes = code_sources._route_map_views([flow("a", 1, options=a), flow("b", 1, options=b), flow("c", 1, options=c)])
    assert routes[0]["group_key"] == routes[1]["group_key"]
    assert routes[0]["group_key"] != routes[2]["group_key"]


def test_unknown_repository_scope_does_not_merge_unrelated_legacy_scans():
    a, b = list(flow("a", 1)), list(flow("b", 1))
    a[5] = b[5] = {}
    routes = code_sources._route_map_views([tuple(a), tuple(b)])
    assert routes[0]["group_key"] != routes[1]["group_key"]


def test_failed_and_partial_scans_keep_their_status_so_a_failed_zero_is_not_shown_as_no_rules():
    routes = code_sources._route_map_views([flow("failed", 0, status="failed"), flow("partial", 2, status="partial"), flow("old", 3)])
    assert [(r["scan_id"], r["scan_status"]) for r in routes] == [("failed", "failed"), ("partial", "partial"), ("old", "completed")]
    assert CodeInventoriesView.model_validate({"items": [], "routes": routes}).routes[0].scan_status == "failed"
