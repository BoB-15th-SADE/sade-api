"""Code scan request inputs (profiles, routing YAML, commit) are checked before anything is queued; routing preview."""
import base64
from contextlib import nullcontext
from uuid import uuid4

import pytest

from fastapi.testclient import TestClient

from sade_backend.main import app


def test_invalid_profile_names_are_rejected():
    client = TestClient(app)
    for profiles in ({"orders": ["dev prod"]}, {"../x": ["dev"]}, {"orders": ["p"] * 21}):
        response = client.post(f"/api/v1/sources/code/{uuid4()}/scans",
                               json={"repo": "acme/shop", "branch": "main", "profiles": profiles})
        assert response.status_code == 422, profiles


def test_an_invalid_routing_declaration_is_rejected_with_its_problems():
    response = TestClient(app).post(f"/api/v1/sources/code/{uuid4()}/scans", json={
        "repo": "acme/shop", "branch": "main", "routing": "gateways:\n  - name: edge\n    kind: haproxy\n    files: [a]\n"})
    assert response.status_code == 422
    assert "kind must be one of" in response.text


def test_routing_preview_lists_matched_files_and_missing_globs_in_the_branch_commit(monkeypatch):
    from sade_backend import code_sources

    calls = []

    def github(api, token, path, params=None, **_):
        calls.append(path)
        if path == "/repos/acme/shop/commits/release%2F1.2":
            return {"sha": "C" * 40}
        assert path == "/repos/acme/shop/git/trees/" + "C" * 40 and params == {"recursive": "1"}
        return {"truncated": False, "tree": [{"path": "infra/gateway/prod.conf", "type": "blob"},
                                             {"path": "infra/gateway", "type": "tree"}]}

    monkeypatch.setattr(code_sources.db, "connect", lambda: nullcontext(None))
    monkeypatch.setattr(code_sources, "_repository_access", lambda conn, source, repo: ("https://github.com", "t"))
    monkeypatch.setattr(code_sources, "_github_get", github)
    response = TestClient(app).post(f"/api/v1/sources/code/{uuid4()}/routing/preview", json={
        "repo": "acme/shop", "branch": "release/1.2",
        "routing": "gateways:\n  - name: edge\n    kind: nginx\n    env: prod\n    files: [infra/gateway/*.conf, infra/old.conf]\n"})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["commit"] == "c" * 40 and body["tree_truncated"] is False
    assert body["gateways"][0]["files"] == ["infra/gateway/prod.conf"]
    assert body["gateways"][0]["unmatched"] == ["infra/old.conf"]
    assert body["problems"] == ["gateways[0] (edge): no file matches infra/old.conf"]


@pytest.mark.parametrize("truncated, expected_service", [(False, "orders"), (True, None)])
def test_pinned_profile_preview_reads_only_config_blobs_and_does_not_enqueue(monkeypatch, truncated, expected_service):
    from sade_backend import code_sources

    commit = "1" * 40
    config_path = "src/main/resources/application.properties"
    body = b"spring.application.name=orders\nspring.profiles.group.release=prod,metrics\n"
    entries = [(config_path, 2, len(body)), ("src/main/java/app/Orders.java", 4, 500)]
    if truncated:
        entries.append(("src/main/resources/application-heavy.yml", 3, 1024**2))

    def github(api, token, path, params=None, *, allow_404=False):
        if path == f"/repos/example/shop/git/trees/{commit}":
            return {"truncated": truncated, "tree": [{"type": "blob", "size": size, "path": name, "sha": str(sha) * 40}
                                                for name, sha, size in entries]}
        assert allow_404 and path == "/repos/example/shop/git/blobs/" + "2" * 40
        return {"encoding": "base64", "content": base64.b64encode(body).decode()}

    monkeypatch.setattr(code_sources.db, "connect", lambda: nullcontext(None))
    monkeypatch.setattr(code_sources, "_repository_access", lambda *_: ("https://github.com", ""))
    monkeypatch.setattr(code_sources, "_github_get", github)
    monkeypatch.setattr(code_sources.jobs, "enqueue", lambda *a, **kw: pytest.fail("preview queued a scan"))
    response = TestClient(app).post(f"/api/v1/sources/code/{uuid4()}/profiles/preview", json={
        "repo": "example/shop", "branch":"main", "commit":commit})
    assert response.status_code == 200, response.text
    preview = response.json()
    assert preview["commit"] == commit and preview["partial"] == preview["tree_truncated"] == truncated
    service, = preview["services"]
    assert service["service"] == expected_service
    assert {p["name"] for p in service["profiles"]} >= {"release", "prod", "metrics"}
    assert all(config_path in p["sources"] for p in service["profiles"] if p["name"] in {"release", "prod", "metrics"})


@pytest.mark.parametrize("outcome", ["missing", "invalid_spring", "invalid_compose", "forbidden"])
def test_preview_reports_incomplete_files_and_keeps_upstream_errors(monkeypatch, outcome):
    from fastapi import HTTPException
    from sade_backend import code_sources

    commit = "a" * 40
    config = b"spring.application.name=orders\nspring.profiles.active=local\n"
    broken = b"spring: [invalid yaml"
    broken_path = "compose.yml" if outcome == "invalid_compose" else "src/main/resources/application-staging.yml"

    def github(api, token, path, params=None, *, allow_404=False):
        if path.endswith("/trees/" + commit):
            return {"tree": [
                {"type": "blob", "path": "src/main/resources/application.properties", "size": len(config), "sha": "1" * 40},
                {"type": "blob", "path": broken_path, "size": len(broken), "sha": "2" * 40},
            ]}
        assert allow_404
        if path.endswith("/blobs/" + "1" * 40):
            return {"encoding": "base64", "content": base64.b64encode(config).decode()}
        assert path.endswith("/blobs/" + "2" * 40)
        if outcome == "forbidden":
            raise HTTPException(400, "GitHub API returned HTTP 403")
        if outcome == "missing":
            return None
        return {"encoding": "base64", "content": base64.b64encode(broken).decode()}

    monkeypatch.setattr(code_sources.db, "connect", lambda: nullcontext(None))
    monkeypatch.setattr(code_sources, "_repository_access", lambda *_: ("https://github.com", ""))
    monkeypatch.setattr(code_sources, "_github_get", github)
    response = TestClient(app).post(f"/api/v1/sources/code/{uuid4()}/profiles/preview",
                                    json={"repo": "example/shop", "branch": "main", "commit": commit})
    if outcome == "forbidden":
        assert response.status_code == 400 and "403" in response.text
        return
    assert response.status_code == 200
    preview = response.json()
    assert preview["partial"] is True and preview["tree_truncated"] is False
    assert any(candidate["name"] == "local" for item in preview["services"] for candidate in item["profiles"])


def test_detail_uses_worker_results_and_preserves_unavailable_evidence():
    from sade_backend.code_sources import _scan_option_results

    result = _scan_option_results({
        "active_profiles": {"legacy": {"profiles": ["production"], "unknown": False},
                            "apps/orders": {"framework": "spring", "service": "orders", "profiles": ["prod", "metrics"],
                           "requested_profiles": ["prod"], "unknown": False, "sources": [{"file": "config.yml", "line": 5}]}},
        "unapplied_profile_services": ["missing"],
    }, {"routing": {"source": "request", "declaration": {"file":"scan request"}}})
    assert result["routing_source"] == "request" and result["routing_file"] is None
    assert result["unapplied_profile_services"] == ["missing"]
    assert result["profile_results"] == [{"module": "apps/orders", "service": "orders", "profiles":["prod","metrics"],
                                        "requested_profiles":["prod"], "unknown": False,
                                        "sources":[{"file":"config.yml", "line":5}]}]
    historical = _scan_option_results({}, {"routing":{"declaration":{"file":"sade-routing.yml"}}})
    assert historical["routing_source"] == "repository" and historical["routing_file"] == "sade-routing.yml"
    assert historical["unapplied_profile_services"] is None
    assert _scan_option_results({}, {"routing":{"source":"automatic"}})["routing_source"] == "automatic"
    assert _scan_option_results({}, {}) == {"routing_source": None, "routing_file": None, "routing_gateways": [],
                                            "profile_results": [], "unapplied_profile_services": None}


def test_scan_options_are_per_job_and_details_report_only_stored_results(client, conn, monkeypatch):
    from psycopg.types.json import Jsonb
    from sade_backend import code_sources

    monkeypatch.setattr(code_sources, "_repository_access", lambda *_: ("https://github.com", ""))
    repo = {"repo": "example/shop", "branch": "main"}
    endpoint = f"/api/v1/sources/code/{uuid4()}/scans"
    commit = "a" * 40
    requests = [repo, {**repo, "commit": commit, "profiles": {"orders": ["group", "prod"], "unused": ["dev"]},
                       "routing": "version: 1", "profiles_framework": "spring"},
                {**repo, "profiles": {"worker": ["test"]}}, {**repo, "profiles_framework": "spring"}]
    jobs = []
    try:
        for request in requests:
            response = client.post(endpoint, json=request)
            assert response.status_code == 202, response.text
            jobs.append(response.json())
        default, configured, legacy_node, empty_selection = jobs
        def job_payload(job):
            return conn.execute("SELECT payload FROM ops.jobs WHERE id = %s", (job["job_id"],)).fetchone()[0]

        assert {"profiles", "profiles_framework", "commit", "routing_declaration"}.isdisjoint(job_payload(default))
        assert job_payload(legacy_node)["profiles"] == {"worker": ["test"]}
        assert "profiles_framework" not in job_payload(legacy_node)
        assert {"profiles", "profiles_framework"}.isdisjoint(job_payload(empty_selection))
        stored = job_payload(configured)
        assert stored["profiles"] == requests[1]["profiles"] and stored["commit"] == commit
        assert stored["routing_declaration"] == requests[1]["routing"]
        assert stored["profiles_framework"] == "spring"
        detail_url = "/api/v1/sources/code/scans/" + configured["scan_id"]
        pending = client.get(detail_url).json()
        assert pending["routing_source"] is None and pending["profile_results"] == []
        assert pending["unapplied_profile_services"] is None
        inventory = {"repo": {"name": repo["repo"], "commit": commit}, "scan":{"issues":[]},
                     "active_profiles": {
                         ".": {"service": "orders", "framework": "spring", "profiles": ["group", "metrics", "prod"],
                               "requested_profiles": ["group", "prod"], "unknown": False, "sources": []},
                         "worker": {"service": "worker", "framework": "node", "profiles": ["production"],
                                    "unknown": False, "sources": []}},
                     "unapplied_profile_services": ["unused"]}
        gateway = {"name": "edge", "kind": "nginx", "env": "staging", "files": ["infra/edge.conf"]}
        flow = {"routing": {"source": "request", "declaration": {"file": "scan request", "gateways": [
            {**gateway, "hosts": ["edge.example"], "role": "edge"}]}}}
        for table, document in [("code_inventory", inventory), ("code_flow", flow)]:
            conn.execute(f"""INSERT INTO staging.{table}(id,job_id,source_ref,status,payload,scan_id,scan_status)
                         VALUES (%s,%s,'{{}}','scanned',%s,%s,'partial')""",
                         (uuid4(), configured["job_id"], Jsonb(document), configured["scan_id"]))
        response = client.get(detail_url)
        assert response.status_code == 200, response.text
        detail = response.json()
        assert detail["repo"]["commit"] == commit and detail["scan_status"] == "partial"
        assert detail["routing_source"] == "request" and detail["unapplied_profile_services"] == ["unused"]
        profile, = detail["profile_results"]
        assert profile["service"] == "orders" and profile["profiles"] == ["group", "metrics", "prod"]
        assert detail["routing_gateways"] == [gateway]
    finally:
        for job in jobs:
            for table in ("code_flow", "code_inventory"):
                conn.execute(f"DELETE FROM staging.{table} WHERE job_id = %s", (job["job_id"],))
            conn.execute("DELETE FROM ops.jobs WHERE id = %s", (job["job_id"],))


@pytest.mark.parametrize("token,expected", [("", 6), ("test-token", 11)])
def test_profile_preview_reads_application_configs_first_and_caps_anonymous_reads(monkeypatch, token, expected):
    from sade_backend import code_sources

    root = "src/main/resources/"
    bodies = {root + "a/messages.properties": b"label=ignore",
              root + "application.properties": b"spring.application.name=orders",
              **{root + f"application-env{i}.yml": b"enabled: true" for i in range(10)}}
    entries = [{"path": path, "size": len(data), "sha": f"{i:040x}"} for i, (path, data) in enumerate(bodies.items())]
    by_sha = {e["sha"]: e["path"] for e in entries}
    reads = []
    def blob(api, token, path, **kwargs):
        name = by_sha[path.rsplit("/", 1)[1]]
        reads.append(name)
        return {"encoding": "base64", "content": base64.b64encode(bodies[name]).decode()}
    monkeypatch.setattr(code_sources, "_preview_tree", lambda *_: ("api", token, "a"*40, entries, False))
    monkeypatch.setattr(code_sources, "_github_get", blob)
    result = code_sources.preview_profiles(uuid4(), code_sources.ProfilePreviewInput(repo="owner/repo", branch="main"))
    assert reads[0] == root + "application.properties"
    assert len(reads) == expected and root + "a/messages.properties" not in reads
    assert result["partial"] == (not token)
    assert len(result["services"][0]["profiles"]) == 10


def test_preview_follows_nested_classpath_imports_without_fetching_unrelated_resources(monkeypatch):
    from sade_backend import code_sources

    root = "src/main/resources/"
    bodies = {"application.yml": b"spring.config.import: classpath:conf/first.yml",
              "conf/first.yml": b"spring.config.import: second.yml",
              "conf/second.yml": b"spring.profiles.active: blue",
              "messages.properties": b"msg=ignore"}
    entries = [{"path": root + path, "size": len(data), "sha": f"{i:040x}"} for i, (path, data) in enumerate(bodies.items())]
    reads = []
    def blob(api, token, path, **kwargs):
        name = list(bodies)[int(path.rsplit("/", 1)[1], 16)]
        reads.append(name)
        return {"encoding": "base64", "content": base64.b64encode(bodies[name]).decode()}
    monkeypatch.setattr(code_sources, "_preview_tree", lambda *_: ("api", "", "b"*40, entries, False))
    monkeypatch.setattr(code_sources, "_github_get", blob)
    result = code_sources.preview_profiles(uuid4(), code_sources.ProfilePreviewInput(repo="owner/repo", branch="main"))
    assert reads == ["application.yml", "conf/first.yml", "conf/second.yml"]
    assert not result["partial"]
    assert result["services"][0]["profiles"] == [{"name":"blue", "sources":[root+"conf/second.yml"]}]
