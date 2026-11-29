"""Code scan request inputs (profiles, routing YAML, commit) are checked before anything is queued; routing preview."""
from uuid import uuid4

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
    from contextlib import nullcontext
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
