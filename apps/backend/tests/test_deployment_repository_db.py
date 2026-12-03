from uuid import uuid4

from cryptography.fernet import Fernet

from sade_backend import code_sources
from sade_common import deployment_sources
from sade_common.secrets import encrypt


def test_configure_a_separate_authenticated_deployment_repository(client, conn, monkeypatch):
    monkeypatch.setenv("SADE_SECRET_KEY", Fernet.generate_key().decode())
    code_id, deploy_id = uuid4(), uuid4()
    for identifier, owner, token in ((code_id, "team", "code-test"), (deploy_id, "operations", "deploy-test")):
        conn.execute("INSERT INTO ops.connection (id, provider, base_url) VALUES (%s, 'github', %s)",
                     (identifier, "https://github.com/" + owner))
        conn.execute("INSERT INTO ops.secrets (connection_id, token_ciphertext) VALUES (%s,%s)",
                     (identifier, encrypt(token)))

    repo_reads = []

    def github_get(base, token, path, params):
        assert base == "https://api.github.com" and params == {"per_page": 1}
        repo_reads.append((token, path))
        return {"artifacts": []}

    monkeypatch.setattr(code_sources, "_github_get", github_get)
    url = f"/api/v1/sources/code/{code_id}/deployment-repository"
    body = {"repo": "Team/Shop", "deployment_source_id": str(deploy_id), "deployment_repo": "Operations/Deploy"}
    try:
        assert client.put(url, json={**body, "deployment_repo": "unregistered/deploy"}).status_code == 422
        repo_reads.clear()
        response = client.put(url, json=body)
        assert response.status_code == 200
        assert repo_reads == [("code-test", "/repos/team/shop/actions/artifacts"),
                              ("deploy-test", "/repos/operations/deploy/actions/artifacts")]
        assert deployment_sources.lookup(conn, code_id, "Team/Shop") == (deploy_id, "operations/deploy")
        assert client.get(url, params={"repo": body["repo"]}).json() == response.json()
        assert client.delete(url, params={"repo": body["repo"]}).status_code == 204
        assert client.get(url, params={"repo": body["repo"]}).json() is None
        assert client.put(url, json=body).status_code == 200
        conn.execute("DELETE FROM ops.connection WHERE id=%s", (deploy_id,))
        assert deployment_sources.lookup(conn, code_id, "team/shop") is None
    finally:
        conn.execute("DELETE FROM ops.connection WHERE id IN (%s,%s)", (code_id, deploy_id))


def test_opt_in_to_deployment_evidence_in_the_source_repository(client, conn, monkeypatch):
    monkeypatch.setenv("SADE_SECRET_KEY", Fernet.generate_key().decode())
    code_id = uuid4()
    conn.execute("INSERT INTO ops.connection (id, provider, base_url) VALUES (%s, 'github', 'https://github.com/team')",
                 (code_id,))
    conn.execute("INSERT INTO ops.secrets (connection_id, token_ciphertext) VALUES (%s,%s)",
                 (code_id, encrypt("code-test")))
    repo_reads = []

    def github_get(base, token, path, params=None):
        assert base == "https://api.github.com"
        assert path == "/repos/team/shop" and params is None
        repo_reads.append((token, path))
        return {"private": True}

    monkeypatch.setattr(code_sources, "_github_get", github_get)
    url = f"/api/v1/sources/code/{code_id}/deployment-repository"
    body = {"repo": "Team/Shop", "deployment_source_id": str(code_id), "deployment_repo": "team/shop"}
    try:
        assert client.put(url, json={**body, "deployment_source_id": str(uuid4())}).status_code == 422
        assert client.get(url, params={"repo": "Team/Shop"}).json() is None
        response = client.put(url, json=body)
        assert response.status_code == 200
        assert repo_reads == [("code-test", "/repos/team/shop")]
        assert deployment_sources.lookup(conn, code_id, "Team/Shop") == (code_id, "team/shop")
        assert client.get(url, params={"repo": "Team/Shop"}).json() == response.json()
        assert client.delete(url, params={"repo": "Team/Shop"}).status_code == 204
        assert deployment_sources.lookup(conn, code_id, "team/shop") is None
    finally:
        conn.execute("DELETE FROM ops.connection WHERE id=%s", (code_id,))
