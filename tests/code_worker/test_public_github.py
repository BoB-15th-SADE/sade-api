import httpx
from fastapi import HTTPException
from uuid import uuid4

from sade_backend import code_sources
from sade_code_worker.github_source_reader import GitHubSourceReader
from sade_common.secrets import github_api_url


def test_github_api_urls_for_three_environments():
    assert github_api_url("https://github.com") == "https://api.github.com"
    assert github_api_url("https://github.com/BoB-15th-SADE") == "https://api.github.com"
    assert github_api_url("https://company.ghe.com") == "https://api.company.ghe.com"
    assert github_api_url("https://git.company.com") == "https://git.company.com/api/v3"
    for invalid in ("https://github.com/acme/repo", "https://company.ghe.com/acme"):
        try:
            github_api_url(invalid)
        except ValueError:
            pass
        else:
            raise AssertionError(f"accepted a repository or Enterprise path: {invalid}")


def test_anonymous_requests_omit_authorization(monkeypatch):
    calls = []

    def respond(request):
        calls.append(request)
        if request.url.path.endswith("/repos/acme/app/git/commits/" + "a" * 40):
            return httpx.Response(200, json={"tree": {"sha": "b" * 40}})
        if request.url.path.endswith("/repos/acme/app/git/trees/" + "b" * 40):
            return httpx.Response(200, json={"tree": [], "truncated": False})
        return httpx.Response(200, json={"resources": {}})

    client = httpx.Client(transport=httpx.MockTransport(respond))
    reader_client = httpx.Client(transport=httpx.MockTransport(respond))
    monkeypatch.setattr(code_sources.httpx, "Client", lambda **kwargs: client)
    assert code_sources._github_get("https://api.github.com", "", "/rate_limit") == {"resources": {}}
    reader = GitHubSourceReader("https://api.company.ghe.com", "", client=reader_client)
    snapshot = reader.read("acme/app", "a" * 40)
    assert snapshot.url == "https://company.ghe.com/acme/app"
    assert all("authorization" not in call.headers for call in calls)


def test_enterprise_connection_requires_token(monkeypatch):
    monkeypatch.setattr(code_sources, "_github_get", lambda *args, **kwargs: None)
    try:
        code_sources.create_connection(code_sources.ConnectionInput(base_url="https://company.ghe.com"))
    except HTTPException as exc:
        assert exc.status_code == 422
    else:
        raise AssertionError("anonymous Enterprise connection was accepted")


def test_github_connection_requires_organization(monkeypatch):
    def unexpected_github_call(*args, **kwargs):
        raise AssertionError("GitHub API called")

    monkeypatch.setattr(code_sources, "_github_get", unexpected_github_call)
    for base_url in ("https://github.com", "https://api.github.com"):
        try:
            code_sources.create_connection(code_sources.ConnectionInput(base_url=base_url, token="test-token"))
        except HTTPException as exc:
            assert exc.status_code == 422
        else:
            raise AssertionError(f"connection without organization was accepted: {base_url}")


def test_anonymous_repo_lookup_accepts_only_public(monkeypatch):
    class Connection:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def execute(self, *args):
            return self

        def fetchone(self):
            return ("https://github.com", b"ciphertext")

    monkeypatch.setattr(code_sources.db, "connect", Connection)
    monkeypatch.setattr(code_sources, "decrypt", lambda _: "")
    calls = []

    def github_get(api_base, token, path, params=None):
        calls.append(path)
        if path.endswith("/branches"):
            return [{"name": "main"}]
        return {"full_name": "acme/app", "default_branch": "main", "private": False}

    monkeypatch.setattr(code_sources, "_github_get", github_get)
    result = code_sources.list_repos(uuid4(), repo="acme/app")
    assert result["items"][0]["branches"] == ["main"]
    assert result["items"][0]["private"] is False
    assert calls == ["/repos/acme/app", "/repos/acme/app/branches"]
    monkeypatch.setattr(code_sources, "_github_get", lambda *args, **kwargs: {"private": True})
    try:
        code_sources.list_repos(uuid4(), repo="acme/app")
    except HTTPException as exc:
        assert exc.status_code == 400
    else:
        raise AssertionError("private repository was accepted")


def test_organization_url_lists_only_its_public_repositories(monkeypatch):
    class Connection:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def execute(self, *args):
            return self

        def fetchone(self):
            return ("https://github.com/BoB-15th-SADE", b"ciphertext")

    monkeypatch.setattr(code_sources.db, "connect", Connection)
    monkeypatch.setattr(code_sources, "decrypt", lambda _: "")
    calls = []

    def github_get(api_base, token, path, params=None, *, allow_404=False):
        calls.append((path, params))
        if path == "/orgs/BoB-15th-SADE":
            assert allow_404
            return {"login": "BoB-15th-SADE"}
        if path.endswith("/branches"):
            return [{"name": "main"}]
        return [{"full_name": "BoB-15th-SADE/sade-api", "default_branch": "main", "private": False}]

    monkeypatch.setattr(code_sources, "_github_get", github_get)
    result = code_sources.list_repos(uuid4(), limit=50)
    assert result["items"][0]["name"] == "BoB-15th-SADE/sade-api"
    assert result["items"][0]["private"] is False
    assert calls[0] == ("/orgs/BoB-15th-SADE", None)
    assert calls[1] == ("/orgs/BoB-15th-SADE/repos", {"per_page": 50, "page": 1, "sort": "updated", "type": "public"})


def test_authenticated_organization_preserves_private_visibility(monkeypatch):
    class Connection:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def execute(self, *args):
            return self

        def fetchone(self):
            return ("https://github.com/acme", b"ciphertext")

    monkeypatch.setattr(code_sources.db, "connect", Connection)
    monkeypatch.setattr(code_sources, "decrypt", lambda _: "test-token")

    def github_get(api_base, token, path, params=None, *, allow_404=False):
        if path == "/orgs/acme":
            assert allow_404
            return {"login": "acme"}
        if path == "/orgs/acme/repos":
            assert params["type"] == "all"
            return [
                {"full_name": "acme/public", "default_branch": "main", "private": False},
                {"full_name": "acme/private", "default_branch": "main", "private": True},
            ]
        return [{"name": "main"}]

    monkeypatch.setattr(code_sources, "_github_get", github_get)
    result = code_sources.list_repos(uuid4(), limit=50)
    assert [(item["name"], item["private"]) for item in result["items"]] == [
        ("acme/public", False), ("acme/private", True),
    ]


def _user_connection(monkeypatch, token: str, login: str):
    """A connection to https://github.com/jane with `token`, whose account is `login`. Returns the GitHub calls made."""
    class Connection:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def execute(self, *args):
            return self

        def fetchone(self):
            return ("https://github.com/jane", b"ciphertext")

    monkeypatch.setattr(code_sources.db, "connect", Connection)
    monkeypatch.setattr(code_sources, "decrypt", lambda _: token)
    calls = []

    def github_get(api_base, token, path, params=None, *, allow_404=False):
        calls.append((path, params))
        if path == "/orgs/jane":
            return None
        if path == "/users/jane":
            return {"login": "jane", "type": "User"}
        if path == "/user":
            return {"login": login}
        if path == "/user/repos":
            return [{"full_name": "jane/public", "default_branch": "main", "private": False},
                    {"full_name": "jane/secret", "default_branch": "main", "private": True}]
        if path == "/users/jane/repos":
            return [{"full_name": "jane/public", "default_branch": "main", "private": False}]
        return [{"name": "main"}]

    monkeypatch.setattr(code_sources, "_github_get", github_get)
    return calls


def test_a_personal_account_with_its_own_token_lists_its_private_repositories(monkeypatch):
    calls = _user_connection(monkeypatch, "test-token", login="Jane")
    result = code_sources.list_repos(uuid4(), limit=50)
    assert [(item["name"], item["private"]) for item in result["items"]] == [("jane/public", False), ("jane/secret", True)]
    assert ("/user/repos", {"per_page": 50, "page": 1, "sort": "updated", "affiliation": "owner", "visibility": "all"}) in calls


def test_another_persons_account_lists_only_public_repositories(monkeypatch):
    calls = _user_connection(monkeypatch, "test-token", login="someone-else")
    result = code_sources.list_repos(uuid4(), limit=50)
    assert [item["name"] for item in result["items"]] == ["jane/public"]
    assert not any(path == "/user/repos" for path, _ in calls)
