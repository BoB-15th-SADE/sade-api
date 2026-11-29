import base64
import io
import tarfile

import httpx

from sade_code_worker.github_source_reader import GitHubSourceReader


def test_public_reader_uses_one_commit_archive_instead_of_per_file_blobs():
    contents = {"src/main/java/A.java": b"class A {}\n", "src/main/java/B.java": b"class B {}\n",
                "compose.yaml": b"services:\n  app:\n    env_file: config/runtime\n",
                "config/runtime": b"NAME=app\n"}
    archive_bytes = io.BytesIO()
    with tarfile.open(fileobj=archive_bytes, mode="w:gz") as archive:
        for path, data in contents.items():
            member = tarfile.TarInfo("acme-shop-commit/" + path)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    calls = []

    def respond(request):
        calls.append((request.url.host, request.url.path))
        assert "authorization" not in request.headers
        if request.url.host == "api.github.com":
            assert request.url.path.endswith("/tarball/" + "a" * 40)
            return httpx.Response(302, headers={"Location": "https://codeload.github.com/acme/shop/archive.tar.gz"})
        assert request.url.host == "codeload.github.com"
        return httpx.Response(200, content=archive_bytes.getvalue())

    reader = GitHubSourceReader("https://api.github.com", "", client=httpx.Client(transport=httpx.MockTransport(respond)))
    progress = []
    snapshot = reader.read("acme/shop", "a" * 40, on_progress=progress.append)
    assert snapshot.files == {path: data.decode() for path, data in contents.items()}
    assert len(calls) == 2
    assert progress == sorted(progress) and progress[-1] == 1.0
    assert len(progress) > 2


def test_public_reader_refuses_archive_redirect_to_another_host():
    calls = []

    def respond(request):
        calls.append(request.url.host)
        if request.url.path.endswith("/tarball/" + "a" * 40):
            return httpx.Response(302, headers={"Location": "https://untrusted.example/acme/shop/archive.tar.gz"})
        if "/git/commits/" in request.url.path:
            return httpx.Response(200, json={"tree": {"sha": "t" * 40}})
        if "/git/trees/" in request.url.path:
            return httpx.Response(200, json={"truncated": False, "tree": []})
        raise AssertionError(request.url)

    reader = GitHubSourceReader("https://api.github.com", "", client=httpx.Client(transport=httpx.MockTransport(respond)))
    assert reader.read("acme/shop", "a" * 40).files == {}
    assert "untrusted.example" not in calls


def test_reader_pins_commit_and_reads_selected_blobs_only():
    calls = []

    def respond(request):
        calls.append(request.url.path)
        assert request.headers["authorization"] == "Bearer test-token"
        path = request.url.path
        if path.endswith("/commits/dev-v2"):
            return httpx.Response(200, json={"sha": "a" * 40})
        if path.endswith("/git/commits/" + "a" * 40):
            return httpx.Response(200, json={"tree": {"sha": "t" * 40}})
        if path.endswith("/git/trees/" + "t" * 40):
            return httpx.Response(200, json={"truncated": False, "tree": [
                {"path": "src/main/java/A.java", "type": "blob", "sha": "1" * 40, "size": 9},
                {"path": "target/A.class", "type": "blob", "sha": "2" * 40, "size": 9},
            ]})
        if path.endswith("/git/blobs/" + "1" * 40):
            return httpx.Response(200, json={"encoding": "base64", "content": base64.b64encode(b"class A {}\n").decode()})
        raise AssertionError(path)

    client = httpx.Client(transport=httpx.MockTransport(respond))
    reader = GitHubSourceReader("https://api.github.com", "test-token", client=client)
    sha = reader.resolve_branch("acme/shop", "dev-v2")
    progress = []
    snapshot = reader.read("acme/shop", sha, on_progress=progress.append)

    assert sha == "a" * 40
    assert snapshot.files == {"src/main/java/A.java": "class A {}\n"}
    assert snapshot.blob_shas["src/main/java/A.java"] == "1" * 40
    assert not any("target" in path for path in calls)
    assert progress == sorted(progress) and progress[-1] == 1.0


def test_enterprise_repo_url_excludes_api_path():
    def respond(request):
        if "/git/commits/" in request.url.path:
            return httpx.Response(200, json={"tree": {"sha": "t" * 40}})
        if "/git/trees/" in request.url.path:
            return httpx.Response(200, json={"truncated": False, "tree": []})
        raise AssertionError(request.url.path)

    reader = GitHubSourceReader("https://git.example.com/api/v3", "token",
        client=httpx.Client(transport=httpx.MockTransport(respond)))
    snapshot = reader.read("acme/shop", "a" * 40)
    assert snapshot.url == "https://git.example.com/acme/shop"


def test_truncated_tree_is_not_treated_as_complete():
    def respond(request):
        path = request.url.path
        if "/git/commits/" in path:
            return httpx.Response(200, json={"tree": {"sha": "t" * 40}})
        if "/git/trees/" in path:
            return httpx.Response(200, json={"truncated": True, "tree": []})
        raise AssertionError(path)

    reader = GitHubSourceReader("https://api.github.com", "token", client=httpx.Client(transport=httpx.MockTransport(respond)))
    snapshot = reader.read("acme/shop", "a" * 40)
    assert snapshot.issues[0]["code"] == "GITHUB_TREE_TRUNCATED"


def test_truncated_recursive_tree_falls_back_to_subtrees():
    def respond(request):
        path = request.url.path
        if "/git/commits/" in path:
            return httpx.Response(200, json={"tree": {"sha": "t" * 40}})
        if "/git/trees/" + "t" * 40 in path:
            if request.url.params.get("recursive"):
                return httpx.Response(200, json={"truncated": True, "tree": []})
            return httpx.Response(200, json={"truncated": False, "tree": [
                {"path": "src", "type": "tree", "sha": "s" * 40}]})
        if "/git/trees/" + "s" * 40 in path:
            return httpx.Response(200, json={"truncated": False, "tree": [
                {"path": "main", "type": "tree", "sha": "m" * 40}]})
        if "/git/trees/" + "m" * 40 in path:
            return httpx.Response(200, json={"truncated": False, "tree": [
                {"path": "java", "type": "tree", "sha": "j" * 40}]})
        if "/git/trees/" + "j" * 40 in path:
            return httpx.Response(200, json={"truncated": False, "tree": [
                {"path": "A.java", "type": "blob", "sha": "1" * 40, "size": 9}]})
        if "/git/blobs/" + "1" * 40 in path:
            return httpx.Response(200, json={"encoding": "base64",
                "content": base64.b64encode(b"class A {}").decode()})
        raise AssertionError(path)

    reader = GitHubSourceReader("https://api.github.com", "token", client=httpx.Client(transport=httpx.MockTransport(respond)))
    snapshot = reader.read("acme/shop", "a" * 40)
    assert snapshot.files == {"src/main/java/A.java": "class A {}"}
    assert snapshot.issues == []


def test_reader_follows_explicit_compose_env_file_without_extension():
    def respond(request):
        path = request.url.path
        if "/git/commits/" in path:
            return httpx.Response(200, json={"tree": {"sha": "t" * 40}})
        if "/git/trees/" in path:
            return httpx.Response(200, json={"truncated": False, "tree": [
                {"path": "compose.yaml", "type": "blob", "sha": "1" * 40, "size": 40},
                {"path": "config/runtime", "type": "blob", "sha": "2" * 40, "size": 10},
            ]})
        if path.endswith("/git/blobs/" + "1" * 40):
            raw = b"services:\n  app:\n    env_file: config/runtime\n"
            return httpx.Response(200, json={"encoding": "base64", "content": base64.b64encode(raw).decode()})
        if path.endswith("/git/blobs/" + "2" * 40):
            return httpx.Response(200, json={"encoding": "base64", "content": base64.b64encode(b"NAME=app\n").decode()})
        raise AssertionError(path)

    reader = GitHubSourceReader("https://api.github.com", "token", client=httpx.Client(transport=httpx.MockTransport(respond)))
    snapshot = reader.read("acme/shop", "a" * 40)
    assert snapshot.files["config/runtime"] == "NAME=app\n"
    assert snapshot.blob_shas["config/runtime"] == "2" * 40


def test_reader_keeps_codeowners_outside_scan_root():
    def respond(request):
        path = request.url.path
        if "/git/commits/" in path:
            return httpx.Response(200, json={"tree": {"sha": "t" * 40}})
        if "/git/trees/" in path:
            return httpx.Response(200, json={"truncated": False, "tree": [
                {"path": ".github/CODEOWNERS", "type": "blob", "sha": "1" * 40, "size": 20},
                {"path": "app/src/main/java/A.java", "type": "blob", "sha": "2" * 40, "size": 11},
            ]})
        if path.endswith("/git/blobs/" + "1" * 40):
            return httpx.Response(200, json={"encoding": "base64",
                "content": base64.b64encode(b"*.java @team\n").decode()})
        if path.endswith("/git/blobs/" + "2" * 40):
            return httpx.Response(200, json={"encoding": "base64",
                "content": base64.b64encode(b"class A {}\n").decode()})
        raise AssertionError(path)

    reader = GitHubSourceReader("https://api.github.com", "token",
        client=httpx.Client(transport=httpx.MockTransport(respond)))
    snapshot = reader.read("acme/shop", "a" * 40, "app")
    assert snapshot.files[".github/CODEOWNERS"] == "*.java @team\n"


def test_reader_lists_pinned_file_commits_and_reads_parent_content():
    calls = []

    def respond(request):
        calls.append(request.url)
        if request.url.path.endswith("/commits"):
            assert request.url.params["sha"] == "b" * 40
            assert request.url.params["path"] == "app/src/main/java/A.java"
            return httpx.Response(200, json=[{"sha": "b" * 40, "parents": [{"sha": "a" * 40}]}])
        if request.url.path.endswith("/commits/" + "b" * 40):
            return httpx.Response(200, json={"files": [
                {"filename": "app/src/main/java/A.java", "status": "renamed"}]})
        if request.url.path.endswith("/contents/app/src/main/java/A.java"):
            assert request.url.params["ref"] == "a" * 40
            return httpx.Response(200, json={"encoding": "base64",
                "content": base64.encodebytes(b"class A {}\n").decode()})
        raise AssertionError(request.url)

    reader = GitHubSourceReader("https://api.github.com", "token",
        client=httpx.Client(transport=httpx.MockTransport(respond)))
    commits, complete = reader.list_file_commits("acme/shop", "b" * 40, "app/src/main/java/A.java")
    assert complete and commits[0]["sha"] == "b" * 40
    assert reader.read_file_at_commit("acme/shop", "app/src/main/java/A.java", "a" * 40) == "class A {}\n"
    assert reader.file_status_at_commit("acme/shop", "app/src/main/java/A.java", "b" * 40) == "renamed"


def _declared_tree_reader(blobs):
    def respond(request):
        path = request.url.path
        if "/git/commits/" in path:
            return httpx.Response(200, json={"tree": {"sha": "t" * 40}})
        if "/git/trees/" in path:
            return httpx.Response(200, json={"truncated": False, "tree": [
                {"path": name, "type": "blob", "sha": sha, "size": len(text)} for name, (sha, text) in blobs.items()]})
        for sha, text in blobs.values():
            if path.endswith("/git/blobs/" + sha):
                return httpx.Response(200, json={"encoding": "base64", "content": base64.b64encode(text).decode()})
        raise AssertionError(path)
    return GitHubSourceReader("https://api.github.com", "token", client=httpx.Client(transport=httpx.MockTransport(respond)))


def test_reader_reads_files_a_routing_declaration_names_whatever_their_names():
    blobs = {"infra/gateway/edge.cfg": ("1" * 40, b"location / {}\n"), "infra/gateway/notes.txt": ("2" * 40, b"x\n"),
             "app/src/main/java/A.java": ("3" * 40, b"class A {}\n")}
    reader = _declared_tree_reader(blobs)
    declaration = "gateways:\n  - name: edge\n    kind: nginx\n    files: [infra/gateway/*.cfg]\n"
    snapshot = reader.read("acme/shop", "a" * 40, "app", declaration=declaration)
    assert set(snapshot.files) == {"infra/gateway/edge.cfg", "app/src/main/java/A.java"}
    assert set(reader.read("acme/shop", "a" * 40, "app").files) == {"app/src/main/java/A.java"}


def test_reader_follows_the_repository_sade_routing_yml_from_outside_the_scan_root():
    blobs = {"sade-routing.yml": ("1" * 40, b"gateways:\n  - name: edge\n    kind: nginx\n    files: [infra/*.cfg]\n"),
             "infra/edge.cfg": ("2" * 40, b"location / {}\n"), "app/src/main/java/A.java": ("3" * 40, b"class A {}\n")}
    snapshot = _declared_tree_reader(blobs).read("acme/shop", "a" * 40, "app")
    assert set(snapshot.files) == set(blobs)


def test_an_oversized_file_is_skipped_and_reading_goes_on():
    contents = {"docs/openapi.json": b"{" + b" " * 3000 + b"}",
                "src/main/java/A.java": b"class A {}\n",
                "src/main/resources/application.yml": b"spring:\n  application:\n    name: shop\n"}
    archive_bytes = io.BytesIO()
    with tarfile.open(fileobj=archive_bytes, mode="w:gz") as archive:
        for path, data in contents.items():
            member = tarfile.TarInfo("acme-shop-commit/" + path)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))

    def respond(request):
        if request.url.host == "api.github.com":
            return httpx.Response(302, headers={"Location": "https://codeload.github.com/acme/shop/archive.tar.gz"})
        return httpx.Response(200, content=archive_bytes.getvalue())

    reader = GitHubSourceReader("https://api.github.com", "", max_bytes=1000,
                                client=httpx.Client(transport=httpx.MockTransport(respond)))
    snapshot = reader.read("acme/shop", "a" * 40)
    assert set(snapshot.files) == {"src/main/java/A.java", "src/main/resources/application.yml"}
    assert [issue["code"] for issue in snapshot.issues] == ["SOURCE_LIMIT"]
