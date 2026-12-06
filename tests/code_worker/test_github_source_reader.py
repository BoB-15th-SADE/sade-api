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
    reader = GitHubSourceReader("https://api.github.com", "test-token", archive=False, client=client)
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

    reader = GitHubSourceReader("https://api.github.com", "token", archive=False, client=httpx.Client(transport=httpx.MockTransport(respond)))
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

    reader = GitHubSourceReader("https://api.github.com", "token", archive=False, client=httpx.Client(transport=httpx.MockTransport(respond)))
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

    reader = GitHubSourceReader("https://api.github.com", "token", archive=False, client=httpx.Client(transport=httpx.MockTransport(respond)))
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

    reader = GitHubSourceReader("https://api.github.com", "token", archive=False,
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

    reader = GitHubSourceReader("https://api.github.com", "token", archive=False,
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
    return GitHubSourceReader("https://api.github.com", "token", archive=False, client=httpx.Client(transport=httpx.MockTransport(respond)))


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


def test_the_repository_s_own_sade_config_files_are_never_read():
    """.sade-config/ holds the external configuration repository's files: one of the application's own would pass for it."""
    declaration = "gateways:\n  - name: edge\n    kind: nginx\n    files: ['.sade-config/*', 'infra/*.cfg']\n"
    blobs = {".sade-config/application.yml": ("1" * 40, b"server:\n  port: 1\n"), "infra/edge.cfg": ("2" * 40, b"location / {}\n")}
    snapshot = _declared_tree_reader(blobs).read("acme/shop", "a" * 40, declaration=declaration)
    assert set(snapshot.files) == {"infra/edge.cfg"}
    archive_bytes = io.BytesIO()
    with tarfile.open(fileobj=archive_bytes, mode="w:gz") as archive:
        for path, (_, data) in blobs.items():
            member = tarfile.TarInfo("acme-shop-commit/" + path)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    public = GitHubSourceReader("https://api.github.com", "", client=httpx.Client(transport=httpx.MockTransport(
        lambda request: httpx.Response(302, headers={"Location": "https://codeload.github.com/acme/shop/archive.tar.gz"})
        if request.url.host == "api.github.com" else httpx.Response(200, content=archive_bytes.getvalue()))))
    assert set(public.read("acme/shop", "a" * 40, declaration=declaration).files) == {"infra/edge.cfg"}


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


def test_a_kotlin_gateway_is_read_by_the_default_scan_and_gives_the_rules_a_declaration_gives():
    """Spring Cloud Gateway written in Kotlin (RouteLocatorBuilder): the default scan reads it, and its rules are the
    ones a sade-routing.yml naming the file gives. A Java gateway stays as it was."""
    from sade_code_worker.scan.routing.gateway_routes import extract_route_map
    from sade_code_worker.scan.spring_boot.gateway_dsl import read_gateway_routes
    kotlin = (b"package gw\nimport org.springframework.cloud.gateway.route.RouteLocator\n"
              b"import org.springframework.cloud.gateway.route.builder.RouteLocatorBuilder\n"
              b"class Routes {\n  fun routes(b: RouteLocatorBuilder): RouteLocator = b.routes()\n"
              b"    .route(\"orders\") { r -> r.path(\"/orders/**\").uri(\"http://order-service:8080\") }\n    .build()\n}\n")
    java = (b"package gw;\nclass JavaRoutes {\n  RouteLocator routes(RouteLocatorBuilder b) {\n"
            b"    return b.routes().route(\"pay\", r -> r.path(\"/pay/**\").uri(\"http://pay-service:8080\")).build();\n  }\n}\n")
    contents = {"gateway/pom.xml": b"<project><artifactId>gateway</artifactId></project>",
                "gateway/src/main/kotlin/gw/Routes.kt": kotlin, "gateway/src/main/java/gw/JavaRoutes.java": java}

    def snapshot(files):
        archive_bytes = io.BytesIO()
        with tarfile.open(fileobj=archive_bytes, mode="w:gz") as archive:
            for path, data in files.items():
                member = tarfile.TarInfo("acme-shop-commit/" + path)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))

        def respond(request):
            if request.url.host == "api.github.com":
                return httpx.Response(302, headers={"Location": "https://codeload.github.com/acme/shop/archive.tar.gz"})
            return httpx.Response(200, content=archive_bytes.getvalue())

        reader = GitHubSourceReader("https://api.github.com", "", client=httpx.Client(transport=httpx.MockTransport(respond)))
        return reader.read("acme/shop", "a" * 40)

    def rules(files):
        return sorted((r["from_service"], r["target_service"], r["match"].get("segment_prefix") or r["match"].get("prefix"))
                      for r in extract_route_map(files, {"operations": []}, code_routes=read_gateway_routes)["rules"])

    default = snapshot(contents)
    assert "gateway/src/main/kotlin/gw/Routes.kt" in default.files
    declared = snapshot({**contents, "sade-routing.yml": (
        b"version: 1\ngateways:\n  - name: gateway\n    kind: spring-cloud-gateway\n    files: [gateway/src/main/kotlin/gw/Routes.kt]\n")})
    assert rules(default.files) == rules(declared.files)
    assert ("gateway", "order-service", "/orders") in rules(default.files)
    assert ("gateway", "pay-service", "/pay") in rules(default.files)               # the Java gateway as before


def test_only_reads_just_the_paths_it_accepts():
    """A configuration repository: yml / yaml / properties only, nothing a scan would read besides (Java, Node, compose)."""
    contents = {"config/order-service.yml": b"server:\n  port: 1\n", "config/app.properties": b"a=1\n",
                "config/Readme.md": b"x", "src/main/java/A.java": b"class A {}\n",
                "package.json": b"{\"name\": \"x\", \"dependencies\": {\"express\": \"4\"}}", "compose.yaml": b"services: {}\n"}
    archive_bytes = io.BytesIO()
    with tarfile.open(fileobj=archive_bytes, mode="w:gz") as archive:
        for path, data in contents.items():
            member = tarfile.TarInfo("acme-config-commit/" + path)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))

    def respond(request):
        if request.url.host == "api.github.com":
            return httpx.Response(302, headers={"Location": "https://codeload.github.com/acme/config/archive.tar.gz"})
        return httpx.Response(200, content=archive_bytes.getvalue())

    reader = GitHubSourceReader("https://api.github.com", "", client=httpx.Client(transport=httpx.MockTransport(respond)))
    snapshot = reader.read("acme/config", "a" * 40, "config",
                           only=lambda path: path.startswith("config/") and path.endswith((".yml", ".yaml", ".properties")))
    assert sorted(snapshot.files) == ["config/app.properties", "config/order-service.yml"]
    assert not snapshot.node_paths


def _tarball(contents: dict[str, bytes], top: str = "acme-shop-commit") -> bytes:
    archive_bytes = io.BytesIO()
    with tarfile.open(fileobj=archive_bytes, mode="w:gz") as archive:
        for path, data in contents.items():
            member = tarfile.TarInfo(f"{top}/{path}")
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return archive_bytes.getvalue()


def test_a_token_reader_also_reads_one_commit_archive_and_sends_the_token_only_to_the_api():
    contents = {"src/main/java/A.java": b"class A {}\n", "src/main/java/B.java": b"class B {}\n"}
    calls = []

    def respond(request):
        calls.append((request.url.host, request.headers.get("authorization")))
        if request.url.host == "api.github.com":
            assert request.url.path.endswith("/tarball/" + "a" * 40)
            # a private repository: GitHub answers with a short-lived codeload address
            return httpx.Response(302, headers={"Location": "https://codeload.github.com/acme/shop/legacy.tar.gz/a?token=t1"})
        return httpx.Response(200, content=_tarball(contents))

    reader = GitHubSourceReader("https://api.github.com", "secret-token", client=httpx.Client(transport=httpx.MockTransport(respond)))
    counts = []
    snapshot = reader.read("acme/shop", "a" * 40, on_count=lambda identified, read: counts.append((identified, read)))
    assert snapshot.files == {path: data.decode() for path, data in contents.items()}
    assert calls == [("api.github.com", "Bearer secret-token"), ("codeload.github.com", None)]
    assert snapshot.fetch == {"method": "archive", "identified": 2, "read": 2, "unread": 0, "unread_examples": []}
    assert counts[-1] == (2, 2)


def test_an_archive_that_cannot_be_downloaded_is_read_file_by_file():
    def respond(request):
        path = request.url.path
        if path.endswith("/tarball/" + "a" * 40):
            return httpx.Response(404)
        if path.endswith("/git/commits/" + "a" * 40):
            return httpx.Response(200, json={"tree": {"sha": "t" * 40}})
        if path.endswith("/git/trees/" + "t" * 40):
            return httpx.Response(200, json={"truncated": False, "tree": [
                {"path": "src/main/java/A.java", "type": "blob", "sha": "1" * 40, "size": 11}]})
        if path.endswith("/git/blobs/" + "1" * 40):
            return httpx.Response(200, json={"encoding": "base64", "content": base64.b64encode(b"class A {}\n").decode()})
        raise AssertionError(path)

    reader = GitHubSourceReader("https://api.github.com", "token", client=httpx.Client(transport=httpx.MockTransport(respond)))
    snapshot = reader.read("acme/shop", "a" * 40)
    assert snapshot.files == {"src/main/java/A.java": "class A {}\n"}
    assert snapshot.fetch["method"] == "api"


def test_files_past_the_read_limit_are_reported_as_unread(monkeypatch):
    monkeypatch.setenv("SADE_SCAN_MAX_FILES", "2")
    contents = {f"src/main/java/C{i}.java": b"class C {}\n" for i in range(5)}

    def respond(request):
        if request.url.host == "api.github.com":
            return httpx.Response(302, headers={"Location": "https://codeload.github.com/acme/shop/archive.tar.gz"})
        return httpx.Response(200, content=_tarball(contents))

    snapshot = GitHubSourceReader("https://api.github.com", "", client=httpx.Client(transport=httpx.MockTransport(respond))).read("acme/shop", "a" * 40)
    assert len(snapshot.files) == 2
    assert snapshot.fetch["identified"] == 5 and snapshot.fetch["unread"] == 3
    assert snapshot.fetch["unread_examples"] == sorted(set(contents) - set(snapshot.files))
    assert any(issue["code"] == "SOURCE_LIMIT" for issue in snapshot.issues)


def test_reading_limits_and_the_archive_come_from_the_environment(monkeypatch):
    monkeypatch.setenv("SADE_SCAN_MAX_FILES", "7")
    monkeypatch.setenv("SADE_SCAN_MAX_BYTES", "1234")
    monkeypatch.setenv("SADE_SCAN_ARCHIVE", "0")
    reader = GitHubSourceReader("https://api.github.com", "")
    assert (reader.max_files, reader.max_bytes, reader.archive) == (7, 1234, False)
    monkeypatch.delenv("SADE_SCAN_MAX_FILES")
    monkeypatch.setenv("SADE_SCAN_MAX_BYTES", "not-a-number")
    defaults = GitHubSourceReader("https://api.github.com", "")
    assert (defaults.max_files, defaults.max_bytes) == (20_000, 100_000_000)


def test_the_scanned_commit_is_recorded_with_its_time_and_author():
    def respond(request):
        assert request.url.path.endswith("/commits/" + "a" * 40)
        return httpx.Response(200, json={"sha": "a" * 40, "author": {"login": "octo"},
            "commit": {"message": "Fix login\n\nlong body", "author": {"name": "Octo Cat", "date": "2026-11-30T01:00:00Z"},
                       "committer": {"date": "2026-11-30T02:00:00Z"}}})

    info = GitHubSourceReader("https://api.github.com", "t", client=httpx.Client(transport=httpx.MockTransport(respond))).commit_info("acme/shop", "A" * 40)
    assert info == {"sha": "a" * 40, "committed_at": "2026-11-30T02:00:00Z", "author": "octo", "message": "Fix login"}
