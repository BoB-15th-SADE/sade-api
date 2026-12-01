"""Code uploaded from a computer: a zip is kept as it is, a folder's files are packed into one, a path that leaves the
folder or an oversized upload is refused, and the scan job names the upload."""
import io
import zipfile
from contextlib import contextmanager

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sade_backend import code_sources


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("SADE_CODE_UPLOAD_DIR", str(tmp_path))
    queued = []

    class Conn:
        @contextmanager
        def transaction(self):
            yield

    @contextmanager
    def connect():
        yield Conn()

    monkeypatch.setattr(code_sources.db, "connect", connect)
    monkeypatch.setattr(code_sources.jobs, "enqueue",
                        lambda conn, kind, payload, **kw: queued.append((kind, payload)) or "job-1")
    app = FastAPI()
    app.include_router(code_sources.router)
    return TestClient(app), queued, tmp_path


def _zip_bytes(entries: dict[str, bytes]) -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        for name, body in entries.items():
            archive.writestr(name, body)
    return data.getvalue()


def test_a_zip_upload_is_kept_and_queued_as_a_scan_with_no_connection(client):
    http, queued, folder = client
    response = http.post("/api/v1/sources/code/uploads", data={"name": "shop"},
                         files=[("files", ("shop.zip", _zip_bytes({"shop/A.java": b"class A {}"}), "application/zip"))])
    assert response.status_code == 202
    (kind, payload), = queued
    assert kind == "code_scan" and payload["source_id"] == "upload" and payload["repo"] == "upload/shop"
    assert payload["branch"] is None and (folder / f"{payload['upload_id']}.zip").is_file()


def test_a_folder_upload_is_packed_with_its_paths(client):
    http, queued, folder = client
    response = http.post("/api/v1/sources/code/uploads", data={"name": "app"}, files=[
        ("files", ("app/src/main/java/A.java", b"class A {}", "text/plain")),
        ("files", ("app/pom.xml", b"<project/>", "text/xml"))])
    assert response.status_code == 202
    with zipfile.ZipFile(folder / f"{queued[0][1]['upload_id']}.zip") as archive:
        assert sorted(archive.namelist()) == ["app/pom.xml", "app/src/main/java/A.java"]


@pytest.mark.parametrize("path", ["../escape.java", "/etc/passwd", "C:/x.java", "a/../../b.java"])
def test_a_path_outside_the_folder_is_refused_and_nothing_is_kept(client, path):
    http, queued, folder = client
    response = http.post("/api/v1/sources/code/uploads", data={"name": "x"},
                         files=[("files", (path, b"x", "text/plain")), ("files", ("ok.java", b"x", "text/plain"))])
    assert response.status_code == 422 and not queued and not list(folder.iterdir())


def test_an_upload_over_the_limit_or_not_a_zip_is_refused(client, monkeypatch):
    http, queued, folder = client
    monkeypatch.setenv("SADE_CODE_UPLOAD_MAX_BYTES", "10")
    big = http.post("/api/v1/sources/code/uploads", data={"name": "x"}, files=[("files", ("src/a.java", b"x" * 50, "text/plain"))])
    assert big.status_code == 413
    monkeypatch.delenv("SADE_CODE_UPLOAD_MAX_BYTES")
    fake = http.post("/api/v1/sources/code/uploads", data={"name": "x"}, files=[("files", ("a.zip", b"not a zip", "application/zip"))])
    assert fake.status_code == 422
    bad_name = http.post("/api/v1/sources/code/uploads", data={"name": "../x"}, files=[("files", ("a.java", b"x", "text/plain"))])
    assert bad_name.status_code == 422
    assert not queued and not list(folder.iterdir())


def test_loose_non_zip_is_refused_but_a_single_file_inside_a_folder_is_preserved(client):
    http, queued, folder = client
    for name in ("project.zip.txt", "Dockerfile"):
        response = http.post("/api/v1/sources/code/uploads", data={"name": "app"},
                             files={"files": (name, b"example", "application/zip")})
        assert response.status_code == 422 and not queued
    for path in ("app/Dockerfile", "app/inner.zip"):
        response = http.post("/api/v1/sources/code/uploads", data={"name": "app"},
                             files={"files": (path, b"example")})
        assert response.status_code == 202
        with zipfile.ZipFile(folder / f"{queued[-1][1]['upload_id']}.zip") as archive:
            assert archive.namelist() == [path]
