"""Which folders are FastAPI projects (review of #165): requirements/*.txt, a root requirements-dev.txt next to the
services' own manifests, a Dockerfile that installs fastapi itself; a server started with no manifest found leaves an
issue naming why."""

import pytest

from sade_code_worker import pyrs_sources
from sade_code_worker.scan import scan_snapshot

from .pyrs_fixtures import snapshot

APP = 'from fastapi import FastAPI\napp = FastAPI()\n\n\n@app.get("/ping")\ndef ping():\n    return 1\n'


@pytest.fixture
def on(monkeypatch):
    monkeypatch.setenv("SADE_LANG_PYTHON", "1")
    monkeypatch.setenv("SADE_LANG_RUST", "1")


def _scan(files):
    inventory = scan_snapshot(snapshot(files), "scan-1")["code_inventory.json"]
    apis = {(api["service"]["name"], api["method"], api["path"]) for api in inventory["apis"]}
    issues = [issue for issue in inventory["scan"]["issues"] if issue["code"] == "FASTAPI_MANIFEST_MISSING"]
    return apis, issues


def _read(files):
    """The paths pyrs_sources.plan reads from `files`."""
    seen = []

    def read(path):
        seen.append(path)
        return files.get(path, False)
    pyrs_sources.plan(sorted(files), None, read)
    return set(seen)


def test_a_requirements_folder_names_the_project_of_its_parent(on):
    files = {"api/requirements/base.txt": "fastapi==0.110.0\n", "api/requirements/dev.txt": "-r base.txt\npytest\n",
             "api/app/main.py": APP}
    assert _scan(files) == ({("api", "GET", "/ping")}, [])
    assert "api/app/main.py" in _read(files)


def test_a_root_development_manifest_does_not_swallow_the_services(on):
    files = {"requirements-dev.txt": "fastapi\npytest\nhttpx\n",
             "orders/requirements.txt": "fastapi\n", "orders/main.py": APP,
             "billing/pyproject.toml": '[project]\nname = "billing"\ndependencies = ["fastapi"]\n',
             "billing/main.py": APP}
    apis, issues = _scan(files)
    assert {service for service, _, _ in apis} == {"orders", "billing"}
    assert not issues


def test_a_dockerfile_installing_fastapi_makes_the_project(on):
    files = {"api/Dockerfile": "FROM python:3.12\nRUN pip install --no-cache-dir \\\n    fastapi uvicorn\n"
                               'COPY . .\nCMD ["uvicorn", "main:app", "--port", "8000"]\n',
             "api/main.py": APP}
    assert _scan(files) == ({("api", "GET", "/ping")}, [])
    assert "api/main.py" in _read(files)


def test_a_server_without_a_manifest_naming_fastapi_says_why(on):
    files = {"api/Dockerfile": 'FROM base-image\nCOPY . .\nCMD ["fastapi", "run", "main.py"]\n',
             "api/requirements-dev.txt": "fastapi\n"}
    apis, issues = _scan(files)
    assert apis == set()
    assert [issue["detail"] for issue in issues] == [
        "api/Dockerfile:3 starts a FastAPI server, but no run-time manifest of api names fastapi (pyproject.toml, "
        "requirements*.txt, requirements/*.txt, Pipfile, setup.cfg, setup.py) and its Dockerfile does not install it; "
        "api/requirements-dev.txt names it only for development; its APIs are not listed"]


def test_a_server_with_only_development_dependencies_reads_the_app(on):
    files = {"api/Dockerfile": 'FROM base-image\nCOPY . .\nCMD ["fastapi", "run", "main.py"]\n',
             "api/requirements-dev.txt": "fastapi\n", "api/main.py": APP}
    assert "api/main.py" in _read(files)
    apis, issues = _scan(files)
    assert apis == {("api", "GET", "/ping")}
    assert any("detected from source" in issue["detail"] for issue in issues)


def test_a_server_of_a_found_project_leaves_no_issue(on):
    files = {"api/Dockerfile": 'FROM python:3.12\nCMD ["uvicorn", "main:app"]\n',
             "api/requirements.txt": "fastapi\n", "api/main.py": APP}
    assert _scan(files) == ({("api", "GET", "/ping")}, [])


def test_nothing_is_reported_while_python_is_off(monkeypatch):
    monkeypatch.setenv("SADE_LANG_PYTHON", "0")
    monkeypatch.setenv("SADE_LANG_RUST", "0")
    files = {"api/Dockerfile": 'FROM base-image\nCMD ["uvicorn", "main:app"]\n', "api/main.py": APP}
    assert _scan(files) == (set(), [])
