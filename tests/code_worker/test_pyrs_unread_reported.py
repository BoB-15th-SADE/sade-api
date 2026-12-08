"""What the FastAPI / Rust scans do not read is reported, never a silent zero (review of #165): database libraries
they do not read, requests written inside macro_rules!, and development groups kept out of the run-time ones."""

import pytest

from sade_code_worker.pyrs_sources import unsupported_dependencies
from sade_code_worker.scan.compose_config import analyze_compose
from sade_code_worker.scan.python import analyze_fastapi
from sade_code_worker.scan.rust import analyze_rust

APP = 'from fastapi import FastAPI\napp = FastAPI()\n'
ROUTE = '\n\n@app.get("/a")\ndef a():\n    return 1\n'


def _unsupported(analysis):
    return [issue["detail"] for issue in analysis.flow_issues if issue["code"] == "FRAMEWORK_UNSUPPORTED"]


def test_a_python_database_library_not_read_is_reported():
    files = {"api/requirements.txt": "fastapi\nmotor\nsqlalchemy\npymysql\n",
             "api/main.py": APP + "from motor.motor_asyncio import AsyncIOMotorClient\nimport sqlalchemy\n" + ROUTE}
    analysis = analyze_fastapi(files, analyze_compose(files))
    # PyMySQL only declared: it may be the SQLAlchemy driver (mysql+pymysql://), read through SQLAlchemy
    assert _unsupported(analysis) == ["motor is imported at api/main.py:3; its database calls are not listed"]


def test_a_project_module_named_like_a_database_library_is_not_reported():
    files = {"api/requirements.txt": "fastapi\n", "api/main.py": APP + "import databases\n" + ROUTE,
             "api/databases.py": "URL = 'x'\n"}
    assert _unsupported(analyze_fastapi(files, analyze_compose(files))) == []


def test_a_rust_database_crate_is_reported():
    files = {"agent/Cargo.toml": '[package]\nname = "agent"\n\n[dependencies]\nreqwest = "0.12"\nsqlx = "0.8"\n',
             "agent/src/main.rs": "fn main() {}\n"}
    assert _unsupported(analyze_rust(files, analyze_compose(files))) == [
        "sqlx is a dependency of agent/Cargo.toml (agent/Cargo.toml:6); its database calls are not listed"]


def test_a_request_inside_macro_rules_is_reported():
    files = {"agent/Cargo.toml": '[package]\nname = "agent"\n\n[dependencies]\nreqwest = "0.12"\n',
             "agent/src/main.rs": 'macro_rules! fetch {\n    ($u:expr) => { reqwest::get($u).await };\n}\n\n'
                                  'async fn run() { let _ = fetch!("http://api:8000/x"); }\n'}
    analysis = analyze_rust(files, analyze_compose(files))
    assert [issue["detail"] for issue in analysis.flow_issues if issue["code"] == "HTTP_CLIENT_UNRESOLVED"] == [
        "macro_rules! at agent/src/main.rs:1 may send requests this scan does not read (its body is not an "
        "expression list)"]


@pytest.mark.parametrize("path, text", [
    ("pyproject.toml", '[project]\nname = "a"\ndependencies = [\n  "fastapi",\n]\n\n[project.optional-dependencies]\n'
                       'dev = [\n  "flask",\n  "pytest",\n]\n'),
    ("setup.cfg", "[options]\ninstall_requires =\n    fastapi\n\n[options.extras_require]\ndev =\n    flask\n"),
    ("setup.py", 'setup(\n    install_requires=["fastapi"],\n    extras_require={\n        "test": [\n'
                 '            "flask",\n        ],\n    },\n)\n'),
    # third review of #165: the extras a test or a type-check run installs
    ("setup.cfg", "[options]\ninstall_requires =\n    fastapi\n\n[options.extras_require]\ntesting =\n    flask\n"
                  "    pytest\ntyping =\n    django-stubs\n"),
    ("setup.py", 'setup(\n    install_requires=["fastapi"],\n    extras_require={\n        "testing": [\n'
                 '            "flask",\n        ],\n    },\n)\n'),
])
def test_a_development_group_over_several_lines_is_not_a_run_time_dependency(path, text):
    assert unsupported_dependencies({path: text}, None, "python") == []


@pytest.mark.parametrize("path, text, line", [
    ("pyproject.toml", '[project.optional-dependencies]\ndev = [\n  "pytest",\n]\nweb = [\n  "flask",\n]\n', 6),
    ("setup.cfg", "[options.extras_require]\ndev =\n    pytest\nweb =\n    flask\n", 5),
])
def test_a_run_time_group_after_a_development_one_still_counts(path, text, line):
    assert unsupported_dependencies({path: text}, None, "python") == [{"name": "Flask", "manifest": path, "line": line}]


def test_a_fastapi_project_without_a_route_read_is_reported():
    files = {"api/requirements.txt": "fastapi\nhttpx\n", "api/main.py": APP + "app.include_router(make_router())\n"}
    analysis = analyze_fastapi(files, analyze_compose(files))
    assert [issue["detail"] for issue in analysis.inventory_issues if issue["code"] == "FASTAPI_NO_ROUTES"] == [
        "api/requirements.txt names fastapi, but no route of api was read; its APIs and calls are not listed"]


def test_a_request_whose_method_is_picked_at_run_time_is_reported():
    files = {"api/requirements.txt": "fastapi\nrequests\n",
             "api/main.py": APP + "import requests\n" + ROUTE.replace(
                 "return 1", 'return getattr(requests, "get")("http://orders:8000/orders")')}
    analysis = analyze_fastapi(files, analyze_compose(files))
    assert [issue["detail"] for issue in analysis.flow_issues if issue["code"] == "HTTP_CLIENT_UNRESOLVED"] == [
        "api/main.py:8 picks the HTTP method of requests at run time (getattr); that request is not read"]
