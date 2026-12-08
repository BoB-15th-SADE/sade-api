"""A Rust library crate is no service: its requests are made by the binary crates depending on it by path (review of
#165); a library no binary of the scan uses leaves an issue."""

import pytest

from sade_code_worker.pyrs_sources import plan
from sade_code_worker.scan.compose_config import analyze_compose
from sade_code_worker.scan.rust import analyze_rust

CLIENT = {
    "crates/client/Cargo.toml": '[package]\nname = "client"\n\n[dependencies]\nreqwest = "0.12"\n',
    "crates/client/src/lib.rs": 'pub async fn orders() -> reqwest::Result<String> {\n'
                                '    reqwest::get("http://api-a:8000/orders").await?.text().await\n}\n',
}
AGENT_MAIN = "fn main() { let _ = client::orders(); }\n"


@pytest.fixture
def on(monkeypatch):
    monkeypatch.setenv("SADE_LANG_RUST", "1")


def _scan(files):
    analysis = analyze_rust(files, analyze_compose(files))
    services = sorted(node["name"] for node in analysis.nodes.values() if node["kind"] == "service")
    calls = sorted((call.service, call.location.file) for call in analysis.ir_ledger.calls.values())
    unused = [issue["detail"] for issue in analysis.flow_issues if issue["code"] == "RUST_LIBRARY_UNUSED"]
    return services, calls, unused


def test_the_binary_depending_on_a_library_makes_its_requests(on):
    files = {**CLIENT, "apps/agent/Cargo.toml": '[package]\nname = "agent"\n\n[dependencies]\n'
                                                'client = { path = "../../crates/client" }\n',
             "apps/agent/src/main.rs": AGENT_MAIN}
    assert _scan(files) == (["agent"], [("agent", "crates/client/src/lib.rs")], [])


def test_a_workspace_path_dependency_and_two_users(on):
    files = {**CLIENT, "Cargo.toml": '[workspace]\nmembers = ["crates/*", "apps/*"]\n\n[workspace.dependencies]\n'
                                     'client = { path = "crates/client" }\n',
             "apps/agent/Cargo.toml": '[package]\nname = "agent"\n\n[dependencies]\nclient = { workspace = true }\n',
             "apps/agent/src/main.rs": AGENT_MAIN,
             "apps/cron/Cargo.toml": '[package]\nname = "cron"\n\n[dependencies]\nclient.workspace = true\n',
             "apps/cron/src/main.rs": AGENT_MAIN}
    assert _scan(files) == (["agent", "cron"], [("agent", "crates/client/src/lib.rs"),
                                                ("cron", "crates/client/src/lib.rs")], [])


def test_a_binary_through_another_library(on):
    files = {**CLIENT, "crates/core/Cargo.toml": '[package]\nname = "core"\n\n[dependencies]\n'
                                                 'client = { path = "../client" }\n',
             "crates/core/src/lib.rs": "pub use client::orders;\n",
             "apps/agent/Cargo.toml": '[package]\nname = "agent"\n\n[dependencies]\n'
                                      'core = { path = "../../crates/core" }\n',
             "apps/agent/src/main.rs": AGENT_MAIN}
    assert _scan(files) == (["agent"], [("agent", "crates/client/src/lib.rs")], [])
    # the reader takes the target roots of every crate, so a library without reqwest is told from a binary
    seen = []
    plan(sorted(files), None, lambda path: seen.append(path) or files[path])
    assert {"crates/core/src/lib.rs", "apps/agent/src/main.rs", "crates/client/src/lib.rs"} <= set(seen)


def test_a_library_no_binary_uses_is_reported(on):
    services, calls, unused = _scan(dict(CLIENT))
    assert (services, calls) == ([], [])
    assert unused == ["crates/client/Cargo.toml is a library crate no binary crate of the scan depends on by path; "
                      "its requests are not given to a service"]


def test_a_crate_with_a_binary_stays_a_service(on):
    files = {**CLIENT, "crates/client/src/main.rs": "fn main() {}\n"}
    assert _scan(files) == (["client"], [("client", "crates/client/src/lib.rs")], [])
