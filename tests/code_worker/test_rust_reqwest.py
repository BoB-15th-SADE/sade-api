"""Rust reqwest stage 4: the Cargo, client / send and URL-source rules of clients_db.md D (the R-RQ IDs are in each
test's name or comment). Every S3CR3T value is a planted secret that must not reach any output."""

import pytest

from .pyrs_fixtures import dump, snapshot
from sade_code_worker.pyrs_sources import plan, unsupported_dependencies
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.compose_config import analyze_compose
from sade_code_worker.scan.contract_validation import validate_artifacts
from sade_code_worker.scan.ir.facts import EnvRef, Literal, Param, Unknown
from sade_code_worker.scan.ir.links import call_url, request_path
from sade_code_worker.scan.rust import analyze_rust, reqwest_crates

CARGO = '[package]\nname = "svc"\nversion = "0.1.0"\n\n[dependencies]\nreqwest = { version = "0.12", ' \
        'features = ["json", "blocking"] }\ntokio = "1"\n'
HEAD = "use reqwest::Client;\n\n"


@pytest.fixture
def on(monkeypatch):
    monkeypatch.setenv("SADE_LANG_RUST", "1")


def _analyze(code: dict[str, str], cargo: str = CARGO, extra: dict | None = None):
    files = {"svc/Cargo.toml": cargo, **{f"svc/src/{path}": text for path, text in code.items()}, **(extra or {})}
    return analyze_rust(files, analyze_compose(files))


def _calls(analysis) -> list:
    """(method, resolved URL) of each Call, in source order."""
    ledger = analysis.ir_ledger
    found = []
    for call in sorted(ledger.calls.values(), key=lambda item: (item.location.file, item.location.start_byte)):
        url, _ = call_url(call, ledger.settings(call.service))
        found.append((call.method, url))
    return found


def _facts(analysis) -> list:
    return sorted(analysis.ir_ledger.calls.values(), key=lambda item: (item.location.file, item.location.start_byte))


def _without(code: dict, *sites: str) -> list:
    """_calls of the code with the given call-site texts taken out: a send with one call site left is read in full."""
    text = code["main.rs"]
    for site in sites:
        assert site in text
        text = text.replace(site, "")
    return _calls(_analyze({**code, "main.rs": text}))


def _issues(analysis, code: str) -> list[str]:
    return [issue["detail"] for issue in analysis.flow_issues if issue["code"] == code]


def _main(body: str, head: str = HEAD) -> dict[str, str]:
    return {"main.rs": head + "async fn run() -> Result<(), reqwest::Error> {\n" + body + "\n    Ok(())\n}\n"}


# ---------- D.1 Cargo ----------

def test_cargo_forms_renames_workspace_and_dev_only():
    # R-RQ-01 / 02 / 03 / 04 / 05
    files = {
        "a/Cargo.toml": '[package]\nname = "a"\n[dependencies]\nreqwest = "0.12"\n',
        "b/Cargo.toml": '[package]\nname = "b"\n[dependencies.reqwest]\nversion = "0.12.28"\nfeatures = ["blocking"]\n',
        "c/Cargo.toml": '[package]\nname = "c"\n[dependencies]\nhttp_client = { package = "reqwest", version = "0.12" }\n',
        "Cargo.toml": '[workspace]\nmembers = ["d", "e"]\n[workspace.dependencies]\n'
                      'reqwest = { version = "0.12.28", features = ["json"] }\n',
        "d/Cargo.toml": '[package]\nname = "d"\n[dependencies]\nreqwest = { workspace = true, features = ["blocking"] }\n',
        "e/Cargo.toml": '[package]\nname = "e"\n[dev-dependencies]\nreqwest = "0.12"\n',
        "f/Cargo.toml": '[package]\nname = "f"\n[target.\'cfg(unix)\'.dependencies]\nreqwest = { version = "0.12", '
                        'optional = true }\n',
    }
    crates = {crate.name: crate for crate in reqwest_crates(files, None)}
    assert sorted(crates) == ["a", "b", "c", "d", "f"]                 # e: dev-dependency only (R-RQ-05)
    assert "http_client" in crates["c"].aliases                         # R-RQ-03
    assert crates["d"].features == {"json", "blocking"}                 # R-RQ-04: features join
    assert crates["d"].version == "0.12.28"
    assert crates["b"].features == {"blocking"}
    assert crates["f"].notes == []          # optional + target-only: read, no note, no partial (decision 2026-12-07)
    # a renamed reqwest is not the unsupported http-client crate (R-RQ-50)
    assert unsupported_dependencies(files, None, "rust") == []


def test_cargo_lock_version_outside_the_spec_is_noted():
    # R-RQ-06: the lock decides; with several reqwest versions, the one the crate's entry lists
    lock = '[[package]]\nname = "reqwest"\nversion = "0.11.27"\n\n[[package]]\nname = "reqwest"\nversion = "0.12.28"\n\n' \
           '[[package]]\nname = "svc"\nversion = "0.1.0"\ndependencies = [\n "reqwest 0.11.27",\n]\n'
    analysis = _analyze(_main('    Client::new().get("http://x/a").send().await?;'), extra={"svc/Cargo.lock": lock})
    assert [note for note in _issues(analysis, "REQWEST_NOTE") if "outside 0.12 spec" in note] == [
        "reqwest 0.11.27 of svc/Cargo.toml is outside 0.12 spec; its calls are read by the 0.12 rules"]
    assert _calls(analysis) == [("GET", "http://x/a")]


def test_an_optional_target_only_reqwest_is_read_without_an_issue():
    cargo = '[package]\nname = "svc"\n[target.\'cfg(unix)\'.dependencies]\nreqwest = { version = "0.12", optional = true }\n'
    analysis = _analyze(_main('    Client::new().get("http://x/o").send().await?;'), cargo)
    assert _calls(analysis) == [("GET", "http://x/o")]
    assert analysis.flow_issues == []


def test_blocking_without_the_feature_and_inside_async_is_noted():
    # R-RQ-02 / R-RQ-20
    cargo = '[package]\nname = "svc"\n[dependencies]\nreqwest = "0.12"\n'
    analysis = _analyze(_main('    let c = reqwest::blocking::Client::new();\n    c.get("http://x/b").send()?;'), cargo)
    notes = _issues(analysis, "REQWEST_NOTE")
    assert any("without the blocking feature" in note for note in notes)
    assert any("inside an async function" in note for note in notes)


def test_invalid_manifest_is_an_issue_not_a_silent_skip():
    analysis = _analyze(_main('    Client::new().get("http://x/c").send().await?;'),
                        '[package\nname = "svc"\nreqwest = "0.12"\n')
    assert any("is not valid TOML" in note for note in _issues(analysis, "REQWEST_NOTE"))
    assert _calls(analysis) == [("GET", "http://x/c")]


# ---------- D.2 clients and send evidence ----------

def test_get_verbs_request_and_aliases():
    # R-RQ-10 / 11 / 12 / 13 / 19
    code = _main('''    let client = reqwest::Client::builder().timeout(std::time::Duration::from_secs(5)).build()?;
    reqwest::get("https://www.rust-lang.org").await?.text().await?;
    client.post("http://x/orders").json(&1).send().await?;
    client.put("http://x/p").send().await?;
    client.patch("http://x/q").send().await?;
    client.delete("http://x/r").send().await?;
    client.head("http://x/s").send().await?;
    client.request(Method::PATCH, "http://x/t").send().await?;
    client.request(reqwest::Method::from_bytes(b"PURGE").unwrap(), "http://x/u").send().await?;
    let m = "GET".parse::<Method>().unwrap();
    client.request(m, "http://x/v").send().await?;
    rq::Client::new().get("http://x/w").send().await?;
    C::new().get("http://x/x").send().await?;
    Http::default().get("http://x/y").send().await?;
    redis::Client::open("redis://r").get("http://x/not-reqwest").send().await?;''',
                 head="use reqwest::{Client, Method};\nuse reqwest as rq;\nuse reqwest::Client as C;\n"
                      "type Http = reqwest::Client;\n\n")
    assert _calls(_analyze(code)) == [
        ("GET", "https://www.rust-lang.org"), ("POST", "http://x/orders"), ("PUT", "http://x/p"),
        ("PATCH", "http://x/q"), ("DELETE", "http://x/r"), ("HEAD", "http://x/s"), ("PATCH", "http://x/t"),
        ("PURGE", "http://x/u"), ("GET", "http://x/v"), ("GET", "http://x/w"), ("GET", "http://x/x"),
        ("GET", "http://x/y")]


def test_runtime_method_is_unknown_with_its_reason():
    # R-RQ-13
    code = {"main.rs": HEAD + 'async fn f(client: &Client, m: reqwest::Method) {\n'
                              '    client.request(m, "http://x/a").send().await;\n}\n'
                              'async fn g() { let a = 1; f(&Client::new(), pick(a)).await; }\n'}
    analysis = _analyze(code)
    assert _calls(analysis) == [(None, "http://x/a")]
    assert any("method is runtime value: pick(a)" in issue for issue in _issues(analysis, "HTTP_CLIENT_UNRESOLVED"))


def test_renamed_crate_paths():
    # R-RQ-03: the code calls reqwest by its local name
    cargo = '[package]\nname = "svc"\n[dependencies]\nhttp_client = { package = "reqwest", version = "0.12" }\n'
    code = {"main.rs": "use http_client as hc;\nasync fn f() {\n"
                       '    http_client::Client::new().get("http://x/a").send().await;\n'
                       '    hc::get("http://x/b").await;\n}\n'}
    assert _calls(_analyze(code, cargo)) == [("GET", "http://x/a"), ("GET", "http://x/b")]


def test_unsent_builders_record_nothing():
    # R-RQ-16 / R-RQ-18
    code = {"main.rs": HEAD + '''fn make(c: &Client) -> reqwest::RequestBuilder { c.get("http://x/made") }
async fn f(client: Client) -> Result<(), reqwest::Error> {
    let rb = client.get("http://x/a");
    let req = client.post("http://x/b").build()?;
    let fut = client.get("http://x/c").send();
    client.get("http://x/d").send();
    let _ = client.get("http://x/e").send();
    let unused = make(&client);
    Ok(())
}
'''}
    assert _calls(_analyze(code)) == []


def test_futures_handed_on_are_sent():
    # R-RQ-18: awaited later, spawned, joined, wrapped in timeout, returned
    code = {"main.rs": HEAD + '''async fn f(client: Client) -> Result<(), reqwest::Error> {
    let fut = client.get("http://x/a").send();
    let r = fut.await?;
    tokio::spawn(client.get("http://x/b").send());
    let (x, y) = tokio::join!(client.get("http://x/c").send(), client.get("http://x/d").send());
    tokio::time::timeout(std::time::Duration::from_secs(1), client.get("http://x/e").send()).await;
    Ok(())
}
fn later(client: &Client) -> impl std::future::Future<Output = reqwest::Result<reqwest::Response>> {
    client.get("http://x/f").send()
}
'''}
    analysis = _analyze(code)
    assert sorted(url for _, url in _calls(analysis)) == [f"http://x/{name}" for name in "abcdef"]
    joined = [call for call in _facts(analysis) if call.url == [Literal("http://x/c")]][0]
    text = code["main.rs"].encode()
    assert text[joined.location.start_byte:].startswith(b'client.get("http://x/c")')     # C-01 inside join!


def test_a_send_inside_a_macro_not_read_is_an_issue():
    code = _main('    let c = Client::new();\n    let (tx, rx) = tokio::sync::mpsc::channel(1);\n'
                 '    tokio::select! { r = c.get("http://x/a").send() => {}, _ = tx.send(1) => {} }')
    analysis = _analyze(code)
    assert _calls(analysis) == []
    assert _issues(analysis, "HTTP_CLIENT_UNRESOLVED") == [
        "select! at svc/src/main.rs:6 may send requests this scan does not read (its body is not an expression list)"]


def test_location_is_the_send_expression_start():
    # C-01: the .send() call expression starts at the chain's receiver; a multi-line chain takes its first line
    code = _main('    let client = Client::new();\n    let resp = client\n        .get("http://x/a")\n'
                 '        .header("X-Token", "S3CR3T-HEADER")\n        .send()\n        .await?;')
    call = _facts(_analyze(code))[0]
    text = code["main.rs"].encode()
    assert text[call.location.start_byte:].startswith(b"client\n        .get")
    assert call.location.line == text[:call.location.start_byte].count(b"\n") + 1 == 5


def test_build_execute_build_split_and_request_new():
    # R-RQ-15
    code = {"main.rs": "use reqwest::{Client, Method, Request, Url};\n" + '''async fn f(client: Client) -> Result<(), reqwest::Error> {
    let req = client.get("http://x/a").build()?;
    let resp = client.execute(req).await?;
    client.execute(client.post("http://x/b").build()?).await?;
    let (c, req) = client.get("http://x/c").build_split();
    let req = req?;
    c.execute(req).await?;
    let r = Request::new(Method::DELETE, Url::parse("http://x/d").unwrap());
    client.execute(r).await?;
    let mut changed = client.get("http://x/e").build()?;
    *changed.method_mut() = Method::PUT;
    client.execute(changed).await?;
    Ok(())
}
'''}
    analysis = _analyze(code)
    assert _calls(analysis) == [("GET", "http://x/a"), ("POST", "http://x/b"), ("GET", "http://x/c"),
                                ("DELETE", "http://x/d"), ("PUT", "http://x/e")]
    first = _facts(analysis)[0]
    assert code["main.rs"].encode()[first.location.start_byte:].startswith(b"client.execute(req)")


def test_builder_across_lets_and_functions():
    # R-RQ-17: a reassigned builder, a helper returning a builder, a helper's client parameter
    code = {"main.rs": HEAD + '''const BASE: &str = "http://api:8000";
fn make(c: &Client, id: u32) -> reqwest::RequestBuilder { c.get(format!("{BASE}/items/{id}")) }
fn client() -> Client { Client::new() }
async fn send_with(c: &Client, path: &str) -> reqwest::Result<reqwest::Response> {
    c.post(format!("{}{}", BASE, path)).send().await
}
async fn f(token: Option<String>) -> Result<(), reqwest::Error> {
    let c = client();
    let mut rb = c.get(format!("{BASE}/a"));
    if let Some(t) = token { rb = rb.bearer_auth(t); }
    let resp = rb.send().await?;
    make(&c, 7).send().await?;
    send_with(&c, "/orders").await?;
    Ok(())
}
'''}
    assert _calls(_analyze(code)) == [("POST", "http://api:8000/orders"), ("GET", "http://api:8000/a"),
                                      ("GET", "http://api:8000/items/7")]


def test_clients_in_fields_statics_and_parameters():
    # R-RQ-10 edge / R-RQ-19: struct fields, axum State, OnceLock / LazyLock / once_cell / lazy_static statics
    code = {"main.rs": '''use std::sync::{Arc, OnceLock, LazyLock};
use reqwest::Client;
use once_cell::sync::Lazy;
use axum::extract::State;

static ONCE: OnceLock<Client> = OnceLock::new();
static LAZY: LazyLock<Client> = LazyLock::new(Client::new);
static CELL: Lazy<reqwest::Client> = Lazy::new(|| Client::new());
lazy_static::lazy_static! { static ref OLD: Client = Client::new(); }

struct AppState { http: Arc<Client>, redis: redis::Client }

async fn handler(State(state): State<AppState>) {
    state.http.get("http://x/a").send().await;
}
async fn f() {
    ONCE.get_or_init(Client::new).get("http://x/b").send().await;
    LAZY.get("http://x/c").send().await;
    CELL.post("http://x/d").send().await;
    OLD.get("http://x/e").send().await;
    ONCE.get().unwrap().get("http://x/f").send().await;
}
'''}
    assert sorted(url for _, url in _calls(_analyze(code))) == [f"http://x/{name}" for name in "abcdef"]


def test_blocking_client_send_is_the_evidence():
    # R-RQ-20
    code = {"main.rs": '''use reqwest::blocking::Client;
fn main() -> Result<(), reqwest::Error> {
    let c = Client::new();
    let r = c.get("http://x/a").send()?;
    c.post("http://x/b").send()?;
    let t = reqwest::blocking::get("https://x.example")?.text()?;
    let req = c.get("http://x/c").build()?;
    c.execute(req)?;
    Ok(())
}
'''}
    assert _calls(_analyze(code)) == [("GET", "http://x/a"), ("POST", "http://x/b"), ("GET", "https://x.example"),
                                      ("GET", "http://x/c")]


def test_test_code_is_not_read():
    # R-RQ-05 / OOS-06
    code = _main('    Client::new().get("http://x/live").send().await?;')
    code["main.rs"] += '''
#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn t() { reqwest::Client::new().get("http://x/test").send().await.unwrap(); }
}
#[test]
fn u() { reqwest::blocking::get("http://x/test2").unwrap(); }
'''
    assert _calls(_analyze(code, extra={"svc/tests/it.rs": 'fn x() { reqwest::blocking::get("http://x/t3"); }'})) == \
        [("GET", "http://x/live")]


# ---------- D.3 URL sources ----------

def test_const_static_and_other_module_consts():
    # R-RQ-30
    code = {"main.rs": HEAD + '''mod config;
const BASE: &str = "https://api.example.com";
static PATH: &str = "/v1/items";
struct Api;
impl Api { const ROOT: &'static str = "http://root"; }
async fn f(c: Client) {
    c.get(format!("{}{}", BASE, PATH)).send().await;
    c.get(crate::config::OTHER).send().await;
    c.get(Api::ROOT).send().await;
}
''', "config.rs": 'pub const OTHER: &str = "http://other/x";\n'}
    assert _calls(_analyze(code)) == [("GET", "https://api.example.com/v1/items"), ("GET", "http://other/x"),
                                      ("GET", "http://root")]


def test_format_forms():
    # R-RQ-31: inline capture, positional, named, {{ }} escapes, format specs keep the value
    code = {"main.rs": HEAD + '''const BASE: &str = "http://api";
async fn f(c: Client, axum::extract::Path(id): axum::extract::Path<u32>) {
    c.get(format!("{BASE}/users/{id}")).send().await;
    c.get(format!("{}/users/{:?}", BASE, id)).send().await;
    c.get(format!("{base}/users/{uid}/{{x}}", base = BASE, uid = id)).send().await;
}
'''}
    assert _calls(_analyze(code)) == [("GET", "http://api/users/{id}")] * 2 + [("GET", "http://api/users/{id}/{x}")]


def test_concat_env_and_option_env():
    # R-RQ-32 / 34 / 35: env! / option_env! are fixed when the crate is built; the deployment's environment (Compose
    # setting a variable of the same name) is not that value, so they stay Unknown and never resolve
    code = {"main.rs": HEAD + '''const URL: &str = concat!("https://", "api.example.com", "/v1");
const BASE: &str = env!("API_BASE");
const OPT: &str = match option_env!("OPT_BASE") { Some(v) => v, None => "http://localhost:8080" };
async fn f(c: Client) {
    c.get(URL).send().await;
    c.get(concat!(env!("API_BASE"), "/v1")).send().await;
    c.get(format!("{BASE}/v2")).send().await;
    c.get(OPT).send().await;
    c.get(option_env!("OPT2").unwrap_or("http://localhost:9090")).send().await;
}
'''}
    compose = "services:\n  svc:\n    build: ./svc\n    environment:\n      API_BASE: http://api:8000\n" \
              "      OPT_BASE: http://api:8000\n  api:\n    image: api\n"
    analysis = _analyze(code, extra={"compose.yaml": compose})
    build = "env!(API_BASE) is fixed at build time; the build value is not known"
    assert [call.url for call in _facts(analysis)] == [
        [Literal("https://api.example.com/v1")], [Unknown(build), Literal("/v1")], [Unknown(build), Literal("/v2")],
        [Unknown("option_env!(OPT_BASE) is fixed at build time (fallback 'http://localhost:8080' when it was unset); "
                 "the build value is not known")],
        [Unknown("option_env!(OPT2) is fixed at build time (fallback 'http://localhost:9090' when it was unset); "
                 "the build value is not known")]]
    assert _calls(analysis)[1:] == [("GET", None)] * 4


def test_std_env_var_forms():
    # R-RQ-33
    code = {"main.rs": HEAD + '''use std::env;
const FALLBACK: &str = "http://fallback:1";
async fn f(c: Client) -> Result<(), Box<dyn std::error::Error>> {
    let a = std::env::var("PAYMENT_URL").unwrap_or_else(|_| "http://payment:8080".to_string());
    let b = env::var("PAYMENT_URL").unwrap_or("http://payment:8080".into());
    let d = env::var("B_URL")?;
    let e = env::var("C_URL").expect("set C_URL");
    let g = env::var("D_URL").unwrap_or_default();
    let h = env::var("E_URL").ok().unwrap_or_else(|| FALLBACK.to_owned());
    let k = env::var("API_TOKEN").unwrap_or("S3CR3T-DEFAULT".into());
    for u in [a, b, d, e, g, h, k] {}
    c.get(format!("{a}/x")).send().await?;
    c.get(format!("{b}/x")).send().await?;
    c.get(format!("{d}/x")).send().await?;
    c.get(format!("{e}/x")).send().await?;
    c.get(format!("{g}/x")).send().await?;
    c.get(format!("{h}/x")).send().await?;
    c.get(format!("http://t/?token={k}")).send().await?;
    Ok(())
}
'''}
    analysis = _analyze(code)
    urls = [call.url for call in _facts(analysis)]
    assert urls[:6] == [[EnvRef("PAYMENT_URL", "http://payment:8080"), Literal("/x")]] * 2 + [
        [EnvRef("B_URL"), Literal("/x")], [EnvRef("C_URL"), Literal("/x")], [EnvRef("D_URL", ""), Literal("/x")],
        [EnvRef("E_URL", "http://fallback:1"), Literal("/x")]]
    assert urls[6] == [Literal("http://t/?token=REDACTED")]
    assert "S3CR3T" not in repr(analysis.ir_ledger.calls)


def test_url_parse_and_join_follow_rfc_3986():
    # R-RQ-36: a trailing slash is significant; a leading / replaces the path; // replaces the host
    code = {"main.rs": "use reqwest::{Client, Url};\n" + '''async fn f(c: Client) -> Result<(), Box<dyn std::error::Error>> {
    let a = Url::parse("https://example.net/a/b.html")?;
    c.get(a.join("c.png")?).send().await?;
    let b = Url::parse("https://example.net/a/b/")?;
    c.get(b.join("c.png")?).send().await?;
    let d = Url::parse("https://alice.com/a")?;
    c.get(d.join("/v1/meta")?).send().await?;
    c.get(d.join("//eve.com/b")?).send().await?;
    let e = Url::parse(&std::env::var("SVC_URL")?)?;
    c.get(e.join("items")?).send().await?;
    let mut s = Url::parse("http://svc:1/old")?;
    s.set_path("v2/items");
    s.query_pairs_mut().append_pair("page", "2").append_pair("api_key", "S3CR3T-Q");
    c.get(s).send().await?;
    let mut g = Url::parse("http://svc:1/base/")?;
    g.path_segments_mut().unwrap().push("x");
    c.get(g).send().await?;
    Ok(())
}
'''}
    analysis = _analyze(code)
    calls = _calls(analysis)
    assert calls[:4] == [("GET", "https://example.net/a/c.png"), ("GET", "https://example.net/a/b/c.png"),
                         ("GET", "https://alice.com/v1/meta"), ("GET", "https://eve.com/b")]
    joined = _facts(analysis)[4]
    assert (joined.join, joined.base) == ("rfc3986", [EnvRef("SVC_URL")])
    assert joined.url == [Unknown("Url::join with unresolved base: trailing slash unknown"), Literal("items")]
    assert calls[5:] == [("GET", "http://svc:1/v2/items?page=REDACTED&api_key=REDACTED"),
                         ("GET", "http://svc:1/base//x")]           # Url keeps the empty segment before a push


def test_path_segment_push_follows_url_rules():
    # R-RQ-36: pop_if_empty drops the trailing empty segment, push percent-encodes '/', a change in a branch is Unknown
    code = {"main.rs": "use reqwest::{Client, Url};\n" + '''async fn f(c: Client, flag: bool) -> Result<(), Box<dyn std::error::Error>> {
    let mut h = Url::parse("http://svc:1/base/")?;
    h.path_segments_mut().unwrap().pop_if_empty().push("a/b");
    c.get(h).send().await?;
    let mut k = Url::parse("http://svc:1/base")?;
    if flag { k.path_segments_mut().unwrap().push("y"); }
    c.get(k).send().await?;
    Ok(())
}
'''}
    analysis = _analyze(code)
    assert _calls(analysis) == [("GET", "http://svc:1/base/a%2Fb"), ("GET", None)]
    assert _facts(analysis)[1].url == [Unknown("k is changed in a branch at line 7")]


def test_url_join_with_a_base_the_deployment_sets_is_joined_by_the_shared_ir():
    # R-RQ-36 with Compose: the base is known once deployed, call_url joins it (Call.join)
    compose = "services:\n  svc:\n    build: ./svc\n    environment:\n      SVC_URL: http://other:9000/api/\n"
    code = {"main.rs": "use reqwest::{Client, Url};\n" + '''async fn f(c: Client) -> Result<(), Box<dyn std::error::Error>> {
    let e = Url::parse(&std::env::var("SVC_URL")?)?;
    c.get(e.join("items")?).send().await?;
    Ok(())
}
'''}
    assert _calls(_analyze(code, extra={"compose.yaml": compose})) == [("GET", "http://other:9000/api/items")]


def test_string_building():
    # R-RQ-37
    code = {"main.rs": HEAD + '''const BASE: &str = "http://api";
async fn f(c: Client, axum::extract::Path(id): axum::extract::Path<String>) {
    let mut u = BASE.to_string(); u.push_str("/items/"); u.push_str(&id);
    c.get(&u).send().await;
    let v = BASE.to_owned() + "/items/" + &id;
    c.get(v).send().await;
    let w = [BASE, "items", &id].join("/");
    c.get(w).send().await;
    let mut x = String::new();
    x += BASE;
    x += "/z";
    c.get(x).send().await;
}
'''}
    assert _calls(_analyze(code)) == [("GET", "http://api/items/{id}")] * 3 + [("GET", "http://api/z")]


def test_config_struct_fields():
    # R-RQ-38: a struct literal sets the field once; envy reads the env name; otherwise an Unknown naming the field
    code = {"main.rs": HEAD + '''#[derive(serde::Deserialize)]
struct Config { payment_url: String, orders_url: String }
#[derive(serde::Deserialize)]
struct Other { shipping_url: String }
struct State { base: String, client: Client }
impl State {
    fn new() -> Self {
        let base = std::env::var("BASE_URL").unwrap_or("http://base:1".into());
        State { base, client: Client::new() }
    }
    async fn call(&self) { self.client.get(format!("{}/s", self.base)).send().await; }
}
async fn f(c: Client, other: Other) -> Result<(), envy::Error> {
    let cfg: Config = envy::from_env()?;
    c.get(format!("{}/x", cfg.payment_url)).send().await;
    c.get(format!("{}/y", other.shipping_url)).send().await;
    Ok(())
}
'''}
    analysis = _analyze(code)
    assert [call.url for call in _facts(analysis)] == [
        [EnvRef("BASE_URL", "http://base:1"), Literal("/s")], [EnvRef("PAYMENT_URL"), Literal("/x")],
        [Unknown("config struct field: Other.shipping_url"), Literal("/y")]]


def test_request_values_and_unresolvable_values():
    # R-RQ-39 and R-RQ-14: query pairs, a sensitive one redacted, credentials never read
    code = {"main.rs": HEAD + '''async fn handler(axum::extract::Query(q): axum::extract::Query<Params>, c: axum::extract::State<Client>,
                 body: axum::Json<Body>) {
    let tok = "S3CR3T-BEARER";
    c.get(format!("http://x/{}", q.page)).query(&[("page", p), ("api_key", "S3CR3T-KEY"), ("n", 3)])
        .bearer_auth(tok).basic_auth("admin", Some("S3CR3T-PASS")).header("Authorization", "S3CR3T-H")
        .send().await;
    c.get(body.target).send().await;
    c.get(lookup_url()).send().await;
}
'''}
    analysis = _analyze(code)
    urls = [call.url for call in _facts(analysis)]
    # ir/sanitize keeps no literal query value; a request-time one stays a template variable
    assert urls[0] == [Literal("http://x/"), Param("page"), Literal("?page="), Param("page"),
                       Literal("&api_key=REDACTED&n=REDACTED")]
    assert urls[1] == [Param("target")]
    assert urls[2] == [Unknown("value of a call to lookup_url is not static")]
    assert "S3CR3T" not in repr(analysis.ir_ledger.calls) + repr(analysis.flow_issues)


def test_a_client_not_proven_reqwest_is_an_issue_not_a_request():
    # R-RQ-10: a receiver of unknown type is not recorded as reqwest; a closure parameter's declared type is proof
    code = {"main.rs": HEAD + 'async fn f() { let c = make_somewhere(); }\n'
                              'async fn g(x: X) { x.inner.get("http://x/a").send().await; }\n'
                              'fn h() {\n'
                              '    let typed = |cl: &reqwest::blocking::Client| cl.get("http://x/c").send();\n'
                              '    let untyped = |cl| cl.get("http://x/d").send();\n'
                              '    typed(&reqwest::blocking::Client::new()); untyped(other_client());\n'
                              '}\n'}
    analysis = _analyze(code)
    assert _calls(analysis) == [("GET", "http://x/c")]
    issues = _issues(analysis, "HTTP_CLIENT_UNRESOLVED")
    assert any(issue.startswith("a .send() at svc/src/main.rs:4 is not read as a reqwest request") for issue in issues)
    assert any("svc/src/main.rs:7" in issue and "not proven" in issue for issue in issues)


def test_block_scope_and_shadowing():
    # R-RQ-17: a let is seen only inside its block and after it; a for / closure binding hides an outer let
    code = {"main.rs": HEAD + '''async fn f(c: Client, urls: Vec<String>) {
    let u = "http://x/outer";
    {
        let u = "http://x/inner";
        c.get(u).send().await;
    }
    c.get(u).send().await;
    for u in urls { c.get(u).send().await; }
    let u = "http://x/later";
    c.get(u).send().await;
}
'''}
    analysis = _analyze(code)
    assert _calls(analysis) == [("GET", "http://x/inner"), ("GET", "http://x/outer"), ("GET", None),
                                ("GET", "http://x/later")]
    assert _facts(analysis)[2].url == [Unknown("u is bound by a closure or pattern; its value is not read")]


def test_a_builder_differing_by_branch_is_not_guessed():
    # R-RQ-17: a reassignment in a branch, if / match builders: what differs is unresolved with its reason
    code = {"main.rs": HEAD + '''async fn f(c: Client, flag: bool, t: String) {
    let mut rb = c.get("http://x/a");
    if flag { rb = c.post("http://x/a"); }
    rb.send().await;
    let rb2 = if flag { c.get("http://x/a") } else { c.delete("http://x/b") };
    rb2.send().await;
    let rb3 = match flag { true => c.get("http://x/s"), false => c.get("http://x/s").bearer_auth(t) };
    rb3.send().await;
    let mut rb4 = c.get("http://x/m");
    rb4 = rb4.header("a", "b");
    rb4.send().await;
}
'''}
    analysis = _analyze(code)
    assert _calls(analysis) == [
        ("GET", "http://x/a"), ("POST", "http://x/a"), ("GET", "http://x/a"), ("DELETE", "http://x/b"),
        ("GET", "http://x/s"), ("GET", "http://x/s"), ("GET", "http://x/m")]
    assert [call.conditional for call in _facts(analysis)] == [True] * 6 + [False]
    assert not _issues(analysis, "HTTP_CLIENT_UNRESOLVED")


def test_consts_follow_use_paths_not_a_crate_wide_name():
    # R-RQ-30: `use` and glob use decide which module's const it is; one outside the crate or not in scope is Unknown
    code = {"main.rs": HEAD + '''mod config;
mod other;
mod third;
use crate::config::BASE;
use crate::other::*;
use external_crate::REMOTE;
async fn f(c: Client) {
    c.get(BASE).send().await;
    c.get(GLOBBED).send().await;
    c.get(REMOTE).send().await;
    c.get(HIDDEN).send().await;
}
''', "config.rs": 'pub const BASE: &str = "http://config/x";\n',
            "other.rs": 'pub const GLOBBED: &str = "http://other/g";\npub const BASE: &str = "http://wrong";\n',
            "third.rs": 'pub const HIDDEN: &str = "http://third/h";\n'}
    analysis = _analyze(code)
    assert _calls(analysis) == [("GET", "http://config/x"), ("GET", "http://other/g"), ("GET", None), ("GET", None)]
    assert [call.url for call in _facts(analysis)[2:]] == [[Unknown("value of REMOTE is not known")],
                                                          [Unknown("value of HIDDEN is not known")]]


def test_one_send_retains_each_invocations_own_request():
    # A caller's literal argument specializes its request. The separate entry has only a runtime parameter.
    code = {"main.rs": HEAD + '''async fn send_to(c: &Client, path: &str) { c.get(format!("http://x{path}")).send().await; }
async fn lonely(c: &Client, path: &str) { c.get(path).send().await; }
async fn f(c: Client) { send_to(&c, "/a").await; send_to(&c, "/b").await; }
'''}
    analysis = _analyze(code)
    assert _calls(analysis) == [("GET", "http://x/a"), ("GET", "http://x/b"), ("GET", None)]
    facts = _facts(analysis)
    assert facts[-1].url == [Param("path")]
    assert facts[0].evidence[-1].start_byte != facts[1].evidence[-1].start_byte
    assert _without(code, 'send_to(&c, "/b").await;') == [("GET", "http://x/a"), ("GET", None)]


def test_trim_of_a_deployment_value_is_unknown():
    # R-RQ-37: trimming a literal is done; an environment variable keeps the trim for the value the deployment sets
    code = {"main.rs": HEAD + '''async fn f(c: Client) {
    let b = std::env::var("B").unwrap();
    c.get(format!("{}/x", b.trim_end_matches('/'))).send().await;
    c.get(format!("{}/y", "http://lit/".trim_end_matches('/'))).send().await;
}
'''}
    analysis = _analyze(code)
    assert _calls(analysis) == [("GET", None), ("GET", "http://lit/y")]
    assert _facts(analysis)[0].url == [EnvRef("B", trims=(("end", "/"),)), Literal("/x")]


def test_a_method_defined_in_several_impls_is_chosen_by_its_receiver_type():
    # R-RQ-18: a: A calls A::http; a receiver of unknown type is an issue naming the method, not a guess
    code = {"main.rs": HEAD + """struct A; struct B;
impl A { fn http(&self) -> Client { Client::new() } fn url(&self) -> String { "http://a".into() } }
impl B { fn http(&self) -> Client { Client::new() } fn url(&self) -> String { "http://b".into() } }
async fn f(a: A, c: Client) {
    a.http().get("http://x/h").send().await;
    c.get(a.url()).send().await;
    let u = make();
    u.http().get("http://x/u").send().await;
}
"""}
    analysis = _analyze(code)
    assert _calls(analysis) == [("GET", "http://x/h"), ("GET", None)]
    assert _issues(analysis, "HTTP_CLIENT_UNRESOLVED") == [
        "a .send() at svc/src/main.rs:10 is not read as a reqwest request: http is a method of A, B; the type of its "
        "receiver at svc/src/main.rs:10 is not known"]


def test_a_member_naming_reqwest_through_a_renamed_workspace_entry(on):
    # R-RQ-03 / 04: `http = { workspace = true }` where the root renames reqwest to http
    files = {"Cargo.toml": '[workspace]\nmembers = ["m", "n"]\n[workspace.dependencies]\n'
                           'http = { package = "reqwest", version = "0.12" }\nserde = "1"\n',
             "m/Cargo.toml": '[package]\nname = "m"\n[dependencies]\nhttp = { workspace = true }\n',
             "m/src/main.rs": 'use http::Client;\nasync fn f(c: Client) { c.get("http://x/m").send().await; }\n',
             "n/Cargo.toml": '[package]\nname = "n"\n[dependencies]\nserde = { workspace = true }\n',
             "n/src/main.rs": "fn main() {}\n"}
    read = []
    plan(sorted(files), None, lambda path: read.append(path) or files[path])
    assert "m/src/main.rs" in read and "n/src/main.rs" not in read
    assert [(crate.name, "http" in crate.aliases) for crate in reqwest_crates(files, None)] == [("m", True)]
    assert _calls(analyze_rust(files, analyze_compose(files))) == [("GET", "http://x/m")]


# ---------- D.4 unsupported clients ----------

def test_unsupported_clients_and_hyper_only_as_a_client():
    # R-RQ-50
    files = {
        "a/Cargo.toml": '[package]\nname = "a"\n[dependencies]\nureq = "2"\nreqwest-middleware = "0.3"\n'
                        'hyper = { version = "1", features = ["full"] }\n',
        "a/src/main.rs": "use hyper::server::conn::http1;\nfn main() {}\n",
        "b/Cargo.toml": '[package]\nname = "b"\n[target.\'cfg(unix)\'.dependencies]\nhyper = "0.14"\nminreq = "2"\n',
        "b/src/main.rs": "use hyper::{Body, Client};\nfn main() {}\n",
    }
    assert sorted((item["manifest"], item["name"]) for item in unsupported_dependencies(files, None, "rust")) == [
        ("a/Cargo.toml", "reqwest-middleware"), ("a/Cargo.toml", "ureq"), ("b/Cargo.toml", "hyper (client)"),
        ("b/Cargo.toml", "minreq")]


def test_unsupported_clients_are_read_from_the_parsed_manifest():
    # R-RQ-50: inline tables, [dependencies.x] / target tables, renamed packages and workspace renames; dev ones not
    files = {
        "Cargo.toml": '[workspace]\nmembers = ["c", "d"]\n[workspace.dependencies]\nweb = { package = "awc", '
                      'version = "3" }\n',
        "c/Cargo.toml": 'dependencies = { minreq = "2" }\n[package]\nname = "c"\n[dev-dependencies]\nisahc = "1"\n',
        "d/Cargo.toml": '[package]\nname = "d"\n\n[dependencies]\nclient = { package = "ureq", version = "2" }\n'
                        'web = { workspace = true }\nsurf.version = "2"\n\n[target.\'cfg(unix)\'.dependencies.attohttpc]\n'
                        'version = "0.28"\n',
    }
    assert sorted((item["manifest"], item["line"], item["name"])
                  for item in unsupported_dependencies(files, None, "rust")) == [
        ("c/Cargo.toml", 1, "minreq"), ("d/Cargo.toml", 5, "ureq"), ("d/Cargo.toml", 6, "awc"),
        ("d/Cargo.toml", 7, "surf"), ("d/Cargo.toml", 9, "attohttpc")]


# ---------- end to end ----------

FLOW = {
    "compose.yaml": "services:\n  agent:\n    build: ./agent\n    environment:\n      API_URL: http://api:8000\n"
                    "  api:\n    build: ./api\n    ports:\n      - '8000:8000'\n",
    "agent/Cargo.toml": '[package]\nname = "agent"\n[dependencies]\nreqwest = "0.12"\n',
    "agent/Cargo.lock": '[[package]]\nname = "reqwest"\nversion = "0.12.28"\n',
    "agent/src/main.rs": '''use reqwest::{Client, Url};
const TOKEN: &str = "S3CR3T-RUST-TOKEN";
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let base = std::env::var("API_URL").unwrap_or_else(|_| "http://localhost:8000".to_string());
    let c = Client::new();
    c.get(format!("{base}/items/{}", 3)).bearer_auth(TOKEN).send().await?;
    c.post(format!("{base}/nowhere")).send().await?;
    let unsent = c.delete(format!("{base}/items/1"));
    c.get(format!("{}?api_key={}", base, TOKEN)).send().await?;
    Ok(())
}
''',
    "api/requirements.txt": "fastapi\n",
    "api/main.py": "from fastapi import FastAPI\n\napp = FastAPI()\n\n\n@app.get('/items/{item_id}')\n"
                   "async def item(item_id: int):\n    return {}\n",
}


def test_end_to_end_three_level_resolution(on, monkeypatch):
    monkeypatch.setenv("SADE_LANG_PYTHON", "1")
    out = scan_snapshot(snapshot(FLOW), "scan-1")
    validate_artifacts(out)
    flow = out["code_flow.json"]
    nodes = flow["nodes"]
    edges = sorted(((nodes[edge["from"]]["name"], edge["http_call"]["method"], edge["http_call"]["path"],
                     (nodes.get(edge["to"]) or {}).get("name"), edge["resolution"],
                     (edge.get("target_api") or {}).get("path"), edge["evidence"][0]["line"])
                    for edge in flow["edges"] if edge["kind"] == "http_call"), key=str)
    assert edges == [("agent", "GET", "/", "api", "candidate", None, 10),
                     ("agent", "GET", "/items/3", "api", "resolved", "/items/{item_id}", 7),
                     ("agent", "POST", "/nowhere", "api", "candidate", None, 8)]
    assert "S3CR3T" not in dump(out)


def test_env_macro_never_links_through_the_deployment_environment(on):
    # Compose sets API_URL for agent, but env!("API_URL") was fixed when agent was built: no link to api
    flow = {**FLOW, "agent/src/main.rs": '''use reqwest::Client;
#[tokio::main]
async fn main() -> Result<(), reqwest::Error> {
    Client::new().get(concat!(env!("API_URL"), "/items/3")).send().await?;
    Ok(())
}
'''}
    out = scan_snapshot(snapshot(flow), "scan-1")
    validate_artifacts(out)
    flow_out = out["code_flow.json"]
    edges = [edge for edge in flow_out["edges"] if edge["kind"] == "http_call"]
    assert len(edges) == 1 and edges[0]["to"] not in flow_out["nodes"]
    assert "env!(API_URL) is fixed at build time" in dump(out)


def test_switch_off_reads_no_rust(monkeypatch):
    monkeypatch.setenv("SADE_LANG_RUST", "0")
    monkeypatch.setenv("SADE_LANG_PYTHON", "0")
    out = scan_snapshot(snapshot(FLOW), "scan-1")
    assert not [edge for edge in out["code_flow.json"]["edges"] if edge["kind"] == "http_call"]


# ---------- independent review: no value without proof ----------

def test_an_option_env_fallback_secret_never_reaches_the_output(on):
    flow = {**FLOW, "agent/src/main.rs": '''use reqwest::Client;
#[tokio::main]
async fn main() -> Result<(), reqwest::Error> {
    let c = Client::new();
    c.get(format!("https://api.telegram.org/bot{}/send", option_env!("BOT_TOKEN").unwrap_or("123456:S3CR3T-abc")))
        .send().await?;
    c.get(match option_env!("API_KEY") { Some(v) => v, None => "S3CR3T-KEY" }).send().await?;
    Ok(())
}
'''}
    out = scan_snapshot(snapshot(flow), "scan-1")
    assert "fixed at build time" in dump(out)
    assert "S3CR3T" not in dump(out)


def test_a_method_is_only_a_literal_written_there():
    # R-RQ-13: a string near parse / from_bytes is not the method unless it is what is parsed
    code = {"main.rs": "use reqwest::{Client, Method};\n" + '''async fn f(c: Client) {
    let m: Method = std::env::var("VERB").unwrap().parse().unwrap();
    c.request(m, "http://svc/x").send().await;
    let n = Method::from_bytes(lookup("delete").as_bytes()).unwrap();
    c.request(n, "http://svc/y").send().await;
    c.request(Method::from_bytes(b"PURGE").unwrap(), "http://svc/z").send().await;
    c.request("PATCH".parse::<Method>().unwrap(), "http://svc/w").send().await;
}
fn lookup(k: &str) -> String { std::env::var(k).unwrap() }
'''}
    assert [method for method, _ in _calls(_analyze(code))] == [None, None, "PURGE", "PATCH"]


def test_url_rules_for_set_path_and_segments():
    # R-RQ-36: set_path needs the whole address and keeps the query; path "/" has no segment; "." / ".." skipped
    code = {"main.rs": "use reqwest::{Client, Url};\n" + '''async fn f(c: Client) -> Result<(), Box<dyn std::error::Error>> {
    let mut u = Url::parse(&format!("http://{}", std::env::var("PEER_HOST")?))?;
    u.set_path("/api/items");
    c.get(u).send().await?;
    let mut q = Url::parse("http://svc:1/old?x=1")?;
    q.set_path("/new");
    c.get(q).send().await?;
    let mut h = Url::parse("http://svc:8080")?;
    h.path_segments_mut().unwrap().push("api");
    c.get(h).send().await?;
    let mut d = Url::parse("http://svc:8080/a")?;
    d.path_segments_mut().unwrap().push(".").push("..").push("b");
    c.get(d).send().await?;
    Ok(())
}
'''}
    compose = "services:\n  svc:\n    build: ./svc\n    environment:\n      PEER_HOST: peer:9000\n  peer:\n    image: x\n"
    analysis = _analyze(code, extra={"compose.yaml": compose})
    assert _calls(analysis) == [("GET", None), ("GET", "http://svc:1/new?x=REDACTED"), ("GET", "http://svc:8080/api"),
                                ("GET", "http://svc:8080/a/b")]
    assert _facts(analysis)[0].url == [Unknown("set_path on a URL whose address is not known")]


def test_format_specs_change_the_text():
    # R-RQ-31: {:?} of a string quotes it, {:>8} pads it: Unknown; {:?} of an integer is the integer
    code = {"main.rs": HEAD + '''const BASE: &str = "http://api";
async fn f(c: Client, n: u32) {
    let name = "bob";
    c.get(format!("{}/users/{:?}", BASE, name)).send().await;
    c.get(format!("{BASE}/users/{name:>8}")).send().await;
    c.get(format!("{BASE}/n/{n:?}/{:?}", 7)).send().await;
}
async fn g(c: &Client) { f(c.clone(), 5).await; }
'''}
    analysis = _analyze(code)
    assert _calls(analysis) == [("GET", None), ("GET", None), ("GET", "http://api/n/5/7")]
    assert _facts(analysis)[0].url[-1] == Unknown("format! spec {:?} changes how the value is written; it is not read")


def test_call_sites_need_the_receiver_type():
    # R-RQ-17: Api::fetch's call sites are calls on an Api; HashMap::get / another type's fetch / its own body are not
    code = {"main.rs": "use reqwest::Client;\nuse std::collections::HashMap;\n" + '''pub struct Api { http: Client }
impl Api {
    pub async fn get(&self, path: &str) -> reqwest::Result<reqwest::Response> {
        self.http.get(format!("http://peer:9000/{}", path)).send().await
    }
}
async fn g(api: &Api, m: HashMap<&str, &str>, cache: &Cache) {
    api.get("users").await;
    let _ = m.get("content-type");
    cache.get("admin");
    Api::get(api, "orders").await;
}
'''}
    analysis = _analyze(code)
    assert _calls(analysis) == [("GET", "http://peer:9000/users"), ("GET", "http://peer:9000/orders")]
    assert _without(code, 'Api::get(api, "orders").await;') == [("GET", "http://peer:9000/users")]
    assert _without(code, 'api.get("users").await;') == [("GET", "http://peer:9000/orders")]
    unknown = {"main.rs": HEAD + '''pub struct Api { http: Client }
impl Api {
    pub async fn fetch(&self, path: &str) { self.http.get(format!("http://peer:9000{}", path)).send().await; }
}
async fn g(api: &Api) { api.fetch("/a").await; let x = make(); x.fetch("/b").await; }
'''}
    analysis = _analyze(unknown)
    assert _calls(analysis) == [("GET", "http://peer:9000/a")]
    assert any("fn fetch may also be called at svc/src/main.rs:7" in issue
               for issue in _issues(analysis, "HTTP_CLIENT_UNRESOLVED"))


def test_structs_are_keyed_by_module_and_an_unknown_owner_is_not_guessed():
    # R-RQ-38: two Config structs; a field of a value whose type is not known is Unknown
    code = {"main.rs": HEAD + '''mod a { pub struct Config { pub url: String } pub fn mk() -> Config { Config { url: "http://a:1/x".to_string() } } }
mod b { #[derive(serde::Deserialize)] pub struct Config { pub url: String } }
struct Local { base: String }
fn mk() -> Local { Local { base: "http://local:1".into() } }
async fn f(c: Client, cfg: b::Config, other: a::Config) {
    c.get(&cfg.url).send().await;
    c.get(&other.url).send().await;
    let s = other_crate::settings();
    c.get(&s.base).send().await;
}
'''}
    analysis = _analyze(code)
    assert [call.url for call in _facts(analysis)] == [[Unknown("config struct field: b::Config.url")],
                                                      [Literal("http://a:1/x")],
                                                      [Unknown("field base: owner type not known")]]


def test_local_consts_and_use_aliases_resolve_like_rust():
    # R-RQ-30: the innermost block's const; `use crate::other as cfg` wins over a root module named cfg
    code = {"main.rs": HEAD + '''mod cfg { pub const URL: &str = "http://root-cfg/x"; }
mod other { pub const URL: &str = "http://other/x"; }
mod a { use crate::other as cfg; use reqwest::Client;
  pub async fn f(c: Client) { c.get(cfg::URL).send().await; } }
async fn g(c: Client, flag: bool) {
    if flag { const U: &str = "http://a/1"; c.get(U).send().await; }
    else { const U: &str = "http://b/2"; c.get(U).send().await; }
}
'''}
    assert sorted(url for _, url in _calls(_analyze(code))) == ["http://a/1", "http://b/2", "http://other/x"]


def test_functions_and_type_aliases_resolve_by_path():
    # R-RQ-19 / 37: ext::base_url() is not the crate's base_url(); a type alias of another file is not this one's
    code = {"main.rs": HEAD + '''mod a;
mod b;
fn base_url() -> String { "http://own:1".into() }
async fn f(c: Client) {
    c.get(ext::base_url()).send().await;
    c.get(base_url()).send().await;
}
''', "a.rs": 'type Http = reqwest::Client;\npub async fn f(c: Http) { c.get("http://x/a").send().await; }\n',
            "b.rs": 'use reqwest;\ntype Http = other::Thing;\npub async fn g(c: Http) { c.get("http://x/b").send().await; }\n'}
    analysis = _analyze(code)
    assert sorted(_calls(analysis), key=str) == sorted([("GET", None), ("GET", "http://own:1"),
                                                        ("GET", "http://x/a")], key=str)
    assert any("svc/src/b.rs:3" in issue for issue in _issues(analysis, "HTTP_CLIENT_UNRESOLVED"))


def test_unproven_sends_and_executes_leave_an_issue():
    # S1 / S2: a builder kept in a let, an execute on a client not proven reqwest's
    code = {"main.rs": "use reqwest::{Client, Request};\n" + '''async fn f(r: Request) {
    let c = common::http_client();
    let rb = c.get("http://peer:9000/a");
    rb.send().await;
    c.execute(r).await;
}
'''}
    analysis = _analyze(code)
    assert _calls(analysis) == []
    issues = _issues(analysis, "HTTP_CLIENT_UNRESOLVED")
    assert any(issue.startswith("a .send() at svc/src/main.rs:5 is not read") for issue in issues)
    assert any(issue.startswith("a .execute() at svc/src/main.rs:6 is not read") for issue in issues)


def test_a_call_site_whose_argument_is_not_read_falls_back_to_the_declared_type():
    # S3: call(&x.inner, ..) with x of another crate: the parameter's declared &Client is the proof
    code = {"main.rs": HEAD + '''async fn call(c: &Client, path: &str) { c.get(format!("http://peer:9000{}", path)).send().await; }
async fn g(x: &ext::Holder) { call(&x.inner, "/a").await; }
async fn h(c: Client) { call(&c, "/b").await; }
'''}
    assert _calls(_analyze(code)) == [("GET", "http://peer:9000/a"), ("GET", "http://peer:9000/b")]
    assert _without(code, 'call(&c, "/b").await;') == [("GET", "http://peer:9000/a")]


def test_cargo_lock_and_workspace_root_that_are_not_toml_are_noted():
    files = {"Cargo.toml": '[workspace\nmembers = ["m"]\n',
             "m/Cargo.toml": '[package]\nname = "m"\n[dependencies]\nhttp = { workspace = true }\n',
             "n/Cargo.toml": '[package]\nname = "n"\n[dependencies]\nreqwest = "0.12"\n',
             "n/Cargo.lock": '[[package]\nname = "reqwest"\n'}
    notes = []
    crates = {crate.name: crate for crate in reqwest_crates(files, None, notes)}
    # N5: nothing names reqwest, so m is no service; the note stays
    assert sorted(crates) == ["n"] and any(note.startswith("m/Cargo.toml: Cargo.toml is not valid TOML") for note in notes)
    assert any("n/Cargo.lock is not valid TOML" in note for note in crates["n"].notes)
    # the invalid root names a renamed reqwest: m is read, with the note
    files["Cargo.toml"] = '[workspace\nmembers = ["m"]\nhttp = { package = "reqwest" }\n'
    crates = {crate.name: crate for crate in reqwest_crates(files, None)}
    assert any("Cargo.toml is not valid TOML" in note for note in crates["m"].notes)


def test_cargo_lock_entry_of_the_crate_itself_not_a_registry_namesake():
    # R-RQ-06: two lock entries named "svc"; the workspace member is the one without a source
    lock = ('[[package]]\nname = "reqwest"\nversion = "0.11.27"\n\n[[package]]\nname = "reqwest"\nversion = "0.12.28"\n\n'
            '[[package]]\nname = "svc"\nversion = "9.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n'
            'dependencies = ["reqwest 0.11.27"]\n\n[[package]]\nname = "svc"\nversion = "0.1.0"\n'
            'dependencies = ["reqwest 0.12.28"]\n')
    crates = reqwest_crates({"svc/Cargo.toml": CARGO, "svc/Cargo.lock": lock}, None)
    assert crates[0].version == "0.12.28"


# ---------- independent review, second pass ----------

API = """pub struct Api { http: Client }
pub trait Fetch { async fn fetch(&self, path: &str); }
impl Fetch for Api {
    async fn fetch(&self, path: &str) { self.http.get(format!("http://peer:9000{}", path)).send().await; }
}
"""


def test_a_generic_or_dyn_receiver_is_a_call_that_may_be_and_an_alias_is_followed():
    # N1: F: Fetch / &dyn Fetch may be Api: an issue each; type Shared = Arc<Api> is Api
    code = {"main.rs": "use reqwest::Client;\n" + API + """async fn g1(api: &Api) { api.fetch("/a").await; }
async fn g2<F: Fetch>(f: &F) { f.fetch("/b").await; }
async fn g3(f: &dyn Fetch) { f.fetch("/c").await; }
type Shared = std::sync::Arc<Api>;
async fn g4(s: Shared) { s.fetch("/d").await; }
"""}
    analysis = _analyze(code)
    assert _calls(analysis) == [("GET", "http://peer:9000/a"), ("GET", "http://peer:9000/d")]
    assert _without(code, 'api.fetch("/a").await;') == [("GET", "http://peer:9000/d")]
    issues = _issues(analysis, "HTTP_CLIENT_UNRESOLVED")
    assert [line for line in (8, 9) if any(f"may also be called at svc/src/main.rs:{line}," in issue
                                           for issue in issues)] == [8, 9]
    only = {"main.rs": "use reqwest::Client;\n" + API + 'async fn g2<F: Fetch>(f: &F) { f.fetch("/b").await; }\n'}
    facts = _facts(_analyze(only))
    assert "may be called at svc/src/main.rs:7" in facts[0].url[-1].reason


def test_calls_inside_macros_are_proven_like_the_others():
    # N3: info!(.., m.get(..)) is HashMap's get, join!(api.get(..)) is Api's
    code = {"main.rs": "use reqwest::Client;\nuse std::collections::HashMap;\n" + """pub struct Api { http: Client }
impl Api {
    pub async fn get(&self, path: &str) -> reqwest::Result<reqwest::Response> {
        self.http.get(format!("http://peer:9000/{}", path)).send().await
    }
}
async fn g(api: &Api, m: HashMap<&str, &str>) {
    api.get("users").await;
    tracing::info!("ct={:?}", m.get("content-type"));
    let _ = tokio::join!(api.get("orders"));
}
"""}
    analysis = _analyze(code)
    assert _calls(analysis) == [("GET", "http://peer:9000/users"), ("GET", "http://peer:9000/orders")]
    assert _without(code, 'api.get("users").await;') == [("GET", "http://peer:9000/orders")]
    assert _issues(analysis, "HTTP_CLIENT_UNRESOLVED") == []


def test_other_sdks_send_is_not_an_issue():
    # N2: aws-sdk / octocrab .send() in a reqwest file; a renamed reqwest is a path token, not "https://"
    code = {"main.rs": "use reqwest::Client;\n" + """pub struct S { http: Client, s3: aws_sdk_s3::Client }
impl S {
    async fn up(&self) { self.s3.put_object().bucket("b").key("k").send().await; }
    async fn gh(&self, o: &octocrab::Octocrab) { o.issues("a", "b").list().send().await; }
}
"""}
    assert _analyze(code).flow_issues == []
    renamed = '[package]\nname = "svc"\n[dependencies]\nhttp = { package = "reqwest", version = "0.12" }\n'
    code = {"main.rs": "use http::Client;\n", "aws.rs": """// docs: https://docs.aws.amazon.com
async fn up(c: &aws_sdk_s3::Client) { c.put_object().bucket("b").send().await; }
"""}
    assert _issues(_analyze(code, renamed), "HTTP_CLIENT_UNRESOLVED") == []


def test_the_owner_of_a_value_a_crate_function_returns():
    # N4: Config::new() -> Self, Api::new(c) -> Self, a Result<Self, E> through ?
    code = {"main.rs": "use reqwest::Client;\n" + """pub struct Config { base_url: String }
impl Config {
    pub fn new() -> Self { Config { base_url: "http://peer:9000".into() } }
    pub fn load() -> Result<Self, String> { Ok(Config { base_url: "http://peer:9000".into() }) }
}
pub struct Api { http: Client }
impl Api {
    pub fn new(http: Client) -> Self { Api { http } }
    pub async fn fetch(&self, p: &str) { self.http.get(format!("http://peer:9000{}", p)).send().await; }
}
async fn f(c: Client) -> Result<(), String> {
    let cfg = Config::new();
    c.get(&cfg.base_url).send().await;
    let loaded = Config::load()?;
    c.get(format!("{}/l", loaded.base_url)).send().await;
    let api = Api::new(c);
    api.fetch("/a").await;
    let unknown = other::make();
    c.get(&unknown.base_url).send().await;
    Ok(())
}
"""}
    analysis = _analyze(code)
    assert sorted(_calls(analysis), key=str) == sorted(
        [("GET", "http://peer:9000"), ("GET", "http://peer:9000/l"), ("GET", "http://peer:9000/a"), ("GET", None)],
        key=str)
    assert [Unknown("field base_url: owner type not known")] in [call.url for call in _facts(analysis)]


def test_a_url_fragment_is_never_recorded(on):
    # N6: reqwest never sends #fragment: it is dropped from every Call literal and every output
    flow = {**FLOW, "agent/src/main.rs": """use reqwest::{Client, Url};
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let c = Client::new();
    let mut u = Url::parse("http://api:8000/cb#access_token=S3CR3T")?;
    u.path_segments_mut().unwrap().push("x");
    c.get(u).send().await?;
    c.get("http://api:8000/items/3#access_token=S3CR3T").send().await?;
    Ok(())
}
"""}
    out = scan_snapshot(snapshot(flow), "scan-1")
    assert "S3CR3T" not in dump(out) and "access_token" not in dump(out)
    edges = [edge for edge in out["code_flow.json"]["edges"] if edge["kind"] == "http_call"]
    assert sorted(edge["http_call"]["path"] for edge in edges) == ["/cb/x", "/items/3"]


# ---------- final review ----------

def test_dyn_inside_a_generic_argument_keeps_the_owner():
    # R1: only a type that is itself dyn / impl (after &, Box, Arc, Rc) hides its owner
    code = {"main.rs": "use reqwest::Client;\nuse std::collections::HashMap;\n" + """pub struct Api { http: Client }
impl Api {
    pub fn new(http: Client) -> Result<Self, Box<dyn std::error::Error>> { Ok(Api { http }) }
    pub async fn get(&self, path: &str) { self.http.get(format!("http://peer:9000/{}", path)).send().await; }
}
async fn g(api: &Api, m: HashMap<String, Box<dyn Fn()>>) { api.get("users").await; let _ = m.get("content-type"); }
async fn h(c: Client) -> Result<(), Box<dyn std::error::Error>> { let api = Api::new(c)?; api.get("orders").await; Ok(()) }
"""}
    analysis = _analyze(code)
    assert _calls(analysis) == [("GET", "http://peer:9000/users"), ("GET", "http://peer:9000/orders")]
    assert _without(code, 'api.get("users").await; ') == [("GET", "http://peer:9000/orders")]
    assert _without(code, 'api.get("orders").await; ') == [("GET", "http://peer:9000/users")]
    assert _issues(analysis, "HTTP_CLIENT_UNRESOLVED") == []


def test_a_builder_helper_of_several_impls_on_an_unknown_receiver_is_an_issue():
    # R2: x.req(..) may be A::req or B::req, both returning a RequestBuilder
    code = {"main.rs": HEAD + """pub struct A { http: Client }
pub struct B { http: Client }
impl A { pub fn req(&self, p: &str) -> reqwest::RequestBuilder { self.http.get(format!("http://a:1{}", p)) } }
impl B { pub fn req(&self, p: &str) -> reqwest::RequestBuilder { self.http.get(format!("http://b:1{}", p)) } }
async fn f() { let x = ext::pick(); x.req("/x").send().await; }
"""}
    analysis = _analyze(code)
    assert _calls(analysis) == []
    assert _issues(analysis, "HTTP_CLIENT_UNRESOLVED") == [
        "a .send() at svc/src/main.rs:7 is not read as a reqwest request: req is a method of A, B; the type of its "
        "receiver at svc/src/main.rs:7 is not known"]


def test_a_helper_declared_to_return_a_request_builder_it_cannot_read_is_an_issue():
    # R2b: the body goes through a wrapper this scan does not read; the declared type says it is reqwest's
    code = {"main.rs": HEAD + """fn mk(c: &Client, u: &str) -> reqwest::RequestBuilder { middleware::wrap(c.get(u)) }
async fn f(c: Client) { mk(&c, "http://peer:9000/x").send().await; }
"""}
    analysis = _analyze(code)
    assert _calls(analysis) == []
    assert _issues(analysis, "HTTP_CLIENT_UNRESOLVED") == [
        "a .send() at svc/src/main.rs:4 is not read as a reqwest request: mk(..) returns a reqwest request this scan "
        "does not read"]


def test_the_mapper_keeps_where_an_unresolved_rust_call_is_made(on):
    # P1-6: a Rust call outside any API whose address is unknown keeps its file and line in result_flow
    from sade_analysis_worker.mapping import MappingInputs, build_results
    out = scan_snapshot(snapshot({"svc/Cargo.toml": CARGO, **{f"svc/src/{path}": text for path, text in _main(
        '    let c = Client::new();\n    c.get(std::env::args().nth(1).unwrap()).send().await?;').items()}}), "s")
    _, flow = build_results(MappingInputs("run", code_inventory=out["code_inventory.json"],
                                          code_flow=out["code_flow.json"], code_analysis={"status": "completed"}))
    rows = [row for row in flow["unresolved"] if row["kind"] == "http"]
    assert [(item["file"], item["line"], item["method"], item["api_key"]) for row in rows
            for item in row["http_evidence"]] == [("svc/src/main.rs", 5, None, None)]



P3_FORMAT = '''use reqwest::{Client, Method, RequestBuilder, Response, Url};

const BASE: &str = "https://svc.example";

async fn foo(c: &Client, base_url: &str, id: &str) -> reqwest::Result<()> {
    let url = format!("{}/items", base_url);
    c.get(&url).send().await?;
    c.get(format!("{BASE}/items/{id}")).send().await?;
    c.get(format!("{}/items/{}", BASE, id)).send().await?;
    reqwest::get(format!("https://svc.example/items/{id}")).await?;
    let b = Url::parse("https://svc.example/v9/").unwrap();
    c.get(b.join(&format!("items/{id}")).unwrap()).send().await?;
    let from_env = std::env::var("FOO_URL").expect("set");
    c.post(format!("{from_env}/items")).send().await?;
    Ok(())
}

struct Svc { c: Client, base: String }

impl Svc {
    fn req(&self, m: Method, p: &str) -> RequestBuilder {
        self.c.request(m, format!("{}/v9/{p}", self.base))
    }
    async fn bar(&self, id: u64) -> reqwest::Result<Response> {
        self.req(Method::PATCH, &format!("items/{id}")).send().await
    }
}
'''

P3_BUILDERS = '''use reqwest::{Client, Error, Method, RequestBuilder, IntoUrl};

const BASE: &str = "https://svc.example";
const ALIVE: &str = concat!(env!("FOO_BASE"), "/v9/alive");

mod api {
    use reqwest::{Client, RequestBuilder};
    pub fn list(c: &Client) -> RequestBuilder { c.get(format!("{}/items", super::BASE)) }
}
fn with_headers(rb: RequestBuilder) -> Result<RequestBuilder, Error> { Ok(rb.header("x-a", "1")) }

async fn foo(c: &Client, tok: Option<&str>) -> Result<(), Error> {
    let mut rb = api::list(c);
    if let Some(t) = tok { rb = rb.bearer_auth(t); }
    rb = with_headers(rb)?;
    rb.send().await?;
    let r = c.get(format!("{}/items", BASE)).build()?;
    c.execute(r).await?;
    let alive = c.get(ALIVE).send();
    tokio::spawn(alive);
    Ok(())
}

struct S { c: Client }
impl S {
    async fn rb_for(&self, u: impl IntoUrl) -> Result<RequestBuilder, Error> {
        Ok(self.c.request(Method::GET, u))
    }
    async fn go(&self, u: &str) -> Result<(), Error> {
        self.rb_for(u).await?.send().await?;
        Ok(())
    }
}

async fn letelse(host: &str) -> bool {
    let Ok(c) = Client::builder().build() else {
        return false;
    };
    let url = format!("http://{}/", host);
    c.get(&url).send().await.is_ok()
}
'''


def _paths(analysis) -> list:
    """(method, request path) of each Call, in source order."""
    ledger = analysis.ir_ledger
    return [(call.method, request_path(call, call_url(call, ledger.settings(call.service))[0]))
            for call in _facts(analysis)]


def test_runtime_format_arguments_are_placeholders_and_the_path_is_kept():
    # R-RQ-31 / 33 / 36 (fix_patterns P3-1): a parameter of an entry function is P; a base the scan cannot tell still
    # leaves the path after it, with each runtime value as {name}
    assert _paths(_analyze({"main.rs": P3_FORMAT})) == [
        ("GET", "/items"), ("GET", "/items/{id}"), ("GET", "/items/{id}"), ("GET", "/items/{id}"),
        ("GET", "/v9/items/{id}"), ("POST", "/items"), ("PATCH", "/v9/items/{id}")]


def test_builders_from_helpers_reassigned_async_and_a_let_else_client():
    # R-RQ-15 / 16 / 17 / 18 / 32 / 34 and R-RQ-10 (fix_patterns P3-2, misc-17): one request per send / execute,
    # read where the builder was made; concat!(env!(..), "/v9/alive") keeps its path
    analysis = _analyze({"main.rs": P3_BUILDERS})
    assert _paths(analysis) == [("GET", "/items"), ("GET", "/items"), ("GET", "/v9/alive"), ("GET", None),
                                ("GET", "/")]
    assert not _issues(analysis, "HTTP_CLIENT_UNRESOLVED")



def test_a_function_handed_on_as_a_value_or_called_from_a_bin_target_is_not_an_entry_point():
    # R-RQ-31: only a function named nowhere else is an entry whose parameters are runtime values; one handed on as a
    # value or called from another target keeps its argument unknown, so "/{path}" is never matched as a template
    code = HEAD + '''async fn fetch(c: Client, path: &'static str) {
    c.get(format!("http://users:8000/{path}")).send().await;
}
async fn run(c: Client) {
    let f = fetch;
    f(c, "api/v2/users").await;
}
'''
    assert _paths(_analyze({"main.rs": code})) == [("GET", None)]
    bin_code = HEAD + '''pub async fn fetch(c: &Client, path: &str) {
    c.get(format!("http://users:8000/{path}")).send().await;
}
'''
    analysis = _analyze({"lib.rs": bin_code}, extra={"svc/src/bin/tool.rs": "fn main() { svc::fetch(&c, \"api\"); }\n"})
    assert _paths(analysis) == [("GET", None)]


def test_a_value_right_after_a_literal_host_is_not_taken_for_the_origin():
    from sade_code_worker.scan.ir.facts import Param as P
    from sade_code_worker.scan.ir.links import _path_after_origin
    assert _path_after_origin([Literal("http://svc"), P("prefix"), Literal("/items")]) is None
    assert _path_after_origin([Literal("http://"), P("host"), Literal(":8080/items/"), P("id")]) == "/items/{id}"


def test_a_request_function_named_as_a_value_is_listed_and_a_picked_one_says_so():
    # before the re-review: Client::get called by its path, kept in a let or picked by an if / match (no silent loss)
    code = {"main.rs": HEAD + '''async fn f(c: Client, flag: bool) {
    Client::get(&c, "http://x/a").send().await;
    let g = if flag { Client::get } else { Client::post };
    g(&c, "http://x/b").send().await;
    (match flag { true => Client::get, false => Client::delete })(&c, "http://x/c").send().await;
    let h = Client::put;
    h(&c, "http://x/d").send().await;
}
'''}
    analysis = _analyze(code)
    assert _calls(analysis) == [
        ("GET", "http://x/a"), ("GET", "http://x/b"), ("POST", "http://x/b"),
        ("GET", "http://x/c"), ("DELETE", "http://x/c"), ("PUT", "http://x/d")]
    assert [call.conditional for call in _facts(analysis)] == [False, True, True, True, True, False]
    assert not _issues(analysis, "HTTP_CLIENT_UNRESOLVED")


def test_called_builder_closure_retains_each_source_arm_and_static_path():
    code = {"main.rs": """use reqwest::blocking::{Client, RequestBuilder};
fn run(flag: bool) {
    let c = Client::new();
    let base = std::env::var("REMOTE").unwrap();
    let send = |b: RequestBuilder| b.header("x", "ignored").send();
    let _draft = c.delete(format!("{base}/draft"));
    let request = if flag { c.get(format!("{base}/read")) } else { c.post(format!("{base}/write")) };
    let _ = send(request);
    let _ = send(c.patch("http://x/other"));
    { let send = |b: RequestBuilder| drop(b); send(c.put("http://x/dropped")); }
    let _unused = |b: RequestBuilder| b.send();
}
"""}
    analysis = _analyze(code)
    assert _paths(analysis) == [("GET", "/read"), ("POST", "/write"), ("PATCH", "/other")]
    assert [call.conditional for call in _facts(analysis)] == [True, True, False]
    assert not _issues(analysis, "HTTP_CLIENT_UNRESOLVED")


def test_async_closure_future_must_be_consumed_and_method_candidates_survive():
    code = {"main.rs": """use reqwest::{Client, Method, RequestBuilder};
async fn run(c: Client, flag: bool) {
    let send = |b: RequestBuilder| async move { b.send().await };
    let method = if flag { Method::PUT } else { Method::DELETE };
    send(c.request(method, "http://x/sent")).await;
    let _ = send(c.get("http://x/dropped"));
    let _draft = c.head("http://x/draft");
}
"""}
    assert _paths(_analyze(code)) == [("PUT", "/sent"), ("DELETE", "/sent")]


def test_delegated_opaque_requests_have_one_transport_site_with_both_callers():
    code = {"main.rs": """use reqwest::{blocking::Client, blocking::Request};
struct Sender { client: Client }
impl Sender {
    fn deliver(&self, request: Request) { let _ = self.client.execute(request); }
}
fn first(client: &Sender, request: Request) { client.deliver(request); }
fn second(client: &Sender, request: Request) { client.deliver(request); }
"""}
    analysis = _analyze(code)
    assert _calls(analysis) == [(None, None)]
    transport, = _facts(analysis)
    assert transport.location.line == 4
    assert [site.line for site in transport.evidence] == [6, 7]
