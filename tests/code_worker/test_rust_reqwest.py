"""Rust reqwest stage 4: the Cargo, client / send and URL-source rules of clients_db.md D (the R-RQ IDs are in each
test's name or comment). Every S3CR3T value is a planted secret that must not reach any output."""

import pytest

from .pyrs_fixtures import dump, snapshot
from sade_code_worker.pyrs_sources import unsupported_dependencies
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.compose_config import analyze_compose
from sade_code_worker.scan.contract_validation import validate_artifacts
from sade_code_worker.scan.ir.facts import EnvRef, Literal, Param, Unknown
from sade_code_worker.scan.ir.links import call_url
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
    assert len(crates["f"].notes) == 2                                  # optional + target-only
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
                              'fn g() { let a = 1; f(&Client::new(), pick(a)); }\n'}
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
    # R-RQ-32 / 34 / 35: compile-time values are EnvRef with a note
    code = {"main.rs": HEAD + '''const URL: &str = concat!("https://", "api.example.com", "/v1");
const BASE: &str = env!("API_BASE");
const OPT: &str = match option_env!("OPT_BASE") { Some(v) => v, None => "http://localhost:8080" };
async fn f(c: Client) {
    c.get(URL).send().await;
    c.get(concat!(env!("API_BASE"), "/v1")).send().await;
    c.get(OPT).send().await;
    c.get(option_env!("OPT2").unwrap_or("http://localhost:9090")).send().await;
}
'''}
    analysis = _analyze(code)
    assert [call.url for call in _facts(analysis)] == [
        [Literal("https://api.example.com/v1")], [EnvRef("API_BASE"), Literal("/v1")],
        [EnvRef("OPT_BASE", "http://localhost:8080")], [EnvRef("OPT2", "http://localhost:9090")]]
    assert any("API_BASE is read when the crate is compiled (env!)" in issue
               for issue in _issues(analysis, "HTTP_CLIENT_UNRESOLVED"))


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
    assert calls[5:] == [("GET", "http://svc:1/v2/items?page=REDACTED&api_key=REDACTED"), ("GET", "http://svc:1/base/x")]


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


def test_an_untyped_client_is_kept_with_its_reason():
    code = {"main.rs": HEAD + 'async fn f() { let c = make_somewhere(); }\n'
                              'async fn g(x: X) { x.inner.get("http://x/a").send().await; }\n'}
    analysis = _analyze(code)
    assert _calls(analysis) == [("GET", "http://x/a")]
    assert any("has no type this scan reads" in issue for issue in _issues(analysis, "HTTP_CLIENT_UNRESOLVED"))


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


def test_switch_off_reads_no_rust(monkeypatch):
    monkeypatch.delenv("SADE_LANG_RUST", raising=False)
    monkeypatch.delenv("SADE_LANG_PYTHON", raising=False)
    out = scan_snapshot(snapshot(FLOW), "scan-1")
    assert not [edge for edge in out["code_flow.json"]["edges"] if edge["kind"] == "http_call"]
