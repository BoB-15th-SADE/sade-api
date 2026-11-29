"""Flow origins and URLs must survive shared helpers without crossing request boundaries."""
import json

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.analysis.sensitive.validation import validate_bundle


def _flow(files):
    result = scan_snapshot(SourceSnapshot("example/test", "https://github.com/example/test", "a" * 40, None, files), "origins")
    flow = result["code_flow.json"]
    validate_bundle({"flow": flow, "inventory": result["code_inventory.json"],
                     "openapi": {k[len("OpenAPI/"):-5]: v for k, v in result.items() if k.startswith("OpenAPI/")}})
    return flow


def test_shared_forwarder_keeps_each_invocation_and_background_provenance():
    files = {
        "package.json": json.dumps({"name": "test", "scripts": {"start": "node app.js"}, "dependencies": {"fastify": "5"}}),
        "app.js": """
import fastify from 'fastify';
const app = fastify();
async function send(url, method) { await fetch(url, { method }); }
app.get('/alpha', async () => {
    await send('https://first.example/a', 'POST');
    await send('https://second.example/b', 'PUT');
    await send('https://first.example/a', 'POST');
    const never = () => fetch('https://not-called.example/x');
});
app.get('/beta', async () => send('https://third.example/c', 'PATCH'));
function boot() { fetch('https://startup.example/status'); }
function tick() { fetch('https://scheduled.example/status'); }
function unused() { fetch('https://unknown.example/status'); }
function runHooks(options) { options.before(); }
runHooks({ before: () => fetch('https://migration.example/db'), never: () => fetch('https://uninvoked.example/db') });
boot();
setInterval(tick, 1000);
app.listen({ port: 8000 });
""",
    }
    flow = _flow(files)
    nodes = flow["nodes"]
    by_host = {nodes[edge["to"]]["host"]: edge for edge in flow["edges"] if edge["kind"] == "http_call"}
    assert set(by_host) == {"first.example", "second.example", "third.example", "startup.example",
                            "scheduled.example", "unknown.example", "migration.example", "uninvoked.example",
                            "not-called.example"}
    for host, path, method in [("first.example", "/alpha", "POST"), ("second.example", "/alpha", "PUT"),
                               ("third.example", "/beta", "PATCH")]:
        assert by_host[host]["entry_api"]["path"] == path
        assert by_host[host]["http_call"]["method"] == method
    assert by_host["startup.example"]["entry_origin"]["kind"] == "startup"
    assert by_host["scheduled.example"]["entry_origin"]["kind"] == "scheduled"
    assert by_host["migration.example"]["entry_origin"]["kind"] == "startup"
    assert "entry_origin" not in by_host["uninvoked.example"]
    assert "entry_api" not in by_host["unknown.example"] and "entry_origin" not in by_host["unknown.example"]
    assert "entry_api" not in by_host["not-called.example"]
    first = [e for e in flow["edges"] if e["kind"] == "http_call" and nodes[e["to"]]["host"] == "first.example"]
    assert len({e["via"][-1]["line"] for e in first}) == 2


def test_typed_injected_dependency_only_links_the_called_adapter_method():
    flow = _flow({
        "package.json": json.dumps({"name": "service", "scripts": {"start": "tsx main.ts"},
                                    "dependencies": {"fastify": "5", "ioredis": "5"}}),
        "main.ts": """
import fastify from 'fastify';
import Redis from 'ioredis';
interface Slots { cache: { lookup(k: string): unknown; store(k: string): unknown } }
function makeCache(): Slots {
    const client = new Redis(process.env.CACHE_URL);
    const cache = process.env.ON ? { lookup: k => client.get(k), store: k => client.set(k, 'x') }
                                 : { lookup: k => null, store: k => null };
    return { cache };
}
function routes(app, slots: Slots) {
    app.get('/entry', () => slots.cache.lookup('entry'));
    app.post('/item', () => slots.cache.store('item'));
    app.get('/health', () => 'ok');
}
const app = fastify();
routes(app, makeCache());
app.listen({ port: 4000 });
""",
    })
    api_edges = [e for e in flow["edges"] if e["kind"] == "database_access" and e.get("entry_api")]
    assert {(e["entry_api"]["path"], e["database"]["operation"]) for e in api_edges} == {
        ("/entry", "read"), ("/item", "write")}
    assert all(e["conditional_call"] for e in api_edges)
