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


def test_sdk_origins_and_late_binding_are_scoped_to_mounted_middleware():
    files = {
        "package.json": json.dumps({"name":"catalog","scripts":{"start":"node main.js"},"dependencies":{"express":"4","contentful":"10"}}),
        "main.js": """
const app = require('express')();
const {createClient: make} = require('contentful');
const saved = make({host:'catalog.example'});
let delayed = null;
function install(req, res, next) { delayed = make({host: req.headers.host}); next(); }
function pick() { return delayed; }
app.use('/one', install);
app.get('/one', (req, res) => pick().getEntries().then(rows => res.json(rows)));
app.get('/two', (req, res) => saved.getSpace().then(rows => res.json(rows)));
app.get('/decoy', (req, res) => ({getEntries(){return [];}}).getEntries());
app.get('/without-install', (req, res) => pick().getEntries());
app.listen(3000);
""",
    }
    flow = _flow(files)
    rows = {e["entry_api"]["path"]:e for e in flow["edges"] if e.get("entry_api")}
    assert set(rows) == {"/one", "/two"}
    assert rows["/one"]["resolution"] == "unresolved" and rows["/one"]["conditional_call"]
    assert flow["nodes"][rows["/two"]["to"]]["host"] == "catalog.example"
    assert all(e["http_call"] == {"method":"GET","path":None,"library":"contentful"} for e in rows.values())


def test_imported_repository_alternatives_and_unconsumed_cursor():
    files = {
        "package.json": json.dumps({"name": "locator", "scripts": {"start": "node main.js"},
                                    "dependencies": {"express": "5", "mongodb": "6"}}),
        "lookup.js": """
import {MongoClient as Client} from 'mongodb';
const points = new Client('mongodb://example.internal:27017/geo').db().collection('points');
const cached = { locate() { return points.findOne({active: true}); } };
const remote = { locate() { return fetch('https://locator.example/active'); } };
export const lookup = process.env.CACHE ? cached : remote;
export function makeCursor() { return points.find({}); }
""",
        "main.js": """
import express from 'express';
import {lookup, makeCursor} from './lookup.js';
const app = express();
app.get('/locate', () => lookup.locate());
app.get('/cursor', () => makeCursor());
app.listen(3000);
""",
    }
    def calls(source):
        return [(e["entry_api"]["path"], e["kind"], bool(e.get("conditional_call"))) for e in _flow(source)["edges"]
                if e.get("entry_api")]
    assert sorted(calls(files)) == [("/locate", "database_access", True), ("/locate", "http_call", True)]
    files["lookup.js"] = files["lookup.js"].replace("process.env.CACHE", "true")
    assert calls(files) == [("/locate", "database_access", False)]


def test_repository_delegation_respects_imports_exports_and_driver_condition():
    files = {
        "package.json": json.dumps({"name":"warehouse","dependencies":{"@nestjs/core":"10","@nestjs/common":"10"}}),
        "src/main.ts": """
import {NestFactory} from '@nestjs/core';
import {Module, Controller, Get, Injectable} from '@nestjs/common';
abstract class Store { abstract all(): void; }
@Injectable() class Local { all(){ return fetch('https://first.example'); } }
@Injectable() class Remote { all(){ return fetch('https://second.example'); } }
@Injectable() class Hidden { all(){ return fetch('https://hidden.example'); } }
@Module({providers:[{provide:Store,useClass:Local}],exports:[Store]}) class Primary {}
@Module({providers:[{provide:Store,useClass:Remote}],exports:[Store]}) class Secondary {}
@Module({providers:[{provide:Store,useClass:Hidden}]}) class Private {}
const chosen = process.env.DRIVER === 'remote' ? Secondary : Primary;
@Controller('list') class Items { constructor(private readonly repo: Store){} @Get() list(){ return this.repo.all(); } }
@Module({imports:[chosen,Private],controllers:[Items]}) class AppModule {}
async function start(){ const app=await NestFactory.create(AppModule); await app.listen(9090); } start();
""",
    }
    flow = _flow(files)
    def attached(flow):
        return {flow["nodes"][e["to"]]["host"]:bool(e.get("conditional_call")) for e in flow["edges"] if e.get("entry_api")}
    assert attached(flow) == {"first.example":True, "second.example":True}
    files["src/main.ts"] = files["src/main.ts"].replace("process.env.DRIVER === 'remote'", "false")
    assert attached(_flow(files)) == {"first.example":False}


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
