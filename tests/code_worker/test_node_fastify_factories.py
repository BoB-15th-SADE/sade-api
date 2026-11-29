"""Fastify registration patterns from a real pnpm monorepo (reported 5 of 151 endpoints): aliases of the instance,
route factories evaluated per call site, an endpoint table in a workspace package, zod schemas, a standby server,
and the database / cache clients the services use."""

import json

from sade_code_worker.analysis.sensitive.validation import validate, validate_flow
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot


def _scan(files):
    return scan_snapshot(SourceSnapshot("acme/home", "https://github.com/acme/home", "e" * 40, None, files), "scan-ff")


def _apis(artifacts):
    return [(api["method"], api["path"]) for api in artifacts["code_inventory.json"]["apis"]]


def _app(body: str, extra: dict | None = None) -> dict:
    return {"package.json": json.dumps({"name": "api", "dependencies": {"fastify": "5"}}),
            "src/server.ts": ("import Fastify from 'fastify';\nimport { build } from './build';\n"
                              "const app = Fastify();\nbuild(app);\napp.listen({ port: 3000 });\n"),
            "src/build.ts": body, **(extra or {})}


def test_case_a_an_alias_of_the_instance_registers_routes():
    files = _app("export function build(app) {\n  const typed = app.withTypeProvider();\n  typed.get('/b', async () => 1);\n"
                 "  const same = app;\n  same.post('/c', async () => 1);\n}\n")
    assert sorted(_apis(_scan(files))) == [("GET", "/b"), ("POST", "/c")]


def test_case_b_a_route_factory_is_evaluated_at_each_call_site():
    files = _app("const T = { 'x.get': { method: 'GET', path: '/d' }, 'x.put': { method: 'PUT', path: '/d/:id' } };\n"
                 "function router(app) {\n  return function route(name, h) {\n    const e = T[name];\n"
                 "    app.route({ method: e.method, url: e.path, handler: h });\n  };\n}\n"
                 "export function build(app) {\n  const route = router(app);\n  route('x.get', async () => 1);\n"
                 "  route('x.put', async () => 2);\n}\n")
    artifacts = _scan(files)
    assert sorted(_apis(artifacts)) == [("GET", "/d"), ("PUT", "/d/{id}")]
    assert artifacts["code_inventory.json"]["scan"]["status"] != "failed"


CONTRACTS = {
    "packages/contracts/package.json": json.dumps({"name": "@acme/contracts", "main": "./src/index.ts",
                                                   "types": "./src/index.ts", "exports": {".": "./src/index.ts"},
                                                   "dependencies": {"zod": "3"}}),
    "packages/contracts/src/index.ts": "export * from './endpoints';\n",
    "packages/contracts/src/endpoints.ts": (
        "import { z } from 'zod';\n"
        "export type Endpoint = { method: string; path: string; auth: string };\n"
        "const def = <const E extends Endpoint>(e: E) => e;\n"
        "export const endpoints = {\n"
        "  'news.list': def({ method: 'GET', path: '/api/news', auth: 'none',\n"
        "    query: z.object({ page: z.coerce.number().int().optional() }),\n"
        "    response: z.object({ items: z.array(z.object({ id: z.string(), title: z.string() })) }) }),\n"
        "  'news.get': def({ method: 'GET', path: '/api/news/:id', auth: 'optional', params: z.object({ id: z.string().uuid() }),\n"
        "    response: z.object({ id: z.string(), title: z.string() }) }),\n"
        "  'inquiry.create': def({ method: 'POST', path: '/api/inquiries', auth: 'none',\n"
        "    body: z.object({ name: z.string(), email: z.string().email(), phone: z.string().optional() }),\n"
        "    response: z.object({ id: z.string() }) }),\n"
        "  'admin.news.delete': def({ method: 'DELETE', path: '/api/admin/news/:id', auth: 'admin',\n"
        "    params: z.object({ id: z.string() }), response: z.object({ ok: z.boolean() }) }),\n"
        "} as const;\n"),
}
MONOREPO = {
    "package.json": json.dumps({"name": "site", "private": True}),
    "pnpm-workspace.yaml": "packages:\n  - apps/*\n  - packages/*\n",
    **CONTRACTS,
    "apps/api/package.json": json.dumps({"name": "@acme/api", "dependencies": {
        "fastify": "^5.0.0", "fastify-type-provider-zod": "^4.0.0", "@acme/contracts": "workspace:*",
        "drizzle-orm": "^0.36.0", "postgres": "^3.4.0", "ioredis": "^5.4.0", "zod": "3"}}),
    "apps/api/src/lib/route.ts": (
        "import type { ZodTypeProvider } from 'fastify-type-provider-zod';\nimport { endpoints } from '@acme/contracts';\n"
        "export function router(app, deps) {\n  const typed = app.withTypeProvider<ZodTypeProvider>();\n"
        "  return function route(name, handler) {\n    const e = endpoints[name];\n"
        "    typed.route({ method: e.method, url: e.path,\n"
        "      schema: { params: e.params, querystring: e.query, body: e.body, response: { 200: e.response } },\n"
        "      handler: async (req, reply) => handler(req, reply, deps) });\n  };\n}\n"),
    "apps/api/src/db.ts": ("import postgres from 'postgres';\nimport { drizzle } from 'drizzle-orm/postgres-js';\n"
                           "import { pgTable, text } from 'drizzle-orm/pg-core';\nimport Redis from 'ioredis';\n"
                           "export const client = postgres(process.env.DATABASE_URL);\nexport const db = drizzle(client);\n"
                           "export const redis = new Redis(process.env.REDIS_URL);\n"
                           "export const news = pgTable('news', { id: text('id'), title: text('title') });\n"
                           "export const inquiries = pgTable('inquiries', { id: text('id'), email: text('email') });\n"),
    "apps/api/src/modules/news.ts": (
        "import { router } from '../lib/route';\nimport { db, news, redis } from '../db';\n"
        "export function newsRoutes(app, deps) {\n  const route = router(app, deps);\n"
        "  route('news.list', async () => { const cached = await redis.get('news'); return db.select().from(news); });\n"
        "  route('news.get', async (req) => db.select().from(news));\n"
        "  route('admin.news.delete', async (req) => db.delete(news));\n}\n"),
    "apps/api/src/modules/inquiry.ts": (
        "import { router } from '../lib/route';\nimport { db, inquiries } from '../db';\n"
        "export function inquiryRoutes(app, deps) {\n  const route = router(app, deps);\n"
        "  route('inquiry.create', async (req) => {\n    const { name, email, phone } = req.body;\n"
        "    await db.insert(inquiries).values({ name, email, phone });\n    return { id: '1' };\n  });\n}\n"),
    "apps/api/src/app.ts": ("import Fastify from 'fastify';\nimport { newsRoutes } from './modules/news';\n"
                            "import { inquiryRoutes } from './modules/inquiry';\n"
                            "export function buildApp(deps) {\n  const app = Fastify();\n  newsRoutes(app, deps);\n"
                            "  inquiryRoutes(app, deps);\n  app.get('/healthz', async () => 'ok');\n  return app;\n}\n"),
    "apps/api/src/server.ts": ("import Fastify from 'fastify';\nimport { buildApp } from './app';\n"
                               "function buildStandby() {\n  const standby = Fastify();\n"
                               "  standby.get('/healthz', async () => 'starting');\n  standby.get('/readyz', async () => 'no');\n"
                               "  return standby;\n}\nconst standby = buildStandby();\nstandby.listen({ port: 3000 });\n"
                               "const app = buildApp({});\napp.listen({ port: 3000 });\n"),
    "docker-compose.yml": ("services:\n  api:\n    build: ./apps/api\n    environment:\n"
                           "      DATABASE_URL: postgres://u:p@db:5432/site\n      REDIS_URL: redis://cache:6379\n"),
}


def test_case_c_endpoint_table_in_a_workspace_package_through_def_and_zod():
    artifacts = _scan(MONOREPO)
    apis = _apis(artifacts)
    for expected in [("GET", "/api/news"), ("GET", "/api/news/{id}"), ("POST", "/api/inquiries"),
                     ("DELETE", "/api/admin/news/{id}"), ("GET", "/healthz"), ("GET", "/readyz")]:
        assert expected in apis, expected
    validate("inventory", artifacts["code_inventory.json"])
    validate_flow(artifacts["code_flow.json"], [])


def test_case_d_zod_schemas_fill_request_and_response_fields():
    rows = {(api["method"], api["path"]): api for api in _scan(MONOREPO)["code_inventory.json"]["apis"]}
    news = rows[("GET", "/api/news/{id}")]
    assert news["fields"]["request"]["parameters"] == [{"in": "path", "name": "id", "schema": {"type": "string", "format": "uuid"}}]
    inquiry = rows[("POST", "/api/inquiries")]["fields"]["request"]["body"]["content"][0]["schema"]
    assert inquiry["type"] == "object" and set(inquiry["properties"]) == {"name", "email", "phone"}
    listing = rows[("GET", "/api/news")]
    assert listing["fields"]["request"]["parameters"][0]["name"] == "page"
    assert listing["fields"]["responses"][0]["body"]["content"][0]["schema"]["properties"]["items"]["type"] == "array"


def test_standby_handoff_keeps_separate_health_responses():
    files = dict(MONOREPO)
    service = "apps/api/src/server.ts"
    files[service] = files[service].replace("async () => 'starting'", "async (_req, out) => out.code(503).header('Retry-After','30').send({starting:true})").replace(
        "standby.listen({ port: 3000 });", "try { await warmup(); } catch { await standby.listen({ port: 3000 }); }").replace(
        "const app = buildApp({});", "await standby.close();\nconst app = buildApp({});")
    apis = _scan(files)["code_inventory.json"]["apis"]
    health, = [api for api in apis if api["path"] == "/healthz"]
    alternate, = health["code"]["registration"]["alternates"]
    assert alternate["mode"] == "standby"
    assert alternate["responses"][0]["status_code"] == "503"
    assert alternate["responses"][0]["headers"] == [{"name":"retry-after","schema":{"type":"string"}}]
    assert alternate["responses"][0]["body"]["content"][0]["schema"]["properties"] == {"starting":{"type":"boolean"}}
    evidence = health["fields"]["response_evidence"]
    assert {tuple(row["conditions"]) for row in evidence} == {("startup: normal",), ("startup: standby",)}


def test_case_e_standby_server_duplicate_is_api_duplicate_and_clients_are_edges():
    artifacts = _scan(MONOREPO)
    apis = _apis(artifacts)
    assert apis.count(("GET", "/healthz")) == 2
    codes = [issue["code"] for issue in artifacts["code_inventory.json"]["scan"]["issues"]]
    assert "API_DUPLICATE" in codes
    flow = artifacts["code_flow.json"]
    database = [edge for edge in flow["edges"] if edge["kind"] == "database_access"]
    systems = {flow["nodes"][edge["to"]]["system"] for edge in database if edge["to"]}
    assert {"postgresql", "redis"} <= systems
    tables = {table["name"] for edge in database for table in (edge["database"]["tables"] or [])}
    assert {"news", "inquiries"} <= tables
    taint = next(api for api in artifacts["code_inventory.json"]["apis"]
                 if api["path"] == "/api/inquiries")["code"]["privacy_taint"]
    assert ("email", "database") in {(f["source"]["field"], f["sink"]["kind"]) for f in taint["findings"]}


def test_the_endpoint_table_auth_is_a_declaration_not_confirmed_access():
    rows = {(api["method"], api["path"]): api["code"] for api in _scan(MONOREPO)["code_inventory.json"]["apis"]}
    code = rows[("DELETE", "/api/admin/news/{id}")]
    assert code["access"] == []
    # the factory never reads the entry's `auth` at request time: a table field is data, not a declaration, whatever
    # its name (the round-4 and generic tests cover a field the route's code does read)
    assert code["access_declarations"]["items"] == []


REAL = {
    "package.json": json.dumps({"name": "site", "private": True}),
    "pnpm-workspace.yaml": "packages:\n  - apps/*\n  - packages/*\n",
    "packages/contracts/package.json": json.dumps({"name": "@acme/contracts", "main": "./src/index.ts",
                                                   "dependencies": {"zod": "3"}}),
    "packages/contracts/src/index.ts": "export * from './endpoints';\n",
    "packages/contracts/src/news.ts": (
        "import { z } from 'zod';\nimport { Page } from './common';\n"
        "export const NewsListQuery = z.object({ page: Page, tag: z.string().optional() });\n"
        "export const NewsItem = z.object({ slug: z.string(), title: z.string() });\n"
        "export const NewsListResponse = z.object({ items: z.array(NewsItem) });\n"),
    "packages/contracts/src/common.ts": "import { z } from 'zod';\nexport const Page = z.coerce.number().int().min(1);\n",
    "packages/contracts/src/endpoints.ts": (
        "import { z } from 'zod';\nimport * as news from './news';\n"
        "const def = <const E>(e: E) => e;\n"
        "export const endpoints = {\n"
        "  'news.list': def({ method: 'GET', path: '/api/news', auth: 'none', query: news.NewsListQuery, response: news.NewsListResponse }),\n"
        "  'news.get': def({ method: 'GET', path: '/api/news/:slug', auth: 'none', response: news.NewsItem }),\n"
        "  'news.create': def({ method: 'POST', path: '/api/admin/news', auth: 'admin', body: news.NewsItem, response: news.NewsItem }),\n"
        "  'v1.ingest': def({ method: 'POST', path: '/api/v1/ingest', auth: 'apiKey', body: z.object({ email: z.string().email() }), response: z.object({ ok: z.boolean() }) }),\n"
        "} as const;\n"),
    "apps/api/package.json": json.dumps({"name": "@acme/api", "dependencies": {
        "fastify": "^5.0.0", "fastify-type-provider-zod": "^4.0.0", "@acme/contracts": "workspace:*",
        "drizzle-orm": "^0.36.0", "postgres": "^3.4.0", "ioredis": "^5.4.0", "zod": "3"},
        "scripts": {"start": "node dist/server.js", "seed": "tsx scripts/seed-eval-demo.ts"}}),
    "apps/api/src/lib/route.ts": (
        "import { endpoints } from '@acme/contracts';\n"
        "const RAW_RESPONSE = new Set(['news.raw']);\n"
        "export function router(app, deps) {\n  const typed = app.withTypeProvider();\n"
        "  return function route(name, handler) {\n    const e = endpoints[name];\n"
        "    const response = RAW_RESPONSE.has(name) ? undefined : (name.startsWith('v1.') ? { 200: e.response, 202: e.response } : { 200: e.response });\n"
        "    typed.route({ method: e.method, url: e.path,\n"
        "      schema: {\n"
        "        ...('params' in e && e.params ? { params: e.params } : {}),\n"
        "        ...('query' in e && e.query ? { querystring: e.query } : {}),\n"
        "        ...('body' in e && e.body && !('multipart' in e && e.multipart) ? { body: e.body } : {}),\n"
        "        ...(response ? { response } : {}),\n"
        "      },\n"
        "      handler: async (req, reply) => handler(req, reply) });\n  };\n}\n"),
    "apps/api/src/deps.ts": (
        "import postgres from 'postgres';\nimport { drizzle } from 'drizzle-orm/postgres-js';\nimport Redis from 'ioredis';\n"
        "export async function buildDeps(config) {\n"
        "  return { db: drizzle(postgres(config.databaseUrl)), kv: new Redis(config.redisUrl) };\n}\n"),
    "apps/api/src/schema.ts": ("import { pgTable, text } from 'drizzle-orm/pg-core';\n"
                               "export const news = pgTable('news', { slug: text('slug'), title: text('title') });\n"
                               "export const contacts = pgTable('contacts', { email: text('email') });\n"),
    "apps/api/src/modules/news.ts": (
        "import { router } from '../lib/route';\nimport { news, contacts } from '../schema';\n"
        "export function newsRoutes(app, deps) {\n  const route = router(app, deps);\n"
        "  route('news.list', async ({ query }) => deps.db.select().from(news));\n"
        "  route('news.get', async ({ params }) => { const hit = await deps.kv.get(params.slug); return deps.db.select().from(news); });\n"
        "  route('news.create', async ({ body }) => deps.db.insert(news).values(body));\n"
        "  route('v1.ingest', async ({ body }) => deps.db.insert(contacts).values({ email: body.email }));\n}\n"),
    "apps/api/src/app.ts": ("import Fastify from 'fastify';\nimport { newsRoutes } from './modules/news';\n"
                            "export function buildApp(deps) {\n  const app = Fastify();\n  newsRoutes(app, deps);\n  return app;\n}\n"),
    "apps/api/src/server.ts": ("import { buildApp } from './app';\nimport { buildDeps } from './deps';\n"
                               "async function main() {\n  const deps = await buildDeps({ databaseUrl: process.env.DATABASE_URL, redisUrl: process.env.REDIS_URL });\n"
                               "  const app = buildApp(deps);\n  await app.listen({ port: 3000 });\n}\nmain();\n"),
    "apps/api/scripts/seed-eval-demo.ts": ("import { buildDeps } from '../src/deps';\nimport { news } from '../src/schema';\n"
                                           "async function seed() { const deps = await buildDeps({}); await deps.db.insert(news).values({}); }\nseed();\n"),
}


def _rows(artifacts):
    return {(api["method"], api["path"]): api for api in artifacts["code_inventory.json"]["apis"]}


def test_handler_and_conditional_responses_remain_separate():
    files = _app("""
        import { z } from 'zod';
        export function build(app) {
            const response = process.env.VALIDATE === 'yes'
                ? { 200: z.object({secret: z.string()}) } : undefined;
            app.get('/check', {schema: {...(response ? {response} : {})}}, async (req, reply) => {
                if (req.query.offline) return reply.code(503).send({available: false});
                return {available: true as const};
            });
            app.get('/shared', {schema: {response}}, async () => external());
            app.get('/created', async (_req, reply) => {reply.code(201); return {created:true};});
            app.get('/choice', {schema: {response: process.env.SCHEMA === 'a'
                ? {200:z.object({a:z.string()})} : {200:z.object({b:z.number()})}}}, async () => external());
            app.get('/declared', {schema: {
                querystring: process.env.CHECK === 'yes' ? z.object({id:z.string()}) : undefined,
                response: {200:z.string()}
            }}, async () => external());
            app.get('/partial', async () => ({a: unknownA(), b: unknownB()}));
            app.get('/redirect', async (req, out) => out.redirect(req.next, 307));
            app.get('/headers', async (req, out) => {
                out.headers({'X-Old':'y','Cache-Control':'private'}).removeHeader('X-Old');
                return out.header('Retry-After', '30').send({ok:true});
            });
            app.get('/dynamic-header', async (req, out) => out.header(req.key, req.value).send());
            app.get('/dynamic', async (req, reply) => reply.code(req.status).type(req.mime).send(req.file));
            app.get('/download', async (req, reply) => reply.type('application/octet-stream').send(req.file));
            app.get('/open', {schema: {response: {200: z.unknown()}}}, async () => external());
        }
    """)
    files["package.json"] = json.dumps({"name":"api", "dependencies":{"fastify":"5", "zod":"4"}})
    artifacts = _scan(files)
    rows = _rows(artifacts)
    inventory = artifacts["code_inventory.json"]
    pos = next(i for i, api in enumerate(inventory["apis"]) if api["path"] == "/partial")
    shape = f"/apis/{pos}/fields/responses/0/body/content/0/schema"
    issue, = [i for i in inventory["scan"]["issues"] if i["at"].startswith(shape)]
    assert issue["at"] == shape and "/properties/a" in issue["detail"] and "/properties/b" in issue["detail"]
    check = rows["GET", "/check"]["fields"]
    assert {r["status_code"] for r in check["responses"]} == {"200", "503"}
    assert all("available" in r["body"]["content"][0]["schema"]["properties"] for r in check["responses"])
    conditional = [r for r in check["response_evidence"] if r["basis"] == "conditional"]
    assert conditional and "secret" in conditional[0]["responses"][0]["body"]["content"][0]["schema"]["properties"]
    assert not any("secret" in str(r) for r in check["responses"])
    shared = rows["GET", "/shared"]["fields"]
    assert shared["responses"] is None and shared["response_evidence"][0]["basis"] == "conditional"
    assert rows["GET", "/created"]["fields"]["responses"][0]["status_code"] == "201"
    choice = rows["GET", "/choice"]["fields"]
    assert choice["responses"] is None
    assert [list(e["responses"][0]["body"]["content"][0]["schema"]["properties"]) for e in
            choice["response_evidence"] if e["basis"] == "conditional"] == [["a"], ["b"]]
    assert [e["basis"] for e in rows["GET", "/declared"]["fields"]["response_evidence"]] == ["declared"]
    moved = rows["GET", "/redirect"]["fields"]["responses"][0]
    assert moved == {"status_code":"307", "headers":[{"name":"location","schema":{"type":"string"}}], "body":{"state":"absent"}}
    headers = rows["GET", "/headers"]["fields"]["responses"][0]["headers"]
    assert [h["name"] for h in headers] == ["cache-control", "retry-after"]
    assert rows["GET", "/dynamic-header"]["fields"]["responses"][0]["headers"] is None
    dynamic = rows["GET", "/dynamic"]["fields"]["responses"][0]
    assert dynamic["status_code"] is None and dynamic["body"]["content"][0]["media_type"] is None
    download = rows["GET", "/download"]["fields"]["responses"][0]["body"]["content"][0]
    assert download == {"media_type": "application/octet-stream", "schema": {"type": "string", "format": "binary"}}
    assert rows["GET", "/open"]["fields"]["responses"][0]["body"]["content"][0]["schema"] == {"state": "open"}


def test_conditional_schema_spreads_and_namespace_zod_imports_fill_the_fields():
    rows = _rows(_scan(REAL))
    listing = rows[("GET", "/api/news")]["fields"]
    assert [p["name"] for p in listing["request"]["parameters"]] == ["page", "tag"]
    assert listing["responses"][0]["status_code"] == "200"
    assert listing["responses"][0]["body"]["content"][0]["schema"]["properties"]["items"]["type"] == "array"
    ingest = rows[("POST", "/api/v1/ingest")]["fields"]
    assert sorted(r["status_code"] for r in ingest["responses"]) == ["200", "202"]
    assert "email" in ingest["request"]["body"]["content"][0]["schema"]["properties"]
    create = rows[("POST", "/api/admin/news")]["fields"]["request"]["body"]["content"][0]["schema"]
    assert set(create["properties"]) == {"slug", "title"}


def test_path_variables_without_a_schema_are_path_parameters():
    rows = _rows(_scan(REAL))
    assert {"in": "path", "name": "slug", "schema": {"type": "string", "state": "unresolved"}} in \
        rows[("GET", "/api/news/{slug}")]["fields"]["request"]["parameters"]


def test_injected_deps_reach_the_database_from_each_api():
    artifacts = _scan(REAL)
    flow = artifacts["code_flow.json"]
    reached = {(edge.get("entry_api") or {}).get("path"): edge for edge in flow["edges"] if edge["kind"] == "database_access"}
    assert {"/api/news", "/api/news/{slug}", "/api/admin/news", "/api/v1/ingest"} <= set(reached)
    assert reached["/api/v1/ingest"]["database"]["tables"] == [{"name": "contacts"}]
    redis = [edge for edge in flow["edges"] if edge["kind"] == "database_access"
             and edge["database"]["repository_call"]["type_name"] == "redis"]
    assert redis and redis[0]["entry_api"]["path"] == "/api/news/{slug}"
    taint = _rows(artifacts)[("POST", "/api/v1/ingest")]["code"]["privacy_taint"]
    assert ("email", "database") in {(f["source"]["field"], f["sink"]["kind"]) for f in taint["findings"]}


def test_scripts_folder_is_not_part_of_the_running_service_flows():
    flow = _scan(REAL)["code_flow.json"]
    assert not any(edge["evidence"][0]["file"].startswith("apps/api/scripts/") for edge in flow["edges"])
