"""Fastify registration patterns written in other shapes than any one project's: factories with other names and argument
orders, endpoint tables as arrays, Maps or plain objects in the same file or another workspace package, entry fields
the route's request-time code reads, and dependencies injected through a class constructor or fastify.decorate().
Nothing here may depend on a name; the structure of the code decides."""

import json

import pytest

from sade_code_worker.analysis.sensitive.validation import validate_bundle
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot


def _scan(files):
    artifacts = scan_snapshot(SourceSnapshot("example/store", "https://github.com/example/store", "d" * 40, None, files),
                              "shapes-1")
    validate_bundle(dict(inventory=artifacts["code_inventory.json"], flow=artifacts["code_flow.json"],
                         openapi={k[len("OpenAPI/"):-len(".json")]: v for k, v in artifacts.items()
                                  if k.startswith("OpenAPI/")}))
    return artifacts


def _apis(artifacts):
    return {(api["method"], api["path"]): api for api in artifacts["code_inventory.json"]["apis"]}


def _body(api):
    return api["fields"]["request"]["body"]["content"][0]["schema"]


def _tables(artifacts):
    out = {}
    for edge in artifacts["code_flow.json"]["edges"]:
        if edge["kind"] == "database_access" and edge.get("entry_api"):
            for table in edge["database"]["tables"] or []:
                out.setdefault((edge["entry_api"]["method"], edge["entry_api"]["path"]), set()).add(table["name"])
    return out


def _declared(api):
    return [(item["name"], item["arguments"]) for item in api["code"]["access_declarations"]["items"]]


PKG = json.dumps({"name": "store-api", "dependencies": {"fastify": "5", "zod": "3", "drizzle-orm": "0.36",
                                                        "pg": "8", "fastify-type-provider-zod": "4"}})

# 1. one file: an array table iterated with for..of, a factory taking (app, handlers) in that order, a guard map read
#    with the entry's field, `import * as z`
ARRAY_TABLE = {
    "package.json": PKG,
    "src/schema.ts": ("import { pgTable, text } from 'drizzle-orm/pg-core';\n"
                      "export const orders = pgTable('orders', { id: text('id'), note: text('note') });\n"
                      "export const staff = pgTable('staff_members', { id: text('id') });\n"),
    "src/app.ts": (
        "import Fastify from 'fastify';\nimport * as z from 'zod';\nimport { drizzle } from 'drizzle-orm/node-postgres';\n"
        "import { orders, staff } from './schema';\n"
        "const database = drizzle(process.env.PG);\n"
        "const OPERATIONS = [\n"
        "  { verb: 'GET', at: '/orders', level: 'public', reply: z.array(z.object({ id: z.string() })) },\n"
        "  { verb: 'POST', at: '/orders', level: 'member', input: z.object({ note: z.string().max(200) }) },\n"
        "  { verb: 'DELETE', at: '/orders/:orderId', level: 'staff' },\n"
        "];\n"
        "const guards = { public: [], member: [async () => {}], staff: [async () => { await database.select().from(staff); }] };\n"
        "function install(server, handlers) {\n"
        "  for (const op of OPERATIONS) {\n"
        "    server.route({ method: op.verb, url: op.at, preHandler: guards[op.level],\n"
        "      schema: { body: op.input, response: op.reply ? { 200: op.reply } : undefined },\n"
        "      handler: handlers[op.verb + ' ' + op.at] });\n"
        "  }\n}\n"
        "const app = Fastify();\n"
        "install(app, {\n"
        "  'GET /orders': async () => database.select().from(orders),\n"
        "  'POST /orders': async (req) => database.insert(orders).values(req.body),\n"
        "  'DELETE /orders/:orderId': async () => database.delete(orders),\n"
        "});\napp.listen({ port: 8080 });\n"),
}

# 2. the table in another workspace package as a Map, a curried factory whose arguments come (handler, key), the
#    entry destructured, its field read in the route config
MAP_TABLE = {
    "package.json": json.dumps({"name": "store", "private": True, "workspaces": ["services/*", "libs/*"]}),
    "libs/spec/package.json": json.dumps({"name": "@store/spec", "main": "./index.ts", "dependencies": {"zod": "3"}}),
    "libs/spec/index.ts": (
        "import { z as v } from 'zod';\n"
        "export const Coupon = v.object({ code: v.string().min(4), percent: v.number().int().max(90) });\n"
        "export const SPEC = new Map([\n"
        "  ['coupon.create', { httpMethod: 'POST', route: '/coupons', scope: 'coupons:write', payload: Coupon }],\n"
        "  ['coupon.list', { httpMethod: 'GET', route: '/coupons', scope: 'coupons:read' }],\n"
        "]);\n"),
    "services/web/package.json": json.dumps({"name": "web", "dependencies": {"fastify": "5", "@store/spec": "*",
                                                                             "drizzle-orm": "0.36", "pg": "8"}}),
    "services/web/src/db.ts": ("import { drizzle } from 'drizzle-orm/node-postgres';\n"
                               "import { pgTable, text } from 'drizzle-orm/pg-core';\n"
                               "export const coupons = pgTable('coupons', { code: text('code') });\n"
                               "export const db = drizzle(process.env.PG);\n"),
    "services/web/src/expose.ts": (
        "import { SPEC } from '@store/spec';\n"
        "export const expose = (fastify) => (impl, key) => {\n"
        "  const { httpMethod, route, scope, payload } = SPEC.get(key);\n"
        "  fastify.route({ method: httpMethod, url: route, config: { requiredScope: scope },\n"
        "    schema: payload ? { body: payload } : {}, handler: impl });\n};\n"),
    "services/web/src/main.ts": (
        "import Fastify from 'fastify';\nimport { expose } from './expose';\nimport { db, coupons } from './db';\n"
        "const fastify = Fastify();\nconst add = expose(fastify);\n"
        "add(async (req) => db.insert(coupons).values(req.body), 'coupon.create');\n"
        "add(async () => db.select().from(coupons), 'coupon.list');\n"
        "fastify.listen({ port: 3000 });\n"),
}

# 3. dependencies through fastify.decorate() and through a class constructor, routes in a plugin registered with a prefix
DECORATED = {
    "package.json": PKG,
    "src/tables.ts": ("import { pgTable, text } from 'drizzle-orm/pg-core';\n"
                      "export const invoices = pgTable('invoices', { id: text('id') });\n"
                      "export const ledger = pgTable('ledger_entries', { id: text('id') });\n"),
    "src/billing.ts": (
        "import type { NodePgDatabase } from 'drizzle-orm/node-postgres';\nimport { ledger } from './tables';\n"
        "export class Billing {\n  constructor(private readonly store: NodePgDatabase) {}\n"
        "  async post(amount: number) { return this.store.insert(ledger).values({ id: String(amount) }); }\n}\n"),
    "src/routes.ts": (
        "import { invoices } from './tables';\n"
        "export default async function invoiceRoutes(instance) {\n"
        "  instance.get('/invoices', async function () { return this.pg.select().from(invoices); });\n"
        "  instance.post('/invoices', async (request) => request.server.billing.post(1));\n"
        "  instance.get('/invoices/:id', async () => instance.pg.select().from(invoices));\n}\n"),
    "src/server.ts": (
        "import Fastify from 'fastify';\nimport { drizzle } from 'drizzle-orm/node-postgres';\n"
        "import { Billing } from './billing';\nimport invoiceRoutes from './routes';\n"
        "const server = Fastify();\nconst pg = drizzle(process.env.PG);\n"
        "server.decorate('pg', pg);\nserver.decorate('billing', new Billing(pg));\n"
        "server.register(invoiceRoutes, { prefix: '/v2' });\nserver.listen({ port: 4000 });\n"),
}


def test_an_array_table_iterated_by_a_factory_with_its_own_argument_order():
    artifacts = _scan(ARRAY_TABLE)
    apis = _apis(artifacts)
    assert set(apis) == {("GET", "/orders"), ("POST", "/orders"), ("DELETE", "/orders/{orderId}")}
    assert set(_body(apis[("POST", "/orders")])["properties"]) == {"note"}
    assert ("level", ["staff"]) in _declared(apis[("DELETE", "/orders/{orderId}")])
    tables = _tables(artifacts)
    assert tables[("GET", "/orders")] == {"orders"}
    assert "staff_members" in tables[("DELETE", "/orders/{orderId}")]          # the guard the entry's level picks
    assert "staff_members" not in tables[("GET", "/orders")]


def test_a_map_table_in_another_package_destructured_by_a_curried_factory():
    artifacts = _scan(MAP_TABLE)
    apis = _apis(artifacts)
    assert set(apis) == {("POST", "/coupons"), ("GET", "/coupons")}
    assert set(_body(apis[("POST", "/coupons")])["properties"]) == {"code", "percent"}
    assert _declared(apis[("POST", "/coupons")]) == [("scope", ["coupons:write"])]
    assert _tables(artifacts)[("GET", "/coupons")] == {"coupons"}


def test_decorated_and_constructor_injected_dependencies_reach_the_database():
    artifacts = _scan(DECORATED)
    apis = _apis(artifacts)
    assert set(apis) == {("GET", "/v2/invoices"), ("POST", "/v2/invoices"), ("GET", "/v2/invoices/{id}")}
    tables = _tables(artifacts)
    assert tables[("GET", "/v2/invoices")] == {"invoices"}
    assert tables[("GET", "/v2/invoices/{id}")] == {"invoices"}
    assert tables[("POST", "/v2/invoices")] == {"ledger_entries"}


# 4. @fastify/autoload with dirNameRoutePrefix: false and a matchFilter, a schema shared with addSchema() and used by
#    `$ref: 'id#'`, a reference to a schema nobody added, and a library that registers routes of its own under a prefix
LIBRARY_PARTS = {
    "package.json": json.dumps({"name": "catalog", "dependencies": {"fastify": "5", "@fastify/autoload": "6",
                                                                    "fastify-type-provider-zod": "5", "zod": "4"}}),
    "src/main.ts": (
        "import Fastify from 'fastify';\nimport path from 'node:path';\nimport autoload from '@fastify/autoload';\n"
        "import { graphqlAdapter } from 'some-graphql-adapter';\n"
        "const app = Fastify();\n"
        "app.addSchema({ $id: 'Page', type: 'object', properties: { size: { type: 'integer' } } });\n"
        "app.addSchema({ $id: 'Item', type: 'object', properties: { sku: { type: 'string' } } });\n"
        "app.register(graphqlAdapter, { prefix: '/graphql' });\n"
        "app.register(autoload, { dir: path.join(__dirname, 'features'), dirNameRoutePrefix: false,\n"
        "  matchFilter: (file) => file.endsWith('.routes.ts') });\n"
        "app.listen({ port: 1 });\n"),
    "src/features/items/items.routes.ts": (
        "export default async function (app) {\n"
        "  app.get('/items', { schema: { querystring: { $ref: 'Page#' },\n"
        "    response: { 200: { type: 'array', items: { $ref: 'Item#' } }, 404: { $ref: 'Missing#' } } } },\n"
        "    async () => []);\n}\n"),
    "src/features/items/items.helpers.ts": "export default async function (app) { app.get('/not-a-route-file', async () => 1); }\n",
}


def test_autoload_options_shared_schemas_and_library_routes():
    artifacts = _scan(LIBRARY_PARTS)
    apis = _apis(artifacts)
    assert set(apis) == {("GET", "/items")}                          # no /items folder prefix, helpers not loaded
    api = apis[("GET", "/items")]
    assert [p["name"] for p in api["fields"]["request"]["parameters"]] == ["size"]
    by_status = {r["status_code"]: r["body"]["content"][0]["schema"] for r in api["fields"]["responses"]}
    assert by_status["200"]["items"]["properties"] == {"sku": {"type": "string"}}
    assert by_status["404"] == {"state": "unresolved"}
    issues = artifacts["code_inventory.json"]["scan"]["issues"]
    assert any(i["code"] == "TYPE_UNRESOLVED" and "Missing" in i["detail"] for i in issues)
    assert any(i["code"] == "FRAMEWORK_UNSUPPORTED" and "/graphql" in i["detail"] for i in issues)


STARTUP_MANIFEST = json.dumps({"name": "catalog", "scripts": {"start": "node dist/main.js"},
                               "dependencies": {"fastify": "5"}})


def test_fastify_startup_follows_returned_instance_and_excludes_dormant_routes():
    artifacts = _scan({
        "package.json": STARTUP_MANIFEST,
        "src/main.ts": """
            import { createServer } from './server';
            async function launch() {
                const server = await createServer();
                const register = () => server.get('/captured', async () => ({}));
                register();
                server.get('/consumer', async () => ({}));
                await server.listen({port: 3000});
            }
            void launch();
        """,
        "src/server.ts": """
            import Fastify from 'fastify';
            export async function createServer() {
                const app = Fastify();
                app.get('/factory', async () => ({}));
                return app;
                app.get('/after-return', async () => ({}));
            }
            export function dormant() {
                const unused = Fastify();
                unused.get('/uncalled', async () => ({}));
            }
        """,
        "src/unreferenced.ts": """
            import Fastify from 'fastify';
            const detached = Fastify();
            detached.get('/unimported', async () => ({}));
        """,
    })
    apis = _apis(artifacts)
    assert set(apis) == {("GET", "/captured"), ("GET", "/consumer"), ("GET", "/factory")}
    assert all(api["code"]["registration"]["mode"] == "normal" for api in apis.values())


def test_fastify_compiled_launcher_reports_unknown_plugin_at_source_registration():
    artifacts = _scan({
        "package.json": json.dumps({"name": "catalog", "scripts": {"start": "node bin/start.js"},
                                    "dependencies": {"fastify": "5"}}),
        "tsconfig.json": json.dumps({"compilerOptions": {"outDir": "compiled", "rootDir": "src"}}),
        "bin/start.js": "const app = require('../compiled/service').app; app.listen(3000);",
        "src/service.ts": """import Fastify from 'fastify';
import external from 'unknown-route-plugin';
export const app = Fastify();
app.register(external);
app.get('/declared', async () => ({}));
""",
    })
    apis = _apis(artifacts)
    assert set(apis) == {("GET", "/declared")}
    assert apis[("GET", "/declared")]["code"]["registration"]["listen"]["file"] == "bin/start.js"
    scan = artifacts["code_inventory.json"]["scan"]
    assert scan["status"] == "partial"
    assert any(i["code"] == "API_MAPPING_UNRESOLVED" and "src/service.ts:4" in i["detail"]
               for i in scan["issues"])


@pytest.mark.parametrize("close, duplicates", [
    ("await first.close();", 0),
    ("first.close();", 1),
    ("if (process.env.STOP_MODES) await first.close();", 1),
])
def test_fastify_only_proven_shutdown_coalesces_same_binding_routes(close, duplicates):
    inventory = _scan({
        "package.json": STARTUP_MANIFEST,
        "src/main.ts": """
            import Fastify from 'fastify';
            const first = Fastify();
            first.get('/health', async () => ({}));
            first.listen(3000);
            CLOSE
            const second = Fastify();
            second.get('/health', async () => ({}));
            second.listen(3000);
        """.replace("CLOSE", close),
    })["code_inventory.json"]
    rows = inventory["apis"]
    assert [(row["method"], row["path"]) for row in rows] == [("GET", "/health")] * (1 + duplicates)
    assert sum(i["code"] == "API_DUPLICATE" for i in inventory["scan"]["issues"]) == duplicates
    if not duplicates:
        registration = rows[0]["code"]["registration"]
        alternate, = registration["alternates"]
        assert registration["mode"] == "normal" and alternate["mode"] == "standby"
        assert registration["handoff"]["standby_close_line"] < registration["handoff"]["normal_listen_line"]


def test_fastify_preserves_same_line_plugin_mount_and_loop_duplicates():
    inventory = _scan({
        "package.json": STARTUP_MANIFEST,
        "src/main.ts": """
            import Fastify from 'fastify';
            const app = Fastify();
            app.get('/same', async () => ({})); app.get('/same', async () => ({}));
            function plugin(server) { server.get('/mounted', async () => ({})); }
            app.register(plugin); app.register(plugin);
            for (const path of ['/repeated', '/repeated']) { app.get(path, async () => ({})); }
            app.listen(3000);
        """,
    })["code_inventory.json"]
    assert sorted(row["path"] for row in inventory["apis"]) == [
        "/mounted", "/mounted", "/repeated", "/repeated", "/same", "/same"]
    assert sum(i["code"] == "API_DUPLICATE" for i in inventory["scan"]["issues"]) == 3
