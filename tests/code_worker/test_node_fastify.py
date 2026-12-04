"""Fastify through the whole CodeScan pipeline."""

import json
import sys
from pathlib import Path

from sade_code_worker.analysis.sensitive.validation import validate, validate_flow
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

sys.path.insert(0, str(Path(__file__).parent))


def _scan(files):
    return scan_snapshot(SourceSnapshot("acme/home", "https://github.com/acme/home", "f" * 40, None, files), "scan-f")


def _apis(artifacts):
    return {(api["method"], api["path"]): api for api in artifacts["code_inventory.json"]["apis"]}


def test_reply_status_choices_keep_their_conditions_and_payloads():
    artifacts = _scan({
        "package.json": json.dumps({"name": "service", "dependencies": {"fastify": "5"}}),
        "src/index.ts": """
            import Fastify from "fastify";
            const app = Fastify();
            app.post("/jobs", async (req, reply) => req.query.defer
                ? reply.code(req.query.accepted ? 202 : req.query.status).send({ jobId: "job" })
                : reply.code(200).send({ complete: true }));
            app.listen({ port: 3000 });
        """,
    })
    fields = _apis(artifacts)[("POST", "/jobs")]["fields"]
    branches = {item["responses"][0]["status_code"]: item["conditions"] for item in fields["response_evidence"]}
    assert branches == {
        "202": ["req.query.defer", "req.query.accepted"],
        None: ["req.query.defer", "!(req.query.accepted)"],
        "200": ["!(req.query.defer)"],
    }
    assert {item["status_code"]: set(item["body"]["content"][0]["schema"]["properties"])
            for item in fields["responses"]} == {"202": {"jobId"}, None: {"jobId"}, "200": {"complete"}}
    assert set(artifacts["OpenAPI/service.json"]["paths"]["/jobs"]["post"]["responses"]) == {"202", "default", "200"}


def test_fastify_content_type_lookup_requires_a_fixed_table_and_a_guard():
    artifacts = _scan({
        "package.json": json.dumps({"name": "service", "dependencies": {"fastify": "5"}}),
        "src/index.ts": """
            import Fastify from "fastify";
            const app = Fastify();
            const formats = { webp: "image/webp", jpg: "image/jpeg", jpeg: "image/jpeg" } as const;
            const changing = { jpg: "image/jpeg" };
            const alias = changing;
            alias.jpg = "image/png";
            app.get("/assets", async (req, reply) => {
              const selected = formats[req.params.ext];
              if (!req.file || !selected) return reply.code(415).send({ invalid: true });
              return reply.header("Content-Type", selected).send(req.file);
            });
            app.get("/fixed", async (req, reply) => {
              const selected = formats["jpg"];
              return reply.type(selected).send(req.file);
            });
            app.get("/unsupported", async (req, reply) => {
              const selected = formats["svg"];
              return reply.type(selected).send(req.file);
            });
            app.get("/unguarded", async (req, reply) => {
              const selected = formats[req.params.ext];
              if (!req.query.available) return reply.code(404).send({});
              return reply.type(selected).send(req.file);
            });
            app.get("/changing", async (req, reply) => {
              const selected = changing[req.params.ext];
              if (selected) return reply.type(selected).send(req.file);
              return reply.code(404).send();
            });
            app.listen({ port: 3000 });
        """,
    })
    apis = _apis(artifacts)
    spec = artifacts["OpenAPI/service.json"]
    fields = apis["GET", "/assets"]["fields"]
    contents = [c for row in fields["responses"] if row["status_code"] == "200" for c in row["body"]["content"]]
    assert contents == [{"media_type": media, "schema": {"type": "string", "format": "binary"}}
                        for media in ("image/jpeg", "image/webp")]
    evidence = [e for e in fields["response_evidence"] if e["responses"][0]["status_code"] == "200"]
    assert len(evidence) == 1 and "selected" in evidence[0]["conditions"][0]
    responses = spec["paths"]["/assets"]["get"]["responses"]
    assert set(responses["200"]["content"]) == {"image/jpeg", "image/webp"}
    assert set(responses["415"]["content"]) == {"application/json"}
    assert set(spec["paths"]["/fixed"]["get"]["responses"]["200"]["content"]) == {"image/jpeg"}
    for path in ("/unsupported", "/unguarded", "/changing"):
        assert "content" not in spec["paths"][path]["get"]["responses"]["200"]
        assert any(i["code"] == "MEDIA_TYPE_UNRESOLVED" and i["at"].startswith(f"/apis/{list(apis).index(('GET', path))}/")
                   for i in artifacts["code_inventory.json"]["scan"]["issues"])


MONOREPO = {
    "package.json": json.dumps({"name": "site", "private": True, "workspaces": ["apps/*"]}),
    "apps/admin/package.json": json.dumps({"name": "admin", "dependencies": {"next": "14", "react": "18"}}),
    "apps/admin/src/app/page.tsx": "export default function Page() { return null; }\n",
    "apps/api/package.json": json.dumps({"name": "@acme/api", "dependencies": {
        "fastify": "^4.26.0", "fastify-plugin": "^4.5.0", "@fastify/cors": "^9.0.0", "@prisma/client": "5"}}),
    "apps/api/src/server.ts": (
        "import Fastify from 'fastify';\nimport cors from '@fastify/cors';\nimport { postRoutes } from './routes/posts';\n"
        "import authPlugin from './plugins/auth';\nimport { registerHealth } from './routes/health';\n"
        "const app = Fastify({ logger: true });\n"
        "app.register(cors);\napp.register(authPlugin);\n"
        "app.register(postRoutes, { prefix: '/api/v1' });\n"
        "app.register(async (instance) => {\n  instance.get('/version', async () => ({ v: 1 }));\n}, { prefix: '/meta' });\n"
        "registerHealth(app);\n"
        "app.listen({ port: Number(process.env.PORT ?? 4000), host: '0.0.0.0' });\n"),
    "apps/api/src/plugins/auth.ts": (
        "import fp from 'fastify-plugin';\n"
        "export default fp(async (app) => {\n  app.post('/auth/login', async (req, reply) => reply.send({ ok: true }));\n});\n"),
    "apps/api/src/routes/health.ts": (
        "import type { FastifyInstance } from 'fastify';\n"
        "export function registerHealth(server: FastifyInstance) {\n  server.get('/healthz', async () => 'ok');\n}\n"),
    "apps/api/src/routes/posts.ts": (
        "import type { FastifyInstance } from 'fastify';\nimport { PrismaClient } from '@prisma/client';\n"
        "const prisma = new PrismaClient();\n"
        "export async function postRoutes(app: FastifyInstance) {\n"
        "  app.get('/posts', async () => prisma.post.findMany());\n"
        "  app.get('/posts/:id', {\n    schema: { params: { type: 'object', properties: { id: { type: 'string' } }, required: ['id'] },\n"
        "              response: { 200: { type: 'object', properties: { id: { type: 'string' }, title: { type: 'string' } } } } },\n"
        "  }, async (request) => prisma.post.findUnique({ where: { id: request.params.id } }));\n"
        "  app.route({ method: ['PUT', 'PATCH'], url: '/posts/:id', handler: async (req) => ({ id: req.params.id }) });\n"
        "  app.post('/contact', {\n    schema: { body: { type: 'object', required: ['email'],\n"
        "      properties: { email: { type: 'string', format: 'email' }, phone: { type: 'string' }, message: { type: 'string' } } } },\n"
        "  }, async (request, reply) => {\n"
        "    const { email, phone, message } = request.body;\n"
        "    request.log.info({ email }, 'contact');\n"
        "    await prisma.contact.create({ data: { email, phone, message } });\n"
        "    return reply.code(201).send({ received: true });\n  });\n}\n"),
}


def test_fastify_routes_with_plugins_prefixes_helpers_and_schemas():
    artifacts = _scan(MONOREPO)
    apis = _apis(artifacts)
    assert set(apis) == {("GET", "/api/v1/posts"), ("GET", "/api/v1/posts/{id}"), ("PUT", "/api/v1/posts/{id}"),
                         ("PATCH", "/api/v1/posts/{id}"), ("POST", "/api/v1/contact"), ("GET", "/meta/version"),
                         ("POST", "/auth/login"), ("GET", "/healthz")}
    post = apis[("GET", "/api/v1/posts/{id}")]
    assert post["service"]["name"] == "api" and post["code"]["framework"] == "fastify"
    assert post["code"]["language"] == "typescript" and post["code"]["file"] == "apps/api/src/routes/posts.ts"
    assert post["fields"]["request"]["parameters"] == [{"in": "path", "name": "id", "schema": {"type": "string"}}]
    assert post["fields"]["responses"][0]["status_code"] == "200"
    contact = apis[("POST", "/api/v1/contact")]
    assert contact["fields"]["request"]["body"]["content"][0]["media_type"] == "application/json"
    codes = [issue["code"] for issue in artifacts["code_inventory.json"]["scan"]["issues"]]
    assert "FRAMEWORK_UNSUPPORTED" not in codes or any("Next.js" in issue["detail"]
                                                       for issue in artifacts["code_inventory.json"]["scan"]["issues"])
    validate("inventory", artifacts["code_inventory.json"])
    validate_flow(artifacts["code_flow.json"], [])


def test_fastify_route_objects_under_nested_register_prefixes():
    artifacts = _scan({
        "package.json": json.dumps({"name": "store", "main": "src/server.js", "dependencies": {"fastify": "4"}}),
        "src/server.js": ("const fastify = require('fastify');\nconst server = fastify();\n"
                          "server.register(require('./api'), { prefix: '/api' });\nserver.listen({ port: 3000 });\n"),
        "src/api.js": ("const routes = [{ method: 'GET', url: '/health', handler: async () => ({ ok: true }) }];\n"
                       "module.exports = async function api(server) {\n"
                       "  server.register(require('./items'), { prefix: '/v1' });\n"
                       "  for (const route of routes) server.route(route);\n};\n"),
        "src/items.js": ("module.exports = async function items(server) {\n"
                         "  server.route({ method: ['GET', 'HEAD'], url: '/items/:id', handler: async (req) => ({ id: req.params.id }) });\n"
                         "  server.route({ method: 'POST', path: '/items', handler: async (req) => req.body });\n"
                         "  server.register(async (child) => {\n"
                         "    child.route({ method: 'DELETE', url: '/:id', handler: async () => null });\n"
                         "  }, { prefix: '/archive' });\n};\n"),
    })
    assert set(_apis(artifacts)) == {("GET", "/api/health"), ("GET", "/api/v1/items/{id}"), ("HEAD", "/api/v1/items/{id}"),
                                     ("POST", "/api/v1/items"), ("DELETE", "/api/v1/archive/{id}")}


def test_fastify_instance_handed_over_inside_an_object_argument():
    files = {
        "package.json": json.dumps({"name": "store", "type": "module", "dependencies": {"fastify": "4", "fastify-type-provider-zod": "2"}}),
        "tsconfig.json": json.dumps({"compilerOptions": {"baseUrl": ".", "paths": {"@app/*": ["src/*"]}}}),
        "src/main.ts": "import { main } from '@app/app.js';\nconst server = await main();\nawait server.listen({ port: 3000 });\n",
        "src/app.ts": ("import fastify from 'fastify';\nimport { ZodTypeProvider } from 'fastify-type-provider-zod';\n"
                       "import { bootstrapApp } from '@app/bootstrap.js';\nimport { registerAdmin } from '@app/admin.js';\n"
                       "export const main = async () => {\n  const server = fastify({ logger: true }).withTypeProvider<ZodTypeProvider>();\n"
                       "  await bootstrapApp({ server, db: {} });\n  registerAdmin({ app: server }, '/admin');\n  return server;\n};\n"),
        "src/bootstrap.ts": ("import { registerV1Routes } from '@app/v1.js';\n"
                             "export const bootstrapApp = async ({ server, db }) => {\n"
                             "  await server.register(async (v1) => { await v1.register(registerV1Routes); }, { prefix: '/api/v1' });\n};\n"),
        "src/v1.ts": ("import { registerItemRouter } from '@app/items.js';\n"
                      "export const registerV1Routes = async (server) => {\n  await server.register(registerItemRouter, { prefix: '/items' });\n};\n"),
        "src/items.ts": ("export const registerItemRouter = async (server) => {\n"
                         "  server.route({ method: 'GET', url: '/:id', handler: async (req) => ({ id: req.params.id }) });\n};\n"),
        "src/admin.ts": ("export function registerAdmin(options, base) {\n  const { app } = options;\n"
                         "  app.route({ method: 'GET', url: base + '/stats', handler: async () => ({}) });\n}\n"),
    }
    assert set(_apis(_scan(files))) == {("GET", "/api/v1/items/{id}"), ("GET", "/admin/stats")}


def test_fastify_evaluation_limit_is_an_issue_not_a_silent_empty_list(monkeypatch):
    from sade_code_worker.scan.node.engine.node_eval import Evaluator

    def tiny(self, steps=0):
        self.steps, self.max_steps = 0, 0          # every unit out of steps at once
    files = {
        "package.json": json.dumps({"name": "store", "main": "src/server.js", "dependencies": {"fastify": "4"}}),
        "src/server.js": ("const fastify = require('fastify');\nconst server = fastify();\n"
                          "server.register(require('./items'), { prefix: '/api' });\nserver.listen({ port: 3000 });\n"),
        "src/items.js": "module.exports = async function (server) {\n  server.get('/items', async () => []);\n};\n",
    }
    issues = _scan(files)["code_inventory.json"]["scan"]["issues"]
    assert not any("Fastify registrations were read until" in issue["detail"] for issue in issues)
    monkeypatch.setattr(Evaluator, "begin_unit", tiny)
    issues = _scan(files)["code_inventory.json"]["scan"]["issues"]
    assert any(issue["code"] == "API_MAPPING_UNRESOLVED" and "step budget" in issue["detail"] for issue in issues)


def test_fastify_handlers_reach_databases_and_personal_data_flows():
    artifacts = _scan(MONOREPO)
    flow = artifacts["code_flow.json"]
    entries = {(edge.get("entry_api") or {}).get("path") for edge in flow["edges"] if edge["kind"] == "database_access"}
    assert {"/api/v1/posts", "/api/v1/posts/{id}", "/api/v1/contact"} <= entries
    taint = _apis(artifacts)[("POST", "/api/v1/contact")]["code"]["privacy_taint"]
    sinks = sorted({(item["source"]["field"], item["sink"]["kind"]) for item in taint["findings"]})
    assert ("email", "database") in sinks and ("phone", "database") in sinks
    assert taint["status"] in ("complete", "partial")


def test_fastify_autoload_folders_become_prefixes_and_cli_apps_are_roots():
    files = {
        "package.json": json.dumps({"name": "svc", "scripts": {"start": "fastify start -l info app.js"},
                                    "dependencies": {"fastify": "4", "@fastify/autoload": "5", "fastify-cli": "6"}}),
        "app.js": ("const path = require('path');\nconst AutoLoad = require('@fastify/autoload');\n"
                   "module.exports = async function (fastify, opts) {\n"
                   "  fastify.register(AutoLoad, { dir: path.join(__dirname, 'routes'), options: Object.assign({}, opts) });\n};\n"),
        "routes/root.js": "module.exports = async function (fastify) {\n  fastify.get('/', async () => ({ root: true }));\n};\n",
        "routes/users/index.js": ("module.exports = async function (fastify) {\n  fastify.get('/', async () => []);\n"
                                  "  fastify.delete('/:id', async () => null);\n};\n"),
        "routes/admin/stats.js": ("module.exports = async function (fastify) {\n  fastify.get('/stats', async () => ({}));\n};\n"
                                  "module.exports.autoPrefix = '/v2';\n"),
    }
    apis = _apis(_scan(files))
    assert set(apis) == {("GET", "/"), ("GET", "/users"), ("DELETE", "/users/{id}"), ("GET", "/admin/v2/stats")}


def test_a_dynamic_fastify_route_is_reported_not_guessed():
    files = {"package.json": json.dumps({"name": "d", "dependencies": {"fastify": "4"}}),
             "index.js": ("const fastify = require('fastify')();\nconst routes = require(process.env.ROUTES);\n"
                          "fastify.get(process.env.PATH_X, async () => 1);\nfastify.register(routes);\n"
                          "fastify.get('/ok', async () => 1);\nfastify.listen({ port: 1 });\n")}
    artifacts = _scan(files)
    assert set(_apis(artifacts)) == {("GET", "/ok")}
    codes = [issue["code"] for issue in artifacts["code_inventory.json"]["scan"]["issues"]]
    assert codes.count("API_MAPPING_UNRESOLVED") >= 2 and "FRAMEWORK_UNSUPPORTED" not in codes


def test_autoload_follows_index_and_merged_prefix_once():
    files = {
        "package.json": json.dumps({"name": "shop", "scripts": {"start": "fastify start app.js"},
                                    "dependencies": {"fastify": "5", "@fastify/autoload": "6"}}),
        "app.js": """const path = require('node:path');
module.exports = async function (app, opts) {
  app.register(require('@fastify/autoload'), {
    dir: path.join(__dirname, 'routes'), indexPattern: /.*plugin\\.(js|ts)$/,
    options: Object.assign({prefix: '/default'}, opts, {prefix: '/api'})
  });
};""",
        "routes/shop.plugin.js": "module.exports = async app => app.register(require('./shop.routes'));",
        "routes/shop.routes.js": "module.exports = async app => app.get('/orders', async () => []);",
        "routes/unused.js": "module.exports = async app => app.get('/unused', async () => []);",
        "server.js": "const app = require('fastify')(); app.register(require('./app')); app.listen({port:3000});",
    }
    apis = _scan(files)["code_inventory.json"]["apis"]
    assert [(api["method"], api["path"]) for api in apis] == [("GET", "/api/orders")]


def test_dynamic_import_helper_keeps_namespace_prefix_and_skips_unused_modules():
    files = {
        "package.json": json.dumps({"name": "shop", "type": "module", "dependencies": {"fastify": "5"}}),
        "app.js": """import Fastify from 'fastify'; const server = Fastify();
server.register(async app => {
  const add = async pending => {
    const {default: plugin, prefix} = await pending;
    app.register(plugin, {prefix});
  };
  await Promise.all([add(import('./orders.js')), add(import('./health.js'))]);
}, {prefix:'/api'}); server.listen({port:3000});""",
        "orders.js": "export const prefix = '/orders'; export default async app => app.get('/:id', async () => 1);",
        "health.js": "export default async app => app.get('/health', async () => 1);",
        "unused.js": "export default async app => app.get('/unused', async () => 1);",
    }
    assert set(_apis(_scan(files))) == {("GET", "/api/orders/{id}"), ("GET", "/api/health")}


def test_required_properties_survive_inline_schema_projection_including_array_items():
    files = {
        "package.json": json.dumps({"name": "shop", "dependencies": {"fastify": "5"}}),
        "app.js": """const app = require('fastify')();
app.post('/contacts', {schema:{body:{type:'object',required:['email'],properties:{
 email:{type:'string'}, phone:{type:'string'}, links:{type:'array',items:{
 type:'object',required:['url'],properties:{url:{type:'string'}}}}}}}}, async () => true);
app.listen({port:3000});""",
    }
    op = _scan(files)["OpenAPI/shop.json"]["paths"]["/contacts"]["post"]
    body = op["requestBody"]["content"]["application/json"]["schema"]
    assert body["required"] == ["email"]
    assert body["properties"]["links"]["items"]["required"] == ["url"]


def test_startup_promise_runs_registration_callback_without_following_an_unused_callback():
    artifacts = _scan({
        "package.json": json.dumps({"name": "shop", "main": "app.js", "dependencies": {"fastify": "5"}}),
        "app.js": """const factory = require('./server');
const load = () => new Promise(resolve => resolve());
load().then(() => factory.start());""",
        "server.js": """exports.start = () => { const app = require('fastify')();
app.get('/ready', async () => true); app.listen({port:3000}); };
exports.unused = () => { const app = require('fastify')(); app.get('/unused', async () => true); };""",
    })
    assert set(_apis(artifacts)) == {("GET", "/ready")}


def test_runtime_prefix_override_is_reported_at_registration():
    artifacts = _scan({
        "package.json": json.dumps({"name": "shop", "dependencies": {"fastify": "5"}}),
        "app.js": """const app = require('fastify')();
app.register(async api => api.get('/order', async () => 1), Object.assign({prefix:'/fallback'}, readRuntimeOptions()));
app.listen({port:3000});""",
    })
    assert not _apis(artifacts)
    assert any(issue["code"] == "API_MAPPING_UNRESOLVED" and "app.js:2:" in issue["detail"]
               for issue in artifacts["code_inventory.json"]["scan"]["issues"])


def test_esm_autoload_is_relative_to_the_importing_module():
    artifacts = _scan({
        "package.json": json.dumps({"name": "shop", "type": "module", "dependencies": {"fastify": "5"}}),
        "src/index.js": """import Fastify from 'fastify'; import autoload from '@fastify/autoload';
import {join, dirname} from 'node:path'; import {fileURLToPath} from 'node:url';
const dir = dirname(fileURLToPath(import.meta.url)); const app = Fastify();
app.register(autoload, {dir: join(dir, 'routes')}); app.listen({port:3000});""",
        "src/routes/users.js": "export default async app => app.get('/users', async () => []);",
    })
    assert set(_apis(artifacts)) == {("GET", "/users")}
