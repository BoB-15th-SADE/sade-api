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
