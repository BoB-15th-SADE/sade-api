"""Node.js / Express / NestJS through the whole CodeScan pipeline (scan_snapshot -> the four artifacts)."""

import json

from sade_code_worker import node_sources
from sade_code_worker.github_source_reader import GitHubSourceReader, SourceSnapshot
from sade_code_worker.scan import scan_snapshot, spring_view
from sade_code_worker.scan.compose_config import analyze_compose
from sade_code_worker.scan.node.detect import node_packages
from sade_code_worker.scan.node.settings import resolve_services


def _scan(files, scan_root=None, **kwargs):
    return scan_snapshot(SourceSnapshot("acme/shop", "https://github.com/acme/shop", "a" * 40, scan_root, files),
                         "scan-1", **kwargs)


def _apis(artifacts):
    return {(api["service"]["name"], api["method"], api["path"]): api
            for api in artifacts["code_inventory.json"]["apis"]}


def _codes(artifacts):
    return [issue["code"] for issue in artifacts["code_inventory.json"]["scan"]["issues"]]


EXPRESS = {
    "package.json": json.dumps({"name": "@acme/orders", "dependencies": {"express": "^4", "passport": "^0.7"},
                                "scripts": {"start": "node src/server.js"}}),
    "src/server.js": "const app = require('./app');\napp.listen(process.env.PORT || 3000);\n",
    "src/app.js": (
        "const express = require('express');\n"
        "const orders = require('./routes/orders');\n"
        "const app = express();\n"
        "app.use(express.json());\n"
        "app.use(process.env.API_PREFIX || '/api', orders);\n"
        "module.exports = app;\n"),
    "src/routes/orders.js": (
        "const { Router } = require('express');\n"
        "const passport = require('passport');\n"
        "const router = Router();\n"
        "function requireAdmin(req, res, next) { next(); }\n"
        "function checkToken(req, res, next) { const h = req.headers.authorization; if (!h) return res.status(401).end(); next(); }\n"
        "router.get('/orders/:id', checkToken, (req, res) => { res.json({ id: req.params.id }); });\n"
        "router.post('/orders', passport.authenticate('jwt', { session: false }), requireAdmin, (req, res) => {\n"
        "  const { email } = req.body;\n  res.status(201).json({ email });\n});\n"
        "router.route('/items').get((req, res) => res.json([])).delete((req, res) => res.sendStatus(204));\n"
        "module.exports = router;\n"),
}


def test_express_api_rows_contract_and_language_fields():
    artifacts = _scan(EXPRESS)
    apis = _apis(artifacts)
    assert set(apis) == {("orders", "GET", "/api/orders/{id}"), ("orders", "POST", "/api/orders"),
                         ("orders", "GET", "/api/items"), ("orders", "DELETE", "/api/items")}
    get = apis[("orders", "GET", "/api/orders/{id}")]
    assert get["code"]["language"] == "javascript" and get["code"]["framework"] == "express"
    assert get["code"]["file"] == "src/routes/orders.js" and get["code"]["line"] == 6
    assert {"in": "path", "name": "id", "schema": {"type": "string"}} in get["fields"]["request"]["parameters"]
    assert "OpenAPI/orders.json" in artifacts
    assert "/api/orders/{id}" in artifacts["OpenAPI/orders.json"]["paths"]


def test_express_access_keeps_only_evidence_based_controls():
    apis = _apis(_scan(EXPRESS))
    post = apis[("orders", "POST", "/api/orders")]["code"]
    # passport.authenticate is an authentication library; requireAdmin is only a name
    assert [item["name"] for item in post["access"]] == ["passport.authenticate('jwt', { session: false })"]
    assert post["access"][0]["arguments"] == ["jwt"]
    declared = [item["name"] for item in post["access_declarations"]["items"]]
    assert declared == ["passport.authenticate('jwt', { session: false })", "requireAdmin"]
    # checkToken reads the Authorization header itself
    get = apis[("orders", "GET", "/api/orders/{id}")]["code"]
    assert [item["name"] for item in get["access"]] == ["checkToken"]


def test_compose_environment_beats_the_code_default_for_a_mount_prefix():
    files = {**EXPRESS, "docker-compose.yml": (
        "services:\n  orders-api:\n    build: .\n    environment:\n      API_PREFIX: /v2\n      NODE_ENV: production\n")}
    artifacts = _scan(files)
    assert ("orders-api", "GET", "/v2/orders/{id}") in _apis(artifacts)
    profiles = artifacts["code_inventory.json"]["active_profiles"]
    assert profiles["."]["profiles"] == ["production"]
    assert profiles["."]["sources"][0]["file"] == "docker-compose.yml"


def test_node_env_priority_request_then_compose_then_dockerfile_then_start_script():
    files = {**EXPRESS, "Dockerfile": "FROM node:20\nENV NODE_ENV=staging\n",
             "docker-compose.yml": "services:\n  orders-api:\n    build: .\n"}
    compose = analyze_compose(files)
    packages = node_packages(files)
    assert resolve_services(packages, files, compose, None, None)["."].node_env == "staging"
    assert resolve_services(packages, files, compose, {"orders-api": ["prod"]}, None)["."].node_env == "prod"
    script = {**EXPRESS, "package.json": json.dumps({"name": "x", "dependencies": {"express": "4"},
                                                     "scripts": {"start": "cross-env NODE_ENV=production node a.js"}})}
    assert resolve_services(node_packages(script), script, analyze_compose(script), None, None)["."].node_env == "production"
    assert resolve_services(packages, EXPRESS, analyze_compose(EXPRESS), None, None)["."].node_env is None


NEST = {
    "package.json": json.dumps({"name": "catalog", "dependencies": {"@nestjs/core": "10", "@nestjs/common": "10",
                                                                    "@nestjs/config": "3"}}),
    "src/main.ts": ("import { NestFactory } from '@nestjs/core';\nimport { AppModule } from './app.module';\n"
                    "async function bootstrap() {\n  const app = await NestFactory.create(AppModule);\n"
                    "  app.setGlobalPrefix('api');\n  await app.listen(3000);\n}\nbootstrap();\n"),
    "src/app.module.ts": (
        "import { Module } from '@nestjs/common';\nimport { CatsModule } from './cats/cats.module';\n"
        "import { MetricsModule } from './metrics/metrics.module';\nimport { DebugModule } from './debug/debug.module';\n"
        "@Module({ imports: [CatsModule, MetricsModule.forRoot(), ...(process.env.DEBUG ? [DebugModule] : [])] })\n"
        "export class AppModule {}\n"),
    "src/cats/cats.module.ts": ("import { Module } from '@nestjs/common';\nimport { CatsController } from './cats.controller';\n"
                                "@Module({ controllers: [CatsController] })\nexport class CatsModule {}\n"),
    "src/cats/cats.controller.ts": (
        "import { Controller, Get, Param, UseGuards } from '@nestjs/common';\nimport { AuthGuard } from '@nestjs/passport';\n"
        "@Controller('cats')\nexport class CatsController {\n  @Get(':id')\n  @UseGuards(AuthGuard('jwt'))\n"
        "  findOne(@Param('id') id: string): string { return id; }\n}\n"),
    "src/metrics/metrics.module.ts": (
        "import { Module, DynamicModule } from '@nestjs/common';\nimport { MetricsController } from './metrics.controller';\n"
        "@Module({})\nexport class MetricsModule {\n  static forRoot(): DynamicModule {\n"
        "    return { module: MetricsModule, controllers: [MetricsController] };\n  }\n}\n"),
    "src/metrics/metrics.controller.ts": ("import { Controller, Get } from '@nestjs/common';\n"
                                          "@Controller('metrics')\nexport class MetricsController {\n  @Get()\n  all() { return []; }\n}\n"),
    "src/debug/debug.module.ts": ("import { Module } from '@nestjs/common';\nimport { DebugController } from './debug.controller';\n"
                                  "@Module({ controllers: [DebugController] })\nexport class DebugModule {}\n"),
    "src/debug/debug.controller.ts": ("import { Controller, Get } from '@nestjs/common';\n"
                                      "@Controller('debug')\nexport class DebugController {\n  @Get()\n  dump() { return {}; }\n}\n"),
    "src/orphan/orphan.controller.ts": ("import { Controller, Get } from '@nestjs/common';\n"
                                        "@Controller('orphan')\nexport class OrphanController {\n  @Get()\n  x() { return 1; }\n}\n"),
}


def test_nest_module_graph_decides_registered_controllers():
    artifacts = _scan(NEST)
    apis = _apis(artifacts)
    assert ("catalog", "GET", "/api/cats/{id}") in apis
    assert ("catalog", "GET", "/api/metrics") in apis
    assert ("catalog", "GET", "/api/debug") in apis
    assert not any(path == "/api/orphan" for _, _, path in apis)
    issues = artifacts["code_inventory.json"]["scan"]["issues"]
    assert any(issue["code"] == "CONTROLLER_NOT_IN_APPLICATION" and "OrphanController" in issue["detail"] for issue in issues)
    index = list(apis).index(("catalog", "GET", "/api/metrics"))
    assert any(issue["code"] == "API_CONDITIONAL" and issue["at"] == f"/apis/{index}" and "forRoot" in issue["detail"]
               for issue in issues)
    index = list(apis).index(("catalog", "GET", "/api/debug"))
    assert any(issue["code"] == "API_CONDITIONAL" and issue["at"] == f"/apis/{index}" and "process.env.DEBUG" in issue["detail"]
               for issue in issues)
    cats = apis[("catalog", "GET", "/api/cats/{id}")]["code"]
    assert cats["framework"] == "nestjs" and cats["language"] == "typescript"
    assert [item["name"] for item in cats["access"]] == ["AuthGuard('jwt')"]


def test_unsupported_framework_is_reported_not_silent():
    files = {"package.json": json.dumps({"name": "api", "dependencies": {"koa": "2", "@koa/router": "12"}}),
             "index.js": "const Koa = require('koa');\nconst app = new Koa();\napp.listen(3000);\n"}
    artifacts = _scan(files)
    assert artifacts["code_inventory.json"]["apis"] == []
    assert "FRAMEWORK_UNSUPPORTED" in _codes(artifacts)


SPRING = {
    "orders/pom.xml": "<project><artifactId>orders</artifactId></project>",
    "orders/src/main/resources/application.yml": "spring:\n  application:\n    name: orders\n",
    "orders/src/main/java/acme/OrdersApplication.java": (
        "package acme;\nimport org.springframework.boot.autoconfigure.SpringBootApplication;\n"
        "@SpringBootApplication\npublic class OrdersApplication {}\n"),
    "orders/src/main/java/acme/OrderController.java": (
        "package acme;\nimport org.springframework.web.bind.annotation.*;\n@RestController\n"
        "public class OrderController {\n  @GetMapping(\"/orders/{id}\")\n  public String get(@PathVariable String id) { return id; }\n}\n"),
}


def test_monorepo_with_spring_and_node_keeps_the_spring_rows_unchanged():
    alone = _scan(SPRING)
    mixed = _scan({**SPRING, **{"web-api/" + path: text for path, text in EXPRESS.items()}})
    spring_rows = [api for api in mixed["code_inventory.json"]["apis"] if "language" not in api["code"]]
    assert spring_rows == alone["code_inventory.json"]["apis"]
    # the Express package is also named "orders": service names are unique in a scan (code_flow refers to an API by
    # service, method and path), so the later one takes its folder path and says so
    assert ("web-api", "GET", "/api/orders/{id}") in _apis(mixed)
    assert any(issue["code"] == "SERVICE_NAME_FALLBACK" and "already named orders" in issue["detail"]
               for issue in mixed["code_inventory.json"]["scan"]["issues"])
    names = [node["name"] for node in mixed["code_flow.json"]["nodes"].values() if node["kind"] == "service"]
    assert len(names) == len(set(names))
    assert set(mixed) >= {"OpenAPI/orders.json", "OpenAPI/web-api.json", "code_flow.json", "code_evidence.json"}


def test_node_phase_reads_backend_packages_only_and_never_an_outside_env():
    paths = ["package.json", "apps/api/package.json", "apps/api/src/main.ts", "apps/api/src/main.spec.ts",
             "apps/api/dist/main.js", "apps/api/.env", "apps/web/package.json", "apps/web/src/App.tsx",
             "apps/api/node_modules/x/index.js", "apps/api/config/default.json", ".env", "pnpm-lock.yaml"]
    texts = {"package.json": json.dumps({"name": "root", "private": True, "workspaces": ["apps/*"]}),
             "apps/api/package.json": json.dumps({"name": "api", "dependencies": {"express": "4"}}),
             "apps/web/package.json": json.dumps({"name": "web", "dependencies": {"react": "18"}})}
    read = []

    def fetch(path):
        read.append(path)
        return texts.get(path, "")

    node_sources.plan(paths, "apps/api", fetch)
    assert read == ["apps/api/package.json", "apps/api/.env", "apps/api/config/default.json", "apps/api/src/main.ts"]
    read.clear()
    node_sources.plan(paths, None, fetch)
    assert "apps/web/src/App.tsx" not in read and "apps/api/src/main.spec.ts" not in read
    assert "apps/api/dist/main.js" not in read and "apps/api/src/main.ts" in read


def test_spring_view_drops_only_the_node_phase_files():
    snapshot = SourceSnapshot("a/b", "https://github.com/a/b", "a" * 40, None,
                              {"pom.xml": "<p/>", "package.json": "{}"}, [], {"pom.xml": "1", "package.json": "2"},
                              frozenset({"package.json"}), [{"code": "SOURCE_LIMIT", "at": "/repo", "detail": "x"}])
    view = spring_view(snapshot)
    assert view.files == {"pom.xml": "<p/>"} and view.blob_shas == {"pom.xml": "1"} and view.node_issues == []


class _Tree:
    """GitHub API fake: one commit whose tree holds the given files."""

    def __init__(self, files):
        self.files = files

    def get(self, url, headers=None):
        import base64

        import httpx
        path = url.split("/repos/a/b", 1)[1]
        if path.startswith("/git/commits/"):
            body = {"tree": {"sha": "t"}}
        elif path.startswith("/git/trees/"):
            body = {"tree": [{"path": name, "type": "blob", "sha": str(index), "size": len(text)}
                             for index, (name, text) in enumerate(self.files.items())]}
        else:
            name = list(self.files)[int(path.rsplit("/", 1)[1])]
            body = {"encoding": "base64", "content": base64.b64encode(self.files[name].encode()).decode()}
        return httpx.Response(200, json=body, request=httpx.Request("GET", url))

    def close(self):
        pass


def test_reader_keeps_spring_selection_and_marks_node_files():
    files = {**SPRING, **EXPRESS, "frontend/package.json": json.dumps({"dependencies": {"react": "18"}}),
             "frontend/src/index.js": "console.log(1)"}
    reader = GitHubSourceReader("https://ghe.example.com/api/v3", "token", client=_Tree(files))
    snapshot = reader.read("a/b", "a" * 40)
    assert set(SPRING) <= set(snapshot.files)
    # every package.json is read to tell backends from frontends; only backend sources follow
    assert snapshot.node_paths == {"package.json", "frontend/package.json", "src/server.js", "src/app.js",
                                   "src/routes/orders.js"}
    assert "frontend/src/index.js" not in snapshot.files


FLOWS = {
    "package.json": json.dumps({"name": "users", "dependencies": {
        "@nestjs/core": "10", "@nestjs/common": "10", "@nestjs/axios": "3", "@prisma/client": "5", "axios": "1",
        "pg": "8", "@nestjs/schedule": "4"}}),
    "prisma/schema.prisma": 'datasource db {\n  provider = "postgresql"\n  url = env("DATABASE_URL")\n}\n',
    "docker-compose.yml": ("services:\n  users:\n    build: .\n    environment:\n"
                           "      DATABASE_URL: postgresql://u:p@pg:5432/users\n      BILLING_URL: http://orders-svc:8080\n"
                           "  orders-svc:\n    build: ./orders\n    ports: ['8080:8080']\n"),
    "src/main.ts": ("import { NestFactory } from '@nestjs/core';\nimport { AppModule } from './app.module';\n"
                    "async function b() { const app = await NestFactory.create(AppModule); await app.listen(3000); }\nb();\n"),
    "src/app.module.ts": ("import { Module } from '@nestjs/common';\nimport { UsersController } from './users.controller';\n"
                          "@Module({ controllers: [UsersController] })\nexport class AppModule {}\n"),
    "src/prisma.service.ts": ("import { Injectable } from '@nestjs/common';\nimport { PrismaClient } from '@prisma/client';\n"
                              "@Injectable()\nexport class PrismaService extends PrismaClient {}\n"),
    "src/users.service.ts": (
        "import { Injectable } from '@nestjs/common';\nimport axios from 'axios';\nimport { PrismaService } from './prisma.service';\n"
        "import { Pool } from 'pg';\nconst pool = new Pool({ connectionString: process.env.REPORTS_URL });\n"
        "const billing = axios.create({ baseURL: process.env.BILLING_URL });\n"
        "@Injectable()\nexport class UsersService {\n  constructor(private readonly prisma: PrismaService) {}\n"
        "  async find(id: string) {\n    const user = await this.prisma.user.findUnique({ where: { id } });\n"
        "    await billing.get(`/orders/${id}`);\n    await pool.query('SELECT * FROM reports');\n    return user;\n  }\n"
        "  async nightly() { await this.prisma.audit.deleteMany({}); }\n}\n"),
    "src/users.controller.ts": (
        "import { Controller, Get, Param } from '@nestjs/common';\nimport { UsersService } from './users.service';\n"
        "@Controller('users')\nexport class UsersController {\n  constructor(private readonly users: UsersService) {}\n"
        "  @Get(':id')\n  get(@Param('id') id: string) { return this.users.find(id); }\n}\n"),
}


def test_flows_follow_injected_services_to_databases_and_http():
    flow = _scan(FLOWS)["code_flow.json"]
    by_line = {(edge["evidence"][0]["file"], edge["evidence"][0]["line"]): edge for edge in flow["edges"]}
    prisma = by_line[("src/users.service.ts", 11)]
    assert prisma["kind"] == "database_access" and prisma["resolution"] == "resolved"
    assert flow["nodes"][prisma["to"]] == {"kind": "database", "system": "postgresql", "name": "users", "host": "pg",
                                           "port": 5432, "evidence": [{"file": "docker-compose.yml", "line": 5}]}
    assert prisma["database"]["operation"] == "read" and prisma["database"]["tables"] == [{"name": "user"}]
    assert prisma["entry_api"] == {"method": "GET", "path": "/users/{id}"}
    http = by_line[("src/users.service.ts", 12)]
    # the template path keeps the base URL and Compose names the service that answers it
    assert http["http_call"]["library"] == "axios" and http["http_call"]["method"] == "GET"
    assert http["http_call"]["path"] == "/orders/{id}"
    assert flow["nodes"][http["to"]]["host"] == "orders-svc"        # no source for orders-svc in this scan
    reports = by_line[("src/users.service.ts", 13)]
    assert reports["to"] is None and reports["database"]["query"]["statement"] == "SELECT * FROM reports"
    issues = {issue["code"] for issue in flow["scan"]["issues"]}
    assert {"DATABASE_UNRESOLVED", "ENTRY_API_UNRESOLVED"} <= issues
    orphan = by_line[("src/users.service.ts", 16)]
    assert "entry_api" not in orphan and orphan["database"]["operation"] == "write"
    functions = [item["function"] for item in flow["call_graph"]["functions"]]
    assert functions[:2] == ["UsersController.get", "UsersService.find"]


def test_built_in_http_server_branches_on_literal_method_and_path():
    files = {"package.json": json.dumps({"name": "raw", "main": "server.js"}),
             "server.js": ("const http = require('http');\nhttp.createServer((req, res) => {\n"
                           "  const { method, url } = req;\n"
                           "  if (method === 'GET' && url === '/health') { res.writeHead(200); return res.end('ok'); }\n"
                           "  if (url === '/orders') {\n    if (method === 'POST') { res.statusCode = 201; return res.end(); }\n  }\n"
                           "  if (url.startsWith('/files/')) { return res.end(); }\n"
                           "  res.writeHead(404); res.end();\n}).listen(3000);\n")}
    artifacts = _scan(files)
    apis = _apis(artifacts)
    assert set(apis) == {("raw", "GET", "/health"), ("raw", "POST", "/orders")}
    assert apis[("raw", "POST", "/orders")]["code"]["framework"] == "node-http"
    assert [response["status_code"] for response in apis[("raw", "POST", "/orders")]["fields"]["responses"]] == ["201"]
    assert "API_MAPPING_UNRESOLVED" in _codes(artifacts)


def test_a_call_to_another_scanned_service_is_linked_to_its_api():
    app = ("const express = require('express');\nconst app = express();\n"
           "app.get('/orders/:orderId', (req, res) => res.json({}));\napp.listen(8080);\n")
    files = {**FLOWS, "orders/package.json": json.dumps({"name": "orders", "dependencies": {"express": "4"}}),
             "orders/src/app.js": app}
    flow = _scan(files)["code_flow.json"]
    http = next(edge for edge in flow["edges"] if edge["kind"] == "http_call")
    assert flow["nodes"][http["to"]] == {"kind": "service", "name": "orders-svc",
                                         "evidence": [{"file": "docker-compose.yml", "line": 8}],
                                         "aliases": [{"name": "orders", "kind": "app_name",
                                                      "source": {"file": "orders/package.json", "line": 1}}]}
    assert http["resolution"] == "resolved" and http["basis"] == "configured_address"
    assert http["target_api"] == {"method": "GET", "path": "/orders/{orderId}"}


def test_express_proxy_middleware_is_a_gateway_route():
    files = {
        "bff/package.json": json.dumps({"name": "bff", "dependencies": {"express": "4", "http-proxy-middleware": "^3.0.0"}}),
        "bff/server.js": ("const express = require('express');\nconst { createProxyMiddleware } = require('http-proxy-middleware');\n"
                          "const app = express();\n"
                          "app.use('/api/orders', createProxyMiddleware({ target: 'http://orders:8080' }));\n"
                          "app.use('/x', createProxyMiddleware({ target: process.env.X_URL }));\napp.listen(3000);\n"),
        "orders/package.json": json.dumps({"name": "orders", "dependencies": {"express": "4"}}),
        "orders/app.js": ("const express = require('express');\nconst app = express();\n"
                          "app.get('/:id', (req, res) => res.json({}));\napp.listen(8080);\n"),
        "docker-compose.yml": "services:\n  bff:\n    build: ./bff\n    ports: ['80:3000']\n  orders:\n    build: ./orders\n",
    }
    artifacts = _scan(files)
    route = next(edge for edge in artifacts["code_flow.json"]["edges"] if edge["kind"] == "route")
    assert route["route"]["gateway_kind"] == "express-proxy"
    assert route["route"]["rewrite"] == {"kind": "replace_prefix", "from": "/api/orders", "to": ""}
    orders = _apis(artifacts)[("orders", "GET", "/{id}")]
    assert orders["exposure"]["status"] == "EXPOSED" and orders["exposure"]["urls"][0]["path"] == "/api/orders/{id}"
    assert "GATEWAY_RULE_SKIPPED" in [issue["code"] for issue in artifacts["code_flow.json"]["scan"]["issues"]]


def test_library_documentation_apis_need_a_runtime_dependency():
    nest = {**NEST, "package.json": json.dumps({"name": "catalog", "dependencies": {
        "@nestjs/core": "10", "@nestjs/common": "10", "@nestjs/swagger": "7"}})}
    nest["src/main.ts"] = nest["src/main.ts"].replace(
        "  await app.listen(3000);", "  SwaggerModule.setup('docs', app, SwaggerModule.createDocument(app, {}));\n  await app.listen(3000);"
    ).replace("import { AppModule } from './app.module';", "import { AppModule } from './app.module';\nimport { SwaggerModule } from '@nestjs/swagger';")
    apis = _apis(_scan(nest))
    assert apis[("catalog", "GET", "/docs")]["code"]["registration"] == {"kind": "library-generated", "library": "@nestjs/swagger"}
    assert ("catalog", "GET", "/docs-json") in apis
    dev_only = {**nest, "package.json": json.dumps({"name": "catalog", "dependencies": {"@nestjs/core": "10", "@nestjs/common": "10"},
                                                    "devDependencies": {"@nestjs/swagger": "7"}})}
    assert ("catalog", "GET", "/docs") not in _apis(_scan(dev_only))


def test_next_js_api_routes_are_reported_as_not_supported():
    files = {"web/package.json": json.dumps({"name": "web", "dependencies": {"next": "14", "react": "18"}}),
             "web/pages/api/users.ts": "export default function handler(req, res) { res.json([]); }\n",
             "web/pages/index.tsx": "export default function Home() { return null; }\n"}
    artifacts = _scan(files)
    assert artifacts["code_inventory.json"]["apis"] == []
    assert "FRAMEWORK_UNSUPPORTED" in _codes(artifacts)
    assert not node_sources.next_dirs({"web/package.json": json.dumps({"dependencies": {"react": "18"}})})


def _nest_app(extra_module="", providers="", service_body="", main_extra=""):
    return {
        "package.json": json.dumps({"name": "api", "dependencies": {"@nestjs/core": "10", "@nestjs/common": "10",
                                                                    "@nestjs/config": "3", "@prisma/client": "5"}}),
        "src/main.ts": ("import { NestFactory } from '@nestjs/core';\nimport { ConfigService } from '@nestjs/config';\n"
                        "import { AppModule } from './app.module';\nasync function b() {\n"
                        "  const app = await NestFactory.create(AppModule);\n  const config = app.get(ConfigService);\n"
                        "  app.setGlobalPrefix(config.getOrThrow('app.apiPrefix'));\n" + main_extra +
                        "  await app.listen(3000);\n}\nb();\n"),
        "src/app.config.ts": ("import { registerAs } from '@nestjs/config';\n"
                              "export default registerAs('app', () => ({ apiPrefix: process.env.API_PREFIX || 'api' }));\n"),
        "src/repo.ts": ("import { PrismaClient } from '@prisma/client';\nconst prisma = new PrismaClient();\n"
                        "export abstract class ItemRepository { abstract all(): Promise<any[]>; }\n"
                        "export class PrismaItemRepository extends ItemRepository { all() { return prisma.item.findMany(); } }\n"
                        "export class MemoryItemRepository extends ItemRepository { all() { return Promise.resolve([]); } }\n"),
        "src/app.module.ts": ("import { Module } from '@nestjs/common';\nimport { ItemsController } from './items.controller';\n"
                              "import { ItemRepository, PrismaItemRepository } from './repo';\n" + extra_module +
                              "@Module({ controllers: [ItemsController], providers: [" + providers + "] })\n"
                              "export class AppModule {}\n"),
        "src/items.controller.ts": ("import { Controller, Get } from '@nestjs/common';\nimport { ItemRepository } from './repo';\n"
                                    "@Controller('items')\nexport class ItemsController {\n"
                                    "  constructor(private readonly items: ItemRepository) {}\n"
                                    "  @Get()\n  list() { return this.items.all(); }\n}\n"),
    }


def test_config_service_prefix_reads_register_as_and_the_deployment():
    assert ("api", "GET", "/api/items") in _apis(_scan(_nest_app()))
    files = {**_nest_app(), "docker-compose.yml": "services:\n  api:\n    build: .\n    environment:\n      API_PREFIX: v9\n"}
    assert ("api", "GET", "/v9/items") in _apis(_scan(files))


def test_a_provider_with_use_class_names_the_implementation_behind_an_abstract_type():
    flow = _scan(_nest_app(providers="{ provide: ItemRepository, useClass: PrismaItemRepository }"))["code_flow.json"]
    database = [edge for edge in flow["edges"] if edge["kind"] == "database_access"]
    assert len(database) == 1 and database[0]["entry_api"]["path"] == "/api/items"
    functions = [item["function"] for item in flow["call_graph"]["functions"]]
    assert "PrismaItemRepository.all" in functions
    # two subclasses and no provider entry: not a guess
    ambiguous = _scan(_nest_app())["code_flow.json"]
    assert "CALL_TARGET_AMBIGUOUS" in [issue["code"] for issue in ambiguous["scan"]["issues"]]


def test_a_route_registered_inside_a_condition_is_api_conditional():
    files = {"package.json": json.dumps({"name": "c", "dependencies": {"express": "4"}}),
             "app.js": ("const express = require('express');\nconst app = express();\n"
                        "if (process.env.DEBUG_ROUTES) {\n  app.get('/debug', (req, res) => res.json({}));\n}\n"
                        "app.get('/ok', (req, res) => res.end());\napp.listen(1);\n")}
    artifacts = _scan(files)
    index = list(_apis(artifacts)).index(("c", "GET", "/debug"))
    assert any(issue["code"] == "API_CONDITIONAL" and issue["at"] == f"/apis/{index}" and "DEBUG_ROUTES" in issue["detail"]
               for issue in artifacts["code_inventory.json"]["scan"]["issues"])
