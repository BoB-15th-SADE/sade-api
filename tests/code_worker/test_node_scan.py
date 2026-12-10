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


def test_mongoose_flow_and_openapi_keep_each_methods_inventory_identity():
    artifacts = _scan({
        "package.json": json.dumps({"name": "records", "scripts": {"start": "node app.js"},
                                    "dependencies": {"express": "4", "mongoose": "8"}}),
        "app.js": """
const app = require('express')();
const mongoose = require('mongoose');
const Record = mongoose.model('Record', new mongoose.Schema({slug: String}));
app.get('/records/:slug', async (req, res) => res.json(await Record.findOne({slug: req.params.slug})));
app.patch('/records/:id', async (req, res) => res.json(await Record.findByIdAndUpdate(req.params.id, req.body)));
app.delete('/records/:id', async (req, res) => res.json(await Record.deleteOne({_id: req.params.id}).exec()));
app.listen(3000);
""",
    })
    operations = artifacts["OpenAPI/records.json"]["paths"]
    assert set(operations) == {"/records/{id}"}
    item = operations["/records/{id}"]
    assert set(item) == {"get", "patch", "delete"}
    assert item["get"]["x-sade-inventory-path"] == "/records/{slug}"
    param, = item["get"]["parameters"]
    assert (param["name"], param["x-sade-original-name"]) == ("id", "slug")
    assert {(e["entry_api"]["method"], e["entry_api"]["path"], e["database"]["operation"])
            for e in artifacts["code_flow.json"]["edges"] if e["kind"] == "database_access" and e.get("entry_api")} == {
        ("GET", "/records/{slug}", "read"), ("PATCH", "/records/{id}", "write"), ("DELETE", "/records/{id}", "write"),
    }


def test_mongodb_access_with_an_environment_address_keeps_its_database_kind():
    artifacts = _scan({
        "package.json": json.dumps({"name": "members", "scripts": {"start": "node app.js"},
                                    "dependencies": {"express": "4", "mongoose": "8", "pg": "8"}}),
        "app.js": """
const app = require('express')();
const mongoose = require('mongoose');
const { Pool } = require('pg');
mongoose.connect(process.env.MONGODB_URI);
const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const Member = mongoose.model('Member', new mongoose.Schema({email: String}));
app.post('/members', async (req, res) => res.json(await Member.create(req.body)));
app.get('/audit', async (req, res) => res.json(await pool.query('SELECT * FROM audit')));
app.listen(3000);
""",
    })
    flow = artifacts["code_flow.json"]
    edges = {e["entry_api"]["path"]: e for e in flow["edges"] if e["kind"] == "database_access"}
    member, audit = edges["/members"], edges["/audit"]
    assert (member["to"], member["resolution"]) == (None, "unresolved")
    assert member["database"]["technology"] == "mongodb"
    assert member["database"]["tables"] == [{"name": "Member"}]
    assert "technology" not in audit["database"]
    assert "DATABASE_UNRESOLVED" in [issue["code"] for issue in flow["scan"]["issues"]]


def _app(name, uri=None, deps=None):
    """A small Express + Mongoose app; `uri` is its own connection (None: it configures none)."""
    return {"package.json": json.dumps({"name": name, "scripts": {"start": "node app.js"},
                                        "dependencies": deps or {"express": "4", "mongoose": "8"}}),
            "app.js": ("const mongoose = require('mongoose');\n"
                       + (f"mongoose.connect('{uri}');\n" if uri else "")
                       + "const Item = mongoose.model('Item', new mongoose.Schema({n: String}));\n"
                       "const app = require('express')();\n"
                       "app.get('/items', async (req, res) => res.json(await Item.find()));\napp.listen(3000);\n")}


def _nested(root, **apps):
    files = dict(root)
    for folder, app in apps.items():
        files.update({f"{folder}/{path}": text for path, text in app.items()})
    return files


def _database_edges(artifacts):
    flow = artifacts["code_flow.json"]
    return {(flow["nodes"][e["from"]]["name"], flow["nodes"][e["to"]]["host"] if e["to"] else None, e["resolution"])
            for e in flow["edges"] if e["kind"] == "database_access"}


def test_a_root_package_does_not_take_the_databases_of_the_service_packages_below_it():
    # #52: a repository root app with sample apps below it, each its own service with its own connection
    without_own = _scan(_nested(_app("root"), **{"samples/orders": _app("orders", "mongodb://orders-db/o"),
                                                 "examples/cats": _app("cats", "mongodb://cats-db/c")}))
    assert _database_edges(without_own) == {("root", None, "unresolved"), ("orders", "orders-db", "resolved"),
                                            ("cats", "cats-db", "resolved")}
    with_own = _scan(_nested(_app("root", "mongodb://main-db/m"),
                             **{"apps/billing": _app("billing", "mongodb://billing-db/b")}))
    assert _database_edges(with_own) == {("root", "main-db", "resolved"), ("billing", "billing-db", "resolved")}
    issues = with_own["code_flow.json"]["scan"]["issues"]
    assert not [issue for issue in issues if issue["code"] == "DATABASE_CANDIDATE"]


def test_a_library_package_below_the_service_still_gives_its_connection():
    # a folder with its own package.json that is not a service (no server dependency) stays part of the service
    files = _nested(_app("root"), **{"lib/db": {"package.json": json.dumps({"name": "db", "main": "index.js",
                                                                          "dependencies": {"mongoose": "8"}}),
                                                "index.js": "require('mongoose').connect('mongodb://shared-db/s');\n"}})
    assert _database_edges(_scan(files)) == {("root", "shared-db", "resolved")}


def _codes(artifacts):
    return [issue["code"] for issue in artifacts["code_inventory.json"]["scan"]["issues"]]


def test_node_preload_arguments_do_not_replace_controller_application_entry():
    commands = [
        "node -r tracing --require='./setup/nearby.js' --import=register-esm build/main.js",
        "node --import register-esm --require tracing -r ./setup/nearby.js build/main.js",
    ]
    files = {
        "tsconfig.json": json.dumps({"compilerOptions": {"outDir": "build", "rootDir": "source"}}),
        "source/main.ts": "import {start} from './service'; start();",
        "source/service.ts": """import {createExpressServer} from 'routing-controllers';
import {catalog} from './catalog';
export const start = () => createExpressServer({controllers:catalog}).listen(8080);""",
        "source/catalog.ts": """import {Controller, Get} from 'routing-controllers';
@Controller('/notes') export class Visible { @Get() list() {} }
@Controller('/unregistered') export class Unselected { @Get() list() {} }
export const catalog = [Visible];""",
        "source/nearby.ts": "import express from 'express'; const app=express(); app.get('/other',()=>{}); app.listen(9);",
        "setup/nearby.js": "module.exports = 'trace';",
    }
    package = {"name": "preload-check", "dependencies": {"express": "4", "routing-controllers": "0.11"}}
    for command in commands:
        package["scripts"] = {"start": command}
        assert node_sources.launch_targets(package) == {"build/main.js"}
        files["package.json"] = json.dumps(package)
        assert set(_apis(_scan(files))) == {("preload-check", "GET", "/notes")}
    package["scripts"] = {"start": "node -r ./setup/nearby.js build/idle.js"}
    files["source/idle.ts"] = "export const idle = true;"
    files["package.json"] = json.dumps(package)
    assert not _apis(_scan(files))
    assert not node_sources.launch_targets({"scripts": {"start": "node -r ./setup/nearby.js"}})


def test_routing_controllers_selects_only_mounted_classes_in_the_requested_profile():
    files = {
        "package.json": json.dumps({"name": "store", "dependencies": {"routing-controllers": "0.11", "express": "4"},
                                    "scripts": {"start": "ts-node src/start.ts"}}),
        "src/start.ts": """
import express from 'express';
import * as dotenv from 'dotenv';
import { useExpressServer as install } from 'routing-controllers';
import { join } from 'path';
dotenv.config({path:join(process.cwd(), `.env.${process.env.NODE_ENV}`)});
const host = express();
const child = express();
install(child, {controllers:[process.env.PATTERN], routePrefix:process.env.PREFIX});
host.use('/portal', child);
host.listen(8080);
""",
        ".env": "PATTERN=features/off.ts\nPREFIX=/wrong\n",
        ".env.test": "PATTERN=features/**/actions.{js,ts}\nPREFIX=/configured\n",
        "features/deep/actions.ts": """
import {Controller as Group, Patch as Change} from 'routing-controllers';
import {Get} from 'another-library';
@Group('/records') export class Records {
    @Change('/:key') update() {}
    @Get('/decoy') unrelated() {}
}
""",
        "features/off.ts": "import {Controller,Get} from 'routing-controllers'; @Controller('/off') export class Off { @Get() list() {} }",
    }
    apis = _apis(_scan(files, profiles={"store": ["test"]}))
    assert set(apis) == {("store", "PATCH", "/portal/configured/records/{key}")}
    assert {site["kind"] for site in next(iter(apis.values()))["code"]["registration_chain"]} == {
        "application", "controller", "mount", "declaration", "handler"}
    default = _scan(files)
    assert not _apis(default)
    assert "API_MAPPING_UNRESOLVED" in _codes(default)


def test_legacy_controller_dirs_respects_locked_loader_and_compilation_boundaries():
    files = {
        "package.json": json.dumps({"name": "legacy-check", "dependencies": {"routing-controllers": "^0.6.0-beta.1"},
                                    "scripts": {"start": "node loader.js"}}),
        "loader.js": "require('./compiled/main.js');",
        "tsconfig.json": json.dumps({"compilerOptions": {"outDir": "compiled"}, "include": ["library/**/*"]}),
        "library/main.ts": """import {createExpressServer} from 'routing-controllers';
import {resolve} from 'path';
createExpressServer({controllerDirs:[resolve('compiled', 'handlers')]}).listen(8080);""",
        "library/handlers/deep/entry.ts": """import {Controller, Get} from 'routing-controllers';
@Controller('/ledger') export class Ledger { @Get('/latest') latest() {} }""",
        "library/decoy.ts": """import {Controller, Get} from 'routing-controllers';
@Controller('/other') export class Other { @Get() list() {} }""",
    }
    key = ("legacy-check", "GET", "/ledger/latest")
    ranged = _scan(files)
    assert set(_apis(ranged)) == {key}
    assert "0.6.0-beta.1" in _apis(ranged)[key]["code"]["registration_chain"][0]["condition"]
    assert ranged["OpenAPI/legacy-check.json"]["paths"][key[2]]["get"]["x-sade-registration-conditions"] == [
        _apis(ranged)[key]["code"]["registration_chain"][0]]
    assert "API_CONDITIONAL" in _codes(ranged)
    assert "CONTROLLER_NOT_IN_APPLICATION" not in _codes(ranged)
    def lock(version):
        files["package-lock.json"] = json.dumps({"packages": {"node_modules/routing-controllers": {"version": version}}})
    lock("0.6.0-beta.1")
    exact = _scan(files)
    assert set(_apis(exact)) == {key}
    assert "condition" not in _apis(exact)[key]["code"]["registration_chain"][0]
    assert "x-sade-registration-conditions" not in exact["OpenAPI/legacy-check.json"]["paths"][key[2]]["get"]
    lock("0.6.12")
    assert not _apis(_scan(files))
    files["library/main.ts"] = files["library/main.ts"].replace("'handlers'", "'handlers/**/*.js'")
    assert set(_apis(_scan(files))) == {key}
    lock("0.7.0")
    assert not _apis(_scan(files))
    lock("0.6.12")
    files["library/main.ts"] = files["library/main.ts"].replace("'compiled'", "'../outside'")
    assert not _apis(_scan(files))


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
    # the name alone, as the other languages give it; its strategy is in the arguments
    assert [item["name"] for item in post["access"]] == ["passport.authenticate"]
    assert post["access"][0]["arguments"] == ["jwt"]
    declared = [item["name"] for item in post["access_declarations"]["items"]]
    assert declared == ["passport.authenticate", "requireAdmin"]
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
    assert [(item["name"], item["arguments"]) for item in cats["access"]] == [("AuthGuard", ["jwt"])]


def test_nest_entrypoint_binds_prefixes_to_their_own_application_instances():
    files = {**NEST,
             "nest-cli.json": '{"sourceRoot":"boot","entryFile":"launch"}',
             "boot/launch.ts": (
                 "import { NestFactory as Factory } from '@nestjs/core';\n"
                 "import { CatsModule } from '../src/cats/cats.module';\n"
                 "import { DebugModule } from '../src/debug/debug.module';\n"
                 "async function configure(app, prefix) { app.setGlobalPrefix(prefix); }\n"
                 "async function run() {\n"
                 "  const cats = await Factory.create(CatsModule);\n"
                 "  const metrics = await Factory.create(DebugModule);\n"
                 "  await configure(cats, 'private'); await configure(metrics, 'monitor');\n"
                 "  await cats.listen(3000); await metrics.listen(3001);\n"
                 "}\nvoid run();\n"
                 "function unused(app) { app.setGlobalPrefix('wrong'); }\n"
             )}
    assert set(_apis(_scan(files))) == {
        ("catalog", "GET", "/private/cats/{id}"), ("catalog", "GET", "/monitor/debug"),
    }


def test_express_served_application_and_repository_route_data():
    repository = {
        "package.json": json.dumps({"name": "sample", "dependencies": {"express": "5", "yaml": "2"},
                                    "scripts": {"start": "node boot/start"},
                                    "imports": {"#handler": "./source/handler.ts"}}),
        "boot/start": (
            "import express from 'express';\n"
            "import * as http from 'node:http';\n"
            "import { readFileSync } from 'node:fs';\n"
            "import { parse } from 'yaml';\n"
            "import contract from '../data/contract.json' with { type: 'json' };\n"
            "import { handle } from '#handler';\n"
            "const table = parse(readFileSync(new URL('../data/mount.yaml', import.meta.url), 'utf8'));\n"
            "const other = JSON.parse(readFileSync('data/paths.json', 'utf8'));\n"
            "const app = express(), dormant = express();\n"
            "const router = express.Router();\n"
            "router.get(contract.path, handle);\n"
            "router.get(other.health, handle);\n"
            "app.use(table.prefix, router);\n"
            "dormant.get('/dormant', handle);\n"
            "function uncalled() { app.get('/uncalled', handle); }\n"
            "http.createServer(app).listen(3000);\n"
        ),
        "source/handler.ts": (
            "export async function handle(req, res) {\n"
            "  await fetch('https://example.org/items'); res.json({ total: 2 });\n"
            "}\n"
        ),
        "data/contract.json": '{"path":"/orders"}',
        "data/mount.yaml": "prefix: /v1\n",
        "data/paths.json": '{"health":"/health"}',
        "data/unreferenced.yaml": "prefix: /wrong\n",
    }
    files = {}

    def read(path):
        files[path] = repository[path]
        return repository[path]

    node_sources.plan(list(repository), None, read)
    assert set(files) == set(repository) - {"data/unreferenced.yaml"}
    artifacts = _scan(files)
    assert set(_apis(artifacts)) == {("sample", "GET", "/v1/orders"), ("sample", "GET", "/v1/health")}
    assert any(edge.get("entry_api", {}).get("path") == "/v1/orders"
               for edge in artifacts["code_flow.json"]["edges"])


def _nest_controller(name, path):
    return (f"import {{ Controller, Get }} from '@nestjs/common';\n@Controller('{path}')\n"
            f"export class {name} {{\n  @Get()\n  list() {{ return []; }}\n}}\n")


def _nest_module(name, controller, file):
    return (f"import {{ Module }} from '@nestjs/common';\nimport {{ {controller} }} from './{file}';\n"
            f"@Module({{ controllers: [{controller}] }})\nexport class {name} {{}}\n")


def test_nest_modules_from_a_spread_array_and_an_unread_import_keep_their_apis():
    files = {
        "package.json": json.dumps({"name": "shop", "dependencies": {"@nestjs/core": "10", "@nestjs/common": "10"}}),
        "src/main.ts": ("import { NestFactory } from '@nestjs/core';\nimport { AppModule } from './app.module';\n"
                        "const PREFIX = 'api/v1';\nasync function bootstrap() {\n  const app = await NestFactory.create(AppModule);\n"
                        "  app.setGlobalPrefix(PREFIX);\n  await app.listen(3000);\n}\nbootstrap();\n"),
        "src/features.ts": ("import { UsersModule } from './users.module';\nimport { AdminModule } from './admin.module';\n"
                            "const optional = process.env.ADMIN === 'on' ? [AdminModule] : [];\n"
                            "export const features = [UsersModule, ...optional];\n"),
        "src/app.module.ts": ("import { Module } from '@nestjs/common';\nimport { features } from './features';\n"
                              "import { pluginModules } from './plugins';\n"
                              "@Module({ imports: [...features, ...pluginModules()] })\nexport class AppModule {}\n"),
        "src/plugins.ts": "export function pluginModules() { return require('./registry').load(); }\n",
        "src/users.module.ts": _nest_module("UsersModule", "UsersController", "users.controller"),
        "src/users.controller.ts": _nest_controller("UsersController", "users"),
        "src/admin.module.ts": _nest_module("AdminModule", "AdminController", "admin.controller"),
        "src/admin.controller.ts": _nest_controller("AdminController", "admin"),
        "src/report.controller.ts": _nest_controller("ReportController", "reports"),
    }
    artifacts = _scan(files)
    apis = list(_apis(artifacts))
    assert sorted(path for _, _, path in apis) == ["/api/v1/admin", "/api/v1/reports", "/api/v1/users"]
    conditional = {issue["at"]: issue["detail"] for issue in artifacts["code_inventory.json"]["scan"]["issues"]
                   if issue["code"] == "API_CONDITIONAL"}
    at = {path: f"/apis/{index}" for index, (_, _, path) in enumerate(apis)}
    assert at["/api/v1/users"] not in conditional                       # reached through the spread array
    assert "process.env.ADMIN" in conditional[at["/api/v1/admin"]]      # its own condition, kept through the variable
    assert "module composition uncertain" in conditional[at["/api/v1/reports"]]   # the unread import may register it


def test_nest_controllers_spread_from_an_aliased_esm_import():
    files = {
        "package.json": json.dumps({"name": "shop", "type": "module", "dependencies": {"@nestjs/core": "10", "@nestjs/common": "10"}}),
        "tsconfig.json": '{\n  // paths without baseUrl, ESM imports written with .js\n  "compilerOptions": {"module": "NodeNext", "paths": {"src/*": ["./src/*"]},},\n}\n',
        "src/workers/api.ts": ("import { NestFactory } from '@nestjs/core';\nimport { AppModule } from 'src/app.module.js';\n"
                               "async function bootstrap() {\n  const app = await NestFactory.create(AppModule);\n  await app.listen(3000);\n}\nbootstrap();\n"),
        "src/workers/jobs.ts": ("import { NestFactory } from '@nestjs/core';\nimport { JobsModule } from 'src/jobs.module.js';\n"
                                "async function bootstrap() {\n  const app = await NestFactory.create(JobsModule);\n  await app.init();\n}\nbootstrap();\n"),
        "src/jobs.module.ts": "import { Module } from '@nestjs/common';\n@Module({})\nexport class JobsModule {}\n",
        "src/app.module.ts": ("import { Module } from '@nestjs/common';\nimport { controllers } from 'src/controllers.js';\n"
                              "@Module({ controllers: [...controllers] })\nexport class AppModule {}\n"),
        "src/controllers.ts": ("import { UsersController } from 'src/users/users.controller.js';\n"
                               "import { OrdersController } from 'src/orders/orders.controller.js';\n"
                               "export const controllers = [UsersController, OrdersController] as const;\n"),
        "src/users/users.controller.ts": _nest_controller("UsersController", "users"),
        "src/orders/orders.controller.ts": _nest_controller("OrdersController", "orders"),
    }
    artifacts = _scan(files)
    assert sorted(path for _, _, path in _apis(artifacts)) == ["/orders", "/users"]
    codes = _codes(artifacts)
    assert not {"API_CONDITIONAL", "APPLICATION_SCAN_UNRESOLVED", "CONTROLLER_NOT_IN_APPLICATION"} & set(codes)


def test_nest_factory_call_with_type_arguments_is_the_application():
    files = {
        "package.json": json.dumps({"name": "shop", "dependencies": {"@nestjs/core": "10", "@nestjs/common": "10"}}),
        "src/main.ts": ("import { NestFactory } from '@nestjs/core';\nimport { NestExpressApplication } from '@nestjs/platform-express';\n"
                        "import { AppModule } from './app.module';\nasync function bootstrap() {\n"
                        "  const app = await NestFactory.create<NestExpressApplication>(AppModule, { cors: true });\n"
                        "  app.setGlobalPrefix('api');\n  await app.listen(3000);\n}\nbootstrap();\n"),
        "src/app.module.ts": ("import { Module } from '@nestjs/common';\nimport { UsersController } from './users.controller';\n"
                              "@Module({ controllers: [UsersController] })\nexport class AppModule {}\n"),
        "src/users.controller.ts": _nest_controller("UsersController", "users"),
        # another entry point without type arguments must not be the only application found
        "src/cli.ts": ("import { NestFactory } from '@nestjs/core';\nimport { CliModule } from './cli.module';\n"
                       "async function run() { const app = await NestFactory.create(CliModule); await app.init(); }\nrun();\n"),
        "src/cli.module.ts": "import { Module } from '@nestjs/common';\n@Module({})\nexport class CliModule {}\n",
    }
    artifacts = _scan(files)
    assert [path for _, _, path in _apis(artifacts)] == ["/api/users"]
    assert not {"CONTROLLER_NOT_IN_APPLICATION", "APPLICATION_SCAN_UNRESOLVED"} & set(_codes(artifacts))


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


def test_spring_profile_request_does_not_override_a_node_environment_or_hide_an_unmatched_service():
    node = {**EXPRESS, "package.json": json.dumps({"name": "orders", "dependencies": {"express": "^4"},
            "scripts": {"start": "NODE_ENV=production node src/server.js"}})}
    # Same declared name: here the Node service actually takes its folder name in the mixed scan.
    mixed = {**SPRING, **{"web-api/" + path: text for path, text in node.items()}}
    result = _scan(mixed, profiles={"orders": ["dev"], "web-api": ["qa"]}, profiles_framework="spring")["code_inventory.json"]
    assert result["active_profiles"]["orders"]["requested_profiles"] == ["dev"]
    node_row = result["active_profiles"]["web-api"]
    assert node_row["profiles"] == ["production"] and "requested_profiles" not in node_row
    assert result["unapplied_profile_services"] == ["web-api"]
    scoped = _scan(node, profiles={"orders": ["qa"]}, profiles_framework="spring")["code_inventory.json"]
    assert scoped["active_profiles"]["."]["profiles"] == ["production"]
    assert scoped["unapplied_profile_services"] == ["orders"]
    legacy = _scan(node, profiles={"orders": ["qa"]})["code_inventory.json"]
    assert legacy["active_profiles"]["."]["requested_profiles"] == ["qa"]
    assert legacy["unapplied_profile_services"] == []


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


def test_prisma_sources_follow_their_selected_workspace():
    files = ["api/prisma/schema/datasource.prisma", "api/prisma/schema/models.prisma",
             "web/prisma/schema.prisma", "api/node_modules/shared/schema.prisma"]
    assert node_sources.source_paths(files, None, {"api"}, {"api", "web"}) == files[:2]


def test_both_source_readers_feed_split_prisma_schema_to_flow(tmp_path):
    from zipfile import ZipFile
    from sade_code_worker.upload_source_reader import UploadSourceReader

    files = dict(FLOWS)
    schema = files.pop("prisma/schema.prisma")
    files["prisma/schema/database.prisma"] = schema
    files["prisma/schema/models.prisma"] = "model User {\n id String @id\n}"
    archive = tmp_path / "project.zip"
    with ZipFile(archive, "w") as zip_file:
        for name, content in files.items():
            zip_file.writestr(name, content)
    for reader in (UploadSourceReader(archive),
                   GitHubSourceReader("https://ghe.example.com/api/v3", "token", client=_Tree(files))):
        try:
            snapshot = reader.read("a/b", "a" * 40)
        finally:
            reader.close()
        assert {"prisma/schema/database.prisma", "prisma/schema/models.prisma"} <= snapshot.node_paths
        flow = scan_snapshot(snapshot, "scan-1")["code_flow.json"]
        edge = next(e for e in flow["edges"] if e.get("entry_api") and e.get("database", {}).get("tables") == [{"name": "user"}])
        assert flow["nodes"][edge["to"]]["host"] == "pg"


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
    # A matching package name alone does not establish the proxy's deployment network.
    assert orders["exposure"]["status"] == "UNKNOWN" and not orders["exposure"].get("urls")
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


def test_pages_api_without_method_dispatch_is_one_unresolved_method():
    files = {"web/package.json": json.dumps({"name": "web", "dependencies": {"next": "14", "react": "18"}}),
             "web/pages/api/users.ts": "export default function handler(req, res) { res.json([]); }\n",
             "web/pages/index.tsx": "export default function Home() { return null; }\n"}
    artifacts = _scan(files)
    rows = artifacts["code_inventory.json"]["apis"]
    assert [(r["path"], r["method"], r["code"]["next_route"]["method_resolved"]) for r in rows] == [("/api/users", "*", False)]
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
    # two subclasses and no provider entry: either may be the one, both are followed
    several = _scan(_nest_app())["code_flow.json"]
    assert "CALL_TARGET_SEVERAL" in [issue["code"] for issue in several["scan"]["issues"]]
    functions = {item["function"] for item in several["call_graph"]["functions"]}
    assert {"PrismaItemRepository.all", "MemoryItemRepository.all"} <= functions
    assert [edge["entry_api"]["path"] for edge in several["edges"] if edge["kind"] == "database_access"] == ["/api/items"]


def test_use_factory_and_use_value_name_the_classes_they_build():
    factory = "{ provide: ItemRepository, useFactory: () => process.env.MEMORY ? new MemoryItemRepository() : new PrismaItemRepository() }"
    files = _nest_app(providers=factory)
    files["src/app.module.ts"] = files["src/app.module.ts"].replace(
        "import { ItemRepository, PrismaItemRepository } from './repo';",
        "import { ItemRepository, MemoryItemRepository, PrismaItemRepository } from './repo';")
    flow = _scan(files)["code_flow.json"]
    functions = {item["function"] for item in flow["call_graph"]["functions"]}
    assert {"PrismaItemRepository.all", "MemoryItemRepository.all"} <= functions
    flow = _scan(_nest_app(providers="{ provide: ItemRepository, useValue: new PrismaItemRepository() }"))["code_flow.json"]
    functions = {item["function"] for item in flow["call_graph"]["functions"]}
    assert "PrismaItemRepository.all" in functions and "MemoryItemRepository.all" not in functions
    # a factory whose result is not a class of the scan: not known
    flow = _scan(_nest_app(providers="{ provide: ItemRepository, useFactory: (db) => db.repository() }"))["code_flow.json"]
    assert "CALL_TARGET_UNRESOLVED" in [issue["code"] for issue in flow["scan"]["issues"]]


def test_a_parameter_typed_with_a_class_of_the_scan_is_followed():
    files = {"package.json": json.dumps({"name": "t", "dependencies": {"express": "4", "@prisma/client": "5"}}),
             "src/repo.ts": ("import { PrismaClient } from '@prisma/client';\nconst prisma = new PrismaClient();\n"
                             "export class OrderRepo { all() { return prisma.order.findMany(); } }\n"),
             "src/app.ts": ("import express from 'express';\nimport { OrderRepo } from './repo';\nconst app = express();\n"
                            "export function listOrders(repo: OrderRepo) { return repo.all(); }\n"
                            "app.get('/orders', (req, res) => { res.json(listOrders(undefined as any)); });\n"
                            "app.listen(1);\n")}
    flow = _scan(files)["code_flow.json"]
    assert "OrderRepo.all" in {item["function"] for item in flow["call_graph"]["functions"]}
    assert [edge["entry_api"]["path"] for edge in flow["edges"] if edge["kind"] == "database_access"] == ["/orders"]


def test_a_route_registered_inside_a_condition_is_api_conditional():
    files = {"package.json": json.dumps({"name": "c", "dependencies": {"express": "4"}}),
             "app.js": ("const express = require('express');\nconst app = express();\n"
                        "if (process.env.DEBUG_ROUTES) {\n  app.get('/debug', (req, res) => res.json({}));\n}\n"
                        "app.get('/ok', (req, res) => res.end());\napp.listen(1);\n")}
    artifacts = _scan(files)
    index = list(_apis(artifacts)).index(("c", "GET", "/debug"))
    assert any(issue["code"] == "API_CONDITIONAL" and issue["at"] == f"/apis/{index}" and "DEBUG_ROUTES" in issue["detail"]
               for issue in artifacts["code_inventory.json"]["scan"]["issues"])


def test_nest_health_probe_traces_injected_prisma_but_not_other_callback_consumers():
    files = _nest_app()
    files['src/items.controller.ts'] = """
import { Controller, Get } from '@nestjs/common';
import { PrismaService as Store } from 'nestjs-prisma';
import { HealthCheckService as Checks } from '@nestjs/terminus';
import { Queue } from 'other-library';
@Controller('items')
export class ItemsController {
    constructor(private db: Store, private health: Checks, private queue: Queue) {}
    @Get() list() {
        this.queue.check([() => this.db.privateItem.deleteMany()]);
        this.db.onModuleInit();
        return this.health.check([() => this.db.item.findMany()]);
    }
}
"""
    edges = _scan(files)['code_flow.json']['edges']
    attached = [e for e in edges if e.get('entry_api') and e['kind'] == 'database_access']
    assert [(e['entry_api']['path'], e['database']['operation'], e['database']['tables']) for e in attached] == [
        ('/api/items', 'read', [{'name': 'item'}])
    ]


def test_flow_marks_conditional_calls_through_helpers_without_marking_sibling_calls():
    files = {'package.json': json.dumps({'name': 'store', 'dependencies': {'express': '4'}}),
             'app.js': """
const app = require('express')();
function optionalRead() { return fetch('https://api.example.org/optional'); }
app.get('/search', (req, res) => {
    if (req.query.details) optionalRead();
    return fetch('https://api.example.org/always');
});
app.listen(3000);
"""}
    edges = _scan(files)['code_flow.json']['edges']
    assert {e['http_call']['path']: e.get('conditional_call', False) for e in edges if e.get('entry_api')} == {
        '/optional': True, '/always': False
    }


def test_express_registers_map_entries_in_order_and_keeps_mutated_map_unresolved():
    files = {'package.json': json.dumps({'name': 'catalog', 'dependencies': {'express': '4'}}),
             'app.js': """
const app = require('express')();
const routes = new Map([['a', '/old'], ['b', '/active'], ['a', '/new']]);
for (const [key, path] of routes) app.get(path, (req, res) => res.end());
const altered = new Map([['stale', '/removed']]);
altered.clear();
for (const [key, path] of altered) app.post(path, (req, res) => res.end());
app.listen(3000);
"""}
    routes = _apis(_scan(files))
    assert {(verb, path) for _, verb, path in routes if path} == {('GET', '/active'), ('GET', '/new')}


def test_entity_relation_and_reused_query_builders_keep_their_database_operations():
    files = {
        "package.json": json.dumps({"name": "catalog", "dependencies": {"express": "4", "typeorm": "0.3", "kysely": "0.27"}}),
        "app.js": """
const app = require('express')();
const { BaseEntity, DataSource } = require('typeorm');
class User extends BaseEntity {}
const ds = new DataSource({type:'postgres'});
const { Kysely } = require('kysely');
const db = new Kysely({});
function base() { return db.selectFrom('events').selectAll(); }
app.get('/users', async (req,res) => {
  const user = await User.findOneBy({id:1});
  await user.save();
  const users = await User.find();
  users.remove();
  await ds.createQueryBuilder().relation(User, 'tags').of(1).add(2);
  await ds.createQueryBuilder().relation(User, 'tags').of(1).loadMany();
  let query = db.selectFrom('person').selectAll();
  if (req.query.active) query = query.where('active', '=', true);
  await query.execute();
  await base().where('id', '=', 1).execute();
  res.end();
});
app.listen(3000);
""",
    }
    edges = [e["database"] for e in _scan(files)["code_flow.json"]["edges"]
             if e["kind"] == "database_access" and e.get("entry_api")]
    assert sorted((e["operation"], [t["name"] for t in e["tables"] or []]) for e in edges) == [
        ("read", ["User"]), ("read", ["User"]), ("read", ["User"]), ("read", ["events"]),
        ("read", ["person"]), ("write", ["User"]), ("write", ["User"])]


def test_query_results_do_not_become_database_operations():
    artifacts = _scan({
        "package.json": json.dumps({"name": "catalog", "scripts": {"start": "node app.js"},
                                    "dependencies": {"express": "4", "typeorm": "0.3", "@prisma/client": "5", "kysely": "0.27"}}),
        "app.js": """
const app = require('express')();
const { DataSource } = require('typeorm');
class Article {}
const repo = new DataSource({type:'postgres'}).getRepository(Article);
const { PrismaClient, Prisma } = require('@prisma/client');
const client = new PrismaClient();
const { Kysely } = require('kysely');
const db = new Kysely({});
app.get('/articles', async (req,res) => {
  const articles = await repo.createQueryBuilder('a').where('a.id > 0').getMany();
  articles.push({});
  await repo.createQueryBuilder('a').delete().where('a.id = 1').execute();
  await repo.find();
  await client.$queryRawUnsafe('select 1').then(rows => rows.reduce((a,b) => a+b, 0));
  const users = await client.user.findMany();
  users.map(x => x.id).filter(Boolean);
  Prisma.join([]);
  const item = await db.selectFrom('asset').selectAll().executeTakeFirst();
  res.send(item.path.toUpperCase());
});
app.listen(3000);
""",
    })
    edges = [edge for edge in artifacts["code_flow.json"]["edges"] if edge["kind"] == "database_access"
             and edge.get("entry_api")]
    assert sorted((e["database"]["operation"], [t["name"] for t in e["database"]["tables"] or []]) for e in edges) == [
        ("read", []), ("read", ["Article"]), ("read", ["Article"]), ("read", ["asset"]), ("read", ["user"]),
        ("write", ["Article"])]


def test_promise_continuations_do_not_create_extra_flow_edges():
    files = {'package.json': json.dumps({'name': 'library', 'dependencies': {'express': '4', 'sequelize': '6'}}),
             'app.js': """
const app = require('express')();
const { Sequelize } = require('sequelize');
const db = new Sequelize('sqlite::memory:');
const Book = db.define('Book', {});
app.get('/books', (req, res) => Book.findAll().then(books => res.json(books)).catch(err => res.end()));
app.listen(3000);
"""}
    edges = _scan(files)['code_flow.json']['edges']
    assert [e['database']['repository_call']['method_name'] for e in edges if e.get('entry_api')] == ['findAll']


def test_shared_express_handler_distinguishes_mount_parameters_and_middleware_calls():
    script = """
const app = require('express')();
const router = require('express').Router({mergeParams:true});
function load(req, res, next) { fetch('https://data.example/catalog'); next(); }
function list(req, res) {
    if (req.params.tenant) fetch('https://data.example/tenant');
    res.end();
}
router.get('/items', load, list);
app.use('/tenants/:tenant', router);
app.use('/', router);
app.listen(3000);
"""
    files = {'package.json': json.dumps({'name': 'shared', 'dependencies': {'express': '4'}}), 'app.js': script}
    def paths():
        return {(e['entry_api']['path'], e['http_call']['path'])
                for e in _scan(files)['code_flow.json']['edges'] if e.get('entry_api')}
    assert paths() == {('/items', '/catalog'), ('/tenants/{tenant}/items', '/catalog'),
                       ('/tenants/{tenant}/items', '/tenant')}
    files['app.js'] = script.replace('next();', "req.params.tenant = 'default'; next();")
    assert ('/items', '/tenant') in paths()


def test_nested_asset_directories_can_own_mounted_routes():
    folders = ("public", "assets", "static")
    files = {"package.json": json.dumps({"name": "catalog", "scripts": {"start": "node app.js"},
                                         "dependencies": {"express": "4"}}),
             "app.js": "const app = require('express')();\n" + "\n".join(
                 f"app.use('/{name}', require('./src/{name}/routes'));" for name in folders
             ) + "\napp.listen(3000);"}
    for name in folders:
        files[f"src/{name}/routes.js"] = ("const router = require('express').Router();"
                                         "router.get('/items', (req, res) => res.end()); module.exports = router;")
    files["app.js"] += "\napp.use('/static-copy', require('./public/routes'));"
    files["public/routes.js"] = files["src/public/routes.js"]
    files["src/public/unused.js"] = files["src/public/routes.js"].replace("/items", "/unused")
    assert set(_apis(_scan(files))) == {("catalog", "GET", f"/{name}/items") for name in folders}


def test_a_package_root_integration_folder_is_test_code_but_src_integration_is_source():
    # nestjs/nest: integration/<app>/ next to the root package.json holds test apps, not part of the root service
    test_app = _app("unused", "mongodb://test-db/t")
    files = _nested(_app("root", "mongodb://main-db/m"), **{"integration/cats": {"app.js": test_app["app.js"]}})
    files["src/integration/payments.js"] = ("const mongoose = require('mongoose');\n"
                                            "const P = mongoose.model('Payment', new mongoose.Schema({n: String}));\n"
                                            "const app = require('express')();\n"
                                            "app.get('/payments', async (req, res) => res.json(await P.find()));\n")
    files["app.js"] += "require('./src/integration/payments');\n"
    edges = _database_edges(_scan(files))
    assert edges == {("root", "main-db", "resolved")}


def test_nest_sequelize_module_and_typeof_model_injection_reach_the_database():
    files = {
        "package.json": json.dumps({"name": "users", "dependencies": {
            "@nestjs/core": "10", "@nestjs/common": "10", "@nestjs/sequelize": "10", "sequelize-typescript": "2"}}),
        "src/main.ts": "import {NestFactory} from '@nestjs/core'; import {AppModule} from './app.module';\n"
                       "NestFactory.create(AppModule).then(app => app.listen(3000));\n",
        "src/app.module.ts": """import {Module} from '@nestjs/common';
import {SequelizeModule} from '@nestjs/sequelize';
import {UsersController} from './users.controller';
import {UsersService} from './users.service';
@Module({imports: [SequelizeModule.forRoot({dialect: 'mysql', host: '127.0.0.1', port: 3306, database: 'test'})],
  controllers: [UsersController], providers: [UsersService]})
export class AppModule {}
""",
        "src/user.model.ts": """import {Column, Model, Table} from 'sequelize-typescript';
@Table export class User extends Model { @Column firstName: string; }
""",
        "src/users.service.ts": """import {Injectable} from '@nestjs/common';
import {InjectModel} from '@nestjs/sequelize';
import {User} from './user.model';
@Injectable() export class UsersService {
  constructor(@InjectModel(User) private readonly userModel: typeof User) {}
  findAll() { return this.userModel.findAll(); }
}
""",
        "src/users.controller.ts": """import {Controller, Get} from '@nestjs/common';
import {UsersService} from './users.service';
@Controller('users') export class UsersController {
  constructor(private readonly users: UsersService) {}
  @Get() findAll() { return this.users.findAll(); }
}
""",
    }
    flow = _scan(files)["code_flow.json"]
    [edge] = [e for e in flow["edges"] if e["kind"] == "database_access"]
    node = flow["nodes"][edge["to"]]
    assert (node["system"], node["host"], node["port"], node["name"]) == ("mysql", "127.0.0.1", 3306, "test")
    assert edge["database"]["operation"] == "read" and edge["entry_api"] == {"method": "GET", "path": "/users"}
