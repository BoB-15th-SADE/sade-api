"""Personal data flows of Node.js handlers (code.privacy_taint, code_flow.privacy_flows)."""

import json

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot


def _taint(files):
    artifacts = scan_snapshot(SourceSnapshot("acme/x", "https://github.com/acme/x", "b" * 40, None, files), "scan-2")
    return ({(api["method"], api["path"]): api["code"].get("privacy_taint") for api in artifacts["code_inventory.json"]["apis"]},
            artifacts["code_flow.json"])


def _sinks(taint):
    return sorted((finding["source"]["field"], finding["sink"]["kind"]) for finding in taint["findings"])


EXPRESS = {
    "package.json": json.dumps({"name": "signup", "dependencies": {"express": "4", "winston": "3", "@prisma/client": "5",
                                                                   "axios": "1", "bcrypt": "5"}}),
    "prisma/schema.prisma": 'datasource db {\n  provider = "postgresql"\n  url = "postgresql://db:5432/app"\n}\n',
    "src/app.js": (
        "const express = require('express');\nconst winston = require('winston');\nconst axios = require('axios');\n"
        "const bcrypt = require('bcrypt');\nconst { PrismaClient } = require('@prisma/client');\n"
        "const prisma = new PrismaClient();\nconst logger = winston.createLogger({});\nconst app = express();\n"
        "function audit(who) { return axios.post('http://audit:80/events', { who }); }\n"
        "app.post('/signup', async (req, res) => {\n"
        "  const { email, password, nickname } = req.body;\n"
        "  logger.info(`signup ${email}`);\n"
        "  const hash = await bcrypt.hash(password, 10);\n"
        "  const user = await prisma.user.create({ data: { email, hash, nickname } });\n"
        "  await audit(email);\n"
        "  res.status(201).json({ id: user.id, email });\n"
        "});\n"
        "app.post('/profile', (req, res) => {\n"
        "  const key = req.query.field;\n  const value = req.body[key];\n  console.log(value);\n  res.end();\n});\n"
        "app.post('/notify', (req, res) => {\n"
        "  const phone = req.body.phone;\n  require('sms-lib').send(phone);\n  res.end();\n});\n"
        "app.get('/ping', (req, res) => res.json({ ok: true }));\n"
        "app.listen(3000);\n"),
}


def test_express_values_reach_log_database_http_and_response():
    taints, flow = _taint(EXPRESS)
    signup = taints[("POST", "/signup")]
    # nickname is read from an untyped JavaScript body: whatever it holds is not known, so the result stays partial;
    # bcrypt is a modelled package: bcrypt.hash gives back a one-way hash, not the password
    assert signup["status"] == "partial" and signup["unresolved"] == ["request_fields_partial"]
    # nickname is not a Data Types field name: it is not followed
    assert _sinks(signup) == [("email", "database"), ("email", "http"), ("email", "log"), ("email", "response")]
    # the password goes into bcrypt.hash and is not followed past it
    assert not any(finding["source"]["field"] == "password" for finding in signup["findings"])
    http = next(finding for finding in signup["findings"] if finding["sink"]["kind"] == "http")
    assert http["sink"]["path"] == "/events" and http["via"] == [{"file": "src/app.js", "line": 15, "handler": "audit"}]
    assert any(item["entry_api"]["path"] == "/signup" for item in flow["privacy_flows"]["flows"])


def test_what_is_not_followed_makes_the_result_partial():
    taints, _ = _taint(EXPRESS)
    assert taints[("POST", "/profile")]["status"] == "partial"
    assert "dynamic_property_access" in taints[("POST", "/profile")]["unresolved"]
    assert taints[("POST", "/notify")]["status"] == "partial"
    assert taints[("POST", "/notify")]["unresolved"] == ["call_target_unresolved"]
    assert taints[("GET", "/ping")]["status"] == "not_analyzed"


NEST = {
    "package.json": json.dumps({"name": "users", "dependencies": {"@nestjs/core": "10", "@nestjs/common": "10",
                                                                  "class-validator": "0.14", "@prisma/client": "5"}}),
    "src/main.ts": ("import { NestFactory } from '@nestjs/core';\nimport { AppModule } from './app.module';\n"
                    "async function b() { const app = await NestFactory.create(AppModule); await app.listen(3000); }\nb();\n"),
    "src/app.module.ts": ("import { Module } from '@nestjs/common';\nimport { UsersController } from './users.controller';\n"
                          "@Module({ controllers: [UsersController] })\nexport class AppModule {}\n"),
    "src/create-user.dto.ts": ("import { IsEmail, IsString } from 'class-validator';\n"
                               "export class CreateUserDto {\n  @IsEmail() email: string;\n  @IsString() phone: string;\n"
                               "  @IsString() name: string;\n  @IsString() bio: string;\n}\n"),
    "src/users.service.ts": (
        "import { Injectable, Logger } from '@nestjs/common';\nimport { PrismaClient } from '@prisma/client';\n"
        "import { CreateUserDto } from './create-user.dto';\nconst prisma = new PrismaClient();\n"
        "@Injectable()\nexport class UsersService {\n  private readonly logger = new Logger(UsersService.name);\n"
        "  async create(dto: CreateUserDto) {\n    this.logger.log(`creating ${dto.phone}`);\n"
        "    return prisma.user.create({ data: { ...dto } });\n  }\n}\n"),
    "src/users.controller.ts": (
        "import { Body, Controller, Post } from '@nestjs/common';\nimport { UsersService } from './users.service';\n"
        "import { CreateUserDto } from './create-user.dto';\n@Controller('users')\nexport class UsersController {\n"
        "  constructor(private readonly users: UsersService) {}\n  @Post()\n"
        "  async create(@Body() dto: CreateUserDto) {\n    await this.users.create(dto);\n    return { email: dto.email };\n  }\n}\n"),
}


def test_nest_dto_fields_follow_the_injected_service():
    taints, _ = _taint(NEST)
    create = taints[("POST", "/users")]
    assert create["status"] == "complete", create
    sinks = _sinks(create)
    assert ("phone", "log") in sinks and ("email", "response") in sinks
    # the whole DTO is spread into the row: every personal field of CreateUserDto reaches the database
    assert {field for field, kind in sinks if kind == "database"} == {"email", "phone", "name"}
    assert not any(field == "bio" for field, _ in sinks)


def test_api_history_reads_javascript_route_declarations():
    v1 = ("const express = require('express');\nconst app = express();\n"
          "app.get('/a', (req, res) => res.json({}));\napp.listen(1);\n")
    v2 = ("const express = require('express');\nconst app = express();\n"
          "app.get('/a', (req, res) => res.json({}));\napp.post('/b', (req, res) => res.end());\napp.listen(1);\n")
    commits = [{"sha": "b" * 40, "parents": [{"sha": "a" * 40}], "author": {"login": "bob"},
                "commit": {"author": {"date": "2024-02-01T00:00:00Z"}}},
               {"sha": "a" * 40, "parents": [], "author": {"login": "alice"},
                "commit": {"author": {"date": "2024-01-01T00:00:00Z"}}}]

    class Reader:
        def list_file_commits(self, repo, commit, file):
            return commits, True

        def read_file_at_commit(self, repo, file, commit):
            return {"a" * 40: v1, "b" * 40: v2}.get(commit)

        def file_status_at_commit(self, repo, file, commit):
            return "added" if commit == "a" * 40 else "modified"

    files = {"package.json": json.dumps({"name": "h", "dependencies": {"express": "4"}}), "app.js": v2}
    artifacts = scan_snapshot(SourceSnapshot("acme/x", "https://github.com/acme/x", "b" * 40, None, files), "scan-h",
                              history_reader=Reader())
    code = {api["path"]: api["code"] for api in artifacts["code_inventory.json"]["apis"]}
    assert code["/a"]["last_change"]["author_login"] == "alice"
    assert code["/b"]["last_change"]["author_login"] == "bob"


def _express(routes, deps=None, extra=None):
    head = "const express = require('express');\nconst app = express();\n"
    return {"package.json": json.dumps({"name": "x", "dependencies": {"express": "4", **(deps or {})}}),
            "src/app.ts": head + routes + "app.listen(3000);\n", **(extra or {})}


TYPED = "interface Signup { email: string; password: string }\n"


def test_transform_is_judged_by_what_the_call_is_not_by_its_name():
    taints, _ = _taint(_express(
        TYPED + "import jwt from 'jsonwebtoken';\nimport { createHash } from 'crypto';\n"
        "app.post('/token', (req: { body: Signup }, res) => { res.json({ token: jwt.sign({ email: req.body.email }, 'k') }); });\n"
        "app.post('/hashed', (req: { body: Signup }, res) => {\n"
        "  res.json({ id: createHash('sha256').update(req.body.email).digest('hex') });\n});\n"
        "function sign(value: string) { return value.trim(); }\n"
        "app.post('/own', (req: { body: Signup }, res) => { res.json({ who: sign(req.body.email) }); });\n",
        {"jsonwebtoken": "9"}))
    # jsonwebtoken is a modelled package: a token carries its payload, so the email reaches the response
    assert taints[("POST", "/token")]["status"] == "complete"
    assert _sinks(taints[("POST", "/token")]) == [("email", "response")]
    # Node's own crypto: a digest is not the value it was made from
    assert taints[("POST", "/hashed")]["status"] == "complete" and taints[("POST", "/hashed")]["findings"] == []
    # an own function called sign is read: it gives the value back
    assert _sinks(taints[("POST", "/own")]) == [("email", "response")]


def test_express_middleware_on_the_path_is_followed_or_keeps_the_result_partial():
    taints, _ = _taint(_express(
        TYPED + "import cors from 'cors';\nimport morgan from 'morgan';\nimport other from 'some-mw';\n"
        "function audit(req, res, next) { console.log(req.body.email); next(); }\n"
        "app.use(cors());\n"
        "app.post('/a', audit, (req: { body: Signup }, res) => res.json({ ok: true }));\n"
        "app.post('/b', other(), (req: { body: Signup }, res) => res.json({ ok: true }));\n"
        "app.post('/c', morgan('dev'), (req: { body: Signup }, res) => res.json({ ok: true }));\n"
        "app.post('/d', (req: { body: Signup }, res) => res.json({ ok: true }));\n"
        "app.use((err, req, res, next) => { console.error(req.body.password); res.status(500).end(); });\n",
        {"cors": "2", "morgan": "1", "some-mw": "1"}))
    a = taints[("POST", "/a")]
    assert ("email", "log") in _sinks(a) and ("password", "log") in _sinks(a)  # middleware and error handler are read
    assert taints[("POST", "/b")]["unresolved"] == ["middleware_not_traced"]
    assert taints[("POST", "/c")]["unresolved"] == ["request_logger_not_traced"]
    d = taints[("POST", "/d")]
    assert d["status"] == "complete" and _sinks(d) == [("password", "log")]  # cors is passed over


FASTIFY = {
    "package.json": json.dumps({"name": "f", "dependencies": {"fastify": "4"}}),
    "src/server.ts": (
        "import Fastify from 'fastify';\nconst app = Fastify();\n"
        "const body = { type: 'object', properties: { email: { type: 'string' } } };\n"
        "app.post('/a', { schema: { body }, preHandler: async (request, reply) => { console.log(request.body.email); } },\n"
        "  async (request) => ({ ok: true }));\n"
        "app.post('/b', { schema: { body }, onSend: async (request, reply, payload) => payload }, async (request) => ({ ok: true }));\n"
        "app.post('/c', { schema: { body } }, async (request) => ({ ok: true }));\n"
        "app.listen({ port: 3000 });\n"),
}


def test_fastify_route_hooks_are_followed_and_others_keep_the_result_partial():
    taints, _ = _taint(FASTIFY)
    assert _sinks(taints[("POST", "/a")]) == [("email", "log")] and taints[("POST", "/a")]["status"] == "complete"
    assert taints[("POST", "/b")]["unresolved"] == ["hook_not_traced"]
    assert taints[("POST", "/c")]["status"] == "complete"
    files = dict(FASTIFY)
    files["src/hooks.ts"] = "export default async (app) => { app.addHook('onResponse', async (request) => { console.log(request.body); }); };\n"
    files["src/server.ts"] = files["src/server.ts"].replace("Fastify()", "Fastify({ logger: true })")
    taints, _ = _taint(files)
    assert taints[("POST", "/c")]["unresolved"] == ["hook_not_traced", "request_logger_not_traced"]


def test_fastify_hook_of_an_encapsulated_plugin_marks_only_its_routes():
    files = {
        "package.json": json.dumps({"name": "f", "dependencies": {"fastify": "4"}}),
        "src/server.js": ("const fastify = require('fastify');\nconst app = fastify();\n"
                          "app.register(require('./audited'), { prefix: '/audited' });\n"
                          "app.register(require('./plain'), { prefix: '/plain' });\napp.listen({ port: 3000 });\n"),
        "src/audited.js": ("module.exports = async function audited(server) {\n"
                           "  server.addHook('onResponse', async (request) => { console.log(request.body); });\n"
                           "  server.post('/items', { schema: { body: BODY } }, async (request) => ({ ok: true }));\n};\n"),
        "src/plain.js": ("module.exports = async function plain(server) {\n"
                         "  server.post('/items', { schema: { body: BODY } }, async (request) => ({ ok: true }));\n};\n"),
    }
    body = "{ type: 'object', properties: { email: { type: 'string' } } }"
    files = {name: source.replace("BODY", body) for name, source in files.items()}
    taints, _ = _taint(files)
    assert taints[("POST", "/audited/items")]["unresolved"] == ["hook_not_traced"]
    assert "hook_not_traced" not in taints[("POST", "/plain/items")]["unresolved"]
    # the same hook on the root instance runs for every route
    files["src/server.js"] = files["src/server.js"].replace(
        "const app = fastify();\n", "const app = fastify();\napp.addHook('onRequest', async (request) => { console.log(request.query); });\n")
    taints, _ = _taint(files)
    assert "hook_not_traced" in taints[("POST", "/plain/items")]["unresolved"]


def _fastify_app(setup, extra=None):
    body = "{ type: 'object', properties: { email: { type: 'string' } } }"
    files = {"package.json": json.dumps({"name": "f", "dependencies": {"fastify": "4"}}),
             "src/server.js": ("const fastify = require('fastify');\n" + setup + "\n"
                               f"app.post('/items', {{ schema: {{ body: {body} }} }}, async (request) => ({{ ok: true }}));\n"
                               f"app.post('/items/:id', {{ schema: {{ body: {body} }} }}, async (request) => ({{ ok: true }}));\n"
                               "app.listen({ port: 3000 });\n"), **(extra or {})}
    taints, _ = _taint(files)
    return taints[("POST", "/items")]["unresolved"], taints[("POST", "/items/{id}")]["unresolved"]


def test_fastify_hook_that_reads_no_request_value_needs_no_reason():
    plain, with_id = _fastify_app("const app = fastify();\napp.addHook('onSend', async (req, reply) => "
                                  "{ reply.header('X-Request-ID', String(req.id)); });")
    assert "hook_not_traced" not in plain and "hook_not_traced" not in with_id
    plain, with_id = _fastify_app("const app = fastify();\napp.addHook('preHandler', async (req) => "
                                  "{ console.log(req.method, req.body); });")
    assert "hook_not_traced" in plain and "hook_not_traced" in with_id


def test_fastify_hook_that_reads_only_the_url_marks_apis_with_personal_url_values():
    hook = ("const app = fastify();\napp.addHook('onResponse', async (req, reply) => "
            "{ req.log.info({ url: req.url, status: reply.statusCode }); });")
    plain, with_id = _fastify_app(hook)
    assert "hook_not_traced" not in plain and "hook_not_traced" not in with_id     # an id is not personal
    routes = {"/users/:email": "async (request) => ({ ok: true })",
              "/search": "async (request) => ({ page: request.query.page })",
              "/lookup": "async (request) => ({ found: request.query.phone })",
              "/find": "async (request) => { const { page, size } = request.query; return { page, size }; }",
              "/pass": "async (request) => find(request.query)"}
    files = {"package.json": json.dumps({"name": "f", "dependencies": {"fastify": "4"}}),
             "src/server.js": ("const fastify = require('fastify');\n" + hook + "\nfunction find(q) { return q; }\n"
                               + "".join(f"app.get('{path}', {handler});\n" for path, handler in routes.items())
                               + "app.listen({ port: 3000 });\n")}
    taints, _ = _taint(files)
    marked = {path for (_, path), taint in taints.items() if "hook_not_traced" in (taint or {}).get("unresolved", [])}
    # a personal path parameter, a personal query key, a query passed on whole: kept; ids and paging keys: dropped
    assert marked == {"/users/{email}", "/lookup", "/pass"}


def test_fastify_hook_not_written_inline_keeps_the_reason_everywhere():
    plain, with_id = _fastify_app("const app = fastify();\nconst audit = require('./audit');\napp.addHook('onRequest', audit);")
    assert "hook_not_traced" in plain and "hook_not_traced" in with_id


def test_fastify_request_log_follows_the_instance_and_disable_request_logging():
    plain, _ = _fastify_app("const app = fastify({ logger: true });")
    assert "request_logger_not_traced" in plain
    plain, _ = _fastify_app("const app = fastify({ logger: true, disableRequestLogging: true });")
    assert "request_logger_not_traced" not in plain
    standby = {"src/standby.js": ("const fastify = require('fastify');\nconst s = fastify({ logger: true });\n"
                                  "s.get('/healthz', async () => ({ ok: true }));\nmodule.exports = s;\n")}
    plain, _ = _fastify_app("const app = fastify();", standby)
    assert "request_logger_not_traced" not in plain


def test_nest_interceptors_filters_and_middleware_keep_the_result_partial():
    def nest(controller_extra="", method_extra="", module_extra="", main_extra=""):
        files = dict(NEST)
        files["src/users.controller.ts"] = files["src/users.controller.ts"].replace(
            "@Controller('users')", controller_extra + "@Controller('users')").replace(
            "  @Post()\n", "  @Post()\n" + method_extra)
        files["src/app.module.ts"] += module_extra
        files["src/main.ts"] += main_extra
        return _taint(files)[0][("POST", "/users")]

    assert nest()["status"] == "complete"
    assert nest(method_extra="  @UseInterceptors(ClassSerializerInterceptor, FileInterceptor('f'))\n")["status"] == "complete"
    assert nest(method_extra="  @UseInterceptors(AuditInterceptor)\n")["unresolved"] == ["interceptor_not_traced"]
    assert nest(controller_extra="@UseFilters(new HttpErrorFilter())\n")["unresolved"] == ["exception_filter_not_traced"]
    assert nest(module_extra="export const p = [{ provide: APP_INTERCEPTOR, useClass: LoggingInterceptor }];\n")[
        "unresolved"] == ["interceptor_not_traced"]
    assert nest(main_extra="import morgan from 'morgan';\napp.use(morgan('tiny'));\n")[
        "unresolved"] == ["request_logger_not_traced"]
    assert nest(main_extra="import helmet from 'helmet';\napp.use(helmet());\n")["status"] == "complete"



def test_a_method_of_a_personal_value_the_scan_does_not_model_is_not_dropped_quietly():
    taints, _ = _taint(_express(
        TYPED + "app.post('/a', (req: { body: Signup }, res) => { res.json({ ok: req.body.email.includes('@') }); });\n"
        "app.post('/b', (req: { body: Signup }, res) => { res.json({ user: req.body.email.match(/^[^@]+/) }); });\n"
        "app.post('/c', (req: { body: Signup }, res) => { res.json({ v: req.body.email.toPunycode() }); });\n"))
    assert taints[("POST", "/a")]["status"] == "complete" and taints[("POST", "/a")]["findings"] == []
    assert _sinks(taints[("POST", "/b")]) == [("email", "response")]           # match returns parts of the value
    assert taints[("POST", "/c")]["unresolved"] == ["call_target_unresolved"]  # not known: partial, not dropped


def test_nest_guards_and_pipes_of_the_app_keep_the_result_partial():
    def nest(method_extra="", param="@Body() dto", module_extra="", main_extra=""):
        files = dict(NEST)
        files["src/users.controller.ts"] = files["src/users.controller.ts"].replace(
            "  @Post()\n", "  @Post()\n" + method_extra).replace("@Body() dto", param)
        files["src/app.module.ts"] += module_extra
        files["src/main.ts"] += main_extra
        return _taint(files)[0][("POST", "/users")]

    assert nest(method_extra="  @UseGuards(AuthGuard('jwt'), ThrottlerGuard)\n")["status"] == "complete"
    assert nest(method_extra="  @UseGuards(RolesGuard)\n")["unresolved"] == ["guard_not_traced"]
    assert nest(method_extra="  @UsePipes(new ValidationPipe())\n")["status"] == "complete"
    assert nest(method_extra="  @UsePipes(TrimPipe)\n")["unresolved"] == ["pipe_not_traced"]
    assert nest(param="@Body(new TrimPipe()) dto")["unresolved"] == ["pipe_not_traced"]
    assert nest(module_extra="export const p = [{ provide: APP_GUARD, useClass: ThrottlerGuard }];\n")["status"] == "complete"
    assert nest(module_extra="export const p = [{ provide: APP_GUARD, useClass: JwtGuard }];\n")[
        "unresolved"] == ["guard_not_traced"]
    assert nest(main_extra="app.useGlobalPipes(new ValidationPipe({ errorHttpStatusCode: HttpStatus.BAD_REQUEST }));\n")[
        "status"] == "complete"
    assert nest(main_extra="app.useGlobalGuards(new KeyGuard());\n")["unresolved"] == ["guard_not_traced"]


def test_node_crypto_decipher_gives_the_value_back_and_subtle_digest_does_not():
    taints, _ = _taint(_express(
        TYPED + "import { createDecipheriv, subtle } from 'crypto';\n"
        "app.post('/open', (req: { body: Signup }, res) => {\n"
        "  res.json({ v: createDecipheriv('aes-256-gcm', 'k', 'iv').update(req.body.email) });\n});\n"
        "app.post('/digest', async (req: { body: Signup }, res) => {\n"
        "  res.json({ v: await subtle.digest('SHA-256', req.body.email) });\n});\n"))
    assert _sinks(taints[("POST", "/open")]) == [("email", "response")]
    assert (taints[("POST", "/digest")]["status"], taints[("POST", "/digest")]["findings"]) == ("complete", [])


def test_callbacks_given_to_a_call_are_read_with_the_variables_around_them():
    taints, _ = _taint(_express(
        TYPED + "import lib from 'some-lib';\n"
        "app.post('/timer', (req: { body: Signup }, res) => { setTimeout(() => console.log(req.body.email), 0); res.end(); });\n"
        "app.post('/args', (req: { body: Signup }, res) => { setTimeout((v) => console.log(v), 0, req.body.email); res.end(); });\n"
        "app.post('/lib', (req: { body: Signup }, res) => { lib.run(() => { console.log(req.body.email); }); res.end(); });\n"
        "app.post('/handed', (req: { body: Signup }, res) => { lib.wrap(() => req.body.email); res.end(); });\n"
        "app.post('/number', (req: { body: Signup }, res) => { console.log(parseInt(req.body.email)); res.end(); });\n"
        "app.post('/ask', (req: { body: Signup }, res) => { console.log(isNaN(req.body.email)); res.end(); });\n",
        {"some-lib": "1"}))
    for path in ("/timer", "/args", "/lib", "/number"):
        assert (taints[("POST", path)]["status"], _sinks(taints[("POST", path)])) == ("complete", [("email", "log")]), path
    # the callback gives the value to a package that is not read: not complete
    assert (taints[("POST", "/handed")]["status"], taints[("POST", "/handed")]["unresolved"]) == (
        "partial", ["call_target_unresolved"])
    assert (taints[("POST", "/ask")]["status"], _sinks(taints[("POST", "/ask")])) == ("complete", [])


def test_a_thrown_value_reaches_the_error_handler_err_or_keeps_the_result_partial():
    routes = (TYPED +
              "app.post('/throw', (req: { body: Signup }, res) => { throw new Error('bad ' + req.body.email); });\n"
              "app.post('/next', (req: { body: Signup }, res, next) => { next(new Error(req.body.email)); });\n"
              "app.post('/caught', (req: { body: Signup }, res) => {\n"
              "  try { throw new Error(req.body.email); } catch (e) { console.log(e.message); }\n  res.end();\n});\n")
    handler = "app.use((err, req, res, next) => { console.error(err.message); res.status(500).end(); });\n"
    taints, _ = _taint(_express(routes + handler))
    for path in ("/throw", "/next", "/caught"):
        assert (taints[("POST", path)]["status"], _sinks(taints[("POST", path)])) == ("complete", [("email", "log")]), path
    taints, _ = _taint(_express(routes))             # no error handler in source: Express's own one takes it
    for path in ("/throw", "/next"):
        assert (taints[("POST", path)]["status"], taints[("POST", path)]["unresolved"]) == (
            "partial", ["thrown_value_unresolved"]), path
    assert taints[("POST", "/caught")]["status"] == "complete"     # caught in the handler itself


def test_a_function_given_as_an_argument_runs_where_the_callee_calls_it():
    taints, _ = _taint(_express(
        TYPED + "function g(x: string, cb: (v: string) => void) { cb(x); }\n"
        "function h(x: string, done: (v: string) => void) { g(x, done); }\n"
        "app.post('/cb', (req: { body: Signup }, res) => { g(req.body.email, k => console.log(k)); res.end(); });\n"
        "app.post('/on', (req: { body: Signup }, res) => { h(req.body.email, k => console.log(k)); res.end(); });\n"))
    for path in ("/cb", "/on"):                       # given on through another function too
        assert (taints[("POST", path)]["status"], _sinks(taints[("POST", path)])) == ("complete", [("email", "log")]), path


def test_a_throw_in_an_async_express_4_handler_does_not_reach_the_error_handler():
    routes = (TYPED + "app.post('/a', async (req: { body: Signup }, res) => { throw new Error(req.body.email); });\n"
              "app.use((err, req, res, next) => { console.error(err.message); res.status(500).end(); });\n")

    def state(files):
        taint = _taint(files)[0][("POST", "/a")]
        return taint["status"], taint["unresolved"]
    assert state(_express(routes)) == ("partial", ["thrown_value_unresolved"])        # an unhandled rejection
    assert state(_express(routes, {"express": "^5.1.0"}))[0] == "complete"           # Express 5 passes it on
    assert state(_express("import 'express-async-errors';\n" + routes, {"express-async-errors": "3"}))[0] == "complete"


def test_a_nest_exception_with_a_personal_value_keeps_the_result_partial():
    files = dict(NEST)
    files["src/users.controller.ts"] = files["src/users.controller.ts"].replace(
        "import { Body, Controller, Post } from '@nestjs/common';",
        "import { BadRequestException, Body, Controller, Post } from '@nestjs/common';").replace(
        "    await this.users.create(dto);\n", "    if (!dto.phone) { throw new BadRequestException(dto.email); }\n    await this.users.create(dto);\n")
    taint = _taint(files)[0][("POST", "/users")]
    assert taint["status"] == "partial" and taint["unresolved"] == ["thrown_value_unresolved"]



def test_nest_privacy_follows_every_provider_behind_an_abstract_class():
    files = dict(NEST)
    files["src/notifier.ts"] = (
        "import { Injectable, Logger } from '@nestjs/common';\n"
        "export abstract class Notifier { abstract send(to: string): void; }\n"
        "@Injectable()\nexport class MailNotifier extends Notifier {\n  private readonly logger = new Logger('mail');\n"
        "  send(to: string) { this.logger.log(`mail ${to}`); }\n}\n"
        "@Injectable()\nexport class QuietNotifier extends Notifier { send(to: string) { } }\n")
    files["src/users.controller.ts"] = (
        "import { Body, Controller, Post } from '@nestjs/common';\nimport { Notifier } from './notifier';\n"
        "import { CreateUserDto } from './create-user.dto';\n@Controller('users')\nexport class UsersController {\n"
        "  constructor(private readonly notifier: Notifier) {}\n  @Post()\n"
        "  create(@Body() dto: CreateUserDto) { this.notifier.send(dto.email); return {}; }\n}\n")
    taint = _taint(files)[0][("POST", "/users")]
    assert taint["status"] == "complete"
    assert _sinks(taint) == [("email", "log")]


def _model_app(key):
    loader = ("const fs = require('fs');\nconst path = require('path');\nconst Sequelize = require('sequelize');\n"
              "const sequelize = new Sequelize('postgres://db:5432/app');\nconst db = {};\n"
              "fs.readdirSync(__dirname).filter((file) => file !== 'index.js' && file.slice(-3) === '.js')\n"
              "  .forEach((file) => {\n    const model = require(path.join(__dirname, file))(sequelize, Sequelize.DataTypes);\n"
              f"    db[{key}] = model;\n  }});\nmodule.exports = db;\n")
    return {"package.json": json.dumps({"name": "m", "dependencies": {"express": "4", "sequelize": "6"}}),
            "src/models/index.js": loader,
            "src/models/User.js": ("const { Model } = require('sequelize');\nmodule.exports = (sequelize, DataTypes) => {\n"
                                   "  class User extends Model {}\n  User.init({ email: DataTypes.STRING }, { sequelize });\n"
                                   "  return User;\n};\n"),
            "src/app.js": ("const express = require('express');\nconst { User } = require('./models');\nconst app = express();\n"
                           "app.post('/users', async (req, res) => {\n"
                           "  const user = await User.findOne({ where: { email: req.body.email } });\n  res.json({ id: user.id });\n});\n"
                           "app.listen(3000);\n")}


def test_models_an_auto_loader_files_under_their_class_names_are_followed():
    taints, _ = _taint(_model_app("model.name"))
    assert _sinks(taints[("POST", "/users")]) == [("email", "database")]
    # a key the scan cannot compute: the model is not known, the call stays unresolved
    taints, _ = _taint(_model_app("model.name + Math.random()"))
    assert taints[("POST", "/users")]["status"] == "partial"
    assert "call_target_unresolved" in taints[("POST", "/users")]["unresolved"]


def test_a_helper_called_many_times_is_read_once_per_argument_shape():
    calls = "\n".join(f"  fmt({n});" for n in range(600))
    files = dict(EXPRESS)
    files["src/app.js"] = ("const express = require('express');\nconst app = express();\n"
                           "function fmt(n) { const a = n + 1; const b = a * 2; return String(b).trim(); }\n"
                           "app.post('/many', (req, res) => {\n" + calls + "\n"
                           "  console.log(fmt(req.body.email));\n  res.end();\n});\napp.listen(3000);\n")
    taints, _ = _taint(files)
    many = taints[("POST", "/many")]
    assert many["status"] == "complete" and _sinks(many) == [("email", "log")]
    # the personal call is read on its own, not answered from the summary of the calls without personal values
    assert [step["line"] for step in many["findings"][0]["via"]] == [605]


def test_an_api_stopped_by_the_step_limit_before_reading_the_request_is_partial():
    files = dict(EXPRESS)
    filler = "\n".join(f"  const a{n} = {n} + 1;" for n in range(4100))
    files["src/app.js"] = ("const express = require('express');\nconst app = express();\n"
                           "app.post('/long', (req, res) => {\n" + filler + "\n  console.log(req.body.email);\n  res.end();\n});\n"
                           "app.post('/short', (req, res) => {\n  const a = 1 + 1;\n  res.end();\n});\napp.listen(3000);\n")
    taints, _ = _taint(files)
    assert (taints[("POST", "/long")]["status"], taints[("POST", "/long")]["unresolved"]) == ("partial", ["analysis_limit"])
    assert taints[("POST", "/short")]["status"] == "not_analyzed"


def test_a_character_of_a_personal_value_is_followed_as_a_fragment():
    files = dict(EXPRESS)
    files["src/app.js"] = ("const express = require('express');\nconst app = express();\n"
                           "app.post('/masked', (req, res) => {\n  const email = req.body.email;\n"
                           "  console.log(email[0] + '***');\n  res.end();\n});\n"
                           "app.post('/keyed', (req, res) => {\n  const email = req.body.email;\n"
                           "  console.log(email[req.query.i]);\n  res.end();\n});\napp.listen(3000);\n")
    taints, _ = _taint(files)
    masked = taints[("POST", "/masked")]
    assert masked["status"] == "complete" and [f.get("fragment") for f in masked["findings"]] == [True]
    # a computed index is still not followed
    assert "dynamic_property_access" in taints[("POST", "/keyed")]["unresolved"]


def test_util_format_and_lodash_get_pass_the_value_on():
    files = dict(EXPRESS)
    files["src/app.js"] = ("const express = require('express');\nconst util = require('util');\nconst _ = require('lodash');\n"
                           "const other = require('other-lib');\nconst app = express();\n"
                           "app.post('/f', (req, res) => {\n  console.log(util.format('%s', req.body.email));\n"
                           "  const user = { phone: req.body.phone };\n  console.log(_.get(user, 'phone'));\n  res.end();\n});\n"
                           "app.post('/o', (req, res) => {\n  console.log(other.format(req.body.email));\n  res.end();\n});\n"
                           "app.listen(3000);\n")
    taints, _ = _taint(files)
    assert taints[("POST", "/f")]["status"] == "complete"
    assert _sinks(taints[("POST", "/f")]) == [("email", "log"), ("phone", "log")]
    assert taints[("POST", "/o")]["unresolved"] == ["call_target_unresolved"]


def test_compound_field_names_are_personal_and_typed_flags_are_not():
    taints, flow = _taint(_express(
        "interface ChangeEmail { newEmail: string; emailVerified: boolean; ownerPhone: string; fileName: string }\n"
        "app.post('/email', (req: { body: ChangeEmail }, res) => {\n"
        "  console.log(req.body.newEmail, req.body.ownerPhone, req.body.fileName);\n  res.end();\n});\n"
        "app.post('/flag', (req: { body: ChangeEmail }, res) => { res.json(req.body); });\n"
        "app.post('/count', (req, res) => { console.log(req.query.emailCount); res.end(); });\n"))
    assert _sinks(taints[("POST", "/email")]) == [("newEmail", "log"), ("ownerPhone", "log")]
    # the whole body goes out: only its personal members are listed, emailVerified (boolean) is not one
    assert _sinks(taints[("POST", "/flag")]) == [("newEmail", "response"), ("ownerPhone", "response")]
    assert taints[("POST", "/count")]["findings"] == []


def test_a_saved_rule_matches_compound_node_field_names():
    files = _express("interface Visit { ownerMemberNo: string }\n"
                     "app.post('/visit', (req: { body: Visit }, res) => { console.log(req.body.ownerMemberNo); res.end(); });\n")
    rules = {"custom_types": [{"id": "custom_member_no", "label": "MEMBER", "category": "personal"}],
             "custom_rules": [{"type_id": "custom_member_no", "mode": "field", "names": ["member_no"], "enabled": True}]}
    artifacts = scan_snapshot(SourceSnapshot("acme/x", "https://github.com/acme/x", "b" * 40, None, files), "scan-2",
                              sensitive_rules=rules)
    taint = next(api["code"]["privacy_taint"] for api in artifacts["code_inventory.json"]["apis"] if api["path"] == "/visit")
    assert [(f["source"]["field"], f["source"]["types"]) for f in taint["findings"]] == [("ownerMemberNo", ["custom_member_no"])]


def test_nest_dto_extending_an_unread_base_is_not_a_known_shape():
    files = dict(NEST)
    files["src/create-user.dto.ts"] = ("import { makeDto } from 'some-dto-kit';\n"
                                       "export class CreateUserDto extends makeDto({ email: 'string' }) {}\n")
    files["src/users.service.ts"] = files["src/users.service.ts"].replace("`creating ${dto.phone}`", "JSON.stringify(dto)")
    # the members come from a base the scan does not read: logging the whole DTO is not complete
    assert "request_fields_partial" in _taint(files)[0][("POST", "/users")]["unresolved"]
    files["src/create-user.dto.ts"] = ("import { z } from 'zod';\nimport { createZodDto } from 'nestjs-zod';\n"
                                       "export class CreateUserDto extends createZodDto(z.object({ email: z.email(), ids: z.array(z.uuidv4()) })) {}\n")
    taint = _taint(files)[0][("POST", "/users")]
    assert taint["status"] == "complete" and ("email", "log") in _sinks(taint)


def test_a_request_part_kept_under_a_key_is_not_read_through_another_key():
    taints, _ = _taint(_express(
        "app.post('/x', (req, res) => { const box = { data: req.body, who: 'system' };\n"
        "  const { who } = box;\n  console.log(who);\n  res.end();\n});\n"))
    # `who` is a literal: the untyped body under `data` is not what it holds, so nothing personal is read
    assert taints[("POST", "/x")]["status"] == "not_analyzed"


PROFILE = "interface Profile { email: string; password: string; phone: string; note: string }\n"


def _routes(routes: dict, head: str = "", deps=None) -> dict:
    """One POST route per entry, its body typed Profile; {path: privacy_taint}."""
    source = PROFILE + head + "".join(
        f"app.post('{path}', (req: {{ body: Profile }}, res) => {{\n{body}\n  res.end();\n}});\n"
        for path, body in routes.items())
    taints, _ = _taint(_express(source, deps))
    return {path: taints[("POST", path)] for path in routes}


def _verdict(taint) -> tuple:
    return taint["status"], _sinks(taint)


def test_branches_join_the_values_each_path_leaves():
    taints = _routes({
        "/kept": "  let x = req.body.email;\n  if (req.body.note) { x = 'safe'; }\n  console.log(x);",
        "/either": "  let x = '';\n  if (req.body.note) { x = req.body.email; } else { x = 'n'; }\n  console.log(x);",
        "/both": "  let x = req.body.email;\n  if (req.body.note) x = 'a'; else x = 'b';\n  console.log(x);",
        "/returned": "  let x = 'n';\n  if (req.body.note) { x = req.body.email; return; }\n  console.log(x);",
        "/case": "  let x = req.body.email;\n  switch (req.body.note) { case 'a': x = 'n'; break; default: break; }\n  console.log(x);",
        "/arms": "  let x = req.body.email;\n  req.body.note ? (x = 'a') : (x = req.body.phone);\n  console.log(x);",
        "/added": "  let s = '';\n  s += req.body.email;\n  console.log(s);",
    })
    # a branch that is not taken keeps the earlier value
    assert _verdict(taints["/kept"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/either"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/case"]) == ("complete", [("email", "log")])
    # every path overwrites it, or the path that set it returned before the log
    assert _verdict(taints["/both"]) == ("complete", [])
    assert _verdict(taints["/returned"]) == ("complete", [])
    assert _verdict(taints["/arms"]) == ("complete", [("phone", "log")])
    assert _verdict(taints["/added"]) == ("complete", [("email", "log")])


def test_catch_starts_from_any_state_the_try_block_went_through():
    taints = _routes({
        "/before": "  let x = req.body.email;\n  try { JSON.parse(req.body.note); x = 'safe'; } catch (e) { console.log(x); }",
        "/during": "  let x = '';\n  try { x = req.body.email; JSON.parse(x); x = ''; } catch (e) { console.log(x); }",
        "/finally": "  let x = '';\n  try { JSON.parse(req.body.note); } finally { x = req.body.email; }\n  console.log(x);",
        "/after": "  let x = req.body.email;\n  try { JSON.parse(req.body.note); x = 'safe'; } catch (e) { return; }\n  console.log(x);",
    })
    assert _verdict(taints["/before"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/during"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/finally"]) == ("complete", [("email", "log")])
    # the catch returns: only a try block that ran to its end reaches the log, and it overwrote the value
    assert _verdict(taints["/after"]) == ("complete", [])


def test_loop_bodies_are_read_until_the_values_stop_changing():
    taints = _routes({
        "/two-steps": "  let prev = ''; let cur = '';\n"
                      "  for (const i of [1, 2, 3]) { console.log(prev); prev = cur; cur = req.body.email; }",
        "/while": "  let prev = '';\n  let i = 0;\n  while (i < 3) { console.log(prev); prev = req.body.email; i++; }",
        "/for": "  let prev = '';\n  for (let i = 0; i < 3; i++) { console.log(prev); prev = req.body.phone; }",
        "/do": "  let prev = '';\n  do { console.log(prev); prev = req.body.email; } while (req.body.note);",
        "/labelled": "  let x = '';\n  outer: for (const a of [1]) { for (const b of [2]) { x = req.body.email; break outer; }"
                     " x = 'n'; }\n  console.log(x);",
        "/maybe-never": "  let x = req.body.email;\n  for (const a of [1]) { x = 'n'; }\n  console.log(x);",
        "/growing": "  let o: any = {};\n  for (const a of [1, 2]) { o = { inner: o, e: req.body.email }; }\n  console.log(o);",
    })
    assert _verdict(taints["/two-steps"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/while"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/for"]) == ("complete", [("phone", "log")])
    assert _verdict(taints["/do"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/labelled"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/maybe-never"]) == ("complete", [("email", "log")])
    # a value that keeps changing shape past the pass limit: followed as far as read, and partial
    assert taints["/growing"]["status"] == "partial" and "analysis_limit" in taints["/growing"]["unresolved"]
    assert _sinks(taints["/growing"]) == [("email", "log")]


def test_writes_to_members_and_to_this_reach_the_object():
    taints = _routes({
        "/method": "  const u = { e: '', set(v: string) { this.e = v; } };\n  u.set(req.body.email);\n  console.log(u.e);",
        "/nested": "  const o: any = { inner: {} };\n  o.inner.e = req.body.email;\n  console.log(o.inner.e);",
        "/other": "  const o: any = { inner: {} };\n  o.inner.e = req.body.email;\n  console.log(o.inner.x, o.other);",
        "/instance": "  const h = new Holder();\n  h.keep(req.body.phone);\n  console.log(h.read());",
        "/unknown": "  make().e = req.body.email;",
    }, head="class Holder { e = ''; keep(v: string) { this.e = v; } read() { return this.e; } }\n"
            "function make(): any { return {}; }\n")
    assert _verdict(taints["/method"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/nested"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/other"]) == ("complete", [])            # another member: not the email
    assert _verdict(taints["/instance"]) == ("complete", [("phone", "log")])
    # written to an object the trace cannot name: not followed, so partial
    assert taints["/unknown"]["status"] == "partial" and "object_mutation_unresolved" in taints["/unknown"]["unresolved"]


def test_closures_read_and_write_the_variables_of_their_scope():
    taints = _routes({
        "/arrow": "  let x = '';\n  const set = () => { x = req.body.email; };\n  set();\n  console.log(x);",
        "/declared": "  let x = '';\n  function set() { x = req.body.phone; }\n  set();\n  console.log(x);",
        "/read": "  let x = req.body.email;\n  const get = () => x;\n  console.log(get());",
        "/handed": "  let x = '';\n  const set = () => { x = req.body.email; };\n  run(set);\n  console.log(x);",
        "/shadowed": "  let x = '';\n  const set = (x: string) => { x = 'n'; };\n  set(req.body.email);\n  console.log(x);",
        "/maybe-never": "  let x = req.body.email;\n  [1].forEach(() => { x = 'n'; });\n  console.log(x);",
        "/again": "  let prev = '';\n  [1, 2].forEach(() => { console.log(prev); prev = req.body.email; });",
    }, head="function run(f: () => void) { f(); }\n")
    assert _verdict(taints["/arrow"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/declared"]) == ("complete", [("phone", "log")])
    assert _verdict(taints["/read"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/handed"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/shadowed"]) == ("complete", [])          # its own parameter, not the outer x
    # a callback may run no times or many: the outer value is kept, and a later run sees an earlier run's write
    assert _verdict(taints["/maybe-never"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/again"]) == ("complete", [("email", "log")])


def test_getters_of_an_object_literal_give_what_they_return():
    taints = _routes({
        "/getter": "  const o = { get v() { return req.body.email; } };\n  console.log(o.v);",
        "/later": "  let x = '';\n  const o = { get v() { return x; } };\n  x = req.body.phone;\n  console.log(o.v);",
        "/this": "  const o = { e: req.body.email, get v() { return this.e; } };\n  console.log(JSON.stringify(o));",
        "/constant": "  const o = { get v() { return 'n'; }, e: req.body.note };\n  console.log(o.v);",
        "/method": "  const o = { m() { return req.body.email; } };\n  console.log(o.m());",
        "/itself": "  const o = { get v(): any { return o.v; } };\n  console.log(o.v, req.body.email);",
    })
    assert _verdict(taints["/getter"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/later"]) == ("complete", [("phone", "log")])     # read when o.v is read
    assert _verdict(taints["/this"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/constant"]) == ("complete", [])
    assert _verdict(taints["/method"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/itself"]) == ("complete", [("email", "log")])   # read once, not without end


def test_array_literal_elements_keep_their_members():
    taints = _routes({
        "/destructured": "  [req.body].forEach(({ email }) => console.log(email));",
        "/mapped": "  console.log([req.body].map(b => b.note));",
        "/whole": "  console.log([req.body]);",
        "/element": "  const list = [{ e: req.body.email, n: req.body.note }];\n  console.log(list[0].n);",
        "/joined": "  console.log([req.body.email, req.body.phone].join(','));",
    })
    # only the member read reaches the log, not every personal member of the body
    assert _verdict(taints["/destructured"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/mapped"]) == ("complete", [])
    assert _verdict(taints["/element"]) == ("complete", [])
    assert _verdict(taints["/whole"]) == ("complete", [("email", "log"), ("password", "log"), ("phone", "log")])
    assert _verdict(taints["/joined"]) == ("complete", [("email", "log"), ("phone", "log")])


def test_literal_argument_names_the_member_a_helper_reads():
    taints = _routes({
        "/header": "  const h = (k: string) => { const v = req.headers[k]; return Array.isArray(v) ? v[0] : v; };\n"
                   "  console.log(h('x-trace-id'), req.body.note);",
        "/closure": "  const pick = (k: string) => req.body[k];\n  console.log(pick('email'));",
        "/module": "  console.log(field(req.body, 'phone'), relay(req.body, 'note'));",
        "/twice": "  const pick = (k: string) => req.body[k];\n  console.log(pick('note'));\n  console.log(pick('password'));",
        "/unknown": "  const pick = (k: string) => req.body[k];\n  console.log(pick(String(req.query.k)));",
        "/reassigned": "  const pick = (k: string) => { if (req.query.raw) k = String(req.query.k); return req.body[k]; };\n"
                       "  console.log(pick('note'));",
    }, head="function field(o: any, k: string) { return o[k]; }\n"
            "function relay(o: any, k: string) { return field(o, k); }\n")
    # the key is the literal the caller passed: that member only, no dynamic read
    assert _verdict(taints["/header"]) == ("complete", [])
    assert _verdict(taints["/closure"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/module"]) == ("complete", [("phone", "log")])
    assert _verdict(taints["/twice"]) == ("complete", [("password", "log")])
    # a key not known, or a parameter written inside the function, is still a dynamic read of every member
    every = [("email", "log"), ("password", "log"), ("phone", "log")]
    assert _verdict(taints["/unknown"]) == ("partial", every)
    assert _verdict(taints["/reassigned"]) == ("partial", every)
    assert taints["/reassigned"]["unresolved"] == ["dynamic_property_access"]


def test_dynamic_read_of_an_object_the_trace_built_is_every_member_it_holds():
    taints = _routes({
        "/built": "  const vars: Record<string, string> = { mail: req.body.email, nick: 'n' };\n"
                  "  const name = String(req.query.k);\n  console.log(vars[name]);",
        "/array": "  const list = [req.body.phone, 'x'];\n  console.log(list[Number(req.query.i)]);",
        "/body": "  console.log(req.body[String(req.query.k)]);",
        "/holds-body": "  const vars = { mail: req.body.email, all: req.body };\n  console.log(vars[String(req.query.k)]);",
        "/written": "  const vars: Record<string, string> = { mail: req.body.email };\n"
                    "  vars[String(req.query.k)] = 'x';\n  console.log(vars[String(req.query.j)]);",
        "/write-taint": "  const vars: Record<string, string> = {};\n  vars[String(req.query.k)] = req.body.email;\n"
                        "  console.log(vars.nick);",
    })
    # the union of the members the trace put there: sound, no unknown left
    assert _verdict(taints["/built"]) == ("complete", [("email", "log")])
    # a request part, an object holding one, a personal value itself (a list of them) or an object written under an
    # unknown key is still a dynamic read
    assert _verdict(taints["/array"]) == ("partial", [("phone", "log")])
    every = [("email", "log"), ("password", "log"), ("phone", "log")]
    assert _verdict(taints["/body"]) == ("partial", every)
    assert _verdict(taints["/holds-body"]) == ("partial", every)
    assert _verdict(taints["/written"]) == ("partial", [("email", "log")])
    assert taints["/written"]["unresolved"] == ["dynamic_property_access"]
    assert taints["/write-taint"]["status"] == "partial"


def test_code_after_finally_continues_only_from_blocks_that_completed():
    taints = _routes({
        "/overwritten": "  let x = req.body.email;\n  try { x = 'n'; } finally { console.info('done'); }\n  console.log(x);",
        "/assigned": "  let x = '';\n  try { x = req.body.email; } finally { console.info('done'); }\n  console.log(x);",
        "/in-finally": "  let x = req.body.email;\n  try { x = 'n'; JSON.parse(req.body.note); } finally { console.log(x); }",
        "/caught": "  let x = req.body.email;\n  try { x = 'n'; JSON.parse(req.body.note); } catch (e) { x = req.body.phone; }"
                   " finally { console.info('done'); }\n  console.log(x);",
        "/rethrown": "  let x = req.body.email;\n  try { JSON.parse(req.body.note); x = 'n'; } catch (e) { throw e; }"
                     " finally { x = x + ''; }\n  console.log(x);",
    })
    # a throw out of the try does not reach the code after finally; finally itself runs from any state
    assert _verdict(taints["/overwritten"]) == ("complete", [])
    assert _verdict(taints["/assigned"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/in-finally"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/caught"]) == ("complete", [("phone", "log")])
    assert _verdict(taints["/rethrown"]) == ("complete", [])


def test_do_while_leaves_from_its_condition_not_from_before_the_loop():
    taints = _routes({
        "/overwritten": "  let x = req.body.email;\n  do { x = 'n'; } while (Math.random() > 0.5);\n  console.log(x);",
        "/assigned": "  let x = '';\n  do { x = req.body.email; } while (Math.random() > 0.5);\n  console.log(x);",
        "/later-pass": "  let prev = ''; let cur = '';\n"
                       "  do { console.log(prev); prev = cur; cur = req.body.email; } while (Math.random() > 0.5);",
        "/broken": "  let x = req.body.email;\n  do { if (req.body.note) break; x = 'n'; } while (Math.random() > 0.5);\n"
                   "  console.log(x);",
        "/continued": "  let x = req.body.email;\n  do { if (req.body.note) continue; x = 'n'; } while (Math.random() > 0.5);\n"
                      "  console.log(x);",
    })
    # the body always runs once: the value before the loop is gone unless a break or continue skips the write
    assert _verdict(taints["/overwritten"]) == ("complete", [])
    assert _verdict(taints["/assigned"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/later-pass"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/broken"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/continued"]) == ("complete", [("email", "log")])


def test_writes_to_a_parameter_object_reach_the_callers_argument():
    taints = _routes({
        "/local": "  const o = { e: '' };\n  fill(o, req.body.email);\n  console.log(o.e);",
        "/member": "  const o = { inner: { e: '' } };\n  fill(o.inner, req.body.email);\n  console.log(o.inner.e);",
        "/relayed": "  const o = { e: '' };\n  relay(o, req.body.email);\n  console.log(o.e);",
        "/method": "  const o = { e: '' };\n  store.fill(o, req.body.phone);\n  console.log(o);",
        "/other": "  const a = { e: '' }; const b = { e: '' };\n  fill(a, req.body.email);\n  console.log(b.e);",
        "/literal": "  fill({ e: '' }, req.body.email);\n  console.log('x');",
        "/masked": "  const rows = [{ email: req.body.email }];\n  rows.forEach(r => { r.email = r.email.slice(0, 2); });\n"
                   "  console.log(rows);",
        "/result": "  fill(make(), req.body.email);\n  console.log('x');",
        "/rebound": "  const o = { e: '' };\n  swap(o, req.body.email);\n  console.log(o.e);",
        "/element": "  const rows = [{ e: '' }];\n  rows.forEach(r => { r.e = req.body.email; });\n  console.log(rows);",
    }, head="function fill(t: any, v: string) { t.e = v; }\n"
            "function relay(t: any, v: string) { fill(t, v); }\n"
            "function make() { return {}; }\n"
            "function swap(t: any, v: string) { t.e = v; t = {}; }\n"
            "const store = { fill(t: any, v: string) { t.e = v; } };\n")
    # the argument object is the parameter's: what the callee writes to it is the caller's object's
    assert _verdict(taints["/local"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/member"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/relayed"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/method"]) == ("complete", [("phone", "log")])
    assert _verdict(taints["/other"]) == ("complete", [])
    assert _verdict(taints["/literal"]) == ("complete", [])
    assert _verdict(taints["/masked"]) == ("complete", [("email", "log")])
    # an object that is not a local, a parameter also assigned, an element written by a callback: not followed
    for path in ("/result", "/rebound", "/element"):
        assert taints[path]["status"] == "partial" and taints[path]["unresolved"] == ["object_mutation_unresolved"], path


def test_the_domain_after_the_at_sign_is_not_the_email():
    taints = _routes({
        "/const": "  const e = req.body.email;\n  const at = e.lastIndexOf('@');\n  console.log(e.slice(at + 1).toLowerCase());",
        "/inline": "  const e = req.body.email;\n"
                   "  console.log(e.substring(e.indexOf('@') + 1), e.split('@')[1], e.split('@').pop());",
        "/helper": "  console.log(domainOf(req.body.email), (req.body.email as string).split('@').at(-1));",
        "/local-part": "  const e = req.body.email;\n  console.log(e.split('@')[0]);",
        "/before-at": "  const e = req.body.email;\n  console.log(e.slice(0, e.indexOf('@')));",
        "/whole": "  console.log(domainOf(req.body.email), req.body.email);",
        "/other-type": "  console.log(req.body.phone.split('@')[1]);",
        "/other-string": "  const e = req.body.email;\n  const at = req.body.note.indexOf('@');\n  console.log(e.slice(at + 1));",
        "/reassigned": "  let e = req.body.note;\n  const at = e.indexOf('@');\n  e = req.body.email;\n  console.log(e.slice(at + 1));",
    }, head="function domainOf(to: string) {\n  const at = to.lastIndexOf('@');\n"
            "  return at === -1 ? '' : to.slice(at + 1).toLowerCase();\n}\n")
    assert _verdict(taints["/const"]) == ("complete", [])
    assert _verdict(taints["/inline"]) == ("complete", [])
    assert _verdict(taints["/helper"]) == ("complete", [])
    # the local part, the whole address, another type, a position of another string: still flowing
    assert _verdict(taints["/local-part"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/before-at"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/whole"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/other-type"]) == ("complete", [("phone", "log")])
    assert _verdict(taints["/other-string"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/reassigned"]) == ("complete", [("email", "log")])


def test_replace_with_a_function_gives_the_string_and_what_the_function_returns():
    taints = _routes({
        "/returned": "  console.log('hi {x}'.replace(/\\{x\\}/g, () => req.body.email));",
        "/template": "  const vars: Record<string, string> = { mail: req.body.email, nick: 'n' };\n"
                     "  console.log(render('to {{mail}}', vars));",
        "/written": "  let seen = '';\n  'x'.replace('x', () => { seen = req.body.phone; return ''; });\n  console.log(seen);",
        "/receiver": "  console.log(req.body.email.replace(/@/g, () => ' at '));",
        "/constant": "  console.log('a-b'.replace('-', (m) => m + 'x'), 'q'.replace(VAR, () => 'z'));",
        "/unknown-pattern": "  console.log('x'.replace(pattern(), () => req.body.email));",
    }, head="const VAR = /\\{\\{\\s*([A-Za-z]+)\\s*\\}\\}/g;\n"
            "function render(text: string, vars: Record<string, string>) {\n"
            "  return text.replace(VAR, (all, name: string) => { const v = vars[name]; return v === undefined ? all : v; });\n}\n"
            "function pattern() { return new RegExp('x'); }\n")
    # the function's result takes the match's place; a template filled from an object holding an email has it
    assert _verdict(taints["/returned"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/template"]) == ("complete", [("email", "log")])
    assert _verdict(taints["/written"]) == ("complete", [("phone", "log")])
    assert _verdict(taints["/receiver"]) == ("complete", [("email", "log")])
    # a constant replacement on a string that is not personal: nothing, and nothing unknown
    assert _verdict(taints["/constant"]) == ("complete", [])
    # a pattern that is not a literal or a const regex: not known to be the string method
    assert taints["/unknown-pattern"]["status"] == "partial"


def test_a_regex_literal_tests_or_matches_a_personal_value():
    taints = _routes({
        "/test": "  if (/^admin@/i.test(req.body.email)) console.info('admin');\n  console.log(HTML.test(req.body.note));",
        "/exec": "  const m = /^(\\w+)@/.exec(req.body.email);\n  console.log(m);",
        "/built": "  console.log(pattern().test(req.body.email));",
    }, head="const HTML = /<html[\\s>]/i;\nfunction pattern() { return new RegExp(String(Date.now())); }\n")
    # a boolean, not the value; exec gives parts of it
    assert _verdict(taints["/test"]) == ("complete", [])
    assert _verdict(taints["/exec"]) == ("complete", [("email", "log")])
    assert [finding.get("fragment") for finding in taints["/exec"]["findings"]] == [True]
    # a regex the scan did not see written: its method is not known
    assert taints["/built"]["status"] == "partial"


def test_token_aliases_propagate_from_requests_to_logs():
    code = EXPRESS["src/app.js"].replace("const { email, password, nickname } = req.body;",
        "const { email, password, nickname, authToken, sessionToken, pageToken } = req.body;"
        "logger.info(authToken); logger.info(sessionToken); logger.info(pageToken);")
    taints, _ = _taint({**EXPRESS, "src/app.js": code})
    fields = {field for field, sink in _sinks(taints[("POST", "/signup")]) if sink == "log"}
    assert fields == {"email", "authToken", "sessionToken"}
