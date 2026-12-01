"""Harder privacy taint cases for NestJS, Express and Fastify: code on the request path besides the handler, helpers
handed the request, typed dependencies, modelled packages. Five per framework; each states the expected status and
the flows (field, sink kind)."""

import json

import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot


def _taint(files):
    artifacts = scan_snapshot(SourceSnapshot("acme/x", "https://github.com/acme/x", "b" * 40, None, files), "scan-h")
    return {(api["method"], api["path"]): api["code"].get("privacy_taint")
            for api in artifacts["code_inventory.json"]["apis"]}


def _sinks(taint):
    return sorted({(finding["source"]["field"], finding["sink"]["kind"]) for finding in taint["findings"]})


# ---------- NestJS ----------

NEST_BASE = {
    "package.json": json.dumps({"name": "n", "dependencies": {"@nestjs/core": "10", "@nestjs/common": "10",
                                                              "class-validator": "0.14", "rxjs": "7",
                                                              "@prisma/client": "5"}}),
    "src/main.ts": ("import { NestFactory } from '@nestjs/core';\nimport { AppModule } from './app.module';\n"
                    "async function b() { const app = await NestFactory.create(AppModule); await app.listen(3000); }\nb();\n"),
    "src/signup.dto.ts": ("import { IsEmail, IsString } from 'class-validator';\n"
                          "export class SignupDto {\n  @IsEmail() email: string;\n  @IsString() nickname: string;\n}\n"),
}


def _nest(controller: str, module_providers: str = "", extra: dict | None = None):
    files = dict(NEST_BASE)
    files["src/app.module.ts"] = ("import { Module } from '@nestjs/common';\nimport { SignupController } from './signup.controller';\n"
                                  + module_providers.split("|", 1)[0] +
                                  "@Module({ controllers: [SignupController], providers: [" +
                                  (module_providers.split("|", 1)[1] if "|" in module_providers else "") +
                                  "] })\nexport class AppModule {}\n")
    files["src/signup.controller.ts"] = controller
    files.update(extra or {})
    return _taint(files)[("POST", "/signup")]


CONTROLLER = ("import { Body, Controller, Post } from '@nestjs/common';\nimport { SignupDto } from './signup.dto';\n"
              "@Controller('signup')\nexport class SignupController {\n  @Post()\n"
              "  signup(@Body() dto: SignupDto) {\n    BODY\n  }\n}\n")


def test_nest_global_interceptor_logs_the_body_in_an_rxjs_operator():
    taint = _nest(CONTROLLER.replace("BODY", "return { id: 1 };"),
                  "import { APP_INTERCEPTOR } from '@nestjs/core';\nimport { AuditInterceptor } from './audit.interceptor';\n"
                  "|{ provide: APP_INTERCEPTOR, useClass: AuditInterceptor }",
                  {"src/audit.interceptor.ts": (
                      "import { CallHandler, ExecutionContext, Injectable, Logger, NestInterceptor } from '@nestjs/common';\n"
                      "import { tap } from 'rxjs';\n@Injectable()\nexport class AuditInterceptor implements NestInterceptor {\n"
                      "  private readonly logger = new Logger('audit');\n"
                      "  intercept(context: ExecutionContext, next: CallHandler) {\n"
                      "    const req = context.switchToHttp().getRequest();\n"
                      "    return next.handle().pipe(tap(() => this.logger.log(`done ${req.body.email}`)));\n  }\n}\n")})
    assert taint["status"] == "complete" and _sinks(taint) == [("email", "log")]


def test_nest_guard_in_source_hands_the_request_to_a_helper_that_logs():
    taint = _nest(CONTROLLER.replace("@Post()", "@Post()\n  @UseGuards(QuotaGuard)").replace(
        "import { Body, Controller, Post }", "import { Body, Controller, Post, UseGuards }").replace(
        "import { SignupDto } from './signup.dto';", "import { SignupDto } from './signup.dto';\n"
                                                     "import { QuotaGuard } from './quota.guard';").replace(
        "BODY", "return { ok: true };"), extra={"src/quota.guard.ts": (
            "import { CanActivate, ExecutionContext, Injectable } from '@nestjs/common';\n"
            "function note(request: any) { console.log('quota', request.body.email); }\n"
            "@Injectable()\nexport class QuotaGuard implements CanActivate {\n"
            "  canActivate(context: ExecutionContext) {\n    note(context.switchToHttp().getRequest());\n    return true;\n  }\n}\n")})
    assert taint["status"] == "complete" and _sinks(taint) == [("email", "log")]


def test_nest_catch_all_filter_logs_what_the_handler_threw():
    taint = _nest(CONTROLLER.replace("BODY", "throw new BadRequestException(`taken ${dto.email}`);").replace(
        "import { Body, Controller, Post }", "import { BadRequestException, Body, Controller, Post }"),
        "import { APP_FILTER } from '@nestjs/core';\nimport { AllErrors } from './all-errors.filter';\n"
        "|{ provide: APP_FILTER, useClass: AllErrors }",
        {"src/all-errors.filter.ts": (
            "import { ArgumentsHost, Catch, ExceptionFilter } from '@nestjs/common';\n@Catch()\n"
            "export class AllErrors implements ExceptionFilter {\n  catch(error: Error, host: ArgumentsHost) {\n"
            "    const res = host.switchToHttp().getResponse();\n    console.error(error.message);\n"
            "    res.status(400).json({ message: 'bad request' });\n  }\n}\n")})
    assert taint["status"] == "complete" and _sinks(taint) == [("email", "log")]


def test_nest_service_typed_with_an_interface_reaches_every_implementation():
    taint = _nest(
        "import { Body, Controller, Inject, Post } from '@nestjs/common';\nimport { SignupDto } from './signup.dto';\n"
        "import type { Notifier } from './notifier';\n@Controller('signup')\nexport class SignupController {\n"
        "  constructor(@Inject('NOTIFIER') private readonly notifier: Notifier) {}\n  @Post()\n"
        "  async signup(@Body() dto: SignupDto) {\n    await this.notifier.notify(dto.email);\n    return { ok: true };\n  }\n}\n",
        extra={"src/notifier.ts": (
            "export interface Notifier { notify(to: string): Promise<void>; }\n"
            "export class ConsoleNotifier implements Notifier {\n  async notify(to: string) { console.log('notify', to); }\n}\n")})
    assert taint["status"] == "complete" and _sinks(taint) == [("email", "log")]


def test_nest_dto_with_a_prisma_enum_is_typed_from_schema_prisma():
    taint = _nest(CONTROLLER.replace("BODY", "console.log(JSON.stringify(dto));"), extra={
        "prisma/schema.prisma": "enum Plan {\n  FREE\n  PAID\n}\nmodel Account {\n  id Int @id\n  plan Plan\n}\n",
        "src/signup.dto.ts": ("import { IsEmail, IsEnum } from 'class-validator';\nimport { Plan } from '@prisma/client';\n"
                              "export class SignupDto {\n  @IsEmail() email: string;\n  @IsEnum(Plan) plan: Plan;\n}\n")})
    # the whole DTO is logged: its personal fields are known because the enum's type is read from schema.prisma
    assert taint["status"] == "complete" and _sinks(taint) == [("email", "log")]


# ---------- Express ----------

def _express(routes: str, deps: dict | None = None, extra: dict | None = None, path: str = "/x"):
    files = {"package.json": json.dumps({"name": "e", "dependencies": {"express": "4", **(deps or {})}}),
             "src/app.js": "const express = require('express');\nconst app = express();\napp.use(express.json());\n"
                           + routes + "app.listen(3000);\n", **(extra or {})}
    return _taint(files)[("POST", path)]


def test_express_helper_given_the_request_reads_the_body():
    taint = _express("function audit(request) { console.log('signup', request.body.email); }\n"
                     "app.post('/x', (req, res) => { audit(req); res.end(); });\n")
    assert taint["status"] == "complete" and _sinks(taint) == [("email", "log")]


def test_express_helper_given_the_response_sends_the_value():
    taint = _express("function reply(res, value) { res.status(200).json({ value }); }\n"
                     "app.post('/x', (req, res) => { reply(res, req.body.email); });\n")
    assert taint["status"] == "complete" and _sinks(taint) == [("email", "response")]


def test_express_zod_parse_gives_the_checked_value_back():
    taint = _express("const { z } = require('zod');\nconst Signup = z.object({ email: z.string() });\n"
                     "app.post('/x', (req, res) => { const input = Signup.parse(req.body);\n"
                     "  console.log(input.email); res.end(); });\n", {"zod": "3"})
    assert taint["status"] == "complete" and _sinks(taint) == [("email", "log")]


def test_express_comparison_on_an_untyped_member_is_a_boolean():
    taint = _express("app.post('/x', (req, res) => { if (req.body.nickname === 'admin') { console.log('admin'); }\n"
                     "  console.log(req.body.email); res.end(); });\n")
    # nickname is only compared: a boolean, nothing of it reaches a sink
    assert taint["status"] == "complete" and _sinks(taint) == [("email", "log")]


def test_express_hashing_and_tokens_of_modelled_packages():
    taint = _express("const bcrypt = require('bcrypt');\nconst jwt = require('jsonwebtoken');\n"
                     "app.post('/x', async (req, res) => { const hash = await bcrypt.hash(req.body.password, 10);\n"
                     "  console.log(hash);\n  res.json({ token: jwt.sign({ email: req.body.email }, 'k') }); });\n",
                     {"bcrypt": "5", "jsonwebtoken": "9"})
    # bcrypt gives back a hash, not the password; a token carries its payload
    assert taint["status"] == "complete" and _sinks(taint) == [("email", "response")]


# ---------- Fastify ----------

BODY = "{ type: 'object', properties: { email: { type: 'string' } } }"


def _fastify(server: str, extra: dict | None = None):
    files = {"package.json": json.dumps({"name": "f", "dependencies": {"fastify": "4", "zod": "3"}}),
             "src/server.ts": "import Fastify from 'fastify';\nconst app = Fastify();\n" + server + "app.listen({ port: 3000 });\n",
             **(extra or {})}
    return _taint(files)[("POST", "/x")]


def test_fastify_dependency_typed_with_an_interface_reaches_its_implementation():
    taint = _fastify("import type { Deps } from './deps';\ndeclare const deps: Deps;\n"
                     "export function routes(deps: Deps) {\n"
                     f"  app.post('/x', {{ schema: {{ body: {BODY} }} }}, async (request: any) => {{\n"
                     "    await deps.mailer.send(request.body.email);\n    return { ok: true };\n  });\n}\nroutes(deps);\n",
                     {"src/deps.ts": ("export interface Mailer { send(to: string): Promise<void>; }\n"
                                      "export interface Deps { mailer: Mailer }\n"
                                      "export class ConsoleMailer implements Mailer {\n"
                                      "  async send(to: string) { console.log('mail', to); }\n}\n")})
    assert taint["status"] == "complete" and _sinks(taint) == [("email", "log")]


def test_fastify_logger_typed_by_the_framework_is_a_log():
    taint = _fastify("import type { FastifyBaseLogger } from 'fastify';\n"
                     "function trace(log: FastifyBaseLogger, value: string) { log.info({ value }, 'signup'); }\n"
                     f"app.post('/x', {{ schema: {{ body: {BODY} }} }}, async (request) => {{\n"
                     "  trace(request.log, (request.body as any).email);\n  return { ok: true };\n});\n")
    assert taint["status"] == "complete" and _sinks(taint) == [("email", "log")]


def test_fastify_schema_picked_from_an_object_passes_the_value_on():
    taint = _fastify("import { z } from 'zod';\n"
                     "const SCHEMAS = { a: z.object({ email: z.string() }), b: z.object({ email: z.string() }) };\n"
                     f"app.post('/x', {{ schema: {{ body: {BODY} }} }}, async (request: any) => {{\n"
                     "  const parsed = SCHEMAS[request.query.kind].safeParse(request.body);\n"
                     "  if (parsed.success) console.log(parsed.data.email);\n  return { ok: true };\n});\n")
    assert taint["status"] == "complete" and _sinks(taint) == [("email", "log")]


def test_fastify_cookie_named_by_a_constant_map_is_not_a_dynamic_read():
    taint = _fastify("const COOKIE = { user: 'sid', admin: 'adm' } as const;\n"
                     "function session(request: any, kind: 'user' | 'admin') { return request.cookies[COOKIE[kind]]; }\n"
                     f"app.post('/x', {{ schema: {{ body: {BODY} }} }}, async (request: any) => {{\n"
                     "  const sid = session(request, 'user');\n  console.log(sid, request.body.email);\n  return { ok: true };\n});\n")
    assert taint["status"] == "complete" and _sinks(taint) == [("email", "log")]


def test_fastify_instance_map_field_is_memory_not_an_unknown_call():
    taint = _fastify("class Limiter {\n  private hits = new Map<string, number>();\n"
                     "  touch(key: string) { this.hits.set(key, (this.hits.get(key) ?? 0) + 1); }\n}\n"
                     "const limiter = new Limiter();\n"
                     f"app.post('/x', {{ schema: {{ body: {BODY} }} }}, async (request: any) => {{\n"
                     "  limiter.touch(request.body.email);\n  console.log(request.body.email);\n  return { ok: true };\n});\n")
    assert taint["status"] == "complete" and _sinks(taint) == [("email", "log")]
