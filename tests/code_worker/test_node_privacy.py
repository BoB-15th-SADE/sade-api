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
    # nickname is read from an untyped JavaScript body: whatever it holds is not known, so the result stays partial
    assert signup["status"] == "partial" and signup["unresolved"] == ["request_fields_partial"]
    # nickname is not a Data Types field name: it is not followed
    assert _sinks(signup) == [("email", "database"), ("email", "http"), ("email", "log"), ("email", "response")]
    # the password only reaches bcrypt.hash: a hash is not the personal value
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
    assert code["/a"]["first_change"]["author_login"] == "alice"
    assert code["/b"]["first_change"]["author_login"] == "bob"
