import pytest

from .test_node_scan import FLOWS, _app, _scan


def test_prisma_config_matches_its_schema_and_reports_only_real_environment_names():
    files = dict(FLOWS)
    files["prisma/schema.prisma"] = 'datasource db { provider = "postgresql" }'
    config = """import { defineConfig, env } from 'prisma/config';
export default defineConfig({schema: 'prisma/schema.prisma', datasource: {url: env('DATABASE_URL')}});"""
    for source, expected, reason in [
        (config, "pg", None),
        (config.replace("env('DATABASE_URL')", "process.env.DATABASE_URL"), "pg", None),
        (config.replace("env('DATABASE_URL')", "process.env.UNSET"), None, 'env("UNSET")'),
        (config.replace("env('DATABASE_URL')", "'postgresql://config-db/users'"), "config-db", None),
        (config.replace("DATABASE_URL", "UNSET"), None, 'env("UNSET")'),
        (config.replace("prisma/schema.prisma", "other/schema.prisma"), None, "missing"),
    ]:
        files["prisma.config.ts"] = source
        flow = _scan(files)["code_flow.json"]
        edge = next(e for e in flow["edges"] if e.get("entry_api") and
                    e.get("database", {}).get("tables") == [{"name": "user"}])
        assert (flow["nodes"][edge["to"]]["host"] if edge["to"] else None) == expected
        if reason:
            assert any(reason in i["detail"] for i in flow["scan"]["issues"])
        assert all('env("?")' not in issue["detail"] for issue in flow["scan"]["issues"])


def test_prisma_client_adapter_uses_runtime_destination_before_cli_config():
    files = _app("users", deps={"express":"4", "@prisma/client":"7", "@prisma/adapter-pg":"7"})
    files["app.js"] = """
const { PrismaClient } = require('@prisma/client');
const { PrismaPg } = require('@prisma/adapter-pg');
const adapter = new PrismaPg({connectionString: process.env.RUNTIME_URL});
const db = new PrismaClient({adapter});
const app = require('express')();
app.get('/users', async (req, res) => res.json(await db.user.findMany()));
app.listen(3000);
"""
    files["prisma/schema.prisma"] = 'datasource db { provider = "postgresql" }'
    files["prisma.config.ts"] = """import {defineConfig} from 'prisma/config';
export default defineConfig({datasource:{url:'postgresql://cli/db'}});"""
    for deployed in (True, False):
        if deployed:
            files["docker-compose.yml"] = "services:\n  users:\n    build: .\n    environment:\n      RUNTIME_URL: postgresql://runtime/db"
        else:
            files.pop("docker-compose.yml")
        flow = _scan(files)["code_flow.json"]
        edge, = [e for e in flow["edges"] if e["kind"] == "database_access" and e.get("entry_api")]
        assert (flow["nodes"][edge["to"]]["host"] if edge["to"] else None) == ("runtime" if deployed else None)


def _database_for_users(files):
    flow = _scan(files)["code_flow.json"]
    edge, = [e for e in flow["edges"] if e.get("entry_api") and e.get("database", {}).get("tables") == [{"name": "user"}]]
    return flow["nodes"].get(edge["to"], {})


@pytest.mark.parametrize("package,driver,argument,provider,url,expected", [
    ("mariadb", "PrismaMariaDb", "process.env.DATABASE_URL", "mysql", "mysql://maria:3306/app", ("maria", "app")),
    ("mariadb", "PrismaMariaDb", "{host:'maria'}", "mysql", "mysql://maria:3306/app", ("maria", "app")),
    ("neon", "PrismaNeon", "{connectionString:process.env.DATABASE_URL}", "postgresql",
     "postgresql://pool/app", ("pool", "app")),
    ("libsql", "PrismaLibSQL", "{url:process.env.DATABASE_URL}", "sqlite", "file:app.db", (None, "app.db")),
])
@pytest.mark.parametrize("schema_url", [True, False])
def test_non_pg_adapter_preserves_schema_and_config_evidence(package, driver, argument, provider, url, expected, schema_url):
    module = "@prisma/adapter-" + package
    files = _app("users", deps={"express": "4", "@prisma/client": "7", module: "7"})
    files["app.js"] = f"""
const {{ PrismaClient }} = require('@prisma/client');
const {{ {driver} }} = require('{module}');
const db = new PrismaClient({{adapter: new {driver}({argument})}});
const app = require('express')();
app.get('/users', async (req,res) => res.json(await db.user.findMany()));
app.listen(3000);
"""
    schema_setting = 'url = env("DATABASE_URL")' if schema_url else ''
    files["prisma/schema.prisma"] = f'datasource db {{ provider = "{provider}" {schema_setting} }}'
    files["docker-compose.yml"] = f"services:\n  users:\n    build: .\n    environment:\n      DATABASE_URL: {url}"
    if not schema_url:
        files["prisma.config.ts"] = """import {defineConfig,env} from 'prisma/config';
export default defineConfig({datasource:{url:env('DATABASE_URL')}});"""
    db = _database_for_users(files)
    assert (db["host"], db["name"]) == expected
    assert db["system"] == provider


def test_pg_adapter_uses_its_pool_instead_of_the_cli_database():
    files = _app("users", deps={"express": "4", "@prisma/client": "7", "@prisma/adapter-pg": "7", "pg": "8"})
    files["app.js"] = """
const { PrismaClient } = require('@prisma/client');
const { PrismaPg } = require('@prisma/adapter-pg');
const { Pool } = require('pg');
const pool = new Pool({host:'runtime', database:'users', port:5433});
const db = new PrismaClient({adapter: new PrismaPg(pool)});
const app = require('express')();
app.get('/users', async (req,res) => res.json(await db.user.findMany()));
app.listen(3000);
"""
    files["prisma/schema.prisma"] = 'datasource db { provider = "postgresql" url = "postgresql://cli/app" }'
    db = _database_for_users(files)
    assert (db.get("host"), db.get("port"), db.get("name")) == ("runtime", 5433, "users")


@pytest.mark.parametrize("direct,expected", [(None, "pg"), ("postgresql://direct/app", "direct"), ("", None)])
def test_hidden_config_resolves_its_schema_and_nullish_env_in_order(direct, expected):
    files = dict(FLOWS)
    files["prisma/schema.prisma"] = 'datasource db { provider = "postgresql" }'
    files[".config/prisma.ts"] = """import {defineConfig} from '@prisma/config';
import {join} from 'node:path';
export default defineConfig({schema: join(__dirname, '..', 'prisma', 'schema.prisma'),
  datasource: {url: process.env.DIRECT_URL ?? process.env.DATABASE_URL}});"""
    if direct is not None:
        files["docker-compose.yml"] = files["docker-compose.yml"].replace("DATABASE_URL:", f'DIRECT_URL: "{direct}"\n      DATABASE_URL:')
    assert _database_for_users(files).get("host") == expected


def test_typed_plain_config_resolves_relative_to_its_own_directory():
    files = dict(FLOWS)
    files["prisma/schema.prisma"] = 'datasource db { provider = "postgresql" }'
    files[".config/prisma.ts"] = """import type {PrismaConfig} from '@prisma/config';
export default {schema: '../prisma/schema.prisma', datasource: {url: process.env.DATABASE_URL}} satisfies PrismaConfig;"""
    assert _database_for_users(files)["host"] == "pg"
    files[".config/prisma.ts"] = files[".config/prisma.ts"].replace("../prisma/", "../unrelated/")
    assert not _database_for_users(files)
