"""CodeScan database target identity and deployment evidence."""

import json

import pytest

from sade_code_worker.analysis.sensitive.validation import validate_flow
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.compose_config import analyze_compose
from sade_code_worker.scan.database_deployments import valid_database_connections


COMMIT = "1" * 40
SOURCE = "apps/api/server.ts"
ARTIFACT = ".sade-ci/deploy-123/sade-build-evidence.json"


def _files(connection):
    return {
        "apps/api/package.json": json.dumps({"name": "pkg-name", "dependencies": {"express": "^4", "pg": "^8"}}),
        "infra/compose.yaml": """services:
  api:
    build:
      context: ..
      dockerfile: apps/other/../api/Dockerfile
    env_file: env/../fixtures/runtime.env
    environment:
      OTEL_RESOURCE_ATTRIBUTES: service.name=api,deployment.environment.name=prod,service.version=2.1
  outside:
    build: ../../outside
    env_file: ../../outside.env
""",
        "infra/fixtures/runtime.env": "PG_HOST=db.test.invalid\nPG_PORT=5544\nPG_NAME=service_db\n",
        "apps/api/Dockerfile": "FROM node:22\n",
        "outside.env": "PG_HOST=outside.test.invalid\n",
        SOURCE: "import express from 'express';\nimport { Pool } from 'pg';\n"
                "const app = express();\n"
                "function open(options) { return new Pool(options); }\n"
                f"const selected = open({connection});\n"
                "app.get('/items', () => selected.query('SELECT * FROM items'));\n",
    }


def _capture(connection, *, service="api", environment="prod", version="2.1", revision=COMMIT):
    return json.dumps({"schema_version":2,"service":service,"build":{"sha256":"2"*64,"revision":revision},
                       "dependencies":[],"library_routes":[],"library_candidates":[],"bytecode_complete":False,
                       "capture":{"environment":environment,"deployment_version":version,
                                  "database_connections":[connection]}})


def _db(files, blob_shas=None):
    snapshot = SourceSnapshot("synthetic/api","https://github.com/synthetic/api",COMMIT,None,files,
                              blob_shas=blob_shas or {})
    flow = scan_snapshot(snapshot,"db-deployment-test")["code_flow.json"]
    validate_flow(flow, [])
    edge, = [e for e in flow["edges"] if e["kind"]=="database_access" and e.get("entry_api",{}).get("path")=="/items"]
    return edge,flow["nodes"].get(edge["to"]),flow


def _destination(**changes):
    return {"connection_id":SOURCE+":4:33","system":"postgresql","host":"captured.test.invalid",
            "port":5433,"database":"catalog",**changes}


def test_compose_paths_normalize_inside_repository_only():
    index = analyze_compose(_files("{}"))
    assert index.services["api"].build_context == "."
    assert index.services["api"].dockerfile_path == "apps/api/Dockerfile"
    assert index.services["api"].env_sources["PG_HOST"] == ("infra/fixtures/runtime.env",1)
    assert index.services["outside"].build_context is None
    assert not index.services["outside"].environment


def test_datasource_follows_object_and_parameter_from_compose():
    edge,node,_ = _db(_files("{host: process.env.PG_HOST, port: process.env.PG_PORT, database: process.env.PG_NAME, password:'fixture-only'}"))
    assert edge["resolution"] == "resolved"
    assert (node["system"],node["host"],node["port"],node["name"]) == ("postgresql","db.test.invalid",5544,"service_db")
    assert "fixture-only" not in json.dumps(node)


def test_distinct_clients_keep_connection_identity():
    files = _files("{host: 'one.test.invalid', port: 5432, database: 'orders'}")
    files[SOURCE] = files[SOURCE].replace("app.get", "const other = open({host: 'two.test.invalid', port: 6432, database: 'orders'});\n"
        "app.get('/other', () => other.query('SELECT * FROM items'));\napp.get")
    # Both calls enter one constructor site. The captured site alone cannot
    # identify which invocation supplied these settings.
    files[ARTIFACT] = _capture(_destination(host="one.test.invalid", port=5432, database="orders"))
    edge,node,flow = _db(files)
    other, = [e for e in flow["edges"] if e.get("entry_api",{}).get("path")=="/other" and e["kind"]=="database_access"]
    assert edge["resolution"] == other["resolution"] == "resolved"
    assert node["host"] == "one.test.invalid"
    assert flow["nodes"][other["to"]]["host"] == "two.test.invalid"
    assert edge["to"] != other["to"]


def test_dynamic_postgres_import_and_forwarded_options_feed_the_drizzle_client():
    files = _files("{}")
    files["apps/api/package.json"] = json.dumps({"name": "pkg-name", "dependencies":
                                                {"express": "^4", "postgres": "^3", "drizzle-orm": "^0.44"}})
    files["infra/fixtures/runtime.env"] += "DATABASE_URL=postgres://user:fixture-secret@db.test.invalid:5544/catalog\n"
    files[SOURCE] = """import express from 'express';
import { pgTable, text } from 'drizzle-orm/pg-core';
const app = express();
const items = pgTable('items', {name: text()});
async function open(opts) {
    const {default: postgres} = await import('postgres');
    const {drizzle} = await import('drizzle-orm/postgres-js');
    return drizzle(postgres(opts.url));
}
const config = {database: {url: process.env.DATABASE_URL}};
const db = await open(config.database);
app.get('/items', () => db.select().from(items));
"""
    edge, node, flow = _db(files)
    assert edge["resolution"] == "resolved"
    assert (node["system"], node["host"], node["port"], node["name"]) == (
        "postgresql", "db.test.invalid", 5544, "catalog")
    assert "fixture-secret" not in json.dumps(flow)


@pytest.mark.parametrize("port,resolution", [(5433,"resolved"),(None,"candidate")])
def test_cd_facts_join_only_the_exact_scoped_connection(port,resolution):
    files = _files("process.env.RUNTIME_OPTIONS")
    files[ARTIFACT] = _capture(_destination(port=port))
    edge,node,flow = _db(files)
    assert edge["resolution"] == resolution
    assert (node["system"],node["host"],node["port"],node["name"]) == ("postgresql","captured.test.invalid",port,"catalog")
    assert {"file":ARTIFACT,"line":1} in node["evidence"]
    assert "RUNTIME_OPTIONS" not in json.dumps(flow)


@pytest.mark.parametrize("mismatch", ["connection","service","environment","version","revision","committed","conflict"])
def test_cd_mismatch_or_conflicting_report_does_not_promote(mismatch):
    files = _files("process.env.RUNTIME_OPTIONS")
    destination = _destination(connection_id=SOURCE+":4:34") if mismatch=="connection" else _destination()
    fields = {"service":{"service":"other"},"environment":{"environment":"alpha"},"version":{"version":"old"},
              "revision":{"revision":"3"*40}}.get(mismatch,{})
    files[ARTIFACT] = _capture(destination,**fields)
    if mismatch=="conflict":
        files[ARTIFACT.replace("123","124")] = _capture(_destination(host="different.test.invalid"))
    edge,node,_ = _db(files,{ARTIFACT:"4"*40} if mismatch=="committed" else None)
    assert edge["resolution"] == "unresolved" and node is None


def test_cd_parser_rejects_credentials_and_raw_url_fields():
    assert valid_database_connections([_destination()])
    for row in (_destination(password="fixture"),_destination(host="user:fixture@db.test.invalid"),
                _destination(database="catalog?password=fixture"),_destination(port=True)):
        assert not valid_database_connections([row])


@pytest.mark.parametrize("url,captured,expected", [
    ('"postgresql://db:5432/catalog"', None, "db"),
    ('env("STORAGE_URL")', None, None),
    ('env("STORAGE_URL")', "2:3", "captured.test.invalid"),
    ('env("STORAGE_URL")', "2:4", None),
])
def test_prisma_deployment_matches_the_datasource_declaration(url, captured, expected):
    files = _files("{}")
    schema = "apps/api/prisma/schema/storage.prisma"
    files[schema] = f'// datasource stale {{ url = "mysql://old:3306/app" }}\n  datasource storage {{ provider = "postgresql" url = {url} }}'
    files[SOURCE] = ("import express from 'express'; import {PrismaClient} from '@prisma/client';"
                     "const db = new PrismaClient(); const app = express();"
                     "app.get('/items', () => db.item.findMany());")
    if captured:
        files[ARTIFACT] = _capture(_destination(connection_id=f"{schema}:{captured}"))
    edge, node, _ = _db(files)
    assert (node["host"] if node else None) == expected
    assert edge["resolution"] == ("resolved" if expected else "unresolved")


@pytest.mark.parametrize("column,expected", [(17, "captured.test.invalid"), (18, None)])
def test_deployment_matches_prisma_adapter_constructor(column, expected):
    files = _files("{}")
    files[SOURCE] = """import express from 'express';
import {PrismaClient} from '@prisma/client';
import {PrismaPg} from '@prisma/adapter-pg';
const adapter = new PrismaPg({connectionString: process.env.RUNTIME_URL});
const db = new PrismaClient({adapter});
const app = express();
app.get('/items', () => db.item.findMany());"""
    files[ARTIFACT] = _capture(_destination(connection_id=f"{SOURCE}:4:{column}"))
    _, node, _ = _db(files)
    assert (node["host"] if node else None) == expected
