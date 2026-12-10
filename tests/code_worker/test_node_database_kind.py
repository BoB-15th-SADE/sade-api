"""The database kind of a Node.js access whose address is not in the code (DATABASE_URL, REDIS_URL from the
environment): the client package or drizzle driver adapter still names it, so the privacy sink carries `system`.
code_flow is not changed: the database_access edge stays unresolved, without a kind or a destination. Two kinds
give none."""

import json

from sade_code_worker.analysis.sensitive.validation import validate, validate_flow
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

POSTGRES = ("    const { default: postgres } = await import('postgres');\n"
            "    const { drizzle } = await import('drizzle-orm/postgres-js');\n"
            "    return drizzle(postgres(opts.url, { max: 10 }), { schema }) as unknown as Db;\n")
PGLITE = ("  const { PGlite } = await import('@electric-sql/pglite');\n"
          "  const { drizzle } = await import('drizzle-orm/pglite');\n"
          "  return drizzle(new PGlite(opts.dir), { schema }) as unknown as Db;\n")
SQLITE = ("  const { default: Database } = await import('better-sqlite3');\n"
          "  const { drizzle } = await import('drizzle-orm/better-sqlite3');\n"
          "  return drizzle(new Database(opts.dir), { schema }) as unknown as Db;\n")


def _files(fallback: str) -> dict:
    return {
        "package.json": json.dumps({"name": "shop-api", "dependencies": {
            "fastify": "^5.0.0", "drizzle-orm": "^0.44.0", "postgres": "^3.4.0", "@electric-sql/pglite": "^0.2.0",
            "better-sqlite3": "^11.0.0", "ioredis": "^5.4.0"}}),
        "src/schema.ts": ("import { pgTable, text } from 'drizzle-orm/pg-core';\n"
                          "export const user = pgTable('user', { email: text('email'), name: text('name') });\n"),
        "src/db.ts": (
            "import type { PgDatabase, PgQueryResultHKT } from 'drizzle-orm/pg-core';\nimport * as schema from './schema';\n"
            "export type Db = PgDatabase<PgQueryResultHKT, typeof schema>;\n"
            "export async function openDb(opts: { url?: string; dir: string }): Promise<Db> {\n"
            "  if (opts.url) {\n" + POSTGRES + "  }\n" + fallback + "}\n"),
        "src/kv.ts": "import Redis from 'ioredis';\nexport const kv = new Redis(process.env.REDIS_URL);\n",
        "src/app.ts": (
            "import Fastify from 'fastify';\nimport { eq } from 'drizzle-orm';\nimport type { Db } from './db';\n"
            "import { user } from './schema';\nimport { kv } from './kv';\n"
            "export async function build(db: Db) {\n  const app = Fastify();\n"
            "  app.post('/users/lookup', async (req: any) => db.select().from(user).where(eq(user.email, req.body.email)));\n"
            "  app.post('/sessions', async (req: any) => { await kv.set('session', req.body.email); return { ok: true }; });\n"
            "  return app;\n}\n"),
        "src/server.ts": (
            "import { build } from './app';\nimport { openDb } from './db';\n"
            "async function start() {\n  const db = await openDb({ url: process.env.DATABASE_URL, dir: './data' });\n"
            "  const app = await build(db);\n  await app.listen({ port: 3000 });\n}\nvoid start();\n"),
    }


def _scan(fallback: str):
    artifacts = scan_snapshot(SourceSnapshot("example/shop-api", "https://github.com/example/shop-api", "c" * 40, None,
                                             _files(fallback)), "real")
    validate("inventory", artifacts["code_inventory.json"])
    validate_flow(artifacts["code_flow.json"], [])
    edges = {(edge["entry_api"]["path"], edge["database"]["repository_call"]["type_name"]): edge
             for edge in artifacts["code_flow.json"]["edges"] if edge["kind"] == "database_access"}
    sinks = {(api["path"], finding["sink"]["repository"]): finding["sink"]
             for api in artifacts["code_inventory.json"]["apis"]
             for finding in api["code"]["privacy_taint"]["findings"] if finding["sink"]["kind"] == "database"}
    return artifacts, edges, sinks


def test_two_postgresql_branches_keep_the_kind_without_an_address():
    artifacts, edges, sinks = _scan(PGLITE)
    edge = edges[("/users/lookup", "drizzle")]
    assert (edge["to"], edge["resolution"]) == (None, "unresolved")
    assert "system" not in edge["database"]
    assert not any(node["kind"] == "database" for node in artifacts["code_flow.json"]["nodes"].values())
    assert sinks[("/users/lookup", "drizzle")]["system"] == "postgresql"
    assert "database" not in sinks[("/users/lookup", "drizzle")]
    issues = artifacts["code_flow.json"]["scan"]["issues"]
    assert any(issue["code"] == "DATABASE_UNRESOLVED" and "drizzle" in issue["detail"] for issue in issues)


def test_branches_of_two_kinds_leave_the_kind_out():
    _, edges, sinks = _scan(SQLITE)
    edge = edges[("/users/lookup", "drizzle")]
    assert (edge["to"], edge["resolution"]) == (None, "unresolved")
    assert "system" not in sinks[("/users/lookup", "drizzle")]


def test_ioredis_with_an_environment_url_is_redis():
    _, edges, sinks = _scan(PGLITE)
    edge = edges[("/sessions", "redis")]
    assert (edge["to"], edge["resolution"]) == (None, "unresolved")
    assert sinks[("/sessions", "redis")]["system"] == "redis"


def test_only_drizzle_s_embedded_branch_is_postgresql_too():
    files = _files(PGLITE)
    files["src/db.ts"] = files["src/db.ts"].replace(POSTGRES, "    throw new Error('external database not set up');\n")
    artifacts = scan_snapshot(SourceSnapshot("example/shop-api", "https://github.com/example/shop-api", "c" * 40, None,
                                             files), "real")
    sink, = [finding["sink"] for api in artifacts["code_inventory.json"]["apis"] if api["path"] == "/users/lookup"
             for finding in api["code"]["privacy_taint"]["findings"] if finding["sink"]["kind"] == "database"]
    assert sink["system"] == "postgresql"


def test_imported_predicate_aliases_and_composition_reach_only_the_actual_query():
    files = _files(PGLITE)
    files["src/app.ts"] = files["src/app.ts"].replace("import { eq }", "import { eq as equal, and }").replace(
        "eq(user.email, req.body.email)", "and(equal(user.email, req.body.email), equal(user.name, 'fixed'))")
    artifacts = scan_snapshot(SourceSnapshot("example/shop-api", "https://github.com/example/shop-api", "c" * 40,
                                             None, files), "predicates")
    api = next(api for api in artifacts["code_inventory.json"]["apis"] if api["path"] == "/users/lookup")
    finding, = api["code"]["privacy_taint"]["findings"]
    assert finding["source"]["field"] == "email"
    assert (finding["sink"]["repository"], finding["sink"]["table"], finding["sink"]["system"]) == (
        "drizzle", "user", "postgresql")
    assert ".where(" in files[finding["sink"]["file"]].splitlines()[finding["sink"]["line"] - 1]


def test_local_predicate_name_does_not_borrow_the_imported_library_model():
    files = _files(PGLITE)
    files["src/app.ts"] = files["src/app.ts"].replace("import { eq } from 'drizzle-orm';",
                                                   "function eq(column, value) { return 'fixed'; }")
    artifacts = scan_snapshot(SourceSnapshot("example/shop-api", "https://github.com/example/shop-api", "c" * 40,
                                             None, files), "local-predicate")
    api = next(api for api in artifacts["code_inventory.json"]["apis"] if api["path"] == "/users/lookup")
    assert api["code"]["privacy_taint"]["findings"] == []


def _transaction(fallback: str):
    files = _files(fallback)
    files["src/app.ts"] = files["src/app.ts"].replace(
        "  return app;\n",
        "  app.post('/users', async (req: any) => db.transaction(async (tx) => {\n"
        "    await tx.insert(user).values({ email: req.body.email, name: 'x' });\n    return { ok: true };\n  }));\n"
        "  return app;\n")
    artifacts = scan_snapshot(SourceSnapshot("example/shop-api", "https://github.com/example/shop-api", "c" * 40, None,
                                             files), "real")
    sink, = [finding["sink"] for api in artifacts["code_inventory.json"]["apis"] if api["path"] == "/users"
             for finding in api["code"]["privacy_taint"]["findings"] if finding["sink"]["kind"] == "database"]
    return artifacts, sink


def test_a_write_inside_a_drizzle_transaction_gets_the_package_s_one_kind():
    artifacts, sink = _transaction(PGLITE)
    assert (sink["repository"], sink["table"], sink["operation"], sink["system"]) == ("drizzle", "user", "write",
                                                                                     "postgresql")
    # code_flow has no database_access edge for the call on the transaction handle: the kind comes from the adapters
    assert not any(edge["kind"] == "database_access" and edge["evidence"][0]["line"] == sink["line"]
                   for edge in artifacts["code_flow.json"]["edges"])
    flow, = [flow for flow in artifacts["code_flow.json"]["privacy_flows"]["flows"]
             if flow["entry_api"]["path"] == "/users"]
    assert flow["sink"]["system"] == "postgresql"
    _, sink = _transaction(SQLITE)
    assert "system" not in sink
