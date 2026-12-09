"""A Kysely / Drizzle query followed by .then / .catch is still one database edge (issue #220)."""
import json

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot


def _db_edges(head, routes, deps):
    body = head + "const app = express();\n" + "".join(
        f"app.get('{path}', async (req, res) => {{ {code}; res.json({{}}); }});\n" for path, code in routes.items()
    ) + "app.listen(3000);\n"
    files = {"package.json": json.dumps({"name": "app", "main": "src/app.ts", "dependencies": {"express": "4", "pg": "8", **deps}}),
             "src/app.ts": body}
    flow = scan_snapshot(SourceSnapshot("acme/x", "https://github.com/acme/x", "a" * 40, None, files), "s")["code_flow.json"]
    got = {path: [] for path in routes}
    for edge in flow["edges"]:
        if edge["kind"] == "database_access" and edge.get("entry_api"):
            db = edge["database"]
            got[edge["entry_api"]["path"]].append((db["operation"], [t["name"] for t in db.get("tables") or []]))
    return got


def test_kysely_promise_continuation_keeps_the_query_edge():
    head = ("import express from 'express';\nimport { Kysely, PostgresDialect } from 'kysely';\nimport { Pool } from 'pg';\n"
            "const db = new Kysely<any>({ dialect: new PostgresDialect({ pool: new Pool({ host: 'db', database: 'app' }) }) });\n")
    got = _db_edges(head, {
        "/plain": "await db.selectFrom('album').select('id').execute()",
        "/then": "await db.selectFrom('album').select('id').execute().then((rows) => new Set(rows.map((r) => r.id)))",
        "/first": "await db.selectFrom('album').selectAll().executeTakeFirst().then((r) => r)",
        "/catch": "await db.selectFrom('album').select('id').execute().catch(() => [])",
        "/insert": "await db.insertInto('album').values({ id: 1 }).execute().then(() => 1)",
    }, {"kysely": "0.27"})
    # exactly one edge each: neither the continuation nor rows.map in its callback adds another
    assert got == {"/plain": [("read", ["album"])], "/then": [("read", ["album"])], "/first": [("read", ["album"])],
                   "/catch": [("read", ["album"])], "/insert": [("write", ["album"])]}


def test_drizzle_promise_continuation_keeps_the_query_edge():
    head = ("import express from 'express';\nimport { drizzle } from 'drizzle-orm/node-postgres';\n"
            "import { pgTable, text } from 'drizzle-orm/pg-core';\nimport { Pool } from 'pg';\n"
            "const users = pgTable('users', { id: text('id') });\n"
            "const db = drizzle(new Pool({ host: 'db', database: 'app' }));\n")
    got = _db_edges(head, {
        "/plain": "await db.select().from(users)",
        "/then": "await db.select().from(users).then((rows) => rows.map((r) => r.id))",
    }, {"drizzle-orm": "0.30"})
    assert got == {"/plain": [("read", ["users"])], "/then": [("read", ["users"])]}
