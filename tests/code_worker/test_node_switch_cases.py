"""switch (permission) on a value the API passes down: only the matching cases (with fallthrough) are followed;
an unknown value keeps every case, each conditional (immich requireAccess -> checkOtherAccess)."""
import json

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

ACCESS = """import { Kysely, PostgresDialect } from 'kysely';
import { Pool } from 'pg';
export const db = new Kysely<any>({ dialect: new PostgresDialect({ pool: new Pool({ host: 'db', database: 'app' }) }) });
export enum Permission { AlbumRead = 'album.read', AssetRead = 'asset.read', AssetView = 'asset.view', TagRead = 'tag.read' }
const checkOther = async (request: { auth: any; permission: Permission; ids: string[] }) => {
  const { auth, permission, ids } = request;
  switch (permission) {
    case Permission.AlbumRead: {
      return db.selectFrom('album').select('id').execute().then((rows) => rows);
    }
    case Permission.AssetView:
    case Permission.AssetRead: {
      await db.selectFrom('asset').select('id').execute();
    }
    case Permission.TagRead: {
      return db.selectFrom('tag').select('id').execute();
    }
    default: {
      return db.selectFrom('fallback').select('id').execute();
    }
  }
};
const checkAccess = ({ ids, auth, permission }) => checkOther({ auth, permission, ids });
export const requireAccess = async (request) => {
  await checkAccess({ ids: request.ids, auth: request.auth, permission: request.permission });
};
"""

APP = """import express from 'express';
import { requireAccess, Permission } from './access';
const app = express();
const check = (p) => requireAccess({ auth: 1, permission: p, ids: [] });
app.get('/album', async (req, res) => { await requireAccess({ auth: 1, permission: Permission.AlbumRead, ids: [req.query.id] }); res.json({}); });
app.get('/asset', async (req, res) => { await requireAccess({ auth: 1, permission: Permission.AssetRead, ids: [] }); res.json({}); });
app.get('/view', async (req, res) => { await requireAccess({ auth: 1, permission: Permission.AssetView, ids: [] }); res.json({}); });
app.get('/tag', async (req, res) => { await check(Permission.TagRead); res.json({}); });
app.get('/twice', async (req, res) => { await check(Permission.AlbumRead); await check(Permission.TagRead); res.json({}); });
app.get('/other', async (req, res) => { await requireAccess({ auth: 1, permission: 'nope', ids: [] }); res.json({}); });
app.get('/unknown', async (req, res) => { await requireAccess({ auth: 1, permission: req.query.p, ids: [] }); res.json({}); });
app.listen(3000);
"""


def test_switch_follows_the_cases_the_passed_value_selects():
    files = {"package.json": json.dumps({"name": "app", "main": "src/app.ts",
                                         "dependencies": {"express": "4", "kysely": "0.27", "pg": "8"}}),
             "src/app.ts": APP, "src/access.ts": ACCESS}
    flow = scan_snapshot(SourceSnapshot("acme/x", "https://github.com/acme/x", "a" * 40, None, files), "s")["code_flow.json"]
    got = {}
    for edge in flow["edges"]:
        if edge["kind"] == "database_access" and edge.get("entry_api"):
            table = edge["database"]["tables"][0]["name"]
            got.setdefault(edge["entry_api"]["path"], set()).add((table, bool(edge.get("conditional_call"))))
    assert got == {
        "/album": {("album", False)},
        "/asset": {("asset", False), ("tag", False)},           # falls through into TagRead
        "/view": {("asset", False), ("tag", False)},            # empty AssetView case falls into AssetRead
        "/tag": {("tag", False)},
        "/twice": {("album", False), ("tag", False)},           # one helper, two values: neither hides the other
        "/other": {("fallback", False)},                        # no case matches: default
        "/unknown": {("album", True), ("asset", True), ("tag", True), ("fallback", True)},
    }


REWRITES = """import { Kysely, PostgresDialect } from 'kysely';
import { Pool } from 'pg';
export const db = new Kysely<any>({ dialect: new PostgresDialect({ pool: new Pool({ host: 'db', database: 'app' }) }) });
export const g = (kind) => { kind = kind.toLowerCase(); switch (kind) { case 'a': return db.selectFrom('ga').select('id').execute(); case 'A': return db.selectFrom('gA').select('id').execute(); } };
export const h = (kind) => { let k = 'a'; if (kind) k = 'b'; switch (k) { case 'a': return db.selectFrom('ha').select('id').execute(); case 'b': return db.selectFrom('hb').select('id').execute(); } };
export const i = (kind) => { let k = 'a'; k = kind; switch (k) { case 'a': return db.selectFrom('ia').select('id').execute(); case 'b': return db.selectFrom('ib').select('id').execute(); } };
export const k2 = (kind) => { kind += 'x'; switch (kind) { case 'a': return db.selectFrom('ka').select('id').execute(); case 'ax': return db.selectFrom('kax').select('id').execute(); } };
export const mut = (o) => { o.kind = 'b'; switch (o.kind) { case 'a': return db.selectFrom('mta').select('id').execute(); case 'b': return db.selectFrom('mtb').select('id').execute(); } };
let mode = 'r';
export const setMode = (m) => { mode = m; };
export const run = () => { switch (mode) { case 'r': return db.selectFrom('mr').select('id').execute(); case 'w': return db.selectFrom('mw').select('id').execute(); } };
export const sp = (a, kind) => { switch (kind) { case 'a': return db.selectFrom('spa').select('id').execute(); case 'b': return db.selectFrom('spb').select('id').execute(); } };
export const ok = (kind) => { const k = kind; switch (k) { case 'a': return db.selectFrom('oka').select('id').execute(); case 'b': return db.selectFrom('okb').select('id').execute(); } };
"""

REWRITE_APP = """import express from 'express';
import { g, h, i, k2, mut, setMode, run, ok, sp } from './lib';
const app = express();
app.get('/g', async (req, res) => { await g('A'); res.json({}); });
app.get('/h', async (req, res) => { await h(1); res.json({}); });
app.get('/i', async (req, res) => { await i('b'); res.json({}); });
app.get('/k2', async (req, res) => { await k2('a'); res.json({}); });
app.get('/mut', async (req, res) => { await mut({ kind: 'a' }); res.json({}); });
app.post('/mode', async (req, res) => { setMode(req.body.m); await run(); res.json({}); });
app.get('/ok', async (req, res) => { await ok('a'); res.json({}); });
app.get('/spread', async (req, res) => { await sp(...req.body.xs, 'b'); res.json({}); });
app.get('/spread-known', async (req, res) => { const pre = ['x']; await sp(...pre, 'b'); res.json({}); });
app.listen(3000);
"""


def test_switch_on_a_rewritten_or_outer_binding_keeps_every_case():
    # the evaluator keeps a binding's first value: a parameter or const the function rewrites (=, +=, ++, x.k =), a let,
    # or a module variable another function sets is not decided; every case stays, conditional
    files = {"package.json": json.dumps({"name": "app", "main": "src/app.ts",
                                         "dependencies": {"express": "4", "kysely": "0.27", "pg": "8"}}),
             "src/app.ts": REWRITE_APP, "src/lib.ts": REWRITES}
    flow = scan_snapshot(SourceSnapshot("acme/x", "https://github.com/acme/x", "a" * 40, None, files), "s")["code_flow.json"]
    got = {}
    for edge in flow["edges"]:
        if edge["kind"] == "database_access" and edge.get("entry_api"):
            got.setdefault(edge["entry_api"]["path"], set()).add(
                (edge["database"]["tables"][0]["name"], bool(edge.get("conditional_call"))))
    assert got == {
        "/g": {("ga", True), ("gA", True)},
        "/h": {("ha", True), ("hb", True)},
        "/i": {("ia", True), ("ib", True)},
        "/k2": {("ka", True), ("kax", True)},
        "/mut": {("mta", True), ("mtb", True)},
        "/mode": {("mr", True), ("mw", True)},
        "/ok": {("oka", False)},                                # a const copy of the parameter is still decided
        "/spread": {("spa", True), ("spb", True)},              # after an unknown spread no argument has a known position
        "/spread-known": {("spb", False)},                      # a known array spreads into its items
    }
