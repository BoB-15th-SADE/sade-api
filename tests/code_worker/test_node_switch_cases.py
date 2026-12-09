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
