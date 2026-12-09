"""Calls on what a query gave back (rows.map, entity.tags.push, row.path.toUpperCase) and query-builder steps are not
database accesses: one edge per query, its operation and table from the query itself."""

import json

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot


def _edges(name, dependencies, files):
    package = json.dumps({"name": name, "main": "src/app.ts", "dependencies": {"express": "4", **dependencies}})
    flow = scan_snapshot(SourceSnapshot("acme/shop", "https://github.com/acme/shop", "a" * 40, None,
                                        {"package.json": package, **files}), "scan-1")["code_flow.json"]
    found = {}
    for edge in flow["edges"]:
        if edge["kind"] == "database_access" and "entry_api" in edge:
            database = edge["database"]
            found.setdefault(edge["entry_api"]["path"], []).append(
                (database["operation"], [table["name"] for table in database["tables"] or []]))
    return {path: sorted(items, key=repr) for path, items in found.items()}


def test_typeorm_query_builder_and_entity_arrays():
    edges = _edges("articles", {"typeorm": "0.3", "pg": "8"}, {
        "src/article.entity.ts": """import { Column, Entity, PrimaryGeneratedColumn } from 'typeorm';
@Entity('article')
export class Article {
  @PrimaryGeneratedColumn() id: number;
  @Column('simple-array') tags: string[];
}
""",
        "src/app.ts": """import express from 'express';
import { DataSource } from 'typeorm';
import { Article } from './article.entity';
const ds = new DataSource({ type: 'postgres', host: 'db', database: 'app', entities: [Article] });
const repo = ds.getRepository(Article);
const app = express();
app.get('/articles', async (req, res) => {
  res.json(await repo.createQueryBuilder('article').where('1 = 1').getMany());
});
app.get('/articles/:id/tags', async (req, res) => {
  const article = await repo.findOne({ where: { id: Number(req.params.id) } });
  article.tags.push('seen');
  res.json(article.tags);
});
app.delete('/articles/:id', async (req, res) => {
  const qb = repo.createQueryBuilder().delete().from(Article);
  res.json(await qb.where('id = :id', { id: req.params.id }).execute());
});
app.listen(3000);
""",
    })
    assert edges == {"/articles": [("read", ["article"])], "/articles/{id}/tags": [("read", ["article"])],
                     "/articles/{id}": [("write", ["article"])]}


def test_prisma_result_values_and_namespace_are_not_models():
    edges = _edges("accounts", {"@prisma/client": "5"}, {
        "src/app.ts": """import express from 'express';
import { PrismaClient, Prisma } from '@prisma/client';
const prisma = new PrismaClient();
const app = express();
app.get('/then', (req, res) => {
  prisma.account.findMany().then((rows) => rows.map((r) => r.id)).then((ids) => res.json(ids));
});
app.get('/chain', async (req, res) => {
  const rows = await prisma.account.findMany();
  res.json(rows.map((r) => r.id).filter((id) => id));
});
app.get('/raw', async (req, res) => {
  const rows = await prisma.$queryRaw(Prisma.sql`SELECT id FROM "Account" WHERE id IN (${Prisma.join(['a'])})`);
  res.json(rows.reduce((n) => n + 1, 0));
});
app.get('/relation', async (req, res) => {
  const user = await prisma.user.findUnique({ where: { id: 'x' }, include: { accounts: true } });
  res.json(user.accounts.sort((a, b) => a.id.localeCompare(b.id)));
});
app.post('/users', async (req, res) => { res.json(await prisma.user.create({ data: { id: 'y' } })); });
app.listen(3000);
""",
    })
    assert edges == {"/then": [("read", ["account"])], "/chain": [("read", ["account"])], "/raw": [("read", [])],
                     "/relation": [("read", ["user"])], "/users": [("write", ["user"])]}


def test_kysely_calls_after_the_query_ran_are_not_queries():
    edges = _edges("assets", {"kysely": "0.27", "pg": "8"}, {
        "src/ext.ts": "export function extension(path: string) {\n  return path.toLowerCase();\n}\n",
        "src/app.ts": """import express from 'express';
import { Kysely, PostgresDialect } from 'kysely';
import { Pool } from 'pg';
import { extension } from './ext';
const db = new Kysely<any>({ dialect: new PostgresDialect({ pool: new Pool({ host: 'db', database: 'app' }) }) });
const app = express();
app.get('/assets/:id/ext', async (req, res) => {
  const row = await db.selectFrom('asset').select(['originalPath']).where('id', '=', req.params.id).executeTakeFirstOrThrow();
  res.json({ ext: extension(row.originalPath), upper: row.originalPath.toUpperCase() });
});
app.listen(3000);
""",
    })
    assert edges == {"/assets/{id}/ext": [("read", ["asset"])]}
