"""The shapes of the real Fastify 5 + zod 4 monorepo (third report): zod value / type of the same name,
.extend(), a generic page helper, z.literal, a response filter on zod internals, an `as` cast on the endpoint
table, and deps built through dynamic imports and reassigned lets — reached through TypeScript type annotations."""

import json

from sade_code_worker.analysis.sensitive.validation import validate, validate_flow
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

FILES = {
    "package.json": json.dumps({"name": "site", "private": True}),
    "pnpm-workspace.yaml": "packages:\n  - apps/*\n  - packages/*\n",
    "packages/contracts/package.json": json.dumps({"name": "@acme/contracts", "main": "./src/index.ts",
                                                   "types": "./src/index.ts", "dependencies": {"zod": "^4.6.7"}}),
    "packages/contracts/src/index.ts": "export * from './common';\nexport * from './news';\nexport * from './endpoints';\n",
    "packages/contracts/src/common.ts": (
        "import { z } from 'zod';\n"
        "export const PageQuery = z.object({ page: z.coerce.number().int().min(1).default(1),\n"
        "  pageSize: z.coerce.number().int().min(1).max(100).default(20) });\n"
        "export type PageQuery = z.infer<typeof PageQuery>;\n"
        "export const pageOf = <T extends z.ZodType>(item: T) => z.object({ items: z.array(item), page: z.number().int(),\n"
        "  pageSize: z.number().int(), total: z.number().int() });\n"
        "export const Ok = z.object({ ok: z.literal(true) });\nexport type Ok = z.infer<typeof Ok>;\n"),
    "packages/contracts/src/news.ts": (
        "import { z } from 'zod';\nimport { PageQuery, pageOf } from './common';\n"
        "export const NewsCategory = z.enum(['notice', 'press']);\n"
        "export const NewsSummary = z.object({ slug: z.string(), title: z.string(), category: NewsCategory });\n"
        "export type NewsSummary = z.infer<typeof NewsSummary>;\n"
        "export const NewsListQuery = PageQuery.extend({ category: NewsCategory.optional() });\n"
        "export const NewsListResponse = pageOf(NewsSummary).extend({ featured: NewsSummary.nullable() });\n"
        "export const ContactBody = z.object({ name: z.string().min(1), email: z.email(), phone: z.string().optional() });\n"),
    "packages/contracts/src/endpoints.ts": (
        "import { z } from 'zod';\nimport * as common from './common';\nimport * as news from './news';\n"
        "type Endpoint = { method: string; path: string; auth: string };\n"
        "const def = <const E extends Endpoint>(e: E) => e;\n"
        "export const endpoints = {\n"
        "  'news.list': def({ method: 'GET', path: '/api/news', auth: 'none', query: news.NewsListQuery, response: news.NewsListResponse }),\n"
        "  'news.get': def({ method: 'GET', path: '/api/news/:slug', auth: 'none', response: news.NewsSummary }),\n"
        "  'contact.send': def({ method: 'POST', path: '/api/contact', auth: 'none', body: news.ContactBody, response: common.Ok }),\n"
        "  'files.raw': def({ method: 'GET', path: '/api/files/:id', auth: 'user', response: z.string() }),\n"
        "} as const;\nexport type EndpointName = keyof typeof endpoints;\n"),
    "apps/api/package.json": json.dumps({"name": "@acme/api", "dependencies": {
        "fastify": "^5.0.0", "fastify-type-provider-zod": "^5.0.0", "@acme/contracts": "workspace:*",
        "drizzle-orm": "^0.44.0", "postgres": "^3.4.0", "ioredis": "^5.4.0", "zod": "^4.6.7"}}),
    "apps/api/src/lib/route.ts": (
        "import type { FastifyInstance } from 'fastify';\nimport type { ZodTypeProvider } from 'fastify-type-provider-zod';\n"
        "import { z } from 'zod';\nimport { endpoints, type EndpointName } from '@acme/contracts';\nimport type { Deps } from '../deps';\n"
        "const RAW_RESPONSE = new Set(['never', 'string', 'unknown']);\n"
        "const kindOf = (s: z.ZodType) => (s as unknown as { _zod: { def: { type: string } } })._zod.def.type;\n"
        "export function router(app: FastifyInstance, deps: Deps) {\n  const typed = app.withTypeProvider<ZodTypeProvider>();\n"
        "  return function route<N extends EndpointName>(name: N, handler: (ctx: any) => Promise<unknown>) {\n"
        "    const e = endpoints[name] as (typeof endpoints)[EndpointName];\n"
        "    const response = RAW_RESPONSE.has(kindOf(e.response)) ? undefined : name.startsWith('v1.') ? { 200: e.response, 202: e.response } : { 200: e.response };\n"
        "    typed.route({ method: e.method, url: e.path,\n"
        "      schema: { ...('params' in e && e.params ? { params: e.params } : {}), ...('query' in e && e.query ? { querystring: e.query } : {}),\n"
        "        ...('body' in e && e.body && !('multipart' in e && e.multipart) ? { body: e.body } : {}), ...(response ? { response } : {}) },\n"
        "      handler: async (req, reply) => handler({ query: req.query, params: req.params, body: req.body, reply }) });\n  };\n}\n"),
    "apps/api/src/db/schema.ts": ("import { pgTable, text } from 'drizzle-orm/pg-core';\n"
                                  "export const news = pgTable('news', { slug: text('slug'), title: text('title') });\n"
                                  "export const contacts = pgTable('contacts', { email: text('email'), name: text('name') });\n"),
    "apps/api/src/db/client.ts": (
        "import type { PgDatabase, PgQueryResultHKT } from 'drizzle-orm/pg-core';\nimport * as schema from './schema';\n"
        "export type Db = PgDatabase<PgQueryResultHKT, typeof schema>;\n"
        "export async function openDb(opts: { url: string }) {\n"
        "  const { default: postgres } = await import('postgres');\n  const { drizzle } = await import('drizzle-orm/postgres-js');\n"
        "  const client = postgres(opts.url, { max: 10 });\n  const db = drizzle(client, { schema });\n"
        "  return { db: db as unknown as Db, close: () => client.end() };\n}\n"),
    "apps/api/src/integrations/kv.ts": ("import Redis from 'ioredis';\nexport type Kv = Redis;\n"
                                        "export function openKv(url: string): Kv { return new Redis(url); }\n"),
    "apps/api/src/deps.ts": (
        "import type { Db } from './db/client';\nimport { openDb } from './db/client';\nimport type { Kv } from './integrations/kv';\n"
        "import { openKv } from './integrations/kv';\n"
        "export interface Deps { config: unknown; db: Db; kv: Kv }\n"
        "export async function createDeps(config: any, overrides: Partial<Deps> = {}): Promise<Deps> {\n"
        "  const dbHandle = overrides.db ? null : await openDb({ url: config.DATABASE_URL });\n"
        "  return { config, db: overrides.db ?? dbHandle!.db, kv: overrides.kv ?? openKv(config.REDIS_URL) };\n}\n"),
    "apps/api/src/modules/news/routes.ts": (
        "import type { FastifyInstance } from 'fastify';\nimport type { Deps } from '../../deps';\nimport { router } from '../../lib/route';\n"
        "import { news, contacts } from '../../db/schema';\n"
        "export async function newsRoutes(app: FastifyInstance, deps: Deps) {\n  const route = router(app, deps);\n"
        "  route('news.list', async ({ query }) => deps.db.select().from(news));\n"
        "  route('news.get', async ({ params }) => { await deps.kv.get(params.slug); return deps.db.select().from(news); });\n"
        "  route('contact.send', async ({ body }) => { await deps.db.insert(contacts).values({ email: body.email, name: body.name });\n"
        "    return { ok: true }; });\n"
        "  route('files.raw', async () => 'raw');\n}\n"),
    "apps/api/src/app.ts": ("import Fastify from 'fastify';\nimport type { Deps } from './deps';\nimport { newsRoutes } from './modules/news/routes';\n"
                            "export async function buildApp(deps: Deps) {\n  const app = Fastify();\n  await newsRoutes(app, deps);\n  return app;\n}\n"),
    "apps/api/src/server.ts": (
        "import { buildApp } from './app';\nimport { createDeps, type Deps } from './deps';\n"
        "async function start(): Promise<void> {\n  let d: Deps | undefined;\n  try {\n    d = await createDeps(process.env);\n"
        "    const a = await buildApp(d);\n    await a.listen({ port: 3000 });\n  } catch (err) {\n    process.exit(1);\n  }\n}\nvoid start();\n"),
}


def _scan():
    return scan_snapshot(SourceSnapshot("example/site", "https://github.com/example/site", "c" * 40, None, FILES), "real")


def _rows(artifacts):
    return {(api["method"], api["path"]): api for api in artifacts["code_inventory.json"]["apis"]}


def test_zod_v4_query_body_and_response_fields():
    artifacts = _scan()
    rows = _rows(artifacts)
    listing = rows[("GET", "/api/news")]["fields"]
    assert {p["name"] for p in listing["request"]["parameters"]} == {"page", "pageSize", "category"}
    declaration, = [item for item in listing["response_evidence"] if item["basis"] == "declared"]
    body = declaration["responses"][0]["body"]["content"][0]["schema"]
    assert {"items", "page", "pageSize", "total", "featured"} <= set(body["properties"])
    contact = rows[("POST", "/api/contact")]["fields"]
    assert {"name", "email", "phone"} == set(contact["request"]["body"]["content"][0]["schema"]["properties"])
    assert contact["responses"][0]["body"]["content"][0]["schema"]["properties"]["ok"]["type"] == "boolean"
    validate("inventory", artifacts["code_inventory.json"])
    validate_flow(artifacts["code_flow.json"], [])


def test_a_response_filter_distinguishes_registered_and_unmodelled_schemas():
    artifacts = _scan()
    assert not any("kindOf" in issue["detail"] for issue in artifacts["code_inventory.json"]["scan"]["issues"])
    raw = _rows(artifacts)[("GET", "/api/files/{id}")]["fields"]
    assert all(item["basis"] == "handler" for item in raw["response_evidence"])
    assert raw["responses"][0]["body"]["content"][0]["schema"]["type"] == "string"

    files = dict(FILES)
    path = "apps/api/src/lib/route.ts"
    files[path] = files[path].replace("RAW_RESPONSE.has(kindOf(e.response))",
                                      "process.env.WIRE_SCHEMA === 'disabled'")
    artifacts = scan_snapshot(SourceSnapshot("example/site", "https://github.com/example/site", "c" * 40, None, files),
                              "real")
    issues = artifacts["code_inventory.json"]["scan"]["issues"]
    index = list(_rows(artifacts)).index(("GET", "/api/news"))
    listing = _rows(artifacts)[("GET", "/api/news")]["fields"]
    assert any(issue["at"].startswith(f"/apis/{index}/fields/responses") and "WIRE_SCHEMA" in issue["detail"] for issue in issues)
    assert any(item["basis"] == "conditional" for item in listing["response_evidence"])
    assert not any(item["basis"] == "declared" for item in listing["response_evidence"])


def test_typed_deps_reach_drizzle_and_redis_from_each_api():
    artifacts = _scan()
    flow = artifacts["code_flow.json"]
    database = [edge for edge in flow["edges"] if edge["kind"] == "database_access"]
    reached = {(edge.get("entry_api") or {}).get("path") for edge in database}
    assert {"/api/news", "/api/news/{slug}", "/api/contact"} <= reached
    drizzle = [edge for edge in database if edge["database"]["repository_call"]["type_name"] == "drizzle"]
    assert {table["name"] for edge in drizzle for table in edge["database"]["tables"] or []} >= {"news", "contacts"}
    redis = [edge for edge in database if edge["database"]["repository_call"]["type_name"] == "redis"]
    assert any((edge.get("entry_api") or {}).get("path") == "/api/news/{slug}" for edge in redis)
    taint = _rows(artifacts)[("POST", "/api/contact")]["code"]["privacy_taint"]
    # a bare `name` counts only inside a person type; the inline zod body keeps no type name, so only email
    assert ("email", "database") in {(f["source"]["field"], f["sink"]["kind"]) for f in taint["findings"]}
