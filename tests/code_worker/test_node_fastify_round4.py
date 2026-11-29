"""Fourth report on the real Fastify 5 + zod 4 monorepo: .pick() / .extend() on a namespace import member, zod 4
z.iso.*, one issue per route wrapper / datasource instead of one per API / edge, and the session loaders the route
wrapper calls for the endpoint's `auth` value reaching the flows of exactly the APIs with that value."""

import re

from .test_node_fastify_real import FILES as REAL

from sade_code_worker.analysis.sensitive.validation import validate, validate_flow
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

FILES = dict(REAL)
FILES["packages/contracts/src/auth.ts"] = (
    "import { z } from 'zod';\n"
    "export const RequestCodeBody = z.object({ email: z.email(), name: z.string() });\n"
    "export const VerifyCodeBody = z.object({ email: z.email(), code: z.string().length(6) }).strict();\n"
    "export const NewsUpsertBody = z.object({ title: z.string(), body: z.string() }).superRefine((v, ctx) => {});\n"
    "export const DateTime = z.iso.datetime({ offset: true });\nexport const Day = z.iso.date();\n"
    "export const Stamp = z.object({ createdAt: DateTime, day: Day });\n")
FILES["packages/contracts/src/index.ts"] += "export * from './auth';\n"
FILES["packages/contracts/src/endpoints.ts"] = REAL["packages/contracts/src/endpoints.ts"].replace(
    "import * as news from './news';\n", "import * as news from './news';\nimport * as auth from './auth';\n").replace(
    "} as const;",
    "  'admin.requestCode': def({ method: 'POST', path: '/api/admin/code', auth: 'none', "
    "body: auth.RequestCodeBody.pick({ email: true }), response: auth.Stamp }),\n"
    "  'admin.verifyCode': def({ method: 'POST', path: '/api/admin/verify', auth: 'none', "
    "body: auth.VerifyCodeBody.pick({ email: true, code: true }), response: common.Ok }),\n"
    "  'admin.news.get': def({ method: 'GET', path: '/api/admin/news/:id', auth: 'admin', "
    "response: auth.NewsUpsertBody.extend({ id: z.string() }) }),\n"
    "} as const;")
FILES["apps/api/src/db/schema.ts"] = REAL["apps/api/src/db/schema.ts"] + (
    "export const users = pgTable('users', { id: text('id') });\nexport const admins = pgTable('admins', { id: text('id') });\n")
FILES["apps/api/src/plugins/session.ts"] = (
    "import type { Deps } from '../deps';\nimport { users, admins } from '../db/schema';\n"
    "export async function loadUser(req: unknown, deps: Deps) { return deps.db.select().from(users); }\n"
    "export async function loadAdmin(req: unknown, deps: Deps) { await deps.kv.get('session');\n"
    "  return deps.db.select().from(admins); }\n")
FILES["apps/api/src/lib/route.ts"] = REAL["apps/api/src/lib/route.ts"].replace(
    "import type { Deps } from '../deps';\n",
    "import type { Deps } from '../deps';\nimport { loadUser, loadAdmin } from '../plugins/session';\n").replace(
    "      handler: async (req, reply) => handler({ query: req.query, params: req.params, body: req.body, reply }) });\n",
    "      handler: async (req, reply) => {\n"
    "        let actor = null;\n"
    "        if (e.auth === 'admin') actor = await loadAdmin(req, deps);\n"
    "        else if (e.auth === 'user') actor = await loadUser(req, deps);\n"
    "        return handler({ query: req.query, params: req.params, body: req.body, reply, actor });\n      } });\n")
FILES["apps/api/src/modules/news/routes.ts"] = REAL["apps/api/src/modules/news/routes.ts"].replace(
    "  route('files.raw'", "  route('admin.requestCode', async () => ({}));\n  route('admin.verifyCode', async () => ({ ok: true }));\n"
    "  route('admin.news.get', async () => ({}));\n  route('files.raw'")


def _scan(files=FILES):
    return scan_snapshot(SourceSnapshot("example/site", "https://github.com/example/site", "c" * 40, None, files), "real")


def _rows(artifacts):
    return {(api["method"], api["path"]): api for api in artifacts["code_inventory.json"]["apis"]}


def _body(api):
    return api["fields"]["request"]["body"]["content"][0]["schema"]


def _declared_response(api):
    declaration, = [item for item in api["fields"]["response_evidence"] if item["basis"] == "declared"]
    return declaration["responses"][0]["body"]["content"][0]["schema"]


def test_pick_and_extend_on_a_namespace_member_and_zod_iso_strings():
    artifacts = _scan()
    rows = _rows(artifacts)
    assert set(_body(rows[("POST", "/api/admin/code")])["properties"]) == {"email"}
    assert set(_body(rows[("POST", "/api/admin/verify")])["properties"]) == {"email", "code"}
    assert set(_declared_response(rows[("GET", "/api/admin/news/{id}")])["properties"]) == {"title", "body", "id"}
    stamp = _declared_response(rows[("POST", "/api/admin/code")])["properties"]
    assert stamp["createdAt"] == {"type": "string", "format": "date-time"}
    assert stamp["day"] == {"type": "string", "format": "date"}
    validate("inventory", artifacts["code_inventory.json"])
    validate_flow(artifacts["code_flow.json"], [])


def test_one_issue_per_wrapper_and_per_datasource():
    files = dict(FILES)
    path = "apps/api/src/lib/route.ts"
    files[path] = files[path].replace("RAW_RESPONSE.has(kindOf(e.response))",
                                      "process.env.WIRE_SCHEMA === 'disabled'")
    artifacts = _scan(files)
    issues = artifacts["code_inventory.json"]["scan"]["issues"]
    assumed = [issue for issue in issues if "WIRE_SCHEMA" in issue["detail"]]
    assert len(assumed) == 1
    assert f"applies to {len(artifacts['code_inventory.json']['apis'])} APIs" in assumed[0]["detail"]
    assert not any(re.search(r"\.ts:\d+: .*WIRE_SCHEMA", issue["detail"]) and issue is not assumed[0] for issue in issues)
    flow = artifacts["code_flow.json"]
    # code_flow contract: every destination-less edge keeps its own issue at /edges/{index}; the datasource issue
    # says once why (with the count)
    at = {issue["at"] for issue in flow["scan"]["issues"]}
    assert all(f"/edges/{index}" in at for index, edge in enumerate(flow["edges"]) if edge["to"] is None)
    datasource = [issue for issue in flow["scan"]["issues"] if issue["code"] == "DATABASE_UNRESOLVED"]
    unresolved = [edge for edge in flow["edges"] if edge["kind"] == "database_access" and edge["to"] is None]
    counts = [int(re.search(r"\((\d+) database_access edge", issue["detail"]).group(1)) for issue in datasource]
    assert sum(counts) == len(unresolved) > 0
    assert flow["scan"]["status"] == "partial"


def test_the_session_loader_the_wrapper_calls_for_the_auth_value_reaches_only_those_apis():
    flow = _scan()["code_flow.json"]
    tables = {}
    for edge in flow["edges"]:
        if edge["kind"] == "database_access" and edge.get("entry_api"):
            for table in edge["database"]["tables"] or []:
                tables.setdefault(table["name"], set()).add(edge["entry_api"]["path"])
    assert tables["admins"] == {"/api/admin/news/{id}"}
    assert tables["users"] == {"/api/files/{id}"}
    assert "/api/news" not in tables["admins"] | tables["users"]
    orphans = [issue for issue in flow["scan"]["issues"] if issue["code"] == "ENTRY_API_UNRESOLVED"]
    assert not any("plugins/session.ts" in issue["detail"] for issue in orphans)


def test_zod_lazy_preprocess_and_pipe_take_the_schema_argument():
    files = dict(FILES)
    files["packages/contracts/src/auth.ts"] = FILES["packages/contracts/src/auth.ts"] + (
        "const nullIfBlank = (v: unknown) => (typeof v === 'string' && !v.trim() ? null : v);\n"
        "export const Seo = z.object({ title: z.preprocess(nullIfBlank, z.string().max(120).nullable()),\n"
        "  ogImageUrl: z.preprocess(nullIfBlank, z.url({ protocol: /^https?$/ }).max(500).nullable()),\n"
        "  upstreamKey: z.lazy(() => UpstreamKeyRef).nullable(), parent: z.lazy(() => { return Node; }),\n"
        "  piped: z.pipe(z.string(), z.transform((v) => v.length)) });\n"
        "export const UpstreamKeyRef = z.object({ id: z.string(), label: z.string() });\n"
        "export const Node: z.ZodType = z.object({ name: z.string(), child: z.lazy(() => Node).optional() });\n")
    files["packages/contracts/src/endpoints.ts"] = FILES["packages/contracts/src/endpoints.ts"].replace(
        "response: auth.NewsUpsertBody.extend({ id: z.string() }) }),",
        "response: auth.Seo }),")
    artifacts = scan_snapshot(SourceSnapshot("example/site", "https://github.com/example/site", "c" * 40, None, files),
                              "real")
    seo = _declared_response(_rows(artifacts)[("GET", "/api/admin/news/{id}")])["properties"]
    assert seo["title"] == {"type": ["string", "null"]}
    assert seo["ogImageUrl"] == {"type": ["string", "null"], "format": "uri"}
    assert set(seo["upstreamKey"]["properties"]) == {"id", "label"} and "null" in seo["upstreamKey"]["type"]
    assert seo["parent"]["properties"]["name"] == {"type": "string"}      # a self reference ends, it does not loop
    assert seo["piped"] == {"type": "string"}
    validate("inventory", artifacts["code_inventory.json"])


def test_a_namespace_member_with_a_method_after_it_keeps_its_own_field_names():
    files = dict(FILES)
    files["packages/contracts/src/eval-api.ts"] = (
        "import { z } from 'zod';\nimport { DateTime } from './auth';\n"
        "export const EvalState = z.object({\n  status: z.enum(['pending', 'approved']),\n  company: z.string(),\n"
        "  appliedAt: DateTime,\n  rejectReason: z.string().nullable(),\n"
        "  /** 승인 뒤 키를 이미 만들었으면 true. false면 처음 복사할 때 만든다(eval.revealKey) */\n"
        "  keyIssued: z.boolean(),\n});\nexport type EvalState = z.infer<typeof EvalState>;\n")
    files["packages/contracts/src/endpoints.ts"] = FILES["packages/contracts/src/endpoints.ts"].replace(
        "import * as auth from './auth';\n", "import * as auth from './auth';\nimport * as evalApi from './eval-api';\n").replace(
        "response: auth.NewsUpsertBody.extend({ id: z.string() }) }),",
        "response: z.object({ state: evalApi.EvalState.nullable(), plain: evalApi.EvalState, "
        "stamp: auth.Stamp.optional() }) }),")
    artifacts = scan_snapshot(SourceSnapshot("example/site", "https://github.com/example/site", "c" * 40, None, files),
                              "real")
    body = _declared_response(_rows(artifacts)[("GET", "/api/admin/news/{id}")])["properties"]
    names = {"status", "company", "appliedAt", "rejectReason", "keyIssued"}
    assert set(body["state"]["properties"]) == names and "null" in body["state"]["type"]
    assert set(body["plain"]["properties"]) == names
    assert set(body["stamp"]["properties"]) == {"createdAt", "day"}
    assert body["state"]["properties"]["appliedAt"] == {"type": "string", "format": "date-time"}
    validate("inventory", artifacts["code_inventory.json"])
