import json

from tests.code_worker.test_next_app_router import package, scan


def test_next_inline_json_fields_require_an_awaited_request_body():
    [row] = scan({"package.json": package("web"), "app/inquiries/route.ts": """
export async function POST(req: Request) {
  const email = (await req.json()).email;
  const phone = ((await req.json()) as Record<string, unknown>)['phone'];
  req.json().then(console.log);
  (await fetch('/other')).status;
  (await req.json())[dynamicKey];
  { const req = new Response('{}'); (await req.json()).other; }
  return Response.json({ok: true});
}"""})["code_inventory.json"]["apis"]
    schema = row["fields"]["request"]["body"]["content"][0]["schema"]
    assert set(schema.get("properties", {})) == {"email", "phone"}


def test_next_authorization_header_compared_with_a_string():
    header = "req.headers.get('Authorization')"
    cases = {
        "token": (f"!token || {header} !== 'Bearer ' + token", True),
        "reverse": (f"`Bearer ${{token}}` !== {header}", True),
        "nullable": (f"{header} !== req.headers.get('x-token')", False),
        "conditional": (f"debug && {header} !== 'token'", False),
        "unrelated": ("req.headers.get('x-name') !== 'staff'", False),
        "fallback": (f"({header} || 'public') !== 'public'", False),
    }
    files = {"package.json": package("web")}
    for name, (condition, _) in cases.items():
        files[f"app/{name}/route.ts"] = (
            "export function GET(req) { const token = process.env.QA_TOKEN;"
            f"if ({condition}) return new Response(null, {{status: 401}});"
            "return Response.json({ok: true}); }")
    rows = scan(files)["code_inventory.json"]["apis"]
    required = {row["path"] for row in rows if row["code"]["auth_evidence"]["mode"] == "required"}
    assert required == {"/" + name for name, (_, mandatory) in cases.items() if mandatory}


def test_next_request_type_comes_from_a_rejecting_input_guard():
    cases = {
        "guard": ("", "typeof value !== 'string' || !value.includes('@')", 400, "string"),
        "conditional": ("", "flag && typeof value !== 'string'", 400, None),
        "fallback": ("if (preview) return Response.json({});", "typeof value !== 'string'", 422, None),
        "accepts": ("", "typeof value !== 'string'", 200, None),
    }
    files = {"package.json": package("web")}
    for name, (prefix, condition, status, _) in cases.items():
        files[f"app/{name}/route.ts"] = (
            "export async function POST(req){ const value=(await req.json()).email;"
            f"{prefix} if ({condition}) return Response.json({{}}, {{status:{status}}});"
            "return Response.json({ok:true}); }")
    rows = scan(files)["code_inventory.json"]["apis"]
    actual = {row["path"]: row["fields"]["request"]["body"]["content"][0]["schema"]["properties"]["email"].get("type")
              for row in rows}
    assert actual == {"/" + name: expected for name, (*_, expected) in cases.items()}


def test_next_browser_calls_are_not_service_flows_and_documents_keep_their_model():
    result = scan({
        "package.json": package("web"),
        "app/page.tsx": "'use client'; export default function View(){return fetch('https://browser.example/x')}",
        "lib/unused.ts": "export function analytics(){return fetch('https://client.example/x')}",
        "lib/storage.ts": """import mongoose from 'mongoose';
const Item = mongoose.models.Item || mongoose.model('Item', new mongoose.Schema({}));
export async function clear(id){ const doc=await Item.findById(id); await doc.deleteOne(); }
export async function create(){ await new Item({}).save(); }""",
        "app/data/route.ts": """import {clear,create} from '../../lib/storage';
export async function DELETE(){await clear('sample-id')}
export async function POST(){await create()}""",
    })
    edges = result["code_flow.json"]["edges"]
    assert "browser.example" not in json.dumps(result["code_flow.json"])
    assert "client.example" not in json.dumps(result["code_flow.json"])
    assert {(e["entry_api"]["method"], e["database"]["operation"], e["database"]["entity_type"],
             e["evidence"][0]["file"]) for e in edges if e["kind"] == "database_access"} == {
        ("DELETE", "read", "Item", "lib/storage.ts"), ("DELETE", "write", "Item", "lib/storage.ts"),
        ("POST", "write", "Item", "lib/storage.ts")}


def test_next_auth_and_request_fields_follow_source_and_preserve_uncertainty():
    result = scan({
        "package.json": package("web"),
        "app/data/route.ts": """import {getServerSession as read} from 'next-auth/next';
import {inspect, respond} from '../../lib/http';
export async function POST(req){
  const session = await read(); if (!session) return Response.json({}, {status:401});
  inspect(req); const body = await req.json(); const {title: renamed} = body;
  return respond({name:body?.name, title:renamed});
}
export async function GET(req){ const session = await read(); return Response.json({ok:true}); }
export async function PUT(req){ function auth(){return null}
  if (!auth()) return Response.json({}, {status:401}); return Response.json({ok:true}); }""",
        "lib/http.ts": """export function inspect(input){return input.headers.get('x-context')}
export function respond(data){return Response.json(data)}""",
    })
    rows = {a["method"]: a for a in result["code_inventory.json"]["apis"]}
    assert {m: a["code"]["auth_evidence"]["mode"] for m, a in rows.items()} == {
        "GET": "optional", "POST": "required", "PUT": "unknown"}
    request = rows["POST"]["fields"]["request"]
    assert set(request["body"]["content"][0]["schema"]["properties"]) == {"name", "title"}
    assert [p["name"] for p in request["parameters"]] == ["x-context"]
    assert rows["POST"]["code"]["privacy_taint"]["status"] == "partial"
    assert all(rows[method]["code"]["privacy_taint"]["status"] == "not_analyzed" for method in ("GET", "PUT"))
    assert "name" in json.dumps(rows["POST"]["fields"]["responses"])


def test_pages_captured_method_list_requires_an_actual_guard():
    rows = scan({"package.json": package("web"),
                 "pages/api/a.ts": """import {wrap} from '../../wrapper';
export default wrap(['PATCH'], (req,res)=>res.end());""",
                 "wrapper.ts": """export function wrap(verbs,fn){return (req,res)=>{
if(!verbs.includes(req.method)) return res.status(405).end(); return fn(req,res); }}""",
                 "pages/api/b.ts": """export default function handler(req,res){
if (req.method !== 'GET') return res.status(400).end(); return res.end();}""",
                 "pages/api/c.ts": """export default function handler(req,res){
if (req.method !== 'GET') return res.status(200).end(); return res.end();}""",
                 "app/a/route.ts": "export function GET(){return Response.json({ok:true})}",
                 })["code_inventory.json"]["apis"]
    assert {(a["method"], a["path"]) for a in rows} == {
        ("PATCH", "/api/a"), ("GET", "/api/b"), ("*", "/api/c"), ("GET", "/a")}


def test_next_app_json_request_values_follow_postgres_insert_bindings():
    result = scan({
        "package.json": package("web"),
        "lib/inquiries.ts": """import { Pool } from 'pg';
const pool = new Pool();
export async function save(email, title) {
  await pool.query('INSERT INTO inquiry (title, contact_email, backup_email) VALUES ($2,$1,$1)', [email, title]);
}
export async function saveTitle(title) {
  await pool.query('INSERT INTO inquiry (title) VALUES ($1)', [title]);
}
export async function saveUnknown(email) {
  await pool.query('INSERT INTO inquiry (contact_email) SELECT $1', [email]);
}""",
        "app/store/route.ts": """import {save} from '../../lib/inquiries';
export async function POST(request: Request) {
  const payload = await request.json();
  const email = payload.email;
  await save(email, 'ticket');
  return Response.json({ok: true});
}""",
        "app/validate/route.ts": """import {saveTitle} from '../../lib/inquiries';
export async function POST(request: Request) {
  const {email, title}: {email: string; title: string} = await request.json();
  if (typeof email !== 'string' || !email.includes('@')) return Response.json({}, {status: 400});
  await saveTitle(title);
  return Response.json({ok: true});
}""",
        "app/unknown/route.ts": """import {saveUnknown} from '../../lib/inquiries';
export async function POST(request: Request) {
  const {email} = await request.json();
  await saveUnknown(email);
  return Response.json({ok: true});
}""",
        "app/foreign/route.ts": """import {save} from '../../lib/inquiries';
export async function POST(request: Request) {
  const {email} = await new Response('{}').json();
  await save(email, 'ticket');
  return Response.json({ok: true});
}""",
    })
    by_route = {a["path"]: a["code"]["privacy_taint"] for a in result["code_inventory.json"]["apis"]}
    found = by_route["/store"]["findings"]
    assert {(row["source"]["field"], row["sink"]["table"], row["sink"]["column"]) for row in found} == {
        ("email", "inquiry", "contact_email"), ("email", "inquiry", "backup_email")}
    assert all(row["sink"]["file"] == "lib/inquiries.ts" and row["via"] for row in found)
    assert by_route["/validate"] == {"status": "complete", "findings": [], "unresolved": []}
    assert by_route["/unknown"]["status"] == "partial"
    assert not by_route["/unknown"]["findings"]
    assert not by_route["/foreign"]["findings"]
    assert {item["entry_api"]["path"] for item in result["code_flow.json"]["privacy_flows"]["flows"]} == {"/store"}


def test_next_middleware_auth_requires_matching_route_and_real_denial():
    rows = scan({"package.json": package("web"),
                 "app/private/[id]/route.ts": "export function GET(){return Response.json({ok:true})}",
                 "app/public/route.ts": "export function GET(){return Response.json({ok:true})}",
                 "middleware.ts": """export const config = {matcher:'/private/:path*'};
export function middleware(req){
  const token = req.headers.get('authorization');
  if(!token) return new Response(null,{status:403});
}""",
                 "app/maybe/route.ts": """import {getServerSession} from 'next-auth/next';
export async function GET(req){
 if(req.url.includes('/preview')) return Response.json({public:true});
 const s = await getServerSession(); if(!s) return new Response(null,{status:401});
 return Response.json({private:true});}""",
                 "app/payload/route.ts": """import {getServerSession} from 'next-auth/next';
export async function GET(){const s=await getServerSession();
if(!s) return Response.json({status:401}); return Response.json({});}""",
                 })["code_inventory.json"]["apis"]
    modes = {row["path"]: row["code"]["auth_evidence"]["mode"] for row in rows}
    assert modes == {"/private/{id}": "required", "/public": "anonymous", "/maybe": "unknown", "/payload": "optional"}


def test_next_schema_binding_through_wrapper_and_imported_schema():
    rows = scan({"package.json": package("web"),
                 "schema.ts": """import {z} from 'zod'; export const input=z.object({label:z.string()})""",
                 "app/direct/route.ts": """import {input} from '../../schema';
export async function POST(req){ const data=await req.json(); input.safeParse(data); return Response.json({}) }""",
                 "app/wrapped/route.ts": """import joi from 'joi'; import {wrap} from '../../wrapper';
export const POST=wrap(async req=>Response.json({ok:true}),{rule:joi.object({email:joi.string().required()})});""",
                 "wrapper.ts": """async function check(req,schema){const body=await req.json(); schema.validate(body)}
export function wrap(cb,{rule}){return async req=>{await check(req,rule);return cb(req)}}""",
                 })["code_inventory.json"]["apis"]
    properties = {a["path"]: a["fields"]["request"]["body"]["content"][0]["schema"].get("properties", {})
                  for a in rows}
    assert properties == {"/direct": {"label": {"type": "string"}}, "/wrapped": {"email": {"type": "string"}}}


def test_next_records_explicit_access_checks_with_source():
    [row] = scan({"package.json": package("web"), "app/doc/route.ts": """
import {getServerSession} from 'next-auth';
export async function PUT(req){
  const session = await getServerSession();
  if (!session?.user) return new Response(null,{status:401});
  if (session.user.role !== 'admin') return new Response(null,{status:403});
  const doc = await req.json();
  if (doc.ownerId !== session.user.id) return new Response(null,{status:403});
  return Response.json({ok:true});
}"""})["code_inventory.json"]["apis"]
    assert row["code"]["auth_evidence"]["mode"] == "required"
    assert {(x["name"], x["source"]["file"], x["source"]["line"]) for x in row["code"]["access"]} == {
        ("role_check", "app/doc/route.ts", 6), ("ownership_check", "app/doc/route.ts", 8)}


def test_next_boolean_and_throwing_auth_helpers_require_credentials():
    rows = scan({"package.json": package("web"),
                 "lib/admin.ts": """import {auth} from '@clerk/nextjs/server';
import {redirect} from 'next/navigation';
import User from './user';
export async function isAdmin(){
  try { const {userId} = await auth(); if (!userId) return false;
        const user = await User.findOne({id:userId});
        return user?.isAdmin === true || user?.role === 'admin';
  } catch (e) { return false; }
}
export async function requireAdmin(){ const admin = await isAdmin(); if (!admin) { redirect('/home'); } }
export async function loose(){
  try { const {userId} = await auth(); if (!userId) return false; return true; } catch (e) { return true; }
}
export async function signedIn(){ const {userId} = await auth(); return Boolean(userId); }""",
                 "lib/user.ts": "export default {findOne: async (q) => q};",
                 "app/a/route.ts": """import {isAdmin} from '../../lib/admin';
export async function GET(){ const ok = await isAdmin(); if (!ok) return Response.json({}, {status:403});
  return Response.json({rows:[]}); }""",
                 "app/b/route.ts": """import {requireAdmin} from '../../lib/admin';
export async function GET(){ await requireAdmin(); return Response.json({rows:[]}); }""",
                 "app/c/route.ts": """import {isAdmin} from '../../lib/admin';
export async function GET(){ isAdmin(); return Response.json({rows:[]}); }""",
                 "app/d/route.ts": """import {loose} from '../../lib/admin';
export async function GET(){ if (!(await loose())) return Response.json({}, {status:401});
  return Response.json({rows:[]}); }""",
                 "app/e/route.ts": """import {signedIn} from '../../lib/admin';
export async function GET(){ if (!(await signedIn())) return Response.json({}, {status:401});
  return Response.json({rows:[]}); }""",
                 })["code_inventory.json"]["apis"]
    by_path = {row["path"]: row["code"] for row in rows}
    assert {p: c["auth_evidence"]["mode"] for p, c in by_path.items()} == {
        "/a": "required", "/b": "required", "/c": "optional", "/d": "optional", "/e": "optional"}
    roles = {p: sorted(v for x in c["access"] if x["name"] == "role_check" for v in x.get("arguments") or [])
             for p, c in by_path.items()}
    assert roles["/a"] == ["admin"] and roles["/b"] == ["admin"]


def test_vendor_sdk_calls_become_external_flows_but_setup_does_not():
    result = scan({"package.json": package("web"),
                   "lib/stripe.ts": """import Stripe from 'stripe';
let stripe: Stripe | null = null;
if (process.env.STRIPE_KEY) stripe = new Stripe(process.env.STRIPE_KEY);
export const client = new Stripe('sk');
export { stripe };""",
                   "app/pay/route.ts": """import {client, stripe} from '../../lib/stripe';
import {lemonSqueezySetup, createCheckout} from '@lemonsqueezy/lemonsqueezy.js';
import {clerkClient} from '@clerk/nextjs/server';
export async function POST(req){
  lemonSqueezySetup({apiKey:'k'});
  const session = await client.checkout.sessions.create({mode:'payment'});
  await createCheckout('store', 'variant');
  const user = await (await clerkClient()).users.getUser('u');
  client.webhooks.constructEvent('b', 's', 'k');
  if (stripe) await stripe.customers.create({email: 'x'});
  return Response.json({id: session.id, email: user.id});
}""",
                   })
    hosts = sorted({(n["host"], e["entry_api"]["method"]) for e in result["code_flow.json"]["edges"]
                    if e["kind"] == "http_call" and e["to"]
                    for n in [result["code_flow.json"]["nodes"][e["to"]]]})
    assert hosts == [("api.clerk.com", "POST"), ("api.lemonsqueezy.com", "POST"), ("api.stripe.com", "POST")]
    calls = [e for e in result["code_flow.json"]["edges"] if e["kind"] == "http_call"]
    assert len(calls) == 4
