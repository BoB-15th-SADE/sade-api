"""Next.js route handlers (App Router route.ts, pages/api) through the whole CodeScan pipeline."""

import json

from sade_code_worker import node_sources
from sade_code_worker.analysis.sensitive.validation import validate, validate_flow
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

PACKAGE = {"name": "notes-web", "private": True, "scripts": {"dev": "next dev", "start": "next start"},
           "dependencies": {"next": "15.0.3", "react": "19.0.0", "react-dom": "19.0.0", "mongoose": "8.8.0",
                            "next-auth": "4.24.10", "zod": "3.23.8", "jose": "5.9.6"}}

APP = {
    "package.json": json.dumps(PACKAGE),
    "tsconfig.json": '{\n  // Next.js default\n  "compilerOptions": {"strict": true, "baseUrl": ".", "paths": {"@/*": ["./src/*"]},},\n}\n',
    "docker-compose.yml": ("services:\n  web:\n    build: .\n    environment:\n      MONGODB_URI: mongodb://mongo:27017/notes\n"
                           "  mongo:\n    image: mongo:7\n"),
    "src/lib/db.ts": """import mongoose from 'mongoose';

const MONGODB_URI = process.env.MONGODB_URI as string;

export async function connectDB() {
  if (!MONGODB_URI) throw new Error('MONGODB_URI is not set');
  if (mongoose.connection.readyState >= 1) return;
  await mongoose.connect(MONGODB_URI);
}
""",
    "src/models/Note.ts": """import mongoose, { Schema } from 'mongoose';

const NoteSchema = new Schema({ title: String, content: String, owner: String });

export default mongoose.models.Note || mongoose.model('Note', NoteSchema);
""",
    "src/models/User.ts": """import { Schema, model, models } from 'mongoose';

export interface IUser { name: string; email: string; password: string; phone?: string }
const UserSchema = new Schema<IUser>({ name: String, email: String, password: String, phone: String });
const User = models.User ?? model<IUser>('User', UserSchema);
export default User;
""",
    "src/lib/auth.ts": """import type { NextAuthOptions } from 'next-auth';
import CredentialsProvider from 'next-auth/providers/credentials';

export const authOptions: NextAuthOptions = {
  providers: [CredentialsProvider({ credentials: { email: {}, password: {} }, authorize: async () => null })],
  session: { strategy: 'jwt' },
};
""",
    "src/lib/admin.ts": """import { NextRequest, NextResponse } from 'next/server';
import { jwtVerify } from 'jose';

type Handler = (req: NextRequest) => Promise<Response>;

export function withAdmin(handler: Handler) {
  return async (req: NextRequest) => {
    const token = req.cookies.get('admin_token')?.value;
    if (!token) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
    await jwtVerify(token, new TextEncoder().encode(process.env.JWT_SECRET));
    return handler(req);
  };
}
""",
    "src/components/NoteList.tsx": """'use client';
import { useState } from 'react';
export default function NoteList() { const [n] = useState(0); return n; }
""",
    "src/app/page.tsx": "import NoteList from '@/components/NoteList';\nexport default function Page() { return NoteList(); }\n",
    "src/app/api/notes/route.ts": """import { NextRequest, NextResponse } from 'next/server';
import { getServerSession } from 'next-auth';
import { authOptions } from '@/lib/auth';
import { connectDB } from '@/lib/db';
import Note from '@/models/Note';

export async function GET(req: NextRequest) {
  const session = await getServerSession(authOptions);
  if (!session) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  await connectDB();
  const q = req.nextUrl.searchParams.get('q');
  const notes = await Note.find({ owner: session.user?.email, title: q });
  return NextResponse.json({ notes });
}

export async function POST(req: NextRequest) {
  const session = await getServerSession(authOptions);
  if (!session) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  const body = await req.json();
  const { title, content } = body;
  await connectDB();
  const note = await Note.create({ title, content, owner: session.user?.email });
  return NextResponse.json({ id: note._id, title: note.title }, { status: 201 });
}
""",
    "src/app/api/notes/[id]/route.ts": """import { NextResponse } from 'next/server';
import { z } from 'zod';
import { connectDB } from '@/lib/db';
import Note from '@/models/Note';

const NoteUpdate = z.object({ title: z.string().min(1), content: z.string().optional() });

export async function PATCH(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const data = NoteUpdate.parse(await req.json());
  await connectDB();
  const note = await Note.findByIdAndUpdate(id, data, { new: true });
  return NextResponse.json(note);
}

export async function DELETE(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  await connectDB();
  await Note.deleteOne({ _id: id });
  return new NextResponse(null, { status: 204 });
}
""",
    "src/app/api/(public)/signup/route.ts": """import { NextResponse } from 'next/server';
import { connectDB } from '@/lib/db';
import User from '@/models/User';

export async function POST(request: Request) {
  const { name, email, password, phone } = await request.json();
  await connectDB();
  const user = await User.create({ name, email, password, phone });
  return NextResponse.json({ id: user._id, email: user.email }, { status: 201 });
}
""",
    "src/app/api/auth/[...nextauth]/route.ts": """import NextAuth from 'next-auth';
import { authOptions } from '@/lib/auth';

const handler = NextAuth(authOptions);
export { handler as GET, handler as POST };
""",
    "src/app/api/admin/users/route.ts": """import { NextResponse } from 'next/server';
import { withAdmin } from '@/lib/admin';
import { connectDB } from '@/lib/db';
import User from '@/models/User';

export const GET = withAdmin(async () => {
  await connectDB();
  const users = await User.find({}, { name: 1, email: 1 });
  return NextResponse.json(users);
});
""",
    "src/app/api/_lib/helpers/route.ts": "export async function GET() { return Response.json({}); }\n",
    "src/app/api/search/route.ts": """import { headers, cookies } from 'next/headers';
export async function POST(req: Request) {
  const form = await req.formData();
  const file = form.get('file') as File;
  const lang = (await headers()).get('accept-language');
  const store = await cookies();
  const theme = store.get('theme')?.value;
  return Response.json({ name: file.name, lang, theme });
}
""",
}


def _scan(files):
    return scan_snapshot(SourceSnapshot("acme/notes", "https://github.com/acme/notes", "e" * 40, None, files), "scan-n")


def _apis(artifacts):
    return {(api["method"], api["path"]): api for api in artifacts["code_inventory.json"]["apis"]}


def _request(api):
    request = api["fields"]["request"]
    body = {content["media_type"]: sorted((content["schema"].get("properties") or {}))
            for content in request["body"].get("content") or []}
    return sorted((p["in"], p["name"]) for p in request["parameters"]), body


def test_app_router_routes_are_listed_with_fields_auth_and_mongoose_collections():
    artifacts = _scan(APP)
    apis = _apis(artifacts)
    assert set(apis) == {("GET", "/api/notes"), ("POST", "/api/notes"), ("PATCH", "/api/notes/{id}"),
                         ("DELETE", "/api/notes/{id}"), ("POST", "/api/signup"), ("GET", "/api/auth/{nextauth}"),
                         ("POST", "/api/auth/{nextauth}"), ("GET", "/api/admin/users"), ("POST", "/api/search")}
    notes = apis[("GET", "/api/notes")]
    assert (notes["service"]["name"], notes["code"]["framework"], notes["code"]["language"]) == ("web", "nextjs", "typescript")
    assert notes["code"]["file"] == "src/app/api/notes/route.ts"
    assert _request(notes) == ([("query", "q")], {})
    assert _request(apis[("POST", "/api/notes")]) == ([], {"application/json": ["content", "title"]})
    assert _request(apis[("PATCH", "/api/notes/{id}")]) == ([("path", "id")], {"application/json": ["content", "title"]})
    assert _request(apis[("POST", "/api/signup")]) == ([], {"application/json": ["email", "name", "password", "phone"]})
    assert _request(apis[("POST", "/api/search")]) == ([("cookie", "theme"), ("header", "accept-language")],
                                                       {"multipart/form-data": ["file"]})
    assert {r["status_code"] for r in apis[("POST", "/api/notes")]["fields"]["responses"]} == {"201", "401"}

    modes = {key: api["code"]["auth_evidence"]["mode"] for key, api in apis.items()}
    assert modes[("GET", "/api/notes")] == modes[("POST", "/api/notes")] == modes[("GET", "/api/admin/users")] == "required"
    assert modes[("POST", "/api/signup")] == modes[("PATCH", "/api/notes/{id}")] == "unknown"
    admin = apis[("GET", "/api/admin/users")]["code"]["auth_evidence"]
    assert {(c["kind"], c["file"]) for c in admin["checks"]} >= {("credential_read", "src/lib/admin.ts"), ("401", "src/lib/admin.ts")}

    flow = artifacts["code_flow.json"]
    database = [key for key, node in flow["nodes"].items() if node["kind"] == "database"]
    assert len(database) == 1
    edges = {(e["entry_api"]["method"], e["entry_api"]["path"], e["database"]["operation"],
              tuple(t["name"] for t in e["database"]["tables"] or [])) for e in flow["edges"]
             if e["kind"] == "database_access" and e.get("entry_api") and e["to"] == database[0]}
    assert edges >= {("GET", "/api/notes", "read", ("Note",)), ("POST", "/api/notes", "write", ("Note",)),
                     ("PATCH", "/api/notes/{id}", "write", ("Note",)), ("DELETE", "/api/notes/{id}", "write", ("Note",)),
                     ("POST", "/api/signup", "write", ("User",)), ("GET", "/api/admin/users", "read", ("User",))}
    assert not any(e["database"]["repository_call"]["method_name"] == "connect"
                   for e in flow["edges"] if e["kind"] == "database_access")
    assert "FRAMEWORK_UNSUPPORTED" not in [i["code"] for i in artifacts["code_inventory.json"]["scan"]["issues"]]
    validate("inventory", artifacts["code_inventory.json"])
    validate_flow(flow, [])


def test_mongodb_whose_address_is_outside_the_source_is_a_candidate_node_with_its_collections():
    files = {path: text for path, text in APP.items() if path != "docker-compose.yml"}     # MONGODB_URI only in .env
    artifacts = _scan(files)
    flow = artifacts["code_flow.json"]
    database = {key: node for key, node in flow["nodes"].items() if node["kind"] == "database"}
    assert [(node["system"], node["name"], node["host"]) for node in database.values()] == [("mongodb", None, None)]
    reached = {(e["entry_api"]["path"], e["database"]["operation"], e["database"]["tables"][0]["name"], e["resolution"])
               for e in flow["edges"] if e["kind"] == "database_access" and e["to"] in database}
    assert {("/api/signup", "write", "User", "candidate"), ("/api/notes", "read", "Note", "candidate")} <= reached
    assert "DATABASE_CANDIDATE" in [i["code"] for i in flow["scan"]["issues"]]
    validate_flow(flow, [])
    # an uploaded working folder may hold the .env Next.js loads by itself: the address is then known
    files[".env.local"] = "MONGODB_URI=mongodb://db.internal:27017/notes\n"
    flow = _scan(files)["code_flow.json"]
    assert [(n["system"], n["host"], n["name"]) for n in flow["nodes"].values() if n["kind"] == "database"] == [
        ("mongodb", "db.internal", "notes")]


def test_next_app_reads_routes_and_the_server_code_they_import_not_ui():
    paths = sorted(APP) + [".next/server/app/api/notes/route.js", "node_modules/next/package.json", "public/robots.txt"]
    read = []

    def reader(path):
        read.append(path)
        return APP.get(path, "{}")
    node_sources.plan(paths, None, reader)
    assert set(read) >= {"src/app/api/notes/route.ts", "src/app/api/notes/[id]/route.ts", "src/lib/db.ts",
                         "src/lib/auth.ts", "src/lib/admin.ts", "src/models/Note.ts", "src/models/User.ts"}
    assert not {"src/app/page.tsx", "src/components/NoteList.tsx", "public/robots.txt"} & set(read)
    assert not any(path.startswith((".next/", "node_modules/")) for path in read)


def test_middleware_matcher_decides_which_routes_it_guards():
    files = {
        "package.json": json.dumps({"name": "board", "dependencies": {"next": "14.2.0", "next-auth": "4.24.0"}}),
        "middleware.ts": "export { default } from 'next-auth/middleware';\nexport const config = { matcher: ['/api/posts/:path*'] };\n",
        "app/api/posts/route.ts": "export async function GET() { return Response.json([]); }\n",
        "app/api/posts/[id]/route.ts": "export async function DELETE() { return new Response(null, { status: 204 }); }\n",
        "app/api/health/route.ts": "export async function GET() { return Response.json({ ok: true }); }\n",
    }
    apis = _apis(_scan(files))
    assert apis[("GET", "/api/posts")]["code"]["auth_evidence"]["mode"] == "required"
    assert apis[("DELETE", "/api/posts/{id}")]["code"]["auth_evidence"]["conditions"] == ["request_ends_without_credential"]
    assert apis[("GET", "/api/health")]["code"]["auth_evidence"]["mode"] == "unknown"

    files["middleware.ts"] = ("import { NextResponse } from 'next/server';\nimport { getToken } from 'next-auth/jwt';\n"
                              "export async function middleware(req) {\n  const token = await getToken({ req });\n"
                              "  if (req.nextUrl.pathname.startsWith('/api/posts') && !token) {\n"
                              "    return NextResponse.json({ error: 'login' }, { status: 401 });\n  }\n"
                              "  return NextResponse.next();\n}\n")
    evidence = _apis(_scan(files))[("GET", "/api/health")]["code"]["auth_evidence"]
    assert evidence["mode"] == "unknown" and "middleware_path_condition_not_evaluated" in evidence["conditions"]


def test_auth_library_wrappers_and_clerk_middleware():
    files = {
        "package.json": json.dumps({"name": "store", "dependencies": {"next": "15.1.0", "next-auth": "5.0.0-beta.25",
                                                                      "@clerk/nextjs": "6.9.0"}}),
        "lib/auth.ts": "import NextAuth from 'next-auth';\nexport const { handlers, auth } = NextAuth({ providers: [] });\n",
        "app/api/admin/orders/route.ts": """import { auth } from '@/lib/auth';
export const GET = auth(async (req: any) => {
  if (!req.auth) return Response.json({ message: 'unauthorized' }, { status: 401 });
  return Response.json([]);
}) as any;
""",
        "app/api/cart/route.ts": """import { getAuth } from '@clerk/nextjs/server';
export async function GET(request) {
  const { userId } = getAuth(request);
  return Response.json({ userId });
}
""",
        "app/api/public/status/route.ts": "export async function GET() { return Response.json({ ok: true }); }\n",
        "lib/member.ts": """import { auth } from '@clerk/nextjs/server';
export class AccessError extends Error {
  constructor(public statusCode: number, message: string) { super(message); }
}
export async function currentMember() {
  const { userId } = await auth();
  if (!userId) throw new AccessError(401, 'Unauthorized');
  return { id: userId };
}
""",
        "app/api/mailbox/route.ts": """import { currentMember } from '@/lib/member';
export async function GET() {
  try {
    const member = await currentMember();
    return Response.json({ id: member.id });
  } catch (e) {
    return Response.json({ error: 'failed' }, { status: 500 });
  }
}
""",
        "middleware.ts": ("import { clerkMiddleware } from '@clerk/nextjs/server';\nexport default clerkMiddleware();\n"
                          "export const config = { matcher: ['/((?!_next|[^?]*\\\\.(?:css|png)).*)', '/(api|trpc)(.*)'] };\n"),
        "tsconfig.json": json.dumps({"compilerOptions": {"paths": {"@/*": ["./*"]}}}),
    }
    apis = _apis(_scan(files))
    orders = apis[("GET", "/api/admin/orders")]["code"]["auth_evidence"]
    assert orders["mode"] == "required"
    assert apis[("GET", "/api/cart")]["code"]["auth_evidence"]["mode"] == "optional"
    mailbox = apis[("GET", "/api/mailbox")]["code"]["auth_evidence"]
    assert mailbox["mode"] == "required"
    assert {(c["kind"], c["file"]) for c in mailbox["checks"]} == {("credential_read", "lib/member.ts"), ("401", "lib/member.ts")}
    status = apis[("GET", "/api/public/status")]["code"]["auth_evidence"]
    assert status["mode"] == "unknown" and "middleware_not_evaluated" not in status["conditions"]
    assert [d["name"] for d in status["declarations"]] == ["@clerk/nextjs/server"]


def test_shapes_found_in_public_next_apps():
    files = {
        "package.json": json.dumps({"name": "desk", "dependencies": {"next": "15.2.0", "mongoose": "8"}}),
        # both configs in one folder: Next.js reads tsconfig.json, which alone maps @/lib
        "jsconfig.json": json.dumps({"compilerOptions": {"baseUrl": ".", "paths": {"@/components/*": ["components/*"]}}}),
        "tsconfig.json": json.dumps({"compilerOptions": {"baseUrl": ".", "paths": {"@/lib/*": ["lib/*"], "@/models/*": ["models/*"]}}}),
        "lib/session.ts": """import { cookies } from 'next/headers';
import { config } from '@/lib/config';
export async function currentUser() {
  const token = (await cookies()).get(config.SESSION_COOKIE_NAME)?.value;
  return token ? { id: token } : null;
}
""",
        "lib/config.ts": "export const config = { SESSION_COOKIE_NAME: 'sid' };\n",
        "models/Ticket.ts": ("import mongoose from 'mongoose';\nconst Ticket = mongoose.models.Ticket || "
                             "mongoose.model('Ticket', new mongoose.Schema({ title: String }));\nexport default Ticket;\n"),
        "app/api/tickets/[id]/route.ts": """import Ticket from '@/models/Ticket';
import { currentUser } from '@/lib/session';
export const PUT = async (...args: any[]) => {
  const [req, { params }] = args;
  const user = await currentUser();
  if (!user) return Response.json({ error: 'login' }, { status: 401 });
  const { title } = await req.json();
  const ticket = await Ticket.findById(params.id);
  ticket.title = title;
  await ticket.save();
  return Response.json(ticket);
};
""",
        "lib/guard.ts": """import { NextResponse } from 'next/server';
export function withUser(handler: any, required = true) {
  return async (req: any, ...args: unknown[]) => {
    if (req.headers.get('x-internal') === process.env.INTERNAL_KEY) return handler(req, ...args);
    const token = req.cookies.get('token')?.value;
    if (required && !token) return NextResponse.json({ message: 'Unauthorized' }, { status: 401 });
    return handler(req, ...args);
  };
}
""",
        "app/api/notes/route.ts": """import { withUser } from '@/lib/guard';
export const POST = withUser(async (req: any) => {
  const { text } = await req.json();
  return Response.json({ text }, { status: 201 });
});
""",
        "app/api/labels/route.ts": """interface NewLabel { name: string; color?: string }
export async function POST(req: Request) {
  const label = (await req.json()) as NewLabel;
  return Response.json(label, { status: 201 });
}
""",
        "app/.well-known/security.txt/route.ts": "export function GET() { return new Response('Contact: x', { status: 200 }); }\n",
        "pages/api/tickets/export.ts": """const withMethods = (methods, handler) => async (req, res) => {
  if (!methods.includes(req.method)) return res.status(405).end();
  return handler(req, res);
};
export default withMethods(['POST'], async (req, res) => res.json({ ok: true }));
""",
    }
    artifacts = _scan(files)
    apis = _apis(artifacts)
    assert {("PUT", "/api/tickets/{id}"), ("GET", "/.well-known/security.txt"), ("POST", "/api/tickets/export")} <= set(apis)
    put = apis[("PUT", "/api/tickets/{id}")]
    assert _request(put)[1] == {"application/json": ["title"]}
    assert put["code"]["auth_evidence"]["mode"] == "required"
    label = apis[("POST", "/api/labels")]["fields"]["request"]["body"]["content"][0]["schema"]
    assert label == {"$ref": "#/$defs/NewLabel"}
    assert set(artifacts["code_inventory.json"]["$defs"]["NewLabel"]["properties"]) == {"name", "color"}
    notes = apis[("POST", "/api/notes")]
    assert _request(notes)[1] == {"application/json": ["text"]}
    assert {r["status_code"] for r in notes["fields"]["responses"]} == {"201", "401"}
    assert notes["code"]["auth_evidence"]["mode"] == "required"
    writes ={(e["database"]["repository_call"]["method_name"], tuple(t["name"] for t in e["database"]["tables"] or []))
              for e in artifacts["code_flow.json"]["edges"] if e["kind"] == "database_access"}
    assert {("findById", ("Ticket",)), ("save", ("Ticket",))} <= writes


def test_pages_router_api_routes_and_base_path():
    files = {
        "package.json": json.dumps({"name": "shop", "dependencies": {"next": "13.5.0", "mongoose": "7"}}),
        "next.config.js": "module.exports = { basePath: '/shop' };\n",
        "pages/api/orders/[id].ts": """import { getServerSession } from 'next-auth/next';
import Order from '../../../models/Order';
export default async function handler(req, res) {
  const session = await getServerSession(req, res, {});
  if (!session) return res.status(401).json({ error: 'login' });
  if (req.method === 'GET') return res.json(await Order.findById(req.query.id));
  if (req.method === 'PUT') {
    const { status } = req.body;
    return res.json(await Order.updateOne({ _id: req.query.id }, { status }));
  }
  res.status(405).end();
}
""",
        "models/Order.ts": "import mongoose from 'mongoose';\nexport default mongoose.models.Order || mongoose.model('Order', new mongoose.Schema({ status: String }));\n",
    }
    apis = _apis(_scan(files))
    assert set(apis) == {("GET", "/shop/api/orders/{id}"), ("PUT", "/shop/api/orders/{id}")}
    put = apis[("PUT", "/shop/api/orders/{id}")]
    assert _request(put)[1] == {"application/json": ["status"]}
    assert put["code"]["auth_evidence"]["mode"] == "required"


def test_api_handler_wrapper_body_schema_option_return_value_and_role_arguments():
    files = {
        "package.json": json.dumps({"name": "shop", "dependencies": {"next": "14.0.0", "joi": "17", "@clerk/nextjs": "6"}}),
        "jsconfig.json": json.dumps({"compilerOptions": {"paths": {"@/*": ["./*"]}}}),
        "helpers/api.js": """import { NextResponse } from 'next/server';
export function apiHandler(handler, { schema } = {}) {
  return async (req, ...args) => {
    try {
      const responseBody = await handler(req, ...args);
      return NextResponse.json(responseBody || {});
    } catch (err) {
      return NextResponse.json({ message: String(err) }, { status: 500 });
    }
  };
}
export const setJson = ({ data, message } = {}) => ({ code: 0, message: message || 'ok', data: data || null });
""",
        "helpers/roles.ts": """import { auth } from '@clerk/nextjs/server';
export class ForbiddenError extends Error {}
export async function requireRole(req: Request, roles: string[]) {
  const { userId, sessionClaims } = await auth();
  if (!userId) throw new Error('login');
  if (!roles.includes((sessionClaims as any).role)) throw new ForbiddenError();
  return userId;
}
""",
        "app/api/banner/route.js": """import joi from 'joi';
import { apiHandler, setJson } from '@/helpers/api';
const create = apiHandler(
  async req => {
    const body = await req.json();
    return setJson({ data: body });
  },
  { schema: joi.object({ title: joi.string().required(), uri: joi.string() }) }
);
export const POST = create;
""",
        "app/api/admin/lock/route.ts": """import { requireRole } from '@/helpers/roles';
interface Lock { reason: string; minutes?: number }
export async function POST(req: Request) {
  await requireRole(req, ['superadmin', 'admin']);
  const body = await req.json().catch(() => ({}));
  const reason = body?.reason;
  return Response.json({ reason });
}
export async function PUT(req: Request) {
  const lock = await req.json<Lock>();
  return Response.json(lock);
}
""",
    }
    artifacts = _scan(files)
    apis = _apis(artifacts)
    banner = apis[("POST", "/api/banner")]
    assert _request(banner)[1] == {"application/json": ["title", "uri"]}
    response = {r["status_code"]: r for r in banner["fields"]["responses"]}
    assert set(response) == {"200", "500"}
    assert set(response["200"]["body"]["content"][0]["schema"]["properties"]) == {"code", "message", "data"}
    lock = apis[("POST", "/api/admin/lock")]
    assert _request(lock)[1] == {"application/json": ["reason"]}
    evidence = lock["code"]["auth_evidence"]
    assert evidence["mode"] == "required"
    assert [(d["name"], d["values"]) for d in evidence["declarations"]] == [("role_check", ["admin", "superadmin"])]
    assert apis[("PUT", "/api/admin/lock")]["fields"]["request"]["body"]["content"][0]["schema"] == {"$ref": "#/$defs/Lock"}


MONGO_ENV = "services:\n  web:\n    build: .\n    environment:\n      MONGODB_URI: mongodb://mongo:27017/app\n"
USER_MODEL = """import mongoose from 'mongoose';
const UserSchema = new mongoose.Schema({ email: String, phone: String, password: { type: String, required: true } });
export default mongoose.models.User || mongoose.model('User', UserSchema);
"""


def _flows(api):
    taint = api["code"]["privacy_taint"]
    return taint["status"], {(f["source"]["field"], f["sink"]["kind"], f["sink"].get("table") or f["sink"].get("target") or "")
                             for f in taint["findings"]}


def test_personal_values_from_next_requests_reach_database_http_log_and_response():
    files = {
        "package.json": json.dumps({"name": "people", "dependencies": {"next": "15.0.0", "mongoose": "8", "zod": "3"}}),
        "tsconfig.json": json.dumps({"compilerOptions": {"paths": {"@/*": ["./*"]}}}),
        "docker-compose.yml": MONGO_ENV,
        "models/User.ts": USER_MODEL,
        "app/api/profile/route.ts": """import { z } from 'zod';
import User from '@/models/User';
const Profile = z.object({ email: z.string().email(), phone: z.string() });
export async function PUT(req: Request) {
  const body = await req.json();
  await User.updateOne({ email: body.email }, { phone: body.phone });
  return Response.json({ ok: true });
}
export async function PATCH(req: Request) {
  const parsed = Profile.safeParse(await req.json());
  if (!parsed.success) return Response.json({ error: 'bad' }, { status: 400 });
  console.log('profile update', parsed.data.email);
  return Response.json({ email: parsed.data.email });
}
""",
        "app/api/lookup/route.ts": """import { NextRequest, NextResponse } from 'next/server';
export async function GET(req: NextRequest) {
  const email = req.nextUrl.searchParams.get('email');
  const res = await fetch('https://api.example.com/v1/verify', { method: 'POST', body: JSON.stringify({ email }) });
  return NextResponse.json({ email, valid: res.ok });
}
""",
        "app/api/contact/route.ts": """import User from '@/models/User';
export async function POST(req: Request) {
  const form = await req.formData();
  const phone = form.get('phone') as string;
  const user = new User({ phone });
  await user.save();
  return new Response('ok');
}
""",
        "app/api/orders/[id]/route.ts": """import User from '@/models/User';
export async function PATCH(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { status } = await req.json();
  const order: any = await User.findById((await params).id);
  order.status = status;
  console.log('notify', order.customerInfo.email);
  return Response.json({ ok: true });
}
""",
        "app/api/users/[email]/route.ts": """import User from '@/models/User';
export async function GET(_req: Request, { params }: { params: Promise<{ email: string }> }) {
  const { email } = await params;
  const user = await User.findOne({ email });
  return Response.json(user);
}
""",
    }
    artifacts = _scan(files)
    apis = _apis(artifacts)
    assert _flows(apis[("PUT", "/api/profile")]) == ("complete", {("email", "database", "User"), ("phone", "database", "User")})
    assert _flows(apis[("PATCH", "/api/profile")]) == ("complete", {("email", "log", ""), ("email", "response", "")})
    assert _flows(apis[("GET", "/api/lookup")]) == ("complete", {("email", "http", "api.example.com"), ("email", "response", "")})
    assert _flows(apis[("POST", "/api/contact")]) == ("complete", {("phone", "database", "User")})
    assert _flows(apis[("GET", "/api/users/{email}")]) == ("complete", {("email", "database", "User")})
    # the request's status sits in order.status: the order's other members (a stored email) are not request values
    assert not _flows(apis[("PATCH", "/api/orders/{id}")])[1]
    # the whole document goes back: the model's fields, password included, are the response
    user = apis[("GET", "/api/users/{email}")]["fields"]["responses"][0]["body"]["content"][0]["schema"]
    assert user == {"$ref": "#/$defs/User"}
    assert "password" in artifacts["code_inventory.json"]["$defs"]["User"]["properties"]
    validate("inventory", artifacts["code_inventory.json"])


def test_mongoose_projection_hidden_paths_and_tojson_transform_leave_response_fields_out():
    files = {
        "package.json": json.dumps({"name": "people", "dependencies": {"next": "15.0.0", "mongoose": "8"}}),
        "models/User.ts": USER_MODEL,
        "models/Account.ts": """import { Schema, model, models } from 'mongoose';
const AccountSchema = new Schema({
  provider: String,
  accessToken: { type: String, select: false },
  refreshToken: String,
  apiKey: String,
}, { toJSON: { transform(doc, ret) { delete ret.refreshToken; return ret; } } });
export default models.Account || model('Account', AccountSchema);
""",
        "app/api/members/route.ts": """import User from '../../../models/User';
import Account from '../../../models/Account';
export async function GET() {
  const users = await User.find().select('-password').lean();
  const accounts = await Account.find({});
  const raw = await Account.find({}).select('+accessToken').lean();
  return Response.json({ users, accounts, raw });
}
""",
    }
    api = _apis(_scan(files))[("GET", "/api/members")]
    body = api["fields"]["responses"][0]["body"]["content"][0]["schema"]["properties"]
    assert set(body["users"]["items"]["properties"]) == {"_id", "email", "phone"}
    assert set(body["accounts"]["items"]["properties"]) == {"_id", "provider", "apiKey"}
    assert body["raw"]["items"] == {"$ref": "#/$defs/Account"}     # nothing left out: the whole model


def test_authorization_and_owner_checks_are_recorded_apart_from_authentication():
    files = {
        "package.json": json.dumps({"name": "desk", "dependencies": {"next": "15.0.0", "next-auth": "4.24.0",
                                                                     "@clerk/nextjs": "6", "mongoose": "8"}}),
        "tsconfig.json": json.dumps({"compilerOptions": {"paths": {"@/*": ["./*"]}}}),
        "lib/models.ts": """import mongoose from 'mongoose';
export const Note = mongoose.models.Note || mongoose.model('Note', new mongoose.Schema({ text: String, userId: String }));
export const Order = mongoose.models.Order || mongoose.model('Order', new mongoose.Schema({ total: Number, userId: String }));
""",
        "lib/guard.ts": """import { getServerSession } from 'next-auth';
export class ForbiddenError extends Error {}
export async function requireAdmin() {
  const session: any = await getServerSession();
  if (!session) throw new Error('login');
  if (session.user.role !== 'admin') throw new ForbiddenError('admins only');
  return session;
}
""",
        "app/api/admin/users/route.ts": """import { requireAdmin } from '@/lib/guard';
export async function GET() {
  await requireAdmin();
  return Response.json([]);
}
""",
        "app/api/notes/[id]/route.ts": """import { getServerSession } from 'next-auth';
import { Note } from '@/lib/models';
export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const session: any = await getServerSession();
  if (!session) return Response.json({ error: 'login' }, { status: 401 });
  const { id } = await params;
  const note = await Note.findById(id);
  if (note.userId !== session.user.id) return Response.json({ error: 'forbidden' }, { status: 403 });
  return Response.json(note);
}
""",
        "app/api/orders/[id]/route.ts": """import { getServerSession } from 'next-auth';
import { Order } from '@/lib/models';
export async function DELETE(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const session: any = await getServerSession();
  if (!session) return Response.json({ error: 'login' }, { status: 401 });
  const { id } = await params;
  await Order.deleteOne({ _id: id });
  return new Response(null, { status: 204 });
}
export async function PATCH(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const session: any = await getServerSession();
  if (!session) return Response.json({ error: 'login' }, { status: 401 });
  const userId = session.user.id;
  const order = await Order.findById((await params).id);
  if (!order || order.sellerId !== userId) return Response.json({ error: 'forbidden' }, { status: 403 });
  return Response.json(await Order.updateOne({ _id: order._id }, await req.json()));
}
""",
        "app/api/orders/route.ts": """import { getServerSession } from 'next-auth';
import { Order } from '@/lib/models';
export async function GET() {
  const session: any = await getServerSession();
  if (!session) return Response.json({ error: 'login' }, { status: 401 });
  return Response.json(await Order.find({ userId: session.user.id }));
}
""",
        "app/api/notes/[id]/share/route.ts": """import { getServerSession } from 'next-auth';
import { Note } from '@/lib/models';
export async function POST(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const session: any = await getServerSession();
  if (!session) return Response.json({ error: 'login' }, { status: 401 });
  const userId = session.user.id;
  const { id } = await params;
  const note = await Note.findOne({ _id: id, userId });
  return Response.json({ shared: Boolean(note) });
}
""",
        "app/api/reports/route.ts": """import { auth } from '@clerk/nextjs/server';
export async function GET() {
  const { userId, has } = await auth();
  if (!userId) return Response.json({ error: 'login' }, { status: 401 });
  if (!has({ role: 'org:admin' })) return Response.json({ error: 'forbidden' }, { status: 403 });
  return Response.json([]);
}
""",
    }
    apis = _apis(_scan(files))

    def evidence(key):
        e = apis[key]["code"]["auth_evidence"]
        return e["mode"], e["conditions"], [(d["name"], d["values"]) for d in e["declarations"]]
    assert evidence(("GET", "/api/admin/users")) == ("required", ["authorization_check"], [("role_check", ["admin"])])
    assert evidence(("GET", "/api/reports")) == ("required", ["authorization_check"], [("role_check", ["org:admin"])])
    assert evidence(("GET", "/api/notes/{id}")) == ("required", ["owner_check"], [("owner_check", [])])
    assert evidence(("GET", "/api/orders")) == ("required", ["owner_check"], [("owner_check", [])])
    assert evidence(("POST", "/api/notes/{id}/share")) == ("required", ["owner_check"], [("owner_check", [])])
    assert evidence(("PATCH", "/api/orders/{id}")) == ("required", ["owner_check"], [("owner_check", [])])
    assert evidence(("DELETE", "/api/orders/{id}")) == ("required", [], [])     # no owner check: an IDOR review hint
