"""The same app written for Express and for Next.js App Router: the Next.js scan must say at least as much."""

import json

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

MODEL = """import mongoose from 'mongoose';
const UserSchema = new mongoose.Schema({ email: String, name: String, passwordHash: String, role: String });
export const User = mongoose.models.User || mongoose.model('User', UserSchema);
const NoteSchema = new mongoose.Schema({ text: String, ownerId: String });
export const Note = mongoose.models.Note || mongoose.model('Note', NoteSchema);
"""
COMPOSE = "services:\n  app:\n    build: .\n    environment:\n      MONGODB_URI: mongodb://mongo:27017/app\n"

EXPRESS = {
    "package.json": json.dumps({"name": "app", "scripts": {"start": "node src/server.js"},
                                "dependencies": {"express": "4.19.0", "mongoose": "8", "jsonwebtoken": "9"}}),
    "docker-compose.yml": COMPOSE,
    "src/models.js": MODEL,
    "src/auth.js": """import jwt from 'jsonwebtoken';
export function requireAuth(req, res, next) {
  const header = req.headers.authorization;
  if (!header) return res.status(401).json({ error: 'login' });
  req.user = jwt.verify(header.replace('Bearer ', ''), process.env.JWT_SECRET);
  next();
}
""",
    "src/server.js": """import express from 'express';
import mongoose from 'mongoose';
import { createHash } from 'crypto';
import { User, Note } from './models.js';
import { requireAuth } from './auth.js';
const app = express();
app.use(express.json());
mongoose.connect(process.env.MONGODB_URI);
app.post('/api/signup', async (req, res) => {
  const { email, password, name } = req.body;
  const user = await User.create({ email, name, passwordHash: createHash('sha256').update(password).digest('hex') });
  res.status(201).json({ id: user._id, email: user.email });
});
app.get('/api/me', requireAuth, async (req, res) => {
  const user = await User.findById(req.user.id).select('-passwordHash');
  res.json(user);
});
app.delete('/api/admin/users/:id', requireAuth, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'forbidden' });
  await User.deleteOne({ _id: req.params.id });
  res.status(204).end();
});
app.patch('/api/notes/:id', requireAuth, async (req, res) => {
  const note = await Note.findById(req.params.id);
  if (note.ownerId !== req.user.id) return res.status(403).json({ error: 'forbidden' });
  await Note.updateOne({ _id: note._id }, { text: req.body.text });
  res.json({ ok: true });
});
app.post('/api/verify', async (req, res) => {
  const { email } = req.body;
  const r = await fetch('https://api.example.com/v1/verify', { method: 'POST', body: JSON.stringify({ email }) });
  res.json({ valid: r.ok });
});
app.listen(3000);
""",
}

NEXT = {
    "package.json": json.dumps({"name": "app", "dependencies": {"next": "15.0.0", "mongoose": "8", "jsonwebtoken": "9"}}),
    "docker-compose.yml": COMPOSE,
    "tsconfig.json": json.dumps({"compilerOptions": {"paths": {"@/*": ["./*"]}}}),
    "lib/models.ts": MODEL,
    "lib/auth.ts": """import jwt from 'jsonwebtoken';
export function currentUser(req: Request): any {
  const header = req.headers.get('authorization');
  if (!header) return null;
  return jwt.verify(header.replace('Bearer ', ''), process.env.JWT_SECRET as string);
}
""",
    "lib/db.ts": "import mongoose from 'mongoose';\nexport const connectDB = () => mongoose.connect(process.env.MONGODB_URI as string);\n",
    "app/api/signup/route.ts": """import { createHash } from 'crypto';
import { User } from '@/lib/models';
import { connectDB } from '@/lib/db';
export async function POST(req: Request) {
  const { email, password, name } = await req.json();
  await connectDB();
  const user = await User.create({ email, name, passwordHash: createHash('sha256').update(password).digest('hex') });
  return Response.json({ id: user._id, email: user.email }, { status: 201 });
}
""",
    "app/api/me/route.ts": """import { User } from '@/lib/models';
import { currentUser } from '@/lib/auth';
export async function GET(req: Request) {
  const me = currentUser(req);
  if (!me) return Response.json({ error: 'login' }, { status: 401 });
  const user = await User.findById(me.id).select('-passwordHash');
  return Response.json(user);
}
""",
    "app/api/admin/users/[id]/route.ts": """import { User } from '@/lib/models';
import { currentUser } from '@/lib/auth';
export async function DELETE(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const me = currentUser(req);
  if (!me) return Response.json({ error: 'login' }, { status: 401 });
  if (me.role !== 'admin') return Response.json({ error: 'forbidden' }, { status: 403 });
  await User.deleteOne({ _id: (await params).id });
  return new Response(null, { status: 204 });
}
""",
    "app/api/notes/[id]/route.ts": """import { Note } from '@/lib/models';
import { currentUser } from '@/lib/auth';
export async function PATCH(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const me = currentUser(req);
  if (!me) return Response.json({ error: 'login' }, { status: 401 });
  const note = await Note.findById((await params).id);
  if (note.ownerId !== me.id) return Response.json({ error: 'forbidden' }, { status: 403 });
  const { text } = await req.json();
  await Note.updateOne({ _id: note._id }, { text });
  return Response.json({ ok: true });
}
""",
    "app/api/verify/route.ts": """export async function POST(req: Request) {
  const { email } = await req.json();
  const r = await fetch('https://api.example.com/v1/verify', { method: 'POST', body: JSON.stringify({ email }) });
  return Response.json({ valid: r.ok });
}
""",
}


def _facts(files):
    artifacts = scan_snapshot(SourceSnapshot("acme/app", "https://github.com/acme/app", "c" * 40, None, files), "scan-p")
    inventory, flow = artifacts["code_inventory.json"], artifacts["code_flow.json"]
    defs = inventory.get("$defs") or {}

    def props(schema):
        if isinstance(schema, dict) and "$ref" in schema:
            schema = defs.get(schema["$ref"].rsplit("/", 1)[-1], {})
        return sorted((schema or {}).get("properties") or {})
    out = {}
    for api in inventory["apis"]:
        entry = {"method": api["method"], "path": api["path"]}
        taint = api["code"].get("privacy_taint") or {}
        out[(api["method"], api["path"])] = {
            "params": sorted((p["in"], p["name"]) for p in api["fields"]["request"]["parameters"]),
            "body": [props(c.get("schema")) for c in api["fields"]["request"]["body"].get("content") or []],
            "statuses": sorted(r["status_code"] for r in api["fields"]["responses"] or []),
            "ok_body": [props(c.get("schema")) for r in api["fields"]["responses"] or [] if r["status_code"].startswith("2")
                        for c in r["body"].get("content") or []],
            "db": sorted({(e["database"]["operation"], e["database"]["tables"][0]["name"]) for e in flow["edges"]
                          if e["kind"] == "database_access" and e.get("entry_api") == entry}),
            "http": sorted({flow["nodes"][e["to"]]["host"] for e in flow["edges"] if e["kind"] == "http_call" and e.get("entry_api") == entry}),
            "privacy": sorted({(f["source"]["field"], f["sink"]["kind"]) for f in taint.get("findings") or []}),
            "auth": api["code"].get("auth_evidence"),
            "access": [item["name"] for item in (api["code"].get("access_declarations") or {}).get("items") or []],
        }
    return out, sorted((n["system"], n["host"], n["name"]) for n in flow["nodes"].values() if n["kind"] == "database")


def test_nextjs_says_at_least_what_express_says_about_the_same_app():
    express, express_db = _facts(EXPRESS)
    nextjs, nextjs_db = _facts(NEXT)
    assert set(express) == set(nextjs)
    assert express_db == nextjs_db == [("mongodb", "mongo", "app")]
    for key in express:
        for item in ("body", "statuses", "db", "http", "privacy"):
            assert nextjs[key][item] == express[key][item], (key, item)
        assert set(express[key]["params"]) <= set(nextjs[key]["params"]), key
    # more than Express: the Authorization header the currentUser(req) helper reads is a request field
    assert ("header", "authorization") in nextjs[("GET", "/api/me")]["params"]
    # better than Express: authentication decided, the role and the owner check recorded
    assert express[("DELETE", "/api/admin/users/{id}")]["access"] == ["requireAuth"]
    mode = {key: (value["auth"] or {}).get("mode") for key, value in nextjs.items()}
    assert mode == {("POST", "/api/signup"): "unknown", ("GET", "/api/me"): "required",
                    ("DELETE", "/api/admin/users/{id}"): "required", ("PATCH", "/api/notes/{id}"): "required",
                    ("POST", "/api/verify"): "unknown"}
    assert [(d["name"], d["values"]) for d in nextjs[("DELETE", "/api/admin/users/{id}")]["auth"]["declarations"]] == [
        ("role_check", ["admin"])]
    assert "owner_check" in nextjs[("PATCH", "/api/notes/{id}")]["auth"]["conditions"]
    # .select('-passwordHash'): the Next.js response leaves the hash out; Express keeps the whole model (not applied there)
    assert nextjs[("GET", "/api/me")]["ok_body"] == [["_id", "email", "name", "role"]]
    assert "passwordHash" in express[("GET", "/api/me")]["ok_body"][0]
