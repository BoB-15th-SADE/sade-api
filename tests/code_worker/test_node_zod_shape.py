from .test_node_scan import _apis, _app, _scan


def test_zod_extend_shape_keeps_fields_and_marks_unresolved_extensions():
    files = _app("forms", deps={"express": "4", "zod": "3"})
    files["app.js"] = """
const app = require('express')();
const {z} = require('zod');
const Base = z.object({id:z.string()});
const A = Base.extend(z.object({email:z.string(), password:z.string()}).shape);
const B = Base.extend({email:z.string(), password:z.string()});
const C = Base.extend(opaque().shape);
app.post('/a', (req,res) => res.json(A.parse(req.body)));
app.post('/b', (req,res) => res.json(B.parse(req.body)));
app.post('/c', (req,res) => res.json(C.parse(req.body)));
app.listen(3000);
"""
    rows = {a["path"]: a["fields"]["request"]["body"]["content"][0]["schema"]
            for a in _apis(_scan(files)).values()}
    assert set(rows["/a"]["properties"]) == set(rows["/b"]["properties"]) == {"id", "email", "password"}
    assert "id" in rows["/c"]["properties"]
    assert rows["/c"]["additionalProperties"]["state"] == "unresolved"


def test_zod_shape_response_contract_preserves_nested_fields():
    files = {
        "package.json": '{"name":"forms","dependencies":{"fastify":"5","zod":"3"}}',
        "app.ts": '''
import Fastify from 'fastify';
import {z} from 'zod';
const app = Fastify();
const Extra = z.object({owner: z.object({email: z.string()})});
const Output = z.object({id:z.string()}).extend(Extra.shape);
app.get('/item', {schema:{response:{200:Output}}}, async () => ({}));
app.listen({port:3000});
''',
    }
    artifacts = _scan(files)
    api, = _apis(artifacts).values()
    schemas = [row["body"]["content"][0]["schema"] for row in api["fields"]["responses"]
               if row["status_code"] == "200" and row["body"].get("content")]
    assert any("email" in s.get("properties", {}).get("owner", {}).get("properties", {}) for s in schemas)
