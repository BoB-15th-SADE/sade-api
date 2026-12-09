"""zod 확장 (#219): Base.extend(X.shape), {...X.shape} 전개, 풀지 못한 확장 인자 — 요청과 응답 양쪽."""

import json

import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

FILES = {
    "package.json": json.dumps({"name": "app", "main": "src/app.ts", "dependencies": {"express": "4", "zod": "3"}}),
    "src/schemas.ts": "import { z } from 'zod';\n"
                      "export const Extra = z.object({ email: z.string(), age: z.number().optional() });\n",
    "src/app.ts": (
        "import express from 'express';\nimport { z } from 'zod';\nimport { Extra } from './schemas';\n"
        "const Base = z.object({ id: z.string() });\n"
        "const Inline = Base.extend(z.object({ email: z.string(), password: z.string() }).shape);\n"
        "const Literal = Base.extend({ email: z.string(), password: z.string() });\n"
        "const Imported = Base.extend(Extra.shape);\n"
        "const Spread = Base.extend({ ...Extra.shape, nick: z.string() });\n"
        "const Opaque = Base.extend(makeShape());\n"
        "const app = express();\napp.use(express.json());\n"
        + "".join(
            f"app.post('/{n}', (req, res) => {{ const body = {s}.parse(req.body); res.json({{ ok: true }}); }});\n"
            f"app.get('/{n}', (req, res) => {{ const out: z.infer<typeof {s}> = load(); res.json(out); }});\n"
            for n, s in [("inline", "Inline"), ("literal", "Literal"), ("imported", "Imported"),
                         ("spread", "Spread"), ("opaque", "Opaque")])
        + "app.listen(3000);\n"),
}


@pytest.fixture(scope="module")
def schemas():
    inv = scan_snapshot(SourceSnapshot("acme/x", "https://github.com/acme/x", "a" * 40, None, FILES), "s")["code_inventory.json"]

    def resolve(schema):
        while "$ref" in schema:
            schema = inv["$defs"][schema["$ref"].rsplit("/", 1)[-1]]
        return schema

    out = {}
    for api in inv["apis"]:
        body = api["fields"]["request"]["body"] if api["method"] == "POST" else api["fields"]["responses"][0]["body"]
        out[(api["method"], api["path"])] = resolve(body["content"][0]["schema"])
    return out


@pytest.mark.parametrize("method", ["POST", "GET"])
@pytest.mark.parametrize("path, keys", [
    ("/inline", ["email", "id", "password"]),
    ("/literal", ["email", "id", "password"]),
    ("/imported", ["age", "email", "id"]),
    ("/spread", ["age", "email", "id", "nick"]),
])
def test_extend_keeps_extension_fields(schemas, method, path, keys):
    schema = schemas[(method, path)]
    assert sorted(schema["properties"]) == keys
    assert "additionalProperties" not in schema


@pytest.mark.parametrize("method", ["POST", "GET"])
def test_unresolved_extension_stays_unresolved(schemas, method):
    schema = schemas[(method, "/opaque")]
    assert sorted(schema["properties"]) == ["id"]
    assert schema["additionalProperties"] == {"state": "unresolved"}
