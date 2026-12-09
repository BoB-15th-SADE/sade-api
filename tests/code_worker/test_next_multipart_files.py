from tests.code_worker.test_next_app_router import package, scan


def test_next_multipart_arrays_use_file_validation_before_processing():
    examples = {
        "validated": """const files = form.getAll('files');
          if (files.some(file => !(file instanceof File))) return new Response(null, {status: 400});
          return Response.json({count: files.length});""",
        "with-count": """const files = form.getAll('files');
          if (!files.length || files.some(function (file) { return !(file instanceof File); })) {
            return Response.json({}, {status: 422});
          }
          return Response.json({count: files.length});""",
        "unchecked": """const files = form.getAll('files'); return Response.json({count: files.length});""",
        "partial-check": """const files = form.getAll('files');
          if (strict && files.some(file => !(file instanceof File))) return new Response(null, {status: 400});
          return Response.json({count: files.length});""",
        "fallback": """const files = form.getAll('files');
          if (preview) return Response.json({count: files.length});
          if (files.some(file => !(file instanceof File))) return new Response(null, {status: 400});
          return Response.json({count: files.length});""",
    }
    result = scan({"package.json": package("web"), **{
        f"app/{name}/route.ts": "export async function POST(request) { const form = await request.formData(); " + body + " }"
        for name, body in examples.items()
    }})
    actual = {row["path"]: row["fields"]["request"]["body"]["content"][0]["schema"]["properties"]["files"]["items"]
              for row in result["code_inventory.json"]["apis"]}
    assert actual == {"/" + name: {"type": "string", **({"format": "binary"} if name in {"validated", "with-count"} else {})}
                      for name in examples}
