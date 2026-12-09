from tests.code_worker.test_next_app_router import package, scan


def test_next_catch_all_parameters_are_arrays_in_inventory_and_openapi():
    result = scan({
        "package.json": package("web"),
        "app/docs/[[...slug]]/route.ts": "export function GET(){ return Response.json({}); }",
        "app/projects/[id]/files/[...parts]/route.ts": "export function GET(){ return Response.json({}); }",
        "pages/api/search/[...terms].ts": """export default function handler(req,res){
            if(req.method !== 'GET') return res.status(405).end();
            return res.json({ok:true});
        }""",
    })
    expected = {
        "/docs/{slug}": {"slug": {"type": "array", "items": {"type": "string"}}},
        "/projects/{id}/files/{parts}": {"id": {"type": "string"}, "parts": {"type": "array", "items": {"type": "string"}}},
        "/api/search/{terms}": {"terms": {"type": "array", "items": {"type": "string"}}},
    }
    apis = result["code_inventory.json"]["apis"]
    assert {(a["path"], a["code"]["next_route"]["catch_all"]) for a in apis} == {
        ("/docs/{slug}", "optional"), ("/projects/{id}/files/{parts}", "required"), ("/api/search/{terms}", "required")}
    assert {a["path"]: {p["name"]: p["schema"] for p in a["fields"]["request"]["parameters"]} for a in apis} == expected
    [openapi] = [value for name, value in result.items() if name.startswith("OpenAPI/")]
    assert {path: {p["name"]: p["schema"] for p in item["get"]["parameters"]} for path, item in openapi["paths"].items()} == expected
    assert all(p["required"] for item in openapi["paths"].values() for p in item["get"]["parameters"])
