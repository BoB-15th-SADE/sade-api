from tests.code_worker.test_next_app_router import package, scan


def test_next_bearer_guard_traces_only_const_aliases_of_the_raw_header():
    cases = {
        "alias": ("const header = request.headers.get('authorization');", "header !== 'Bearer ' + token"),
        "chain": ("const first = request.headers.get('authorization'); const header = first; "
                  "const expected = `Bearer ${token}`;", "expected !== header"),
        "optional": ("const header = request.headers.get('authorization') || 'guest';", "header !== 'guest'"),
        "mutable": ("let header = request.headers.get('authorization'); if (preview) header = 'guest';",
                    "header !== 'guest'"),
        "conditional": ("const header = request.headers.get('authorization');", "preview && header !== 'guest'"),
    }
    files = {"package.json": package("web")}
    for name, (setup, guard) in cases.items():
        files[f"app/{name}/route.ts"] = (
            "export function GET(request) { const token = process.env.TOKEN; "
            f"{setup} if ({guard}) return new Response(null, {{status: 401}});"
            "return Response.json({ok: true}); }")

    rows = scan(files)["code_inventory.json"]["apis"]
    by_path = {a["path"]: a["code"]["auth_evidence"] for a in rows}
    assert {p for p, auth in by_path.items() if auth["mode"] == "required"} == {"/alias", "/chain"}
    assert all(any(check["kind"] == "401" for check in by_path[path]["checks"]) for path in ("/alias", "/chain"))
