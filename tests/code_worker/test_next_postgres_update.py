from tests.code_worker.test_next_app_router import package, scan


def test_next_traces_bound_update_assignments_and_excludes_filter_values():
    cases = {
        "update": ('UPDATE "public"."users" SET "contactEmail" = $2, title = $1 WHERE email = $3',
                   "[title, email, lookupEmail]"),
        "literal": ("UPDATE users SET email = $1 WHERE id = $2", "[email, 42]"),
        "compact": ("UPDATE users SET email=$2,title=$1 WHERE id=$3", "[title, email, 42]"),
        "filter": ("UPDATE users SET title = $1 WHERE email = $2", "[title, email]"),
        "mixed": ("UPDATE users SET email = lower($1) WHERE id = $2", "[email, 42]"),
        "invalid": ("UPDATE users SET email = $2 WHERE id = $3", "[email, 42]"),
    }
    files = {"package.json": package("web")}
    for name, (query, values) in cases.items():
        files[f"app/{name}/route.ts"] = (
            "import {Pool} from 'pg'; const pool = new Pool(); "
            "export async function PATCH(request) { const {email, title, lookupEmail} = await request.json(); "
            f"await pool.query('{query}', {values}); return new Response(null, {{status: 204}}); }}")
    result = scan(files)
    rows = {a["path"]: a["code"]["privacy_taint"] for a in result["code_inventory.json"]["apis"]}
    found = {(path, finding["source"]["field"], finding["sink"]["table"], finding["sink"]["column"])
             for path, row in rows.items() for finding in row["findings"]}
    assert found == {
        ("/update", "email", "public.users", "contactEmail"),
        ("/literal", "email", "users", "email"),
        ("/compact", "email", "users", "email"),
    }
    assert not rows["/filter"]["findings"]
    assert all(rows[path]["status"] == "partial" for path in ("/mixed", "/invalid"))
    assert {item["entry_api"]["path"] for item in result["code_flow.json"]["privacy_flows"]["flows"]} == {
        "/update", "/literal", "/compact",
    }
