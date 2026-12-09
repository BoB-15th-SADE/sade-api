"""Next.js configured aliases through the production code scanner."""

from tests.code_worker.test_next_app_router import package, scan


def test_configured_rewrites_alias_canonical_routes_without_adding_api_rows():
    result = scan({
        "package.json": package("web"),
        "next.config.js": """const settings = {
  basePath: '/portal',
  async rewrites() {
    return [
      {source: '/api/legacy', destination: '/api/current'},
      {source: '/api/alternate', destination: '/api/current'},
      {source: '/api/conditional', destination: '/api/current', has: [{type: 'header', key: 'canary'}]},
      {source: '/api/external', destination: 'https://example.com/api/current'},
      {source: '/api/:dynamic', destination: '/api/current'},
      {source: '/api/collision', destination: '/api/current'},
      {source: '/api/one', destination: '/api/two'},
      {source: '/api/two', destination: '/api/current'},
      {source: '/api/duplicate', destination: '/api/current'},
      {source: '/api/duplicate', destination: '/api/collision'}
    ]
  }
};
module.exports = settings;""",
        "app/api/current/route.js": """export function GET() { return Response.json({ok: true}) }
export function POST() { return Response.json({saved: true}) }""",
        "pages/api/collision.js": "export default (req,res) => res.end()",
    })
    apis = result["code_inventory.json"]["apis"]
    assert {a["path"] for a in apis} == {"/portal/api/current", "/portal/api/collision"}
    canonical = [a for a in apis if a["path"] == "/portal/api/current"]
    assert {a["method"] for a in canonical} == {"GET", "POST"}
    for api in canonical:
        assert api["code"]["next_route"]["aliases"] == [
            {"path": "/portal/api/alternate", "file": "next.config.js", "line": 6},
            {"path": "/portal/api/legacy", "file": "next.config.js", "line": 5},
            {"path": "/portal/api/two", "file": "next.config.js", "line": 12},
        ]


def test_dynamic_config_is_not_reported_as_fixed():
    for config in (
        "module.exports = {basePath: process.env.BASE, rewrites: () => [{source: '/old', destination: '/api/current'}]}",
        "module.exports = {rewrites: () => ({afterFiles: [{source: '/old', destination: '/api/current'}]})}",
        "module.exports = {rewrites() { if (process.env.CANARY) return []; return [{source: '/old', destination: '/api/current'}]; }}",
    ):
        result = scan({
            "package.json": package("web"),
            "next.config.js": config,
            "app/api/current/route.js": "export const GET = () => Response.json({ok: true});",
        })
        assert not result["code_inventory.json"]["apis"][0]["code"]["next_route"].get("aliases")
