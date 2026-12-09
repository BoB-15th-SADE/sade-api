from tests.code_worker.test_next_app_router import package, scan


def test_next_reads_routing_settings_from_the_exported_config():
    from sade_code_worker import node_sources

    files = {
        "package.json": package("web"),
        "next.config.mjs": """import { extensions, prefix } from './routing.mjs';
const sample = { pageExtensions: ['js'], basePath: '/sample' };
const pageExtensions = [...extensions];
const basePath = prefix;
export default { 'pageExtensions': pageExtensions, basePath };""",
        "routing.mjs": "export const extensions = ['api.js']; export const prefix = '/portal';",
        "app/(section)/items/[id]/route.api.js": "export function GET() { return Response.json({}); }",
        "app/ignored/route.js": "export function GET() { return Response.json({}); }",
        "pages/api/reports.api.js": """export default function handler(req, res) {
    if (req.method !== 'POST') return res.status(405).end();
    return res.json({});
}""",
        "pages/api/ignored.js": "export default (_, res) => res.end();",
    }
    collected = {}

    def read(path):
        collected[path] = files[path]
        return files[path]

    node_sources.plan(list(files), None, read)
    apis = scan(collected)["code_inventory.json"]["apis"]
    assert {(row["method"], row["path"]) for row in apis} == {
        ("GET", "/portal/items/{id}"), ("POST", "/portal/api/reports")}


def test_next_ignores_settings_that_are_absent_from_the_export():
    files = {
        "package.json": package("web"),
        "next.config.js": """const other = { basePath: '/example', pageExtensions: ['api.js'] };
module.exports = { poweredByHeader: false };""",
        "app/health/route.js": "export const GET = () => new Response();",
        "app/ignored/route.api.js": "export const GET = () => new Response();",
    }
    assert [row["path"] for row in scan(files)["code_inventory.json"]["apis"]] == ["/health"]


def test_next_keeps_an_unknown_extension_list_diagnostic():
    files = {
        "package.json": package("web"),
        "next.config.mjs": """const pageExtensions = process.env.FILE_TYPES.split(',');
export default { pageExtensions };""",
        "app/health/route.js": "export const GET = () => new Response();",
    }
    inventory = scan(files)["code_inventory.json"]
    assert [row["path"] for row in inventory["apis"]] == ["/health"]
    assert any("pageExtensions" in row["detail"] for row in inventory["scan"]["issues"])
