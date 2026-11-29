import json

import pytest

from sade_code_worker.analysis.sensitive.validation import validate_bundle
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot


def scan_versions(kind, option, decorators):
    files = {
        "package.json": json.dumps({"name": "catalog", "dependencies": {"@nestjs/common": "10", "@nestjs/core": "10"}}),
        "src/main.ts": f"""
import {{NestFactory}} from '@nestjs/core';
import {{Module, VersioningType}} from '@nestjs/common';
import {{Catalog}} from './catalog';
@Module({{controllers:[Catalog]}}) class Root {{}}
async function main() {{
    const app = await NestFactory.create(Root);
    app.enableVersioning({{type: VersioningType.{kind}, {option}}});
    await app.listen(3000);
}}
main();
""",
        "src/catalog.ts": f"""
import {{Controller, Get, Version, VERSION_NEUTRAL}} from '@nestjs/common';
@Controller('items') export class Catalog {{
{decorators}
}}""",
    }
    result = scan_snapshot(SourceSnapshot("sample/repo", "https://github.com/sample/repo", "a" * 40, None, files), "versions")
    inventory, flow, doc = result["code_inventory.json"], result["code_flow.json"], result["OpenAPI/catalog.json"]
    validate_bundle({"inventory": inventory, "flow": flow, "openapi": {"catalog": doc}})
    return inventory, doc


@pytest.mark.parametrize(("kind", "option", "header", "key"), [
    ("HEADER", "header:'X-Product'", "X-Product", None),
    ("MEDIA_TYPE", "key:'revision='", "Accept", "revision="),
])
def test_request_versions_survive_same_path_and_method(kind, option, header, key):
    inv, doc = scan_versions(kind, option, """
    @Version(['x', 'y']) @Get() supported(): string { return 'ok'; }
    @Version('z') @Get() latest(): number { return 7; }
""")
    assert {(a["method"], a["path"]) for a in inv["apis"]} == {("GET", "/items")}
    versions = [v for api in inv["apis"] for v in api["code"]["request_versions"]]
    assert {(v["kind"], v["header"], v.get("key"), v["state"], v["value"]) for v in versions} == {
        (kind.lower(), header, key, "exact", value) for value in "xyz"}
    assert {v["value"] for v in doc["paths"]["/items"]["get"]["x-sade-request-versions"]} == set("xyz")
    if kind == "HEADER":
        param = next(p for p in doc["paths"]["/items"]["get"]["parameters"] if p["in"] == "header")
        assert param["name"] == header and param["required"] and set(param["schema"]["enum"]) == set("xyz")
    assert not any(i["code"] == "API_DUPLICATE" for i in inv["scan"]["issues"])


def test_unknown_header_and_neutral_remain_distinct_from_known_and_literal_versions():
    inv, _ = scan_versions("HEADER", "header:process.env.HEADER, defaultVersion:'first'", """
    @Get('dynamic') @Version(process.env.VERSION) dynamic() { return 1; }
    @Get('neutral') @Version(VERSION_NEUTRAL) neutral() { return 1; }
    @Get('literal') @Version('NEUTRAL') literal() { return 1; }
""")
    selectors = {a["path"]: a["code"]["request_versions"][0] for a in inv["apis"]}
    assert all("header" not in s for s in selectors.values())
    assert (selectors["/items/dynamic"]["state"], selectors["/items/dynamic"].get("value")) == ("unresolved", None)
    assert selectors["/items/neutral"]["state"] == "neutral"
    assert selectors["/items/literal"]["value"] == "NEUTRAL"
