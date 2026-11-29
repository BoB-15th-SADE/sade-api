import json

import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot


def scan(setup, version, lock=None):
    deps = {"@nestjs/core": "10", "@nestjs/common": "10", "@nestjs/swagger": version}
    files = {"package.json": json.dumps({"name": "docs-app", "dependencies": deps}),
             "src/main.ts": """
import {NestFactory} from '@nestjs/core';
import {Module} from '@nestjs/common';
import {SwaggerModule as Docs} from '@nestjs/swagger';
@Module({}) class Root {}
function dead(app) { Docs.setup('unused', app, {}); }
async function run() {
  const app = await NestFactory.create(Root);
""" + setup + """
  await app.listen(3000);
}
void run();
"""}
    if lock:
        files["package-lock.json"] = json.dumps({"packages": {"node_modules/@nestjs/swagger": {"version": lock}}})
    result = scan_snapshot(SourceSnapshot("sample/repo", "https://github.com/sample/repo", "a"*40, None, files), "swagger")
    return {api["path"]: api for api in result["code_inventory.json"]["apis"]}


@pytest.mark.parametrize("version,lock,expected", [
    ("^7.0.0", "7.2.0", {"/docs", "/docs-json", "/docs-yaml"}),
    ("7.2.0", None, {"/docs", "/docs-json", "/docs-yaml"}),
    ("^7.0.0", None, {"/docs", "/docs-json"}),
    ("^7.0.0", "7.1.0", {"/docs", "/docs-json", "/docs-yaml"}),
    ("^8.0.0", "8.0.0", {"/docs", "/docs-json"}),
])
def test_only_reachable_bound_setup_uses_the_library_release(version, lock, expected):
    rows = scan("""Docs.setup('docs', app, {});
  const other = await NestFactory.create(Root);
  Docs.setup('unused-app', other, {});
  const SwaggerModule = {setup: () => null};
  SwaggerModule.setup('fake', app, {});""", version, lock)
    assert set(rows) == expected
    for api in rows.values():
        chain = api["code"]["registration_chain"]
        assert [s["kind"] for s in chain] == ["application", "declaration"]
        assert chain[1]["line"] == api["code"]["line"]


def test_override_and_prefix_are_evaluated_at_registration_and_raw_is_ignored_in_720():
    rows = scan("""app.setGlobalPrefix('v1');
    Docs.setup('one', app, {}, {useGlobalPrefix:true,jsonDocumentUrl:'spec/data',yamlDocumentUrl:'/schema',raw:false});
    app.setGlobalPrefix('v2');""", "7.2.0")
    assert set(rows) == {"/v1/one", "/v1/spec/data", "/v1/schema"}


def test_partial_document_override_does_not_fabricate_a_default():
    rows = scan("""Docs.setup('one', app, {}, {jsonDocumentUrl:process.env.SPEC});""", "7.2.0")
    assert set(rows) == {"/one", "/one-yaml"}


@pytest.mark.parametrize("version,ui", [("7.0.12", True), ("7.3.1", True), ("7.4.0", False), ("7.4.2", False)])
def test_ui_switch_was_introduced_in_740_and_does_not_disable_documents(version, ui):
    rows = scan("Docs.setup('page', app, {}, {swaggerUiEnabled:false, raw:false});", version)
    assert set(rows) == ({"/page-json", "/page-yaml"} | ({"/page"} if ui else set()))
