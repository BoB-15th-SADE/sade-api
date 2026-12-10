from .test_node_scan import _nest_app, _scan


def test_nullable_dto_references_keep_response_and_nested_fields():
    files = _nest_app()
    files["src/items.controller.ts"] = """
import { Controller, Get } from '@nestjs/common';
type NullableType<T> = T | null;
class Profile { bio: string; }
class UserDto { email: string; profile: Profile | null; }
@Controller('items') export class ItemsController {
    @Get() list(): Promise<NullableType<UserDto>> { return null; }
}
"""
    from sade_code_worker.analysis.sensitive.pipeline import analyze
    artifacts = _scan(files)
    inv = artifacts["code_inventory.json"]
    bundle = {"inventory": inv, "flow": artifacts["code_flow.json"], "openapi": {"api": artifacts["OpenAPI/api.json"]}}
    report, _ = analyze(bundle, {}, "2026-01-01T00:00:00Z")
    assert any(f["target"]["path"] == [{"property": "email"}] and f["state"] == "detected" for f in report["fields"])
    schema = inv["apis"][0]["fields"]["responses"][0]["body"]["content"][0]["schema"]
    def target(union):
        ref, null = union["anyOf"]
        assert null == {"type": "null"}
        return inv["$defs"][ref["$ref"].split("/")[-1]]
    fields = target(schema)["properties"]
    assert fields["email"]["type"] == "string"
    assert target(fields["profile"])["properties"]["bio"]["type"] == "string"
