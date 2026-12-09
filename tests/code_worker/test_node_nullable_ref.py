"""#218: a class type joined with null (`UserDto | null`, `NullableType<T>`) keeps its $ref instead of turning the
whole schema unresolved, and every downstream reader (contract checks, field rows) follows the $ref."""

import json
import sys
from pathlib import Path

from sade_common.fields import flatten_fields

from sade_code_worker.analysis.sensitive.validation import validate, validate_bundle
from sade_code_worker.scan.node.convert import fill_ref_types, type_node
from sade_code_worker.scan.contract_validation import validate_inventory

sys.path.insert(0, str(Path(__file__).parent))
from test_node_scan import _apis, _scan  # noqa: E402

FILES = {
    "package.json": json.dumps({"name": "app", "dependencies": {"@nestjs/core": "11", "@nestjs/common": "11"}}),
    "src/main.ts": "import { NestFactory } from '@nestjs/core';\nimport { AppModule } from './app.module';\n"
                   "async function bootstrap() { const app = await NestFactory.create(AppModule); "
                   "await app.listen(3000); }\nbootstrap();\n",
    "src/app.module.ts": "import { Module } from '@nestjs/common';\nimport { UsersController } from './users.controller';\n"
                         "@Module({ controllers: [UsersController] })\nexport class AppModule {}\n",
    "src/users.controller.ts": """import { Controller, Get } from '@nestjs/common';
export type NullableType<T> = T | null;
export class Profile { bio: string; }
export enum Role { Admin = 'admin', User = 'user' }
export class UserDto { email: string; profile: Profile | null; aliased: NullableType<Profile>; nick: string | null; role: Role | null; }
@Controller('users')
export class UsersController {
  @Get('nullable') nullable(): Promise<UserDto | null> { return null as any; }
  @Get('alias') alias(): Promise<NullableType<UserDto>> { return null as any; }
  @Get('plain') plain(): Promise<UserDto> { return null as any; }
}
""",
}
NULLABLE_USER = {"anyOf": [{"$ref": "#/$defs/UserDto"}, {"type": "null"}], "type": ["object", "null"]}
NULLABLE_PROFILE = {"anyOf": [{"$ref": "#/$defs/Profile"}, {"type": "null"}], "type": ["object", "null"]}


def _response(api):
    return api["fields"]["responses"][0]["body"]["content"][0]["schema"]


def test_nullable_class_types_keep_their_ref_and_downstream_follows_it():
    artifacts = _scan(FILES)
    inventory = artifacts["code_inventory.json"]
    apis = {path: api for (_, _, path), api in _apis(artifacts).items()}

    assert _response(apis["/users/nullable"]) == NULLABLE_USER
    assert _response(apis["/users/alias"]) == NULLABLE_USER
    assert _response(apis["/users/plain"]) == {"$ref": "#/$defs/UserDto"}          # unchanged without null
    user = inventory["$defs"]["UserDto"]["properties"]
    assert user["profile"] == NULLABLE_PROFILE
    assert user["aliased"] == NULLABLE_PROFILE
    assert user["nick"] == {"type": ["string", "null"]}                             # primitives unchanged
    assert user["role"]["type"] == ["string", "null"]                               # the type the $ref points at

    validate_inventory(inventory)                                                   # scan's own check
    validate("inventory", inventory)                                                # downstream JSON Schema
    for key, document in artifacts.items():
        if key.startswith("OpenAPI/"):
            validate("openapi", document)
    validate_bundle(dict(inventory=inventory, flow=artifacts["code_flow.json"],
                         openapi={key[len("OpenAPI/"):-len(".json")]: value for key, value in artifacts.items()
                                  if key.startswith("OpenAPI/")}))

    for path in ("/users/nullable", "/users/alias", "/users/plain"):
        flat = flatten_fields(inventory, api=apis[path])
        rows = {".".join(row["field_path"]): row["type"] for row in flat.rows if row["direction"] == "response"}
        assert flat.comparable, path
        assert rows == {"email": "str", "profile": "obj", "profile.bio": "str", "aliased": "obj",
                        "aliased.bio": "str", "nick": "str", "role": "str"}, path


def test_a_ref_composition_takes_its_type_from_defs_or_stays_unresolved():
    defs = {"A": {"type": "object", "properties": {}}, "Alias": {"$ref": "#/$defs/A"}, "Open": {"state": "unresolved"},
            "Self": type_node({"anyOf": [{"$ref": "#/components/schemas/Self"}, {"type": "null"}]})}
    nodes = {name: type_node({"anyOf": [{"$ref": "#/components/schemas/" + name}, {"type": "null"}]})
             for name in ("A", "Alias", "Open", "Self")}
    both = type_node({"anyOf": [{"$ref": "#/components/schemas/A"}, {"type": "array", "items": {"type": "string"}}]})
    apis = [{"fields": {"responses": [{"body": {"content": [{"schema": node}]}} for node in [*nodes.values(), both]]}}]
    fill_ref_types(apis, defs)
    assert nodes["A"]["type"] == nodes["Alias"]["type"] == ["object", "null"]
    assert nodes["Open"] == {"state": "unresolved"} and nodes["Self"] == {"state": "unresolved"}
    assert both["type"] == ["object", "array"] and both["items"] == {"type": "string"}
