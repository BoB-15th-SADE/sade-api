"""Generic index keys retain their source argument and caller's type environment."""

import pytest

from .test_node_express_auth import rows
from .test_node_express_indexed_types import assert_selected_types, assert_unresolved, indexed_artifacts


@pytest.mark.parametrize(("expression", "declarations"), [
    ("Selected<UserKey>", ""),
    ("Selected<'id' | 'email'>", ""),
    ("Selected<keyof User>", ""),
    ("Generic<User, UserKey>", "type Generic<T, K extends keyof T> = T[K];"),
    ("Generic<User>", "type Generic<T> = T[keyof T];"),
    ("Forward<UserKey>", "type Forward<K extends keyof User> = Selected<K>;"),
    ("Forward<UserKey>", "type Forward<Key extends keyof User> = Selected<Key>;"),
    ("Generic<UserKey>", "type Generic<K extends keyof User> = User[K | 'id'];"),
    ("Generic<UserKey>", "import type {Generic} from './generic';"),
    ("Value", "type Value<T = User, K extends keyof T = keyof T> = T[K];"),
    ("Value<User>", "type Value<T = User, K extends keyof T = keyof T> = T[K];"),
    ("Value", "type Value<T = User, U = T, K extends keyof U = keyof U> = U[K];"),
])
def test_generic_keys_reach_requests_responses_and_openapi(expression, declarations):
    assert_selected_types(indexed_artifacts(expression, declarations, {
        "generic.ts": "import type {User} from './types'; export type Generic<K extends keyof User> = User[K];",
    }))


@pytest.mark.parametrize(("expression", "declarations", "expected"), [
    ("Selected<'id'>", "", {"type": "number"}),
    ("Generic", "type Generic<K extends keyof User = 'id'> = User[K];", {"type": "number"}),
    ("Value<User, 'id'>", "type Value<T = User, K extends keyof T = keyof T> = T[K];", {"type": "number"}),
    ("Value<{id: number}>", "type Value<T = User, K extends keyof T = keyof T> = T[K];", {"type": "number"}),
    ("Generic", "type Generic<T = 'id', K = T> = User[K];", {"type": "number"}),
    ("Forward<'email'>", "type Generic<K = 'id'> = User[K]; type Forward<K> = Generic;", {"type": "number"}),
    ("Selected<'email'>", "", {"type": ["string", "null"]}),
    ("Generic<'email'>", "type Key = 'id'; type Generic<Key extends keyof User> = User[Key];",
     {"type": ["string", "null"]}),
    ("Generic<{id: number}>", "interface Model {email: string} type Generic<Model> = User[keyof Model];",
     {"type": "number"}),
    ("Generic<'email'>", "type Key = 'id'; type Alias = Key; type Generic<Key> = User[Alias];",
     {"type": "number"}),
    ("Generic<{email: string}>", "interface Model {id: number} type Alias = Model; type Generic<Model> = User[keyof Alias];",
     {"type": "number"}),
])
def test_generic_keys_respect_argument_and_declaration_scopes(expression, declarations, expected):
    artifacts = indexed_artifacts(expression, declarations)
    fields = rows(artifacts)["/items"]["fields"]
    for schema in (fields["request"]["body"]["content"][0]["schema"],
                   fields["responses"][0]["body"]["content"][0]["schema"]):
        assert schema["properties"]["value"] == expected
    operation = artifacts["OpenAPI/api.json"]["paths"]["/items"]["post"]
    assert operation["requestBody"]["content"]["application/json"]["schema"]["properties"]["value"] == expected
    assert operation["responses"]["200"]["content"]["application/json"]["schema"]["properties"]["value"] == expected


@pytest.mark.parametrize("expression", [
    "Selected<'id' | undefined>", "Selected<'id' | void>", "Selected<'id' | null>",
    "Selected<'id' | 'missing'>", "Selected<string>", "Selected<any>", "Selected<unknown>",
    "Selected<UnknownKey>", "Selected", "Selected<'id' | number>",
])
def test_generic_key_arguments_do_not_drop_unresolved_alternatives(expression):
    assert_unresolved(indexed_artifacts(expression))


@pytest.mark.parametrize(("expression", "declarations"), [
    ("Forward<'id' | undefined>", "type Forward<K extends keyof User> = Selected<K>;"),
    ("Generic<UserKey>", "type BadKey = UserKey | undefined; type Generic<K> = Selected<BadKey>;"),
    ("Generic<Model>", "interface Model {id: number; [key: string]: number | string} type Generic<T> = T[keyof T];"),
    ("Generic<Model>", "interface Base {[key: string]: number | string} interface Model extends Base {id: number} type Generic<T> = T[keyof T];"),
    ("Generic<Model>", "interface Model extends Missing {id: number} type Generic<T> = T[keyof T];"),
    ("Generic", "type Generic<K extends keyof User> = User[K];"),
    ("Generic", "type Generic<T, K extends keyof T = keyof T> = T[K];"),
    ("Generic", "type Generic<K = 'id' | undefined> = User[K];"),
    ("Generic", "type Generic<K = UnknownKey> = User[K];"),
    ("Generic", "type Generic<K = string> = User[K];"),
    ("Generic", "type K = 'id'; type Generic<K = K> = User[K];"),
    ("Generic", "type Later = 'id'; type Generic<K = Later, Later = 'id'> = User[K];"),
])
def test_forwarded_or_unbound_generic_keys_remain_conservative(expression, declarations):
    assert_unresolved(indexed_artifacts(expression, declarations))


@pytest.mark.parametrize("declarations", [
    "interface Generic<K extends keyof User> {selected: User[K]}",
    "class Generic<K extends keyof User> {selected!: User[K]}",
])
@pytest.mark.parametrize("argument", ["UserKey", "'id' | undefined"])
def test_generic_interface_and_class_fields_keep_original_key_arguments(declarations, argument):
    artifacts = indexed_artifacts("Generic<" + argument + ">", declarations)
    fields = rows(artifacts)["/items"]["fields"]
    for schema in (fields["request"]["body"]["content"][0]["schema"],
                   fields["responses"][0]["body"]["content"][0]["schema"]):
        selected = schema["properties"]["value"]["properties"]["selected"]
        if argument == "UserKey":
            assert sorted(selected["anyOf"], key=str) == sorted([
                {"type": "number"}, {"type": ["string", "null"]}], key=str)
        else:
            assert selected == {"state": "unresolved"}


@pytest.mark.parametrize("declarations", [
    "type Generic<T = User, K = keyof T> = {selected: T[K]};",
    "interface Generic<T = User, K = keyof T> {selected: T[K]}",
    "class Generic<T = User, K = keyof T> {selected!: T[K]}",
])
@pytest.mark.parametrize("expression", ["Generic", "Generic<User, 'id'>"])
def test_defaulted_alias_interface_and_class_fields(declarations, expression):
    artifacts = indexed_artifacts(expression, declarations)
    fields = rows(artifacts)["/items"]["fields"]
    for schema in (fields["request"]["body"]["content"][0]["schema"],
                   fields["responses"][0]["body"]["content"][0]["schema"]):
        selected = schema["properties"]["value"]["properties"]["selected"]
        if expression == "Generic":
            assert sorted(selected["anyOf"], key=str) == sorted([
                {"type": "number"}, {"type": ["string", "null"]}], key=str)
        else:
            assert selected == {"type": "number"}
    operation = artifacts["OpenAPI/api.json"]["paths"]["/items"]["post"]
    request = fields["request"]["body"]["content"][0]["schema"]
    value = {**request["properties"]["value"], "required": ["selected"]}
    assert operation["requestBody"]["content"]["application/json"]["schema"] == {
        **request, "properties": {"value": value}, "required": ["value"],
    }
    assert operation["responses"]["200"]["content"]["application/json"]["schema"] == fields["responses"][0]["body"]["content"][0]["schema"]


def test_defaults_resolve_in_declaration_scope_across_files():
    artifacts = indexed_artifacts("Forward<'id'>", """
import type {Generic} from './generic';
type Key = 'id';
interface Model {id: number}
type Forward<Key> = Generic;
""", {
        "generic.ts": """
import type {User} from './types';
type Key = 'email';
interface Model {email: string}
export type Generic<T = Model, K = keyof T, Selected = Key> = User[K | Selected];
""",
    })
    fields = rows(artifacts)["/items"]["fields"]
    for schema in (fields["request"]["body"]["content"][0]["schema"],
                   fields["responses"][0]["body"]["content"][0]["schema"]):
        assert schema["properties"]["value"] == {"type": ["string", "null"]}


@pytest.mark.parametrize("declaration", [
    "type Generic<K extends keyof User> = {selected: User[K]};",
    "interface Generic<K extends keyof User> {selected: User[K]}",
    "class Generic<K extends keyof User> {selected!: User[K]}",
])
def test_unbound_parameters_shadow_outer_names_without_using_constraints(declaration):
    artifacts = indexed_artifacts("Generic", "type K = 'id'; " + declaration)
    fields = rows(artifacts)["/items"]["fields"]
    for schema in (fields["request"]["body"]["content"][0]["schema"],
                   fields["responses"][0]["body"]["content"][0]["schema"]):
        assert schema["properties"]["value"] == {"$ref": "#/$defs/Generic"}
    component = artifacts["OpenAPI/api.json"]["components"]["schemas"]["Generic"]
    assert component["properties"]["selected"] == {"x-sade-unknown": "unresolved"}
