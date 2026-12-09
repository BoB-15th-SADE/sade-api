"""Finite TypeScript indexed access types reach Express request/response contracts."""

import pytest

from .test_node_express_auth import rows, scan


def indexed_artifacts(expression):
    return scan("require('./typed');", {
        "types.ts": "export interface User { id: number; email: string | null; }\n"
                    "export type UserKey = 'id' | 'email';\n",
        "typed.ts": """
import express, {Request, Response} from 'express';
import type {User, UserKey} from './types';
const app = express();
type Selected<K extends keyof User> = User[K];
app.post('/items', (req: Request<{}, {}, {value: VALUE}>, res: Response<{value: VALUE}>) => {});
app.listen(3001);
""".replace("VALUE", expression),
    })


@pytest.mark.parametrize("expression", [
    "User['id' | 'email']", "User['email' | 'id']",
])
def test_finite_indexed_access_preserves_every_selected_type(expression):
    artifacts = indexed_artifacts(expression)
    fields = rows(artifacts)["/items"]["fields"]
    request = fields["request"]["body"]["content"][0]["schema"]
    response = fields["responses"][0]["body"]["content"][0]["schema"]
    selected = {"anyOf": [{"type": "number"}, {"type": ["string", "null"]}]}
    # Union ordering does not change the accepted values.
    for schema in (request, response):
        actual = schema["properties"]["value"]
        assert sorted(actual["anyOf"], key=str) == sorted(selected["anyOf"], key=str)
    operation = artifacts["OpenAPI/api.json"]["paths"]["/items"]["post"]
    assert operation["requestBody"]["content"]["application/json"]["schema"] == request
    assert operation["responses"]["200"]["content"]["application/json"]["schema"] == response
    assert fields["response_evidence"][0]["responses"] == fields["responses"]


@pytest.mark.parametrize("expression", [
    "User['id' | 'missing']", "User[string]", "User['id' | string]", "User[UnknownKey]",
    "User['id' | undefined]", "User['id' | void]", "Selected<'id' | undefined>",
    "User[UserKey]", "User[keyof User]", "Selected<UserKey>",
    "({id: number} & Record<string, number | string>)[keyof ({id: number} & Record<string, number | string>)]",
    "{id: number; [key: string]: number | string}[keyof {id: number; [key: string]: number | string}]",
])
def test_unproven_index_keys_do_not_publish_a_partial_type(expression):
    fields = rows(indexed_artifacts(expression))["/items"]["fields"]
    for schema in (fields["request"]["body"]["content"][0]["schema"],
                   fields["responses"][0]["body"]["content"][0]["schema"]):
        assert schema["properties"]["value"] == {"state": "unresolved"}


@pytest.mark.parametrize(("expression", "expected"), [
    ("User['id']", {"type": "number"}),
    ("Array<number>[number]", {"type": "number"}),
    ("{first: number; second: number}['first' | 'second']", {"type": "number"}),
])
def test_single_and_duplicate_selected_types_do_not_add_an_extra_union(expression, expected):
    fields = rows(indexed_artifacts(expression))["/items"]["fields"]
    assert fields["request"]["body"]["content"][0]["schema"]["properties"]["value"] == expected
    assert fields["responses"][0]["body"]["content"][0]["schema"]["properties"]["value"] == expected
