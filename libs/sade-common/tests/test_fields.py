from sade_common import field_key, field_name, flatten_fields


def code_doc(fields, defs=None):
    api = {"service": {"name": "s"}, "method": "GET", "path": "/x", "fields": fields, "code": {}}
    return {"apis": [api], "$defs": defs or {}}, api


def body(schema, media="application/json"):
    return {"content": [{"media_type": media, "schema": schema}]}


def ok_response(schema, media="application/json"):
    return [{"status_code": "200", "headers": [], "body": body(schema, media)}]


def rows_by_name(flattened):
    return {row["name"]: row for row in flattened.rows}


def test_code_rows_have_keys_and_types():
    doc, api = code_doc(
        {
            "request": {
                "parameters": [
                    {"in": "path", "name": "id", "schema": {"type": "integer"}},
                    {"in": "header", "name": "X-Token", "schema": {"type": "string"}},
                ],
                "body": {"state": "absent"},
            },
            "responses": [
                {
                    "status_code": "200",
                    "headers": [{"name": "ETag", "schema": {"type": "string"}}],
                    "body": body({"type": "object", "properties": {"items": {"type": "array", "items": {"type": "object", "properties": {"price": {"type": "number"}}}}}}),
                }
            ],
        }
    )
    result = flatten_fields(doc, api=api)
    assert result.comparable
    assert [(r["direction"], r["part"], r["name"], r["type"], r["status_code"], r["mime_type"]) for r in result.rows] == [
        ("request", "path", "id", "int", None, None),
        ("request", "header", "x-token", "str", None, None),
        ("response", "header", "etag", "str", "200", None),
        ("response", "body", "items", "arr", "200", "application/json"),
        ("response", "body", "items[]", "obj", "200", "application/json"),
        ("response", "body", "items[].price", "num", "200", "application/json"),
    ]
    assert result.rows[-1]["field_path"] == ["items", "[]", "price"]
    assert field_key(result.rows[-1]) == ("response", "body", ("items", "[]", "price"), "200", "application/json")


def test_recursive_ref_stops_with_obj():
    defs = {"Node": {"type": "object", "properties": {"name": {"type": "string"}, "child": {"$ref": "#/$defs/Node"}}}}
    doc, api = code_doc({"request": {"parameters": [], "body": {"state": "absent"}}, "responses": ok_response({"$ref": "#/$defs/Node"})}, defs)
    rows = rows_by_name(flatten_fields(doc, api=api))
    assert list(rows) == ["name", "child"]
    assert rows["child"]["type"] == "obj"


def test_same_type_on_two_branches_is_not_recursion():
    defs = {"Money": {"type": "object", "properties": {"amount": {"type": "integer"}}}}
    schema = {"type": "object", "properties": {"price": {"$ref": "#/$defs/Money"}, "tax": {"$ref": "#/$defs/Money"}}}
    doc, api = code_doc({"request": {"parameters": [], "body": {"state": "absent"}}, "responses": ok_response(schema)}, defs)
    assert set(rows_by_name(flatten_fields(doc, api=api))) == {"price", "price.amount", "tax", "tax.amount"}


def test_finite_paths_are_not_cut_at_ten_segments():
    schema = {"type": "string"}
    for _ in range(14):
        schema = {"type": "object", "properties": {"a": schema}}
    doc, api = code_doc({"request": {"parameters": [], "body": {"state": "absent"}}, "responses": ok_response(schema)})
    rows = flatten_fields(doc, api=api).rows
    assert max(len(r["field_path"]) for r in rows) == 14


def test_compositions_and_additional_properties():
    schema = {
        "allOf": [
            {"type": "object", "properties": {"id": {"type": "string"}}},
            {"properties": {"meta": {"type": "object", "additionalProperties": {"type": "integer"}}}},
        ],
        "oneOf": [{"properties": {"card": {"type": "string"}}}, {"properties": {"bank": {"type": "string"}}}],
        "anyOf": [{"properties": {"id": {"type": "integer"}}}],
    }
    doc, api = code_doc({"request": {"parameters": [], "body": body(schema)}, "responses": []})
    rows = rows_by_name(flatten_fields(doc, api=api))
    assert list(rows) == ["id", "meta", "meta.{key}", "card", "bank"]
    assert rows["id"]["type"] == "str"  # first known type wins
    assert rows["meta.{key}"]["type"] == "int"


def test_type_rules():
    schema = {
        "type": "object",
        "properties": {
            "nullable": {"type": ["null", "integer"]},
            "unresolved": {"state": "unresolved", "type": "object"},
            "untyped": {},
            "any_of_null": {"anyOf": [{"type": "null"}, {"type": "boolean"}]},
        },
    }
    doc, api = code_doc({"request": {"parameters": [], "body": body(schema)}, "responses": []})
    rows = rows_by_name(flatten_fields(doc, api=api))
    assert {name: row["type"] for name, row in rows.items()} == {"nullable": "int", "unresolved": "unknown", "untyped": "unknown", "any_of_null": "bool"}


def test_body_states_and_null_parts():
    doc, api = code_doc({"request": {"parameters": [], "body": {"state": "absent"}}, "responses": [{"status_code": "204", "headers": [], "body": {"state": "absent"}}]})
    result = flatten_fields(doc, api=api)
    assert result.rows == [] and result.comparable

    for fields in (
        {"request": {"parameters": None, "body": {"state": "absent"}}, "responses": []},
        {"request": {"parameters": [], "body": {"state": "unresolved"}}, "responses": []},
        {"request": {"parameters": [], "body": {"state": "absent"}}, "responses": None},
        {"request": {"parameters": [], "body": {"state": "absent"}}, "responses": [{"status_code": "200", "headers": None, "body": {"state": "absent"}}]},
    ):
        doc, api = code_doc(fields)
        assert flatten_fields(doc, api=api).comparable is False


def test_dotted_names_are_one_segment():
    schema = {"type": "object", "properties": {"a.b": {"type": "string"}, "a": {"type": "object", "properties": {"b": {"type": "string"}}}}}
    doc, api = code_doc({"request": {"parameters": [], "body": body(schema)}, "responses": []})
    rows = flatten_fields(doc, api=api).rows
    assert [(r["field_path"], r["name"]) for r in rows] == [(["a.b"], '"a.b"'), (["a"], "a"), (["a", "b"], "a.b")]
    assert field_name(["x", "[]", "y[0]"]) == 'x[]."y[0]"'


def test_openapi_operation():
    doc = {
        "openapi": "3.1.0",
        "paths": {
            "/users/{id}": {
                "parameters": [{"in": "path", "name": "id", "schema": {"type": "string"}}],
                "post": {
                    "parameters": [{"$ref": "#/components/parameters/Trace"}],
                    "requestBody": {"$ref": "#/components/requestBodies/User"},
                    "responses": {
                        "201": {"description": "", "headers": {"X-Id": {"schema": {"type": "string"}}}, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/User"}}}},
                        "default": {"$ref": "#/components/responses/Error"},
                    },
                },
            }
        },
        "components": {
            "parameters": {"Trace": {"in": "header", "name": "X-Trace", "schema": {"type": "string"}}},
            "requestBodies": {"User": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/User"}}}}},
            "responses": {"Error": {"description": "", "content": {"application/problem+json": {"schema": {"type": "object", "properties": {"title": {"type": "string"}}}}}}},
            "schemas": {"User": {"type": "object", "properties": {"name": {"type": "string"}, "secret": {"x-sade-unknown": "unresolved"}}}},
        },
    }
    result = flatten_fields(doc, path="/users/{id}", method="post")
    assert result.comparable
    assert [(r["direction"], r["part"], r["name"], r["type"], r["status_code"], r["mime_type"]) for r in result.rows] == [
        ("request", "path", "id", "str", None, None),
        ("request", "header", "x-trace", "str", None, None),
        ("request", "body", "name", "str", None, "application/json"),
        ("request", "body", "secret", "unknown", None, "application/json"),
        ("response", "header", "x-id", "str", "201", None),
        ("response", "body", "name", "str", "201", "application/json"),
        ("response", "body", "secret", "unknown", "201", "application/json"),
        ("response", "body", "title", "str", "default", "application/problem+json"),
    ]


def test_openapi_without_responses_is_not_comparable():
    doc = {"openapi": "3.1.0", "paths": {"/a": {"get": {}}}}
    result = flatten_fields(doc, path="/a", method="GET")
    assert result.rows == [] and result.comparable is False


# ---- PR #15 review: partly unresolved schemas, merging branch items --------------------------


def test_unresolved_schema_keeps_known_properties_and_is_not_comparable():
    # shape from the .NET scanner: declared properties kept, external base class unknown
    user = {"type": "object", "x-sade-unknown": "inherited-members-of-external-base", "properties": {"email": {"type": "string"}}}
    schema = {"type": "object", "properties": {"user": user}}
    doc, api = code_doc({"request": {"parameters": [], "body": {"state": "absent"}}, "responses": ok_response(schema)})
    result = flatten_fields(doc, api=api)
    assert [(r["name"], r["type"]) for r in result.rows] == [("user", "unknown"), ("user.email", "str")]
    assert result.comparable is False


def test_unresolved_body_root_keeps_known_properties_in_openapi():
    doc = {
        "openapi": "3.1.0",
        "paths": {"/a": {"get": {"responses": {"200": {"description": "", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Account"}}}}}}}},
        "components": {"schemas": {"Account": {"x-sade-unknown": "inherited-members-of-external-base", "properties": {"phone": {"type": "string"}}}}},
    }
    result = flatten_fields(doc, path="/a", method="GET")
    assert [r["name"] for r in result.rows] == ["phone"] and result.comparable is False


def test_unresolved_schema_without_known_children_stays_comparable():
    schema = {"type": "object", "properties": {"legacy": {"x-sade-unknown": "unresolved"}}}
    doc, api = code_doc({"request": {"parameters": [], "body": {"state": "absent"}}, "responses": ok_response(schema)})
    result = flatten_fields(doc, api=api)
    assert [(r["name"], r["type"]) for r in result.rows] == [("legacy", "unknown")] and result.comparable is True


def test_array_items_of_every_branch_are_merged():
    schema = {
        "anyOf": [
            {"type": "array", "items": {"type": "object", "properties": {"email": {"type": "string"}}}},
            {"type": "array", "items": {"$ref": "#/$defs/Phone"}},
        ]
    }
    defs = {"Phone": {"type": "object", "properties": {"phone": {"type": "string"}}}}
    doc, api = code_doc({"request": {"parameters": [], "body": {"state": "absent"}}, "responses": ok_response({"type": "object", "properties": {"contacts": schema}})}, defs)
    result = flatten_fields(doc, api=api)
    assert [(r["name"], r["type"]) for r in result.rows] == [("contacts", "arr"), ("contacts[]", "obj"), ("contacts[].email", "str"), ("contacts[].phone", "str")]
    assert result.comparable is True


def test_map_values_of_every_branch_are_merged():
    schema = {
        "oneOf": [
            {"type": "object", "additionalProperties": {"type": "object", "properties": {"a": {"type": "integer"}}}},
            {"type": "object", "additionalProperties": {"type": "object", "properties": {"b": {"type": "boolean"}}}},
        ]
    }
    doc, api = code_doc({"request": {"parameters": [], "body": body({"type": "object", "properties": {"attrs": schema}})}, "responses": []})
    rows = rows_by_name(flatten_fields(doc, api=api))
    assert list(rows) == ["attrs", "attrs.{key}", "attrs.{key}.a", "attrs.{key}.b"]
    assert (rows["attrs.{key}.a"]["type"], rows["attrs.{key}.b"]["type"]) == ("int", "bool")


def test_same_property_in_two_branches_merges_its_children():
    schema = {
        "anyOf": [
            {"properties": {"owner": {"type": "object", "properties": {"email": {"type": "string"}}}}},
            {"properties": {"owner": {"type": "object", "properties": {"phone": {"type": "string"}}}}},
        ]
    }
    doc, api = code_doc({"request": {"parameters": [], "body": body(schema)}, "responses": []})
    assert [r["name"] for r in flatten_fields(doc, api=api).rows] == ["owner", "owner.email", "owner.phone"]
