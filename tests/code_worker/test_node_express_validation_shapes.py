"""Zod object masks retain field requirements through the public scan."""

import pytest

from .test_node_express_auth import rows, scan


def body_schemas(shape, modifier, setup=""):
    artifacts = scan("const {z}=require('zod');\n" + setup + "\n"
                     "const schema=z.object(" + shape + ")." + modifier + ";\n"
                     "app.post('/items',(req,res)=>{schema.parse(req.body);res.json({ok:true});});")
    inventory = rows(artifacts)["/items"]["fields"]["request"]["body"]["content"][0]["schema"]
    operation = artifacts["OpenAPI/api.json"]["paths"]["/items"]["post"]
    return inventory, operation["requestBody"]["content"]["application/json"]["schema"]


@pytest.mark.parametrize(("shape", "modifier", "required"), [
    ("{id:z.string(),email:z.string()}", "partial({email:true})", {"id"}),
    ("{id:z.string(),email:z.string()}", "partial({['email']:true})", {"id"}),
    ("{id:z.string(),email:z.string()}", "partial({id:false,email:true})", {"id"}),
    ("{id:z.string(),email:z.string()}", "partial({email:false})", {"id", "email"}),
    ("{id:z.string(),email:z.string()}", "partial({})", {"id", "email"}),
    ("{id:z.string().optional(),email:z.string().optional()}", "required({email:true})", {"email"}),
    ("{id:z.string().optional(),email:z.string().optional()}", "required({['email']:true})", {"email"}),
    ("{id:z.string().optional(),email:z.string().optional()}", "required({id:false,email:true})", {"email"}),
    ("{id:z.string(),email:z.string().optional()}", "required({id:false})", {"id"}),
    ("{id:z.string().optional(),email:z.string().optional()}", "required({})", set()),
    ("{id:z.string(),email:z.string()}", "partial()", set()),
    ("{id:z.string().optional(),email:z.string().optional()}", "required()", {"id", "email"}),
])
def test_zod_masks_change_only_selected_top_level_requirements(shape, modifier, required):
    inventory, openapi = body_schemas(shape, modifier)
    for schema in (inventory, openapi):
        assert set(schema["properties"]) == {"id", "email"}
        assert schema["properties"]["email"]["type"] == "string"
    assert set(openapi.get("required", [])) == required


@pytest.mark.parametrize(("modifier", "required"), [
    ("partial({profile:true})", {"id"}),
    ("partial({profile:false})", {"id", "profile"}),
    ("partial().required({profile:true})", {"profile"}),
])
def test_zod_masks_preserve_nested_shape_and_requirements(modifier, required):
    shape = "{id:z.string(),profile:z.object({email:z.string(),nickname:z.string().optional()})}"
    inventory, openapi = body_schemas(shape, modifier)
    for schema in (inventory, openapi):
        profile = schema["properties"]["profile"]
        assert set(profile["properties"]) == {"email", "nickname"}
    assert set(openapi.get("required", [])) == required
    assert openapi["properties"]["profile"]["required"] == ["email"]


@pytest.mark.parametrize("mask", [
    "runtimeMask", "{email:runtimeFlag}", "{email:true,...runtimeMask}",
    "{email:true,[runtimeKey]:true}", "{email:true,missing:true}", "{email:'yes'}",
])
@pytest.mark.parametrize("method", ["partial", "required"])
def test_unresolved_zod_masks_do_not_invent_requirements(mask, method):
    shape = "{id:z.string(),email:z.string().optional()}"
    inventory, openapi = body_schemas(shape, method + "(" + mask + ")")
    assert inventory["state"] == "unresolved"
    assert openapi["x-sade-unknown"]
    assert "required" not in openapi


@pytest.mark.parametrize(("shape", "modifier", "required"), [
    ("{id:z.string(),email:z.string()}", "partial(mask)", ["id"]),
    ("{id:z.string(),email:z.string()}", "partial({[key]:true})", ["id"]),
    ("{id:z.string().optional(),email:z.string().optional()}", "required(mask)", ["email"]),
    ("{id:z.string().optional(),email:z.string().optional()}", "required({[key]:true})", ["email"]),
])
def test_zod_mask_aliases_use_their_declaration_context(shape, modifier, required):
    inventory, openapi = body_schemas(shape, modifier,
                                     "const selected=true;const key='email';const mask={id:false,email:selected};")
    assert set(inventory["properties"]) == {"id", "email"}
    assert openapi["required"] == required
