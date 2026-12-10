"""CommonJS helper exports retain their source and actual JavaScript receiver."""

import pytest

from .test_node_express_auth import rows, scan


def response(source, helpers, *, filename="helpers.js", extra=None):
    artifacts = scan(source + "\napp.get('/items',(req,res)=>res.json(result()));", {
        filename: helpers, **(extra or {}),
    })
    return rows(artifacts)["/items"]["fields"]["responses"][0]["body"]["content"][0]["schema"]


@pytest.mark.parametrize("separator", [",", ";"])
@pytest.mark.parametrize(("exported", "properties"), [("first", {"id": {"type": "integer"}}),
                                                       ("second", {"name": {"type": "string"}})])
def test_commonjs_keyed_export_assignments_resolve_destructured_aliases(separator, exported, properties):
    schema = response("const {" + exported + ":result}=require('./helpers');",
                      "module.exports.first=()=>({id:1})" + separator +
                      "module.exports.second=()=>({name:'two'});")
    assert schema["properties"] == properties


def test_commonjs_arrow_this_reads_the_original_sibling_export():
    schema = response("const {read:result}=require('./helpers');", """
module.exports.sibling=()=>({ok:true});
module.exports.read=()=>this.sibling();
""")
    assert schema["properties"] == {"ok": {"type": "boolean"}}


def test_rehousing_an_arrow_does_not_rebind_its_commonjs_this():
    schema = response("const {read}=require('./helpers'); const other={sibling:()=>({wrong:1}),read}; const result=()=>other.read();",
                      "module.exports.sibling=()=>({ok:true});module.exports.read=()=>this.sibling();")
    assert schema["properties"] == {"ok": {"type": "boolean"}}


def test_exported_local_arrow_keeps_its_commonjs_lexical_this():
    schema = response("const {read:result}=require('./helpers');",
                      "module.exports.sibling=()=>({ok:true});const read=()=>this.sibling();module.exports.read=read;")
    assert schema["properties"] == {"ok": {"type": "boolean"}}


def test_commonjs_normal_function_uses_the_actual_member_call_receiver():
    schema = response("const helpers=require('./helpers'); const result=()=>helpers.read();", """
module.exports.sibling=()=>({ok:true});
module.exports.read=function(){return this.sibling()};
""")
    assert schema["properties"] == {"ok": {"type": "boolean"}}


def test_commonjs_normal_function_can_be_called_on_an_unrelated_object():
    schema = response("const {read}=require('./helpers'); const other={sibling:()=>({other:1}),read}; const result=()=>other.read();",
                      "module.exports.sibling=()=>({wrong:true});module.exports.read=function(){return this.sibling()};")
    assert schema["properties"] == {"other": {"type": "integer"}}


@pytest.mark.parametrize(("source", "helpers", "filename", "extra"), [
    ("const {read:result}=require('./helpers');",
     "module.exports.sibling=()=>({wrong:1});module.exports.read=function(){return this.sibling()};", "helpers.js", {}),
    ("const {read:result}=require('./helpers');",
     "module.exports={sibling:()=>({wrong:1}),read(){return this.sibling()}};", "helpers.js", {}),
    ("import {read as result} from './helpers.mjs';",
     "export const sibling=()=>({wrong:1});export const read=()=>this.sibling();", "helpers.mjs", {}),
    ("import {read as result} from './helpers.js';",
     "export const sibling=()=>({wrong:1});export const read=()=>this.sibling();", "helpers.js",
     {"package.json": '{"name":"api","type":"module","dependencies":{"express":"4"}}'}),
    ("const {read:result}=require('./helpers');",
     "module.exports.sibling=()=>({old:1});const read=()=>this.sibling();module.exports={sibling:()=>({wrong:1}),read};",
     "helpers.js", {}),
    ("const {read:result}=require('./helpers');",
     "exports={};exports.sibling=()=>({wrong:1});module.exports.read=()=>this.sibling();", "helpers.js", {}),
    ("const {read:result}=require('./helpers');",
     "const module={exports:{}};module.exports.read=()=>({wrong:1}),module.exports.other=()=>true;", "helpers.js", {}),
    ("const {read:result}=require('./helpers');",
     "const exports={};exports.read=()=>({wrong:1}),exports.other=()=>true;", "helpers.js", {}),
])
def test_unproven_or_detached_this_does_not_borrow_exported_fields(source, helpers, filename, extra):
    assert response(source, helpers, filename=filename, extra=extra).get("state") == "unresolved"


@pytest.mark.parametrize("write", [
    "Object.assign(module.exports,{sibling:()=>({new:true})});",
    "delete module.exports.sibling;",
    "if(enabled)module.exports.sibling=()=>({new:true});",
])
@pytest.mark.parametrize("arrow", [True, False])
def test_export_receiver_mutation_or_escape_keeps_this_result_unknown(write, arrow):
    helper = ("module.exports.sibling=()=>({old:true});" + write +
              "module.exports.read=" + ("()=>this.sibling()" if arrow else "function(){return this.sibling()}") + ";")
    assert response("const h=require('./helpers');const result=()=>h.read();", helper).get("state") == "unresolved"


@pytest.mark.parametrize("write", [
    "h.sibling=()=>({new:true});",
    "delete h.sibling;",
    "Object.assign(h,{sibling:()=>({new:true})});",
])
@pytest.mark.parametrize("arrow", [True, False])
def test_importer_cannot_borrow_the_old_export_receiver_after_a_write(write, arrow):
    helper = ("module.exports.sibling=()=>({old:true});module.exports.read=" +
              ("()=>this.sibling()" if arrow else "function(){return this.sibling()}") + ";")
    assert response("const h=require('./helpers');" + write + "const result=()=>h.read();", helper).get("state") == "unresolved"


@pytest.mark.parametrize("write", ["delete exports.second;", "if(enabled)exports.second=()=>({new:true});"])
def test_mutated_direct_comma_export_is_unknown_without_losing_untouched_sibling(write):
    helpers = "exports.first=()=>({id:1}),exports.second=()=>({old:true});" + write
    assert response("const {second:result}=require('./helpers');", helpers).get("state") == "unresolved"
    assert response("const {first:result}=require('./helpers');", helpers)["properties"] == {"id": {"type": "integer"}}


@pytest.mark.parametrize("write", ["h.second=()=>({updated:1});", "delete h.second;"])
def test_importer_write_invalidates_only_the_changed_direct_export(write):
    helpers = "exports.first=()=>({id:1}),exports.second=()=>({old:true});"
    source = "const h=require('./helpers');" + write
    assert response(source + "const result=()=>h.second();", helpers).get("state") == "unresolved"
    assert response(source + "const result=()=>h.first();", helpers)["properties"] == {"id": {"type": "integer"}}


def test_opaque_namespace_escape_invalidates_direct_exports():
    assert response("const h=require('./helpers');Object.assign(h,{second:()=>({new:true})});const result=()=>h.second();",
                    "exports.first=()=>({id:1}),exports.second=()=>({old:true});").get("state") == "unresolved"


def test_whole_export_replacement_does_not_retain_previous_comma_export_keys():
    helpers = "module.exports.first=()=>({old:1}),module.exports.second=()=>true;module.exports={};"
    assert response("const {first:result}=require('./helpers');", helpers).get("state") == "unresolved"


def test_keyed_export_after_whole_replacement_still_resolves():
    helpers = "module.exports.first=()=>({old:1}),module.exports.second=()=>true;module.exports={};module.exports.first=()=>({new:1});"
    assert response("const {first:result}=require('./helpers');", helpers)["properties"] == {"new": {"type": "integer"}}


def test_exports_alias_still_points_to_old_object_after_whole_replacement():
    helpers = "module.exports={};exports.first=()=>({wrong:1}),exports.second=()=>true;"
    assert response("const {first:result}=require('./helpers');", helpers).get("state") == "unresolved"


@pytest.mark.parametrize("helpers", [
    "module.exports={first:()=>({id:1}),second:()=>({old:true})};",
    "module.exports={};module.exports.first=()=>({id:1}),module.exports.second=()=>({old:true});",
])
@pytest.mark.parametrize("inside", [True, False])
def test_whole_export_known_property_mutation_preserves_only_untouched_siblings(helpers, inside):
    source = "const h=require('./helpers');"
    if inside:
        helpers += "delete module.exports.second;"
    else:
        source += "h.second=()=>({new:true});"
    assert response(source + "const result=()=>h.second();", helpers).get("state") == "unresolved"
    assert response(source + "const result=()=>h.first();", helpers)["properties"] == {"id": {"type": "integer"}}


def test_whole_export_normal_method_cannot_borrow_mutated_receiver_fields():
    helpers = "module.exports={sibling:()=>({old:true}),read(){return this.sibling()}};"
    source = "const h=require('./helpers');h.sibling=()=>({new:true});const result=()=>h.read();"
    assert response(source, helpers).get("state") == "unresolved"


def test_conditional_whole_replacement_does_not_reuse_old_keyed_exports():
    helpers = "exports.foo=()=>({old:1}),exports.bar=()=>0;if(true)module.exports={foo:()=>({new:1})};"
    assert response("const h=require('./helpers');const result=()=>h.foo();", helpers).get("state") == "unresolved"


@pytest.mark.parametrize("write", ["delete this.foo;", "this.foo=()=>({new:1});", "Object.assign(this,{foo:()=>({new:1})});"])
def test_wrapper_this_mutation_invalidates_direct_property_read(write):
    helpers = "exports.foo=()=>({old:1}),exports.bar=()=>0;" + write
    assert response("const h=require('./helpers');const result=()=>h.foo();", helpers).get("state") == "unresolved"


@pytest.mark.parametrize("warmup", ["", "run();"])
def test_mutated_commonjs_dependency_does_not_reuse_cached_route_path(warmup):
    helpers = "exports.path=()=>'/stale',exports.read=()=>this.path();"
    source = ("const h=require('./helpers');const run=()=>h.read();" + warmup +
              "delete h.path;app.get(run(),(req,res)=>res.send('hello'));app.get('/ping',(req,res)=>res.send('pong'));")
    assert set(rows(scan(source, {"helpers.js": helpers}))) == {"/ping"}


def test_unused_importer_property_write_preserves_sibling_helper_result():
    helpers = "exports.foo=()=>({ok:true}),exports.read=()=>this.foo();"
    assert response("const h=require('./helpers');h.unused=123;const result=()=>h.read();", helpers)["properties"] == {"ok": {"type": "boolean"}}


def test_shadowed_exports_reassignment_does_not_invalidate_actual_wrapper():
    helpers = "function f(exports){exports={}}exports.foo=()=>({ok:true}),exports.read=()=>this.foo();"
    assert response("const {read:result}=require('./helpers');", helpers)["properties"] == {"ok": {"type": "boolean"}}
