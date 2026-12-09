"""Express response evidence carries source locations and conditions through the public contracts."""

from .test_node_express_auth import rows, scan


def line_of(source, needle):
    return next(index + 2 for index, line in enumerate(source.splitlines()) if needle in line)


def evidence_for(api, status):
    return [entry for entry in api["fields"].get("response_evidence", [])
            if any(response["status_code"] == status for response in entry["responses"])]


def test_handler_response_evidence_preserves_its_write_location_and_shape():
    source = "app.post('/items',(req,res)=>res.status(201).json({ok:true}));"
    api = rows(scan(source))["/items"]
    entry, = evidence_for(api, "201")
    assert entry["basis"] == "handler"
    assert entry["source"] == {"file": "app.js", "line": line_of(source, "res.status")}
    assert entry["responses"] == api["fields"]["responses"]


def test_same_line_response_branches_keep_their_own_conditions():
    source = "app.get('/items',(req,res)=>{if(req.query.full) res.json({full:true}); else res.json({brief:true});});"
    api = rows(scan(source))["/items"]
    entries = evidence_for(api, "200")
    assert len(entries) == 2
    actual = {tuple(entry.get("conditions", [])): set(entry["responses"][0]["body"]["content"][0]["schema"]["properties"])
              for entry in entries}
    assert actual == {("req.query.full",): {"full"}, ("!(req.query.full)",): {"brief"}}


def test_source_helper_keeps_its_own_location_and_the_callers_condition():
    source = """
const {sendCsv}=require('./reply');
app.get('/items',(req,res)=>{
  if(req.query.csv) return sendCsv(res);
  res.json({ok:true});
});
"""
    artifact = scan(source, {"reply.js": "exports.sendCsv=res=>{\n  res.type('text/csv').send('id');\n};"})
    entry, = [entry for entry in evidence_for(rows(artifact)["/items"], "200") if entry["source"]["file"] == "reply.js"]
    assert entry["source"] == {"file": "reply.js", "line": 2}
    assert entry["conditions"] == ["req.query.csv"]
    assert entry["responses"][0]["body"]["content"][0]["media_type"] == "text/csv"


def test_middleware_and_error_responses_keep_source_and_scope():
    source = """
function requireAuth(req,res,next) {
  if(!req.headers.authorization) return res.status(401).json({error:'auth'});
  next();
}
app.get('/items',requireAuth,(req,res)=>res.json({ok:true}));
app.use((err,req,res,next)=>{
  res.status(500).json({error:'server'});
});
"""
    api = rows(scan(source))["/items"]
    rejection, = evidence_for(api, "401")
    assert rejection["source"] == {"file": "app.js", "line": line_of(source, "res.status(401)")}
    assert "!req.headers.authorization" in rejection["conditions"]
    assert any("middleware" in condition for condition in rejection["conditions"])
    error, = evidence_for(api, "500")
    assert error["basis"] == "conditional"
    assert error["source"] == {"file": "app.js", "line": line_of(source, "res.status(500)")}
    assert any("error middleware" in condition for condition in error["conditions"])


def test_modelled_library_rejection_is_conditional_at_its_registration():
    source = """
const {expressjwt:jwt}=require('express-jwt');
app.get('/items',jwt({}),(req,res)=>res.json({ok:true}));
"""
    api = rows(scan(source))["/items"]
    entry, = evidence_for(api, "401")
    assert entry["basis"] == "conditional"
    assert entry["source"] == {"file": "app.js", "line": line_of(source, "app.get")}
    assert any("express-jwt" in condition for condition in entry["conditions"])


def test_response_type_without_a_write_is_a_declaration():
    artifact = scan("require('./typed');", {"typed.ts": """
import express, {Response} from 'express';
const app=express();
app.get('/declared',(req,res:Response<{id:string}>)=>{});
app.listen(3001);
"""})
    entry, = evidence_for(rows(artifact)["/declared"], "200")
    assert entry["basis"] == "declared"
    assert entry["source"] == {"file": "typed.ts", "line": 4}


def test_response_deduplication_does_not_drop_distinct_write_locations():
    source = """
app.get('/items',(req,res)=>{
  if(req.query.full) return res.json({ok:true});
  return res.json({ok:true});
});
"""
    api = rows(scan(source))["/items"]
    assert len(api["fields"]["responses"]) == 1
    assert {entry["source"]["line"] for entry in evidence_for(api, "200")} == {
        line_of(source, "if(req.query"), line_of(source, "  return res"),
    }


def test_bodiless_responses_have_evidence_and_an_unread_response_does_not():
    artifact = scan("app.delete('/items',(req,res)=>res.sendStatus(204));\napp.get('/unknown',(req,res)=>{});")
    apis = rows(artifact)
    entry, = evidence_for(apis["/items"], "204")
    assert entry["responses"][0]["body"] == {"state": "absent"}
    assert not apis["/unknown"]["fields"].get("response_evidence")


def test_uninvoked_nested_function_is_not_an_established_response():
    artifact = scan("app.get('/items',(req,res)=>{const later=()=>res.sendStatus(418); res.json({ok:true});});")
    entry, = evidence_for(rows(artifact)["/items"], "418")
    assert entry["basis"] == "conditional"
    assert any("execution" in condition for condition in entry["conditions"])


def test_content_negotiation_callbacks_keep_the_selected_media_type():
    artifact = scan("app.get('/items',(req,res)=>res.format({json:()=>res.json({ok:true}),text:()=>res.send('ok')}));")
    entries = evidence_for(rows(artifact)["/items"], "200")
    assert {entry["responses"][0]["body"]["content"][0]["media_type"] for entry in entries} == {
        "application/json", "text/plain",
    }
    assert all(entry["basis"] == "handler" for entry in entries)
    assert all(any("content negotiation" in condition for condition in entry["conditions"]) for entry in entries)


def test_route_registration_and_ternary_conditions_are_preserved():
    artifact = scan("if(enabled) app.get('/items',(req,res)=>req.query.defer ? res.sendStatus(202) : res.sendStatus(204));")
    entries = rows(artifact)["/items"]["fields"]["response_evidence"]
    guards = {entry["responses"][0]["status_code"]: entry["conditions"] for entry in entries}
    assert guards == {"202": ["(enabled)", "req.query.defer"], "204": ["(enabled)", "!(req.query.defer)"]}


def test_early_success_middleware_is_evidence_without_changing_handler_responses():
    artifact = scan("""
function cached(req,res,next) { if(req.query.cached) return res.json({cached:true}); next(); }
app.get('/items',cached,(req,res)=>res.json({ok:true}));
""")
    api = rows(artifact)["/items"]
    assert len(api["fields"]["responses"]) == 1
    assert set(api["fields"]["responses"][0]["body"]["content"][0]["schema"]["properties"]) == {"ok"}
    cached, = [entry for entry in evidence_for(api, "200") if entry["source"]["line"] == 3]
    assert cached["basis"] == "conditional"
    assert "req.query.cached" in cached["conditions"]


def test_short_circuit_responses_keep_their_execution_guards():
    artifact = scan("app.get('/items',(req,res)=>{req.query.csv && res.send('csv'); req.query.empty || res.sendStatus(204);});")
    api = rows(artifact)["/items"]
    assert evidence_for(api, "200")[0]["conditions"] == ["req.query.csv"]
    assert evidence_for(api, "204")[0]["conditions"] == ["!(req.query.empty)"]


def test_switch_cases_are_distinct_without_assuming_fallthrough_behaviour():
    artifact = scan("app.get('/items',(req,res)=>{switch(req.query.format){case 'csv':res.json({ok:true});break;default:res.json({ok:true});}});")
    entries = evidence_for(rows(artifact)["/items"], "200")
    assert len(entries) == 2
    assert all(entry["basis"] == "conditional" for entry in entries)
    assert all(not any("nested function" in condition for condition in entry["conditions"]) for entry in entries)
    assert any(any("case 'csv'" in condition for condition in entry["conditions"]) for entry in entries)
    assert any(any("default" in condition for condition in entry["conditions"]) for entry in entries)


def test_response_in_a_loop_keeps_execution_uncertainty():
    artifact = scan("app.get('/items',(req,res)=>{for(const item of req.query.items) res.json({item});});")
    entry, = evidence_for(rows(artifact)["/items"], "200")
    assert entry["basis"] == "conditional"
    assert any("loop" in condition for condition in entry["conditions"])
    assert not any("nested function" in condition for condition in entry["conditions"])
