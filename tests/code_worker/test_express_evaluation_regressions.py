"""Express scan evidence survives the public analysis, mapping and API contracts."""

import json

import pytest

from sade_analysis_worker.mapping import MappingInputs, build_results
from sade_analysis_worker.mapping.inventory import CodeRef
from sade_analysis_worker.mapping.priority import code_anonymous
from sade_backend.models import ApiCode
from sade_code_worker.analysis.sensitive.mapping import mapping_payload
from sade_code_worker.analysis.sensitive.pipeline import analyze
from sade_code_worker.analysis.sensitive.validation import validate_bundle

from .test_node_mongoose_results import response
from .test_node_proxy_services import application
from .test_node_scan import _apis, _scan


@pytest.mark.parametrize("compose", [False, True], ids=["local-candidate", "compose-confirmed"])
def test_prefix_receiver_and_database_entry_survive_default_analysis(compose):
    gateway_host, receiver_host = ("relay", "records") if compose else ("localhost", "localhost")
    files = {
        **application("emitter", "const axios=require('axios');"
                      "app.post('/emit',async(req,res)=>{await axios.post('http://" + gateway_host
                      + ":8100/records/events/created',{payload:req.body.payload});res.json({ok:true})});app.listen(7100);"),
        **application("relay", "app.use('/records',require('express-http-proxy')('http://" + receiver_host
                      + ":8101'));app.get('/health',(req,res)=>res.json({ok:true}));app.listen(8100);"),
        **application("records", "const {lookup}=require('./repository');"
                      "app.use('/events',async(req,res)=>{const {payload}=req.body;"
                      "await lookup(payload);return res.json({ok:true})});app.listen(8101);", manifest={
                          "name": "records", "scripts": {"start": "node app.js"},
                          "dependencies": {"express": "4", "mongoose": "8"},
                      }),
        "records/repository.js": "const db=require('mongoose');\n"
                                 "db.connect('mongodb://database/records');\n"
                                 "const Record=db.model('Record',new db.Schema({email:String}));\n"
                                 "exports.lookup=async payload=>await Record.findOne({email:payload.email});\n",
    }
    if compose:
        files["compose.yml"] = ("services:\n  emitter:\n    build: ./emitter\n"
                                "  relay:\n    build: ./relay\n  records:\n    build: ./records\n")
    artifacts = _scan(files)
    bundle = {"inventory": artifacts["code_inventory.json"], "flow": artifacts["code_flow.json"],
              "openapi": {name[8:-5]: doc for name, doc in artifacts.items() if name.startswith("OpenAPI/")}}
    validate_bundle(bundle)
    api = _apis(artifacts)[("records", "*", "/events")]
    assert api["code"]["match_kind"] == "prefix_handler"
    assert api["fields"]["request"]["body"]["content"][0]["schema"]["properties"] == {
        "payload": {"state": "unresolved"},
    }
    assert len([a for a in bundle["inventory"]["apis"] if a["service"]["name"] == "records"]) == 1
    access, = [edge for edge in bundle["flow"]["edges"] if edge["kind"] == "database_access"
               and edge.get("entry_api") == {"method": "*", "path": "/events"}]
    assert access["to"] is not None and access["resolution"] == "resolved"
    evidence = access["evidence"][0]
    assert evidence["file"] == "records/repository.js"
    assert "Record.findOne" in files[evidence["file"]].splitlines()[evidence["line"] - 1]
    call, = [edge["http_call"] for edge in bundle["flow"]["edges"] if edge["kind"] == "http_call"]
    assert call["transport"] == {"scheme": "http", "host": gateway_host, "port": 8100}
    assert call["path"] == "/records/events/created"
    forwarding = call["forwarding"]
    assert (forwarding["service"], forwarding["path"]) == ("records", "/events/created")
    receiver = {"method": "*", "path": "/events"}
    if compose:
        assert forwarding["resolution"] == "resolved" and forwarding["receiver"] == receiver
        assert "receiver_candidate" not in forwarding
    else:
        assert forwarding["resolution"] == "candidate" and forwarding["receiver_candidate"] == receiver
        assert forwarding["conditions"] and "receiver" not in forwarding

    report, _ = analyze(bundle, {}, "2026-12-11T00:00:00Z")
    payload, issues = mapping_payload(bundle, report)
    index = bundle["inventory"]["apis"].index(api)
    assert any(field["target"]["inventory_at"] == f"/apis/{index}"
               and field["target"]["location"] == "request.body" for field in report["fields"])
    # Prefix identities are retained; the field mapper explicitly requires a concrete HTTP method.
    assert any(issue["code"] == "API_IDENTITY_UNRESOLVED" and issue["at"] == f"/apis/{index}" for issue in issues)
    assert not any(field["service"] == "records" for field in payload)
    assert api["code"]["match_kind"] == "prefix_handler" and access["entry_api"]["method"] == "*"


def test_awaited_person_documents_keep_lineage_through_mapping_and_backend():
    files = {
        "package.json": json.dumps({"name": "people", "scripts": {"start": "node app.js"},
                                    "dependencies": {"express": "4", "mongoose": "8", "bcrypt": "5", "jsonwebtoken": "9"}}),
        "models.js": """const db=require('mongoose');
const PostalAddress=db.model('PostalAddress',new db.Schema({
  street:String,postalCode:String,city:String,country:String,password:String
},{toJSON:{transform(doc,ret){delete ret.country;delete ret.password;}}}));
const Person=db.model('Person',new db.Schema({
  email:String,password:String,salt:String,address:{type:db.Schema.Types.ObjectId,ref:'PostalAddress'}
},{toJSON:{transform(doc,ret){delete ret.password;delete ret.salt;}}}));
module.exports={Person,PostalAddress};
""",
        "service.js": """const {Person}=require('./models');
const bcrypt=require('bcrypt');
const jwt=require('jsonwebtoken');
exports.load=async email=>await Person.findOne({email}).populate('address');
exports.digest=async value=>await bcrypt.hash(value,10);
exports.signEmail=value=>jwt.sign({email:value},'fixture-key');
""",
        "app.js": """const app=require('express')();
const {load,digest,signEmail}=require('./service');
app.post('/people',async(req,res)=>{
  const person=await load(req.body.email);
  await digest(person.password);
  const token=signEmail(person.email);
  return res.json({person,token});
});app.listen(3100);
""",
    }
    artifacts = _scan(files)
    bundle = {"inventory": artifacts["code_inventory.json"], "flow": artifacts["code_flow.json"],
              "openapi": {"people": artifacts["OpenAPI/people.json"]}}
    validate_bundle(bundle)
    api, = bundle["inventory"]["apis"]
    taint = api["code"]["privacy_taint"]
    request = [f for f in taint["findings"] if not f["source"].get("kind")]
    assert [(f["source"]["field"], f["sink"]["kind"]) for f in request] == [("email", "database")]
    database = [f for f in taint["findings"] if f["source"].get("kind") == "database_document"]
    assert {f["source"]["field"] for f in database} == {"email", "address.street", "address.postalCode", "address.city"}
    assert all(f["sink"]["kind"] == "response" for f in database)
    events = taint["transformations"]
    for source in [f["source"] for f in database] + [e["source"] for e in events]:
        assert source["kind"] == "database_document"
        assert source["file"] == "service.js"
        assert "Person.findOne" in files[source["file"]].splitlines()[source["line"] - 1]
        assert source["model"] == ("PostalAddress" if source["field"].startswith("address.") else "Person")
        schema_field = source["schema_field"]
        assert schema_field["file"] == "models.js"
        assert source["field"].split(".")[-1] + ":String" in files["models.js"].splitlines()[schema_field["line"] - 1]
    postal = [f for f in database if f["source"]["model"] == "PostalAddress"]
    assert all("address" in f["source"]["types"] for f in postal)
    assert {(e["source"]["field"], e["operation"]["kind"]) for e in events} == {
        ("password", "hash"), ("email", "token_sign"),
    }
    assert all(e["source"]["kind"] == "database_document" and e["source"]["model"] == "Person" for e in events)
    signed, = [f for f in database if f.get("transformations")]
    sign_event, = [e for e in events if e["operation"]["kind"] == "token_sign"]
    assert signed["source"] == sign_event["source"]
    assert signed["transformations"] == [sign_event["operation"]]
    global_events = bundle["flow"]["privacy_flows"]["transformations"]
    assert [{k: v for k, v in event.items() if k != "entry_api"} for event in global_events] == events
    assert all(e["entry_api"] == {"service": "people", "method": "POST", "path": "/people"} for e in global_events)
    # Imported helper type inference is separate from the source-backed serializer privacy trace.
    assert response(artifacts)["properties"] == {"person": {"state": "unresolved"}, "token": {"type": "string"}}

    report, _ = analyze(bundle, {}, "2026-12-11T00:00:00Z")
    sensitive, issues = mapping_payload(bundle, report)
    assert not issues
    email, = [field for field in report["fields"] if field["target"]["location"] == "request.body"
              and field["target"]["path"] == [{"property": "email"}]]
    assert email["state"] == "unresolved"
    assert any(match["type_id"] == "email" and not match["excluded"] for match in email["matches"])
    assert not any(field["labels"] for field in sensitive if field["direction"] == "request" and field["part"] == "body")
    inputs = MappingInputs("person-lineage", code_inventory=bundle["inventory"], code_flow=bundle["flow"],
                           generated_specs=tuple(bundle["openapi"].values()), code_sensitive=sensitive, code_analysis=report)
    assert code_anonymous(CodeRef(index=0, api=api, full_path="/people", inputs=inputs)) is True
    mapped, _ = build_results(inputs)
    mapped_api, = mapped["sade.apis"]
    backend = ApiCode.model_validate(mapped_api["sade.code"])
    assert backend.privacy_taint.model_dump(exclude_none=True) == taint
    assert mapped_api["sade.access"]["auth"]["code"] == "not_declared"
