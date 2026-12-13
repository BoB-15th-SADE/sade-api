"""Unknown Express access policies retain source-backed diagnostic conditions."""

import pytest

from .test_node_express_auth import rows, scan
from .test_node_express_business_errors import business


@pytest.mark.parametrize("body,setup,reasons", [
    (
        "unread(req);return res.json({ok:true});", "",
        {"express_credential_call_unresolved"},
    ),
    (
        "try{return res.json(await vendor.execute(req.body))}catch(error){next(error)}",
        "const vendor=require('vendor');",
        {"express_business_error_forwarded", "express_business_call_unresolved"},
    ),
    (
        "try{return res.json(await work(req.body))}catch(error){next(error)}",
        "const vendor=require('vendor');async function work(data){return vendor.execute(data)}",
        {"express_business_error_forwarded", "express_business_call_unresolved"},
    ),
    (
        "return next(new Error(403));", "",
        {"express_error_forward_unresolved"},
    ),
    (
        "if(!req.headers.authorization)return res.status(401);return res.json({ok:true});", "",
        {"express_rejection_incomplete"},
    ),
    (
        "req.get(runtimeHeader);return res.json({ok:true});", "",
        {"express_header_name_unresolved"},
    ),
])
def test_unknown_conditions_identify_the_actual_unresolved_branch(body, setup, reasons):
    evidence = rows(business(body, setup=setup))["/items"]["code"]["auth_evidence"]
    assert evidence["mode"] == "unknown"
    assert {"express_access_unresolved", *reasons} <= set(evidence["conditions"])
    assert evidence["conditions"] == sorted(set(evidence["conditions"]))
    assert set(evidence) == {"mode", "conditions", "declarations", "checks"}
    if "express_credential_call_unresolved" in reasons:
        assert "express_business_error_forwarded" not in evidence["conditions"]
    if "express_business_call_unresolved" in reasons:
        assert "express_credential_call_unresolved" not in evidence["conditions"]


@pytest.mark.parametrize("source,reason", [
    (
        "function early(req,res,next){res.json({ok:true});}"
        "app.get('/items',early,(req,res)=>res.json({ok:true}));",
        "express_middleware_response_unresolved",
    ),
    (
        "function forward(req,res,next){next()}"
        "function gate(req,res,next){forward(req,res,next);if(!req.headers.authorization)return res.sendStatus(401);next()}"
        "app.get('/items',gate,(req,res)=>res.json({ok:true}));",
        "express_helper_continuation_unresolved",
    ),
])
def test_unknown_middleware_control_flow_keeps_its_distinct_reason(source, reason):
    evidence = rows(scan(source))["/items"]["code"]["auth_evidence"]
    assert evidence["mode"] == "unknown"
    assert reason in evidence["conditions"]


def test_repeated_unread_calls_do_not_duplicate_or_expose_source_values():
    artifact = scan("""
app.get('/items',(req,res)=>{
    unread(req,'private-diagnostic-fixture');
    unread(req,'another-private-fixture');
    return res.json({ok:true});
});
""")
    evidence = rows(artifact)["/items"]["code"]["auth_evidence"]
    assert evidence["conditions"] == ["express_access_unresolved", "express_credential_call_unresolved"]


@pytest.mark.parametrize("middleware,expected,conditions", [
    ("", "anonymous", []),
    ("jwt({algorithms:['HS256']}),", "required", []),
    ("jwt({credentialsRequired:false}),", "optional", ["credential_branch_skipped"]),
])
def test_known_policies_keep_existing_modes_and_conditions(middleware, expected, conditions):
    artifact = scan("const jwt=require('express-jwt').expressjwt;"
                    "app.get('/items'," + middleware + "(req,res)=>res.json({ok:true}));")
    evidence = rows(artifact)["/items"]["code"]["auth_evidence"]
    assert evidence["mode"] == expected
    assert evidence["conditions"] == conditions


def test_closed_business_error_path_does_not_acquire_unknown_diagnostics():
    evidence = rows(business("try{return res.json({ok:true})}catch(error){next(error)}"))["/items"]["code"]["auth_evidence"]
    assert evidence["mode"] == "anonymous"
    assert evidence["conditions"] == []
