"""Source-to-operation evidence stays separate from plaintext sink findings."""

import copy

import pytest

from sade_code_worker.analysis.sensitive.validation import InputContractError, validate
from sade_code_worker.scan.node import privacy

from .test_node_privacy import TYPED, _express, _taint
from .test_privacy_flows import SIGNUP, scan


def scanned(body, setup="import bcrypt from 'bcrypt';", deps=None):
    return _taint(_express(TYPED + setup + "\napp.post('/x', async (req: { body: Signup }, res) => {\n" +
                           body + "\nres.end(); });\n", {"bcrypt": "5", **(deps or {})}))


def test_hash_event_has_source_and_canonical_operation_without_plaintext_sinks():
    taints, flow = scanned("const digest = await bcrypt.hash(req.body.password, 10);\nconsole.log(digest);")
    taint = taints[("POST", "/x")]
    event, = taint["transformations"]
    assert taint["findings"] == [] and taint["status"] == "complete"
    assert event == {
        "source": {"field": "password", "file": "src/app.ts", "line": 6, "types": ["password"]},
        "operation": {"kind": "hash", "library": "bcrypt", "call": "hash", "file": "src/app.ts", "line": 6},
        "via": [],
    }
    global_event, = flow["privacy_flows"]["transformations"]
    assert {key: value for key, value in global_event.items() if key != "entry_api"} == event
    assert global_event["entry_api"]["path"] == "/x"
    assert flow["privacy_flows"]["flows"] == []


@pytest.mark.parametrize(("setup", "call", "deps", "library", "symbol", "kind"), [
    ("const {hashSync: digest}=require('bcryptjs');", "digest(req.body.password, 10)", {"bcryptjs": "2"}, "bcryptjs", "hashSync", "hash"),
    ("import {compare as matches} from 'bcrypt';", "matches(req.body.password, 'fixed-hash')", {}, "bcrypt", "compare", "compare"),
    ("import argon from 'argon2';", "argon.hash(req.body.password)", {"argon2": "1"}, "argon2", "hash", "hash"),
    ("import {verify as matches} from 'argon2';", "matches('fixed-hash', req.body.password)", {"argon2": "1"}, "argon2", "verify", "compare"),
    ("import {verify as matches} from '@node-rs/bcrypt';", "matches(req.body.password,'fixed-hash')", {"@node-rs/bcrypt": "1"}, "@node-rs/bcrypt", "verify", "compare"),
    ("import {hashSync as digest} from '@node-rs/argon2';", "digest(req.body.password)", {"@node-rs/argon2": "1"}, "@node-rs/argon2", "hashSync", "hash"),
    ("import {createHash as digest} from 'node:crypto';", "digest('sha256').update(req.body.email).digest('hex')", {}, "node:crypto", "createHash.update", "hash"),
    ("import {createHash} from 'crypto';", "createHash('sha256').update('literal').update(req.body.email).digest('hex')", {}, "crypto", "createHash.update.update", "hash"),
    ("import {subtle} from 'crypto';", "subtle.digest('SHA-256', req.body.email)", {}, "crypto", "subtle.digest", "hash"),
    ("import crypto from 'node:crypto';", "crypto.createHmac('sha256','key').update(req.body.email).digest('hex')", {}, "node:crypto", "createHmac.update", "hash"),
    ("import {hash as digest} from 'crypto';", "digest('sha256',req.body.email)", {}, "crypto", "hash", "hash"),
    ("import {webcrypto} from 'crypto';", "webcrypto.subtle.digest('SHA-256',req.body.email)", {}, "crypto", "webcrypto.subtle.digest", "hash"),
])
def test_actual_modelled_library_aliases_record_the_operation(setup, call, deps, library, symbol, kind):
    taints, _ = scanned("console.log(await " + call + ");", setup, deps)
    taint = taints[("POST", "/x")]
    event, = taint["transformations"]
    assert (event["operation"]["library"], event["operation"]["call"], event["operation"]["kind"]) == (library, symbol, kind)
    assert taint["findings"] == []
    assert "fixed-hash" not in str(event) and "sha256" not in str(event)


def test_names_other_packages_and_unrelated_crypto_are_not_hash_evidence():
    taints, _ = scanned("console.log(hash(req.body.email));\n"
                        "crypto.publicEncrypt('key', req.body.email);\n"
                        "crypto.sign('SHA256', req.body.email, 'key');\n"
                        "crypto.timingSafeEqual(req.body.email, req.body.password);\n"
                        "bcrypt.genSalt(req.body.password);\nother.hash(req.body.password);",
                        "import crypto from 'crypto';\nimport other from 'unmodelled';\n"
                        "import bcrypt from 'bcrypt';\nfunction hash(v) { return v; }", {"unmodelled": "1"})
    taint = taints[("POST", "/x")]
    assert taint.get("transformations", []) == []
    assert [f["source"]["field"] for f in taint["findings"]] == ["email"]
    assert "call_target_unresolved" in taint["unresolved"]


def test_cached_nested_helpers_rebase_event_paths_and_loop_events_are_deduplicated():
    taints, _ = scanned("const password = req.body.password;\nwrap(password);\nwrap(password);\n"
                        "for (let i=0;i<2;i++) { bcrypt.hash(password,10); }",
                        "import bcrypt from 'bcrypt';\nfunction hashIt(v) { return bcrypt.hash(v,10); }\n"
                        "function wrap(v) { return hashIt(v); }")
    events = taints[("POST", "/x")]["transformations"]
    assert len(events) == 3
    helpers = [event for event in events if event["via"]]
    assert len(helpers) == 2
    assert [[item["handler"] for item in event["via"]] for event in helpers] == [["wrap", "hashIt"], ["wrap", "hashIt"]]
    assert helpers[0]["via"][0]["line"] + 1 == helpers[1]["via"][0]["line"]
    assert helpers[0]["via"][1] == helpers[1]["via"][1]


def test_per_api_and_global_event_limits_are_explicit(monkeypatch):
    monkeypatch.setattr(privacy, "MAX_TRANSFORMATIONS", 1)
    taints, _ = scanned("bcrypt.hash(req.body.email,10);\nbcrypt.hash(req.body.password,10);")
    taint = taints[("POST", "/x")]
    assert len(taint["transformations"]) == 1
    assert taint["status"] == "partial" and "transformation_limit" in taint["unresolved"]
    monkeypatch.setattr(privacy, "MAX_SCAN_TRANSFORMATIONS", 1)
    taints, flow = _taint(_express(TYPED + "import bcrypt from 'bcrypt';\n"
                                  "app.post('/a',(req: {body: Signup},res)=>res.json(bcrypt.hash(req.body.email,10)));\n"
                                  "app.post('/b',(req: {body: Signup},res)=>res.json(bcrypt.hash(req.body.password,10)));\n",
                                  {"bcrypt": "5"}))
    assert sum(len(t["transformations"]) for t in taints.values()) == 2
    assert len(flow["privacy_flows"]["transformations"]) == 1 and flow["privacy_flows"]["truncated"] is True


def test_mixed_language_merge_and_strict_contracts_preserve_events():
    node = _express(TYPED + "import bcrypt from 'bcrypt';\n"
                    "app.post('/x',(req: {body: Signup},res)=>res.json(bcrypt.hash(req.body.password,10)));\n",
                    {"bcrypt": "5"})
    artifacts = scan({**SIGNUP, **{"node/" + path: source for path, source in node.items()}})
    inventory, flow = artifacts["code_inventory.json"], artifacts["code_flow.json"]
    event, = flow["privacy_flows"]["transformations"]
    assert event["entry_api"]["path"] == "/x" and flow["privacy_flows"]["flows"]
    validate("inventory", inventory)
    validate("flow", flow)
    for kind, document in [("inventory", inventory), ("flow", flow)]:
        bad = copy.deepcopy(document)
        events = next(api["code"]["privacy_taint"]["transformations"] for api in bad["apis"] if api["path"] == "/x") \
            if kind == "inventory" else bad["privacy_flows"]["transformations"]
        events[0]["operation"]["argument_value"] = "must not be accepted"
        with pytest.raises(InputContractError):
            validate(kind, bad)


def test_partial_and_uncertain_inputs_keep_flags_on_the_event():
    taints, _ = scanned("bcrypt.hash(req.body.email.slice(0,3),10);\n"
                        "bcrypt.hash(JSON.stringify({email:req.body.email}, hide),10);",
                        "import bcrypt from 'bcrypt';\nimport {hide} from 'some-mask-kit';", {"some-mask-kit": "1"})
    events = taints[("POST", "/x")]["transformations"]
    assert events[0].get("fragment") is True and "uncertain" not in events[0]
    assert events[1].get("uncertain") is True and "fragment" not in events[1]
    assert all("document_tag" not in str(event) for event in events)


def test_hash_parameters_other_than_data_do_not_become_hashed_sources():
    taints, _ = scanned("bcrypt.hash('literal',req.body.password);\n"
                        "crypto.createHmac('sha256',req.body.password).update('literal').digest('hex');\n"
                        "crypto.hash(req.body.email,'literal');\n"
                        "crypto.subtle.digest(req.body.email,'literal');",
                        "import bcrypt from 'bcrypt';\nimport crypto from 'crypto';")
    taint = taints[("POST", "/x")]
    assert taint.get("transformations", []) == [] and taint["findings"] == []


def test_unmodelled_package_subpath_does_not_gain_hash_evidence():
    taints, _ = scanned("digest(req.body.password);", "import {hash as digest} from 'bcrypt/not-a-model';")
    assert taints[("POST", "/x")].get("transformations", []) == []


@pytest.mark.parametrize(("package", "method"), [("bcrypt", "verify"), ("argon2", "compare"), ("argon2", "hashSync")])
def test_methods_of_another_hash_library_are_not_transformation_proof(package, method):
    taints, _ = scanned("digest(req.body.password,'fixed');",
                        "import {" + method + " as digest} from '" + package + "';", {package: "1"})
    taint = taints[("POST", "/x")]
    assert taint.get("transformations", []) == []
    # This change narrows new evidence only; the pre-existing no-Trace library model remains intact.
    assert taint["findings"] == []


@pytest.mark.parametrize("call", ["crypto.createHash.update(req.body.email)",
                                  "crypto.createHmac.update(req.body.email)",
                                  "crypto.createHash('sha256').update.update(req.body.email)",
                                  "crypto.subtle().digest('SHA-256',req.body.email)"])
def test_native_hash_evidence_requires_the_actual_factory_and_member_chain(call):
    taints, _ = scanned(call + ";", "import crypto from 'crypto';")
    taint = taints[("POST", "/x")]
    assert taint.get("transformations", []) == []
    assert taint["findings"] == []


@pytest.mark.parametrize("call", ["bcrypt().hash(req.body.password)", "bcrypt.hash()(req.body.password)"])
def test_package_hash_evidence_requires_the_actual_member_without_extra_calls(call):
    taints, _ = scanned(call + ";")
    taint = taints[("POST", "/x")]
    assert taint.get("transformations", []) == []
    assert taint["findings"] == []
