"""Synthetic application/edge events, aggregated with the production log analysis functions."""
from collections import Counter
from datetime import datetime, timedelta, timezone
import json
import re

from sade_analysis_worker.log_analysis import access_observations, aggregate, priority_evidence
from .catalog import ACCOUNT, CARD, CONSENT, FRAUD, IDENTITY, INTERNAL, LEDGER, NOTICE, PARTNER, TRANSFER

from evidence import ENVIRONMENT as ENV
WINDOW = {"from": "2026-11-23T09:00:00Z", "to": "2026-11-23T11:00:00Z"}
PARTNER_NAME = "Solace Treasury"
PUBLIC_IP, PARTNER_IP = "203.0.113.27", "198.51.100.18"
MOBILE_GATEWAY, PARTNER_GATEWAY = "mobile-gateway", "partner-gateway"
TRACES = {
    "mobile-transfer": ("모바일 이체", TRANSFER, [
        (None, MOBILE_GATEWAY), (0, TRANSFER), (1, FRAUD), (1, LEDGER),
        (3, "ledger-db"), (1, NOTICE), (5, "dispatch.example")]),
    "partner-account": ("제휴사 계좌 조회", PARTNER, [
        (None, PARTNER_GATEWAY), (0, PARTNER), (1, CONSENT), (1, ACCOUNT)]),
    "identity-verification": ("본인확인 요청 점검", IDENTITY, [
        (None, MOBILE_GATEWAY), (0, IDENTITY), (1, "identity-registry.example")]),
    "card-authorization": ("카드 승인", CARD, [
        (None, MOBILE_GATEWAY), (0, CARD), (1, "clearing.network.example")]),
}
# Fictional payloads are used only to generate the masked shapes that real log ingestion stores.
# The observations are pinned separately from the official contract so comparisons are meaningful.
PAYLOADS = {
    TRANSFER: ({"fromAccount": "DEMO-DEBIT", "toAccount": "DEMO-CREDIT", "amount": 125.50, "currency": "USD"},
               {"transferId": "TR-DEMO", "status": "approved"}),
    PARTNER: ({}, {"accountId": "ACCT-DEMO", "accountNumber": "DEMO-ACCOUNT",
                   "currency": "USD", "availableBalance": 1250.50, "consentId": "CONSENT-DEMO"}),
    IDENTITY: ({"residentRegistrationNumber": "DEMO-ID-NOT-ISSUED", "verificationRef": "ID-DEMO"},
               {"verificationId": "VER-DEMO", "status": "review"}),
    NOTICE: ({"email": "holder@example.invalid", "transferId": "TR-DEMO"}, {"deliveryId": "NOTICE-DEMO"}),
    CARD: ({"maskedCardNumber": "****-****-****-0420", "amount": 80.50, "merchantId": "M-DEMO"},
           {"authorizationId": "AUTH-DEMO"}),
    ("access-service","POST","/v1/sessions"): ({"instructionRef": "IN-DEMO", "accessToken": "fixture-placeholder"},
                                              {"reference": "SESSION-DEMO", "status": "active"}),
}

# Synthetic request/response samples carry only field shapes into public storage.
SAMPLE_MARKS = {
    "residentRegistrationNumber": "rrn", "fromAccount": "account_number",
    "toAccount": "account_number", "accountNumber": "account_number",
    "email": "email", "accessToken": "access_token",
}

def sample_bodies(identity):
    from .catalog import Operation
    from .sources import fields
    if tuple(identity) in PAYLOADS:
        return PAYLOADS[tuple(identity)]
    request, response = fields(Operation(*identity, True, True, True))
    return ({name: "DEMO" for name in request}, {name: "DEMO" for name in response})


def transport_sample(identity, gateway, request, response):
    observations = []
    for direction, body in (("request", request), ("response", response)):
        marks = [{"type_id": SAMPLE_MARKS[name], "location": "body", "detection": "context",
                  "value_present": True, "context_confirmed": True,
                  "credential_kind": "short_lived" if name == "accessToken" else "not_credential"}
                 for name in body if name in SAMPLE_MARKS]
        observations.append({"point_id": gateway or identity[0],
                             "point_kind": "external_http" if gateway else "service_http",
                             "direction": direction, "scheme": "http" if tuple(identity) == IDENTITY else "https",
                             "scheme_basis": "observed", "external": bool(gateway), "sensitive": marks})
    return {"schema_version": priority_evidence.VERSION,
            "coverage": dict.fromkeys(priority_evidence.COVERAGE, "complete"), "observations": observations}

def masked_body(sample):
    return json.dumps({key: "<number>" if isinstance(value, float) else "<string>"
                       for key, value in sample.items()})

def api_key(identity):
    svc, method, path = identity
    return aggregate.api_key(svc, method, path)

def _gateway(service):
    return PARTNER_GATEWAY if service == "partner-service" else None if service in INTERNAL else MOBILE_GATEWAY

def collect(operations, run_id):
    events = []
    def event(service, trace, parent, identity=None):
        index = len(events)
        stamp = datetime(2026,11,23,9,tzinfo=timezone.utc) + timedelta(seconds=index + (3600 if trace in TRACES else 0))
        row = {"span_id":f"span-{index}", "trace_id":trace, "parent_id":parent,
               "service":service, "at":stamp.isoformat(), "identity":identity}
        events.append(row)
        return row
    for trace, (_, _, steps) in TRACES.items():
        built = []
        for parent, item in steps:
            built.append(event(item[0] if isinstance(item,tuple) else item, trace,
                               built[parent]["span_id"] if parent is not None else None,
                               item if isinstance(item,tuple) else None))
    for index, op in enumerate(operations):
        if not op.observed or op.identity in {step for _, _, steps in TRACES.values() for _, step in steps}:
            continue
        gateway = _gateway(op.service)
        for repeat in range(1 + index % 3):
            trace = f"activity-{index}-{repeat}"
            edge = event(gateway, trace, None) if gateway else None
            event(op.service, trace, edge["span_id"] if edge else None, op.identity)

    return aggregate_events(events, run_id)


def aggregate_events(events, run_id):
    spans_by_id = {e["span_id"]:e for e in events}
    hosts = set()
    rows, access, priorities, spans, egress, entries = [], [], [], Counter(), Counter(), Counter()
    for e in events:
        service, parent = e["service"], spans_by_id.get(e["parent_id"])
        external = service.endswith(".example")
        db = service == "ledger-db"
        if not db and not external:
            hosts.add(service)
        if parent:
            if db or external:
                egress[(parent["service"], service, 5432 if db else 443)] += 1
            else:
                spans[(parent["service"], service)] += 1
        elif service in (MOBILE_GATEWAY, PARTNER_GATEWAY):
            entries[(service, PARTNER_IP if service == PARTNER_GATEWAY else PUBLIC_IP)] += 1
        identity = e["identity"]
        if not identity:
            continue
        _, method, template = identity
        path = re.sub(r"\{[^}]+\}", "48261", template)
        ip = PUBLIC_IP if parent and parent["service"] == MOBILE_GATEWAY else PARTNER_IP if parent and parent["service"] == PARTNER_GATEWAY else "10.23.0.11"
        base = {"service":service, "method":method,"path":path}
        rows.append({**base, "status":"200","calls":1, "first_seen":e["at"],"last_seen":e["at"]})
        request, response = sample_bodies(identity)
        rows[-1].update(req_bodies=[masked_body(request)], res_bodies=[masked_body(response)])
        record = {**base, "status":200, "rid":e["span_id"],"peer_ip":ip}
        app = {"service":service,"environment":ENV,"role":"app","route":template,"route_matched":True}
        if parent and parent["service"] in (MOBILE_GATEWAY, PARTNER_GATEWAY):
            gateway = {**app, "role":"gateway","target":True,"upstream_status":200,"source_ip":ip}
            parent["access_event"] = gateway
            access.append({**record, "metadata":json.dumps(gateway)})
        else:
            app.update(csv_attested=True, source_ip=ip)
        e["access_event"] = app
        access.append({**record, "metadata":json.dumps(app)})
        gateway = parent["service"] if parent and parent["service"] in (MOBILE_GATEWAY, PARTNER_GATEWAY) else None
        meta = transport_sample(identity, gateway, request, response)
        e["priority_evidence"] = meta
        priorities.append({**base, "priority_events":[(meta, e["span_id"], "csv", e["at"], ip, ENV)]})
    # Each path carries an explicit matched application route. Numeric identifiers still normalize with path_template.
    inv = aggregate.inventory(run_id, WINDOW, rows, rules=set())
    access_observations.attach(inv, access, set())
    priority_evidence.attach(inv, priorities, {}, set(), {})
    flow = aggregate.flow(run_id, WINDOW, [{"service":s,"hosts":[s+".bank.example"]} for s in sorted(hosts)],
        [{"src":s,"dst":d,"port":p,"n":n,"db_hint":int(p==5432),"http":int(p==443)} for (s,d,p),n in egress.items()],
        [{"src":s,"dst":d,"n":n} for (s,d),n in spans.items()],
        [{"svc":s,"ip":ip,"has_parent":False,"has_trace":True,"n":n} for (s,ip),n in entries.items()])
    return inv,flow,events

def trace_views(flow, events):
    nodes = {n["id"]:n for n in flow["nodes"]}
    by_id = {e["span_id"]:e for e in events}
    def node_matches(node, name):
        return (node["label"] == name or name in node.get("hosts", []) or node["id"] == "svc:" + name
                or node["type"] == "database" and "/" + name + ":" in node["id"])
    result = []
    for trace, (label, identity, _) in TRACES.items():
        edges = []
        for e in events:
            if e["trace_id"] != trace:
                continue
            parent = by_id.get(e["parent_id"])
            if parent:
                matches = [row for row in flow["edges"] if row["observed"] and
                           node_matches(nodes[row["source"]], parent["service"]) and
                           node_matches(nodes[row["target"]], e["service"])]
            else:
                matches = [row for row in flow["edges"] if row["observed"] and
                           nodes[row["source"]]["type"] == "clients" and node_matches(nodes[row["target"]], e["service"])]
            if len(matches) != 1:
                raise ValueError(f"{trace}: ambiguous or missing observed span {e['span_id']} to {e['service']}")
            row = matches[0]
            edges.append({"from":row["source"], "to":row["target"], "span":e["span_id"], "at":e["at"]})
        result.append({"id":trace, "label":label, "api_key":api_key(identity),"edges":edges})
    return result
