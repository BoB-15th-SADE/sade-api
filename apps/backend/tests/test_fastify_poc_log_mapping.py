"""PoC stream profile validation and synthetic fixtures for the real Vector transform."""
import json
from pathlib import Path

import pytest
import yaml

from sade_backend.services import log_mapping

PROFILE = {"environment": "poc", "gateway_service": "nginx", "app_service": "shop-api",
           "gateway_topic": "poc.nginx", "app_topic": "poc.fastify"}
FIELD = log_mapping.POC_PROFILE
GATEWAY_FIELD = log_mapping.GATEWAY_PROFILE
XFF = {"kind": "xff", "field": "headers.x-forwarded-for", "peer_field": "socket_peer",
       "trusted_proxy_cidrs": ["10.4.0.0/16", "fd00:4::/48"]}
RID = "a" * 32
EDGE = {"direction": "inbound", "to": "shop-api", "request_id": RID, "method": "GET",
        "path": "/api/items/32", "status": 403, "upstream_addr": "10.0.0.7:4000",
        "upstream_status": "403", "client_ip": "203.0.113.7", "x_forwarded_for": "198.51.100.55"}
APP = {"direction": "inbound", "to": "shop-api", "reqId": RID, "method": "GET",
       "path": "/api/items/32", "route": "/api/items/:id", "status": 403,
       "clientIp": "198.51.100.55", "msg": "request"}


def test_explicit_topic_profile_is_persisted_only_for_kafka():
    base = log_mapping.default_stream_mapping()
    with pytest.raises(log_mapping.MappingError):
        log_mapping.validate_stream({**base, FIELD: PROFILE}, "syslog")
    assert log_mapping.validate_stream({**base, FIELD: PROFILE})[FIELD] == PROFILE
    for bad in ({"app_topic": PROFILE["gateway_topic"]}, {"app_service": PROFILE["gateway_service"]},
                {"environment": "https://unexpected.test"}, {"app_topic": "poc\napp"}):
        with pytest.raises(log_mapping.MappingError):
            log_mapping.validate_stream({**base, FIELD: {**PROFILE, **bad}})


@pytest.mark.parametrize("address", [
    {"kind": "verified_field", "field": "headers.x-forwarded-for"},
    {"kind": "verified_field", "field": "network.forwarded_ip"},
    {**XFF, "peer_field": "headers.x-real-ip"},
    {**XFF, "trusted_proxy_cidrs": ["0.0.0.0/0"]},
    {**XFF, "trusted_proxy_cidrs": ["::ffff:a04:0/112"]},
    {**XFF, "trusted_proxy_cidrs": ["10.4.1.1"]},
    {**XFF, "trusted_proxy_cidrs": "10.4.0.0/16"},
])
def test_only_explicit_non_header_peer_and_bounded_cidrs_are_accepted(address):
    with pytest.raises(log_mapping.MappingError):
        log_mapping.validate_stream({GATEWAY_FIELD: {**PROFILE, "client_address": address}})


def vector_test_config(mode="legacy") -> str:
    root = Path(__file__).resolve().parents[3]
    normal = yaml.safe_load((root / "deploy/vector/transforms/normalize.yaml").read_text(encoding="utf-8"))
    normal["inputs"] = ["kafka_mapping"]
    configured = {**PROFILE, "allow_path_rewrite": True, "upstream_address_field": "endpoint",
                  "upstream_status_field": "backend_code"}
    if mode == "xff":
        configured["client_address"] = XFF
    elif mode == "verified":
        configured["client_address"] = {"kind": "verified_field", "field": "confirmed_original"}
    profile = {FIELD: PROFILE} if mode == "legacy" else {GATEWAY_FIELD: configured}
    aliases = log_mapping.default_stream_mapping()
    if mode != "legacy":
        aliases.update({"http.request.id": {"kind": "alias", "keys": ["correlation", "app_request"]},
                        "destination.address": {"kind": "alias", "keys": ["backend_name"]},
                        "http.route": {"kind": "alias", "keys": ["matched_route"]}})
    mapping = log_mapping.validate_stream({**aliases, **profile})
    doc = {"transforms": {"kafka_mapping": {"type": "remap", "inputs": [],
                                          "source": log_mapping.stream_vrl(mapping, "kafka")},
                          "normalize": normal}, "tests": []}
    cases = [
        ("trusted edge IPv4 plus actual upstream", PROFILE["gateway_topic"], EDGE,
         ['assert_eq!(ev.role, "gateway")', 'assert_eq!(ev.environment, "poc")',
          'assert_eq!(ev.upstream_status, 403)', 'assert_eq!(ev.target, true)',
          'assert_eq!(."client.ip", "203.0.113.7")', 'assert!(!exists(."network.forwarded_ip"))',
          f'assert_eq!(."http.request.id", "{RID}")']),
        ("trusted app request ID and route", PROFILE["app_topic"], APP,
         ['assert_eq!(ev.role, "app")', 'assert_eq!(ev.route_matched, true)',
          f'assert_eq!(."http.request.id", "{RID}")', 'assert_eq!(."service.name", "shop-api")']),
        ("explicit locally generated gateway denial", PROFILE["gateway_topic"],
         {**EDGE, "to": "nginx", "upstream_addr": "", "upstream_status": ""},
         ['assert_eq!(ev.role, "gateway")', 'assert_eq!(ev.no_upstream, true)', 'assert_eq!(ev.target, false)']),
        ("missing upstream status remains unknown", PROFILE["gateway_topic"],
         {**EDGE, "upstream_addr": "-"},
         ['assert_eq!(ev.no_upstream, false)', 'assert_eq!(ev.target, false)', 'assert_eq!(ev.upstream_status, null)']),
        ("unapproved topic cannot attest an edge", "other", {**EDGE, "sade.access_event": {"role": "gateway"}},
         ['assert!(!exists(."sade.access_event"))']),
        ("outbound app row retains source and destination", PROFILE["app_topic"],
         {**APP, "direction": "outbound", "from": "shop-api", "to": "third-party", "msg": "outbound"},
         ['assert!(!exists(."sade.access_event"))', 'assert_eq!(."network.direction", "egress")',
          'assert_eq!(."service.name", "shop-api")', 'assert_eq!(."destination.address", "third-party")']),
    ]
    if mode != "legacy":
        gateway = {"direction": "inbound", "correlation": "req:v2+opaque/7=", "method": "GET",
                   "path": "/public/items/32", "status": 403,
                   "backend_name": "shop-api", "endpoint": "10.0.0.7:4000", "backend_code": 403}
        cases = [
            ("app alias mapping retains ID and verified route", PROFILE["app_topic"],
             {"direction": "server", "app_request": "req:v2+opaque/7=", "method": "GET",
              "path": "/items/32", "status": 403, "matched_route": "/items/:id"},
             ['assert_eq!(ev.role, "app")', 'assert_eq!(ev.route, "/items/:id")',
              'assert_eq!(."http.request.id", "req:v2+opaque/7=")', 'assert_eq!(."url.path", "/items/32")']),
            ("unapproved topic has no evidence", "other", gateway, ['assert!(!exists(."sade.access_event"))']),
        ]
        if mode == "xff":
            for name, peer, raw, expected in [
                ("closest untrusted IP wins, including IPv6 trusted suffix", "10.4.0.8",
                 "198.51.100.1, 203.0.113.7, fd00:4::1, 10.4.1.1", "203.0.113.7"),
                ("IPv4-mapped peers use IPv4 allowlists", "::ffff:a04:8",
                 "203.0.113.7, ::ffff:10.4.1.1", "203.0.113.7"),
                ("IPv6 source retains its full address", "fd00:4::5",
                 "2001:db8::7, 10.4.1.1", "2001:db8::7"),
                ("untrusted direct peer", "198.51.100.7", "203.0.113.7, 10.4.1.1", None),
                ("malformed hop", "10.4.0.8", "garbage, 203.0.113.7, 10.4.1.1", None),
                ("zone-bearing hop", "10.4.0.8", "fe80::1%eth0, 10.4.1.1", None),
                ("all hops are proxies", "10.4.0.8", "10.4.0.9, fd00:4::1", None),
                ("chain over maximum", "10.4.0.8", "203.0.113.7," + ",".join(["10.4.0.9"] * 32), None),
            ]:
                payload = {**gateway, "socket_peer": peer, "headers": {"x-forwarded-for": raw}}
                cases.append((name, PROFILE["gateway_topic"], payload, [
                    f'assert_eq!(ev.source_ip, {json.dumps(expected)})',
                    'assert_eq!(ev.allow_path_rewrite, true)', 'assert_eq!(ev.upstream_status, 403)',
                    'assert!(!exists(.headers))',
                    f'assert_eq!(."network.forwarded_ip", {json.dumps(expected)})' if expected
                    else 'assert!(!exists(."network.forwarded_ip"))',
                ]))
        else:
            for raw, expected in [("203.0.113.7", "203.0.113.7" if mode == "verified" else None),
                                  ("203.0.113.7, 198.51.100.9", None)]:
                cases.append((f"{mode} address {raw}", PROFILE["gateway_topic"],
                              {**gateway, "confirmed_original": raw, "x_forwarded_for": "198.51.100.9"},
                              [f'assert_eq!(ev.source_ip, {json.dumps(expected)})']))
    inputs, conditions = [], []
    for index, (name, topic, event, checks) in enumerate(cases):
        host = f"vector-case-{index}"
        payload = {**event, "host": host}
        program = '\n'.join(checks)
        if any("ev." in check for check in checks):
            program = 'ev = parse_json!(string!(."sade.access_event"))\n' + program
        initial = ".message = " + json.dumps(json.dumps(payload)) + "; .topic = " + json.dumps(topic) + "; .timestamp = now()"
        inputs.append({"insert_at": "kafka_mapping", "type": "vrl", "source": initial})
        condition = f'if ."host.name" == "{host}" {{\n{program}\ntrue\n}} else {{ false }}'
        conditions.append({"type": "vrl", "source": f"# {name}\n" + condition})
    doc["tests"].append({"name": f"{mode} profile ({len(cases)} conditions)", "inputs": inputs,
                         "outputs": [{"extract_from": "normalize", "conditions": conditions}]})
    return yaml.safe_dump(doc, sort_keys=False)


if __name__ == "__main__":
    import sys

    sys.stdout.write(vector_test_config(*sys.argv[1:]))
