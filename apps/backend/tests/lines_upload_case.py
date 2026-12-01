"""Cases for deploy/vector-tests/lines_upload_test.yaml: uploaded log lines (Caddy's JSON access log in its common
shapes, an nginx line and a Traefik line in the same file) read by the transform backend generates
(log_mapping.lines_vrl). Shared by test_line_upload.py, which checks the YAML still holds that transform and that
backend's own sorting (line_upload.split) agrees on which lines vector keeps. All values are made up.

Regenerate after changing log_mapping.lines_vrl or these cases:
    uv run python apps/backend/tests/lines_upload_case.py > deploy/vector-tests/lines_upload_test.yaml
"""
import json

from sade_backend.services import log_detection, log_mapping

# What the upload screen saves for a Caddy file: the key picked from the file first, then the suggested keys (so the
# nginx and Traefik lines of the same file are read too). Caddy is a gateway: its name, service.type gateway and the
# service behind it are typed on the screen.
PICKED = {
    "@timestamp": "ts",
    "http.request.method": "request.method",
    "url.path": "request.uri",
    "http.response.status_code": "status",
    "client.ip": "request.client_ip",
    "host.name": "request.host",
    "network.forwarded_ip": "request.headers.X-Forwarded-For",
}
MAPPING = {
    field: {"kind": "alias", "keys": list(dict.fromkeys([PICKED[field], *rule["keys"]]) if field in PICKED else rule["keys"])}
    for field, rule in log_mapping.lines_default_mapping().items()
}
MAPPING["service.name"] = {"kind": "fixed", "value": "caddy"}
MAPPING["service.type"] = {"kind": "fixed", "value": "gateway"}
MAPPING["destination.address"] = {"kind": "fixed", "value": "shop-web"}
MAPPING[log_mapping.LINES_GATEWAY] = {"environment": "prod"}

# Path and query values of a sensitive request: labelled like a CSV row (log_detection.priority_evidence), never stored.
PII_URI = "/api/users/me?email=kim@example.com&phone=010-1234-5678&access_token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"
PII_MARKS = log_detection.priority_evidence({"url.path": PII_URI})["observations"][0]["sensitive"]
SECRETS = ("secret-term-41", "secret-token-42", "secret-cookie-43", "198.51.100.77", "kim@example.com", "010-1234-5678",
           "eyJhbGciOiJIUzI1NiJ9")


def _caddy(headers: dict | None = None, **over) -> dict:
    """A Caddy 2.7+ access log line (format json, the default). headers replaces the request headers."""
    line = {
        "level": "info", "ts": 1735725600.123456, "logger": "http.log.access.log0", "msg": "handled request",
        "request": {
            "remote_ip": "10.0.0.5", "remote_port": "41342", "client_ip": "203.0.113.45", "proto": "HTTP/2.0",
            "method": "GET", "host": "example.com", "uri": "/search?q=secret-term-41&page=2",
            "headers": {"User-Agent": ["curl/8.0"], "Authorization": ["Bearer secret-token-42"],
                        "Cookie": ["session=secret-cookie-43"], "X-Forwarded-For": ["198.51.100.77"]},
            "tls": {"resumed": False, "version": 772, "cipher_suite": 4865, "proto": "h2", "server_name": "example.com"},
        },
        "bytes_read": 0, "user_id": "", "duration": 0.000929675, "size": 10900, "status": 200,
        "resp_headers": {"Server": ["Caddy"], "Set-Cookie": ["session=secret-cookie-43"]},
    }
    if headers is not None:
        line["request"]["headers"] = headers
    for key, value in over.items():
        if key in line["request"] or key == "client_ip":
            if value is None:
                line["request"].pop(key, None)
            else:
                line["request"][key] = value
        else:
            line[key] = value
    return line


def _json(value: dict) -> str:
    return json.dumps(value, ensure_ascii=False)


UA = {"User-Agent": ["curl/8.0"]}
# (name, line, fields expected from lines_mapping (None: no such field), epoch ms expected for @timestamp or None)
KEPT = [
    ("Caddy 2.7+: a gateway row to the service behind it, with credentials; a public peer's X-Forwarded-For is dropped",
     _json(_caddy()),
     {"service.name": "caddy", "service.type": "gateway", "destination.address": "shop-web", "http.request.method": "GET",
      "url.path": "/search?q=secret-term-41&page=2", "client.ip": "203.0.113.45", "network.forwarded_ip": None,
      "host.name": "example.com", "http.response.status_code": 200, "sade.auth": "credential"}, 1735725600123),
    ("Caddy with client_ip deleted by format filter: remote_ip, iso8601 time",
     _json(_caddy(client_ip=None, ts="2025-01-01T10:00:00.250Z", method="POST", uri="/api/orders")),
     {"http.request.method": "POST", "url.path": "/api/orders", "client.ip": "10.0.0.5"}, 1735725600250),
    ("Caddy time_format unix_milli_float", _json(_caddy(ts=1735725600123.456)), {"client.ip": "203.0.113.45"}, 1735725600123),
    ("Caddy time_format wall_milli (zone from the transform)", _json(_caddy(ts="2025/01/01 10:00:00.500")),
     {"host.name": "example.com"}, None),
    ("Caddy before 2.5: remote_addr with a port, no headers logged",
     _json({"level": "info", "ts": 1735725601.5, "logger": "http.log.access", "msg": "handled request",
            "request": {"remote_addr": "203.0.113.7:51780", "proto": "HTTP/1.1", "method": "GET", "host": "example.com",
                        "uri": "/", "headers": {}}, "duration": 0.004, "size": 0, "status": 304}),
     {"client.ip": "203.0.113.7:51780", "url.path": "/", "http.response.status_code": 304, "sade.auth": None}, 1735725601500),
    # A load balancer or CDN edge inside the network in front of Caddy without trusted_proxies: the peer is internal,
    # so the forwarded client is used (normalize keeps its rightmost public address).
    ("an internal load balancer in front: its X-Forwarded-For is kept, no credentials",
     _json(_caddy(headers={**UA, "X-Forwarded-For": ["203.0.113.77"]}, client_ip="10.0.0.2", remote_ip="10.0.0.2")),
     {"client.ip": "10.0.0.2", "network.forwarded_ip": "203.0.113.77", "sade.auth": "none"}, 1735725600123),
    ("a gateway access event: the verified client and the upstream status the line carries (log_append)",
     _json(_caddy(headers={**UA, "X-Forwarded-For": ["203.0.113.77"]}, client_ip="10.0.0.2", remote_ip="10.0.0.2",
                  upstream_status=200)),
     {"sade.access_event": {"environment": "prod", "service": "shop-web", "role": "gateway", "target": True,
                            "target_conflict": False, "no_upstream": False, "upstream_status": 200,
                            "source_ip": "203.0.113.77", "allow_path_rewrite": False}}, 1735725600123),
    ("without an upstream status the access event cannot say the service answered",
     _json(_caddy(headers=UA, client_ip="203.0.113.45", status=401)),
     {"sade.access_event": {"environment": "prod", "service": "shop-web", "role": "gateway", "target": True,
                            "target_conflict": False, "no_upstream": False, "upstream_status": None,
                            "source_ip": "203.0.113.45", "allow_path_rewrite": False}}, 1735725600123),
    ("several X-Forwarded-For headers from an internal peer are one list",
     _json(_caddy(headers={**UA, "X-Forwarded-For": ["198.51.100.7, 10.0.0.3", "10.0.0.2"]}, client_ip="10.0.0.2",
                  remote_ip="10.0.0.2")),
     {"network.forwarded_ip": "198.51.100.7, 10.0.0.3, 10.0.0.2"}, 1735725600123),
    ("an internal caller through an internal proxy stays internal",
     _json(_caddy(headers={**UA, "X-Forwarded-For": ["10.0.3.4"]}, client_ip="10.0.0.2", remote_ip="10.0.0.2")),
     {"client.ip": "10.0.0.2", "network.forwarded_ip": "10.0.3.4"}, 1735725600123),
    ("an outside client cannot hide behind X-Forwarded-For: 10.0.0.1",
     _json(_caddy(headers={**UA, "X-Forwarded-For": ["10.0.0.1"]}, client_ip="203.0.113.66", remote_ip="203.0.113.66")),
     {"client.ip": "203.0.113.66", "network.forwarded_ip": None}, 1735725600123),
    ("Caddy trusted_proxies resolved the client: client_ip is used, the header is not",
     _json(_caddy(headers={**UA, "X-Forwarded-For": ["203.0.113.50"]}, client_ip="203.0.113.50", remote_ip="10.0.0.5")),
     {"client.ip": "203.0.113.50", "network.forwarded_ip": None}, 1735725600123),
    ("a cookie alone is a credential (Caddy 2.5 to 2.7 log it as an empty list)",
     _json(_caddy(headers={**UA, "Cookie": []})), {"sade.auth": "credential"}, 1735725600123),
    ("a user Caddy authenticated (basic_auth) is a credential",
     _json(_caddy(headers=UA, user_id="alice")), {"sade.auth": "credential"}, 1735725600123),
    ("query values with an email, a phone number and a token get the labels a CSV row gets",
     _json(_caddy(headers=UA, uri=PII_URI)), {"url.path": PII_URI}, 1735725600123),
    ("an nginx combined line in the same file",
     '203.0.113.9 - - [01/Jan/2025:10:00:02 +0000] "GET /static/app.js?v=3 HTTP/1.1" 200 512 "-" "curl/8.0"',
     {"http.request.method": "GET", "url.path": "/static/app.js?v=3", "client.ip": "203.0.113.9",
      "http.response.status_code": "200", "service.name": "caddy", "sade.auth": None}, 1735725602000),
    ("a Traefik JSON line in the same file",
     _json({"ClientAddr": "203.0.113.8:5123", "ClientHost": "203.0.113.8", "RequestMethod": "DELETE",
            "RequestPath": "/api/cart/7", "RequestHost": "shop.example.com", "DownstreamStatus": 204,
            "StartUTC": "2025-01-01T10:00:03Z", "level": "info", "msg": "", "time": "2025-01-01T10:00:03Z",
            "request_Authorization": "Bearer secret-token-42"}),
     {"http.request.method": "DELETE", "url.path": "/api/cart/7", "client.ip": "203.0.113.8",
      "host.name": "shop.example.com", "http.response.status_code": 204, "sade.auth": "credential"}, 1735725603000),
]
DROPPED = [
    # the fixed gateway destination is set after this check, so Caddy's own log lines are not calls
    ("a Caddy log line that is no request", _json({"level": "info", "ts": 1735725600.1, "logger": "tls",
                                                   "msg": "certificate obtained successfully", "identifier": "example.com"})),
    ("a line that is neither JSON nor an access log", "Caddy started, serving example.com"),
]


def _vrl(value) -> str:
    return json.dumps(value, ensure_ascii=False)


def _case(name: str, source: str, extract: str, checks: list[str]) -> list[str]:
    out = [
        f"  - name: {_vrl(name)}",
        "    inputs:",
        "      - insert_at: lines_mapping",
        "        type: vrl",
        f"        source: {_vrl(source)}",
    ]
    if not checks:
        return out + ["    no_outputs_from:", "      - lines_mapping", ""]
    return out + [
        "    outputs:",
        f"      - extract_from: {extract}",
        "        conditions:",
        "          - type: vrl",
        "            source: |",
        *("              " + c for c in checks),
        "",
    ]


def _check(key: str, value) -> str:
    if value is None:
        return f"assert!(get!(., [{_vrl(key)}]) == null)"
    return f"assert_eq!(get!(., [{_vrl(key)}]), {_vrl(value)})"


def test_yaml(transform_vrl: str) -> str:
    body = "\n".join("      " + line for line in transform_vrl.splitlines())
    cases: list[str] = []
    for name, line, fields, ms in KEPT:
        checks = [_check(k, v) for k, v in fields.items()]
        if ms is not None:
            checks.append(f'assert_eq!(to_unix_timestamp(timestamp!(get!(., ["@timestamp"])), unit: "milliseconds"), {ms})')
        else:
            checks.append('assert!(is_timestamp(get!(., ["@timestamp"])))')
        checks.append('assert_eq!(get!(., ["log.source"]), "csv")')
        if fields.get("url.path") == PII_URI:
            checks.append('found = array!(get!(., ["sade.priority_evidence", "observations", 0, "sensitive"]))')
            checks.append(f"assert_eq!(length(found), {len(PII_MARKS)})")
            checks += [f"assert!(includes(found, {_vrl(mark)}))" for mark in PII_MARKS]
        cases += _case(name, f".message = {_vrl(line)}", "lines_mapping", checks)
    for name, line in DROPPED:
        cases += _case(name, f".message = {_vrl(line)}", "lines_mapping", [])
    # Stored: a recent time (normalize drops lines older than the retention), the path without its query, the query
    # parameter names only, the labels only, and none of the header, cookie, query or forwarded values of the line.
    stored = _json(_caddy(ts="__TS__", uri=PII_URI)).replace('"__TS__"', "__TS__")
    source = f'.message = replace({_vrl(stored)}, "__TS__", to_string(to_unix_timestamp(now())))'
    checks = [
        'assert_eq!(get!(., ["url.path"]), "/api/users/me")',
        'assert_eq!(get!(., ["url.query.names"]), ["email", "phone", "access_token"])',
        'assert_eq!(get!(., ["client.ip"]), "203.0.113.45")',
        'assert_eq!(get!(., ["host.name"]), "example.com")',
        'assert_eq!(get!(., ["service.name"]), "caddy")',
        'assert_eq!(get!(., ["service.type"]), "gateway")',
        'assert_eq!(get!(., ["destination.address"]), "shop-web")',
        'assert_eq!(get!(., ["sade.auth"]), "credential")',
        'assert!(get!(., ["network.forwarded_ip"]) == null)',
        'evidence = string!(get!(., ["sade.priority_evidence"]))',
        *(f"assert!(contains(evidence, {_vrl(t)}))" for t in sorted({m['type_id'] for m in PII_MARKS})),
        *(f"assert!(!contains(encode_json(.), {_vrl(secret)}))" for secret in SECRETS),
    ]
    cases += _case("stored: labels only, no header, cookie, query or forwarded value of a Caddy line", source, "mask", checks)
    return f"""# Generated by apps/backend/tests/lines_upload_case.py. Do not edit; regenerate (see that file).
# Uploaded log lines (log_mapping.lines_vrl): Caddy's JSON access log in its common shapes, with an nginx and a Traefik
# line in the same file. Run from the repository root:
#   docker run --rm -e CLICKHOUSE_DB=t -e CLICKHOUSE_USER=t -e CLICKHOUSE_PASSWORD=t \\
#     -v <repository>/deploy:/deploy:ro timberio/vector:0.43.1-alpine \\
#     test --config-dir /deploy/vector /deploy/vector-tests/lines_upload_test.yaml
transforms:
  lines_mapping:
    type: remap
    inputs: []
    drop_on_abort: true
    source: |
{body}

tests:
{chr(10).join(cases)}"""


if __name__ == "__main__":
    import sys

    sys.stdout.reconfigure(encoding="utf-8")
    sys.stdout.write(test_yaml(log_mapping.lines_vrl(MAPPING)))
