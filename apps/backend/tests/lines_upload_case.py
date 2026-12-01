"""Cases for deploy/vector-tests/lines_upload_test.yaml: uploaded log lines (Caddy's JSON access log in its common
shapes, an nginx line and a Traefik line in the same file) read by the transform backend generates
(log_mapping.lines_vrl). Shared by test_line_upload.py, which checks the YAML still holds that transform and that
backend's own sorting (line_upload.split) agrees on which lines vector keeps. All values are made up.

Regenerate after changing log_mapping.lines_vrl or these cases:
    uv run python apps/backend/tests/lines_upload_case.py > deploy/vector-tests/lines_upload_test.yaml
"""
import json

from sade_backend.services import log_mapping

# What the upload screen saves for a Caddy file: the key picked from the file first, then the suggested keys (so the
# nginx and Traefik lines of the same file are read too), and the service name typed on the screen.
PICKED = {
    "@timestamp": "ts",
    "http.request.method": "request.method",
    "url.path": "request.uri",
    "http.response.status_code": "status",
    "client.ip": "request.client_ip",
    "host.name": "request.host",
}
MAPPING = {
    field: {"kind": "alias", "keys": list(dict.fromkeys([PICKED[field], *rule["keys"]]) if field in PICKED else rule["keys"])}
    for field, rule in log_mapping.default_stream_mapping().items()
}
MAPPING["service.name"] = {"kind": "fixed", "value": "shop-web"}

SECRETS = ("secret-term-41", "secret-token-42", "secret-cookie-43", "198.51.100.77")


def _caddy(**over) -> dict:
    """A Caddy 2.7+ access log line (format json, the default)."""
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


# (name, line, fields expected from lines_mapping, epoch ms expected for @timestamp or None)
KEPT = [
    ("Caddy 2.7+: client_ip, host, uri with its query, ts in seconds", _json(_caddy()),
     {"service.name": "shop-web", "http.request.method": "GET", "url.path": "/search?q=secret-term-41&page=2",
      "client.ip": "203.0.113.45", "host.name": "example.com", "http.response.status_code": 200}, 1735725600123),
    ("Caddy with client_ip deleted by format filter: remote_ip, iso8601 time",
     _json(_caddy(client_ip=None, ts="2025-01-01T10:00:00.250Z", method="POST", uri="/api/orders")),
     {"http.request.method": "POST", "url.path": "/api/orders", "client.ip": "10.0.0.5"}, 1735725600250),
    ("Caddy time_format unix_milli_float", _json(_caddy(ts=1735725600123.456)), {"client.ip": "203.0.113.45"}, 1735725600123),
    ("Caddy time_format wall_milli (zone from the transform)", _json(_caddy(ts="2025/01/01 10:00:00.500")),
     {"host.name": "example.com"}, None),
    ("Caddy before 2.5: remote_addr with a port",
     _json({"level": "info", "ts": 1735725601.5, "logger": "http.log.access", "msg": "handled request",
            "request": {"remote_addr": "203.0.113.7:51780", "proto": "HTTP/1.1", "method": "GET", "host": "example.com",
                        "uri": "/", "headers": {}}, "duration": 0.004, "size": 0, "status": 304}),
     {"client.ip": "203.0.113.7:51780", "url.path": "/", "http.response.status_code": 304}, 1735725601500),
    ("an nginx combined line in the same file",
     '203.0.113.9 - - [01/Jan/2025:10:00:02 +0000] "GET /static/app.js?v=3 HTTP/1.1" 200 512 "-" "curl/8.0"',
     {"http.request.method": "GET", "url.path": "/static/app.js?v=3", "client.ip": "203.0.113.9",
      "http.response.status_code": "200", "service.name": "shop-web"}, 1735725602000),
    ("a Traefik JSON line in the same file",
     _json({"ClientAddr": "203.0.113.8:5123", "ClientHost": "203.0.113.8", "RequestMethod": "DELETE",
            "RequestPath": "/api/cart/7", "RequestHost": "shop.example.com", "DownstreamStatus": 204,
            "StartUTC": "2025-01-01T10:00:03Z", "level": "info", "msg": "", "time": "2025-01-01T10:00:03Z"}),
     {"http.request.method": "DELETE", "url.path": "/api/cart/7", "client.ip": "203.0.113.8",
      "host.name": "shop.example.com", "http.response.status_code": 204}, 1735725603000),
]
DROPPED = [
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


def test_yaml(transform_vrl: str) -> str:
    body = "\n".join("      " + line for line in transform_vrl.splitlines())
    cases: list[str] = []
    for name, line, fields, ms in KEPT:
        checks = [f"assert_eq!(get!(., [{_vrl(k)}]), {_vrl(v)})" for k, v in fields.items()]
        if ms is not None:
            checks.append(f'assert_eq!(to_unix_timestamp(timestamp!(get!(., ["@timestamp"])), unit: "milliseconds"), {ms})')
        else:
            checks.append('assert!(is_timestamp(get!(., ["@timestamp"])))')
        checks.append('assert_eq!(get!(., ["log.source"]), "csv")')
        cases += _case(name, f".message = {_vrl(line)}", "lines_mapping", checks)
    for name, line in DROPPED:
        cases += _case(name, f".message = {_vrl(line)}", "lines_mapping", [])
    # Stored: a recent time (normalize drops lines older than the retention), the path without its query, the query
    # parameter names only, and none of the header, cookie, query or forwarded values of the line.
    stored = _json(_caddy(ts="__TS__")).replace('"__TS__"', "__TS__")
    source = f'.message = replace({_vrl(stored)}, "__TS__", to_string(to_unix_timestamp(now())))'
    checks = [
        'assert_eq!(get!(., ["url.path"]), "/search")',
        'assert_eq!(get!(., ["url.query.names"]), ["q", "page"])',
        'assert_eq!(get!(., ["client.ip"]), "203.0.113.45")',
        'assert_eq!(get!(., ["host.name"]), "example.com")',
        'assert_eq!(get!(., ["service.name"]), "shop-web")',
        'assert!(get!(., ["network.forwarded_ip"]) == null)',
        *(f"assert!(!contains(encode_json(.), {_vrl(secret)}))" for secret in SECRETS),
    ]
    cases += _case("stored: no header, cookie, query or forwarded value of a Caddy line", source, "mask", checks)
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
