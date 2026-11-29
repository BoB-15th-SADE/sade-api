"""Cases for deploy/vector-tests/stream_test.yaml: what the Kafka/syslog mapping transform keeps and which
`sade.detections` it finds. The expected labels come from log_detection.detect (the CSV path), so the VRL copy
(log_detection.vrl_lines) is checked against the Python original. All values are made up.

Regenerate the YAML after changing either: python -c "import stream_detection_case as c; print(c.test_yaml(), end='')"
(from apps/backend/tests, with apps/backend/src on PYTHONPATH). test_log_detection.py fails when it is out of date.
"""
import json

from sade_backend.services import log_detection, log_mapping

MAPPING = {
    # orders-log: every message of that topic belongs to order-svc (a name given per topic wins over the message)
    "service.name": {"keys": ["service", "kubernetes.labels.app"], "topics": {"orders-log": "order-svc"}},
    # The field's own name too, as the suggested mapping has it: nginx and Apache lines are read into those names.
    "http.request.method": {"keys": ["method", "http.request.method"]},
    "url.path": {"keys": ["path", "url.path"]},
    "destination.address": {"keys": ["dest", "upstream_addr"]},
    "network.forwarded_ip": {"keys": ["http_x_forwarded_for"]},
    "destination.port": {"keys": ["port"]},
    "trace.id": {"keys": ["trace"]},
    "@timestamp": {"keys": ["time", "@timestamp"]},
    "host.name": {"keys": ["host.name"]},
    "client.ip": {"keys": ["client.ip"]},
}

# (name, request body, response body). Bodies go into the message as request_body / response_body.
BODIES = [
    ("key names and values", {"email": "kim@example.com", "phoneNumber": "010-1234-5678"}, None),
    ("a card number that passes the Luhn check", {"memo": "4111 1111 1111 1111"}, None),
    ("a card-like number that fails the Luhn check", {"memo": "4111 1111 1111 1112"}, None),
    ("a resident number with a real birth date", None, {"note": "900101-1234567"}),
    ("a resident number with no such date", None, {"note": "901301-1234567"}),
    ("a foreigner number", {"note": "900101-5234567"}, None),
    ("a token in a response", None, {"t": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"}),
    ("nested credential key names", {"user": {"pwd": "x", "access-token": "y"}}, None),
    ("a body that is not JSON", "call 02-123-4567 now", None),
    ("a phone number as a JSON number", {"n": 1588}, {"tel": "1588-1234"}),
    ("nothing sensitive", {"orderId": 123, "items": [1, 2]}, {"ok": True}),
]


def _message(i: int, req, res) -> dict:
    body = {"service": "order", "method": "POST", "path": f"/orders/{i}"}
    if req is not None:
        body["request_body"] = req
    if res is not None:
        body["response_body"] = res
    return body


def _expected(req, res) -> list[str]:
    found = set()
    for body in (req, res):
        if body is not None:
            found |= log_detection.detect(body if isinstance(body, str) else json.dumps(body))
    return sorted(found)


def _vrl_string(value: str) -> str:
    return json.dumps(value)


def _case(name: str, message: dict, condition: str) -> list[str]:
    source = f".message = {_vrl_string(json.dumps(message, ensure_ascii=False))}; .timestamp = now()"
    return [
        f"  - name: {json.dumps(name)}",
        "    inputs:",
        "      - insert_at: kafka_mapping",
        "        type: vrl",
        f"        source: {json.dumps(source, ensure_ascii=False)}",
        "    outputs:",
        "      - extract_from: kafka_mapping",
        "        conditions:",
        "          - type: vrl",
        f"            source: {json.dumps(condition)}",
        "",
    ]


def _raw_case(name: str, source: str, condition: str, extract: str = "kafka_mapping") -> list[str]:
    return [
        f"  - name: {json.dumps(name)}",
        "    inputs:",
        "      - insert_at: kafka_mapping",
        "        type: vrl",
        f"        source: {json.dumps(source, ensure_ascii=False)}",
        "    outputs:",
        f"      - extract_from: {extract}",
        "        conditions:",
        "          - type: vrl",
        f"            source: {json.dumps(condition)}",
        "",
    ]


def _dropped_case(name: str, message: str, reason: str) -> list[str]:
    """The message is not stored, and kafka_mapping.dropped carries why (Log Sources counts it by reason)."""
    source = ".message = " + _vrl_string(message) + "; .timestamp = now()"
    return [
        f"  - name: {json.dumps(name)}",
        "    inputs:",
        "      - insert_at: kafka_mapping",
        "        type: vrl",
        f"        source: {json.dumps(source, ensure_ascii=False)}",
        "    outputs:",
        "      - extract_from: kafka_mapping.dropped",
        "        conditions:",
        "          - type: vrl",
        f"            source: {json.dumps('assert_eq!(.metadata.dropped.message, ' + json.dumps(reason) + ')')}",
        "    no_outputs_from:",
        "      - kafka_mapping",
        "",
    ]


def _zone_case(name: str, topic: str, time: str, want: str) -> list[str]:
    """kafka_zone_mapping reads times without a zone in UTC, and ny-logs in New York time."""
    source = (".message = " + _vrl_string(json.dumps({"service": "s", "path": "/t", "time": time}))
              + f"; .topic = {json.dumps(topic)}; .timestamp = now()")
    condition = 'assert_eq!(get!(., ["@timestamp"]), t\'' + want + "')"
    return [
        f"  - name: {json.dumps(name)}",
        "    inputs:",
        "      - insert_at: kafka_zone_mapping",
        "        type: vrl",
        f"        source: {json.dumps(source)}",
        "    outputs:",
        "      - extract_from: kafka_zone_mapping",
        "        conditions:",
        "          - type: vrl",
        f"            source: {json.dumps(condition)}",
        "",
    ]


def test_yaml() -> str:
    transform = log_mapping.stream_transform_yaml(MAPPING, "kafka").replace("inputs:\n  - kafka\n", "inputs: []\n")
    # A connection in UTC with one topic in New York time.
    zoned = log_mapping.stream_transform_yaml(MAPPING, "kafka", timezone="UTC",
                                              topic_timezones={"ny-logs": "America/New_York"})
    zoned = zoned.replace("inputs:\n  - kafka\n", "inputs: []\n")
    lines = [
        "# Generated by apps/backend/tests/stream_detection_case.py. Do not edit; regenerate (see that file).",
        "# Kafka/syslog mapping transform: which messages are kept and the sade.detections it finds. Run from the",
        "# repository root:",
        "#   docker run --rm -e CLICKHOUSE_DB=t -e CLICKHOUSE_USER=t -e CLICKHOUSE_PASSWORD=t \\",
        "#     -v <repository>/deploy:/deploy:ro timberio/vector:0.43.1-alpine \\",
        "#     test --config-dir /deploy/vector /deploy/vector-tests/stream_test.yaml",
        "transforms:",
        "  kafka_mapping:",
        *["    " + line if line else "" for line in transform.splitlines()[1:]],
        "  kafka_zone_mapping:",
        *["    " + line if line else "" for line in zoned.splitlines()[1:]],
        "",
        "tests:",
    ]
    for i, (name, req, res) in enumerate(BODIES, start=1):
        want = _expected(req, res)
        found = (f'assert_eq!(get!(., ["sade.detections"]), {json.dumps(want)})' if want
                 else 'assert!(!exists(."sade.detections"))')
        cond = f'{found} && assert_eq!(get!(., ["url.path"]), "/orders/{i}")'
        lines += _case(f"detections: {name}", _message(i, req, res), cond)
    # 11-09: a call without method and path (a database call) is kept; a message that is no request at all is not.
    lines += _case("a database call with no method and path is kept",
                   {"service": "cart", "dest": "cart-db:5432"},
                   'assert_eq!(get!(., ["destination.address"]), "cart-db") && assert_eq!(get!(., ["destination.port"]), "5432")')
    # 11-09: shippers' envelopes are opened; a row with neither service nor host is named after its topic.
    nginx = '203.0.113.7 - - [09/Nov/2026:10:00:00 +0900] "GET /orders/7 HTTP/1.1" 200 512 "-" "curl/8.5"'
    apache = '10.0.0.5 - - [09/Nov/2026:10:00:00 +0900] "POST /cart HTTP/1.1" 302 0'
    lines += _raw_case("filebeat: the nginx line in message is read, the shipper's host stays",
                       ".message = " + _vrl_string(json.dumps({"message": nginx, "host": {"name": "web-1"}})) + "; .timestamp = now()",
                       'assert_eq!(get!(., ["url.path"]), "/orders/7") && assert_eq!(get!(., ["http.request.method"]), "GET")'
                       ' && assert_eq!(get!(., ["host.name"]), "web-1") && assert_eq!(get!(., ["client.ip"]), "203.0.113.7")')
    lines += _raw_case("fluent bit: the apache line in log is read, the service comes from the pod label",
                       ".message = " + _vrl_string(json.dumps({"log": apache, "kubernetes": {"labels": {"app": "cartsvc"}}}))
                       + "; .timestamp = now()",
                       'assert_eq!(get!(., ["url.path"]), "/cart") && assert_eq!(get!(., ["service.name"]), "cartsvc")')
    lines += _raw_case("a bare nginx line with no service or host is named after the topic",
                       ".message = " + _vrl_string(nginx) + '; .topic = "web-logs"; .timestamp = now()',
                       'assert_eq!(get!(., ["service.name"]), "web-logs") && exists(."sade.line")')
    lines += _raw_case("a logback time with a comma is read, and the original line is not stored",
                       '.message = encode_json({"service": "order", "method": "GET", "path": "/j", '
                       '"time": format_timestamp!(now(), "%Y-%m-%d %H:%M:%S,123")}); .timestamp = now()',
                       'ends_with(string!(get!(., ["@timestamp"])), ".123Z") && !exists(."sade.line") && exists(.content_hash)',
                       extract="normalize")
    # 11-09 (Notion Q3): an nginx log_format that adds fields after combined (nginx "main", $request_time,
    # $upstream_addr) is read, and the added fields can be mapped.
    main = nginx + ' "203.0.113.5, 10.0.0.9" 0.012 10.0.3.7:8080'
    lines += _raw_case("nginx main with fields after combined: forwarded IPs and the upstream are read",
                       ".message = " + _vrl_string(main) + '; .topic = "web-logs"; .timestamp = now()',
                       'assert_eq!(get!(., ["network.forwarded_ip"]), "203.0.113.5, 10.0.0.9")'
                       ' && assert_eq!(get!(., ["destination.address"]), "10.0.3.7")'
                       ' && assert_eq!(get!(., ["destination.port"]), "8080") && assert_eq!(get!(., ["url.path"]), "/orders/7")')
    lines += _raw_case("key=value fields after combined are read by their key",
                       ".message = " + _vrl_string(nginx + " rt=0.012 upstream_addr=order:8080")
                       + '; .topic = "web-logs"; .timestamp = now()',
                       'assert_eq!(get!(., ["destination.address"]), "order") && assert_eq!(get!(., ["destination.port"]), "8080")')
    lines += _raw_case("a service name given for the topic wins over the message",
                       ".message = " + _vrl_string(json.dumps({"service": "container-7", "path": "/o", "method": "GET"}))
                       + '; .topic = "orders-log"; .timestamp = now()',
                       'assert_eq!(get!(., ["service.name"]), "order-svc")')
    # issue #169: a W3C traceparent key (headers.traceparent too) is read with no mapping; normalize unpacks it.
    lines += _raw_case("a traceparent in the headers is read with no mapping and not stored",
                       ".message = " + _vrl_string(json.dumps({
                           "service": "media", "method": "GET", "path": "/media/1", "direction": "INBOUND",
                           "headers": {"traceParent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"}}))
                       + "; .timestamp = now()",
                       'assert_eq!(get!(., ["trace.id"]), "4bf92f3577b34da6a3ce929d0e0e4736")'
                       ' && assert_eq!(get!(., ["parent.id"]), "00f067aa0ba902b7") && !exists(."sade.traceparent")',
                       extract="normalize")
    lines += _raw_case("a line that only links a trace by traceparent is kept",
                       ".message = " + _vrl_string(json.dumps({
                           "service": "media", "trace_parent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"}))
                       + "; .timestamp = now()",
                       'assert_eq!(get!(., ["trace.id"]), "4bf92f3577b34da6a3ce929d0e0e4736")',
                       extract="normalize")
    lines += _zone_case("a time without a zone is read in the connection's time zone", "web-logs",
                        "2026-11-09 10:00:00", "2026-11-09T10:00:00Z")
    lines += _zone_case("a topic with its own time zone is read in it", "ny-logs", "2026-11-09 10:00:00",
                        "2026-11-09T15:00:00Z")
    lines += _zone_case("a time with an offset is the same in any time zone", "ny-logs", "2026-11-09T10:00:00+09:00",
                        "2026-11-09T01:00:00Z")
    # 11-09 (Notion Q3): messages that are not stored say why (Log Sources counts them by reason).
    lines += _dropped_case("a line that is neither JSON nor an access log is dropped as unparsed",
                           "kernel: eth0 link up", "unparsed")
    lines += _dropped_case("JSON that is neither a request nor a call is dropped as not_http",
                           json.dumps({"service": "cart", "msg": "disk 91% full"}), "not_http")
    lines += [
        "  - name: a message that is neither a request nor a call is dropped",
        "    inputs:",
        "      - insert_at: kafka_mapping",
        "        type: vrl",
        f"        source: {json.dumps('.message = ' + _vrl_string(json.dumps({'service': 'cart', 'msg': 'disk 91% full'})) + '; .timestamp = now()')}",
        "    no_outputs_from:",
        "      - kafka_mapping",
        "",
    ]
    return "\n".join(lines)
