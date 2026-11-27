"""Test syslog sender: RFC 5424/3164 over TLS with octet-counting frames (RFC 5425), like rsyslog to port 6514.

  syslog_send.py sample                    one message of each format
  syslog_send.py stream --rate 5 --seconds 60   steady stream; reconnects when vector is down
"""
import argparse
import datetime as dt
import json
import socket
import ssl
import time
import uuid

HOST, PORT = "vector", 6514


def now():
    return dt.datetime.now(dt.timezone.utc)


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def rfc5424(host, app, body):
    return f"<134>1 {iso(now())} {host} {app} - - - {body}"


def rfc3164(host, app, body):
    t = now()
    return f"<134>{t.strftime('%b')} {t.day:2d} {t.strftime('%H:%M:%S')} {host} {app}: {body}"


def connect():
    ctx = ssl.create_default_context(cafile="/certs/server.crt")
    return ctx.wrap_socket(socket.create_connection((HOST, PORT), timeout=5), server_hostname="vector")


def send(sock, line):
    data = line.encode()
    sock.sendall(f"{len(data)} ".encode() + data)


def samples(run):
    clf = now().strftime("%d/%b/%Y:%H:%M:%S +0000")
    return [
        ("json-alias", rfc5424("web-01", "order-api", json.dumps({
            "time": iso(now()), "service": "order", "method": "post", "path": "/orders/123?coupon=x", "status": "201",
            "client_ip": "10.0.0.5", "x_forwarded_for": "203.0.113.7, 10.0.0.1",
            "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736", "span_id": "00f067aa0ba902b7", "request_id": f"{run}-json",
            "request_body": {"name": "홍길동", "phone": "010-1234-5678"}, "response_body": {"orderId": 123}},
            ensure_ascii=False))),
        ("json-ecs", rfc5424("web-02", "payment-api", json.dumps({
            "@timestamp": iso(now()), "service": {"name": "payment", "type": "spring-boot"},
            "http": {"request": {"method": "GET", "id": f"{run}-ecs", "body": {"content": "{\"card\":\"4111111111111111\"}"}},
                     "response": {"status_code": 200}},
            "url": {"path": "/payments/550e8400-e29b-41d4-a716-446655440000"},
            "network": {"direction": "OUTBOUND"}, "destination": {"address": "pg-gateway:443"},
            "trace": {"id": "t-ecs"}, "span": {"id": "s-ecs"}, "parent": {"id": "00f067aa0ba902b7"}}))),
        ("nginx-5424", rfc5424("lb-01", "nginx",
                               f'203.0.113.9 - - [{clf}] "GET /products/42?ref=ad HTTP/1.1" 200 512 "-" "curl/8.0"')),
        ("nginx-3164", rfc3164("lb-02", "nginx",
                               f'198.51.100.4 - - [{clf}] "DELETE /carts/7 HTTP/1.1" 204 0 "-" "Mozilla/5.0"')),
        ("nginx-json-request", rfc5424("lb-03", "nginx", json.dumps({
            "time_local": clf, "remote_addr": "192.0.2.10", "request": "PUT /users/99/profile HTTP/1.1",
            "status": 200, "upstream_addr": "user-svc:8080", "request_id": f"{run}-req"}))),
        ("not-http-text", rfc5424("batch-01", "cron", "worker 3 restarted after 2 retries")),
        ("not-http-json", rfc5424("batch-01", "cron", json.dumps({"level": "info", "msg": "job started"}))),
        ("broken-json", rfc5424("web-01", "order-api", '{"method":"GET","path":"/x"')),
    ]


def run_sample(run):
    sock = connect()
    for label, line in samples(run):
        send(sock, line)
        print(f"sent {label}")
    sock.close()


def run_stream(run, rate, seconds):
    sent = failed = seq = 0
    sock = None
    end = time.time() + seconds
    while time.time() < end:
        seq += 1
        line = rfc5424("web-01", "order-api", json.dumps({
            "time": iso(now()), "service": "order", "method": "GET", "path": f"/orders/{seq}",
            "status": 200, "request_id": f"{run}-{seq}"}))
        try:
            if sock is None:
                sock = connect()
            send(sock, line)
            sent += 1
        except OSError:
            failed += 1
            if sock is not None:
                sock.close()
            sock = None
        time.sleep(1 / rate)
    if sock is not None:
        sock.close()
    print(json.dumps({"run": run, "attempted": seq, "sent_ok": sent, "send_failed": failed}))


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["sample", "stream"])
    p.add_argument("--rate", type=float, default=5)
    p.add_argument("--seconds", type=int, default=60)
    p.add_argument("--run", default=uuid.uuid4().hex[:8])
    a = p.parse_args()
    print(f"run={a.run}")
    run_sample(a.run) if a.mode == "sample" else run_stream(a.run, a.rate, a.seconds)
