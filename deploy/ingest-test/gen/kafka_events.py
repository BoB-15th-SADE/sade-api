"""Print test Kafka messages (one per line) whose log time is spread over several days.
Pipe into kafka-console-producer.sh.

  kafka_events.py --start 2026-10-31 --days 6 --per-day 10 --run k1
  kafka_events.py --start 2026-11-07 --days 1 --per-day 20 --run c1 --style company   (topic company-logs)

--style sade (default) writes SADE's own field names. --style company writes keys the way a company's services
often do (appName, requestUri, epoch-millisecond ts, nested req/res objects), so the mapping screen has to map
them, plus a token, an e-mail address and a phone number that the preview must hide. All values are made up.
"""
import argparse
import datetime as dt
import json

p = argparse.ArgumentParser()
p.add_argument("--start", required=True)
p.add_argument("--days", type=int, default=6)
p.add_argument("--per-day", type=int, default=10)
p.add_argument("--run", default="k")
p.add_argument("--style", choices=["sade", "company"], default="sade")
a = p.parse_args()

SERVICES = [("cart", "GET", "/api/carts/{n}"), ("order", "POST", "/api/orders"), ("product", "GET", "/api/products/{n}")]

start = dt.datetime.fromisoformat(a.start).replace(tzinfo=dt.timezone.utc)
for d in range(a.days):
    for i in range(a.per_day):
        t = start + dt.timedelta(days=d, hours=1, minutes=i)
        if a.style == "sade":
            print(json.dumps({
                "@timestamp": t.strftime("%Y-%m-%dT%H:%M:%S.000Z"), "service.name": "cart", "http.request.method": "GET",
                "url.path": f"/carts/{1000 + i}", "http.response.status_code": 200, "client.ip": "10.0.1.7",
                "network.direction": "inbound", "http.request.id": f"{a.run}-{t:%m%d}-{i}"}))
            continue
        app, method, path = SERVICES[i % len(SERVICES)]
        status = 500 if i % 7 == 6 else (201 if method == "POST" else 200)
        print(json.dumps({
            "ts": int(t.timestamp() * 1000), "level": "INFO", "appName": app, "podName": f"{app}-7d9f-{i % 2}",
            "httpMethod": method, "requestUri": path.format(n=1000 + i) + "?page=1", "statusCode": status,
            "remoteAddr": "10.20.0.7", "xForwardedFor": "203.0.113.30, 10.20.0.2", "direction": "INBOUND",
            "traceId": f"{a.run}{t:%m%d}{i:04d}".ljust(32, "0"), "spanId": f"{i:016x}",
            "req": {"id": f"{a.run}-{t:%m%d}-{i}", "headers": {"authorization": "Bearer test-token-not-real-0001"}},
            "user": {"email": "fake.user@example.test", "phone": "010-0000-0000"},
            "msg": "handled request for fake.user@example.test"}))
print("plain text that is not a log")
print(json.dumps({"level": "warn", "msg": "consumer lag"}))
