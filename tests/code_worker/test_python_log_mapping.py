"""Stage 6 (CSV): FastAPI APIs through the Mapper with log rows in the shape the CSV/ClickHouse aggregation gives
aggregate.inventory / aggregate.flow (synthetic; the CSV -> ClickHouse step itself needs the running stack).
Dynamic URLs land on their API template with their call counts and last call time, the same path in another service
stays apart, and a code edge is observed only when the logs link the requests (parent/child spans)."""

import json

import pytest

from sade_analysis_worker.log_analysis import aggregate
from sade_analysis_worker.mapping import MappingInputs, build_results
from sade_code_worker.scan import scan_snapshot

from .pyrs_fixtures import snapshot

FILES = {
    "compose.yaml": """services:
  orders:
    build: ./orders
    ports: ["8000:8000"]
  billing:
    build: ./billing
""",
    "orders/requirements.txt": "fastapi\nhttpx\n",
    "orders/main.py": '''import httpx
from fastapi import FastAPI

app = FastAPI()


@app.get("/orders/export")
def export():
    return []


@app.get("/orders/{order_id}")
def get_order(order_id: int):
    invoice = httpx.get(f"http://billing:8000/orders/{order_id}").json()
    return {"id": order_id, "invoice": invoice}
''',
    "billing/requirements.txt": "fastapi\n",
    "billing/main.py": '''from fastapi import FastAPI

app = FastAPI()


@app.get("/orders/{order_id}")
def invoice(order_id: int):
    return {"order": order_id, "total": 0}
''',
}
WINDOW = {"from": "2026-12-01T00:00:00Z", "to": "2026-12-02T00:00:00Z"}
ROWS = [
    {"service": "orders", "method": "GET", "path": "/orders/1", "status": "200", "calls": 3,
     "first_seen": "2026-12-01 01:00:00", "last_seen": "2026-12-01 03:00:00"},
    {"service": "orders", "method": "GET", "path": "/orders/2", "status": "404", "calls": 1,
     "first_seen": "2026-12-01 02:00:00", "last_seen": "2026-12-01 04:20:00"},
    {"service": "orders", "method": "GET", "path": "/orders/export", "status": "200", "calls": 2,
     "first_seen": "2026-12-01 05:00:00", "last_seen": "2026-12-01 06:00:00"},
    {"service": "billing", "method": "GET", "path": "/orders/7", "status": "200", "calls": 5,
     "first_seen": "2026-12-01 01:30:00", "last_seen": "2026-12-01 07:00:00"},
]
HOSTS = [{"service": "orders", "hosts": ["orders"]}, {"service": "billing", "hosts": ["billing"]}]
ENTRIES = [{"svc": "orders", "ip": "203.0.113.9", "has_parent": False, "has_trace": True, "n": 6},
           {"svc": "billing", "ip": "10.0.0.5", "has_parent": True, "has_trace": True, "n": 5}]


def _counts(*, service, method, path_key, exact_paths, window):
    raw = {(row["service"], row["path"]): row["calls"] for row in ROWS}
    exact = {path: raw[(service, path)] for path in exact_paths if (service, path) in raw}
    return {"exact": exact, "other": sum(c for (s, _), c in raw.items() if s == service) - sum(exact.values())}


@pytest.fixture
def scanned(monkeypatch):
    monkeypatch.setenv("SADE_LANG_PYTHON", "1")
    return scan_snapshot(snapshot(FILES), "scan-6")


def _map(artifacts, spans):
    inventory, flow = build_results(MappingInputs(
        run_id="run-6", code_inventory=artifacts["code_inventory.json"], code_flow=artifacts["code_flow.json"],
        generated_specs=[doc for name, doc in artifacts.items() if name.startswith("OpenAPI/")],
        log_inventory=aggregate.inventory("log-6", WINDOW, ROWS),
        log_flow=aggregate.flow("log-6", WINDOW, HOSTS, [], spans, ENTRIES)), _counts)
    return json.loads(json.dumps(inventory)), json.loads(json.dumps(flow))


def test_dynamic_urls_land_on_their_template_with_counts_and_last_call(scanned):
    inventory, _ = _map(scanned, [])
    usage = {api["sade.api_key"]: api["sade.usage"] for api in inventory["sade.apis"]}
    assert usage["orders:GET:/orders/{}"]["calls"] == 4
    assert usage["orders:GET:/orders/{}"]["status_counts"] == {"200": 3, "404": 1}
    assert usage["orders:GET:/orders/{}"]["last_seen"] == "2026-12-01T04:20:00Z"
    assert usage["orders:GET:/orders/export"]["calls"] == 2           # the literal route keeps its own calls
    # the same path in another service is its own API with its own calls
    assert usage["billing:GET:/orders/{}"]["calls"] == 5
    assert usage["billing:GET:/orders/{}"]["last_seen"] == "2026-12-01T07:00:00Z"
    assert all(api["sade.sources"]["code"] and api["sade.sources"]["log"] for api in inventory["sade.apis"])


def test_a_code_edge_is_observed_only_when_the_logs_link_the_requests(scanned):
    linked = {(e["source"], e["target"]): e for e in _map(scanned, [{"src": "orders", "dst": "billing", "n": 5}])[1]
              ["edges"]}
    unlinked = {(e["source"], e["target"]): e for e in _map(scanned, [])[1]["edges"]}
    edge = ("svc:orders", "svc:billing")
    assert linked[edge]["observed"] is True and linked[edge]["count"] == 5
    assert unlinked[edge]["observed"] is False and unlinked[edge]["count"] == 0
    assert unlinked[edge]["code"] in ("resolved", "candidate")          # the code evidence alone stays
    assert [(api["from_api"], api["to_api"]) for api in unlinked[edge]["apis"]] == \
        [("orders:GET:/orders/{}", "billing:GET:/orders/{}")]
