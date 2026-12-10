import ipaddress

import pytest

from sade_analysis_worker.log_analysis import aggregate

WINDOW = {"from": "2026-10-29T10:39:00Z", "to": "2026-10-30T10:34:00Z"}


def test_path_template_replaces_identifiers_only():
    assert aggregate.path_template("/location/storefront/district/12") == "/location/storefront/district/{id}"
    assert aggregate.path_template("/order/3f2b8c9e-1d2a-4c3b-9e8f-0a1b2c3d4e5f/items") == "/order/{id}/items"
    assert aggregate.path_template("/cart/storefront/cart/items") == "/cart/storefront/cart/items"
    assert aggregate.api_key("location", "GET", "/location/storefront/district/{id}") == "location:GET:/location/storefront/district/{}"


def test_inventory_merges_paths_and_statuses_into_one_api():
    rows = [
        {"service": "cart", "method": "GET", "path": "/cart/items/1", "status": "200", "calls": "3",
         "first_seen": "2026-10-30 01:35:09.000", "last_seen": "2026-10-30 03:00:00.000"},
        {"service": "cart", "method": "GET", "path": "/cart/items/2", "status": "502", "calls": "1",
         "first_seen": "2026-10-30 02:00:00.000", "last_seen": "2026-10-30 04:20:43.500"},
    ]
    doc = aggregate.inventory("log-20261104-001", WINDOW, rows)
    assert doc["sade.job_id"] == "log-20261104-001" and doc["sade.window"] == WINDOW
    assert doc["sade.apis"] == [{
        "sade.api_key": "cart:GET:/cart/items/{}", "sade.service": "cart", "http.request.method": "GET",
        "sade.path_template": "/cart/items/{id}", "sade.kind": "http", "sade.calls": 4,
        "sade.status_counts": {"200": 3, "502": 1},
        "sade.first_seen": "2026-10-30T01:35:09Z", "sade.last_seen": "2026-10-30T04:20:43.500000Z",
        "sade.sensitive_labels": {}}]


def test_query_names_follow_collapsed_api_without_values():
    rows = [
        {"service": "cart", "method": "GET", "path": "/cart/items/1", "status": "200", "calls": 1,
         "first_seen": "2026-10-30 01:00:00", "last_seen": "2026-10-30 01:00:00",
         "query_names": ["page", "sort"]},
        {"service": "cart", "method": "GET", "path": "/cart/items/2", "status": "200", "calls": 1,
         "first_seen": "2026-10-30 02:00:00", "last_seen": "2026-10-30 02:00:00",
         "query_names": ["page", "filter"]},
    ]
    api = aggregate.inventory("j", WINDOW, rows)["sade.apis"][0]
    assert api["sade.query_parameters"] == ["filter", "page", "sort"]
    assert "=1" not in str(api)


def test_writers_are_kept_only_for_an_address_named_service():
    def row(service, path, writers):
        return {"service": service, "method": "GET", "path": path, "status": "200", "calls": 1,
                "first_seen": "2026-10-30 01:00:00", "last_seen": "2026-10-30 01:00:00", "writers": writers}
    apis = aggregate.inventory("j", WINDOW, [row("api.internal.example.com", "/orders", ["orders"]),
                                             row("api.internal.example.com", "/orders", ["pay"]),
                                             row("cart", "/cart", ["c0ffee01"])])["sade.apis"]
    by_service = {a["sade.service"]: a for a in apis}
    assert by_service["api.internal.example.com"]["sade.writers"] == ["orders", "pay"]
    assert "sade.writers" not in by_service["cart"]


def test_body_fields_come_from_masked_bodies_without_values():
    rows = [
        {"service": "payment", "method": "POST", "path": "/payments/confirm", "status": "200", "calls": 1,
         "first_seen": "2026-10-30 01:00:00", "last_seen": "2026-10-30 01:00:00",
         "req_bodies": ['{"cardNumber":"<string>","orderId":"<integer>"}', '{"orderId":"<string>"}'],
         "res_bodies": ['{"approved":"<boolean>","items":[{"price":"<number>"}],"[REDACTED_KEY]":"<string>"}']},
        {"service": "payment", "method": "POST", "path": "/payments/confirm", "status": "400", "calls": 1,
         "first_seen": "2026-10-30 02:00:00", "last_seen": "2026-10-30 02:00:00",
         "req_bodies": ["<string>"], "res_bodies": ['{"error":"<string>"}']},
    ]
    api = aggregate.inventory("j", WINDOW, rows)["sade.apis"][0]
    assert api["sade.body_fields"] == [
        {"direction": "request", "status_code": None, "field_path": ["cardNumber"], "type": "str"},
        {"direction": "request", "status_code": None, "field_path": ["orderId"], "type": "unknown"},
        {"direction": "response", "status_code": "200", "field_path": ["approved"], "type": "bool"},
        {"direction": "response", "status_code": "200", "field_path": ["items"], "type": "arr"},
        {"direction": "response", "status_code": "200", "field_path": ["items", "[]"], "type": "obj"},
        {"direction": "response", "status_code": "200", "field_path": ["items", "[]", "price"], "type": "num"},
        {"direction": "response", "status_code": "200", "field_path": ["{key}"], "type": "str"},
        {"direction": "response", "status_code": "400", "field_path": ["error"], "type": "str"},
    ]


def test_inventory_counts_line_labels_per_api():
    rows = [
        {"service": "user", "method": "GET", "path": "/users/1", "status": "200", "calls": "5",
         "first_seen": "2026-10-30 01:00:00", "last_seen": "2026-10-30 02:00:00"},
        {"service": "user", "method": "GET", "path": "/users/2", "status": "200", "calls": "4",
         "first_seen": "2026-10-30 01:00:00", "last_seen": "2026-10-30 02:00:00"},
        {"service": "user", "method": "GET", "path": "/health", "status": "200", "calls": "9",
         "first_seen": "2026-10-30 01:00:00", "last_seen": "2026-10-30 02:00:00"},
    ]
    labels = [  # LABELS rows: lines of one raw path whose sade.detections has the label
        {"service": "user", "method": "GET", "path": "/users/1", "label": "PHONE", "n": "3"},
        {"service": "user", "method": "GET", "path": "/users/2", "label": "PHONE", "n": "2"},
        {"service": "user", "method": "GET", "path": "/users/2", "label": "EMAIL", "n": "1"},
        {"service": "other", "method": "GET", "path": "/users/2", "label": "NAME", "n": "7"},  # no such API row
    ]
    doc = aggregate.inventory("j", WINDOW, rows, labels)
    found = {api["sade.api_key"]: api["sade.sensitive_labels"] for api in doc["sade.apis"]}
    assert found == {"user:GET:/users/{}": {"EMAIL": 1, "PHONE": 5}, "user:GET:/health": {}}
    assert list(found["user:GET:/users/{}"]) == ["EMAIL", "PHONE"]


def test_labels_come_from_the_inventory_query_itself():
    from sade_analysis_worker.log_analysis import run

    # labels are summed in the same GROUP BY as the calls, so they follow exactly the rows that are counted
    assert "`sade.detections` AS det" in run.BASE
    assert "sumMap(det, arrayMap(x -> toUInt64(1), det)) AS labels" in run.INVENTORY


def test_inventory_has_no_removed_fields():
    doc = aggregate.inventory("j", WINDOW, [{"service": "a", "method": "GET", "path": "/x", "status": "200", "calls": 1,
                                              "first_seen": "2026-10-30 00:00:00", "last_seen": "2026-10-30 00:00:00"}])
    text = str(doc)
    assert "sade.auth" not in text and "event.duration" not in text and "p99" not in text and "avg" not in text


def test_flow_classifies_destinations_and_clients():
    hosts = [{"service": "gateway", "hosts": ["pc1"]}, {"service": "storefront-bff", "hosts": ["pc1", ""]},
             {"service": "cart", "hosts": ["pc2"]}]
    egress = [
        {"src": "gateway", "dst": "storefront-bff", "port": 0, "n": "312"},
        {"src": "storefront-bff", "dst": "cart:8080", "port": 0, "n": "4"},
        {"src": "cart", "dst": "cart", "port": 5432, "n": "780"},
        {"src": "storefront-bff", "dst": "auth.5zzy.shop", "port": 443, "n": "18"},
    ]
    spans = [{"src": "storefront-bff", "dst": "cart", "n": "3"}]
    entries = [
        {"svc": "gateway", "ip": "203.0.113.10", "has_parent": False, "has_trace": False, "n": "500"},
        {"svc": "gateway", "ip": "203.0.113.24", "has_parent": False, "has_trace": False, "n": "40"},
        {"svc": "cart", "ip": "10.0.0.5", "has_parent": False, "has_trace": False, "n": "4"},
    ]
    doc = aggregate.flow("j", WINDOW, hosts, egress, spans, entries)
    assert doc["sade.services"][2] == {"sade.service": "storefront-bff", "hosts": ["pc1"]}
    calls = {(c["from"], c["to"]): c for c in doc["sade.calls"]}
    assert calls[("clients", "gateway")] == {"from": "clients", "to": "gateway", "to_type": "service", "count": 540}
    assert calls[("storefront-bff", "cart")]["count"] == 4  # the same call seen in spans is not added twice
    assert calls[("cart", "cart")] == {"from": "cart", "to": "cart", "to_type": "database", "count": 780, "db_system": "postgresql"}
    assert calls[("storefront-bff", "auth.5zzy.shop")]["to_type"] == "external"
    assert ("clients", "cart") not in calls  # cart is called by another service, so its requests are internal
    assert doc["sade.clients"] == [{"to": "gateway", "ips": ["203.0.113.10", "203.0.113.24"], "count": 540,
                                    "ip_counts": [{"ip": "203.0.113.10", "count": 500}, {"ip": "203.0.113.24", "count": 40}],
                                    "ip_counts_complete": True, "unattributed_count": 0}]


def test_flow_uses_root_spans_as_client_requests_when_traces_exist():
    entries = [{"svc": "cart", "ip": "198.51.100.1", "has_parent": False, "has_trace": True, "n": "2"},
               {"svc": "cart", "ip": "10.0.0.9", "has_parent": True, "has_trace": True, "n": "7"}]
    doc = aggregate.flow("j", WINDOW, [{"service": "cart", "hosts": []}], [], [], entries)
    assert doc["sade.clients"] == [{"to": "cart", "ips": ["198.51.100.1"], "count": 2,
                                    "ip_counts": [{"ip": "198.51.100.1", "count": 2}],
                                    "ip_counts_complete": True, "unattributed_count": 0}]


def test_flow_preserves_ip_counts_per_target_without_deduplicating_root_rows():
    entries = [
        {"svc": "front", "ip": "203.0.113.1", "has_parent": False, "has_trace": False, "n": "7"},
        {"svc": "front", "ip": "203.0.113.1", "has_parent": False, "has_trace": False, "n": "2"},
        {"svc": "front", "ip": "198.51.100.1", "has_parent": False, "has_trace": False, "n": "3"},
        {"svc": "api", "ip": "203.0.113.1", "has_parent": False, "has_trace": True, "n": "4"},
        {"svc": "api", "ip": "203.0.113.1", "has_parent": True, "has_trace": True, "n": "90"},
        {"svc": "backend", "ip": "203.0.113.1", "has_parent": False, "has_trace": False, "n": "8"},
    ]
    spans = [{"src": "front", "dst": "api", "n": "4"}, {"src": "front", "dst": "backend", "n": "8"}]
    doc = aggregate.flow("j", WINDOW, [], [], spans, entries)
    clients = {c["to"]: c for c in doc["sade.clients"]}
    assert set(clients) == {"front", "api"}
    assert clients["front"]["ip_counts"] == [{"ip": "198.51.100.1", "count": 3},
                                              {"ip": "203.0.113.1", "count": 9}]
    assert clients["api"]["ip_counts"] == [{"ip": "203.0.113.1", "count": 4}]
    for target, total in [("front", 12), ("api", 4)]:
        assert clients[target]["count"] == total
        assert clients[target]["unattributed_count"] == 0
        assert clients[target]["ip_counts_complete"] is True
        assert sum(row["count"] for row in clients[target]["ip_counts"]) == total
        assert next(c["count"] for c in doc["sade.calls"] if c["from"] == "clients" and c["to"] == target) == total


def test_flow_canonicalizes_ipv6_and_preserves_missing_invalid_ip_counts():
    raw = [("2001:0DB8:0000:0000:0000:0000:0000:0001", 2), ("2001:db8::1", 3),
           ("::ffff:192.0.2.1", 4), ("::ffff:c000:201", 6), ("192.0.2.1", 5), ("", 1), (None, 2), ("invalid", 3),
           ("203.0.113.1:443", 4), ("203.0.113.1, 198.51.100.1", 5), (" 203.0.113.1 ", 6)]
    entries = [{"svc": "gateway", "ip": ip, "has_parent": False, "has_trace": False, "n": n} for ip, n in raw]
    doc = aggregate.flow("j", WINDOW, [], [], [], entries)
    client = doc["sade.clients"][0]
    assert client["ip_counts"] == [{"ip": "192.0.2.1", "count": 5}, {"ip": "2001:db8::1", "count": 5},
                                    {"ip": str(ipaddress.ip_address("::ffff:192.0.2.1")), "count": 10}]
    assert client["unattributed_count"] == 21
    assert client["ip_counts_complete"] is True  # Invalid/missing IPs do not mean valid IPs were capped.
    assert client["count"] == 41 == doc["sade.calls"][0]["count"]
    assert sum(row["count"] for row in client["ip_counts"]) + client["unattributed_count"] == client["count"]
    assert client["ips"] == sorted(ip for ip, _ in raw if ip)  # Legacy raw preview stays compatible.


def test_flow_emits_complete_extension_when_all_root_ips_are_unattributed():
    entries = [{"svc": "gateway", "ip": ip, "has_parent": False, "has_trace": False, "n": n}
               for ip, n in [("", 7), ("invalid", 3)]]
    doc = aggregate.flow("j", WINDOW, [], [], [], entries)
    assert doc["sade.clients"] == [{"to": "gateway", "ips": ["invalid"], "count": 10,
                                    "ip_counts": [], "ip_counts_complete": True, "unattributed_count": 10}]
    assert doc["sade.calls"] == [{"from": "clients", "to": "gateway", "to_type": "service", "count": 10}]


def test_flow_keeps_zone_bearing_ipv6_counts_unattributed():
    raw = [("fe80::1", 7), ("fe80::1%eth0", 1), ("fe80::1%2", 2),
           ("2001:db8::1%eth0", 3), ("::ffff:192.0.2.1%eth0", 4), ("fe80::1%", 5)]
    entries = [{"svc": "gateway", "ip": ip, "has_parent": False, "has_trace": False, "n": n} for ip, n in raw]
    doc = aggregate.flow("j", WINDOW, [], [], [], entries)
    assert doc["sade.clients"] == [{"to": "gateway", "ips": sorted(ip for ip, _ in raw), "count": 22,
                                    "ip_counts": [{"ip": "fe80::1", "count": 7}],
                                    "ip_counts_complete": True, "unattributed_count": 15}]
    assert doc["sade.calls"] == [{"from": "clients", "to": "gateway", "to_type": "service", "count": 22}]


@pytest.mark.parametrize("size", [100, 101, 4096, 4097, 5001, 10003])
def test_flow_preserves_all_ip_counts_and_conserves_missing_remainder(size):
    counts = {(f"2001:db8::{i:x}" if i % 2 else f"198.18.{i // 256}.{i % 256}"): i % 7 + 1
              for i in range(1, size + 1)}
    # Two spellings of one IP must be combined while retaining every distinct valid address.
    counts["2001:db8::1"] += 11
    entries = [{"svc": "gateway", "ip": ip, "has_parent": False, "has_trace": False, "n": n}
               for ip, n in counts.items()]
    entries[0]["n"] -= 11
    entries.extend([{"svc": "gateway", "ip": "2001:0DB8:0:0:0:0:0:1", "has_parent": False,
                     "has_trace": False, "n": 11},
                    {"svc": "gateway", "ip": "", "has_parent": False, "has_trace": False, "n": 13}])
    doc = aggregate.flow("j", WINDOW, [], [], [], entries)
    client = doc["sade.clients"][0]
    assert len(client["ip_counts"]) == size
    assert client["ip_counts"] == [{"ip": ip, "count": counts[ip]} for ip in sorted(counts)]
    assert client["unattributed_count"] == 13
    assert client["ip_counts_complete"] is True
    assert client["count"] == sum(counts.values()) + 13 == doc["sade.calls"][0]["count"]
    assert sum(row["count"] for row in client["ip_counts"]) + client["unattributed_count"] == client["count"]
    assert len(client["ips"]) == 100
    assert client["ips"] == sorted({r["ip"] for r in entries if r["ip"]})[:100]
    assert aggregate.flow("j", WINDOW, [], [], [], list(reversed(entries))) == doc


def test_split_address_drops_the_port_even_when_the_port_column_is_filled():
    assert aggregate.split_address("cart:8080", 8080) == ("cart", 8080)
    assert aggregate.split_address("cart:8080", 0) == ("cart", 8080)
    assert aggregate.split_address("10.0.0.5:5432", 0) == ("10.0.0.5", 5432)
    assert aggregate.split_address("fe80::1", 0) == ("fe80::1", 0)
    doc = aggregate.flow("j", WINDOW, [{"service": "cart", "hosts": []}, {"service": "bff", "hosts": []}],
                         [{"src": "bff", "dst": "cart:8080", "port": 8080, "n": "5"}], [{"src": "bff", "dst": "cart", "n": "5"}], [])
    assert [c for c in doc["sade.calls"] if c["from"] == "bff"] == [{"from": "bff", "to": "cart", "to_type": "service", "count": 5}]


def _row(service, method, path, observed, calls=1, status="200", mode="count"):
    return {"service": service, "method": method, "path": path, "status": status, "observed": observed, "calls": calls,
            "mode": mode, "first_seen": "2026-11-08 01:00:00.000", "last_seen": "2026-11-08 01:00:00.000"}


def test_rows_matched_by_request_count_and_unmatched_gateway_rows_still_count():
    # The query already left out gateway rows of requests order logged itself; r3 reached the order server that writes
    # no log, so it counts from the gateway.
    rows = [_row("order", "GET", "/orders/1", 1), _row("order", "GET", "/orders/2", 1), _row("order", "GET", "/orders/3", 2)]
    assert [r["path"] for r in aggregate.choose_rows(rows)] == ["/orders/1", "/orders/2", "/orders/3"]


def test_rows_without_ids_fall_back_to_one_kind_of_log_per_service():
    rows = [
        _row("order", "GET", "/orders/1", 1),
        _row("order", "GET", "/api/orders/1", 2, mode="guess"),   # cannot be matched: order logs itself → left out
        _row("review", "GET", "/reviews/3", 2),                   # review writes no log of its own: the query counts it
        _row("cart", "POST", "/cart/items", 1),
        _row("cart", "GET", "/cart/items/9", 3, mode="guess"),    # an API cart's own log does not have → counts
        _row("cart", "POST", "/cart/items", 3, calls=2, mode="guess"),  # an API cart logs itself → left out
        _row("payment", "POST", "/payments", 3),                  # no closer log at all → counts
        _row("review", "GET", "/reviews/4", 3, mode="guess"),     # the gateway already shows this API → left out
    ]
    seen = {(r["service"], r["path"], r["observed"]) for r in aggregate.choose_rows(rows)}
    assert seen == {("order", "/orders/1", 1), ("review", "/reviews/3", 2), ("cart", "/cart/items", 1),
                    ("cart", "/cart/items/9", 3), ("payment", "/payments", 3)}


def test_gateway_prefix_is_learned_from_requests_in_both_logs_and_removed():
    pairs = [{"service": "order", "gateway_path": "/api/orders/1", "own_path": "/orders/1", "n": 5},
             {"service": "order", "gateway_path": "/api/orders", "own_path": "/orders", "n": 2},
             {"service": "cart", "gateway_path": "/x/1", "own_path": "/y/1", "n": 3}]       # not a prefix: nothing learned
    prefixes = aggregate.gateway_prefixes(pairs)
    assert prefixes == {"order": "/api"}
    rows = [_row("order", "GET", "/orders/1", 1), _row("order", "GET", "/api/orders/7", 2), _row("order", "GET", "/apix", 2)]
    doc = aggregate.inventory("j", WINDOW, aggregate.choose_rows(rows, prefixes))
    assert [(a["sade.path_template"], a["sade.calls"]) for a in doc["sade.apis"]] == [("/apix", 1), ("/orders/{id}", 2)]


def test_a_prefix_seen_on_too_few_requests_is_not_used():
    pairs = [{"service": "order", "gateway_path": "/api/orders/1", "own_path": "/orders/1", "n": 1},
             {"service": "order", "gateway_path": "/v2/orders/1", "own_path": "/orders/1", "n": 1},
             {"service": "order", "gateway_path": "/a", "own_path": "/b", "n": 1}]
    assert aggregate.gateway_prefixes(pairs) == {}


def test_inventory_has_only_the_contract_fields():
    # docs/contracts/log_inventory.json: nothing is added to the agreed shape.
    doc = aggregate.inventory("j", WINDOW, aggregate.choose_rows([_row("review", "GET", "/reviews/3", 2)]))
    assert set(doc) == {"sade.job_id", "sade.window", "sade.environment_usage_version", "sade.apis"}
    assert doc["sade.environment_usage_version"] == 1
    assert set(doc["sade.apis"][0]) == {"sade.api_key", "sade.service", "http.request.method", "sade.path_template",
                                        "sade.kind", "sade.calls", "sade.status_counts", "sade.first_seen", "sade.last_seen",
                                        "sade.sensitive_labels"}


def test_calls_come_from_the_query_so_one_request_id_in_two_files_counts_once():
    doc = aggregate.inventory("j", WINDOW, [_row("order", "GET", "/orders/2", 1, calls=1)])
    assert doc["sade.apis"][0]["sade.calls"] == 1



def test_sensitive_labels_come_from_the_counted_rows_only():
    # The gateway row of a request order logged itself is not counted, so its labels are not either.
    rows = [dict(_row("order", "POST", "/orders", 1), labels=[["email"], [2]]),
            dict(_row("order", "POST", "/api/orders", 2, mode="guess"), labels=[["phone"], [1]])]
    kept = aggregate.choose_rows(rows)
    doc = aggregate.inventory("j", WINDOW, kept, aggregate.label_rows(kept))
    assert [a["sade.sensitive_labels"] for a in doc["sade.apis"]] == [{"email": 2}]


# ── 11-09: database calls, proxies in front of a service, source IPs per API ──

def test_database_words_are_whole_words_in_full_or_short_form():
    assert aggregate.db_name("postgresql-main") == (True, "postgresql")
    assert aggregate.db_name("orders-mongodb") == (True, "mongodb")
    assert aggregate.db_name("redis-master-0") == (True, "redis")
    assert aggregate.db_name("cart-db") == (True, None)
    assert aggregate.db_name("orders-db-postgres") == (True, "postgresql")  # a word with a system wins over `db`
    assert aggregate.db_name("pgadmin") == (False, None)
    assert aggregate.db_name("dbeaver-ui") == (False, None)
    assert aggregate.db_name("payment") == (False, None)


def test_destination_type_reads_ports_service_types_category_and_names():
    services = {"cart", "payment"}
    assert aggregate.destination_type("cart", 5432, services) == ("database", "postgresql")
    assert aggregate.destination_type("cassandra-0", 9042, services) == ("database", "cassandra")
    assert aggregate.destination_type("payment", 0, services) == ("service", None)
    assert aggregate.destination_type("pg-main", 0, services, {"pg-main": "postgresql"}) == ("database", "postgresql")
    assert aggregate.destination_type("ledger", 0, services, db_hint=True) == ("database", None)  # event.category
    assert aggregate.destination_type("cart-db", 0, services) == ("database", None)
    assert aggregate.destination_type("api.payments.example.com", 443, services) == ("external", None)


def test_split_address_reads_a_url_like_log_inventory():
    assert aggregate.split_address("http://svc@payment:8080/pay", 0) == ("payment", 8080)
    assert aggregate.split_address("https://api.example.com/v1", 443) == ("api.example.com", 443)


def test_a_database_that_writes_logs_is_a_database_node_not_a_service():
    hosts = [{"service": "cart", "hosts": ["pc2"]}, {"service": "orders-store", "hosts": ["db1"]}]
    egress = [{"src": "cart", "dst": "orders-store", "port": 0, "n": "9", "db_hint": 0}]
    entries = [{"svc": "orders-store", "ip": "10.0.0.2", "has_parent": False, "has_trace": False, "n": "9"}]
    doc = aggregate.flow("j", WINDOW, hosts, egress, [], entries, [], [{"service": "orders-store", "types": ["postgresql"]}])
    assert doc["sade.calls"] == [{"from": "cart", "to": "orders-store", "to_type": "database", "count": 9, "db_system": "postgresql"}]
    assert [s["sade.service"] for s in doc["sade.services"]] == ["cart"]
    assert doc["sade.clients"] == []


def test_event_category_database_marks_a_call_without_a_database_port():
    doc = aggregate.flow("j", WINDOW, [{"service": "cart", "hosts": []}],
                         [{"src": "cart", "dst": "ledger", "port": 0, "n": "4", "db_hint": "1"}], [], [])
    assert doc["sade.calls"] == [{"from": "cart", "to": "ledger", "to_type": "database", "count": 4}]


def test_a_proxy_gets_one_line_to_the_service_behind_it():
    hosts = [{"service": "istio-ingressgateway", "hosts": []}, {"service": "frontend", "hosts": []}]
    proxies = [{"src": "istio-ingressgateway", "dst": "frontend", "n": "6058"}]
    entries = [{"svc": "istio-ingressgateway", "ip": "203.0.113.7", "has_parent": False, "has_trace": True, "n": "6058"}]
    doc = aggregate.flow("j", WINDOW, hosts, [], [], entries, proxies)
    assert doc["sade.calls"] == [
        {"from": "clients", "to": "istio-ingressgateway", "to_type": "service", "count": 6058},
        {"from": "istio-ingressgateway", "to": "frontend", "to_type": "service", "count": 6058}]


def test_client_ips_come_from_every_row_of_the_api_and_are_left_out_when_there_are_none():
    rows = [dict(_row("order", "GET", "/orders/1", 1), ips=["10.0.0.9"]),
            dict(_row("order", "GET", "/api/orders/2", 2, mode="drop"), ips=["203.0.113.7"]),  # the gateway's copy
            dict(_row("order", "GET", "/health", 1), ips=[])]
    prefixes = {"order": "/api"}
    kept = aggregate.choose_rows(rows, prefixes)
    doc = aggregate.inventory("j", WINDOW, kept, ips=aggregate.client_ips(rows, prefixes))
    apis = {a["sade.path_template"]: a for a in doc["sade.apis"]}
    assert apis["/orders/{id}"]["sade.client_ips"] == {"ips": ["10.0.0.9", "203.0.113.7"], "truncated": False}
    assert apis["/orders/{id}"]["sade.calls"] == 1  # the dropped copy gives its IP, not a call
    assert "sade.client_ips" not in apis["/health"]  # the Mapper then keeps its service-level judgment


def test_client_ips_are_capped():
    many = [f"198.51.100.{i}" for i in range(150)]
    doc = aggregate.inventory("j", WINDOW, [_row("a", "GET", "/x", 1)],
                              ips=aggregate.client_ips([dict(_row("a", "GET", "/x", 1), ips=many)]))
    value = doc["sade.apis"][0]["sade.client_ips"]
    assert len(value["ips"]) == aggregate.MAX_IPS and value["truncated"] is True


def test_a_database_word_does_not_make_an_http_call_a_database():
    assert aggregate.destination_type("pg-api", 443, set(), http=True) == ("external", None)  # a payment gateway
    assert aggregate.destination_type("pg-api", 0, set()) == ("database", "postgresql")  # no method, no path
    assert aggregate.destination_type("es-logs", 9200, set(), http=True) == ("database", "elasticsearch")  # the port wins


def test_no_client_ips_for_a_service_whose_gateway_rows_match_none_of_its_apis():
    # The gateway prefix was not learned, so the users' IPs stay on /api/orders/{id}, which is no API:
    # /orders/{id} would show only the gateway's address and be judged internal.
    rows = [dict(_row("order", "GET", "/orders/1", 1), ips=["10.0.0.9"]),
            dict(_row("order", "GET", "/api/orders/1", 2, mode="guess"), ips=["203.0.113.7"]),
            dict(_row("cart", "GET", "/cart", 1), ips=["10.0.0.3"])]
    ips = aggregate.client_ips(rows)
    assert ips == {"cart:GET:/cart": ["10.0.0.3"]}


def _api(path, statuses, method="GET"):
    return {"http.request.method": method, "sade.path_template": path, "sade.status_counts": statuses}


def test_probes_nobody_answered_are_not_apis_but_answered_ones_stay():
    assert aggregate.is_probe(_api("/.env", {"404": 3}))
    assert aggregate.is_probe(_api("/admin.php", {"404": 30, "405": 2}))
    assert aggregate.is_probe(_api("/product/../../etc/passwd", {"400": 1}))
    assert not aggregate.is_probe(_api("/.env", {"200": 1}))  # served: a finding
    assert not aggregate.is_probe(_api("/wp-login.php", {"500": 1}))
    assert not aggregate.is_probe(_api("/orders/{id}", {"404": 9}))  # a real API answering 404
    assert not aggregate.is_probe(_api("/.well-known/x", {}))  # no status codes: kept


def test_legacy_script_pages_that_answered_stay():
    # JSP/PHP/ASP sites: a login posts and redirects, pages behind a login answer 401 or 403. Those are APIs.
    assert not aggregate.is_probe(_api("/member/login.jsp", {"302": 40}, method="POST"))
    assert not aggregate.is_probe(_api("/board/write.php", {"301": 2}))
    assert not aggregate.is_probe(_api("/admin/index.asp", {"401": 5}))
    assert not aggregate.is_probe(_api("/admin/users.aspx", {"403": 1, "404": 9}))
    assert not aggregate.is_probe(_api("/cgi-bin/status.cgi", {"429": 1}))  # not a miss: something answered
    assert aggregate.is_probe(_api("/member/login.jsp", {"404": 3}))


def test_static_files_are_not_apis():
    assert aggregate.is_static(_api("/static/img/products/mug.jpg", {"200": 1}))
    assert aggregate.is_static(_api("/assets/app.3f2b.js", {"304": 1}))
    assert aggregate.is_static(_api("/robots.txt", {"200": 1}))
    assert not aggregate.is_static(_api("/upload.png", {"200": 1}, method="POST"))
    assert not aggregate.is_static(_api("/reports/{id}", {"200": 1}))


def test_downloads_per_record_or_under_api_are_apis():
    # Invoices and exports can hold personal data: an API to look at, not a static file.
    assert not aggregate.is_static(_api("/invoices/{id}.pdf", {"200": 1}))
    assert not aggregate.is_static(_api("/invoices/{id}/receipt.pdf", {"200": 1}))
    assert not aggregate.is_static(_api("/api/export/users.txt", {"200": 1}))
    assert not aggregate.is_static(_api("/v1/API/report.pdf", {"200": 1}))
    assert aggregate.is_static(_api("/docs/apidoc.pdf", {"200": 1}))  # "apidoc" is not the segment api


def _ids(service, method, prefix, values, calls=1, status="200"):
    return [_row(service, method, f"{prefix}/{v}", 1, calls=calls, status=status) for v in values]


SHORT = [f"cus_Nffr{i:02d}eUfNVHib" for i in range(21)]


def test_a_position_with_many_values_becomes_an_id():
    # 21 short IDs no pattern catches: one API, with a few masked examples.
    rows = _ids("billing", "GET", "/v1/customers", SHORT)
    doc = aggregate.inventory("j", WINDOW, rows)
    assert len(doc["sade.apis"]) == 1
    api = doc["sade.apis"][0]
    assert api["sade.path_template"] == "/v1/customers/{id}" and api["sade.api_key"] == "billing:GET:/v1/customers/{}"
    assert api["sade.calls"] == 21
    assert api["sade.id_examples"] == sorted(SHORT)[:3]


def test_twenty_values_or_fewer_stay_apart():
    rows = _ids("billing", "GET", "/v1/customers", SHORT[:20])
    doc = aggregate.inventory("j", WINDOW, rows)
    assert len(doc["sade.apis"]) == 20 and all("sade.id_examples" not in a for a in doc["sade.apis"])


def test_values_are_counted_per_service_method_and_leading_path():
    # 21 values spread over two services, two methods and two leading paths: nothing is collapsed.
    rows = (_ids("a", "GET", "/u", SHORT[:11]) + _ids("b", "GET", "/u", SHORT[11:]) +
            _ids("a", "POST", "/u", SHORT[11:]) + _ids("a", "GET", "/w", SHORT[11:]))
    rules = aggregate.learn_id_rules((r["service"], r["method"], aggregate.path_template(r["path"])) for r in rows)
    assert rules == set()
    assert aggregate.learn_id_rules([("a", "GET", f"/u/{v}") for v in SHORT], limit=20) == {("a", "GET", ("", "u"))}


def test_positions_collapse_left_to_right():
    # /tenants/<21 tenants>/users/<one user each>: the tenant position first; then the users under /tenants/{id}/users
    # are 21 values too.
    keys = [("t", "GET", f"/tenants/{t}/users/{u}") for t, u in zip(SHORT, [f"john.doe{i:02d}" for i in range(21)])]
    rules = aggregate.learn_id_rules(keys)
    assert aggregate.collapse("t", "GET", "/tenants/acme-corp/users/lee.jiwoo", rules) == "/tenants/{id}/users/{id}"
    assert aggregate.collapse("t", "GET", "/tenants/acme-corp/settings", rules) == "/tenants/{id}/settings"
    assert aggregate.collapse("t", "POST", "/tenants/acme-corp/settings", rules) == "/tenants/acme-corp/settings"


def test_the_limit_is_a_setting():
    assert aggregate.learn_id_rules([("a", "GET", f"/u/v{i}x") for i in range(6)], limit=5) == {("a", "GET", ("", "u"))}
    assert aggregate.learn_id_rules([("a", "GET", f"/u/v{i}x") for i in range(5)], limit=5) == set()


def test_examples_hide_personal_values():
    assert aggregate.mask_example("kim@example.com") == "[email]"
    assert aggregate.mask_example("kim%40example.com") == "[email]"
    assert aggregate.mask_example("010-1234-5678") == "[phone]"
    assert aggregate.mask_example("4111-1111-1111-1111") == "[card]"
    assert aggregate.mask_example("900101-1234567") == "[rrn]"
    assert aggregate.mask_example("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig") == "[token]"
    assert aggregate.mask_example("cus_NffrFeUfNV2Hib") == "cus_NffrFeUfNV2Hib"
    assert aggregate.mask_example("x" * 60) == "x" * 40 + "…"


def test_collapsed_apis_keep_labels_ips_and_filters_on_the_collapsed_key():
    # labels and client IPs are keyed like the collapsed API; the static filter sees the collapsed template, so
    # /files/<21 names>.pdf collapses into /files/{id}.pdf and stays an API (a download per record).
    rows = [dict(r, ips=["203.0.113.9"]) for r in _ids("doc", "GET", "/files", [f"{v}.pdf" for v in SHORT])]
    rules = aggregate.learn_id_rules((r["service"], r["method"], aggregate.path_template(r["path"])) for r in rows)
    labels = [{"service": "doc", "method": "GET", "path": "/files/" + SHORT[0] + ".pdf", "label": "email", "n": 2}]
    doc = aggregate.inventory("j", WINDOW, rows, labels, aggregate.client_ips(rows, {}, rules), rules)
    (api,) = doc["sade.apis"]
    assert api["sade.path_template"] == "/files/{id}.pdf" and api["sade.api_key"] == "doc:GET:/files/{}.pdf"
    assert api["sade.sensitive_labels"] == {"email": 2}
    assert api["sade.client_ips"] == {"ips": ["203.0.113.9"], "truncated": False}


def test_probe_candidates_keep_their_counts_after_collapsing():
    # A scanner trying 21 different .php names that all got 404: collapsed to /{id}.php, still available for the mapper to compare with declarations.
    rows = _ids("web", "GET", "", [f"x{v}.php" for v in SHORT], status="404")
    doc = aggregate.inventory("j", WINDOW, rows)
    assert sum(row["sade.calls"] for row in doc["sade.apis"]) == len(rows)
    # john.doe is a name, not a file: no type kept.
    assert aggregate.collapse("u", "GET", "/u/john.doe", {("u", "GET", ("", "u"))}) == "/u/{id}"


# ── a service's own route as the path (run.OWN_ROUTE) ──

def test_route_parameters_key_like_ids():
    assert aggregate.api_key("news", "GET", "/api/news/{slug}") == "news:GET:/api/news/{}"
    assert aggregate.api_key("files", "GET", "/invoices/{id}.pdf") == "files:GET:/invoices/{}.pdf"


def test_a_route_parameter_is_not_a_value_to_count():
    # /api/news/{slug} (from http.route) next to 25 raw paths of another API: the parameter stays as it is
    keys = [("news", "GET", f"/api/tags/tag{i}a") for i in range(25)] + [("news", "GET", "/api/news/{slug}")]
    rules = aggregate.learn_id_rules(keys)
    assert aggregate.collapse("news", "GET", "/api/news/{slug}", rules) == "/api/news/{slug}"
    assert aggregate.collapse("news", "GET", "/api/tags/x", rules) == "/api/tags/{id}"


def test_route_rows_make_one_api_with_the_route_name():
    rows = [{"service": "news", "method": "GET", "path": "/api/news/{slug}", "status": "200", "calls": "7",
             "first_seen": "2026-10-30 01:00:00.000", "last_seen": "2026-10-30 02:00:00.000"}]
    api, = aggregate.inventory("log-1", WINDOW, rows)["sade.apis"]
    assert api["sade.path_template"] == "/api/news/{slug}" and api["sade.api_key"] == "news:GET:/api/news/{}"


# ── requests a gateway answered itself (run.BASE `answered`) ──

@pytest.mark.parametrize("method, path, status, kind", [
    ("GET", "/", "200", "page"),
    ("GET", "/about", "200", "page"),
    ("OPTIONS", "/", "204", "page"),
    ("GET", "/assets/app.4f2a.js", "200", "static"),
    ("GET", "/favicon.ico", "200", "static"),
    ("GET", "/robots.txt", "200", "static"),
    ("GET", "/index.html", "304", "static"),
    ("GET", "/.well-known/acme-challenge/abc", "200", "static"),
    ("GET", "/news/1", "301", "redirect"),
    ("POST", "/api/graphql", "301", "redirect"),
    ("GET", "/.env", "503", "probe"),
    ("GET", "/.git/config", "404", "probe"),
    ("GET", "/wp-login.php", "503", "probe"),
    ("GET", "/api/.env", "503", "probe"),
    ("POST", "/api", "503", "api"),
    ("POST", "/api/gql", "503", "api"),
    ("GET", "/api/v1/users", "503", "api"),
    ("GET", "/api/export/users.csv", "200", "api"),
    ("GET", "/api/config.js", "503", "probe"),
    ("GET", "/API/settings.py", "503", "probe"),
    ("GET", "/api/v1/*", "503", "probe"),
    ("GET", "/api/v1/workflows", "503", "api"),
    ("POST", "/graphql", "503", "api"),
    ("POST", "/contact", "200", "api"),
    ("GET", "/home", "503", "page"),
])
def test_traffic_kind(method, path, status, kind):
    assert aggregate.traffic_kind(method, path, status) == kind


def answered_row(path, status, calls, method="GET", service="www.example.com", gateway_answered=1):
    return {"service": service, "method": method, "path": path, "status": status, "calls": str(calls),
            "first_seen": "2026-10-30 01:00:00.000", "last_seen": "2026-10-30 02:00:00.000",
            "observed": 1, "mode": "count", "gateway_answered": gateway_answered}


def test_split_gateway_answered():
    own = answered_row("/api/orders", "200", 1, service="order", gateway_answered=0)
    gw = answered_row("/", "200", 1)
    assert aggregate.split_gateway_answered([own, gw]) == ([own], [gw])


def test_gateway_answered_keeps_paths_as_seen_with_kinds_and_totals():
    rows = [answered_row(f"/page{i}", "200", 1) for i in range(30)]  # 30 pages: no learned {id} position
    rows += [answered_row("/uploads/news/a1.webp", "200", 3), answered_row("/uploads/news/a1.webp", "304", 1),
             answered_row("/api/gql", "503", 2, method="POST"), answered_row("/x", "301", 5)]
    doc = aggregate.gateway_answered(rows)
    assert not doc["truncated"]
    by_path = {(a["sade.path_template"], a["sade.traffic_kind"]): a for a in doc["apis"]}
    assert ("/page7", "page") in by_path
    upload = by_path[("/uploads/news/a1.webp", "static")]
    assert upload["sade.calls"] == 4 and upload["sade.status_counts"] == {"200": 3, "304": 1}
    assert upload["sade.first_seen"] == "2026-10-30T01:00:00Z"
    assert doc["apis"][0]["sade.path_template"] == "/x"  # busiest first
    assert doc["totals"] == [{"sade.service": "www.example.com", "sade.traffic_kind": k, "sade.calls": n}
                             for k, n in (("api", 2), ("page", 30), ("redirect", 5), ("static", 4))]


def test_gateway_answered_is_capped_but_totals_count_everything():
    rows = [answered_row(f"/page{i}", "200", 1) for i in range(10)]
    doc = aggregate.gateway_answered(rows, limit=3)
    assert len(doc["apis"]) == 3 and doc["truncated"]
    assert doc["totals"] == [{"sade.service": "www.example.com", "sade.traffic_kind": "page", "sade.calls": 10}]


def test_auth_observations_are_summed_per_api_and_absent_without_them():
    """sade.auth of uploaded proxy logs: lines with and without credentials per API, never a value (12-01)."""
    rows = [
        {"service": "shop", "method": "GET", "path": "/api/orders/1", "status": "200", "calls": "3", "auth_credential": "3",
         "auth_none": "0", "first_seen": "2026-12-01 01:00:00.000", "last_seen": "2026-12-01 01:00:00.000"},
        {"service": "shop", "method": "GET", "path": "/api/orders/2", "status": "401", "calls": "2", "auth_credential": "0",
         "auth_none": "2", "first_seen": "2026-12-01 01:00:00.000", "last_seen": "2026-12-01 01:00:00.000"},
        {"service": "shop", "method": "GET", "path": "/health", "status": "200", "calls": "1", "auth_credential": "0",
         "auth_none": "0", "first_seen": "2026-12-01 01:00:00.000", "last_seen": "2026-12-01 01:00:00.000"},
    ]
    found = {a["sade.path_template"]: a for a in aggregate.inventory("j", WINDOW, rows)["sade.apis"]}
    assert found["/api/orders/{id}"]["sade.auth_observed"] == {"credential": 3, "none": 2}
    assert found["/api/orders/{id}"]["sade.status_counts"] == {"200": 3, "401": 2}
    assert "sade.auth_observed" not in found["/health"]


def test_untraced_ingress_retains_only_the_unmatched_count_without_guessing_ips():
    services = ("one", "two", "three")
    hosts = [{"service": s, "hosts": []} for s in services]
    incoming = [("two", "one", 1008), ("three", "one", 84), ("one", "two", 1008), ("three", "two", 168)]
    egress = [{"src": src, "dst": dst, "port": 80, "n": n} for src, dst, n in incoming]
    entries = [{"svc": s, "ip": "203.0.113.1", "n": n, "has_trace": False, "has_parent": False}
               for s, n in zip(services, [521657, 214074, 50])]
    doc = aggregate.flow("j", WINDOW, hosts, egress, [], entries)
    clients = {r["to"]: r for r in doc["sade.clients"]}
    for s, expected in [("one", 520565), ("two", 212898)]:
        row = clients[s]
        assert row["count"] == row["estimated_count"] == row["unattributed_count"] == expected
        assert row["ip_counts"] == [] and row["ips"] == []
    assert clients["three"]["count"] == 50 and "estimated_count" not in clients["three"]


def test_traced_recipients_do_not_consume_untraced_client_requests():
    hosts = [{"service": svc, "hosts": []} for svc in ("a", "b")]
    incoming = {"src": "a", "dst": "b", "n": 100}
    for gateway in (False, True):
        entries = [{"svc": "b", "ip": "", "n": 100, "has_trace": True, "has_parent": not gateway,
                    "behind_gateway": gateway, "forwarded": gateway},
                   {"svc": "b", "ip": "", "n": 300, "has_trace": False, "has_parent": False}]
        doc = aggregate.flow("j", WINDOW, hosts, [], [] if gateway else [incoming], entries,
                             [{**incoming, "paired_traced": 0}] if gateway else [])
        [client] = doc["sade.clients"]
        assert client["to"] == "b" and client["estimated_count"] == 300
