from sade_analysis_worker.log_analysis import run


def test_first_matching_rule_wins_and_original_service_is_preserved():
    sql = run.resolved_service_sql([
        ("host", "web-01", "orders"),
        ("ip_range", "10.2.0.0/16", "payments"),
        ("path_prefix", "/orders", "catalog"),
    ])
    assert "if(service != '', service" in sql
    assert "if(direction = 'egress', host" in sql
    assert sql.index("host = 'web-01'") < sql.index("isIPAddressInRange")
    assert "path = '/orders' OR startsWith(path, '/orders/')" in sql
    assert run.resolved_service_sql([]).endswith("if(service != '', service, if(direction = 'egress', host, host))")


def test_db_values_are_quoted_even_if_modified_outside_api():
    sql = run.resolved_service_sql([("host", "a'bc", "x\\y")])
    assert "a\\'bc" in sql
    assert "x\\\\y" in sql
