from sade_analysis_worker.mapping.fieldmerge import merge_fields


def test_log_body_fields_are_listed_from_logs_alone():
    fields, mismatch = merge_fields(None, None, True, set(), {
        ("request", None, ("cardNumber",)): "str",
        ("response", "200", ("items", "[]", "price")): "num",
    })
    assert mismatch is None
    assert [(f["direction"], f["part"], f["name"], f["type"], f["status_code"], f["in"]) for f in fields] == [
        ("request", "body", "cardNumber", "str", None, {"code": False, "spec": False, "log": True}),
        ("response", "body", "items[].price", "num", "200", {"code": False, "spec": False, "log": True}),
    ]
