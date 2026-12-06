"""Known scanner misses kept as xfail(strict=True) during the shared-IR refactor (not fixed on purpose).

Bug candidate 1: a Spring RestTemplate call whose URL is an @Value field joined with a string
(`paymentUrl + "/v1/charges"`) is dropped without any edge or issue. Stage 4 requirement: a call whose URL cannot be
resolved still becomes a Call fact (partial + reason) instead of disappearing. The day these pass, remove the marker.
"""

import pytest

from .ir_baseline_harness import scan, view

ORDER = "order-service/src/main/java/shop/order/OrderController.java"
POLY_MEMBER = "member-service/src/main/java/poly/member/MemberController.java"
REASON = "RestTemplate URL built from an @Value field plus a string is dropped (bug candidate 1, stage 4)"


def _call_sources(name: str) -> set:
    return {tuple(source) for call in view(scan(name))["calls"] for source in call["sources"]}


@pytest.mark.xfail(strict=True, reason=REASON)
def test_spring_resttemplate_call_with_a_value_field_url_is_kept():
    assert (ORDER, 25) in _call_sources("spring_shop")


@pytest.mark.xfail(strict=True, reason=REASON)
def test_spring_resttemplate_card_number_flow_is_kept():
    sinks = view(scan("spring_shop"))["privacy_sinks"]
    assert any((sink["kind"], sink["file"], sink["line"]) == ("http", ORDER, 25) for sink in sinks)


@pytest.mark.xfail(strict=True, reason=REASON)
def test_polyglot_spring_call_to_the_node_bff_is_kept():
    assert (POLY_MEMBER, 17) in _call_sources("polyglot_shop")
