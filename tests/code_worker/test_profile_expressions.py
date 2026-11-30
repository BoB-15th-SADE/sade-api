"""Spring profile expressions of a configuration document (spring.config.activate.on-profile)."""

import pytest

from sade_code_worker.scan.routing.gateway_routes import stage_of
from sade_code_worker.scan.spring_boot.spring_config import profile_matches, profile_rank


@pytest.mark.parametrize(("expression", "active", "applies"), [
    (None, set(), True),
    ("prod", {"prod"}, True),
    ("prod,staging", {"staging"}, True),            # a list: any of them
    ("prod,staging", {"dev"}, False),
    ("prod & eu", {"prod"}, False),
    ("prod & eu", {"prod", "eu"}, True),
    ("prod | staging", {"staging"}, True),
    ("!dev", {"prod"}, True),
    ("!dev", {"dev"}, False),
    ("(prod | staging) & !eu", {"staging"}, True),
    ("(prod | staging) & !eu", {"staging", "eu"}, False),
])
def test_profile_expressions(expression, active, applies):
    assert profile_matches(expression, active) is applies


def test_the_latest_active_profile_named_ranks_the_document():
    assert profile_rank("dev,prod", {"dev": 0, "prod": 1}) == 1
    assert profile_rank("qa", {"dev": 0}) == -1


@pytest.mark.parametrize(("env", "stage"), [("prod", "live"), ("dev", "dev"), ("dev,prod", "live"), ("!dev", "live"),
                                            ("!prod", "dev"), ("staging", "dev")])
def test_a_gateway_document_for_several_profiles_is_live_when_one_of_them_is(env, stage):
    assert stage_of(env) == stage


def test_a_gateway_route_written_for_dev_and_prod_keeps_both():
    from sade_code_worker.scan.routing.gateway_routes import extract_route_map
    files = {"gateway/src/main/resources/application.yml": (
        "spring:\n  application:\n    name: gw\n---\nspring:\n  config:\n    activate:\n      on-profile: dev, prod\n"
        "  cloud:\n    gateway:\n      routes:\n        - id: orders\n          uri: lb://order-service\n"
        "          predicates: [Path=/orders/**]\n")}
    evidence = extract_route_map(files, {"operations": []})["rules"][0]["evidence"][0]
    assert (evidence["env"], evidence["stage"]) == ("dev,prod", "live")    # before: dev only, so stage dev
