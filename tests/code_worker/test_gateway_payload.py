"""Spring Cloud Gateway route payload_passthrough: judged by the filters a route (and default-filters) declare."""

import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot


def _route(filters="", defaults=""):
    yml = ("spring:\n  application:\n    name: gateway\n  cloud:\n    gateway:\n" + defaults +
           "      routes:\n        - id: orders\n          uri: lb://orders\n"
           "          predicates:\n            - Path=/orders/**\n" + filters)
    files = {"gateway/src/main/resources/application.yml": yml,
             "orders/src/main/resources/application.yml": "spring:\n  application:\n    name: orders\n",
             "orders/src/main/java/x/C.java": '@RestController class C { @GetMapping("/orders") String get() { return "ok"; } }'}
    flow = scan_snapshot(SourceSnapshot("acme/s", "https://github.com/acme/s", "d" * 40, None, files), "p")["code_flow.json"]
    route = next(edge for edge in flow["edges"] if edge["kind"] == "route")["route"]
    return route["payload_passthrough"], "GATEWAY_PAYLOAD_UNRESOLVED" in {i["code"] for i in flow["scan"]["issues"]}


@pytest.mark.parametrize(("filters", "defaults", "expected"), [
    ("", "", (True, False)),                                                            # no filter: the body passes
    ("          filters:\n            - StripPrefix=1\n            - AddRequestHeader=X-A, 1\n", "", (True, False)),
    ("          filters:\n            - name: Retry\n              args:\n                retries: 3\n", "", (True, False)),
    ("          filters:\n            - ModifyResponseBody\n", "", (False, False)),     # a body rewrite is declared
    ("          filters:\n            - AuditBody\n", "", (None, True)),                # an own filter: not known
    ("", "      default-filters:\n        - AuditBody\n", (None, True)),               # on every route
])
def test_payload_passthrough_by_the_declared_filters(filters, defaults, expected):
    assert _route(filters, defaults) == expected
