"""A call whose host names a service of the scan that the common rule does not reach (decision 1: only a Compose service
key or alias of the caller's networks) keeps its address and says why with SERVICE_TARGET_UNVERIFIED, in the format
used for a caller outside Compose ("...; services of that name: ..."). Review of #134 (fourth round):
  - the host is a service name (spring.application.name, the Spring service node's other name) but no Compose host
  - the host is a Compose service key on a network the caller does not reach
Spring, Node.js and PHP callers alike; the link (to, resolution, basis) is not changed."""

import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

CALLS = ("http://back-service:8080/api/x", "http://app:8080/api/x", "http://app:9999/api/x",
         "http://cache:8080/api/x", "http://api.example.com/api/x")


def _spring(folder: str, name: str, java: str) -> dict[str, str]:
    return {f"{folder}/src/main/resources/application.yml": f"spring:\n  application:\n    name: {name}\nserver:\n"
                                                            "  port: 8080\n",
            f"{folder}/src/main/java/x/{folder.title()}.java": java}


BACK = _spring("back", "back-service", '@RestController class Back { @GetMapping("/api/x") String x() { return ""; } }')
SPRING = _spring("front", "front-service", "@RestController class Front { private RestTemplate client;\n" + "\n".join(
    f'  @GetMapping("/{index}") String m{index}() {{ return client.getForObject("{url}", String.class); }}'
    for index, url in enumerate(CALLS)) + " }")
NODE = {"web/package.json": '{"name": "web", "dependencies": {"express": "^4.18.0", "axios": "^1.6.0"}}',
        "web/index.js": "const express = require('express');\nconst axios = require('axios');\nconst app = express();\n"
                        + "".join(f"app.get('/{index}', async (q, r) => r.json(await axios.get('{url}')));\n"
                                  for index, url in enumerate(CALLS)) + "app.listen(3000);\n"}
PHP = {
    "billing/composer.json": '{"name": "acme/billing", "require": {"laravel/framework": "^11.0"}}',
    "billing/bootstrap/app.php": "<?php\nreturn Application::configure(basePath: dirname(__DIR__))\n"
                                 "    ->withRouting(api: __DIR__.'/../routes/api.php')->create();\n",
    "billing/routes/api.php": "<?php\nuse Illuminate\\Support\\Facades\\Route;\nuse App\\Http\\Controllers\\Bill;\n\n"
                              + "".join(f"Route::get('/{index}', [Bill::class, 'm{index}']);\n"
                                        for index in range(len(CALLS))),
    "billing/app/Http/Controllers/Bill.php": "<?php\nnamespace App\\Http\\Controllers;\n\n"
                                             "use Illuminate\\Support\\Facades\\Http;\n\nclass Bill\n{\n" + "".join(
        f"    public function m{index}() {{ return Http::get('{url}')->json(); }}\n"
        for index, url in enumerate(CALLS)) + "}\n",
}
CALLERS = {"spring": ("front", SPRING), "node": ("web", NODE), "php": ("billing", PHP)}
FIRST_LINE = {"spring": 2, "node": 4, "php": 8}


def _compose(callers: list[str], *, two_keys: bool, split: bool) -> str:
    """back built by app (and worker); a cache service that is no service of the scan; split: back and cache on
    backnet, the callers on frontnet."""
    lines = ["services:", "  app:", "    build: ./back"] + (["    networks: [backnet]"] if split else [])
    if two_keys:
        lines += ["  worker:", "    build: ./back"] + (["    networks: [backnet]"] if split else [])
    lines += ["  cache:", "    image: nginx"] + (["    networks: [backnet]"] if split else [])
    for folder in callers:
        lines += [f"  {folder}:", f"    build: ./{folder}"] + (["    networks: [frontnet]"] if split else [])
    if split:
        lines += ["networks:", "  backnet: {}", "  frontnet: {}"]
    return "\n".join(lines) + "\n"


def _scan(files: dict[str, str]) -> dict:
    php = frozenset(path for path in files if path.endswith(".php") or path.endswith("composer.json"))
    return scan_snapshot(SourceSnapshot("acme/x", "https://github.com/acme/x", "f" * 40, None, files, php_paths=php),
                         "x")["code_flow.json"]


def _calls(flow: dict, language: str) -> dict[int, tuple]:
    """URL index (CALLS) -> (kind of the edge's target, its name or host, its SERVICE_TARGET_UNVERIFIED details) for
    the caller's calls: the call to CALLS[i] is on line FIRST_LINE + i of the caller's file."""
    folder, _ = CALLERS[language]
    nodes = flow["nodes"]
    by_edge: dict[int, list] = {}
    for issue in flow["scan"]["issues"]:
        if issue["code"] == "SERVICE_TARGET_UNVERIFIED" and issue["at"].startswith("/edges/"):
            by_edge.setdefault(int(issue["at"].split("/")[2]), []).append(issue["detail"])
    found = {}
    for index, edge in enumerate(flow["edges"]):
        site = edge["evidence"][0]
        if edge["kind"] != "http_call" or not site["file"].startswith(folder + "/"):
            continue
        to = nodes.get(edge["to"]) or {}
        found[site["line"] - FIRST_LINE[language]] = (to.get("kind"), to.get("name") or to.get("host"),
                                                       by_edge.get(index, []))
    return found


NAME = "back-service is a service name, not a Compose service on the caller's networks; services of that name: {}"
OTHER_NET = "the Compose service app is not on the caller's networks; services of that name: {}"


@pytest.mark.parametrize("language", list(CALLERS))
@pytest.mark.parametrize("two_keys", [True, False], ids=["app_and_worker", "app_only"])
def test_a_service_name_host_keeps_its_address_and_says_why(language, two_keys):
    folder, files = CALLERS[language]
    flow = _scan({"compose.yaml": _compose([folder], two_keys=two_keys, split=False), **BACK, **files})
    calls = _calls(flow, language)
    # the service is named by spring.application.name when two Compose keys build it, else by its Compose key
    name = "back-service" if two_keys else "app"
    assert calls[0] == ("http_endpoint", "back-service", [NAME.format(name)]), calls
    # controls: an address no service of the scan answers to, a Compose service that is no scan service
    assert calls[4] == ("http_endpoint", "api.example.com", []), calls
    assert calls[3] == ("http_endpoint", "cache", []), calls


@pytest.mark.parametrize("language", list(CALLERS))
def test_a_compose_key_on_another_network_keeps_its_address_and_says_why(language):
    folder, files = CALLERS[language]
    flow = _scan({"compose.yaml": _compose([folder], two_keys=False, split=True), **BACK, **files})
    calls = _calls(flow, language)
    assert calls[1] == ("http_endpoint", "app", [OTHER_NET.format("app")]), calls
    assert calls[2] == ("http_endpoint", "app", [OTHER_NET.format("app")]), calls
    assert calls[0] == ("http_endpoint", "back-service", [NAME.format("app")]), calls
    # a Compose service on another network that is no service of the scan names nothing
    assert calls[3] == ("http_endpoint", "cache", []), calls


@pytest.mark.parametrize("language", list(CALLERS))
def test_a_compose_key_the_caller_reaches_gets_no_new_reason(language):
    """One Compose key builds back on the caller's network: app:8080 links (no reason), app:9999 stays at its address
    for its port, as before (no reason added)."""
    folder, files = CALLERS[language]
    flow = _scan({"compose.yaml": _compose([folder], two_keys=False, split=False), **BACK, **files})
    calls = _calls(flow, language)
    assert calls[1] == ("service", "app", []), calls
    assert calls[2] == ("http_endpoint", "app", []), calls


def test_a_spring_caller_outside_compose_keeps_its_reason():
    """The reason for a caller outside Compose is the one it had (decision 2), not one of the new ones."""
    compose = "services:\n  app:\n    build: ./back\n  web:\n    build: ./web\n"
    calls = _calls(_scan({"compose.yaml": compose, **BACK, **SPRING, **NODE}), "spring")
    outside = "the caller has no deployment information (not in Compose)"
    # back-service is no Compose host and no service name the old name rule knew: no reason, as before
    assert calls[0] == ("http_endpoint", "back-service", []), calls
    assert calls[1] == ("http_endpoint", "app", [outside + "; services of that name: app"]), calls
