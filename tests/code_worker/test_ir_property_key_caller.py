"""The property-key caller rule reads a key only for a caller Compose runs, as the old Spring linker did
(_compose_for_module): a Spring module two Compose services build has no deployment to say which services its
property names (second review of #133/#134, found by an independent audit against main 2b5416a)."""

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot


def _spring(folder: str, name: str, java: str) -> dict:
    return {f"{folder}/src/main/resources/application.yml":
            f"spring:\n  application:\n    name: {name}\nserver:\n  port: 8080\n",
            f"{folder}/src/main/java/x/{folder.title().replace('-', '')}.java": java}


CALLER = "\n".join([
    "@RestController class C { private RestClient rest;",
    '  @Value("${yas.services.inventory}") private String inventoryUrl;',
    '  @GetMapping("/d") String d() { return rest.get().uri(UriComponentsBuilder.fromUriString(inventoryUrl)'
    '.path("/api/stock").build().toUri()).retrieve().body(String.class); } }'])
STOCK = '@RestController class I { @GetMapping("/api/stock") String s() { return ""; } }'


def _edges(compose: str, caller_folder: str) -> tuple[list, list]:
    files = {"compose.yaml": compose, **_spring(caller_folder, "caller-service", CALLER),
             **_spring("inv1", "inv-one", STOCK)}
    flow = scan_snapshot(SourceSnapshot("acme/p", "https://github.com/acme/p", "f" * 40, None, files,
                                        php_paths=frozenset()), "p")["code_flow.json"]
    edges = [((flow["nodes"].get(edge["to"]) or {}).get("name"), edge["resolution"], edge.get("basis"))
             for edge in flow["edges"] if edge["kind"] == "http_call"]
    return edges, [issue["code"] for issue in flow["scan"]["issues"]]


def test_a_caller_two_compose_services_build_does_not_read_its_property_key():
    edges, issues = _edges("services:\n  app:\n    build: ./back\n  worker:\n    build: ./back\n"
                           "  inventory:\n    build: ./inv1\n", "back")
    assert edges == [(None, "unresolved", None)] and issues == ["EDGE_UNRESOLVED"]


def test_a_caller_compose_runs_still_reads_its_property_key():
    edges, issues = _edges("services:\n  back:\n    build: ./back\n  inventory:\n    build: ./inv1\n", "back")
    assert edges == [("inventory", "candidate", "api_match")] and issues == []
