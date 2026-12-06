"""Known scanner misses kept as xfail(strict=True) during the shared-IR refactor (not fixed on purpose).

Bug candidate 1: a Spring RestTemplate call whose URL is an @Value field joined with a string
(`paymentUrl + "/v1/charges"`) is dropped without any edge or issue. Stage 4 requirement: a call whose URL cannot be
resolved still becomes a Call fact (partial + reason) instead of disappearing. The day these pass, remove the marker.
Stage 7: the shared IR output writes the call's edge (EXPECTED_CHANGES S1/S2), so the two call tests pass; the
card-number privacy flow stays a miss because privacy tracking is not changed.
"""

import pytest

from .ir_baseline_harness import NAMES, scan, snapshot, view

ORDER = "order-service/src/main/java/shop/order/OrderController.java"
POLY_MEMBER = "member-service/src/main/java/poly/member/MemberController.java"
REASON = "RestTemplate URL built from an @Value field plus a string is dropped (bug candidate 1, stage 4)"


def _call_sources(name: str) -> set:
    return {tuple(source) for call in view(scan(name))["calls"] for source in call["sources"]}


def test_spring_resttemplate_call_with_a_value_field_url_is_kept():
    assert (ORDER, 25) in _call_sources("spring_shop")


@pytest.mark.xfail(strict=True, reason=REASON)
def test_spring_resttemplate_card_number_flow_is_kept():
    sinks = view(scan("spring_shop"))["privacy_sinks"]
    assert any((sink["kind"], sink["file"], sink["line"]) == ("http", ORDER, 25) for sink in sinks)


def test_polyglot_spring_call_to_the_node_bff_is_kept():
    assert (POLY_MEMBER, 17) in _call_sources("polyglot_shop")


# ---------- bug candidate 10: output order follows the input file order ----------

ORDER_REASON = "Spring output (API, issue, call-graph and privacy-flow order, node evidence) follows the input file order " \
               "(bug candidate 10)"
CONTENT_REASON = "a Spring service node's evidence names the first controller read (bug candidate 10, content)"


def _both_orders(name):
    import dataclasses
    from sade_code_worker.scan import scan_snapshot
    original = snapshot(name)
    reordered = dataclasses.replace(original, files=dict(reversed(list(original.files.items()))))
    return scan_snapshot(original, f"ir-{name}"), scan_snapshot(reordered, f"ir-{name}")


@pytest.mark.parametrize("name", [
    pytest.param(name, marks=pytest.mark.xfail(strict=True, reason=ORDER_REASON))
    if name in ("spring_shop", "link_rules_shop") else name for name in NAMES])
def test_the_same_files_in_another_order_give_the_same_output(name):
    original, reordered = _both_orders(name)
    assert reordered == original


def _content(output: dict) -> str:
    """The output with list order taken out: positional references (issue `at` /apis/N, call-graph function ids)
    are replaced by what they point at, then every list is sorted."""
    import json
    import re
    output = json.loads(json.dumps(output))
    inventory, flow = output["code_inventory.json"], output["code_flow.json"]
    keys = [f"{api['service']['name']} {api['method']} {api['path']}" for api in inventory.get("apis") or []]
    for issue in (inventory.get("scan") or {}).get("issues") or []:
        if isinstance(issue.get("at"), str):
            issue["at"] = re.sub(r"^/apis/(\d+)", lambda m: f"/apis/<{keys[int(m.group(1))]}>", issue["at"])
    graph = flow.get("call_graph") or {}
    functions = {f["id"]: json.dumps({k: v for k, v in f.items() if k != "id"}, sort_keys=True)
                 for f in graph.get("functions") or []}
    for function in graph.get("functions") or []:
        function["id"] = None
    for edge in graph.get("edges") or []:
        edge["from"], edge["to"] = functions.get(edge["from"]), functions.get(edge["to"])

    def ordered(value):
        if isinstance(value, dict):
            return {key: ordered(item) for key, item in value.items()}
        if isinstance(value, list):
            return sorted((ordered(item) for item in value), key=lambda item: json.dumps(item, sort_keys=True))
        return value
    return json.dumps(ordered(output), sort_keys=True, ensure_ascii=False, indent=1)


@pytest.mark.parametrize("name", [
    pytest.param(name, marks=pytest.mark.xfail(strict=True, reason=CONTENT_REASON)) if name == "spring_shop" else name
    for name in NAMES])
def test_the_same_files_in_another_order_give_the_same_content(name):
    original, reordered = _both_orders(name)
    assert _content(reordered) == _content(original)


@pytest.mark.parametrize("name", ["spring_shop", "polyglot_shop"])
def test_a_zip_upload_reads_its_files_in_one_order_whatever_the_entry_order(tmp_path, name):
    # bug candidate 10 does not reach uploads: the ZIP reader sorts what it reads by the GitHub reader's key
    # (_read_order: settings and build files, then Java/Kotlin, then the rest; by path within each)
    import zipfile
    from sade_code_worker.scan import scan_snapshot
    from sade_code_worker.upload_source_reader import UploadSourceReader
    from .ir_baseline_harness import files
    found = files(name)
    reads = []
    for label, order in (("forward", list(found.items())), ("reversed", list(reversed(found.items())))):
        path = tmp_path / f"{label}.zip"
        with zipfile.ZipFile(path, "w") as archive:
            for file, text in order:
                archive.writestr(f"shop/{file}", text)
        reads.append(UploadSourceReader(path).read("upload/shop"))
    forward, backward = reads
    assert list(forward.files) == list(backward.files)
    assert scan_snapshot(forward, "scan-1") == scan_snapshot(backward, "scan-1")
