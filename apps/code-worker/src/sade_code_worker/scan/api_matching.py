"""Choose the one API declaration a known request reaches, for every language's service links.

The rules are the Spring MVC ones the Spring linker used first (literal segments beat {variables}, an exact method
beats "*"). The reason text names the target service's framework (ir.policy); for a Spring service it is word for word
the text it always was, as it reaches the Flow issues."""

from sade_code_worker.scan.ir.policy import wording


def _path_score(pattern: str, path: str, *, prefix: bool = False) -> tuple[int, int] | None:
    # Optional trailing-slash matching depends on Spring configuration. Do not
    # collapse distinct source paths without evidence for that setting.
    if not prefix and pattern.endswith("/") != path.endswith("/"):
        return None
    declared = pattern.strip("/").split("/") if pattern != "/" else []
    requested = path.strip("/").split("/") if path != "/" else []
    if len(declared) != len(requested) and not (prefix and len(requested) >= len(declared)):
        return None
    literals = 0
    variables = 0
    for expected, actual in zip(declared, requested):
        if expected == actual:
            literals += 1
        elif expected.startswith("{") and expected.endswith("}") and ":" not in expected:
            variables += 1
        else:
            return None
    return literals, -variables


def match_target_api(method: str | None, path: str | None,
                     apis: list[dict], service_name: str,
                     conditions: list[dict] | None = None) -> tuple[dict | None, str | None]:
    """Return the original Inventory reference only for one best declaration."""
    if not method or not path or not path.startswith("/"):
        return None, "HTTP Method or complete path is unresolved"
    matches = []
    for index, api in enumerate(apis):
        if api["service"]["name"] != service_name or api["method"] not in {method, "*"}:
            continue
        declared_path = api["path"]
        if not declared_path:
            continue
        prefix = api.get("code", {}).get("match_kind") == "prefix_handler"
        score = _path_score(declared_path, path, prefix=prefix)
        if score is not None:
            matches.append(((int(api["method"] == method), *score), api,
                            conditions[index] if conditions else {}))
    if not matches:
        return None, wording(apis, service_name).none
    best = max(score for score, _, _ in matches)
    winners = [(api, condition) for score, api, condition in matches if score == best]
    if len(winners) != 1:
        return None, wording(apis, service_name).several
    api, condition = winners[0]
    if condition:
        return None, wording(apis, service_name).conditional
    return {"method": api["method"], "path": api["path"]}, None
