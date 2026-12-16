"""Validate the CodeScan 1.0.0 JSON contract before staging publication."""

import re
from datetime import datetime

from openapi_spec_validator import validate as validate_openapi


def _require(condition: bool, where: str) -> None:
    if not condition:
        raise ValueError(f"Invalid CodeScan artifact at {where}")


def _dict(value, where: str) -> dict:
    _require(isinstance(value, dict), where)
    return value


def _list(value, where: str, nullable: bool = False):
    _require(isinstance(value, list) or (nullable and value is None), where)
    return value


def _string(value, where: str, nullable: bool = False) -> None:
    _require(isinstance(value, str) or (nullable and value is None), where)


def _line(value, where: str) -> None:
    _require(value is None or type(value) is int and value >= 1, where)


def _source(value, where: str) -> None:
    value = _dict(value, where)
    _string(value.get("file"), where + "/file")
    _require(bool(value["file"]) and not value["file"].startswith("/") and
             ".." not in value["file"].split("/"), where + "/file")
    _require("line" in value, where + "/line")
    _line(value["line"], where + "/line")


def _shape(value, where: str, defs: dict) -> list[tuple[object, str, object]]:
    """Check one TypeNode without its children; returns (container, key, child-where) for each child."""
    value = _dict(value, where)
    if "$ref" in value:
        ref = value["$ref"]
        _require(isinstance(ref, str) and ref.startswith("#/$defs/") and
                 ref.removeprefix("#/$defs/") in defs, where + "/$ref")
        return []
    if value.get("state") in {"unresolved", "open"}:
        return []
    typ = value.get("type")
    valid = {"string", "integer", "number", "boolean", "object", "array", "null"}
    if "type" not in value:
        # The inventory contract allows standalone compositions, including nullable references.
        _require(any(value.get(key) for key in ("anyOf", "oneOf", "allOf"))
                 and not any(key in value for key in ("properties", "additionalProperties", "items")), where + "/type")
    else:
        _require(typ in valid if isinstance(typ, str) else
                 isinstance(typ, list) and bool(typ) and all(t in valid for t in typ), where + "/type")
    properties = _dict(value.get("properties", {}), where + "/properties")
    children = [(properties, name, where + "/properties/" + name) for name in properties]
    if "items" in value:
        children.append((value, "items", where + "/items"))
    if "additionalProperties" in value and type(value["additionalProperties"]) is not bool:
        children.append((value, "additionalProperties", where + "/additionalProperties"))
    for key in ("allOf", "anyOf", "oneOf"):
        if key in value:
            items = _list(value[key], where + "/" + key)
            children.extend((items, index, f"{where}/{key}/{index}") for index in range(len(items)))
    return children


def _type_node(value, where: str, defs: dict) -> None:
    for container, key, child_where in _shape(value, where, defs):
        _type_node(container[key], child_where, defs)


def repair_type_node(value, where: str, defs: dict, issues: list[dict]):
    """The TypeNode with each invalid node in it replaced by an unresolved one, which issues records.

    One bad node must not lose a scan's whole output; a valid TypeNode comes back unchanged (the same object)."""
    try:
        children = _shape(value, where, defs)
    except ValueError:
        issues.append({"code": "SCHEMA_INVALID", "at": where,
                       "detail": "A type the scan built is not a valid TypeNode; it is left unresolved"})
        return {"state": "unresolved"}
    for container, key, child_where in children:
        container[key] = repair_type_node(container[key], child_where, defs, issues)
    return value


def _body(value, where: str, defs: dict) -> None:
    value = _dict(value, where)
    if "state" in value:
        _require(value["state"] in {"absent", "unresolved"}, where + "/state")
        return
    content = _list(value.get("content"), where + "/content")
    _require(bool(content), where + "/content")
    for index, item in enumerate(content):
        item = _dict(item, f"{where}/content/{index}")
        _string(item.get("media_type"), f"{where}/content/{index}/media_type", True)
        _type_node(item.get("schema"), f"{where}/content/{index}/schema", defs)


def _common(value: dict) -> None:
    _require(value.get("schema_version") == "1.0.0", "/schema_version")
    scan = _dict(value.get("scan"), "/scan")
    _string(scan.get("id"), "/scan/id")
    _require(bool(scan["id"]), "/scan/id")
    _require(scan.get("status") in {"completed", "partial", "failed"}, "/scan/status")
    for index, issue in enumerate(_list(scan.get("issues"), "/scan/issues")):
        issue = _dict(issue, f"/scan/issues/{index}")
        _string(issue.get("code"), f"/scan/issues/{index}/code")
        _string(issue.get("at"), f"/scan/issues/{index}/at")
        _require(issue["at"] == "" or issue["at"].startswith("/"), f"/scan/issues/{index}/at")
        _string(issue.get("detail"), f"/scan/issues/{index}/detail")
    repo = _dict(value.get("repo"), "/repo")
    _string(repo.get("name"), "/repo/name")
    _string(repo.get("commit"), "/repo/commit", True)
    _require(bool(repo["name"]), "/repo/name")


def validate_inventory(value: dict) -> None:
    _common(value)
    defs = _dict(value.get("$defs", {}), "/$defs")
    for name, node in defs.items():
        _type_node(node, f"/$defs/{name}", defs)
    for index, api in enumerate(_list(value.get("apis"), "/apis")):
        check_api(api, f"/apis/{index}", defs)


def check_api(api, base: str, defs: dict) -> None:
    api = _dict(api, base)
    _string(_dict(api.get("service"), base + "/service").get("name"), base + "/service/name")
    _string(api.get("method"), base + "/method", True)
    _string(api.get("path"), base + "/path", True)
    fields = _dict(api.get("fields"), base + "/fields")
    request = _dict(fields.get("request"), base + "/fields/request")
    params = _list(request.get("parameters"), base + "/fields/request/parameters", True)
    for p_index, param in enumerate(params or []):
        where = f"{base}/fields/request/parameters/{p_index}"
        param = _dict(param, where)
        _require(param.get("in") in {"path", "query", "header", "cookie"}, where + "/in")
        _string(param.get("name"), where + "/name")
        _type_node(param.get("schema"), where + "/schema", defs)
    _body(request.get("body"), base + "/fields/request/body", defs)
    responses = _list(fields.get("responses"), base + "/fields/responses", True)
    for r_index, response in enumerate(responses or []):
        where = f"{base}/fields/responses/{r_index}"
        response = _dict(response, where)
        _string(response.get("status_code"), where + "/status_code", True)
        headers = _list(response.get("headers"), where + "/headers", True)
        for h_index, header in enumerate(headers or []):
            header = _dict(header, f"{where}/headers/{h_index}")
            _string(header.get("name"), f"{where}/headers/{h_index}/name")
            _type_node(header.get("schema"), f"{where}/headers/{h_index}/schema", defs)
        _body(response.get("body"), where + "/body", defs)
    code = _dict(api.get("code"), base + "/code")
    _string(code.get("file"), base + "/code/file", True)
    _require("line" in code, base + "/code/line")
    _line(code["line"], base + "/code/line")
    _string(code.get("handler"), base + "/code/handler", True)
    _require(code.get("language", "java") in {"java", "kotlin", "javascript", "typescript", "php", "python"}, base + "/code/language")
    _require(code.get("framework", "spring") in {"spring", "express", "nestjs", "node-http", "fastify", "nextjs",
                                                   "laravel", "symfony", "slim", "php", "fastapi"},
             base + "/code/framework")
    access = _list(code.get("access"), base + "/code/access", True)
    for a_index, item in enumerate(access or []):
        where = f"{base}/code/access/{a_index}"
        item = _dict(item, where)
        _string(item.get("name"), where + "/name")
        arguments = _list(item.get("arguments"), where + "/arguments", True)
        for arg in arguments or []:
            _string(arg, where + "/arguments")
        _source(item.get("source"), where + "/source")
    if "access_declarations" in code:
        where = base + "/code/access_declarations"
        declarations = _dict(code["access_declarations"], where)
        _require(set(declarations) == {"schema_version", "items"}, where)
        _require(declarations.get("schema_version") == "code-access-declarations-v1",
                 where + "/schema_version")
        for a_index, item in enumerate(_list(declarations.get("items"), where + "/items")):
            item_at = f"{where}/items/{a_index}"
            item = _dict(item, item_at)
            _require(set(item) == {"name", "arguments", "source", "scope", "declared_at"}, item_at)
            _string(item.get("name"), item_at + "/name")
            _require(bool(item["name"]), item_at + "/name")
            arguments = _list(item.get("arguments"), item_at + "/arguments", True)
            for arg in arguments or []:
                _string(arg, item_at + "/arguments")
                _require(bool(arg), item_at + "/arguments")
            for key in ("source", "declared_at"):
                source = item[key]
                _source(source, item_at + "/" + key)
                _require(set(source) == {"file", "line"}, item_at + "/" + key)
                _require(re.fullmatch(r"(?!/)(?![A-Za-z]:)(?!.*(?:^|/)\.\.(?:/|$))[^\\\r\n]+",
                                      source["file"]) is not None, item_at + "/" + key + "/file")
            _require(item.get("scope") in {"handler_class", "handler_method", "route_class",
                                           "route_method", "callee_class", "callee_method"},
                     item_at + "/scope")
    if "owner_candidates" in code:
        for o_index, owner in enumerate(_list(code["owner_candidates"], base + "/code/owner_candidates")):
            where = f"{base}/code/owner_candidates/{o_index}"
            owner = _dict(owner, where)
            _string(owner.get("handle"), where + "/handle")
            _require(bool(owner["handle"]), where + "/handle")
            _string(owner.get("source_file"), where + "/source_file")
            _require(bool(owner["source_file"]) and not owner["source_file"].startswith("/")
                     and ".." not in owner["source_file"].split("/"), where + "/source_file")
            _string(owner.get("pattern"), where + "/pattern")
            _require(bool(owner["pattern"]), where + "/pattern")
            _require(type(owner.get("line")) is int and owner["line"] >= 1, where + "/line")
            _require(set(owner) == {"handle", "source_file", "pattern", "line"}, where)
    for key in ("first_change", "last_change"):
        if key not in code or code[key] is None:
            continue
        where = base + "/code/" + key
        change = _dict(code[key], where)
        _string(change.get("author_login"), where + "/author_login", True)
        _require(change.get("author_login") is None or bool(change["author_login"]), where + "/author_login")
        _require(isinstance(change.get("commit"), str) and
                 re.fullmatch(r"[a-fA-F0-9]{40}", change["commit"]) is not None, where + "/commit")
        _string(change.get("at"), where + "/at")
        try:
            datetime.fromisoformat(change["at"].replace("Z", "+00:00"))
        except ValueError:
            raise ValueError(f"Invalid CodeScan artifact at {where}/at") from None
        _require(set(change) == {"author_login", "commit", "at"}, where)


def validate_flow(value: dict) -> None:
    _common(value)
    nodes = _dict(value.get("nodes"), "/nodes")
    for node_id, node in nodes.items():
        check_node(node_id, node)
    for index, edge in enumerate(_list(value.get("edges"), "/edges")):
        check_edge(f"/edges/{index}", edge, nodes)


def check_node(node_id: str, node) -> None:
    where = "/nodes/" + node_id
    node = _dict(node, where)
    _require(node.get("kind") in {"service", "database", "http_endpoint"}, where + "/kind")
    evidence = _list(node.get("evidence"), where + "/evidence")
    _require(bool(evidence), where + "/evidence")
    for source in evidence:
        _source(source, where + "/evidence")
    if node["kind"] == "service":
        _string(node.get("name"), where + "/name")
    else:
        _string(node.get("host"), where + "/host", node["kind"] == "database")
        _require("port" in node, where + "/port")
        _require(node["port"] is None or type(node["port"]) is int and 1 <= node["port"] <= 65535, where + "/port")
        if node["kind"] == "database":
            _string(node.get("system"), where + "/system", True)
            _string(node.get("name"), where + "/name", True)
            _require(bool(node.get("name") or node.get("host")), where)
        else:
            _require(node.get("scheme") in {"http", "https", None}, where + "/scheme")


def check_edge(where: str, edge, nodes: dict) -> None:
    edge = _dict(edge, where)
    _require(edge.get("from") in nodes and nodes[edge["from"]]["kind"] == "service", where + "/from")
    _require("to" in edge and (edge["to"] is None or edge["to"] in nodes), where + "/to")
    kind = edge.get("kind")
    _require(kind in {"http_call", "route", "database_access"}, where + "/kind")
    _require(edge.get("resolution") in {"resolved", "candidate", "unresolved"}, where + "/resolution")
    if edge["resolution"] in {"resolved", "candidate"}:
        _require(edge["to"] is not None, where + "/to")
    if edge.get("basis") in {"api_match", "service_name"}:
        _require(edge["resolution"] == "candidate", where + "/basis")
    evidence = _list(edge.get("evidence"), where + "/evidence")
    _require(bool(evidence), where + "/evidence")
    for source in evidence:
        _source(source, where + "/evidence")
    for source in _list(edge.get("via", []), where + "/via"):
        _source(source, where + "/via")
    for key in ("entry_api", "target_api"):
        if key in edge:
            reference = _dict(edge[key], where + "/" + key)
            _string(reference.get("method"), where + "/" + key + "/method")
            _string(reference.get("path"), where + "/" + key + "/path")
    if "target_candidates" in edge:
        candidates = _list(edge["target_candidates"], where + "/target_candidates")
        _require(len(candidates) >= 2 and edge["to"] is None and
                 edge["resolution"] == "unresolved", where + "/target_candidates")
        for candidate in candidates:
            candidate = _dict(candidate, where + "/target_candidates")
            _require(candidate.get("to") in nodes, where + "/target_candidates/to")
    detail = _dict(edge.get({"http_call": "http_call", "route": "route",
                             "database_access": "database"}[kind]), where + "/detail")
    if kind == "http_call":
        _require(edge["to"] is None or nodes[edge["to"]]["kind"] in {"service", "http_endpoint"}, where + "/to")
        _string(detail.get("method"), where + "/http_call/method", True)
        _string(detail.get("path"), where + "/http_call/path", True)
        _require(detail.get("path") is None or detail["path"].startswith("/"), where + "/http_call/path")
    elif kind == "route":
        _require(edge["to"] is None or nodes[edge["to"]]["kind"] in {"service", "http_endpoint"}, where + "/to")
        _require("match" in detail and "rewrite" in detail and
                 "payload_passthrough" in detail, where + "/route")
        _require(detail["payload_passthrough"] is None or
                 type(detail["payload_passthrough"]) is bool, where + "/route/payload_passthrough")
        _require("edge" not in detail or type(detail["edge"]) is bool, where + "/route/edge")
        if detail["match"] is not None:
            match = _dict(detail["match"], where + "/route/match")
            _require(match.get("kind") in {"exact", "prefix", "segment_prefix", "template"}, where + "/route/match/kind")
            _string(match.get("path"), where + "/route/match/path")
            methods = _list(match.get("methods"), where + "/route/match/methods", True)
            for method in methods or []:
                _string(method, where + "/route/match/methods")
        if detail["rewrite"] is not None:
            rewrite = _dict(detail["rewrite"], where + "/route/rewrite")
            _require(rewrite.get("kind") in {"identity", "replace_prefix", "set_path"}, where + "/route/rewrite/kind")
            if rewrite["kind"] == "replace_prefix":
                _string(rewrite.get("from"), where + "/route/rewrite/from")
                _string(rewrite.get("to"), where + "/route/rewrite/to")
            elif rewrite["kind"] == "set_path":
                _string(rewrite.get("path"), where + "/route/rewrite/path")
    else:
        _require(edge["to"] is None or nodes[edge["to"]]["kind"] == "database", where + "/to")
        if "technology" in detail:
            _require(detail["technology"] in {"jdbc", "jdbc_template", "r2dbc", "jooq", "spring_data_jdbc", "jdbc_client", "mybatis", "jpa", "hibernate", "mongodb", "sqlalchemy", "sqlmodel",
                                             "psycopg", "asyncpg", "redis", None},
                     where + "/database/technology")
        if "execution" in detail:
            call = _dict(detail["execution"], where + "/database/execution")
            _string(call.get("type_name"), where + "/database/execution/type_name")
            _string(call.get("method_name"), where + "/database/execution/method_name")
        _require(detail.get("operation") in {"read", "write", "read_write", None}, where + "/database/operation")
        for table in _list(detail.get("tables"), where + "/database/tables", True) or []:
            table = _dict(table, where + "/database/tables")
            _string(table.get("name"), where + "/database/tables/name")
        if "statements" in detail:
            for statement in _list(detail["statements"], where + "/database/statements"):
                statement = _dict(statement, where + "/database/statements")
                _require(statement.get("command") in {
                    "SELECT", "INSERT", "UPDATE", "DELETE", "MERGE", "CREATE", "ALTER", "DROP", "TRUNCATE", None,
                }, where + "/database/statements/command")
                _require(isinstance(statement.get("tables_complete"), bool),
                         where + "/database/statements/tables_complete")
                if "tables_incomplete_reason" in statement:
                    _require(statement["tables_incomplete_reason"] in {"unresolved_query", "unresolved_mapping"},
                             where + "/database/statements/tables_incomplete_reason")
                for table in _list(statement.get("tables"), where + "/database/statements/tables", True) or []:
                    table = _dict(table, where + "/database/statements/tables")
                    _string(table.get("name"), where + "/database/statements/tables/name")
                    _require(table.get("access") in {"read", "write", "read_write"},
                             where + "/database/statements/tables/access")
        if "repository_call" in detail:
            call = _dict(detail["repository_call"], where + "/database/repository_call")
            _string(call.get("type_name"), where + "/database/repository_call/type_name")
            _string(call.get("method_name"), where + "/database/repository_call/method_name")
        if "query" in detail:
            query = _dict(detail["query"], where + "/database/query")
            _require(query.get("language") in {"sql", "jpql"}, where + "/database/query/language")
            _string(query.get("statement"), where + "/database/query/statement")


def validate_artifacts(artifacts: dict[str, dict]) -> None:
    _require("code_inventory.json" in artifacts and "code_flow.json" in artifacts, "/")
    inventory, flow = artifacts["code_inventory.json"], artifacts["code_flow.json"]
    validate_inventory(inventory)
    validate_flow(flow)
    _require(inventory["scan"]["id"] == flow["scan"]["id"] and
             inventory["repo"] == flow["repo"], "/")
    api_keys = {(api["service"]["name"], api["method"], api["path"])
                for api in inventory["apis"] if api["method"] is not None and api["path"] is not None}
    for index, edge in enumerate(flow["edges"]):
        for key, node_id in (("entry_api", edge["from"]), ("target_api", edge["to"])):
            if key not in edge:
                continue
            node = flow["nodes"].get(node_id)
            where = f"/edges/{index}/{key}"
            _require(node is not None and node["kind"] == "service", where)
            reference = edge[key]
            _require((node["name"], reference["method"], reference["path"]) in api_keys, where)
    for name, document in artifacts.items():
        if name in {"code_inventory.json", "code_flow.json"}:
            continue
        if name == "code_evidence.json":
            evidence = _dict(document, "/code_evidence.json")
            payload = _dict(evidence.get("payload"), "/code_evidence.json/payload")
            _require(evidence.get("schema_version") == "code-evidence-v1" and
                     evidence.get("kind") == "code_artifact" and
                     payload.get("scan_id") == inventory["scan"]["id"], "/code_evidence.json")
            continue
        _require(name.startswith("OpenAPI/") and name.endswith(".json"), "/" + name)
        meta = _dict(document.get("x-sade"), "/x-sade")
        _require(meta.get("schema_version") == "1.0.0" and
                 meta.get("scan", {}).get("id") == inventory["scan"]["id"] and
                 meta.get("repo") == inventory["repo"], "/x-sade")
        _common(meta)
        _require(document.get("info", {}).get("version") == inventory["scan"]["id"], "/info/version")
        validate_openapi(document)
