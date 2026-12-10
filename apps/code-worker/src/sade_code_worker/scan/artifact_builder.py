"""Translate one analysis into the three CodeScan output contracts."""

import copy
from copy import deepcopy
import json
import re
from typing import Any

from openapi_spec_validator import validate as validate_openapi
from openapi_spec_validator.validation.exceptions import OpenAPIValidationError

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.languages_enabled import python_enabled, rust_enabled
from sade_code_worker.scan.contract_validation import (check_api, check_edge, check_node, repair_type_node,
                                                       validate_artifacts)
from sade_code_worker.scan.request_versions import distinct_versions
from sade_code_worker.scan.model import Analysis


def _versioned_operation(variants):
    """OpenAPI has one operation per verb/path. Keep each selector's own contract in its extension."""
    first = variants[0][1]
    common = {key: value for key, value in first.items()
              if all(op.get(key) == value for _, op in variants)}
    if "responses" not in common:
        common["responses"] = {status: {"description": "Version-specific response"}
                               for _, op in variants for status in op["responses"]}
    if "parameters" not in common:
        common["parameters"] = [p for p in first.get("parameters", []) if p["in"] == "path"
                                or all(p in op.get("parameters", []) for _, op in variants)]
    selectors = [selector for selector, _ in variants]
    if all(v["kind"] == "header" and v["state"] == "exact" for v in selectors):
        header = selectors[0]["header"]
        params = common.get("parameters", [])
        if not any(p["in"] == "header" and p["name"].lower() == header.lower() for p in params):
            common["parameters"] = [*params, {"name": header, "in": "header", "required": True,
                                              "schema": {"type": "string", "enum": [v["value"] for v in selectors]}}]
    common["x-sade-request-versions"] = [{**selector, "operation": op} for selector, op in variants]
    return common


def _repo(snapshot: SourceSnapshot, profiles: dict | None = None) -> dict:
    result = {"name": snapshot.repo, "commit": snapshot.commit, "url": snapshot.url}
    if snapshot.scan_root:
        result["scan_root"] = snapshot.scan_root
    if snapshot.config_source:
        # which configuration revision and which profiles this result is for: one scan, one environment
        result["config_source"] = {**snapshot.config_source,
                                   "profiles": {module: list(item.get("profiles") or [])
                                                for module, item in sorted((profiles or {}).items())}}
    return result


def _scan(scan_id: str, issues: list[dict]) -> dict:
    return {"id": scan_id, "status": "partial" if issues else "completed", "issues": issues}


def _unresolved_issues(value, at: str = "", source: dict | None = None) -> list[dict[str, str]]:
    if isinstance(value, dict):
        if value.get("state") == "unresolved":
            return [{"code": "TYPE_UNRESOLVED", "at": at,
                     "detail": "Source type could not be resolved" +
                               (f" at {source['file']}:{source['line']}" if source and source.get("file") else "")}]
        result = []
        for key, child in value.items():
            escaped = str(key).replace("~", "~0").replace("/", "~1")
            result.extend(_unresolved_issues(child, at + "/" + escaped, source))
        return result
    if isinstance(value, list):
        return [issue for index, child in enumerate(value)
                for issue in _unresolved_issues(child, at + "/" + str(index), source)]
    return []


def _group_response_type_issues(issues):
    """Cover each response schema once; keep the unresolved leaf paths relative to that schema."""
    result, groups = [], {}
    for issue in issues:
        path = issue["at"]
        match = re.match(r"(.+?/responses/\d+/body/content/\d+/schema)(?:/|$)", path)
        if match is None:
            result.append(issue)
            continue
        groups.setdefault(match[1], []).append(issue)
    for schema_path, related in groups.items():
        if len(related) == 1:
            result.append(related[0])
            continue
        leaves = [item["at"][len(schema_path):] for item in related]
        result.append({"code": "TYPE_UNRESOLVED", "at": schema_path,
                       "detail": f"{related[0]['detail']} ({len(leaves)} fields): " + ", ".join(leaves)})
    return result


def _openapi_schema(node: dict) -> dict:
    if "$ref" in node:
        return {"$ref": node["$ref"].replace("#/$defs/", "#/components/schemas/")}
    if node.get("state") == "open":
        return {}
    if node.get("state") == "unresolved":
        result = {"x-sade-unknown": "unresolved"}
        if node.get("type"):
            result["type"] = node["type"]
        return result
    result = {}
    for key, value in node.items():
        if key == "properties":
            result[key] = {name: _openapi_schema(child) for name, child in value.items()}
        elif key in {"items", "additionalProperties"} and isinstance(value, dict):
            result[key] = _openapi_schema(value)
        elif key in {"allOf", "anyOf", "oneOf"}:
            result[key] = [_openapi_schema(child) for child in value]
        else:
            result[key] = value
    return result


def _request_required(schema: dict, declaration: dict) -> None:
    """Restore property presence from the request contract after inventory type projection."""
    if not isinstance(declaration, dict) or "$ref" in schema or "x-sade-unknown" in schema:
        return
    required = declaration.get("required")
    if isinstance(required, list) and required and all(isinstance(name, str) for name in required):
        schema["required"] = list(dict.fromkeys(required))
    for key, child in schema.get("properties", {}).items():
        _request_required(child, (declaration.get("properties") or {}).get(key))
    for key in ("items", "additionalProperties"):
        if isinstance(schema.get(key), dict):
            _request_required(schema[key], declaration.get(key))
    for key in ("oneOf", "anyOf", "allOf"):
        branches = declaration.get(key)
        if isinstance(branches, list) and len(branches) == len(schema.get(key, [])):
            for child, original in zip(schema.get(key, []), branches):
                _request_required(child, original)


def _response_model_titles(schema: dict, declaration: dict) -> None:
    """Restore source model titles at body roots, through arrays and exact union branches only."""
    if not isinstance(declaration, dict) or '$ref' in schema or 'x-sade-unknown' in schema:
        return
    title = declaration.get('title')
    if isinstance(title, str) and title:
        schema['title'] = title
    if isinstance(schema.get('items'), dict) and isinstance(declaration.get('items'), dict):
        _response_model_titles(schema['items'], declaration['items'])
    for kind in ('allOf', 'anyOf', 'oneOf'):
        branches = declaration.get(kind)
        if isinstance(branches, list) and len(branches) == len(schema.get(kind, [])):
            for child, original in zip(schema.get(kind, []), branches):
                _response_model_titles(child, original)


def _openapi_content(body: dict, infer_json: bool) -> dict:
    entries = body.get("content", [])
    content = {item["media_type"]: {"schema": _openapi_schema(item["schema"])}
               for item in entries if item["media_type"]}
    if content or not infer_json or len(entries) != 1:
        return content

    schema = entries[0]["schema"]
    element = schema
    while element.get("type") == "array":
        element = element.get("items", {})
    # Only infer for a statically resolved object DTO or an array of DTOs.
    if "$ref" in element:
        content["application/json"] = {"schema": _openapi_schema(schema), "x-sade-inferred-media-type": True}
    return content


_PATH_VAR = re.compile(r"\{([A-Za-z0-9_.-]+)([:}])")


def _regex_end(path: str, start: int) -> int | None:
    """Find the end of a Spring regex constraint without interpreting it."""
    braces = classes = 0
    index = start
    while index < len(path):
        char = path[index]
        if char == "\\":
            index += 2
            continue
        if char == "[":
            classes += 1
        elif char == "]" and classes:
            classes -= 1
        elif not classes:
            if char == "{":
                braces += 1
            elif char == "}":
                if not braces:
                    return index
                braces -= 1
        index += 1
    return None


def _openapi_path(path: str) -> str | None:
    """Project Spring's named variables onto representable OpenAPI templates."""
    parts = []
    start = 0
    while True:
        opening = path.find("{", start)
        literal = path[start:] if opening == -1 else path[start:opening]
        if any(c in "}?#\\" or c.isspace() for c in literal):
            return None
        parts.append(literal)
        if opening == -1:
            return "".join(parts)
        match = _PATH_VAR.match(path, opening)
        if match is None:
            return None
        if match[2] == ":":
            end = _regex_end(path, match.end())
            if end is None or end == match.end():
                return None
            start = end + 1
        else:
            start = match.end()
        parts.append("{" + match[1] + "}")


_TEMPLATE_PARAM = re.compile(r"\{([^{}]+)\}")
_OAS_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"}


def _service_paths(version_groups):
    """Choose one stable Path Item per template shape within this service."""
    projected = {}
    groups = {}
    for path, method in version_groups:
        if method not in _OAS_METHODS or path in projected or not path or not path.startswith("/") or "${" in path:
            continue
        template = _openapi_path(path)
        if template is not None:
            projected[path] = template
            groups.setdefault(_TEMPLATE_PARAM.sub("{}", template), set()).add(template)
    canonical = {}
    for shape, templates in groups.items():
        # Distinct names let each position retain an independent parameter schema.
        template = min(templates, key=lambda t: (-len(set(_TEMPLATE_PARAM.findall(t))), t))
        names = _TEMPLATE_PARAM.findall(template)
        if len(templates) > 1 and len(set(names)) < len(names):
            # None of the source templates names every position independently.
            positions = iter(range(1, len(names) + 1))
            template = _TEMPLATE_PARAM.sub(lambda _: f"{{param{next(positions)}}}", template)
        canonical[shape] = template
    return {path: (template, canonical[_TEMPLATE_PARAM.sub("{}", template)])
            for path, template in projected.items()}


def _openapi_operation(api: dict, template: str, canonical: str, meta: dict | None = None,
                       issues: list[dict] | None = None) -> dict:
    meta = meta or {}
    operation: dict[str, Any] = {"responses": {}}
    if api["path"] != canonical:
        operation["x-sade-inventory-path"] = api["path"]
    conditions = [site for site in (api.get("code") or {}).get("registration_chain", []) if site.get("condition")]
    if conditions:
        operation["x-sade-registration-conditions"] = conditions
    parameters = []
    for index, item in enumerate(api["fields"]["request"]["parameters"] or []):
        param = {"in": item["in"], "name": item["name"], "schema": _openapi_schema(item["schema"])}
        required_flags = meta.get("parameters_required", [])
        if item["in"] == "path" or index < len(required_flags):
            param["required"] = item["in"] == "path" or required_flags[index]
        parameters.append(param)
    template_names = _TEMPLATE_PARAM.findall(template)
    # A path parameter the route template does not declare (e.g. {stationId} vs @PathVariable stationName) makes
    # the OpenAPI document invalid. It stays in the inventory fields; only the OpenAPI operation leaves it out.
    for param in [p for p in parameters if p["in"] == "path" and p["name"] not in template_names]:
        parameters.remove(param)
        if issues is not None:
            issues.append({"code": "PATH_PARAMETER_UNMATCHED", "at": "/paths",
                           "detail": f"{api['method']} {api['path']} declares path parameter {param['name']} "
                                     f"that is not in the route at {api['code']['file']}:{api['code']['line']}"})
    declared_path_names = {param["name"] for param in parameters if param["in"] == "path"}
    for name in template_names:
        if name not in declared_path_names:
            parameters.append({"in": "path", "name": name, "required": True,
                               "schema": {"type": "string", "x-sade-unknown": "unresolved"}})
            declared_path_names.add(name)
    if template != canonical:
        path_params = {param["name"]: param for param in parameters if param["in"] == "path"}
        parameters = [param for param in parameters if param["in"] != "path"]
        for source, target in dict.fromkeys(zip(template_names, _TEMPLATE_PARAM.findall(canonical))):
            param = path_params[source]
            if source != target:
                param = {**param, "name": target, "x-sade-original-name": source}
            parameters.append(param)
    if parameters:
        operation["parameters"] = parameters
    body = api["fields"]["request"]["body"]
    if content := _openapi_content(body, meta.get("infer_request_json", False)):
        for media, declaration in meta.get("request_schemas", {}).items():
            if media in content:
                _request_required(content[media]["schema"], declaration)
        operation["requestBody"] = {"content": content}
        if meta.get("body_required") is not None:
            operation["requestBody"]["required"] = meta["body_required"]
    responses = api["fields"]["responses"] or []
    for index, response in enumerate(responses):
        code = response["status_code"] or "default"
        value: dict[str, Any] = {"description": ""}
        if response["headers"]:
            value["headers"] = {item["name"]: {"schema": _openapi_schema(item["schema"])}
                                for item in response["headers"]}
        headers = response["headers"]
        infer_json = (index < meta.get("infer_response_json_count", 0)
                      and headers is not None
                      and not any(header["name"] == "content-type" for header in headers))
        if content := _openapi_content(response["body"], infer_json):
            for media, entry in content.items():
                declarations = [item for item in meta.get('response_schemas', [])
                                if item['status_code'] == response['status_code'] and item['media_type'] == media]
                # Same-status/media source variants can collapse during type
                # projection. Their model identity must not be guessed back.
                if len(declarations) == 1 and _openapi_schema(declarations[0]['type_schema']) == entry['schema']:
                    _response_model_titles(entry['schema'], declarations[0]['schema'])
            value["content"] = content
        previous = operation["responses"].get(code)
        if previous is None:
            operation["responses"][code] = value
            continue
        old_content, new_content = previous.get("content", {}), value.get("content", {})
        if bool(old_content) != bool(new_content) and issues is not None:
            issues.append({"code": "OPENAPI_RESPONSE_VARIANT_UNRESOLVED", "at": "/paths",
                           "detail": f"{api['method']} {api['path']} has both body and no-body variants for {code}"})
        merged = dict(old_content)
        for media_type, entry in new_content.items():
            if media_type not in merged:
                merged[media_type] = entry
                continue
            previous_entry = merged[media_type]
            old_schema, new_schema = previous_entry["schema"], entry["schema"]
            combined = {"schema": old_schema}
            if old_schema != new_schema:
                alternatives = list(old_schema.get("anyOf", [old_schema]))
                if new_schema not in alternatives:
                    alternatives.append(new_schema)
                combined["schema"] = {"anyOf": alternatives}
            if previous_entry.get("x-sade-inferred-media-type") and entry.get("x-sade-inferred-media-type"):
                combined["x-sade-inferred-media-type"] = True
            merged[media_type] = combined
        if merged:
            previous["content"] = merged
        old_headers, new_headers = previous.get("headers", {}), value.get("headers", {})
        if old_headers != new_headers:
            if issues is not None:
                issues.append({"code": "OPENAPI_RESPONSE_VARIANT_UNRESOLVED", "at": "/paths",
                               "detail": f"{api['method']} {api['path']} has different headers for {code}"})
            common = {name: header for name, header in old_headers.items()
                      if new_headers.get(name) == header}
            if common:
                previous["headers"] = common
            else:
                previous.pop("headers", None)
    if not operation["responses"]:
        operation["responses"] = {"default": {"description": "Response structure unresolved"}}
    return operation


def _openapi_security(document: dict, operation_security: dict, issues: list[dict]) -> None:
    schemes: dict = {}

    def register(scheme):
        key = next((name for name, value in schemes.items() if value == scheme), None)
        if key is None:
            if scheme["type"] == "http":
                key = "BasicAuth" if scheme["scheme"] == "basic" else "BearerAuth"
                if key in schemes:
                    key += str(len(schemes) + 1)
            else:
                key = f"CookieAuth{len(schemes) + 1}"
            schemes[key] = scheme
        return key

    for (path, method), (operation_at, security) in operation_security.items():
        if security is None:
            issues.append({"code": "SECURITY_UNRESOLVED", "at": operation_at,
                           "detail": "Security requirements are not confirmed by the scanned source"})
            continue
        operation = document["paths"][path][method]
        mechanism = security.get("mechanism")
        if mechanism:
            operation["x-sade-authentication-mechanism"] = mechanism
        if security["mode"] == "anonymous":
            operation["security"] = []
            continue
        if roles := security.get("roles"):
            operation["x-sade-required-roles"] = roles
        if security["mode"] == "denied":
            operation["x-sade-authentication"] = "denied"
            continue
        if "requirements" in security:
            requirements = []
            for group in security["requirements"]:
                item = {register(scheme): [] for scheme in group}
                if item not in requirements:
                    requirements.append(item)
            operation["security"] = requirements
            continue
        if not (scheme := security.get("scheme")):
            operation["x-sade-authentication"] = security["mode"]
            issues.append({"code": "SECURITY_UNRESOLVED", "at": operation_at,
                           "detail": ("OAuth2 login is configured; the session credential accepted by the API is unconfirmed"
                                      if mechanism == "oauth2-login" else
                                      "The authentication scheme is not confirmed by the scanned source")})
            continue
        key = register(scheme)
        operation["security"] = ([{}, {key: []}] if security["mode"] == "optional" else [{key: []}])
    if schemes:
        document.setdefault("components", {})["securitySchemes"] = schemes


def _repair_api_types(api, base: str, defs: dict, issues: list[dict]) -> None:
    """Replace the invalid TypeNodes in one API's fields (the parts validate_inventory reads) by unresolved ones."""
    fields = api.get("fields") if isinstance(api, dict) else None
    if not isinstance(fields, dict):
        return

    def body(value, where):
        for index, item in enumerate(value.get("content") or [] if isinstance(value, dict) else []):
            if isinstance(item, dict) and "schema" in item:
                item["schema"] = repair_type_node(item["schema"], f"{where}/content/{index}/schema", defs, issues)

    request = fields.get("request") if isinstance(fields.get("request"), dict) else {}
    for index, param in enumerate(request.get("parameters") or []):
        if isinstance(param, dict) and "schema" in param:
            param["schema"] = repair_type_node(param["schema"], f"{base}/fields/request/parameters/{index}/schema",
                                               defs, issues)
    body(request.get("body"), base + "/fields/request/body")
    for r_index, response in enumerate(fields.get("responses") or []):
        if not isinstance(response, dict):
            continue
        where = f"{base}/fields/responses/{r_index}"
        for h_index, header in enumerate(response.get("headers") or []):
            if isinstance(header, dict) and "schema" in header:
                header["schema"] = repair_type_node(header["schema"], f"{where}/headers/{h_index}/schema", defs, issues)
        body(response.get("body"), where + "/body")


def _renumber(issues: list[dict], prefix: str, kept: list[int]) -> None:
    """Point issues at /<prefix>/<old index> to the item's new index; issues of a dropped item point at /<prefix>."""
    new = {old: position for position, old in enumerate(kept)}
    pattern = re.compile(rf"^/{prefix}/(\d+)(?=/|$)")
    for issue in issues:
        found = pattern.match(issue.get("at") or "")
        if found:
            old = int(found.group(1))
            issue["at"] = (f"/{prefix}/{new[old]}" + issue["at"][found.end():]) if old in new else f"/{prefix}"


def _drop_invalid(analysis: Analysis) -> None:
    """One Python / Rust part the contract rejects must not lose the whole scan.

    Only rows of those languages are touched, row by row: a TypeNode a .py / .rs file defines becomes unresolved when
    invalid; a Python / Rust API, an edge whose evidence is all .py / .rs, and a flow node only such edges use are
    left out when they still break the contract; such an edge's entry_api / target_api naming no Inventory API is
    removed. Each leaves an issue, so the scan is partial. A Spring / Node.js / PHP row is never repaired or left out:
    its contract error fails the scan as before. A valid analysis is not touched, so its output stays byte for byte
    the same."""
    inv, flow = analysis.inventory_issues, analysis.flow_issues
    defs = analysis.definitions or {}
    for name in list(defs):
        if not str((analysis.definition_sources.get(name) or {}).get("file", "")).endswith(NEW_SOURCES):
            continue
        escaped = name.replace("~", "~0").replace("/", "~1")
        defs[name] = repair_type_node(defs[name], f"/$defs/{escaped}", defs, inv)
    kept = []
    for index, api in enumerate(analysis.apis):
        if not _new_api(api):
            kept.append(index)
            continue
        _repair_api_types(api, f"/apis/{index}", defs, inv)
        try:
            check_api(api, f"/apis/{index}", defs)
            kept.append(index)
        except ValueError as exc:
            code = api.get("code") if isinstance(api, dict) and isinstance(api.get("code"), dict) else {}
            inv.append({"code": "API_INVALID", "at": "/apis",
                        "detail": f"An API at {code.get('file')}:{code.get('line')} was left out: {exc}"})
    if len(kept) < len(analysis.apis):
        _unlink(analysis, set(range(len(analysis.apis))) - set(kept))
        _renumber(inv, "apis", kept)
        analysis.apis[:] = [analysis.apis[index] for index in kept]
        for parallel in (analysis.openapi_meta, analysis.api_history_eligible):   # lists kept index for index
            parallel[:] = [parallel[index] for index in kept if index < len(parallel)]
    nodes = analysis.nodes
    users: dict[str, list[bool]] = {}
    for edge in analysis.edges:
        for end in ("from", "to") if isinstance(edge, dict) else ():
            users.setdefault(edge.get(end), []).append(_new_edge(edge))
    for node_id in list(nodes):
        if not (users.get(node_id) and all(users[node_id])):        # a node an older language's edge uses stays
            continue
        try:
            check_node(node_id, nodes[node_id])
        except ValueError as exc:
            del nodes[node_id]
            flow.append({"code": "NODE_INVALID", "at": "/nodes", "detail": f"A flow node was left out: {exc}"})
    api_keys = {(api["service"]["name"], api["method"], api["path"])
                for api in analysis.apis if api["method"] is not None and api["path"] is not None}
    kept = []
    for index, edge in enumerate(analysis.edges):
        if not _new_edge(edge):
            kept.append(index)
            continue
        try:
            check_edge(f"/edges/{index}", edge, nodes)
        except ValueError as exc:
            evidence = (edge.get("evidence") or [{}])[0] if isinstance(edge, dict) else {}
            where = f"{evidence.get('file')}:{evidence.get('line')}" if isinstance(evidence, dict) else "?"
            flow.append({"code": "EDGE_INVALID", "at": "/edges",
                         "detail": f"A flow edge at {where} was left out: {exc}"})
            continue
        kept.append(index)
        for key, node_id in (("entry_api", edge["from"]), ("target_api", edge["to"])):
            node = nodes.get(node_id)
            if key in edge and not (node is not None and node["kind"] == "service" and
                                    (node["name"], edge[key]["method"], edge[key]["path"]) in api_keys):
                del edge[key]
                flow.append({"code": "API_REFERENCE_INVALID", "at": f"/edges/{index}",
                             "detail": f"The edge's {key} names no Inventory API; it was removed"})
    if len(kept) < len(analysis.edges):
        _renumber(flow, "edges", kept)
        analysis.edges[:] = [analysis.edges[index] for index in kept]


NEW_LANGUAGES = ("python", "rust")
NEW_SOURCES = (".py", ".pyi", ".rs")


def _new_api(api) -> bool:
    return isinstance(api, dict) and isinstance(api.get("code"), dict) and api["code"].get("language") in NEW_LANGUAGES


def _new_edge(edge) -> bool:
    evidence = edge.get("evidence") if isinstance(edge, dict) else None
    return bool(evidence) and all(isinstance(item, dict) and str(item.get("file", "")).endswith(NEW_SOURCES)
                                  for item in evidence)


def _new_output(analysis: Analysis) -> bool:
    return any(map(_new_api, analysis.apis)) or any(map(_new_edge, analysis.edges)) or any(
        str((source or {}).get("file", "")).endswith(NEW_SOURCES) for source in analysis.definition_sources.values())


def _bundle(result: dict) -> dict:
    stored = json.loads(json.dumps(result))            # what the classifier reads back from storage
    return {"inventory": stored["code_inventory.json"], "flow": stored["code_flow.json"],
            "openapi": {name.removeprefix("OpenAPI/").removesuffix(".json"): document
                        for name, document in stored.items() if name.startswith("OpenAPI/")}}


def _classifier_error(result: dict) -> Exception | None:
    """The classifier's own input checks (contracts and semantics) on what is about to be stored; None: accepted."""
    from sade_code_worker.analysis.sensitive.validation import validate_bundle
    try:
        validate_bundle(_bundle(result), diagnostics=[])
    except Exception as error:                         # noqa: BLE001 - any refusal stops the classifier
        return error
    return None


def _unlink(analysis: Analysis, indexes: set[int]) -> None:
    """Edges of any language naming a Python / Rust API about to be left out lose that entry_api / target_api, with an
    issue (the reference points into the dropped part; the edge itself stays)."""
    keys = {(api["service"]["name"], api["method"], api["path"]) for index, api in enumerate(analysis.apis)
            if index in indexes and api.get("method") is not None and api.get("path") is not None}
    for index, edge in enumerate(analysis.edges):
        for key, end in (("entry_api", "from"), ("target_api", "to")):
            node = analysis.nodes.get(edge.get(end)) if isinstance(edge, dict) and key in edge else None
            if node is not None and (node.get("name"), edge[key].get("method"), edge[key].get("path")) in keys:
                del edge[key]
                analysis.flow_issues.append({"code": "API_REFERENCE_INVALID", "at": f"/edges/{index}",
                                             "detail": f"The edge's {key} names an API that was left out; it was "
                                                       "removed"})


def _leave_out_apis(analysis: Analysis, indexes: set[int], reason: str) -> None:
    for index in sorted(indexes):
        code = analysis.apis[index]["code"]
        analysis.inventory_issues.append({"code": "API_INVALID", "at": "/apis",
                                          "detail": f"An API at {code.get('file')}:{code.get('line')} was left out: "
                                                    f"{reason}"})
    _unlink(analysis, indexes)
    kept = [index for index in range(len(analysis.apis)) if index not in indexes]
    _renumber(analysis.inventory_issues, "apis", kept)
    analysis.apis[:] = [analysis.apis[index] for index in kept]
    for parallel in (analysis.openapi_meta, analysis.api_history_eligible):
        parallel[:] = [parallel[index] for index in kept if index < len(parallel)]


def _guard_new_languages(snapshot, scan_id, analysis: Analysis, build_evidence, requested_profiles,
                         result: dict) -> None:
    """The classifier refuses this output: leave out or unresolve only the Python / Rust parts it refuses, each with
    an issue, so one part never stops the classification of the rest (the scan is partial). Other languages' parts
    are not touched; if the refusal is not theirs to fix, the output stays as it was."""
    from sade_code_worker.analysis.sensitive.validation import validator
    bundle = _bundle(result)
    bad_apis: set[int] = set()
    for error in validator("inventory").iter_errors(bundle["inventory"]):
        path = list(error.absolute_path)
        if len(path) > 1 and path[0] == "apis" and isinstance(path[1], int) and path[1] < len(analysis.apis) \
                and _new_api(analysis.apis[path[1]]):
            bad_apis.add(path[1])
        elif len(path) > 1 and path[0] == "$defs" and path[1] in (analysis.definitions or {}) and str(
                (analysis.definition_sources.get(path[1]) or {}).get("file", "")).endswith(NEW_SOURCES):
            if analysis.definitions[path[1]] != {"state": "unresolved"}:
                escaped = str(path[1]).replace("~", "~0").replace("/", "~1")
                analysis.definitions[path[1]] = {"state": "unresolved"}
                analysis.inventory_issues.append({"code": "SCHEMA_INVALID", "at": f"/$defs/{escaped}",
                                                  "detail": "A type the scan built is refused by the classifier's "
                                                            "input contract; it is left unresolved"})
    seen = set()
    for index, api in enumerate(analysis.apis):        # the classifier refuses two identical declarations
        if api["method"] is None or api["path"] is None:
            continue
        key = json.dumps(api, sort_keys=True)
        if key in seen and _new_api(api):
            bad_apis.add(index)
        seen.add(key)
    if bad_apis:
        _leave_out_apis(analysis, bad_apis, "the classifier's input checks refuse it")
    bad_edges = set()
    for error in validator("flow").iter_errors(bundle["flow"]):
        path = list(error.absolute_path)
        if len(path) > 1 and path[0] == "edges" and isinstance(path[1], int) and path[1] < len(analysis.edges) \
                and _new_edge(analysis.edges[path[1]]):
            bad_edges.add(path[1])
    if bad_edges:
        for index in sorted(bad_edges):
            evidence = analysis.edges[index]["evidence"][0]
            analysis.flow_issues.append({"code": "EDGE_INVALID", "at": "/edges",
                                         "detail": f"A flow edge at {evidence.get('file')}:{evidence.get('line')} was "
                                                   "left out: the classifier's input checks refuse it"})
        kept = [index for index in range(len(analysis.edges)) if index not in bad_edges]
        _renumber(analysis.flow_issues, "edges", kept)
        analysis.edges[:] = [analysis.edges[index] for index in kept]
    _drop_invalid(analysis)                            # edges naming an API left out lose that reference
    # anything still refused: find the Python / Rust API that brings it, keeping a growing prefix of them
    while _classifier_error(_assemble(snapshot, scan_id, analysis, build_evidence, requested_profiles)) is not None:
        candidates = [index for index, api in enumerate(analysis.apis) if _new_api(api)]

        def refused(keep: int) -> bool:
            return _classifier_error(_without(snapshot, scan_id, analysis, build_evidence, requested_profiles,
                                              set(candidates[keep:]))) is not None

        if not candidates or refused(0):
            return                                     # not a Python / Rust API's doing: the output stays as it is
        low, high = 0, len(candidates)                 # keeping candidates[:low] is accepted, [:high] refused
        while high - low > 1:
            middle = (low + high) // 2
            low, high = (low, middle) if refused(middle) else (middle, high)
        _leave_out_apis(analysis, {candidates[high - 1]}, "the classifier's input checks refuse it")
        _drop_invalid(analysis)


def _without(snapshot, scan_id, analysis: Analysis, build_evidence, requested_profiles, indexes: set[int]) -> dict:
    """The artifacts of this analysis without some APIs (a trial: the analysis itself is not changed)."""
    trial = copy.copy(analysis)
    trial.apis, trial.openapi_meta = list(analysis.apis), list(analysis.openapi_meta)
    trial.api_history_eligible = list(analysis.api_history_eligible)
    trial.inventory_issues, trial.flow_issues = deepcopy(analysis.inventory_issues), deepcopy(analysis.flow_issues)
    trial.edges = deepcopy(analysis.edges)
    trial.nodes = dict(analysis.nodes)
    _leave_out_apis(trial, indexes, "trial")
    _drop_invalid(trial)
    return _assemble(snapshot, scan_id, trial, build_evidence, requested_profiles)


def build_artifacts(snapshot: SourceSnapshot, scan_id: str, analysis: Analysis, *,
                    build_evidence: list[dict] | None = None,
                    requested_profiles: dict[str, list[str]] | None = None) -> dict[str, dict]:
    # only a scan with Python / Rust output is guarded: without one (or with both switches off) a contract error still
    # fails the scan as before, so Spring / Node.js / PHP results stay as they were; when guarded, a dropped API leaves
    # API_INVALID, which also makes code_evidence partial (code_declarations)
    guarded = (python_enabled() or rust_enabled()) and _new_output(analysis)
    if guarded:
        _drop_invalid(analysis)
    result = _assemble(snapshot, scan_id, analysis, build_evidence, requested_profiles)
    # the guard only ever touches Python / Rust parts: with none left, skip the classifier check (its cost) altogether
    if guarded and _new_output(analysis) and _classifier_error(result) is not None:
        _guard_new_languages(snapshot, scan_id, analysis, build_evidence, requested_profiles, result)
        result = _assemble(snapshot, scan_id, analysis, build_evidence, requested_profiles)
    validate_artifacts(result)
    return result


def _assemble(snapshot: SourceSnapshot, scan_id: str, analysis: Analysis, build_evidence, requested_profiles):
    """The artifacts of one analysis, not yet checked."""
    inv_issues = deepcopy(snapshot.issues) + deepcopy(analysis.inventory_issues)
    if not build_evidence:
        for issue in inv_issues:
            if issue.get("at") == "/build_evidence":
                issue["at"] = "/repo"
    flow_issues = deepcopy(snapshot.issues) + deepcopy(analysis.flow_issues)
    inventory = {"schema_version": "1.0.0", "scan": _scan(scan_id, inv_issues),
                 "repo": _repo(snapshot, analysis.active_profiles), "apis": analysis.apis}
    if build_evidence:
        inventory["build_evidence"] = build_evidence
    if analysis.definitions:
        inventory["$defs"] = analysis.definitions
    for index, api in enumerate(analysis.apis):
        issues = _unresolved_issues(api, f"/apis/{index}", api["code"])
        if api["fields"].get("response_evidence"):
            issues = _group_response_type_issues(issues)
        inv_issues.extend(issues)
    if analysis.definitions:
        for name, definition in analysis.definitions.items():
            escaped = name.replace("~", "~0").replace("/", "~1")
            inv_issues.extend(_unresolved_issues(definition, f"/$defs/{escaped}",
                                                  analysis.definition_sources.get(name)))
    for index, api in enumerate(analysis.apis):
        request_body = api["fields"]["request"]["body"]
        location = f"{api['code']['file']}:{api['code']['line']}"
        for b_index, content in enumerate(request_body.get("content", [])):
            if content["media_type"] is None:
                inv_issues.append({"code": "MEDIA_TYPE_UNRESOLVED",
                    "at": f"/apis/{index}/fields/request/body/content/{b_index}/media_type",
                    "detail": f"Request media type is not declared at {location}"})
        groups = [(f"/apis/{index}/fields/responses", api["fields"]["responses"] or [], location)]
        containers = [(f"/apis/{index}/fields", api["fields"])]
        for pos, alternate in enumerate((api["code"].get("registration") or {}).get("alternates", [])):
            path = f"/apis/{index}/code/registration/alternates/{pos}"
            containers.append((path, alternate))
            if alternate.get("responses") is None:
                inv_issues.append({"code": "RESPONSES_UNRESOLVED", "at": path + "/responses",
                                   "detail": f"No response shape resolved for the {alternate['mode']} handler"})
            else:
                groups.append((path + "/responses", alternate["responses"], location))
        for path, container in containers:
            for position, evidence in enumerate(container.get("response_evidence", [])):
                source = evidence["source"]
                groups.append((f"{path}/response_evidence/{position}/responses",
                               evidence["responses"], f"{source['file']}:{source['line']}"))
        for prefix, responses, location in groups:
            for r_index, response in enumerate(responses):
                if response["status_code"] is None:
                    inv_issues.append({"code": "RESPONSE_STATUS_UNRESOLVED",
                        "at": f"{prefix}/{r_index}/status_code",
                        "detail": f"Response status is determined dynamically at {location}"})
                if response["headers"] is None:
                    inv_issues.append({"code": "RESPONSE_HEADERS_UNRESOLVED",
                        "at": f"{prefix}/{r_index}/headers",
                        "detail": f"Response headers are determined dynamically at {location}"})
                for b_index, content in enumerate(response["body"].get("content", [])):
                    if content["media_type"] is None:
                        inv_issues.append({"code": "MEDIA_TYPE_UNRESOLVED",
                            "at": f"{prefix}/{r_index}/body/content/{b_index}/media_type",
                            "detail": f"Response media type is not declared at {location}"})
    inventory["scan"] = _scan(scan_id, inv_issues)
    if analysis.inactive_apis:
        inventory["inactive_apis"] = analysis.inactive_apis
    if analysis.active_profiles:
        inventory["active_profiles"] = analysis.active_profiles
    if requested_profiles:
        matched = {row["service"] for row in analysis.active_profiles.values() if "requested_profiles" in row}
        inventory["unapplied_profile_services"] = sorted(requested_profiles.keys() - matched)
    flow = {"schema_version": "1.0.0", "scan": _scan(scan_id, flow_issues),
            "repo": _repo(snapshot, analysis.active_profiles), "nodes": analysis.nodes, "edges": analysis.edges}
    if analysis.routing:
        flow["routing"] = analysis.routing
    if analysis.call_graph:
        flow["call_graph"] = analysis.call_graph
    if analysis.privacy_flows:
        flow["privacy_flows"] = analysis.privacy_flows
    for index, edge in enumerate(analysis.edges):
        if edge.get("resolution") == "unresolved" and not any(issue["at"] == f"/edges/{index}"
                                                            for issue in flow_issues):
            flow_issues.append({"code": "EDGE_UNRESOLVED", "at": f"/edges/{index}",
                                "detail": "Destination could not be resolved at " +
                                          f"{edge['evidence'][0]['file']}:{edge['evidence'][0]['line']}"})
    flow["scan"] = _scan(scan_id, flow_issues)
    result = {"code_inventory.json": inventory, "code_flow.json": flow}
    services = {api["service"]["name"] for api in analysis.apis}
    for service in sorted(services):
        issues = [{**issue, "at": ""} for issue in analysis.server_issues.get(service, [])]
        doc = {"openapi": "3.1.0", "info": {"title": service, "version": scan_id},
               "paths": {},
               "x-sade": {"schema_version": "1.0.0", "source_type": "code", "scan": _scan(scan_id, issues),
                          "repo": _repo(snapshot, analysis.active_profiles)}}
        if analysis.definitions:
            doc["components"] = {"schemas": {name: _openapi_schema(value)
                                                   for name, value in analysis.definitions.items()}}
            for name, constraints in analysis.openapi_constraints.items():
                schema = doc["components"]["schemas"].get(name)
                if schema is None:
                    continue
                if constraints.get("required"):
                    schema["required"] = constraints["required"]
                for prop_name, prop_constraints in constraints.get("properties", {}).items():
                    if prop_name in schema.get("properties", {}):
                        schema["properties"][prop_name].update(prop_constraints)
        if service in analysis.server_urls:
            doc["servers"] = [analysis.server_urls[service]]
        ambiguous_operations: set[tuple[str, str]] = set()
        operation_security = {}
        version_groups = {}
        for i, item in enumerate(analysis.apis):
            if item["service"]["name"] == service:
                version_groups.setdefault((item["path"], item["method"]), []).append(i)
        service_paths = _service_paths(version_groups)
        for index, api in enumerate(analysis.apis):
            if api["service"]["name"] != service:
                continue
            path, method = api["path"], api["method"]
            if api["code"].get("match_kind") == "prefix_handler":
                doc.setdefault("x-sade-prefix-handlers", []).append({"method": method, "path": path, "inventory_index": index})
                issues.append({"code": "OPENAPI_MAPPING_UNRESOLVED", "at": "/paths",
                               "detail": f"Inventory API {index} is a prefix handler, represented in x-sade-prefix-handlers"})
                continue
            if path not in service_paths or method not in _OAS_METHODS:
                issues.append({"code": "OPENAPI_MAPPING_UNRESOLVED", "at": "/paths",
                               "detail": f"Cannot represent Inventory API {index} at "
                                         f"{api['code']['file']}:{api['code']['line']} as OpenAPI operation"})
                continue
            template, openapi_path = service_paths[path]
            operation_key = (openapi_path, method.lower())
            siblings = version_groups[(path, method)]
            versioned = bool(api["code"].get("request_versions")) and (
                len(siblings) == 1 or distinct_versions([analysis.apis[i] for i in siblings]))
            if versioned and index != siblings[0]:
                continue
            if operation_key in ambiguous_operations:
                continue
            if method.lower() in doc["paths"].get(openapi_path, {}):
                issues.append({"code": "OPENAPI_PATH_COLLISION", "at": "/paths",
                               "detail": f"Multiple Inventory APIs map to {method} {openapi_path}; operation omitted"})
                del doc["paths"][openapi_path][method.lower()]
                operation_security.pop(operation_key)
                if not doc["paths"][openapi_path]:
                    del doc["paths"][openapi_path]
                ambiguous_operations.add(operation_key)
                continue
            meta = analysis.openapi_meta[index] if index < len(analysis.openapi_meta) else {}
            if versioned:
                variants = [(analysis.apis[i]["code"]["request_versions"][0],
                             _openapi_operation(analysis.apis[i], template, openapi_path,
                                                analysis.openapi_meta[i] if i < len(analysis.openapi_meta) else {}, issues))
                            for i in siblings]
                operation = _versioned_operation(variants)
            else:
                operation = _openapi_operation(api, template, openapi_path, meta, issues)
            doc["paths"].setdefault(openapi_path, {})[method.lower()] = operation
            operation_at = f"/paths/{openapi_path.replace('~', '~0').replace('/', '~1')}/{method.lower()}"
            security = meta.get("security")
            if versioned and any((analysis.openapi_meta[i].get("security") if i < len(analysis.openapi_meta) else None)
                                 != security for i in siblings):
                security = None
            operation_security[operation_key] = (operation_at, security)
            for param_index, param in enumerate(operation.get("parameters", [])):
                if "required" not in param:
                    issues.append({"code": "REQUIRED_UNRESOLVED",
                                   "at": f"{operation_at}/parameters/{param_index}",
                                   "detail": "Parameter requiredness is not declared in source"})
            if "requestBody" in operation and "required" not in operation["requestBody"]:
                issues.append({"code": "REQUIRED_UNRESOLVED", "at": f"{operation_at}/requestBody",
                               "detail": "Request body requiredness is not declared in source"})
        if doc["paths"]:
            _openapi_security(doc, operation_security, issues)
            if "servers" not in doc:
                issues.append({"code": "SERVERS_UNRESOLVED", "at": "",
                               "detail": "Server origin is not declared in source"})
        doc["x-sade"]["scan"] = _scan(scan_id, issues)
        # One invalid service document must not fail the whole scan: leave that document out, keep the inventory.
        try:
            validate_openapi(doc)
        except OpenAPIValidationError as exc:
            inv_issues.append({"code": "OPENAPI_INVALID", "at": "/apis",
                               "detail": f"Generated OpenAPI for {service} was left out: "
                                         f"{str(exc).splitlines()[0][:300]}"})
            inventory["scan"] = _scan(scan_id, inv_issues)
            continue
        result[f"OpenAPI/{service}.json"] = doc
    return result


def build_failed_artifacts(repo: str, scan_id: str, commit: str | None,
                           reason: str) -> dict[str, dict]:
    issue = {"code": "SCAN_FAILED", "at": "/repo", "detail": reason}
    scan = {"id": scan_id, "status": "failed", "issues": [issue]}
    identity = {"schema_version": "1.0.0", "scan": scan,
                "repo": {"name": repo, "commit": commit}}
    result = {"code_inventory.json": {**deepcopy(identity), "apis": []},
              "code_flow.json": {**deepcopy(identity), "nodes": {}, "edges": []}}
    validate_artifacts(result)
    return result
