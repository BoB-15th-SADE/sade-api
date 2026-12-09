"""Node.js engine report (scan/node/engine) -> the API rows, DTO definitions and issues of code-worker's Analysis.

The engine writes OpenAPI-flavoured operations; code_inventory.json has a stricter type language (type_node: $ref /
state / type / properties / items / additionalProperties / allOf / anyOf / oneOf / format). Validation keywords of
named DTOs go to openapi_constraints (like Spring's Bean Validation constraints); a shape the engine could not read
(`x-sade-unknown`) becomes {"state": "unresolved"} and is reported as TYPE_UNRESOLVED by the artifact builder.
"""

import re
from typing import Any

HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"}
CONSTRAINT_KEYS = ("enum", "const", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf",
                   "minLength", "maxLength", "pattern", "minItems", "maxItems", "uniqueItems", "default",
                   "minProperties", "maxProperties")
TYPES = {"string", "integer", "number", "boolean", "object", "array", "null"}

# engine diagnostic -> code-worker issue code (existing codes reused; None = informational, left out)
ISSUE_CODES = {
    "NEXT_HANDLER_OPAQUE": "API_MAPPING_UNRESOLVED", "NEXT_PAGE_EXTENSIONS_DYNAMIC": "API_MAPPING_UNRESOLVED",
    "NEXT_BASE_PATH_DYNAMIC": "PATH_PREFIX_UNRESOLVED",
    "DYNAMIC_ROUTE": "API_MAPPING_UNRESOLVED", "DYNAMIC_ROUTE_LOADING": "API_MAPPING_UNRESOLVED",
    "DYNAMIC_MODULE_LOADING": "API_MAPPING_UNRESOLVED", "COMPUTED_ROUTE_METHOD": "API_MAPPING_UNRESOLVED",
    "ROUTER_MOUNT_NOT_FOUND": "API_MAPPING_UNRESOLVED", "HANDLER_UNRESOLVED": "API_MAPPING_UNRESOLVED",
    "ELSE_BRANCH_METHODS_NOT_LISTED": "API_MAPPING_UNRESOLVED", "METHOD_FROM_ELSE_BRANCH": "API_MAPPING_UNRESOLVED",
    "ANALYSIS_ERROR": "API_MAPPING_UNRESOLVED", "ANALYSIS_RECURSION_LIMIT": "API_MAPPING_UNRESOLVED",
    "ANALYSIS_BUDGET_EXCEEDED": "API_MAPPING_UNRESOLVED", "APP_BINDING_ASSUMED": "APPLICATION_SCAN_UNRESOLVED",
    "FRAMEWORK_NOT_MODELLED": "FRAMEWORK_UNSUPPORTED", "DECORATOR_ROUTES_NOT_MODELLED": "FRAMEWORK_UNSUPPORTED",
    "ROUTE_RECEIVER_FRAMEWORK_UNKNOWN": "FRAMEWORK_UNSUPPORTED", "GRAPHQL_ENDPOINT": "FRAMEWORK_UNSUPPORTED",
    "MESSAGE_HANDLERS": "FRAMEWORK_UNSUPPORTED", "WEBSOCKET_ENDPOINT": "FRAMEWORK_UNSUPPORTED",
    "SERVERLESS_HTTP_EVENTS": "FRAMEWORK_UNSUPPORTED", "SERVERLESS_HANDLER": "FRAMEWORK_UNSUPPORTED",
    "DYNAMIC_GLOBAL_PREFIX": "PATH_PREFIX_UNRESOLVED", "DYNAMIC_ROUTER_MODULE_PATH": "PATH_PREFIX_UNRESOLVED",
    "NON_URI_VERSIONING": "API_CONDITIONAL",   # PREFIX_FROM_ENV_DEFAULT: the code default is rule 5 (settings.py)
    "NODE_PARSE_ERROR": "JS_PARSE", "FILE_SKIPPED_MINIFIED": "JS_PARSE", "FILE_SKIPPED_SIZE": "SOURCE_LIMIT",
    "FILE_UNREADABLE": "UNREADABLE_SOURCE", "PATH_PARAMETER_NOT_IN_ROUTE": "PATH_PARAMETER_UNMATCHED",
    "UPLOAD_FIELD_NAME_ASSUMED": "PARAMETERS_PARTIAL", "DYNAMIC_QUERY": "PARAMETERS_PARTIAL",
    "RESPONSE_HELPER_UNRESOLVED": "TYPE_UNRESOLVED", "RESPONSE_INTERCEPTOR": "TYPE_UNRESOLVED",
    "NEST_RES_LIBRARY_MODE": "TYPE_UNRESOLVED", "SCHEMA_ASSUMED": "TYPE_UNRESOLVED",
}
# access wrappers that only document or tune a route; they are not access control
NOT_ACCESS = {"documented-security", "rate_limit", "rate_limit-skip", "validation", "upload", "infrastructure", None}
EXPRESS_SCOPES = {"route": "route_method", "router": "route_class", "app": "route_class", "mount": "route_class",
                  "global": "route_class"}
NEST_ACCESS_KINDS = {"authentication", "authorization", "credentials"}
NEST_SCOPES = {"method": "handler_method", "controller": "handler_class", "global": "route_class"}


def _ref(value: str) -> str:
    name = value.rsplit("/", 1)[-1]
    return "#/$defs/" + name.replace("~", "~0").replace("/", "~1")


def type_node(schema: Any, depth: int = 0) -> dict:
    """An engine (OpenAPI 3) schema as a code_inventory type_node."""
    if not isinstance(schema, dict) or depth > 40:
        return {"state": "unresolved"}
    if "$ref" in schema:
        return {"$ref": _ref(str(schema["$ref"]))}
    if schema.get("x-sade-open") and not schema.get("type"):
        return {"state": "open"}
    if "x-sade-unknown" in schema:
        result: dict = {"state": "unresolved"}
        if isinstance(schema.get("type"), str) and schema["type"] in TYPES:
            result["type"] = schema["type"]
        return result
    result = {}
    kind = schema.get("type")
    types = [kind] if isinstance(kind, str) else list(kind) if isinstance(kind, list) else []
    types = [item for item in types if item in TYPES]
    if schema.get("nullable") and types and "null" not in types:
        types.append("null")
    if types:
        result["type"] = types[0] if len(types) == 1 else list(dict.fromkeys(types))
    if isinstance(schema.get("format"), str) and schema["format"]:
        result["format"] = schema["format"]
    if isinstance(schema.get("properties"), dict):
        result["properties"] = {str(name): type_node(child, depth + 1) for name, child in schema["properties"].items()}
    if "items" in schema:
        result["items"] = type_node(schema["items"], depth + 1)
    extra = schema.get("additionalProperties")
    if isinstance(extra, bool):
        result["additionalProperties"] = extra
    elif isinstance(extra, dict):
        result["additionalProperties"] = type_node(extra, depth + 1)
    for key in ("allOf", "anyOf", "oneOf"):
        if isinstance(schema.get(key), list) and schema[key]:
            result[key] = [type_node(child, depth + 1) for child in schema[key]]
    if "type" not in result and any(key in result for key in ("allOf", "anyOf", "oneOf")):
        if list(result) == ["allOf"] and len(result["allOf"]) == 1:
            return result["allOf"][0]
        return _composition_type(result)
    if not any(key in result for key in ("type", "allOf", "anyOf", "oneOf")):
        if isinstance(schema.get("enum"), list) and schema["enum"]:
            inferred = {type(value).__name__ for value in schema["enum"]}
            mapping = {"str": "string", "int": "integer", "float": "number", "bool": "boolean"}
            if len(inferred) == 1 and inferred.pop() in mapping:
                result["type"] = mapping[type(schema["enum"][0]).__name__]
                return result
        return {"state": "unresolved", **({"format": result["format"]} if "format" in result else {})}
    declared = result.get("type")
    declared = declared if isinstance(declared, list) else [declared] if declared else []
    if "object" in declared and "properties" not in result and "additionalProperties" not in result:
        result["additionalProperties"] = {"state": "unresolved"}
    if "array" in declared and "items" not in result:
        result["items"] = {"state": "unresolved"}
    if "items" in result and "array" not in declared:
        result.pop("items")
    if ("properties" in result or "additionalProperties" in result) and "object" not in declared:
        if declared:
            result.pop("properties", None)
            result.pop("additionalProperties", None)
        else:
            result["type"] = "object"
    return result


def _composition_type(result: dict, ref_type=None) -> dict:
    """code-worker's validator wants a `type` beside anyOf / oneOf / allOf: the union of the alternatives' types,
    with the array / object shape of the first such alternative; unresolved when an alternative has no type.
    A `$ref` alternative (`UserDto | null`) has its type in $defs: without `ref_type` (the $defs lookup, which the
    scan has only once every definition is converted) the composition is kept without a type, for fill_ref_types."""
    children = [child for key in ("allOf", "anyOf", "oneOf") for child in result.get(key, [])]
    if ref_type is None and any("$ref" in child for child in children) and all(
            "$ref" in child or "type" in child for child in children):
        return result
    types: list[str] = []
    for child in children:
        kind = ref_type(child["$ref"]) if "$ref" in child else child.get("type")
        if kind is None:
            return {"state": "unresolved"}
        for item in kind if isinstance(kind, list) else [kind]:
            if item not in types:
                types.append(item)
    result["type"] = types[0] if len(types) == 1 else types
    for child in children:
        if "$ref" in child:
            continue                     # its shape stays behind the reference
        kinds = child["type"] if isinstance(child["type"], list) else [child["type"]]
        if "array" in kinds and "items" not in result:
            result["items"] = child.get("items", {"state": "unresolved"})
        if "object" in kinds and "properties" not in result and "additionalProperties" not in result:
            if "properties" in child:
                result["properties"] = child["properties"]
            else:
                result["additionalProperties"] = child.get("additionalProperties", {"state": "unresolved"})
    return result


def fill_ref_types(apis: list[dict], definitions: dict) -> None:
    """Give each composition type_node left without a type (it has a `$ref` alternative) the type of its
    alternatives, the referenced ones read from `definitions`; unresolved when one of them has no known type."""
    filling: set[int] = set()

    def ref_type(ref: str):
        target, seen = definitions.get(ref.removeprefix("#/$defs/")), set()
        while isinstance(target, dict) and "$ref" in target and id(target) not in seen:
            seen.add(id(target))
            target = definitions.get(target["$ref"].removeprefix("#/$defs/"))
        if not isinstance(target, dict) or target.get("state") or id(target) in seen:
            return None
        if "type" not in target and id(target) not in filling:
            fill(target)                 # a definition that is itself such a composition
        return target.get("type")

    def fill(node):
        if not isinstance(node, dict) or "$ref" in node or "state" in node:
            return
        filling.add(id(node))
        children = list((node.get("properties") or {}).values())
        children += [node[key] for key in ("items", "additionalProperties") if isinstance(node.get(key), dict)]
        children += [child for key in ("allOf", "anyOf", "oneOf") for child in node.get(key) or []]
        for child in children:
            fill(child)
        if "type" not in node and any(key in node for key in ("allOf", "anyOf", "oneOf")):
            result = _composition_type(node, ref_type)
            if result is not node:       # unresolved: cleared in place, so every holder of the node sees it
                node.clear()
                node.update(result)

    def schemas(value):                  # the type_nodes in an API row (fields, alternates): every "schema" value
        if isinstance(value, dict):
            for key, child in value.items():
                fill(child) if key == "schema" else schemas(child)
        elif isinstance(value, list):
            for child in value:
                schemas(child)

    for node in definitions.values():
        fill(node)
    for api in apis:
        schemas(api)


def constraints(schema: dict) -> dict:
    """{required, properties: {name: {validation keywords}}} of a named DTO (OpenAPI only, like Spring's)."""
    result: dict = {}
    if isinstance(schema.get("required"), list) and schema["required"]:
        result["required"] = [str(name) for name in schema["required"]]
    properties = {}
    for name, child in (schema.get("properties") or {}).items():
        if isinstance(child, dict):
            kept = {key: child[key] for key in CONSTRAINT_KEYS if key in child}
            if kept:
                properties[str(name)] = kept
    if properties:
        result["properties"] = properties
    return result


def _status(code: str) -> str | None:
    code = str(code)
    if re.fullmatch(r"[1-5][0-9]{2}|[1-5]XX|default", code):
        return code
    if re.fullmatch(r"[1-5]xx", code):
        return code.upper()
    return None


def _media(value: str | None) -> str | None:
    return value if isinstance(value, str) and re.fullmatch(r"[^\s/;]+/[^\s/;]+(?:;[^\r\n]+)?", value) else None


def _source(evidence: dict | None) -> dict:
    evidence = evidence or {}
    line = evidence.get("line")
    return {"file": evidence.get("file"), "line": line if isinstance(line, int) and line >= 1 else None}


def access(op: dict) -> tuple[list[dict], list[dict]]:
    """(code.access, access_declarations items). Declarations list every guard / middleware that runs before the
    handler and may refuse it; `access` keeps the ones that are access control by what they are, not by their
    name: NestJS guards and middleware classified as access control and role metadata, and Express middleware
    from an authentication library (passport, express-jwt …) or whose own code reads the credentials."""
    framework = op.get("framework")
    scopes = NEST_SCOPES if framework == "nestjs" else EXPRESS_SCOPES
    confirmed, declarations = [], []
    for wrapper in (op.get("access") or {}).get("wrappers") or []:
        kind = wrapper.get("kind")
        if kind in NOT_ACCESS or wrapper.get("skipped_by_public_decorator"):
            continue
        source = _source(wrapper.get("evidence"))
        if source["file"] is None:
            continue
        name = str(wrapper.get("name") or "middleware")[:200]
        values = [str(value) for value in wrapper.get("values") or [] if str(value)]
        item = {"name": name, "arguments": values or _call_arguments(name), "source": source}
        declarations.append({**item, "scope": scopes.get(wrapper.get("scope"), "route_class"), "declared_at": source})
        # NestJS: a guard counts once it is classified as access control (node_nest.guard_info); an unclassified guard
        # (read-only mode, impersonation, feature flag) or a public decorator is declared but does not demand a credential
        if (kind in NEST_ACCESS_KINDS if framework == "nestjs" else wrapper.get("basis") in {"library", "source"}):
            confirmed.append(item)
    return confirmed, declarations


def _call_arguments(name: str) -> list[str] | None:
    """Declared arguments of a guard / middleware from its source text: none for a reference (requireAuth) or an inline
    function, each argument's text for a call (string literals unquoted: oAuthLogin('google') -> ["google"]). null
    when the text is cut short, so the arguments are not all known."""
    if name.startswith("(inline") or "(" not in name:
        return []
    if not name.endswith(")"):
        return None
    inner, parts, depth, quote, current = name[name.index("(") + 1:-1], [], 0, None, ""
    for char in inner:
        if quote:
            current += char
            quote = None if char == quote and not current.endswith("\\" + char) else quote
        elif char in "'\"`":
            quote, current = char, current + char
        elif char in "([{":
            depth, current = depth + 1, current + char
        elif char in ")]}":
            depth, current = depth - 1, current + char
        elif char == "," and depth == 0:
            parts.append(current.strip())
            current = ""
        else:
            current += char
    if quote or depth:
        return None
    if current.strip():
        parts.append(current.strip())
    unquoted = [part[1:-1] if len(part) >= 2 and part[0] == part[-1] and part[0] in "'\"`" else part for part in parts]
    return [part for part in unquoted if part]


def _handler_name(op: dict) -> str:
    nest = op.get("nest") or {}
    if nest.get("method"):
        return str(nest["method"])
    handler = str(op.get("handler") or "")
    if "(inline" in handler:
        return "(inline handler)"
    name = handler.rsplit(".", 1)[-1] if handler else ""
    return name or str(op.get("operation_name") or "handler")


def response_rows(variants_by_status):
    responses = []
    for status, variants in (variants_by_status or {}).items():
        for variant in variants if isinstance(variants, list) else [variants]:
            if not isinstance(variant, dict):
                continue
            schema = variant.get("schema")
            media = _media(variant.get("media_type"))
            entry_body = {"content": [{"media_type": media, "schema": type_node(schema)}]} if schema is not None else {"state": "absent"}
            headers = []
            for name, header in (variant.get("headers") or {}).items():
                lowered = str(name).lower()
                if re.fullmatch(r"[!#$%&'*+.^_`|~0-9a-z-]+", lowered):
                    headers.append({"name": lowered, "schema": type_node((header or {}).get("schema", header))})
            response = {"status_code": _status(status), "headers": None if "headers" in variant and variant["headers"] is None else headers, "body": entry_body}
            if response not in responses:      # code_inventory: variants are kept, an identical entry is a duplicate
                responses.append(response)
    return responses


def response_evidence_rows(records):
    return [{**record, "responses": response_rows(record["responses"])} for record in records]


def convert_operation(op: dict, service: str, language: str) -> tuple[dict, dict, list[dict]]:
    """(api row, OpenAPI meta, issues with `at` relative to this API as "")."""
    issues: list[dict] = []
    parameters, required_flags = [], []
    for item in op.get("parameters") or []:
        location = item.get("in")
        if location not in {"path", "query", "header", "cookie"} or not item.get("name"):
            continue
        name = str(item["name"]).lower() if location == "header" else str(item["name"])
        if location == "header" and not re.fullmatch(r"[!#$%&'*+.^_`|~0-9a-z-]+", name):
            continue
        parameters.append({"in": location, "name": name, "schema": type_node(item.get("schema"))})
        required_flags.append(bool(item.get("required")) or location == "path")
    path_names = re.findall(r"\{([^}:]+)(?::[^}]+)?\}", str(op.get("path") or ""))
    bound = {item["name"] for item in parameters if item["in"] == "path"}
    for name in path_names:                      # like Spring: a template variable no binding declares
        if name not in bound:
            parameters.append({"in": "path", "name": name, "schema": {"type": "string", "state": "unresolved"}})
            required_flags.append(True)
            bound.add(name)
    bodies = op.get("request_bodies") or {}
    content = [{"media_type": _media(media), "schema": type_node(schema)} for media, schema in bodies.items()]
    body = {"content": content} if content else {"state": "absent"}
    responses = response_rows(op.get("responses"))
    method = str(op.get("method") or "").upper()
    method = "*" if method in {"ALL", "*"} else method if method in HTTP_METHODS else None
    confirmed, declarations = access(op)
    source = op.get("source") or {}
    api = {"service": {"name": service}, "method": method, "path": op.get("path"),
           "fields": {"request": {"parameters": parameters, "body": body}, "responses": responses or None},
           "code": {"file": source.get("file"), "line": source.get("line"), "handler": _handler_name(op),
                    "access": confirmed,
                    "access_declarations": {"schema_version": "code-access-declarations-v1", "items": declarations},
                    "language": language, "framework": op.get("framework") or "express"}}
    if "next_route" in op:
        api["code"]["next_route"] = op["next_route"]
        if not op["next_route"]["handler_resolved"]:
            api["code"]["access"] = None
            api["fields"]["request"]["body"] = {"state": "unresolved"}
            issues.append({"code": "ACCESS_DECLARATION_UNRESOLVED", "at": "/code/access",
                           "detail": "Access checks in the exported handler could not be read"})
            issues.append({"code": "REQUEST_BODY_UNRESOLVED", "at": "/fields/request/body",
                           "detail": "Request body could not be read from the exported handler"})
    if op.get("request_versions"):
        api["code"]["request_versions"] = op["request_versions"]
        if any(v["state"] == "unresolved" for v in op["request_versions"]):
            issues.append({"code": "API_MAPPING_UNRESOLVED", "at": "/code/request_versions",
                           "detail": "Nest request version or selector cannot be established from source"})
    if auth_evidence := op.get("auth_evidence"):
        api["code"]["auth_evidence"] = auth_evidence
    if evidence := op.get("response_evidence"):
        api["fields"]["response_evidence"] = response_evidence_rows(evidence)
    meta: dict = {"parameters_required": required_flags}
    if op.get("framework") == "fastify":
        meta["security"] = op.get("openapi_security")
        meta["request_schemas"] = {_media(media): schema for media, schema in bodies.items()}
    if content and op.get("request_body_required") is not None:
        meta["body_required"] = bool(op["request_body_required"])
    conditions = [item.get("condition") for item in op.get("conditional") or [] if item.get("condition")]
    if conditions:                 # registered inside if (…) / a ternary: present only when the condition holds
        issues.append({"code": "API_CONDITIONAL", "at": "",
                       "detail": "Activation depends on runtime configuration: " + "; ".join(conditions)[:400]
                                 + f" at {source.get('file')}:{source.get('line')}"})
    for place, items in (("access", confirmed), ("access_declarations/items", declarations)):
        for position, item in enumerate(items):
            if item["arguments"] is None:
                issues.append({"code": "ACCESS_ARGUMENTS_UNRESOLVED", "at": f"/code/{place}/{position}/arguments",
                               "detail": f"Arguments of {item['name'][:120]} are not statically known at "
                                         f"{item['source']['file']}:{item['source']['line']}"})
    if not responses:
        issues.append({"code": "RESPONSES_UNRESOLVED", "at": "/fields/responses",
                       "detail": f"No response the handler sends could be read at {source.get('file')}:{source.get('line')}"})
    for diagnostic in op.get("diagnostics") or []:
        code = ISSUE_CODES.get(diagnostic.get("code"))
        if code:
            issue = {"code": code, "at": diagnostic.get("at", ""), "detail": _detail(diagnostic, source)}
            if diagnostic.get("shared"):
                issue["shared"] = True      # one place in the code (a route wrapper): reported once, see scan.node
            issues.append(issue)
    if method is None or not api["path"]:
        issues.append({"code": "API_MAPPING_UNRESOLVED", "at": "",
                       "detail": f"Mapping unresolved at {source.get('file')}:{source.get('line')}"})
    return api, meta, issues


def _detail(diagnostic: dict, fallback: dict | None = None) -> str:
    where = diagnostic.get("file") or (fallback or {}).get("file")
    line = diagnostic.get("line") or (fallback or {}).get("line")
    message = str(diagnostic.get("message") or diagnostic.get("reason") or diagnostic.get("code"))
    return (f"{where}:{line}: " if where else "") + message[:400]


def global_issues(report: dict) -> list[dict]:
    """Report-level diagnostics as code_inventory issues (API rows carry their own)."""
    issues, seen = [], set()
    for diagnostic in report.get("diagnostics") or []:
        code = ISSUE_CODES.get(diagnostic.get("code"))
        if not code or diagnostic.get("framework") == "Fastify":     # read by scan/node/fastify.py
            continue
        issue = {"code": code, "at": "/apis", "detail": _detail(diagnostic)}
        key = (issue["code"], issue["detail"])
        if key not in seen:
            seen.add(key)
            issues.append(issue)
    return issues


def documentation_apis(report: dict) -> list[tuple[str, str, dict]]:
    """(service, path, evidence) of API documentation pages a library serves (swagger-ui-express)."""
    result = []
    for diagnostic in report.get("diagnostics") or []:
        if diagnostic.get("code") != "DOCUMENTATION_ENDPOINTS":
            continue
        match = re.search(r" at (/\S*)$", str(diagnostic.get("message") or ""))
        if match and diagnostic.get("service") and diagnostic.get("file"):
            result.append((diagnostic["service"], match.group(1),
                           {"file": diagnostic["file"], "line": diagnostic.get("line") or 1}))
    return result
