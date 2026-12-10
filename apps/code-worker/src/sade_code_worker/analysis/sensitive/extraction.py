"""Extract declaration occurrences without losing response/media/ref context."""
from dataclasses import dataclass, field
import copy
import json
from collections import Counter, deque

from sade_common.schema_walk import SchemaGraph

from .validation import escaped, pointer, reference, METHODS


@dataclass
class Declaration:
    target: dict
    schema: dict
    sources: list
    tokens: tuple = ()
    peers: tuple = ()
    unresolved: bool = False
    owner_model: str | None = None


@dataclass
class Extraction:
    fields: list = field(default_factory=list)
    issues: list = field(default_factory=list)
    coverage: list = field(default_factory=list)


def is_root_body_name(location, path):
    return (location in ("request.body", "response.body") and bool(path)
            and path[-1] == {"property": "name"} and all(step == {"items": True} for step in path[:-1]))


def body_model_owners(graph, node, at, via):
    """Index body-root models once; nested property references keep their use-site owner."""
    owners, cache = {}, {}
    stack = [(node, at, tuple(via), ())]
    while stack:
        schema, site, refs, active = stack.pop()
        if not isinstance(schema, dict):
            continue
        if schema.get('type') == 'object' or 'properties' in schema:
            title = schema.get('title')
            owner = title if isinstance(title, str) and title else None
            if owner is None and site.rpartition('/')[0] in ('/components/schemas', '/$defs', '/definitions'):
                owner = site.rpartition('/')[2]
            owners[(refs, site)] = owner
        if '$ref' in schema:
            target = graph.resolve(schema['$ref'])
            if id(target) not in active:
                stack.append((target, graph.reference_locations[schema['$ref']], (*refs, site), (*active, id(target))))
        for child, suffix, segment, _, _ in graph.children(schema):
            if segment is None or segment == {'items': True}:
                stack.append((child, site + suffix, refs, active))

    def owner_for(event):
        # Most fields share one physical parent. Cache by the full reference
        # occurrence, so a shared Address cannot donate Customer ownership.
        key = (event.via, event.at.rpartition('/')[0])
        if (event.via, event.at) in owners:
            return owners[(event.via, event.at)]
        if key not in cache:
            sites = [(event.at, event.via)] + [(site, event.via[:i])
                for i, site in reversed(list(enumerate(event.via)))]
            cache[key] = None
            for site, refs in sites:
                while site:
                    if (refs, site) in owners:
                        cache[key] = owners[(refs, site)]
                        return cache[key]
                    site = site.rpartition('/')[0]
        return cache[key]
    return owner_for


def source(artifact, at, via=()):
    return {"artifact": artifact, "at": at, "via": list(via)}


def issue(out, code, artifact, at, detail):
    out.issues.append({"code": code, "artifact": artifact, "at": at, "detail": detail})


def key_of(target):
    return json.dumps({k: v for k, v in target.items() if k not in ("inventory_at", "schema_at")},
                      sort_keys=True, ensure_ascii=True)


def object_location(raw, document, at):
    via, seen = [], set()
    while isinstance(raw, dict) and "$ref" in raw:
        ref = raw["$ref"]
        if ref in seen:
            raise ValueError("Circular OpenAPI object reference")
        seen.add(ref)
        via.append(at)
        raw = reference(document, ref)
        at = node_pointer(document, raw)
    return raw, at, tuple(via)


def node_pointer(document, target):
    def find(value, at):
        if value is target:
            return at
        items = value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ()
        for key, child in items:
            result = find(child, at + "/" + escaped(key))
            if result is not None:
                return result
        return None
    found = find(document, "")
    if found is None:
        raise ValueError("Referenced declaration has no local source")
    return found


def extract(bundle, *, quantum=256, on_progress=None):
    return _extract(bundle, quantum=quantum, on_progress=on_progress)


def extract_uploaded_spec(document, service, *, quantum=256, on_progress=None):
    """Use the same OAS traversal without manufacturing a scan or Inventory."""
    return _extract({'openapi': {service: document}}, uploaded=True,
                    quantum=quantum, on_progress=on_progress)


def _extract(bundle, *, quantum=256, on_progress=None, uploaded=False):
    """Visit every API/use site; quantum changes scheduling, never coverage."""
    if quantum < 1:
        raise ValueError("Traversal quantum must be positive")
    out = Extraction()
    inv = {"apis": []} if uploaded else bundle["inventory"]
    supplement = []
    limited = set()
    graphs = {}
    pending = deque()
    repeated_statuses = set()
    api_counts = {}
    for api in inv["apis"]:
        key = (api["service"]["name"], api["method"], api["path"])
        api_counts[key] = api_counts.get(key, 0) + 1
    repeated_apis = {f"/apis/{i}" for i, api in enumerate(inv["apis"])
                     if api_counts[(api["service"]["name"], api["method"], api["path"])] > 1}
    for at in sorted(repeated_apis):
        issue(out, "API_DECLARATION_VARIANTS", "code_inventory.json", at,
              "Several declarations share this API identity; occurrence evidence is retained separately.")
    for index, api in enumerate(inv["apis"]):
        counts = {}
        for response in api["fields"]["responses"] or []:
            status = response["status_code"]
            counts[status] = counts.get(status, 0) + 1
        repeated_statuses.update((f"/apis/{index}", status) for status, count in counts.items() if count > 1)

    def graph(document):
        if id(document) not in graphs:
            graphs[id(document)] = SchemaGraph(document)
        return graphs[id(document)]

    def expand(node, document, artifact, at, context, path=(), tokens=(), peers=(),
               via=(), destination=None):
        iterator = graph(document).walk(node, at, path=path, tokens=tokens, peers=peers, via=via)
        owner_for = body_model_owners(graph(document), node, at, via) if context['location'] in (
            'request.body', 'response.body') else lambda event: None
        pending.append((iterator, document, artifact, context, out.fields if destination is None else destination, owner_for))

    def consume(event, document, artifact, context, destination, owner_for):
        node, at = event.node, event.at
        target = {**context, "path": list(event.path), "schema_at": at}
        unresolved = bool(event.recursive_ref) or isinstance(node, dict) and (
            node.get("state") == "unresolved" or node.get("x-sade-unknown") == "unresolved")
        hints = {k: copy.deepcopy(node[k]) for k in ("type", "format") if isinstance(node, dict) and k in node}
        sources = [source(artifact, at, event.via)]
        for value, origin in reversed(event.overlays):
            if hints.get("format") and hints["format"] != value:
                issue(out, "DECLARATION_HINT_CONFLICT", artifact, origin,
                      "Reference and sibling format declarations differ.")
                unresolved = True
            hints["format"] = value
            sources.append(source(artifact, origin, event.via))
        owner_model = owner_for(event)
        if is_root_body_name(context["location"], event.path):
            # A scalar reference can move the leaf pointer away from its declaring object.
            for site in (at, *reversed(event.via)):
                if site.endswith("/properties/name"):
                    parent = site.removesuffix("/properties/name")
                    title = pointer(document, parent).get("title")
                    if isinstance(title, str) and title:
                        owner_model = title
                    elif parent.rpartition("/")[0] in ("/components/schemas", "/$defs", "/definitions"):
                        owner_model = parent.rpartition("/")[2]
                    break
        destination.append(Declaration(target, hints, sources, event.tokens, event.peers, unresolved, owner_model))
        if event.recursive_ref:
            out.issues.append({"code": "RECURSIVE_REFERENCE", "artifact": artifact, "at": at,
                "inventory_at": context.get("inventory_at"), "ref": event.recursive_ref,
                "detail": "Cycle preserved as a reference; repeated paths are not enumerated or assigned inherited judgments."})
        elif unresolved:
            issue(out, "SCHEMA_UNRESOLVED", artifact, at, "Declared field structure could not be resolved.")
        if isinstance(node, dict):
            unsupported = set(node) & {"patternProperties", "prefixItems", "if", "then", "else",
                "dependentSchemas", "$dynamicRef", "unevaluatedProperties"}
            # these leave fields of this API unread: the issue names the API, so its coverage is not complete
            if unsupported:
                issue(out, "SCHEMA_TRAVERSAL_UNSUPPORTED", artifact, at,
                      "Additional schema behavior is preserved, not inferred: " + ", ".join(sorted(unsupported)))
                out.issues[-1]["inventory_at"] = context.get("inventory_at")
            if node.get("additionalProperties") is True:
                issue(out, "DYNAMIC_PROPERTIES", artifact, at + "/additionalProperties",
                      "Dynamic property names and value structure are not statically enumerated.")
                out.issues[-1]["inventory_at"] = context.get("inventory_at")

    def missing(artifact, at, context, detail):
        issue(out, "DECLARATION_UNRESOLVED", artifact, at, detail)
        out.fields.append(Declaration({**context, "path": [], "schema_at": at},
                          {}, [source(artifact, at)], unresolved=True))

    for index, api in enumerate(inv["apis"]):
        base = "/apis/" + str(index)
        context = {"api": {"service": api["service"]["name"], "method": api["method"], "path": api["path"]},
                   "inventory_at": base, "status_code": None, "media_type": None}
        if api["method"] in (None, "*") or api["path"] is None:
            issue(out, "API_IDENTITY_UNRESOLVED", "code_inventory.json", base,
                  "No concrete API identity; declaration remains scoped to its original occurrence.")
        req = api["fields"]["request"]
        params = req["parameters"]
        if params is None:
            missing("code_inventory.json", base + "/fields/request/parameters",
                    {**context, "location": "request.parameters"}, "Request parameters are unresolved.")
        for i, param in enumerate(params or []):
            expand(param["schema"], inv, "code_inventory.json", base + f"/fields/request/parameters/{i}/schema",
                   {**context, "location": "request." + param["in"]},
                   ({"property": param["name"]},), (param["name"],))
        def body(body, at, ctx):
            if body.get("state") == "absent":
                return
            if body.get("state") == "unresolved":
                missing("code_inventory.json", at, ctx, "Body definition is unresolved.")
            for i, content in enumerate(body.get("content", [])):
                expand(content["schema"], inv, "code_inventory.json", at + f"/content/{i}/schema",
                       {**ctx, "media_type": content["media_type"]})
        body(req["body"], base + "/fields/request/body", {**context, "location": "request.body"})
        if api["fields"]["responses"] is None:
            missing("code_inventory.json", base + "/fields/responses",
                    {**context, "location": "response"}, "Response definitions are unresolved.")
        for i, response in enumerate(api["fields"]["responses"] or []):
            res_at = base + f"/fields/responses/{i}"
            ctx = {**context, "status_code": response["status_code"]}
            if response["headers"] is None:
                missing("code_inventory.json", res_at + "/headers",
                        {**ctx, "location": "response.header"}, "Response headers are unresolved.")
            for j, header in enumerate(response["headers"] or []):
                expand(header["schema"], inv, "code_inventory.json", res_at + f"/headers/{j}/schema",
                       {**ctx, "location": "response.header"},
                       ({"property": header["name"]},), (header["name"],))
            body(response["body"], res_at + "/body", {**ctx, "location": "response.body"})

    # Only exact API + direction + location + status + media + structural-path
    # matches may contribute format hints. Generated OAS never adds a Spec origin.
    generated_apis = set()
    for service, spec in sorted(bundle["openapi"].items()):
        artifact = "OpenAPI/" + service + ".json"
        for path, raw_item in sorted(spec.get("paths", {}).items()):
            if not path.startswith("/"):
                continue
            path_at = "/paths/" + escaped(path)
            item, physical_path, path_via = object_location(raw_item, spec, path_at)
            for method, op in sorted(item.items()):
                if method.upper() not in METHODS:
                    continue
                op_at = physical_path + "/" + method
                context = {"api": {"service": service, "method": method.upper(),
                                   "path": path if uploaded else op.get("x-sade-inventory-path", path)},
                           "status_code": None, "media_type": None}
                generated_apis.add((service, method.upper(), context["api"]["path"]))
                if uploaded:
                    context['operation_at'] = op_at
                    out.coverage.append({'api': dict(context['api']), 'operation_at': op_at, 'processed': True})
                parameters = {}
                for values, at in ((item.get("parameters", []), physical_path),
                                   (op.get("parameters", []), op_at)):
                    for i, raw in enumerate(values):
                        param, param_at, param_via = object_location(raw, spec, at + f"/parameters/{i}")
                        name = param["name"].lower() if param["in"] == "header" else param["name"]
                        parameters[(param["in"], name)] = (param, param_at, path_via + param_via)
                for (location, name), (param, at, via) in sorted(parameters.items()):
                    if location == "path" and not uploaded:
                        name = param.get("x-sade-original-name", name)
                    schema = param.get("schema")
                    schema_at = at + "/schema"
                    if schema is None and param.get("content"):
                        media, media_def = sorted(param["content"].items())[0]
                        schema = media_def.get("schema", {})
                        schema_at = at + "/content/" + escaped(media) + ("/schema" if "schema" in media_def else "")
                    if schema is not None:
                        expand(schema, spec, artifact, schema_at,
                               {**context, "location": "request." + location},
                               ({"property": name},), (name,), via=via, destination=supplement)
                body, body_at, body_via = object_location(op.get("requestBody", {}), spec, op_at + "/requestBody")
                for media, content in sorted(body.get("content", {}).items()):
                    expand(content.get("schema", {}), spec, artifact,
                           body_at + "/content/" + escaped(media) + ("/schema" if "schema" in content else ""),
                           {**context, "location": "request.body", "media_type": media},
                           via=path_via + body_via, destination=supplement)
                for status, raw_response in sorted(op.get("responses", {}).items()):
                    if status.startswith("x-"):
                        continue
                    response, at, response_via = object_location(raw_response, spec, op_at + "/responses/" + escaped(status))
                    for name, raw_header in sorted(response.get("headers", {}).items()):
                        header, header_at, header_via = object_location(raw_header, spec, at + "/headers/" + escaped(name))
                        header_schema = header.get("schema", {})
                        header_schema_at = header_at + ("/schema" if "schema" in header else "")
                        if "content" in header:
                            media, content = sorted(header["content"].items())[0]
                            header_schema = content.get("schema", {})
                            header_schema_at = header_at + "/content/" + escaped(media) + ("/schema" if "schema" in content else "")
                        expand(header_schema, spec, artifact, header_schema_at,
                               {**context, "location": "response.header", "status_code": status},
                               ({"property": name.lower()},), (name.lower(),),
                               via=path_via + response_via + header_via, destination=supplement)
                    for media, content in sorted(response.get("content", {}).items()):
                        expand(content.get("schema", {}), spec, artifact,
                               at + "/content/" + escaped(media) + ("/schema" if "schema" in content else ""),
                               {**context, "location": "response.body", "status_code": status, "media_type": media},
                               via=path_via + response_via, destination=supplement)
    # Round-robin use sites. A large response cannot consume the opportunity
    # to classify another API or its generated-spec hints.
    while pending:
        iterator, document, artifact, context, destination, owner_for = pending.popleft()
        for _ in range(quantum):
            try:
                event = next(iterator)
            except StopIteration:
                break
            consume(event, document, artifact, context, destination, owner_for)
        else:
            pending.append((iterator, document, artifact, context, destination, owner_for))
        if on_progress is not None:
            on_progress()

    if uploaded:
        out.fields = supplement
        return out

    for i, api in enumerate(inv["apis"]):
        identity = (api["service"]["name"], api["method"], api["path"])
        if api["method"] in METHODS and api["path"] is not None and identity not in generated_apis:
            issue(out, "GENERATED_OPENAPI_OPERATION_MISSING", "code_inventory.json", f"/apis/{i}",
                  "No matching generated OpenAPI operation; Inventory declarations remain available.")
    by_context = {}
    for declaration in supplement:
        by_context.setdefault(key_of(declaration.target), []).append(declaration)
    inventory_contexts = {key_of(d.target) for d in out.fields}
    for declaration in out.fields:
        def type_key(schema):
            value = schema.get("type")
            return tuple(sorted(value)) if isinstance(value, list) else value
        candidates = [d for d in by_context.get(key_of(declaration.target), [])
                      if type_key(d.schema) == type_key(declaration.schema)]
        if (declaration.target["inventory_at"] in repeated_apis or
                (declaration.target["location"].startswith("response")
                 and (declaration.target["inventory_at"], declaration.target["status_code"]) in repeated_statuses)):
            # OAS responses are keyed by status and cannot identify which
            # Inventory branch supplied a hint. Keep each branch's own evidence.
            if any(d.schema.get("format") or d.owner_model for d in candidates):
                scope = ("response-variant", declaration.target["inventory_at"], declaration.target["status_code"])
                if scope not in limited:
                    limited.add(scope)
                    issue(out, "AMBIGUOUS_DECLARATION_HINT", "code_inventory.json", declaration.target["inventory_at"],
                          "Generated response hints cannot be assigned to a particular same-status variant.")
            continue
        formats = {d.schema["format"] for d in candidates if d.schema.get("format") and not d.unresolved}
        own = declaration.schema.get("format")
        variants = {d.schema.get("format") for d in candidates}
        if len(variants) > 1 and not own:
            issue(out, "AMBIGUOUS_DECLARATION_HINT", "code_inventory.json", declaration.target["schema_at"],
                  "Several same-type alternatives have different hints; no branch is guessed.")
            declaration.unresolved = True
        elif len(formats) > 1 or own and formats and formats != {own}:
            issue(out, "DECLARATION_HINT_CONFLICT", "code_inventory.json", declaration.target["schema_at"],
                  "Generated OpenAPI format hints differ; no arbitrary hint is selected.")
            declaration.unresolved = True
        elif formats:
            declaration.schema["format"] = next(iter(formats))
        owners = {d.owner_model for d in candidates}
        if len(owners) > 1:
            issue(out, "AMBIGUOUS_DECLARATION_HINT", "code_inventory.json", declaration.target["schema_at"],
                  "Same-type alternatives have different body-root models; no owner is selected.")
            declaration.unresolved = True
        elif owners:
            owner = next(iter(owners))
            if declaration.owner_model and owner and declaration.owner_model != owner:
                issue(out, "DECLARATION_HINT_CONFLICT", "code_inventory.json", declaration.target["schema_at"],
                      "Generated OpenAPI body-root model differs from the Inventory declaration.")
                declaration.unresolved = True
            elif not declaration.owner_model:
                declaration.owner_model = owner
        # Keep corroborating declarations even when they have no format hint.
        # They remain Code evidence, never an independent Spec source.
        for candidate in candidates:
            for candidate_source in candidate.sources:
                if candidate_source not in declaration.sources:
                    declaration.sources.append(candidate_source)
    for declaration in supplement:
        if key_of(declaration.target) not in inventory_contexts:
            issue(out, "OPENAPI_FIELD_NOT_IN_INVENTORY", declaration.sources[0]["artifact"],
                  declaration.sources[0]["at"], "Generated declaration has no exact Inventory field context; not silently joined.")
    counts = Counter(d.target["inventory_at"] for d in out.fields)
    unresolved = Counter(d.target["inventory_at"] for d in out.fields if d.unresolved)
    for i, api in enumerate(inv["apis"]):
        at = f"/apis/{i}"
        out.coverage.append({"inventory_at": at, "service": api["service"]["name"],
            "method": api["method"], "path": api["path"], "processed": True,
            "declarations": counts[at], "unresolved_declarations": unresolved[at],
            "request_processed": True,
            "generated_operation_processed": (api["service"]["name"], api["method"], api["path"]) in generated_apis,
            "response_variants": None if api["fields"]["responses"] is None else len(api["fields"]["responses"]),
            "responses_processed": True})
    return out
