"""Extract Spring MVC source evidence from the worker's existing Java nodes."""
from hashlib import sha256
import re
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from sade_common.code_evidence import CONDITION_FIELDS, SCHEMA_VERSION, definition_id
from sade_common.spring_path_resolution import canonical_sha256
from sade_code_worker.scan.spring_boot.java_mapping import (
    _HTTP, _MEDIA_TYPES, _children, _resolve_class, _text,
)


ENGINE_VERSION = "spring-mvc-code-evidence-v1"
EVIDENCE_FILES = {"sade-build-evidence.json", "sade-ci-input.json"}
MAPPING_NAMES = set(_HTTP) | {"RequestMapping", "HttpExchange"}
JAVA_LANG = {"Boolean", "Byte", "Character", "Double", "Float", "Integer", "Long", "Short",
             "String", "Object", "Void"}


def _annotations(node, owner, names):
    modifiers = next(iter(_children(node, "modifiers")), None) if node else None
    for child in modifiers.named_children if modifiers else []:
        if child.type in {"annotation", "marker_annotation"}:
            name = _text(child.child_by_field_name("name"), owner.source).rsplit(".", 1)[-1]
            if name in names:
                yield name, child


def _attributes(annotation, owner):
    arguments = next(iter(_children(annotation, "annotation_argument_list")), None)
    result = {}
    for item in arguments.named_children if arguments else []:
        if item.type == "element_value_pair":
            result[_text(item.child_by_field_name("key"), owner.source)] = item.child_by_field_name("value")
        elif item.type not in {"line_comment", "block_comment"}:
            result["value"] = item
    return result


def _values(node):
    if node.type != "element_value_array_initializer":
        return [node]
    return [v for v in node.named_children if v.type not in {"line_comment", "block_comment"}]


def _media_constant(raw, owner):
    qualifier, _, name = raw.rpartition(".")
    if (qualifier == "org.springframework.http.MediaType"
            or qualifier == "MediaType" and owner.imports.get("MediaType") == "org.springframework.http.MediaType"
            or not qualifier and "org.springframework.http.MediaType." + name in owner.static_imports.get(name, [])):
        return _MEDIA_TYPES.get(name)
    return None


def _conditions(node, owner, constants, composed):
    selected = list(_annotations(node, owner, MAPPING_NAMES | set(composed)))
    selected = [(name, annotation) for name, annotation in selected
                if name in MAPPING_NAMES or any(k in MAPPING_NAMES for k, _, _ in composed[name][0])]
    if len(selected) > 1 or selected and selected[0][0] not in MAPPING_NAMES:
        return None
    result = {key: [] for key in CONDITION_FIELDS}
    if not selected:
        return result
    _, annotation = selected[0]
    attributes = _attributes(annotation, owner)
    for key in CONDITION_FIELDS:
        if key not in attributes:
            continue
        for node in _values(attributes[key]):
            value = constants.value(node, owner.source, owner)
            if value is None and key in {"consumes", "produces"}:
                value = _media_constant(_text(node, owner.source), owner)
            if not value or not value.strip():
                return None
            if key == "headers" and re.match(r"^!?(?:accept|content-type)(?:!?=|$)", value, re.I):
                # Spring treats these media headers specially. Do not assume a
                # normal header predicate if they cannot be modeled here.
                return None
            result[key].append(value)
    return result


def _java_type(raw, owner, classes):
    def qualify(match):
        name = match.group()
        if "." in name:
            return name
        if name in owner.imports:
            return owner.imports[name]
        clazz = _resolve_class(classes, owner, name)
        if clazz is not None:
            return ".".join(filter(None, (clazz.package, clazz.qualified_name)))
        if name in JAVA_LANG:
            return "java.lang." + name
        if name == "Optional" and "java.util" in owner.wildcard_imports:
            return "java.util.Optional"
        return name

    return re.sub(r"\s+", "", re.sub(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*",
                                      qualify, raw))


def _bindings(method, owner, classes, constants):
    result = []
    problems = []
    parameters = method.node.child_by_field_name("parameters")
    for param in parameters.named_children if parameters else []:
        for annotation_name, node in _annotations(param, owner, {"PathVariable", "RequestParam"}):
            loc = "path" if annotation_name == "PathVariable" else "query"
            args = _attributes(node, owner)
            aliases = [args[key] for key in ("name", "value") if key in args]
            names = [constants.value(value, owner.source, owner) for value in aliases]
            if aliases and (None in names or len(set(names)) != 1 or not names[0]):
                problems.append((node, "binding_name_unresolved"))
                continue
            java_name = _text(param.child_by_field_name("name"), owner.source)
            type_name = _java_type(_text(param.child_by_field_name("type"), owner.source), owner, classes)
            if not java_name or not type_name or type_name.split("<")[0] in {"Map", "java.util.Map", "MultiValueMap",
                                                                           "org.springframework.util.MultiValueMap"}:
                problems.append((node, "binding_type_unsupported"))
                continue
            required = True
            if "required" in args:
                flag = _text(args["required"], owner.source)
                required = {"true": True, "false": False}.get(flag)
            if type_name.startswith("java.util.Optional<"):
                required = False
            if loc == "query" and "defaultValue" in args:
                required = False if args["defaultValue"].type == "string_literal" else None
            if required is None:
                problems.append((node, "binding_required_unresolved"))
            reason = None if aliases else "implicit_parameter_name"
            result.append(({"location": loc, "name": names[0] if aliases else java_name,
                            "java_name": java_name, "java_type": type_name,
                            "required": required}, node, reason))
    return result, problems


def extract_declaration(module, controller, method_owner, method, api_owner, api_method,
                        verb, expression, base, child, type_owners, classes, constants, composed, *, generated=None):
    """Keep legacy collection independent of stricter deployment evidence."""
    source = [(method_owner.file, method.node.start_point.row + 1)]
    if generated is not None:
        source.extend(generated.source)
    if api_owner is not method_owner or api_method is not method:
        source.append((api_owner.file, api_method.node.start_point.row + 1))
    if controller is not method_owner:
        source.append((controller.file, controller.line))
    if len(type_owners) != 1 or expression is None or verb is None:
        return [(None, source, [], "mapping_expression_unresolved")]
    type_owner = type_owners[0]
    if type_owner is not controller:
        source.append((type_owner.file, type_owner.line))
    inherited = _conditions(type_owner.node, type_owner, constants, composed)
    local = generated.conditions if generated is not None else _conditions(api_method.node, api_owner, constants, composed)
    if inherited is None or local is None:
        return [(None, source, [], "mapping_conditions_unresolved")]
    if (type_owner is controller and controller.superclass and
            not any(name in MAPPING_NAMES or name in composed for name, _, _ in controller.annotations)):
        parent = _resolve_class(classes, controller, controller.superclass)
        if parent is not None and any(name in MAPPING_NAMES or name in composed for name, _, _ in parent.annotations):
            source.append((parent.file, parent.line))
            return [(None, source, [], "mapping_inheritance_unsupported")]
    conditions = {
        key: sorted(set((local[key] or inherited[key]) if key in {"consumes", "produces"}
                        else [*inherited[key], *local[key]]))
        for key in CONDITION_FIELDS
    }
    activation = {}
    for name, node in _annotations(controller.node, controller, {"Profile"}):
        args = _attributes(node, controller)
        profiles = [constants.value(v, controller.source, controller)
                    for v in _values(args["value"])] if "value" in args else []
        if profiles and all(p and re.fullmatch(r"!?[A-Za-z0-9_.-]+", p) for p in profiles):
            activation["profiles"] = profiles
        else:
            activation["unsupported"] = True
        source.append((controller.file, node.start_point.row + 1))
    if any(name.startswith("Conditional") for name, _, _ in controller.annotations) or any(
            name == "Profile" or name.startswith("Conditional") for name, _, _ in method.annotations):
        activation["unsupported"] = True

    handler_type = ".".join(filter(None, (controller.package, controller.qualified_name)))
    signature = ",".join(_java_type(raw, method_owner, classes) for _, raw, _ in method.params)
    handler = f"{handler_type}#{method.name}({signature})"
    bindings, problems = _bindings(api_method, api_owner, classes, constants)
    binding_facts = [(binding, api_owner.file, node.start_point.row + 1, reason)
                     for binding, node, reason in bindings]
    binding_facts += [(None, api_owner.file, node.start_point.row + 1, reason)
                      for node, reason in problems]
    # RequestMapping combines method restrictions by union. The legacy
    # projector keeps its original behavior, including its wildcard rows.
    type_mappings = list(_annotations(type_owner.node, type_owner, {"RequestMapping"}))
    verbs = [verb]
    if type_mappings and (argument := _attributes(type_mappings[0][1], type_owner).get("method")) is not None:
        type_verbs = [_text(value, type_owner.source).rsplit(".", 1)[-1] for value in _values(argument)]
        if any(value not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"}
               for value in type_verbs):
            return [(None, source, [], "mapping_method_unresolved")]
        verbs = list(dict.fromkeys([*type_verbs, *([verb] if verb != "*" else [])]))

    return [({"module": module, "handler": handler, "method": method_name,
              "path_expression": expression, "path_parts": [base, child],
              "conditions": conditions, "activation": activation}, source, binding_facts, None)
            for method_name in verbs]


def pinned_identity(snapshot, build=None):
    """(build identity, mismatch): the pinned build, completed from the snapshot; unpinned when it names another commit."""
    location = urlsplit(snapshot.url)
    host = (location.hostname or "unknown") + (f":{location.port}" if location.port else "")
    # a pinned build may leave out what the snapshot already says (ci_scan.py drops repository_id)
    identity = {"repository_id": f"{host}/{snapshot.repo.lower()}", "commit": snapshot.commit,
                "module": snapshot.scan_root or ".", "build_id": None, "artifact_sha256": None,
                **{key: value for key, value in (build or {}).items() if value is not None or key in {"build_id", "artifact_sha256"}}}
    if identity["commit"] != snapshot.commit:
        # a build pinned to another commit does not describe this source: keep the source evidence, unpinned
        return {"repository_id": identity.get("repository_id") or f"{host}/{snapshot.repo.lower()}",
                "commit": snapshot.commit, "module": snapshot.scan_root or ".", "build_id": None,
                "artifact_sha256": None}, True
    return identity, False


def source_hashes(snapshot):
    """SHA-256 of each scanned source file. Evidence files (CI artifact, committed reports) are inputs about the
    source, not source: a report cannot contain its own hash, so it stays out of the manifest."""
    return {path: sha256(value.encode("utf-8")).hexdigest() for path, value in snapshot.files.items()
            if not path.startswith(".sade-ci/") and PurePosixPath(path).name not in EVIDENCE_FILES}


def build_code_artifact(snapshot, scan_id, analysis, build=None):
    identity, mismatch = pinned_identity(snapshot, build)
    if mismatch:
        build = None
    hashes = source_hashes(snapshot)
    evidence, definitions, reasons = {}, {}, {"build_commit_mismatch"} if mismatch else set()
    if build is not None and identity["module"] != "." and not any(
            path.startswith(identity["module"] + "/") for path in hashes):
        reasons.add("module_source_missing")
    # API_INVALID: an API the contract rejects was left out of the Inventory (artifact_builder, a switch on)
    if snapshot.issues or any(issue["code"] in {"JAVA_PARSE", "DUPLICATE_TYPE", "API_MAPPING_AMBIGUOUS",
                                               "APPLICATION_SCAN_UNRESOLVED", "API_INVALID"}
                              for issue in analysis.inventory_issues):
        reasons.add("source_partial")

    def ref(file, line, reason=None, state="confirmed"):
        eid = "source:" + canonical_sha256([file, line, reason])
        evidence.setdefault(eid, {"id": eid, "kind": "source", "ref": file, "sha256": hashes[file],
                                  "locator": {"file": file, "line": line},
                                  "state": state, "reason": reason})
        return eid

    for module, declaration, locations, bindings, reason in analysis.code_declarations:
        if build is not None and module != identity["module"]:
            continue
        refs = [ref(file, line, reason, "unresolved" if reason else "confirmed") for file, line in locations]
        if reason:
            reasons.add(reason)
            continue
        try:
            aid = definition_id(identity["repository_id"], declaration["module"], declaration["handler"],
                                declaration["method"], declaration["path_expression"], declaration["conditions"])
        except ValueError:          # a declaration this contract cannot identify: skip it, keep the others
            reasons.add("definition_identity_invalid")
            continue
        row = definitions.setdefault(aid, {**declaration, "api_definition_id": aid,
                                           "request_bindings": [], "evidence_ids": []})
        for binding, file, line, why in bindings:
            eid = ref(file, line, why, "candidate" if binding and why else "unresolved" if why else "confirmed")
            if why:
                reasons.add(why)
            if binding:
                item = {**binding, "evidence_ids": [eid]}
                if item not in row["request_bindings"]:
                    row["request_bindings"].append(item)
            else:
                refs.append(eid)
        row["evidence_ids"] = list(dict.fromkeys([*row["evidence_ids"], *refs]))
    payload = {"build": identity, "engine_version": ENGINE_VERSION,
               "source_manifest_sha256": canonical_sha256(hashes),
               "status": "partial" if reasons else "complete", "reasons": sorted(reasons),
               "definitions": sorted(definitions.values(), key=lambda row: row["api_definition_id"]),
               "evidence": sorted(evidence.values(), key=lambda row: row["id"])}
    result = {"schema_version": SCHEMA_VERSION, "kind": "code_artifact", "payload": payload}
    artifact_id = canonical_sha256(result)
    payload.update(artifact_id=artifact_id, scan_id=scan_id)
    return result
