"""Join approved CI symbols and library declarations without changing legacy scan output."""
from collections import Counter, defaultdict
from hashlib import sha1, sha256
import re
from typing import NamedTuple

from sade_common.ci_symbols import (
    MODULE_SOURCE_SCOPE, module_source_manifest, module_source_path, verify_compiler_symbols,
)
from sade_common.code_evidence import definition_id
from sade_common.spring_path_resolution import canonical_sha256
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan.ci_inputs import CompilerInput
from sade_code_worker.scan.spring_boot.code_declarations import _java_type, extract_declaration
from sade_code_worker.scan.spring_boot.http_client import _restclient_call
from sade_code_worker.scan.spring_boot.java_mapping import (
    JavaSymbols, _children, _parse_classes, _text, _walk, controller_mappings,
)
from sade_code_worker.scan.spring_boot.library_input import (
    LibraryInputError, binary_members, ci_module, library_snapshot,
)


ENRICHMENT_VERSION = "spring-ci-library-v1"
DEPENDENCY_KEYS = ("gav", "binary_sha256", "sources_sha256")


class Library(NamedTuple):
    dependency: dict
    classes: dict
    owners: dict
    binary_owners: set | None
    constants: JavaSymbols


def _methods(classes):
    for owner in classes.values():
        for overloads in owner.methods.values():
            for method in overloads:
                yield owner, method


def _owner(clazz):
    return ".".join(filter(None, (clazz.package, clazz.qualified_name)))


def _method_location(owner, method):
    return owner.file, method.node.start_point.row + 1


def _source_callsite(owner, node, name, snapshot):
    """Locate a source call on its original line."""
    line = node.start_point.row + 1
    if owner.language != "kotlin":
        return line, node.start_point.column + 1
    original = snapshot.files[owner.file].encode("utf-8").splitlines()
    if line > len(original) or not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", name):
        return None
    pattern = rb"(?<![A-Za-z_0-9])(?:[A-Za-z_][A-Za-z_0-9]*\.)*" + name.encode() + rb"\s*\("
    matches = list(re.finditer(pattern, original[line - 1]))
    return (line, matches[0].start() + 1) if len(matches) == 1 else None


def _type_index(snapshot, methods, module):
    """Original-source anchors for Kotlin local declarations."""
    from sade_code_worker.scan.spring_boot.kotlin_native import child, walk, text
    anchors = {}
    conflicts = set()
    for owner, method in methods:
        if owner.language != "kotlin" or owner.file not in snapshot.files or (
                module != "." and not owner.file.startswith(module + "/")):
            continue
        body = child(method.node, "function_body")
        if body is None:
            continue
        raw = snapshot.files[owner.file].encode("utf-8")
        blob = snapshot.blob_shas.get(owner.file)
        hasher = sha256 if len(blob or snapshot.commit or "") == 64 else sha1
        computed = hasher(f"blob {len(raw)}\0".encode() + raw).hexdigest()
        if blob is not None and blob != computed:
            continue
        lines = raw.splitlines()
        provenance = {"source_sha256": sha256(raw).hexdigest(), "source_blob_hash": computed,
                      "language": "kotlin"}
        for declaration in walk(body):
            if declaration.type != "property_declaration":
                continue
            variable = child(declaration, "variable_declaration")
            name = text(child(variable, "identifier"), owner.source)
            line = declaration.start_point.row + 1
            if not name or line > len(lines):
                continue
            pattern = rb"\b(?:val|var)\s+(" + re.escape(name.encode()) + rb")\b"
            matches = list(re.finditer(pattern, lines[line - 1]))
            if len(matches) != 1:
                continue
            key = (owner.file, line, matches[0].start(1) + 1)
            if key in anchors:
                conflicts.add(key)
            anchors[key] = {**provenance, "name": name}
    for key in conflicts:
        del anchors[key]
    return anchors


def _callsite_index(snapshot, methods, module, *, scoped=False):
    anchors, callers, offsets, files = {}, {}, {}, {}
    conflicts = set()
    methods = list(methods)
    top_level_names = {method.name for owner, method in methods if owner.kind == "kotlin_file"}
    for owner, method in methods:
        if owner.file not in snapshot.files or owner.language not in {"java", "kotlin"}:
            continue
        if module != "." and not owner.file.startswith(module + "/"):
            continue
        if scoped and not module_source_path(owner.file, module):
            continue
        if owner.file not in files:
            data = snapshot.files[owner.file].encode("utf-8")
            blob = snapshot.blob_shas.get(owner.file)
            hasher = sha256 if len(blob or snapshot.commit or "") == 64 else sha1
            computed = hasher(f"blob {len(data)}\0".encode() + data).hexdigest()
            files[owner.file] = (None if blob is not None and blob != computed else
                                 {"source_sha256": sha256(data).hexdigest(), "source_blob_hash": computed})
        provenance = files[owner.file]
        body = method.node.child_by_field_name("body")
        if owner.language == "kotlin":
            from sade_code_worker.scan.spring_boot.kotlin_native import child as kotlin_child
            body = kotlin_child(method.node, "function_body")
        if provenance is None or body is None:
            continue
        if owner.language == "kotlin":
            from sade_code_worker.scan.spring_boot.kotlin_native import calls as kotlin_calls
            native_calls = [call for call in kotlin_calls(body, owner.source)
                            if call.receiver is not None or call.name in top_level_names]
            by_line_name = defaultdict(list)
            for call in native_calls:
                by_line_name[(call.site_line, call.name)].append(call)
            for call in native_calls:
                original = snapshot.files[owner.file].encode("utf-8").splitlines()
                if call.site_line > len(original):
                    continue
                pattern = rb"(?<![A-Za-z_0-9])(?:[A-Za-z_][A-Za-z_0-9]*\.)*" + re.escape(
                    call.name.encode()) + rb"\s*\("
                matches = list(re.finditer(pattern, original[call.site_line - 1]))
                peers = by_line_name[(call.site_line, call.name)]
                position = ((call.site_line, matches[peers.index(call)].start() + 1)
                            if len(matches) == len(peers) else None)
                if position is None:
                    continue
                key = (owner.file, *position)
                if key in anchors:
                    conflicts.add(key)
                anchors[key] = {**provenance, "method": call.name, "language": "kotlin"}
                callers[key] = _method_location(owner, method)
                offsets[key] = call.site_byte
            continue
        for node in _walk(body):
            if node.type != "method_invocation" or node.child_by_field_name("object") is None:
                continue
            name_node = node.child_by_field_name("name")
            if name_node is None:
                continue
            name = _text(name_node, owner.source)
            position = _source_callsite(
                owner, name_node if scoped and owner.language == "java" else node, name, snapshot
            )
            if position is None:
                continue
            key = (owner.file, *position)
            if key in anchors:
                conflicts.add(key)
            anchors[key] = {**provenance, "method": name, "language": owner.language}
            callers[key] = _method_location(owner, method)
            offsets[key] = node.start_byte
    for key in conflicts:
        del anchors[key], callers[key], offsets[key]
    return anchors, callers, offsets


def _type_references(method, owner, classes):
    yield "response", None, _java_type(method.returns, owner, classes)
    for name, raw, annotations in method.params:
        if any(kind == "RequestBody" for kind, _, _ in annotations):
            yield "request", name, _java_type(raw, owner, classes)


def _instance_fields(clazz, classes):
    body = clazz.node.child_by_field_name("body")
    if clazz.record_fields:
        parameters = clazz.node.child_by_field_name("parameters")
        for node in parameters.named_children:
            name = _text(node.child_by_field_name("name"), clazz.source)
            declared = _text(node.child_by_field_name("type"), clazz.source)
            if name and declared:
                yield name, _java_type(declared, clazz, classes), node.start_point.row + 1
    elif body is not None:
        for field in _children(body, "field_declaration"):
            modifiers = next(iter(_children(field, "modifiers")), None)
            if modifiers is not None and any(child.type == "static" for child in modifiers.children):
                continue
            raw = _text(field.child_by_field_name("type"), clazz.source)
            for variable in _children(field, "variable_declarator"):
                name = _text(variable.child_by_field_name("name"), clazz.source)
                if name and raw:
                    yield name, _java_type(raw, clazz, classes), variable.start_point.row + 1


def _load_libraries(module, dependencies, attachments, approved):
    libraries = {}
    reasons = set()
    duplicates = Counter(row.get("gav") for row in dependencies if isinstance(row, dict)
                         and isinstance(row.get("gav"), str))
    for dep in dependencies:
        if not isinstance(dep, dict) or not isinstance(dep.get("gav"), str) or duplicates[dep["gav"]] != 1:
            reasons.add("unsupported_dependency_manifest")
            continue
        try:
            files, binary_owners = library_snapshot(dep, attachments, approved, module)
        except LibraryInputError as error:
            reasons.add(str(error))
            continue
        classes, issues = _parse_classes(SourceSnapshot("dependency", "https://invalid.example/dependency", None, None, files))
        if issues:
            reasons.add("dependency_source_parse_incomplete")
            continue
        # Source-only attachments prove declarations. When the selected binary
        # is supplied, also require a same-name class entry. Nested layouts
        # stay outside this source declaration contract.
        owners = {_owner(clazz): clazz for clazz in classes.values()
                  if (binary_owners is None or _owner(clazz) in binary_owners) and "." not in clazz.qualified_name
                  and clazz.file == "dependency/src/main/java/" + _owner(clazz).replace(".", "/") + ".java"}
        if not owners:
            reasons.add("dependency_source_types_unmatched")
            continue
        if dep.get("binary_sha256") is None:
            reasons.add("dependency_binary_digest_missing")
        libraries[dep["gav"]] = Library(dep, classes, owners, binary_owners, JavaSymbols(classes))
    return libraries, reasons


def pinned_library_classes(snapshot, build, ci_input, approved_attachments):
    """Parse only dependency sources backed by the selected build and supplied binary bytes."""
    if ci_input is None:
        return {}
    from sade_code_worker.scan.spring_boot.code_declarations import pinned_identity, source_hashes

    identity, mismatch = pinned_identity(snapshot, build)
    if mismatch:
        return {}
    hashes = source_hashes(snapshot)
    artifact = {"payload": {"build": identity,
                            "source_manifest_sha256": canonical_sha256(hashes)}}
    try:
        module_record, attachments = ci_module(
            artifact, ci_input, module_manifest=module_source_manifest(hashes, identity["module"])
        )
    except LibraryInputError:
        return {}
    # A coordinate or an attested digest alone does not prove which bytecode was scanned.
    selected = [dep for dep in module_record["dependencies"] if isinstance(dep, dict)
                and dep.get("binary_sha256") and dep.get("binary_ref") and dep.get("sources_ref")]
    libraries, _ = _load_libraries(identity["module"], selected, attachments, approved_attachments or {})
    result = {}
    for library in libraries.values():
        if library.binary_owners is None:
            continue
        try:
            members = binary_members(approved_attachments[library.dependency["binary_ref"]])
        except (KeyError, LibraryInputError):
            continue
        dependency = {key: library.dependency[key] for key in DEPENDENCY_KEYS}
        coordinates = dependency["gav"].split(":")
        if any(part in {".", ".."} for part in coordinates):
            continue
        module = "dependency/" + "/".join(coordinates) + "/" + dependency["binary_sha256"]
        for clazz in library.classes.values():
            owner = _owner(clazz)
            if owner not in library.binary_owners:
                continue
            clazz.module = module
            clazz.file = clazz.file.replace("dependency/src/main/java/", module + "/src/main/java/", 1)
            clazz.dependency = dependency
            clazz.binary_methods = members.get(owner, set())
            result[(module, owner)] = clazz
    return result


def _enrich_module(snapshot, analysis, artifact, identity, hashes, capture, evidence):
    code = artifact["payload"]
    module = identity["module"]
    context = {**artifact, "payload": {"build": identity, "source_manifest_sha256": code["source_manifest_sha256"]}}
    module_manifest = module_source_manifest(hashes, module)
    ci_input, approved = capture.manifest, capture.attachments
    try:
        module_record, attachments = ci_module(context, ci_input, module_manifest=module_manifest)
    except LibraryInputError as error:
        return {"status": "ignored", "reasons": [str(error)], "symbols": []}, {}
    scoped = module_record.get("source_manifest_scope") == MODULE_SOURCE_SCOPE
    all_methods = [(owner, method) for owner, method in _methods(analysis.classes)
                   if owner.file in snapshot.files and
                   (module_source_path(owner.file, module) if scoped else
                    module == "." or owner.file.startswith(module + "/"))]
    methods = defaultdict(list)
    for owner, method in all_methods:
        methods[_method_location(owner, method)].append((owner, method))
    anchors, callers, _ = _callsite_index(snapshot, all_methods, module, scoped=scoped)
    compiler = verify_compiler_symbols(context, ci_input, approved, anchors, module_manifest=module_manifest)
    libraries, reasons = _load_libraries(module, module_record["dependencies"], attachments, approved)
    dtos = {}

    def evidence_ref(ref, digest, locator, state="confirmed", reason=None):
        eid = "ci:" + canonical_sha256([ref, digest, locator, state, reason])
        evidence.setdefault(eid, {"id": eid, "kind": "ci_artifact", "ref": ref, "sha256": digest,
                                  "locator": locator, "state": state, "reason": reason})
        return eid

    def source_ref(library, file, line, state="confirmed", reason=None):
        dep = library.dependency
        return evidence_ref(dep["sources_ref"], dep["sources_sha256"],
                            {"file": file.removeprefix("dependency/src/main/java/"), "line": line},
                            state, reason)

    def binary_ref(library, owner):
        if library.binary_owners is None:
            return []
        dep = library.dependency
        return [evidence_ref(dep["binary_ref"], dep["binary_sha256"], {"owner": owner})]

    def dto(library, type_name):
        clazz = library.owners.get(type_name)
        if clazz is None or clazz.kind not in {"class_declaration", "record_declaration"}:
            return None
        dep = {key: library.dependency.get(key) for key in DEPENDENCY_KEYS}
        dto_id = "dt1:" + canonical_sha256([dep, type_name])
        if dto_id not in dtos:
            dtos[dto_id] = {"dto_id": dto_id, "java_type": type_name, "dependency": dep,
                            "evidence_ids": [source_ref(library, clazz.file, clazz.line), *binary_ref(library, type_name)],
                            "fields": [{"name": name, "java_type": typ,
                                        "evidence_ids": [source_ref(library, clazz.file, line)]}
                                       for name, typ, line in _instance_fields(clazz, library.classes)]}
        return dto_id

    def dto_links(method, owner, match, classes):
        result = []
        for direction, parameter, name in _type_references(method, owner, classes):
            if (lib := match(name)) and (dto_id := dto(lib, name)):
                result.append({"direction": direction, "parameter": parameter, "dto_id": dto_id})
        return result

    local_owners = {_owner(clazz) for clazz in analysis.classes.values()
                    if not clazz.dependency and (module == "." or clazz.module == module)}

    def exact_library(type_name):
        if type_name in local_owners:
            return None
        matches = [lib for lib in libraries.values()
                   if type_name in (lib.binary_owners if lib.binary_owners is not None else lib.owners)]
        return matches[0] if len(matches) == 1 else None

    endpoint_methods = {}
    api_dtos = []
    for definition in code["definitions"]:
        aid = definition["api_definition_id"]
        name = definition["handler"].split("#", 1)[-1].partition("(")[0]
        for eid in definition["evidence_ids"]:
            loc = evidence[eid]["locator"]
            key = (loc.get("file"), loc.get("line"))
            available = methods.get(key, ())
            if len(available) != 1 or available[0][1].name != name:
                continue
            owner, method = available[0]
            endpoint_methods.setdefault(key, set()).add(aid)
            for link in dto_links(method, owner, exact_library, analysis.classes):
                row = {"api_definition_id": aid, **link, "evidence_ids": [eid]}
                if row not in api_dtos:
                    api_dtos.append(row)

    controllers = {}
    for library in libraries.values():
        for clazz in library.owners.values():
            if not any(name in {"RestController", "Controller"} for name, _, _ in clazz.annotations):
                continue
            mappings, issues = controller_mappings(clazz, library.classes, library.constants, {})
            if issues:
                reasons.add("library_controller_mapping_unresolved")
            for mapping in mappings:
                method_owner, method, api_owner, api_method, *parts = mapping
                rows = extract_declaration(module, clazz, method_owner, method, api_owner, api_method,
                                           *parts, library.classes, library.constants, {})
                for row, positions, bindings, reason in rows:
                    if row is None:
                        reasons.add(reason)
                        continue
                    aid = definition_id(code["build"]["repository_id"], module, row["handler"], row["method"],
                                        row["path_expression"], row["conditions"])
                    dep = {key: library.dependency.get(key) for key in DEPENDENCY_KEYS}
                    candidate_id = "lc1:" + canonical_sha256([dep, aid])
                    refs = [source_ref(library, file, line, "candidate", "runtime_registration_required")
                            for file, line in positions]
                    refs.extend(binary_ref(library, _owner(clazz)))
                    request_bindings = [{**item, "evidence_ids": [source_ref(
                        library, file, line, "candidate" if why else "confirmed", why)]}
                                        for item, file, line, why in bindings if item is not None]
                    controllers[candidate_id] = {
                        "candidate_id": candidate_id, "state": "candidate", "registration_required": True,
                        "dependency": dep, "definition": {**row, "api_definition_id": aid,
                                                           "request_bindings": request_bindings,
                                                           "evidence_ids": list(dict.fromkeys(refs))},
                        "dto_bindings": dto_links(api_method, api_owner,
                                                  lambda name: library if name in library.owners else None,
                                                  library.classes),
                    }

    compiler_refs = {ref: sha256(approved[ref]).hexdigest()
                     for ref in {symbol["artifact_ref"] for symbol in compiler["symbols"]}}
    outbound = {}
    for symbol in compiler["symbols"]:
        loc = {key: symbol[key] for key in ("file", "line", "column")}
        eid = evidence_ref(symbol["artifact_ref"], compiler_refs[symbol["artifact_ref"]], loc)
        symbol["evidence_ids"] = [eid]
        key = (symbol["file"], symbol["line"], symbol["column"])
        symbol["caller_api_definition_ids"] = sorted(endpoint_methods.get(callers[key], ()))
        declaration = symbol["declaration"]
        if declaration.get("dependency") is None:
            continue
        dependency = declaration["dependency"]
        library = libraries.get(dependency["gav"])
        owner = library.owners.get(declaration["owner"]) if library else None
        if owner is None or library.dependency.get("binary_sha256") != dependency["binary_sha256"]:
            reasons.add("selected_declaration_source_unavailable")
            continue
        name = declaration["signature"].partition("(")[0]
        selected = [method for method in owner.methods.get(name, [])
                    if _signature(method, owner, library.classes) == declaration["signature"]]
        if len(selected) != 1:
            reasons.add("selected_declaration_source_unmatched")
            continue
        cache_key = (dependency["gav"], _owner(owner), declaration["signature"])
        if cache_key not in outbound:
            outbound[cache_key] = _http_composition(library, owner, selected[0], dto, source_ref, binary_ref)
        symbol["declared_http"] = outbound[cache_key]

    return compiler, {
        "dependencies": [{key: library.dependency.get(key) for key in DEPENDENCY_KEYS}
                         for _, library in sorted(libraries.items())],
        "dependency_reasons": sorted(reasons), "api_dto_bindings": api_dtos,
        "dto_declarations": sorted(dtos.values(), key=lambda row: row["dto_id"]),
        "library_controller_candidates": sorted(controllers.values(), key=lambda row: row["candidate_id"]),
    }


def enrich_code_artifact(snapshot: SourceSnapshot, analysis, artifact: dict, compiler_inputs: tuple[CompilerInput, ...]):
    if not compiler_inputs:
        return
    from sade_code_worker.scan.spring_boot.code_declarations import pinned_identity, source_hashes

    code = artifact["payload"]
    evidence = {row["id"]: row for row in code["evidence"]}
    hashes = source_hashes(snapshot)
    modules, compilers = [], []
    merged = defaultdict(dict)
    for capture in compiler_inputs:
        checked = capture.verification_snapshot(snapshot)
        identity, mismatch = pinned_identity(checked, capture.build)
        if mismatch:
            compiler, details = {"status": "ignored", "reasons": ["source_mismatch"], "symbols": []}, {}
        else:
            compiler, details = _enrich_module(checked, analysis, artifact, identity, hashes, capture, evidence)
        compilers.append(compiler)
        modules.append({"module": identity["module"], "build": identity, "reused": capture.reused,
                        "compiler": {"status": compiler["status"], "reasons": compiler["reasons"],
                                     "verified_call_count": len(compiler["symbols"]),
                                     "unbound_call_count": compiler.get("unbound_call_count", 0)}})
        for name, rows in details.items():
            for row in rows:
                merged[name].setdefault(canonical_sha256(row), row)

    compiler = compilers[0]
    if len(compilers) > 1:
        symbols = [symbol for row in compilers for symbol in row["symbols"]]
        statuses = {row["status"] for row in compilers}
        unbound = sum(row.get("unbound_call_count", 0) for row in compilers)
        compiler = {"status": "accepted" if statuses == {"accepted"} else "partial" if symbols else "ignored",
                    "reasons": sorted({reason for row in compilers for reason in row["reasons"]}),
                    "symbols": symbols, **({"unbound_call_count": unbound} if unbound else {})}
    _write_enrichment(artifact, compiler, evidence.values(), modules=modules,
                      **{name: list(rows.values()) for name, rows in merged.items()})


def _write_enrichment(artifact, compiler, evidence, **details):
    code = artifact["payload"]
    code["ci_enrichment"] = {"schema_version": ENRICHMENT_VERSION, "compiler": compiler,
                             "dependencies": [], "dependency_reasons": [], "api_dto_bindings": [],
                             "dto_declarations": [], "library_controller_candidates": [], **details}
    code["engine_version"] += "+" + ENRICHMENT_VERSION
    code["evidence"] = sorted(evidence, key=lambda row: row["id"])
    code["artifact_id"] = canonical_sha256({**artifact, "payload": {key: value for key, value in code.items()
                                                                  if key not in {"scan_id", "artifact_id"}}})


def _signature(method, owner, classes):
    args = [_java_type(raw, owner, classes) for _, raw, _ in method.params]
    declared = _java_type(method.returns, owner, classes)
    return f"{method.name}({','.join(args)}):{declared}"


def _http_composition(library, owner, method, dto, source_ref, binary_ref):
    if owner.imports.get("RestClient") != "org.springframework.web.client.RestClient":
        return []
    body = method.node.child_by_field_name("body")
    invocations = [node for node in _walk(body) if node.type == "method_invocation"] if body else []
    result = []
    for uri in invocations:
        fact = _restclient_call(uri, owner, method, library.classes, library.constants)
        if fact is None:
            continue
        path = fact.address
        if not (fact.path_known and isinstance(path, str) and path.startswith("/") and not path.startswith("//")
                and not any(char in path for char in "?#\\")
                and not any(char.isspace() or ord(char) < 32 for char in path)):
            path = None
        refs = [source_ref(library, ref["file"], ref["line"]) for ref in fact.evidence]
        refs.extend(binary_ref(library, _owner(owner)))
        body_dto = None
        attach = [node for node in invocations if node.child_by_field_name("object") == uri
                  and _text(node.child_by_field_name("name"), owner.source) == "body"]
        if len(attach) == 1:
            arguments = attach[0].child_by_field_name("arguments")
            first = arguments.named_children[0] if arguments and len(arguments.named_children) == 1 else None
            if first is not None and first.type == "object_creation_expression":
                type_name = _java_type(_text(first.child_by_field_name("type"), owner.source), owner, library.classes)
                body_dto = dto(library, type_name)
                if body_dto:
                    refs.append(source_ref(library, owner.file, first.start_point.row + 1))
        result.append({"kind": "declared_http", "method": fact.method, "path": path,
                       "body_dto_id": body_dto, "destination": None,
                       "evidence_ids": list(dict.fromkeys(refs))})
    return result
