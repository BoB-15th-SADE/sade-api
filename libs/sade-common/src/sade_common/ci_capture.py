"""Package successful Java or Kotlin compiler captures and approved dependency bytes."""
from hashlib import sha256
from io import BytesIO
import json
import re
from zipfile import BadZipFile, ZipFile

from sade_common.ci_symbols import MAX_ATTACHMENT_BYTES, MODULE_SOURCE_SCOPE, SYMBOL_VERSION, _hash, source_path
from sade_common.code_evidence import SCHEMA_VERSION


def _provided(approved, ref, digest):
    data = approved.get(ref) if isinstance(ref, str) else None
    return data if isinstance(data, bytes) and sha256(data).hexdigest() == digest else None


def package_compiler_capture(*, build, toolchain, source_manifest_sha256, approved_sources, raw_report,
                             resolved_gavs, approved_dependencies, approved_attachments, symbol_ref,
                             source_manifest_scope=None):
    """Consume explicitly supplied inputs after a successful customer build.

    Dependencies come from the actual resolution record, alongside the
    approved subset of immutable artifacts. No classpath search, URL lookup,
    JAR extraction, or customer-project build happens in this function.
    """
    module = build["module"]
    dependencies, attachments, class_owners = [], [], {}
    for dependency in approved_dependencies:
        gav = dependency["gav"]
        if gav not in resolved_gavs:
            continue
        binary = _provided(approved_attachments, dependency.get("binary_ref"), dependency.get("binary_sha256"))
        sources = _provided(approved_attachments, dependency.get("sources_ref"), dependency.get("sources_sha256"))
        if binary is not None:
            try:
                with ZipFile(BytesIO(binary)) as jar:
                    names = jar.namelist()
                # Duplicate entries or a multi-release class cannot be bound
                # from this simple JAR index without JVM release provenance.
                if any(name.startswith("META-INF/versions/") for name in names) or len(names) != len(set(names)):
                    binary = None
            except BadZipFile:
                binary = None
        selected_digest = dependency.get("binary_sha256")
        # The resolved digest may be attested without sending the binary.
        # External javac symbols still need a locally verified class owner.
        binary_sha256 = selected_digest if (binary is not None or dependency.get("binary_ref") is None
                                            and _hash(selected_digest)) else None
        entry = {"gav": gav, "binary_sha256": binary_sha256,
                 "binary_ref": dependency.get("binary_ref") if binary is not None else None,
                 "sources_sha256": dependency.get("sources_sha256") if sources is not None else None,
                 "sources_ref": dependency.get("sources_ref") if sources is not None else None}
        dependencies.append(entry)
        for kind, prefix in (("jvm_binary", "binary"), ("dependency_sources", "sources")):
            if ref := entry[f"{prefix}_ref"]:
                row = {"kind": kind, "module": module, "gav": gav, "ref": ref,
                       "sha256": entry[f"{prefix}_sha256"], "coverage": "complete"}
                if prefix == "sources" and "sources_format" in dependency:
                    row["format"] = dependency["sources_format"]
                attachments.append(row)
        if binary is not None:
            for name in names:
                if name.endswith(".class") and not name.startswith("META-INF/"):
                    owner = name.removesuffix(".class").replace("/", ".")
                    class_owners.setdefault(owner, []).append(entry)

    payload = {"build": build, "toolchain": toolchain, "coverage": "partial",
               "modules": [{"module": module, "source_manifest_sha256": source_manifest_sha256,
                            **({"source_manifest_scope": source_manifest_scope} if source_manifest_scope else {}),
                            "dependencies": dependencies,
                            "dependency_coverage": "complete" if len(resolved_gavs) == len(dependencies)
                            and all(d["binary_sha256"] for d in dependencies) else "partial"}],
               "attachments": attachments}
    manifest = {"schema_version": SCHEMA_VERSION, "kind": "ci_input", "payload": payload}
    if not isinstance(raw_report, bytes) or len(raw_report) > MAX_ATTACHMENT_BYTES:
        return manifest, None
    try:
        rows = raw_report.decode("utf-8").splitlines()
    except UnicodeDecodeError:
        return manifest, None
    header = rows[0] if rows else None
    scoped_java = header == "sade-javac-symbols-v2"
    language = {"sade-javac-symbols-v1": "java", "sade-javac-symbols-v2": "java",
                "sade-kotlin-symbols-v1": "kotlin", "sade-kotlin-symbols-v2": "kotlin"}.get(header)
    if language is None or language == "java" and scoped_java != (source_manifest_scope == MODULE_SOURCE_SCOPE):
        return manifest, None
    compiled, records, type_records, partial = {}, [], [], False
    for raw in rows[1:]:
        if not raw:
            continue
        fields = raw.split("\t")
        if len(fields) == 3 and fields[0] == "F":
            file, digest = fields[1:]
            provenance = approved_sources.get(file)
            if (source_path(file) and file.endswith(".kt") == (language == "kotlin")
                    and provenance and digest == provenance["source_sha256"]):
                compiled[file] = provenance
                continue
        elif (len(fields) == 9 and fields[0] == "C") or (scoped_java and len(fields) == 6 and fields[0] == "O"):
            records.append(fields[1:])
            continue
        elif header == "sade-kotlin-symbols-v2" and len(fields) == 7 and fields[0] == "T":
            type_records.append(fields[1:])
            continue
        partial = True

    calls, observed_calls = [], []
    for file, line, column, digest, *target in records:
        provenance = compiled.get(file)
        if (not provenance or provenance["source_sha256"] != digest or not line.isascii()
                or not column.isascii() or not line.isdigit() or not column.isdigit()
                or len(line) > 9 or len(column) > 9 or min(int(line), int(column)) < 1):
            partial = True
            continue
        location = {"file": file, "line": int(line), "column": int(column), **provenance}
        if len(target) == 1:
            observed_calls.append({**location, "method": target[0]})
            continue
        receiver, owner, signature, origin = target
        declaration = {"owner": owner, "signature": signature, "module": None, "dependency": None}
        if origin == "module":
            declaration["module"] = module
        elif origin.startswith("sha256:") and len(selected_jars := [d for d in class_owners.get(owner, ())
                if d["binary_sha256"] == origin.removeprefix("sha256:")]) == 1:
            selected = selected_jars[0]
            declaration["dependency"] = {key: selected[key] for key in ("gav", "binary_sha256")}
        else:
            partial = True
            continue
        calls.append({**location, "receiver_type": receiver, "declaration": declaration})

    inferred_types = []
    for file, line, column, digest, name, type_name in type_records:
        provenance = compiled.get(file)
        if (not provenance or provenance["source_sha256"] != digest or not line.isascii()
                or not column.isascii() or not line.isdigit() or not column.isdigit()
                or len(line) > 9 or len(column) > 9 or min(int(line), int(column)) < 1
                or not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", name)
                or not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9.$]*", type_name)):
            partial = True
            continue
        inferred_types.append({"file": file, "line": int(line), "column": int(column),
                               **provenance, "name": name, "type": type_name})

    uncovered = sorted(file for file in approved_sources if file.endswith(".kt") == (language == "kotlin")
                       and file not in compiled)
    has_lombok = any(d.get("gav", "").startswith("org.projectlombok:lombok:") for d in dependencies)
    coverage = "complete" if not partial and not uncovered else "partial"
    document = {"schema_version": SYMBOL_VERSION, "build": build, "module": module,
                "language": language,
                "source_manifest_sha256": source_manifest_sha256,
                **({"source_manifest_scope": source_manifest_scope} if source_manifest_scope else {}),
                "coverage": coverage, "compiled_files": compiled, "calls": calls,
                **({"inferred_types": inferred_types} if header == "sade-kotlin-symbols-v2" else {}),
                **({"observed_calls": observed_calls} if scoped_java else {}),
                **({"uncovered_sources": uncovered} if uncovered else {}),
                **({"lombok": True} if has_lombok else {})}
    data = (json.dumps(document, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n").encode()
    if len(data) > MAX_ATTACHMENT_BYTES:
        return manifest, None
    payload["coverage"] = coverage
    attachments.append({"kind": "compiler_symbols", "module": module, "ref": symbol_ref,
                        "language": language,
                        "sha256": sha256(data).hexdigest(), "coverage": coverage})
    return manifest, data
