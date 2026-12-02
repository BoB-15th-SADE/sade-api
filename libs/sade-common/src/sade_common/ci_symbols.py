"""Verify opt-in Java and Kotlin CI symbols without accessing artifact storage."""
from hashlib import sha256
import json
import re

from sade_common.code_evidence import SCHEMA_VERSION, match_build
from sade_common.spring_path_resolution import canonical_sha256


SYMBOL_VERSION = "compiler-symbols-v1"
MODULE_SOURCE_SCOPE = "module-jvm-main-v1"
MAX_ATTACHMENT_BYTES = 4 * 1024 * 1024


def _hash(value, git=False):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}" if git else r"[a-f0-9]{64}", value)


def source_path(value):
    return (isinstance(value, str) and value.endswith((".java", ".kt")) and not re.search(r"[\\:\x00-\x1f]", value)
            and all(part not in {"", ".", ".."} for part in value.split("/")))


def module_source_path(path, module):
    prefix = "" if module == "." else module + "/"
    if not source_path(path) or not path.startswith(prefix):
        return False
    relative = path[len(prefix):]
    return (relative.startswith("src/main/java/")
            or relative.startswith("src/main/kotlin/") and path.endswith(".kt"))


def module_source_manifest(hashes, module):
    sources = {path: digest for path, digest in hashes.items() if module_source_path(path, module)}
    return canonical_sha256(sources) if sources else None


def matched_source_manifest(record, code, expected_module_manifest):
    scope = record.get("source_manifest_scope")
    if scope is None:
        expected = code.get("source_manifest_sha256")
    elif scope == MODULE_SOURCE_SCOPE:
        expected = expected_module_manifest
    else:
        return None
    return expected if _hash(expected) and expected == record.get("source_manifest_sha256") else None


def uses_module_source_manifest(ci_input, module):
    payload = ci_input.get("payload") if isinstance(ci_input, dict) else None
    modules = payload.get("modules") if isinstance(payload, dict) else None
    return isinstance(modules, list) and any(
        isinstance(record, dict) and record.get("module") == module
        and record.get("source_manifest_scope") == MODULE_SOURCE_SCOPE for record in modules
    )


def _text(value):
    return isinstance(value, str) and bool(value) and len(value) <= 2048 and not re.search(r"[\x00-\x1f]", value)


def verify_compiler_symbols(code_artifact, ci_input, approved_attachments, expected_sites, *,
                            module_manifest=None, expected_types=None):
    """Return only symbols anchored at known source calls in a matching build.

    expected_sites maps (repo-relative file, 1-based line, 1-based UTF-8
    byte column) to {source_sha256, source_blob_hash, method}. The worker
    supplies it from the same scan. The caller obtains approved bytes from
    its authorized store; refs are never fetched or interpreted as paths.
    """
    def result(status, reasons, symbols=(), unbound=0, types=()):
        return {"status": status, "reasons": sorted(set(reasons)), "symbols": list(symbols),
                "types": list(types),
                **({"unbound_call_count": unbound} if unbound else {})}

    if ci_input is None:
        return result("ignored", ["ci_input_missing"])
    if (not isinstance(ci_input, dict) or ci_input.get("schema_version") != SCHEMA_VERSION
            or ci_input.get("kind") != "ci_input" or not isinstance(ci_input.get("payload"), dict)
            or not isinstance(code_artifact, dict) or code_artifact.get("schema_version") != SCHEMA_VERSION
            or code_artifact.get("kind") != "code_artifact" or not isinstance(code_artifact.get("payload"), dict)):
        return result("ignored", ["unsupported_evidence"])
    code, ci = code_artifact["payload"], ci_input["payload"]
    a, b = code.get("build"), ci.get("build")
    if not isinstance(a, dict) or not isinstance(b, dict):
        return result("ignored", ["build_unverified"])
    match = match_build(a, b)
    if match != "matched":
        return result("ignored", [match])
    module = a["module"]
    modules = [m for m in ci.get("modules", []) if isinstance(m, dict) and m.get("module") == module] if isinstance(
        ci.get("modules"), list) else []
    if len(modules) != 1 or (manifest := matched_source_manifest(modules[0], code, module_manifest)) is None:
        return result("ignored", ["source_mismatch"])
    dependencies = modules[0].get("dependencies")
    if not isinstance(dependencies, list) or ci.get("coverage") not in ("complete", "partial"):
        return result("ignored", ["unsupported_evidence"])
    attachments = ci.get("attachments")
    if not isinstance(attachments, list):
        return result("ignored", ["unsupported_evidence"])
    attachments = [v for v in attachments if isinstance(v, dict) and v.get("module") == module
                   and v.get("kind") == "compiler_symbols"]
    if not attachments:
        return result("ignored", ["attachment_missing"])
    reasons = {"partial_capture"} if ci["coverage"] == "partial" else set()
    accepted, observed, accepted_types = {}, set(), {}
    conflicts = set()
    scoped = modules[0].get("source_manifest_scope") == MODULE_SOURCE_SCOPE

    def matching_origin(declaration):
        if not isinstance(declaration, dict) or not all(_text(declaration.get(k)) for k in ("owner", "signature")):
            return False
        origin, dependency = declaration.get("module"), declaration.get("dependency")
        if dependency is None:
            return origin == module
        if origin is not None or not isinstance(dependency, dict) or not _hash(dependency.get("binary_sha256")):
            return False
        matches = [d for d in dependencies if isinstance(d, dict) and
                   d.get("gav") == dependency.get("gav") and d.get("binary_sha256") == dependency["binary_sha256"]]
        return _text(dependency.get("gav")) and len(matches) == 1

    for attachment in attachments:
        ref, digest, coverage = (attachment.get(k) for k in ("ref", "sha256", "coverage"))
        if not _text(ref) or not _hash(digest) or coverage not in ("complete", "partial"):
            reasons.add("attachment_invalid")
            continue
        raw = approved_attachments.get(ref)
        if not isinstance(raw, bytes):
            reasons.add("attachment_missing")
            continue
        if len(raw) > MAX_ATTACHMENT_BYTES or sha256(raw).hexdigest() != digest:
            reasons.add("attachment_mismatch")
            continue
        try:
            evidence = json.loads(raw)
        except (ValueError, RecursionError):
            reasons.add("attachment_invalid")
            continue
        if (not isinstance(evidence, dict) or evidence.get("schema_version") != SYMBOL_VERSION
                or evidence.get("build") != b or evidence.get("module") != module
                or evidence.get("source_manifest_sha256") != manifest or evidence.get("coverage") != coverage
                or evidence.get("source_manifest_scope") != modules[0].get("source_manifest_scope")
                or not isinstance(evidence.get("compiled_files"), dict) or not isinstance(evidence.get("calls"), list)):
            reasons.add("attachment_mismatch")
            continue
        language = evidence.get("language", "java")
        if language not in {"java", "kotlin"}:
            reasons.add("attachment_invalid")
            continue
        scoped_java = scoped and language == "java"
        observations = evidence.get("observed_calls", [])
        if not isinstance(observations, list) or (scoped_java != ("observed_calls" in evidence)):
            reasons.add("attachment_mismatch")
            continue
        if coverage == "partial":
            uncovered = evidence.get("uncovered_sources")
            if isinstance(uncovered, list) and uncovered and not any(
                    r in reasons for r in ("attachment_invalid", "attachment_mismatch")):
                reasons.discard("partial_capture")
                reasons.add("incremental_build")
            else:
                reasons.add("partial_capture")
            if evidence.get("lombok") is True:
                reasons.add("lombok_project")
        inferred = evidence.get("inferred_types", [])
        if not isinstance(inferred, list) or language != "kotlin" and inferred:
            reasons.add("attachment_invalid")
            inferred = []
        for row in inferred if expected_types is not None else ():
            if not isinstance(row, dict):
                reasons.add("type_unverified")
                continue
            file, line, column = (row.get(k) for k in ("file", "line", "column"))
            if (not source_path(file) or not file.endswith(".kt")
                    or any(type(x) is not int or x < 1 for x in (line, column))):
                reasons.add("type_unverified")
                continue
            key = (file, line, column)
            anchor = expected_types.get(key)
            provenance = {k: row.get(k) for k in ("source_sha256", "source_blob_hash")}
            if (not isinstance(anchor, dict) or evidence["compiled_files"].get(file) != provenance
                    or any(anchor.get(k) != v for k, v in provenance.items())
                    or anchor.get("name") != row.get("name") or anchor.get("language") != language
                    or not _text(row.get("type"))
                    or not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9.$]*", row["type"])):
                reasons.add("type_unverified")
                continue
            if key in accepted_types and accepted_types[key] != row:
                reasons.add("ambiguous_type")
                accepted_types.pop(key)
            elif key not in accepted_types:
                accepted_types[key] = row
        for row, bound in [(row, True) for row in evidence["calls"]] + [(row, False) for row in observations]:
            if not isinstance(row, dict):
                reasons.add("callsite_unverified")
                continue
            file, line, column = (row.get(k) for k in ("file", "line", "column"))
            if (not source_path(file) or file.endswith(".kt") != (language == "kotlin")
                    or (scoped and not module_source_path(file, module))
                    or (module != "." and not file.startswith(module + "/"))
                    or any(type(x) is not int or x < 1 for x in (line, column))):
                reasons.add("callsite_unverified")
                continue
            key = (file, line, column)
            anchor = expected_sites.get(key)
            provenance = {k: row.get(k) for k in ("source_sha256", "source_blob_hash")}
            if (not isinstance(anchor, dict) or not _hash(provenance["source_sha256"])
                    or not _hash(provenance["source_blob_hash"], git=True)
                    or evidence["compiled_files"].get(file) != provenance
                    or any(anchor.get(k) != v for k, v in provenance.items())
                    or anchor.get("language", "java") != language):
                reasons.add("callsite_unverified")
                continue
            if not bound:
                if row.get("method") == anchor.get("method"):
                    observed.add(key)
                else:
                    reasons.add("callsite_unverified")
                continue
            declaration = row.get("declaration")
            if (not _text(row.get("receiver_type")) or not matching_origin(declaration)
                    or declaration["signature"].partition("(")[0] != anchor.get("method")):
                reasons.add("callsite_unverified")
                continue
            dep = declaration.get("dependency")
            symbol = {"file": file, "line": line, "column": column, **provenance,
                      "receiver_type": row["receiver_type"],
                      "declaration": {"owner": declaration["owner"], "signature": declaration["signature"],
                                      "module": declaration.get("module"), "dependency": (
                                          {"gav": dep["gav"], "binary_sha256": dep["binary_sha256"]} if dep else None)}}
            previous = accepted.get(key)
            if previous is not None and previous[0] != symbol:
                reasons.add("ambiguous_symbol")
                conflicts.add(key)
            else:
                accepted[key] = (symbol, min(previous[1], ref) if previous else ref)
    if overlap := observed & accepted.keys():
        conflicts.update(overlap)
        reasons.add("ambiguous_symbol")
    symbols = [{**symbol, "artifact_ref": ref} for key, (symbol, ref) in sorted(accepted.items()) if key not in conflicts]
    types = [accepted_types[key] for key in sorted(accepted_types)]
    if not symbols and not types:
        return result("ignored", reasons or ["no_verified_symbols"])
    if (accepted.keys() | observed) - conflicts != set(expected_sites):
        reasons.add("callsite_uncovered")
    return result("partial" if reasons else "accepted", reasons, symbols, len(observed - conflicts), types)
