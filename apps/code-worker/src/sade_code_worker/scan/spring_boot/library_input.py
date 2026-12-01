"""Validate customer CI scope and read only its approved dependency attachments."""
from hashlib import sha256
from io import BytesIO
import json
import re
from zipfile import BadZipFile, ZipFile
from zlib import error as DeflateError

from sade_common.ci_symbols import matched_source_manifest, source_path
from sade_common.code_evidence import SCHEMA_VERSION, match_build
from sade_code_worker.scan.library_bytecode import _ClassFile


MAX_JAR_BYTES = 16 * 1024 * 1024
MAX_JAVA_BYTES = 4 * 1024 * 1024
MAX_ENTRY_BYTES = 512 * 1024
MAX_ENTRIES = 2048
MAX_DEPENDENCIES = 32
SOURCE_SNAPSHOT = "java-source-snapshot-v1"
SHA256_PATTERN = re.compile(r"[a-f0-9]{64}")


class LibraryInputError(ValueError):
    """Safe reason code; never contains uploaded data."""


def ci_module(artifact, ci_input, *, module_manifest=None):
    if (not isinstance(ci_input, dict) or ci_input.get("schema_version") != SCHEMA_VERSION
            or ci_input.get("kind") != "ci_input" or not isinstance(ci_input.get("payload"), dict)):
        raise LibraryInputError("unsupported_evidence")
    payload = ci_input["payload"]
    build = payload.get("build")
    if not isinstance(build, dict):
        raise LibraryInputError("build_unverified")
    code = artifact["payload"]
    if (matched := match_build(code["build"], build)) != "matched":
        raise LibraryInputError(matched)
    module = code["build"]["module"]
    rows = payload.get("modules")
    rows = [m for m in rows if isinstance(m, dict) and m.get("module") == module] if isinstance(rows, list) else []
    if len(rows) != 1 or matched_source_manifest(rows[0], code, module_manifest) is None:
        raise LibraryInputError("source_mismatch")
    if (not isinstance(rows[0].get("dependencies"), list) or not isinstance(payload.get("attachments"), list)
            or len(rows[0]["dependencies"]) > MAX_DEPENDENCIES):
        raise LibraryInputError("unsupported_dependency_manifest")
    return rows[0], payload["attachments"]


def _attachment(dependency, attachments, approved, prefix, kind, module, *, optional=False):
    ref, digest = dependency.get(prefix + "_ref"), dependency.get(prefix + "_sha256")
    if optional and ref is None and (digest is None or isinstance(digest, str) and SHA256_PATTERN.fullmatch(digest)):
        return None, None
    if ref is None and digest is None:
        raise LibraryInputError("dependency_" + prefix + "_unavailable")
    if (not isinstance(ref, str) or not ref or len(ref) > 2048 or any(ord(c) < 32 for c in ref)
            or not isinstance(digest, str) or not SHA256_PATTERN.fullmatch(digest)):
        raise LibraryInputError("dependency_attachment_mismatch")
    selected = [row for row in attachments if isinstance(row, dict) and row.get("ref") == ref]
    if len(selected) != 1 or any(selected[0].get(name) != value for name, value in (
            ("sha256", digest), ("kind", kind), ("module", module),
            ("gav", dependency["gav"]), ("coverage", "complete"))):
        raise LibraryInputError("dependency_attachment_mismatch")
    raw = approved.get(ref)
    if optional and raw is None:
        return None, selected[0]
    if not isinstance(raw, bytes):
        raise LibraryInputError("dependency_" + prefix + "_unavailable")
    if len(raw) > MAX_JAR_BYTES:
        raise LibraryInputError("dependency_archive_limit")
    if sha256(raw).hexdigest() != digest:
        raise LibraryInputError("dependency_attachment_mismatch")
    return raw, selected[0]


def _jar(raw, coordinate, sources=False):
    try:
        with ZipFile(BytesIO(raw)) as archive:
            entries = archive.infolist()
            if len(entries) > MAX_ENTRIES:
                raise LibraryInputError("dependency_archive_limit")
            names = [e.filename for e in entries]
            if (len(set(names)) != len(names) or any("\\" in name or ":" in name
                    or any(part in {"", ".", ".."} for part in name.rstrip("/").split("/"))
                    or name.startswith("META-INF/versions/") for name in names)):
                raise LibraryInputError("dependency_archive_unsupported")

            group, artifact, version = coordinate.split(":")
            version_path = f"META-INF/maven/{group}/{artifact}/pom.properties"
            if version_path in names:
                with archive.open(version_path) as meta:
                    text = meta.read(8193)
                if len(text) > 8192:
                    raise LibraryInputError("dependency_archive_limit")
                entries_by_key = {}
                for line in text.decode("latin-1").splitlines():
                    key, sep, value = line.partition("=")
                    if sep and key in {"groupId", "artifactId", "version"}:
                        if key in entries_by_key:
                            raise LibraryInputError("dependency_version_mismatch")
                        entries_by_key[key] = value
                if entries_by_key != {"groupId": group, "artifactId": artifact, "version": version}:
                    raise LibraryInputError("dependency_version_mismatch")
            if not sources:
                return {name.removesuffix(".class").replace("/", ".") for name in names
                        if name.endswith(".class") and not name.startswith("META-INF/")}

            result = {}
            total = 0
            for entry in entries:
                name = entry.filename
                if (entry.is_dir() or name.startswith("META-INF/") or not source_path(name)
                        or name.rsplit("/", 1)[-1] in {"package-info.java", "module-info.java"}):
                    continue
                if entry.file_size > MAX_ENTRY_BYTES or total + entry.file_size > MAX_JAVA_BYTES:
                    raise LibraryInputError("dependency_archive_limit")
                with archive.open(entry) as handle:
                    data = handle.read(MAX_ENTRY_BYTES + 1)
                total += len(data)
                if len(data) > MAX_ENTRY_BYTES or total > MAX_JAVA_BYTES:
                    raise LibraryInputError("dependency_archive_limit")
                result["dependency/src/main/java/" + name] = data.decode("utf-8")
            if not result:
                raise LibraryInputError("dependency_sources_unavailable")
            return result
    except LibraryInputError:
        raise
    except (BadZipFile, DeflateError, EOFError, ValueError, RuntimeError, OSError):
        raise LibraryInputError("dependency_archive_unsupported") from None


def binary_members(raw):
    """Read class and method identities from the already hash-verified selected JAR."""
    try:
        result = {}
        total = 0
        with ZipFile(BytesIO(raw)) as archive:
            entries = archive.infolist()
            if len(entries) > MAX_ENTRIES:
                raise LibraryInputError("dependency_archive_limit")
            for entry in entries:
                if not entry.filename.endswith(".class") or entry.filename.startswith("META-INF/"):
                    continue
                total += entry.file_size
                if entry.file_size > MAX_ENTRY_BYTES or total > MAX_JAR_BYTES:
                    raise LibraryInputError("dependency_archive_limit")
                with archive.open(entry) as handle:
                    data = handle.read(MAX_ENTRY_BYTES + 1)
                if len(data) > MAX_ENTRY_BYTES:
                    raise LibraryInputError("dependency_archive_limit")
                clazz = _ClassFile(data)
                if clazz.name != entry.filename.removesuffix(".class"):
                    raise LibraryInputError("dependency_binary_mismatch")
                result[clazz.name.replace("/", ".")] = clazz.member_signatures
        return result
    except LibraryInputError:
        raise
    except (BadZipFile, DeflateError, EOFError, ValueError, RuntimeError, OSError):
        raise LibraryInputError("dependency_binary_unsupported") from None


def _unique_keys(entries):
    result = dict(entries)
    if len(result) != len(entries):
        raise ValueError("duplicate key")
    return result


def _source_snapshot(raw, coordinate):
    try:
        snapshot = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_keys)
        if not isinstance(snapshot, dict) or snapshot.get("schema_version") != SOURCE_SNAPSHOT:
            raise ValueError("invalid source snapshot")
        files = snapshot.get("files")
        if not isinstance(files, dict) or not files:
            raise ValueError("invalid source files")
        if snapshot.get("gav") != coordinate:
            raise LibraryInputError("dependency_version_mismatch")
        if len(files) > MAX_ENTRIES:
            raise LibraryInputError("dependency_archive_limit")
        result, total = {}, 0
        for name, content in files.items():
            if (not source_path(name) or name.startswith("META-INF/") or not isinstance(content, str)
                    or name.rsplit("/", 1)[-1] in {"package-info.java", "module-info.java"}):
                raise ValueError("invalid source file")
            size = len(content.encode("utf-8"))
            total += size
            if size > MAX_ENTRY_BYTES or total > MAX_JAVA_BYTES:
                raise LibraryInputError("dependency_archive_limit")
            result["dependency/src/main/java/" + name] = content
        return result
    except LibraryInputError:
        raise
    except (ValueError, RecursionError):
        raise LibraryInputError("dependency_source_snapshot_invalid") from None


def library_snapshot(dependency, attachments, approved, module):
    coordinate = dependency.get("gav")
    if not isinstance(coordinate, str) or not re.fullmatch(r"[\w.-]+:[\w.-]+:[\w.+-]+", coordinate, re.ASCII):
        raise LibraryInputError("unsupported_dependency_coordinate")
    sources, attachment = _attachment(dependency, attachments, approved, "sources", "dependency_sources", module)
    binary, _ = _attachment(dependency, attachments, approved, "binary", "jvm_binary", module, optional=True)
    source_format = attachment.get("format", "sources-jar")
    if source_format == "sources-jar":
        files = _jar(sources, coordinate, sources=True)
    elif source_format == SOURCE_SNAPSHOT:
        files = _source_snapshot(sources, coordinate)
    else:
        raise LibraryInputError("unsupported_dependency_source_format")
    return files, _jar(binary, coordinate) if binary is not None else None
