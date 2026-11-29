"""Immutable GitHub package inputs used by Node registration code."""
from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from urllib.parse import quote

import httpx

from sade_code_worker.node_sources import SOURCE_EXT


_GITHUB = re.compile(
    r"^(?:github:|(?:git\+)?https://github\.com/|git\+ssh://git@github\.com/)"
    r"([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?#([^\s/#]+)$"
)
_COMMIT = re.compile(r"[a-fA-F0-9]{40}")
_PACKAGE = re.compile(r"(?:@[a-z0-9_.-]+/)?[a-z0-9][a-z0-9_.-]*")
MAX_READS = 12
MAX_BLOB = 128 * 1024


def _git_ref(value):
    match = _GITHUB.fullmatch(value) if isinstance(value, str) else None
    if match and all(part not in {".", ".."} for part in match[1].split("/")):
        return match[1].lower(), match[2]
    return None


def _object(raw):
    try:
        value = json.loads(raw)
        return value if isinstance(value, dict) else {}
    except (ValueError, TypeError, RecursionError):
        return {}


def _pin(name, declaration, manifest_dir, locks):
    declared = _git_ref(declaration)
    if declared is None:
        return None
    # npm may place a workspace dependency at a closer node_modules.
    for directory in [manifest_dir, *manifest_dir.parents]:
        lock = locks.get(directory)
        if lock is None:
            continue
        packages = lock.get("packages")
        if not isinstance(packages, dict):
            return None
        workspace = manifest_dir.relative_to(directory)
        for ancestor in [workspace, *workspace.parents]:
            entry = packages.get(str(ancestor / "node_modules" / name))
            if entry is None:
                continue
            resolved = _git_ref(entry.get("resolved")) if isinstance(entry, dict) else None
            if not resolved or resolved[0] != declared[0] or not _COMMIT.fullmatch(resolved[1]):
                return None
            if _COMMIT.fullmatch(declared[1]) and declared[1].lower() != resolved[1].lower():
                return None
            return resolved[0], resolved[1].lower()
        return None
    return (declared[0], declared[1].lower()) if _COMMIT.fullmatch(declared[1]) else None


def _parser(path, raw):
    from tree_sitter import Parser
    from sade_code_worker.scan.node.engine.node_index import LANGUAGES, SOURCE_EXT as LANG_BY_EXT
    return Parser(LANGUAGES[LANG_BY_EXT.get(PurePosixPath(path).suffix, "js")]).parse(raw).root_node


def _imports(path, source):
    from sade_code_worker.scan.node.engine.node_index import string_value, text
    raw = source.encode()
    nodes = [_parser(path, raw)]
    shadowed_require = False
    references = []
    while nodes:
        node = nodes.pop()
        nodes.extend(reversed(node.named_children))
        if node.type in {"variable_declarator", "function_declaration", "class_declaration"}:
            binding = node.child_by_field_name("name")
            if binding is not None and re.search(r"\brequire\b", text(binding, raw)):
                shadowed_require = True
        if node.type in {"formal_parameters", "import_clause", "catch_clause"} and re.search(r"\brequire\b", text(node, raw)):
            shadowed_require = True
        if node.type == "arrow_function" and text(node.child_by_field_name("parameter"), raw) == "require":
            shadowed_require = True
        if node.type == "import_statement" and not re.match(r"import\s+type\b", text(node, raw)):
            clause = next((x for x in node.named_children if x.type == "import_clause"), None)
            names = next((x for x in clause.named_children if x.type == "named_imports"), None) if clause else None
            if names and len(clause.named_children) == 1 and all(
                    re.match(r"type\s", text(x, raw)) for x in names.named_children):
                continue
            spec = string_value(node.child_by_field_name("source"), raw)
            if spec and clause:
                references.append((spec, "import"))
        elif node.type == "call_expression" and text(node.child_by_field_name("function"), raw) == "require":
            args = node.child_by_field_name("arguments")
            if args and len(args.named_children) == 1:
                spec = string_value(args.named_children[0], raw)
                if spec:
                    references.append((spec, "require"))
    return [ref for ref in references if ref[1] == "import" or not shadowed_require]


def _static_exports(path, body):
    """A data-only module: reject any executable statement, assignment to a const, or dynamic initializer."""
    if path.endswith(".json"):
        return "commonjs", json.loads(body)
    from sade_code_worker.scan.node.engine.node_index import string_value, text
    raw = body.encode()
    root = _parser(path, raw)
    if root.has_error:
        raise ValueError("parse")
    local, exports = {}, {}
    missing = object()
    cjs = missing

    def literal(node):
        if node is None:
            raise ValueError("missing declaration")
        kind = node.type
        children = [c for c in node.named_children if c.type != "comment"]
        if kind in {"satisfies_expression", "as_expression", "parenthesized_expression"} and children:
            return literal(children[0])
        if kind == "string":
            return string_value(node, raw)
        if kind in {"number", "true", "false", "null"}:
            return json.loads(text(node, raw))
        if kind in {"identifier", "shorthand_property_identifier"} and text(node, raw) in local:
            return local[text(node, raw)]
        if kind == "array":
            if len(children) > 500:
                raise ValueError("array limit")
            return [literal(c) for c in children]
        if kind == "object":
            out = {}
            for c in children:
                if c.type == "shorthand_property_identifier":
                    key, value = text(c, raw), literal(c)
                elif c.type == "pair":
                    k = c.child_by_field_name("key")
                    if k is None or k.type not in {"string", "property_identifier"}:
                        raise ValueError("computed key")
                    key = string_value(k, raw) if k.type == "string" else text(k, raw)
                    value = literal(c.child_by_field_name("value"))
                else:
                    raise ValueError("invalid property")
                if key in out or key == "__proto__":
                    raise ValueError("ambiguous key")
                out[key] = value
            return out
        raise ValueError("dynamic value")

    for statement in root.named_children:
        if statement.type in {"comment", "empty_statement"}:
            continue
        exported = statement.type == "export_statement"
        decl = statement.child_by_field_name("declaration") if exported else statement
        if decl is not None and decl.type == "lexical_declaration" and decl.children[0].type == "const":
            for variable in decl.named_children:
                name = variable.child_by_field_name("name")
                if name is None or name.type != "identifier":
                    raise ValueError("destructuring")
                key = text(name, raw)
                local[key] = literal(variable.child_by_field_name("value"))
                if exported:
                    exports[key] = local[key]
        elif exported and any(c.type == "default" for c in statement.children):
            exports["default"] = literal(statement.child_by_field_name("value"))
        elif statement.type == "expression_statement" and statement.named_children:
            expr = statement.named_children[0]
            if expr.type == "string" and string_value(expr, raw) == "use strict":
                continue
            if expr.type != "assignment_expression" or text(expr.child_by_field_name("left"), raw) != "module.exports":
                raise ValueError("executable module")
            if cjs is not missing:
                raise ValueError("reassignment")
            cjs = literal(expr.child_by_field_name("right"))
        else:
            raise ValueError("executable module")
    if cjs is not missing and not exports:
        return "commonjs", cjs
    if exports and cjs is missing:
        return "esm", exports
    raise ValueError("unknown exports")


@dataclass(frozen=True)
class PackageData:
    repo: str
    commit: str
    path: str
    blob: str
    kind: str
    value: object


class PublicBlobs:
    """Read only public authenticated-by-content blobs. No app client, credentials or redirects."""
    def __init__(self, files, blob_shas, transport=None):
        self.files = files
        self.local = {sha: path for path, sha in blob_shas.items() if path in files}
        self.transport = transport
        self.cache = {}

    def get(self, repo, commit, path):
        key = (repo, commit, path)
        if key in self.cache:
            return self.cache[key]
        if len(self.cache) >= MAX_READS:
            return None
        self.cache[key] = None
        url = f"https://api.github.com/repos/{repo}/contents/{quote(path)}"
        try:
            with httpx.Client(transport=self.transport, timeout=5, follow_redirects=False, trust_env=False) as client:
                with client.stream("GET", url, params={"ref": commit}, headers={"Accept": "application/vnd.github+json"}) as response:
                    if response.status_code != 200:
                        return None
                    buf = bytearray()
                    for chunk in response.iter_bytes():
                        if len(buf) + len(chunk) > 2 * MAX_BLOB:
                            return None
                        buf.extend(chunk)
            meta = _object(buf)
            if (meta.get("type") != "file" or meta.get("path") != path or "target" in meta
                    or "submodule_git_url" in meta or not isinstance(meta.get("size"), int)
                    or not 0 <= meta["size"] <= MAX_BLOB or meta.get("encoding") != "base64"):
                return None
            sha = meta["sha"]
            data = self.files[self.local[sha]].encode() if sha in self.local else None
            if data is None or _blob_sha(data) != sha:
                data = base64.b64decode("".join(meta["content"].split()), validate=True)
            if len(data) != meta["size"] or _blob_sha(data) != sha:
                return None
            self.cache[key] = sha, data.decode("utf-8")
            return self.cache[key]
        except (httpx.HTTPError, ValueError, UnicodeError, TypeError, KeyError, RecursionError):
            return None


def _blob_sha(data):
    return hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()


def _bounded_data(value):
    # A series of const aliases can represent exponentially more nodes than its source file.
    pending = [(value, 0)]
    count = 0
    while pending:
        item, depth = pending.pop()
        count += 1
        if count > 4096 or depth > 11:
            return False
        if isinstance(item, (dict, list)):
            if len(item) > 500:
                return False
            pending.extend((child, depth + 1) for child in (item.values() if isinstance(item, dict) else item))
    return True


def collect(files, blob_shas, transport=None):
    """Index only pinned direct Git package imports. Nothing fetched becomes a scanned application."""
    from sade_code_worker.scan.node.engine.node_index import NodeIndex
    manifests, locks = {}, {}
    for name, body in sorted(files.items()):
        path = PurePosixPath(name)
        if path.name == "package.json":
            manifests[path.parent] = _object(body)
        elif path.name in {"package-lock.json", "npm-shrinkwrap.json"}:
            locks.setdefault(path.parent, _object(body))
    dependencies = {}
    for directory, manifest in manifests.items():
        deps = {}
        for field in ("dependencies", "optionalDependencies"):
            group = manifest.get(field)
            if isinstance(group, dict):
                deps.update(group)
        dependencies[directory] = {name: val for name, val in deps.items()
                                   if _PACKAGE.fullmatch(name) and _git_ref(val)}
    if not any(dependencies.values()):
        return {}
    blobs = PublicBlobs(files, blob_shas, transport)
    records, modules = {}, {}
    for source, body in sorted(files.items()):
        if not source.endswith(SOURCE_EXT):
            continue
        directory = next((p for p in PurePosixPath(source).parents if p in manifests), None)
        deps = dependencies.get(directory, {})
        if not any(name in body for name in deps):
            continue
        for spec, mode in _imports(source, body):
            package = next((name for name in deps if spec == name or spec.startswith(name + "/")), None)
            if not package or not (pin := _pin(package, deps[package], directory, locks)):
                continue
            pkg = blobs.get(*pin, "package.json")
            manifest = _object(pkg[1]) if pkg else {}
            if manifest.get("name") != package:
                continue
            sub = spec[len(package):].lstrip("/")
            if "exports" in manifest:
                target = NodeIndex._package_target(manifest["exports"], "./" + sub if sub else ".", mode)
                if not isinstance(target, str) or not target.startswith("./"):
                    continue
            else:
                target = sub or manifest.get("main", "index.js")
            if not isinstance(target, str):
                continue
            path = target.removeprefix("./")
            if (not re.fullmatch(r"[\w@./-]+", path, re.ASCII) or path.startswith("/")
                    or any(p in {"", ".", "..", "node_modules"} for p in path.split("/"))
                    or not path.endswith((*SOURCE_EXT, ".json"))):
                continue
            key = (*pin, path)
            if key not in modules:
                blob = blobs.get(*pin, path)
                modules[key] = None
                if blob:
                    try:
                        kind, value = _static_exports(path, blob[1])
                        if _bounded_data(value):
                            modules[key] = PackageData(*pin, path, blob[0], kind, value)
                    except (ValueError, TypeError, RecursionError):
                        pass
            if modules[key]:
                records[source, spec, mode] = modules[key]
    return records
