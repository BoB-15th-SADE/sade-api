"""Which files of a Next.js package a scan reads: the files that serve HTTP and the server code they import.

A Next.js app keeps pages and components next to its API. Reading the whole package would spend the source limit on
UI code, so the scan starts at the files Next.js runs for a request — API routes (app/**/route.*, pages/api/**),
middleware.ts / proxy.ts — plus next.config (basePath), and follows their imports (relative paths, tsconfig `paths` /
`baseUrl`, workspace packages) to the lib, model, auth and util modules they use. Modules marked 'use client' and
.tsx / .jsx files other than routes are not followed: they render UI and do not run in an API route.
"""

import json
import posixpath
import re
from collections.abc import Callable, Iterable
from pathlib import PurePosixPath

ROUTE = re.compile(r"(?:^|/)(?:src/)?(?:pages/api/.+|app/(?:.+/)?route)\.[cm]?[jt]sx?$")
ENTRY = re.compile(r"^(?:src/)?(?:middleware|proxy)\.[cm]?[jt]s$|^next\.config\.(?:[cm]?js|ts)$")
EXTENSIONS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts")
IMPORT = re.compile(r"""(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)(['"])([^'"\n]{1,200})\1""")
USE_CLIENT = re.compile(r"""^\s*(?:(?://[^\n]*\n|/\*.*?\*/)\s*)*['"]use client['"]""", re.S)
UI_SOURCE = (".tsx", ".jsx")


def _jsonc(text: str):
    from sade_code_worker.scan.node.engine.node_index import strip_json_comments
    try:
        data = json.loads(strip_json_comments(text))
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


class Resolver:
    """Import specifier -> path in the snapshot, the way TypeScript and the Next.js bundler find it."""

    def __init__(self, paths: Iterable[str], manifests: dict[str, str]):
        self.paths = set(paths)
        self.manifests = manifests
        self.configs: dict[str, dict] = {}
        # tsconfig.json before jsconfig.json: with both in one folder, TypeScript and Next.js read the tsconfig
        for path in sorted(manifests, key=lambda p: PurePosixPath(p).name != "tsconfig.json"):
            if PurePosixPath(path).name in ("tsconfig.json", "jsconfig.json"):
                config = self._chain(path, set())
                if config:
                    self.configs.setdefault(posixpath.dirname(path) or ".", config)
        self.workspace: dict[str, tuple[str, dict]] = {}
        for path, text in manifests.items():
            if PurePosixPath(path).name != "package.json":
                continue
            try:
                data = json.loads(text)
            except ValueError:
                continue
            if isinstance(data, dict) and isinstance(data.get("name"), str):
                self.workspace[data["name"]] = (posixpath.dirname(path) or ".", data)

    def _chain(self, path: str, seen: set[str]) -> dict:
        if path in seen or path not in self.manifests:
            return {}
        seen.add(path)
        data = _jsonc(self.manifests[path]) or {}
        directory = posixpath.dirname(path)
        out: dict = {}
        extends = data.get("extends")
        for parent in extends if isinstance(extends, list) else [extends]:
            if isinstance(parent, str) and parent.startswith("."):
                target = posixpath.normpath(posixpath.join(directory, parent))
                out.update(self._chain(target if target.endswith(".json") else target + ".json", seen))
        options = data.get("compilerOptions") if isinstance(data.get("compilerOptions"), dict) else {}
        if isinstance(options.get("baseUrl"), str):
            out["baseUrl"] = posixpath.normpath(posixpath.join(directory, options["baseUrl"]))
        if isinstance(options.get("paths"), dict):
            out["paths"] = options["paths"]
            out["pathsBase"] = out.get("baseUrl") or posixpath.normpath(directory or ".")
        return out

    def _config(self, path: str) -> dict:
        directory = posixpath.dirname(path) or "."
        while True:
            if directory in self.configs:
                return self.configs[directory]
            if directory == ".":
                return {}
            directory = posixpath.dirname(directory) or "."

    def file(self, base: str) -> str | None:
        base = posixpath.normpath(base)
        if base.startswith("../"):
            return None
        base = base.removeprefix("./")
        stem = re.sub(r"\.(?:[cm]?js|jsx)$", "", base)
        candidates = [base] + [stem + ext for ext in EXTENSIONS] + [posixpath.join(base, "index" + ext) for ext in EXTENSIONS]
        return next((candidate for candidate in candidates if candidate in self.paths
                     and candidate.endswith(EXTENSIONS) and not candidate.endswith(".d.ts")), None)

    def resolve(self, origin: str, spec: str) -> str | None:
        if spec.startswith("."):
            return self.file(posixpath.join(posixpath.dirname(origin), spec))
        config = self._config(origin)
        for pattern, targets in (config.get("paths") or {}).items():
            if not isinstance(targets, list):
                continue
            before, star, after = pattern.partition("*")
            if star and spec.startswith(before) and spec.endswith(after) and len(spec) >= len(before) + len(after):
                middle = spec[len(before):len(spec) - len(after)]
            elif not star and spec == pattern:
                middle = ""
            else:
                continue
            for target in targets:
                if isinstance(target, str) and (found := self.file(posixpath.join(config["pathsBase"], target.replace("*", middle)))):
                    return found
        if config.get("baseUrl") and (found := self.file(posixpath.join(config["baseUrl"], spec))):
            return found
        for name, (directory, data) in sorted(self.workspace.items(), key=lambda item: -len(item[0])):
            if spec != name and not spec.startswith(name + "/"):
                continue
            sub = spec[len(name):].lstrip("/")
            prefix = "" if directory == "." else directory + "/"
            targets = [self._export(data.get("exports"), "./" + sub if sub else ".")]
            targets += [sub, "src/" + sub] if sub else [data.get("types"), data.get("main"), data.get("module"), "src/index", "index"]
            for target in targets:
                if isinstance(target, str) and target:
                    found = self.file(prefix + target) or self.file(prefix + re.sub(r"^\.?/?(?:dist|build|lib)/", "src/", target))
                    if found:
                        return found
            return None
        return None

    @staticmethod
    def _export(mapping, key: str):
        if isinstance(mapping, str):
            return mapping if key == "." else None
        if not isinstance(mapping, dict):
            return None
        if any(k.startswith(".") for k in mapping):
            value = mapping.get(key)
            if value is None:
                for pattern, target in mapping.items():
                    before, star, after = pattern.partition("*")
                    if star and key.startswith(before) and key.endswith(after):
                        middle = key[len(before):len(key) - len(after) if after else None]
                        found = Resolver._export(target, ".")
                        return found.replace("*", middle) if isinstance(found, str) else None
                return None
            return Resolver._export(value, ".")
        for condition in ("types", "import", "node", "default", "require"):
            if condition in mapping and (found := Resolver._export(mapping[condition], ".")):
                return found
        return None


def imports(source: str) -> list[str]:
    return [match.group(2) for match in IMPORT.finditer(source)]


def plan(paths: list[str], scan_root: str | None, packages: set[str], manifests: dict[str, str],
         read: Callable[[str], str | bool | None], excluded: Callable[[str], bool],
         within: Callable[[str, str | None], bool]) -> bool:
    """Read the request-serving files of the Next.js `packages` and the server modules they import. False when the
    source limit stopped reading."""
    def owner(path: str) -> str | None:
        return next((d for d in sorted(packages, key=len, reverse=True) if d == "." or path.startswith(d + "/")), None)

    def route_excluded(path: str, relative: str) -> bool:
        """Folder names inside a route tree are URL segments (app/api/public, app/api/test): only the folders
        above the tree decide whether the file is skipped."""
        match = ROUTE.search(relative)
        if match is None:
            return excluded(path)
        head = path[:len(path) - len(relative) + match.start()].strip("/")
        return bool(head) and excluded(head + "/route.ts")

    resolver = Resolver(paths, manifests)
    queue = []
    for path in sorted(paths):
        directory = owner(path)
        if directory is None or not within(path, scan_root):
            continue
        relative = path[len(directory) + 1:] if directory != "." else path
        if route_excluded(path, relative):
            continue
        if ROUTE.search(relative) or ENTRY.search(relative) or re.fullmatch(r"\.env(?:\.[\w.-]+)?", relative):
            queue.append(path)
    seen = set(queue)
    while queue:
        path = queue.pop(0)
        text = read(path)
        if text is None:
            return False
        if not isinstance(text, str) or not path.endswith(EXTENSIONS) or PurePosixPath(path).name.startswith("next.config.") \
                or USE_CLIENT.match(text):
            continue
        for spec in imports(text):
            found = resolver.resolve(path, spec)
            if found is None or found in seen or not within(found, scan_root) or excluded(found):
                continue
            seen.add(found)
            if found.endswith(UI_SOURCE) and not ROUTE.search(found):
                continue
            queue.append(found)
    return True

