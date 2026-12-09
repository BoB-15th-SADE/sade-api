"""Which files of a commit a Node.js backend scan reads, chosen after the Spring files are read.

The Spring file selection (GitHubSourceReader._wanted) is left exactly as it was. Node files are a second phase:
  1. manifests inside the scan root: package.json, tsconfig*.json, jsconfig.json, nest-cli.json, workspace files;
  2. the package.json files decide which packages are backend services (or workspace packages they depend on);
  3. sources (*.js/mjs/cjs/ts/mts/cts/tsx), config/ files and .env* files inside those packages, then lockfiles.
Every file is inside the scan root: a .env outside it is never read for Node (the known Spring-side bug is not repeated).
A frontend package (React, Vue, Angular ...) without a server framework is not read at all.
"""

import json
import posixpath
import re
import shlex
from collections.abc import Callable, Iterable
from pathlib import PurePosixPath

EXCLUDED_DIRS = {"node_modules", "dist", "build", "coverage", ".next", ".nuxt", ".turbo", ".cache", ".git",
                 "__tests__", "__mocks__", "e2e", "target", ".gradle"}
TEST_FILE = re.compile(r"[.-](?:spec|test|e2e-spec|e2e-test)\.[cm]?[jt]sx?$")
SOURCE_EXT = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".tsx", ".jsx")
MANIFESTS = {"package.json", "jsconfig.json", "nest-cli.json", "pnpm-workspace.yaml", "lerna.json", "project.json"}
TSCONFIG = re.compile(r"tsconfig(?:\.[^/]+)?\.json$")
LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"}
CONFIG_EXT = (".json", ".json5", ".js", ".cjs", ".mjs", ".ts", ".yml", ".yaml", ".toml")
DATA_EXT = (".json", ".yaml", ".yml")

# packages that serve HTTP (or route it): a package depending on one of them is a backend
BACKEND_PACKAGES = {
    "express", "@nestjs/core", "@nestjs/common", "@nestjs/platform-express", "@nestjs/platform-fastify",
    "@nestjs/microservices", "fastify", "koa", "@koa/router", "koa-router", "@hapi/hapi", "hapi", "restify",
    "http-proxy-middleware", "express-http-proxy", "express-gateway", "@apollo/server", "apollo-server",
    "apollo-server-express", "graphql-yoga", "hono", "polka", "micro", "routing-controllers", "tsoa",
    "@feathersjs/feathers", "@loopback/rest", "sails", "@adonisjs/core", "elysia", "h3",
}
# packages that make a package a browser frontend when no server package is present
FRONTEND_PACKAGES = {
    "react", "react-dom", "react-native", "vue", "@angular/core", "svelte", "@sveltejs/kit", "next", "nuxt",
    "vite", "preact", "solid-js", "react-scripts", "gatsby", "astro", "@remix-run/react", "@vue/cli-service",
}


def _excluded(path: str) -> bool:
    parts = PurePosixPath(path).parts
    return any(part in EXCLUDED_DIRS for part in parts[:-1]) or bool(TEST_FILE.search(parts[-1]))


def _within(path: str, scan_root: str | None) -> bool:
    return not scan_root or path == scan_root or path.startswith(scan_root.rstrip("/") + "/")


def _package_dir(path: str) -> str:
    parent = posixpath.dirname(path)
    return parent or "."


def _in_dir(path: str, directory: str) -> bool:
    return directory == "." or path.startswith(directory + "/")


def _deps(manifest: dict, *keys: str) -> set[str]:
    names: set[str] = set()
    for key in keys:
        value = manifest.get(key)
        if isinstance(value, dict):
            names.update(name for name in value if isinstance(name, str))
    return names


def launch_targets(manifest: dict) -> set[str]:
    """Direct Node launches from package scripts, with the package directory as the working directory."""
    scripts = manifest.get("scripts")
    targets = set()
    if not isinstance(scripts, dict):
        return targets
    for key, value in scripts.items():
        if not (key == "start" or key.startswith("start:") or key in {"serve", "dev"}) or not isinstance(value, str):
            continue
        try:
            lexer = shlex.shlex(value, posix=True, punctuation_chars=";&|<>")
            lexer.whitespace_split = True
            lexer.commenters = ""
            words = list(lexer)
        except ValueError:
            continue
        if words and words[0] in {"cross-env", "env"}:
            words.pop(0)
        while words and re.match(r"^[A-Za-z_]\w*=", words[0]):
            words.pop(0)
        if not words or words.pop(0) not in {"node", "tsx", "ts-node", "ts-node-dev", "nodemon"}:
            continue
        while words:
            flag = words[0]
            if flag in {"--watch", "--enable-source-maps"} or flag.startswith(("--require=", "--import=")):
                words.pop(0)
            elif flag in {"-r", "--require", "--import"} and len(words) >= 2 and not words[1].startswith("-"):
                del words[:2]
            else:
                break
        if words and re.fullmatch(r"[\w./ @-]+", words[0]) and words[0][0] not in "-/":
            targets.add(words[0])
    return targets


def extensionless_entries(manifests: dict[str, str]) -> set[str]:
    result = set()
    for path, source in manifests.items():
        if PurePosixPath(path).name != "package.json":
            continue
        try:
            manifest = json.loads(source)
        except ValueError:
            continue
        if isinstance(manifest, dict):
            for target in launch_targets(manifest):
                if not PurePosixPath(target).suffix:
                    result.add(posixpath.normpath(posixpath.join(_package_dir(path), target)))
    return result


def backend_package(manifest: dict) -> bool:
    """A package.json of a server: it depends on a server package, or it is runnable (main / start script) and
    does not depend on a browser framework. devDependencies count only as frontend evidence."""
    runtime = _deps(manifest, "dependencies", "peerDependencies", "optionalDependencies")
    if runtime & BACKEND_PACKAGES:
        return True
    if (runtime | _deps(manifest, "devDependencies")) & FRONTEND_PACKAGES:
        return False
    scripts = manifest.get("scripts") if isinstance(manifest.get("scripts"), dict) else {}
    return bool(manifest.get("main") or scripts.get("start") or scripts.get("serve"))


def manifest_paths(paths: Iterable[str], scan_root: str | None) -> list[str]:
    """Phase 1: manifests inside the scan root, package.json first."""
    found = [path for path in paths
             if _within(path, scan_root) and not _excluded(path)
             and (PurePosixPath(path).name in MANIFESTS or TSCONFIG.fullmatch(PurePosixPath(path).name))]
    return sorted(found, key=lambda path: (PurePosixPath(path).name != "package.json", path))


NEXT_ROUTE = re.compile(r"(?:^|/)(?:src/)?(?:pages/api/.+|app/(?:.+/)?route)\.[cm]?[jt]sx?$")


APP_ROUTE = re.compile(r"(?:src/)?app/(?:[^/]+/)*route\.(?:[^/]+\.)?(?:[cm]?[jt]s|[jt]sx)$")


def _package_owner(path: str, packages: set[str]) -> str | None:
    directory = _package_dir(path)
    while directory not in packages:
        if directory == ".":
            return None
        directory = _package_dir(directory)
    return directory


def _app_route(path: str, package: str) -> bool:
    relative = path if package == "." else path[len(package) + 1:]
    parts = relative.split("/")
    return (APP_ROUTE.fullmatch(relative) is not None
            and not any(p in ("node_modules", ".next", ".git") or p.startswith("_") for p in parts[:-1]))


def _next_route(path: str, package: str) -> bool:
    relative = path if package == "." else path[len(package) + 1:]
    return _app_route(path, package) or (
        relative.startswith(("pages/api/", "src/pages/api/")) and relative.endswith(SOURCE_EXT)
        and not relative.endswith(".d.ts") and not _excluded(path))


def next_router_dirs(paths: Iterable[str], manifests: dict[str, str]) -> set[str]:
    """Each Next API tree belongs to its nearest package, including in workspaces."""
    roots = next_dirs(manifests, include_build_dependencies=True)
    owners = {_package_dir(path) for path in manifests if PurePosixPath(path).name == "package.json"}
    return {owner for path in paths if "/route." in path or "pages/api/" in path
            if (owner := _package_owner(path, owners)) in roots and _next_route(path, owner)}


def next_dirs(manifests: dict[str, str], *, include_build_dependencies: bool = False) -> set[str]:
    """Also consider build-time Next declarations when looking for App Router files."""
    groups = ("dependencies", "peerDependencies", "optionalDependencies", "devDependencies") if include_build_dependencies else ("dependencies",)
    found = set()
    for path, text in manifests.items():
        if PurePosixPath(path).name != "package.json":
            continue
        try:
            data = json.loads(text)
        except ValueError:
            continue
        if isinstance(data, dict) and "next" in _deps(data, *groups):
            found.add(_package_dir(path))
    return found


def backend_dirs(manifests: dict[str, str], app_dirs: set[str] | None = None) -> tuple[set[str], set[str]]:
    """(backend package dirs, all package dirs) from the package.json texts read in phase 1. A workspace package a
    backend depends on is a backend dir too, so its sources are read."""
    packages: dict[str, dict] = {}
    for path, text in manifests.items():
        if PurePosixPath(path).name != "package.json":
            continue
        try:
            data = json.loads(text)
        except ValueError:
            data = {}
        packages[_package_dir(path)] = data if isinstance(data, dict) else {}
    by_name = {data.get("name"): directory for directory, data in packages.items() if isinstance(data.get("name"), str)}
    chosen = {directory for directory, data in packages.items() if backend_package(data)} | (app_dirs or set())
    pending = list(chosen)
    while pending:
        data = packages[pending.pop()]
        for name in _deps(data, "dependencies", "peerDependencies", "optionalDependencies", "devDependencies"):
            directory = by_name.get(name)
            if directory is not None and directory not in chosen:
                chosen.add(directory)
                pending.append(directory)
    return chosen, set(packages)


def source_paths(paths: Iterable[str], scan_root: str | None, chosen: set[str], packages: set[str],
                 app_dirs: set[str] | None = None) -> list[str]:
    """Phase 2: sources, config files and .env files of the backend packages (the nearest package.json owns a
    file), then lockfiles."""
    routes, sources, lockfiles = [], [], []
    for path in paths:
        if not _within(path, scan_root):
            continue
        package = _package_owner(path, packages)
        if app_dirs and package in app_dirs and _next_route(path, package):
            routes.append(path)
            continue
        if _excluded(path):
            continue
        name = PurePosixPath(path).name
        if name in LOCKFILES:
            directory = _package_dir(path)
            if chosen and (directory == "." or any(_within(root, directory) for root in chosen)):
                lockfiles.append(path)
            continue
        if package not in chosen:
            continue
        relative = path[len(package) + 1:] if package != "." else path
        if name.endswith(SOURCE_EXT):
            sources.append(path)
        elif relative.startswith("config/") and name.endswith(CONFIG_EXT):
            sources.append(path)
        elif name == ".env" or name.startswith(".env."):
            sources.append(path)
        elif name.endswith(".prisma"):
            sources.append(path)  # the Prisma datasource (provider, url) and models
    return sorted(routes) + sorted(sources) + sorted(lockfiles)


def data_references(path: str, source: str, working_directory: str | None = None) -> set[str]:
    """Literal data dependencies, anchored to the referencing source file."""
    if not re.search(r"\.(?:json|ya?ml)\b", source):
        return set()
    from tree_sitter import Parser
    from sade_code_worker.scan.node.engine.node_index import LANGUAGES, SOURCE_EXT, string_value, text

    raw = source.encode("utf-8")
    lang = SOURCE_EXT.get(PurePosixPath(path).suffix, "js")
    stack = [Parser(LANGUAGES[lang]).parse(raw).root_node]
    found = set()
    cwd_relative = set()
    while stack:
        node = stack.pop()
        stack.extend(node.named_children)
        if node.type in {"import_statement", "export_statement"}:
            value = string_value(node.child_by_field_name("source"), raw)
            if value and value.startswith(("./", "../")) and value.endswith(DATA_EXT):
                found.add(value)
        if node.type not in {"call_expression", "new_expression"}:
            continue
        args = node.child_by_field_name("arguments")
        params = [child for child in args.named_children if child.type != "comment"] if args is not None else []
        callee = node.child_by_field_name("function") or node.child_by_field_name("constructor")
        if not params or callee is None:
            continue
        name = text(callee, raw).rsplit(".", 1)[-1]
        value = string_value(params[0], raw)
        if name in {"require", "import"} and value and value.startswith(("./", "../")) and value.endswith(DATA_EXT):
            found.add(value)
        if name == "readFileSync" and working_directory is not None and value and value.endswith(DATA_EXT):
            if not value.startswith(("/", "\\")) and ":" not in value and "\\" not in value:
                cwd_relative.add(posixpath.normpath(posixpath.join(working_directory, value)))
        if name == "URL" and len(params) == 2 and text(params[1], raw) == "import.meta.url":
            if value and value.startswith(("./", "../")) and value.endswith(DATA_EXT):
                found.add(value)
        if name in {"join", "resolve"} and text(params[0], raw) == "__dirname":
            parts = [string_value(param, raw) for param in params[1:]]
            if parts and all(part is not None and not part.startswith(("/", "\\")) for part in parts):
                value = posixpath.join(*parts)
                if value.endswith(DATA_EXT):
                    found.add(value)
    return cwd_relative | {posixpath.normpath(posixpath.join(posixpath.dirname(path), spec)) for spec in found}


def plan(paths: list[str], scan_root: str | None, read: Callable[[str], str | bool | None]) -> None:
    """Read the Node files of `paths` through `read`: it stores a file and returns its text, False when the file
    is skipped (size, encoding), or None when the source limit is reached — then planning stops."""
    manifests: dict[str, str] = {}
    for path in manifest_paths(paths, scan_root):
        text = read(path)
        if text is None:
            return
        if isinstance(text, str):
            manifests[path] = text
    apps = next_router_dirs(paths, manifests)
    chosen, packages = backend_dirs(manifests, apps)
    nexts = next_dirs(manifests) - chosen
    allowed_data = {path for path in paths if path.endswith(DATA_EXT) and _within(path, scan_root) and not _excluded(path)}
    read_paths = set(manifests)
    backend_manifests = {path: text for path, text in manifests.items() if _package_dir(path) in chosen}
    entry_files = {path for path in extensionless_entries(backend_manifests)
                   if path in paths and _within(path, scan_root) and not _excluded(path)}
    ordinary = source_paths(paths, scan_root, chosen, packages, apps) if chosen else []
    working_directories = set()
    for directory in chosen:
        try:
            path = posixpath.normpath(posixpath.join(directory, "package.json"))
            manifest = json.loads(manifests.get(path, "{}"))
        except ValueError:
            continue
        if isinstance(manifest, dict) and launch_targets(manifest):
            working_directories.add(directory)
    for path in sorted(entry_files) + ordinary:
        if path in read_paths:
            continue
        value = read(path)
        if value is None:
            return
        read_paths.add(path)
        if (path in entry_files or path.endswith(SOURCE_EXT)) and isinstance(value, str):
            package = _package_dir(path)
            while package not in packages and package != ".":
                package = _package_dir(package)
            cwd = package if package in working_directories else None
            for referenced in sorted((data_references(path, value, cwd) & allowed_data) - read_paths):
                if read(referenced) is None:
                    return
                read_paths.add(referenced)
    for path in sorted(paths):
        directory = next((d for d in sorted(nexts, key=len, reverse=True) if d == "." or path.startswith(d + "/")), None)
        if directory is None or not _within(path, scan_root) or _excluded(path):
            continue
        relative = path[len(directory) + 1:] if directory != "." else path
        if NEXT_ROUTE.search(relative) and read(path) is None:
            return
