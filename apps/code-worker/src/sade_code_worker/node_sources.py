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
from collections.abc import Callable, Iterable
from pathlib import PurePosixPath

EXCLUDED_DIRS = {"node_modules", "dist", "build", "coverage", ".next", ".nuxt", ".turbo", ".cache", ".git",
                 "__tests__", "__mocks__", "e2e", "target", ".gradle"}
TEST_FILE = re.compile(r"[.-](?:spec|test|e2e-spec|e2e-test)\.[cm]?[jt]sx?$")
SOURCE_EXT = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".tsx")
MANIFESTS = {"package.json", "jsconfig.json", "nest-cli.json", "pnpm-workspace.yaml", "lerna.json"}
TSCONFIG = re.compile(r"tsconfig(?:\.[^/]+)?\.json$")
LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"}
CONFIG_EXT = (".json", ".json5", ".js", ".cjs", ".mjs", ".ts", ".yml", ".yaml", ".toml")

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


def next_dirs(manifests: dict[str, str]) -> set[str]:
    """Next.js packages: only their API route files are read, so the scan can say Next.js APIs are not listed."""
    found = set()
    for path, text in manifests.items():
        if PurePosixPath(path).name != "package.json":
            continue
        try:
            data = json.loads(text)
        except ValueError:
            continue
        if isinstance(data, dict) and "next" in _deps(data, "dependencies"):
            found.add(_package_dir(path))
    return found


def backend_dirs(manifests: dict[str, str]) -> tuple[set[str], set[str]]:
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
    chosen = {directory for directory, data in packages.items() if backend_package(data)}
    pending = list(chosen)
    while pending:
        data = packages[pending.pop()]
        for name in _deps(data, "dependencies", "peerDependencies", "optionalDependencies", "devDependencies"):
            directory = by_name.get(name)
            if directory is not None and directory not in chosen:
                chosen.add(directory)
                pending.append(directory)
    return chosen, set(packages)


def source_paths(paths: Iterable[str], scan_root: str | None, chosen: set[str], packages: set[str]) -> list[str]:
    """Phase 2: sources, config files and .env files of the backend packages (the nearest package.json owns a
    file), then lockfiles."""
    def owner(path: str) -> str | None:
        directory = _package_dir(path)
        while True:
            if directory in packages:
                return directory
            if directory == ".":
                return None
            directory = _package_dir(directory)

    sources, lockfiles = [], []
    for path in paths:
        if not _within(path, scan_root) or _excluded(path):
            continue
        name = PurePosixPath(path).name
        package = owner(path)
        if package not in chosen:
            continue
        relative = path[len(package) + 1:] if package != "." else path
        if name in LOCKFILES:
            lockfiles.append(path)
        elif name.endswith(SOURCE_EXT):
            sources.append(path)
        elif relative.startswith("config/") and name.endswith(CONFIG_EXT):
            sources.append(path)
        elif name == ".env" or name.startswith(".env."):
            sources.append(path)
    return sorted(sources) + sorted(lockfiles)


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
    chosen, packages = backend_dirs(manifests)
    nexts = next_dirs(manifests) - chosen
    for path in source_paths(paths, scan_root, chosen, packages) if chosen else []:
        if read(path) is None:
            return
    for path in sorted(paths):
        directory = next((d for d in sorted(nexts, key=len, reverse=True) if d == "." or path.startswith(d + "/")), None)
        if directory is None or not _within(path, scan_root) or _excluded(path):
            continue
        relative = path[len(directory) + 1:] if directory != "." else path
        if NEXT_ROUTE.search(relative) and read(path) is None:
            return
