"""Which Node.js backends a snapshot holds, per package (monorepo workspaces and Nest projects each count).

A package is a Node.js backend when its package.json `dependencies` (not devDependencies) name a server framework,
or when its own sources call http(s).createServer. Frameworks CodeScan does not read (Fastify, Koa, hapi, GraphQL,
Nest microservices ...) are detected too, so their absence of APIs is reported as FRAMEWORK_UNSUPPORTED instead of
looking like "no APIs".
"""

import json
import posixpath
import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from sade_code_worker import node_sources

SUPPORTED = {"express": "express", "routing-controllers": "express", "@nestjs/core": "nestjs", "@nestjs/common": "nestjs", "fastify": "fastify"}
UNSUPPORTED = {
    "koa": "Koa", "@koa/router": "Koa", "koa-router": "Koa", "@hapi/hapi": "hapi",
    "hapi": "hapi", "restify": "restify", "hono": "Hono", "polka": "Polka", "micro": "micro", "elysia": "Elysia",
    "h3": "h3", "@feathersjs/feathers": "Feathers", "@loopback/rest": "LoopBack", "sails": "Sails",
    "@adonisjs/core": "AdonisJS", "tsoa": "tsoa",
    "@apollo/server": "GraphQL (Apollo)", "apollo-server": "GraphQL (Apollo)",
    "apollo-server-express": "GraphQL (Apollo)", "graphql-yoga": "GraphQL (Yoga)", "@nestjs/graphql": "NestJS GraphQL",
    "@nestjs/microservices": "NestJS microservices (@MessagePattern / @EventPattern)",
    "@nestjs/websockets": "NestJS WebSocket gateways",
    "next": "Next.js",
}
HTTP_IMPORT = re.compile(r"""(?:require\(\s*|from\s+)['"](?:node:)?https?['"]""")
CREATE_SERVER = re.compile(r"\bcreateServer\s*\(")
SOURCE = re.compile(r"\.(?:[cm]?js|[cm]?ts|tsx)$")


@dataclass
class NodePackage:
    directory: str                      # "." for the repository (or scan root) itself
    manifest_file: str
    manifest: dict
    frameworks: dict[str, dict] = field(default_factory=dict)     # express / nestjs / node-http -> evidence
    unsupported: dict[str, dict] = field(default_factory=dict)    # display name -> evidence
    compose_key: str | None = None      # the Compose service known to build it (a shared Dockerfile's build args)

    @property
    def name(self) -> str | None:
        value = self.manifest.get("name")
        return value.strip() if isinstance(value, str) and value.strip() else None


def _line_of(text: str, needle: str) -> int:
    index = text.find(f'"{needle}"')
    return text.count("\n", 0, index) + 1 if index >= 0 else 1


def _owner(path: str, directories: set[str]) -> str | None:
    directory = posixpath.dirname(path) or "."
    while True:
        if directory in directories:
            return directory
        if directory == ".":
            return None
        directory = posixpath.dirname(directory) or "."


def node_packages(files: dict[str, str], scan_root: str | None = None) -> list[NodePackage]:
    """Backend packages with what serves their HTTP. Empty when the snapshot has no Node.js backend."""
    manifests = {path: text for path, text in files.items()
                 if PurePosixPath(path).name == "package.json" and not node_sources._excluded(path)
                 and node_sources._within(path, scan_root)}
    app_dirs = node_sources.next_router_dirs(files, manifests)
    chosen, directories = node_sources.backend_dirs(manifests, app_dirs)
    for directory in node_sources.next_dirs(manifests) - chosen:
        prefix = "" if directory == "." else directory + "/"
        if any(path.startswith(prefix) and node_sources.NEXT_ROUTE.search(path[len(prefix):]) for path in files):
            chosen.add(directory)            # API routes of a Next.js app: reported as not supported
    packages: dict[str, NodePackage] = {}
    for path, text in sorted(manifests.items()):
        directory = posixpath.dirname(path) or "."
        if directory not in chosen:
            continue
        try:
            data = json.loads(text)
        except ValueError:
            continue
        if not isinstance(data, dict):
            continue
        package = NodePackage(directory, path, data)
        runtime = node_sources._deps(data, "dependencies", "peerDependencies", "optionalDependencies")
        if directory in app_dirs:
            runtime.add("next")
        for dependency in sorted(runtime):
            evidence = {"file": path, "line": _line_of(text, dependency)}
            if dependency == "next" and directory in app_dirs:
                package.frameworks["nextjs"] = evidence
            elif dependency in SUPPORTED:
                package.frameworks.setdefault(SUPPORTED[dependency], evidence)
            elif dependency in UNSUPPORTED:
                package.unsupported.setdefault(UNSUPPORTED[dependency], evidence)
        packages[directory] = package
    for path, text in sorted(files.items()):
        if not SOURCE.search(path) or node_sources._excluded(path) or not node_sources._within(path, scan_root):
            continue
        owner = _owner(path, directories)
        if owner not in packages or "node-http" in packages[owner].frameworks:
            continue
        if HTTP_IMPORT.search(text) and (match := CREATE_SERVER.search(text)):
            packages[owner].frameworks["node-http"] = {"file": path, "line": text.count("\n", 0, match.start()) + 1}
    return [package for package in packages.values() if package.frameworks or package.unsupported]
