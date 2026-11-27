"""6-8 for Node.js: APIs a library serves without a handler in the repository.

  swagger-ui-express   app.use('/docs', swaggerUi.serve, swaggerUi.setup(doc))  -> GET /docs
  @nestjs/swagger      SwaggerModule.setup('docs', app, document)                -> GET /docs, GET /docs-json
Only a package named in package.json `dependencies` counts (devDependencies are tools and tests, never the running
service), like the Spring scanner reads only the runtime dependencies of a build file. @nestjs/terminus health
checks are ordinary controllers and are listed as such; express.static serves files, not APIs.
"""

import re

from sade_code_worker.scan.node.convert import documentation_apis
from sade_code_worker.scan.node.engine.node_eval import Const, Ctx
from sade_code_worker.scan.node.engine.node_index import line_of, text


def _runtime(packages, path: str, name: str) -> bool:
    owner = next((package for package in sorted(packages, key=lambda p: len(p.directory), reverse=True)
                  if package.directory == "." or path.startswith(package.directory + "/")), None)
    return owner is not None and name in (owner.manifest.get("dependencies") or {})


def _row(service, path, evidence, library, language, framework):
    return {"service": {"name": service}, "method": "GET", "path": path,
            "fields": {"request": {"parameters": [], "body": {"state": "absent"}},
                       "responses": [{"status_code": "200", "headers": [], "body": {"state": "unresolved"}}]},
            "code": {"file": evidence["file"], "line": evidence["line"], "handler": library,
                     "access": [], "access_declarations": {"schema_version": "code-access-declarations-v1", "items": []},
                     "registration": {"kind": "library-generated", "library": library},
                     "language": language, "framework": framework}}


def library_apis(adapter, report, packages, services, language_of) -> list[dict]:
    rows = []
    for service, path, evidence in documentation_apis(report):
        if _runtime(packages, evidence["file"], "swagger-ui-express"):
            rows.append(_row(service, path, evidence, "swagger-ui-express",
                             language_of.get(evidence["file"], "javascript"), "express"))
    roots = sorted(services, key=len, reverse=True)
    for rel in sorted(adapter.ix.files):
        f = adapter.ix.files[rel]
        if b"SwaggerModule" not in f.src or not _runtime(packages, rel, "@nestjs/swagger"):
            continue
        owner = next((root for root in roots if root == "." or rel.startswith(root + "/")), None)
        if owner is None:
            continue
        stack = [f.root]
        while stack:
            node = stack.pop()
            stack.extend(node.named_children)
            if node.type != "call_expression":
                continue
            fn = node.child_by_field_name("function")
            if fn is None or re.sub(r"\s+", "", text(fn, f.src)) != "SwaggerModule.setup":
                continue
            args = adapter.ev.args_of(node)
            try:
                value = adapter.ev.deref(adapter.ev.ev(args[0], Ctx(f, {}))) if args else None
            except Exception:
                value = None
            if not isinstance(value, Const) or not isinstance(value.value, str):
                continue
            base = "/" + value.value.strip("/")
            evidence = {"file": rel, "line": line_of(node)}
            for path in (base, base + "-json"):
                rows.append(_row(services[owner].name, path, evidence, "@nestjs/swagger",
                                 language_of.get(rel, "typescript"), "nestjs"))
    return rows
